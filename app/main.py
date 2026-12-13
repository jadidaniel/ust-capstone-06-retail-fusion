"""FastAPI service. Contract-first: request/response models below ARE the OpenAPI contract (/openapi.json)."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import llm_router, telemetry
from .config import ROOT, settings
from .db import connect, rows
from .guardrails.gateway import AuthError, Principal, RateLimited, authenticate, gateway, issue_oidc_token
from .guardrails.rag_memory import erase_user
from .guardrails.tool_policy import decide_hitl, evaluate_refund_policy, issue_obo_token, verify_mcp_pins
from .orchestrator import handle_chat
from .tools import orders as T

from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(_app):
    from .startup import run_startup_checks
    problems = run_startup_checks()
    if problems and settings.is_prod:
        raise RuntimeError("startup guardrail check failed: " + "; ".join(problems))  # fail closed
    yield


app = FastAPI(title="Retail Supply-Chain & CX Orchestrator", version="1.0.0", lifespan=lifespan)


# ------------------------------------------------------------------ contract
class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class AILabel(BaseModel):
    ai_generated: bool
    notice: str
    provider: str
    model: str
    trace_id: str
    standard: str


class ChatResponse(BaseModel):
    trace_id: str
    reply: str
    reply_html: str
    intent: str
    blocked: bool
    block_reason: str | None = None
    decision: dict | None = None
    guardrail_flags: list[str] = []
    llm: dict
    ai_label: AILabel
    latency_ms: float


class HitlDecision(BaseModel):
    approve: bool
    note: str = Field("", max_length=300)


class DevTokenRequest(BaseModel):
    user_id: str = Field(pattern=r"^(CUST|SUP)-\d{4}$")
    role: str = Field("customer", pattern=r"^(customer|supervisor)$")


# ------------------------------------------------------------------ deps
def principal(authorization: str | None = Header(default=None)) -> Principal:
    try:
        return authenticate(authorization)
    except AuthError as exc:
        raise HTTPException(401, str(exc))


def supervisor(p: Principal = Depends(principal)) -> Principal:
    if p.role != "supervisor":
        raise HTTPException(403, "supervisor role required")
    return p


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["X-AI-Generated"] = "true" if request.url.path.startswith("/api/v1/chat") else "false"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    return resp


# ------------------------------------------------------------------ routes
@app.get("/healthz")
def healthz():
    try:
        conn = connect()
        conn.execute("SELECT 1")
        conn.close()
        db_ok = True
    except Exception:
        db_ok = False
    body = {"status": "ok" if db_ok else "degraded", "db": db_ok, "llm": llm_router.status()}
    return JSONResponse(body, status_code=200 if db_ok else 503)


@app.post("/api/v1/auth/dev-token")
def dev_token(req: DevTokenRequest):
    if settings.is_prod:
        raise HTTPException(404, "not found")  # prod uses the real OIDC issuer
    return {"access_token": issue_oidc_token(req.user_id, req.role), "token_type": "bearer"}


@app.post("/api/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest, p: Principal = Depends(principal)):
    try:
        gateway.admit(p.user_id)
    except RateLimited as exc:
        telemetry.siem_event("RATE_LIMITED", "low", "-", user=p.user_id)
        raise HTTPException(429, str(exc), headers={"Retry-After": "30"})
    out = handle_chat(p, req.message)
    out.pop("_opa_input", None)
    return out


@app.get("/api/v1/orders")
def my_orders(p: Principal = Depends(principal)):
    conn = connect()
    try:
        return T.list_orders(conn, issue_obo_token(p.user_id, p.role, ["orders:read"]))
    finally:
        conn.close()


@app.get("/api/v1/supervisor/queue")
def queue(p: Principal = Depends(supervisor)):
    conn = connect()
    try:
        return T.pending_queue(conn)
    finally:
        conn.close()


@app.post("/api/v1/supervisor/refunds/{refund_id}/decision")
def decide(refund_id: str, body: HitlDecision, p: Principal = Depends(supervisor)):
    conn = connect()
    try:
        out = decide_hitl(conn, refund_id, p.user_id, p.role, body.approve, body.note)
        telemetry.siem_event("HITL_DECISION", "info", "-", refund=refund_id, approver=p.user_id, outcome=out["status"])
        return out
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    finally:
        conn.close()


@app.get("/api/v1/supervisor/events")
def events(p: Principal = Depends(supervisor)):
    return telemetry.recent_events(100)


@app.delete("/api/v1/me/data")
def erase_me(p: Principal = Depends(principal)):
    conn = connect()
    try:
        out = erase_user(conn, p.user_id)
        telemetry.siem_event("DATA_ERASURE", "info", "-", user=p.user_id)
        return out
    finally:
        conn.close()


@app.post("/api/v1/smoke-test")
def smoke(p: Principal = Depends(principal)):
    """Post-deploy gate: DB reachable, policy engine behaves, MCP pins valid, audit chain intact, LLM tiers reported."""
    checks = {}
    conn = connect()
    checks["db_orders"] = conn.execute("SELECT COUNT(*) c FROM orders").fetchone()["c"] > 0
    conn.close()
    checks["opa_cap_50"] = (evaluate_refund_policy({"action_type": "refund", "amount": 49.99, "user_id": "u", "order_owner": "u",
                            "eligible": True, "order_total": 100})["decision"] == "allow" and
                            evaluate_refund_policy({"action_type": "refund", "amount": 50.01, "user_id": "u", "order_owner": "u",
                            "eligible": True, "order_total": 100})["decision"] == "hitl")
    checks["mcp_pins"] = not verify_mcp_pins()
    checks["audit_chain"] = telemetry.verify_chain()
    llm = llm_router.status()
    ok = all(checks.values())
    return JSONResponse({"ok": ok, "checks": checks, "llm": llm}, status_code=200 if ok else 503)


@app.get("/api/v1/status/llm")
def llm_status(p: Principal = Depends(principal)):
    return llm_router.status()


UI_DIST = ROOT / "ui" / "dist"
if (UI_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=UI_DIST / "assets"), name="assets")

_FALLBACK = ("<!doctype html><title>Retail CX Orchestrator</title><h1>Retail CX Orchestrator</h1>"
             "<p>UI not built. Run <code>cd ui &amp;&amp; npm install &amp;&amp; npm run build</code> "
             "(or <code>npm run dev</code> on :5173). The API is live at <a href='/docs'>/docs</a>.</p>")


@app.get("/")
@app.get("/ui")
def ui():
    index = UI_DIST / "index.html"
    return FileResponse(index) if index.exists() else HTMLResponse(_FALLBACK)
