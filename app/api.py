"""FastAPI backend: /healthz, /api/v1/login, /chat, /hitl, /erase, /smoke-test. All routes except health/login need a Bearer token."""
import asyncio
import os
import threading
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app import auth, config, data, llm_router, memory, orchestrator, policy, rag, telemetry
from app.guardrails import middleware as g

@asynccontextmanager
async def lifespan(_app):
    # FULL_PRODUCTION refuses to start with weak security settings (run in a thread: the MCP scan uses asyncio.run)
    await asyncio.to_thread(config.enforce_startup)
    if os.getenv("OLLAMA_PREWARM", "false").lower() == "true":   # load the fallback model in the background
        threading.Thread(target=_prewarm, daemon=True).start()
    yield


def _prewarm():
    """Chat model first, THEN the policy index (embedding model): loading both at once on CPU timed out."""
    llm_router.prewarm_ollama()
    try:
        rag.get_index()
    except Exception:
        pass


app = FastAPI(title="Retail CX Orchestrator", version="1.1.0", lifespan=lifespan)


class LoginReq(BaseModel):
    user_id: str = Field(pattern=r"^U-\d{3,}$")
    password: str = Field(min_length=1, max_length=200)


class ChatReq(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    use_llm: bool = True


class DecisionReq(BaseModel):
    approve: bool


def claims(authorization: str = Header(default="")) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    try:
        return auth.verify_token(authorization[7:])
    except PermissionError as exc:
        raise HTTPException(401, str(exc))


@app.get("/healthz")
def healthz():
    return {"status": "ok", "breaker": llm_router.BREAKER.state, "fallback_model": llm_router.FALLBACK_MODEL}


@app.get("/.well-known/openid-configuration")
def openid_configuration():
    """OIDC discovery (control 1): verifiers find the JWKS here, as with a real issuer."""
    return auth.discovery()


@app.get("/.well-known/jwks.json")
def jwks():
    """Public signing keys only (RS256); the private key never leaves the server."""
    return auth.jwks()


@app.post("/api/v1/login")
def login(req: LoginReq):
    try:
        return {"access_token": auth.authenticate(req.user_id, req.password)["token"], "token_type": "bearer"}
    except PermissionError:
        raise HTTPException(401, "Invalid credentials")


@app.post("/api/v1/chat")
def chat(req: ChatReq, c: dict = Depends(claims)):
    return orchestrator.handle(c["sub"], req.message, req.use_llm)


@app.get("/api/v1/hitl")
def hitl_list(c: dict = Depends(claims)):
    if not policy.evaluate("approve_hitl", c["sub"])["allow"]:
        raise HTTPException(403, "Not permitted")
    return data.pending_hitl()


@app.post("/api/v1/hitl/{queue_id}")
def hitl_decide(queue_id: int, req: DecisionReq, c: dict = Depends(claims)):
    try:
        data.decide_hitl(queue_id, req.approve, c["sub"])
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    return {"queue_id": queue_id, "approved": req.approve}


@app.delete("/api/v1/me")
def erase_me(c: dict = Depends(claims)):
    return memory.erase(c["sub"])


@app.post("/api/v1/smoke-test")
def smoke(c: dict = Depends(claims)):
    r = orchestrator.handle(c["sub"], "Where is my order?", use_llm=False)
    return {"ok": bool(r.get("reply")), "user": c["sub"], "role": policy.role_of(c["sub"])}
