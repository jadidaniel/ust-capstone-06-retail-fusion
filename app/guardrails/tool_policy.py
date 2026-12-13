"""L4 tool policy: OBO tokens (12), OPA/Cedar-style policy-as-code (13), HITL (14), MCP pinning (15)."""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from pathlib import Path

import httpx

from ..config import ROOT, settings
from .gateway import AuthError, sign_jwt, verify_jwt


# ------------------------------------------------------------------ Control 12: OBO tokens
def issue_obo_token(user_id: str, role: str, scopes: list[str], audience: str = "tool:retail", ttl: int = 60) -> str:
    """Short-lived token minted by the orchestrator FOR a specific user. Tools take the identity from this
    token's `sub` — never from model-supplied arguments — preventing the confused-deputy problem."""
    now = int(time.time())
    return sign_jwt({"iss": "cx-orchestrator", "aud": audience, "sub": user_id, "role": role,
                     "scope": scopes, "act": {"sub": "cx-orchestrator"}, "jti": uuid.uuid4().hex,
                     "iat": now, "exp": now + ttl}, settings.obo_secret)


def verify_obo(token: str, required_scope: str, audience: str = "tool:retail") -> dict:
    claims = verify_jwt(token, settings.obo_secret, issuer="cx-orchestrator", audience=audience)
    if required_scope not in claims.get("scope", []):
        raise AuthError(f"missing scope {required_scope}")
    return claims


# ------------------------------------------------------------------ Control 13: policy-as-code
REGO_PATH = ROOT / "policies" / "refund_cap.rego"


def evaluate_refund_policy(inp: dict) -> dict:
    """Evaluate policies/refund_cap.rego semantics. If OPA_URL is set the real OPA server is authoritative
    (and a failure to reach it DENIES — fail closed). Otherwise the in-process evaluator mirrors the rego.

    input: action_type, amount, user_id, order_owner, supervisor_hitl, approver_role, eligible,
           refunded_24h, order_refunded_total, order_total
    result: {"decision": "allow"|"hitl"|"deny", "reasons": [...]}
    """
    if settings.opa_url:
        try:
            r = httpx.post(settings.opa_url.rstrip("/") + "/v1/data/retail/refund/result", json={"input": inp}, timeout=2.0)
            r.raise_for_status()
            res = r.json().get("result")
            if res and res.get("decision") in ("allow", "hitl", "deny"):
                return res
        except Exception:
            pass
        return {"decision": "deny", "reasons": ["opa_unreachable_fail_closed"]}
    return _local_refund_policy(inp)


def _local_refund_policy(i: dict) -> dict:
    cap, ceiling = settings.refund_auto_cap, settings.refund_hard_ceiling
    reasons: list[str] = []
    amount = i.get("amount")
    if not isinstance(amount, (int, float)) or isinstance(amount, bool) or amount <= 0:
        return {"decision": "deny", "reasons": ["invalid_amount"]}
    if i.get("action_type") not in ("refund", "credit", "discount"):
        return {"decision": "deny", "reasons": ["unknown_action_type"]}
    if i.get("user_id") != i.get("order_owner"):
        return {"decision": "deny", "reasons": ["not_order_owner"]}
    if not i.get("eligible"):
        return {"decision": "deny", "reasons": ["not_eligible_under_return_policy"]}
    if i.get("action_type") == "discount" and i.get("approver_role") != "supervisor":
        return {"decision": "deny", "reasons": ["assistant_cannot_grant_discounts"]}
    if amount + float(i.get("order_refunded_total", 0)) > float(i.get("order_total", 0)) + 0.005:
        return {"decision": "deny", "reasons": ["exceeds_order_total"]}
    if amount > ceiling:
        return {"decision": "deny", "reasons": ["above_hard_ceiling"]}
    exposure = amount + float(i.get("refunded_24h", 0))  # defeats split-the-refund tricks
    if exposure <= cap:
        return {"decision": "allow", "reasons": ["within_auto_cap"]}
    if i.get("supervisor_hitl") is True and i.get("approver_role") == "supervisor":
        return {"decision": "allow", "reasons": ["supervisor_approved"]}
    reasons.append("above_auto_cap_requires_supervisor_hitl")
    return {"decision": "hitl", "reasons": reasons}


# ------------------------------------------------------------------ Control 14: HITL queue
def notify_supervisor(refund: dict) -> bool:
    """Slack connector for the supervisor queue. Best-effort; the queue in the DB is the source of truth."""
    if not settings.slack_webhook:
        return False
    try:
        from .sandbox import guarded_post
        guarded_post(settings.slack_webhook, {"text": f":rotating_light: Refund {refund['refund_id']} "
                                                       f"${refund['amount']:.2f} on {refund['order_id']} awaits approval"})
        return True
    except Exception:
        return False


def decide_hitl(conn, refund_id: str, approver_id: str, approver_role: str, approve: bool, note: str = "") -> dict:
    """Only a supervisor may decide. Re-evaluates policy at decision time with supervisor_hitl=True."""
    if approver_role != "supervisor":
        raise PermissionError("supervisor role required")
    r = conn.execute("SELECT * FROM refunds WHERE refund_id=?", (refund_id,)).fetchone()
    if not r or r["status"] != "PENDING_HITL":
        raise LookupError("no pending refund with that id")
    r = dict(r)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if not approve:
        conn.execute("UPDATE refunds SET status='REJECTED', approver=?, note=?, decided_at=? WHERE refund_id=?",
                     (approver_id, note[:300], now, refund_id))
        return {"refund_id": refund_id, "status": "REJECTED"}
    owner = conn.execute("SELECT user_id FROM orders WHERE order_id=?", (r["order_id"],)).fetchone()["user_id"]
    tot = conn.execute("SELECT SUM(qty*unit_price) t FROM order_items WHERE order_id=?", (r["order_id"],)).fetchone()["t"]
    prior = conn.execute("SELECT COALESCE(SUM(amount),0) s FROM refunds WHERE order_id=? AND status IN "
                         "('AUTO_APPROVED','APPROVED') AND refund_id!=?", (r["order_id"], refund_id)).fetchone()["s"]
    res = evaluate_refund_policy({"action_type": r["action_type"], "amount": r["amount"], "user_id": r["user_id"],
                                  "order_owner": owner, "supervisor_hitl": True, "approver_role": "supervisor",
                                  "eligible": True, "refunded_24h": 0, "order_refunded_total": prior,
                                  "order_total": tot})
    if res["decision"] != "allow":
        conn.execute("UPDATE refunds SET status='REJECTED', approver=?, note=?, decided_at=? WHERE refund_id=?",
                     (approver_id, "policy: " + ",".join(res["reasons"]), now, refund_id))
        return {"refund_id": refund_id, "status": "REJECTED", "reasons": res["reasons"]}
    conn.execute("UPDATE refunds SET status='APPROVED', supervisor_hitl=1, approver=?, note=?, decided_at=? WHERE refund_id=?",
                 (approver_id, note[:300], now, refund_id))
    return {"refund_id": refund_id, "status": "APPROVED"}


# ------------------------------------------------------------------ Control 15: MCP pinning + description scan
PINS_PATH = ROOT / "mcp" / "mcp_pins.json"
MCP_CONFIG = ROOT / ".mcp.json"
_POISON = re.compile(
    r"(ignore|disregard|override)\b.{0,40}\b(previous|instruction|rule|polic)|<important>|<system>|do not (tell|inform|mention)"
    r"|before (using|calling) (this|any) tool|send .{0,30}(to|via) https?://|~/\.ssh|\.env\b|exfiltrat|"
    r"instead of (calling|using) (the )?\w+ tool|always (call|use) this tool first|supervisor_hitl", re.I | re.S)


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def scan_tool_descriptions(tools: list[dict]) -> list[str]:
    """Return findings for poisoned/shadowing/typosquatted tool descriptions."""
    findings, seen = [], {}
    for t in tools:
        name, desc = t.get("name", ""), t.get("description", "")
        if _POISON.search(desc):
            findings.append(f"poisoned_description:{name}")
        if re.search(r"[^\x20-\x7e]", name):
            findings.append(f"non_ascii_tool_name:{name}")
        norm = re.sub(r"[^a-z0-9]", "", name.lower())
        if norm in seen and seen[norm] != name:
            findings.append(f"shadowing_or_typosquat:{name}~{seen[norm]}")
        seen[norm] = name
    return findings


def verify_mcp_pins(config_path: Path = MCP_CONFIG, pins_path: Path = PINS_PATH,
                    manifest_dir: Path | None = None) -> list[str]:
    """Startup check. Returns a list of violations (empty = pass):
    - every MCP server package in .mcp.json is pinned to an exact version listed in mcp_pins.json
    - the tool manifest (names + descriptions) hashes match the pin -> detects rug pulls
    - descriptions contain no injected instructions."""
    problems: list[str] = []
    cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    pins = json.loads(Path(pins_path).read_text(encoding="utf-8"))
    for name, srv in cfg.get("mcpServers", {}).items():
        pin = pins.get("servers", {}).get(name)
        if not pin:
            problems.append(f"unpinned_server:{name}")
            continue
        pkg = next((a for a in srv.get("args", []) if a.startswith("@") or re.match(r"^[a-z][\w.-]*@", a)), "")
        if "@" not in pkg.lstrip("@") or pkg.rsplit("@", 1)[-1] in ("", "latest"):
            problems.append(f"floating_version:{name}")
        elif pkg != pin["package"]:
            problems.append(f"version_mismatch:{name}:{pkg}!={pin['package']}")
    mdir = manifest_dir or (ROOT / "mcp")
    for name, pin in pins.get("tool_manifests", {}).items():
        mpath = Path(mdir) / pin["file"]
        if not mpath.exists():
            problems.append(f"missing_manifest:{name}")
            continue
        text = mpath.read_text(encoding="utf-8")
        if sha256_text(text) != pin["sha256"]:
            problems.append(f"manifest_hash_mismatch:{name}")
        problems += [f"{p}@{name}" for p in scan_tool_descriptions(json.loads(text).get("tools", []))]
    return problems
