"""L3 #11: validated long-term memory with right-to-erasure."""
import re
import sqlite3

from app import data, telemetry

ALLOWED = {  # key -> validation regex (whitelist of facts that may be persisted)
    "preferred_contact": r"(email|sms|none)",
    "language": r"[a-z]{2}",
    "last_order": r"ORD-\d{4}",
}


def _c():
    c = sqlite3.connect(data.DB_PATH)
    c.execute("CREATE TABLE IF NOT EXISTS memory(user_id TEXT, key TEXT, value TEXT, ts TEXT DEFAULT CURRENT_TIMESTAMP, "
              "PRIMARY KEY(user_id,key))")
    return c


def write(user_id: str, key: str, value: str) -> bool:
    from app.guardrails import middleware as g
    ok = (key in ALLOWED and re.fullmatch(ALLOWED[key], str(value)) is not None
          and not g.detect_injection(str(value))["blocked"] and not g.redact_pii(str(value))[1])
    if not ok:
        g.audit("memory_write_rejected", user=user_id, key=key)
        return False
    with _c() as c:
        c.execute("INSERT OR REPLACE INTO memory(user_id,key,value) VALUES(?,?,?)", (user_id, key, value))
    return True


def read(user_id: str) -> dict:
    with _c() as c:
        return dict(c.execute("SELECT key,value FROM memory WHERE user_id=?", (user_id,)).fetchall())


def erase(user_id: str) -> dict:
    """Right to erasure: memory deleted, audit rows pseudonymised, pending queue rows anonymised."""
    with _c() as c:
        mem = c.execute("DELETE FROM memory WHERE user_id=?", (user_id,)).rowcount
    audit_rows = telemetry.erase_user_audit(user_id)
    from app.guardrails import middleware as g
    g.AUDIT_LOG[:] = [e for e in g.AUDIT_LOG if e.get("user") != user_id]
    telemetry.record("erasure_completed", {"user": "ERASED", "memory_rows": mem, "audit_rows": audit_rows})
    return {"memory_rows": mem, "audit_rows": audit_rows}
