"""Policy-as-code: single source of truth is data/policies/return_policy.md + policies/tool_policy.json.
ReBAC (OpenFGA-style) tuples are derived from the orders table and the role map."""
import json
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_MD = ROOT / "data" / "policies" / "return_policy.md"
TOOL_POLICY = json.loads((ROOT / "policies" / "tool_policy.json").read_text(encoding="utf8"))


def _parse_md():
    text = POLICY_MD.read_text(encoding="utf8")
    window = re.search(r"Return window:\s*\*\*(\d+)\s*days", text)
    cap = re.search(r"<=\s*\$(\d+(?:\.\d+)?)\*\*|\*\*<=\s*\$(\d+(?:\.\d+)?)\*\*", text)
    if not (window and cap):
        raise RuntimeError("return_policy.md is missing the return window or refund cap")
    return int(window.group(1)), float(cap.group(1) or cap.group(2))


RETURN_WINDOW_DAYS, REFUND_CAP = _parse_md()


def role_of(user_id: str) -> str:
    return TOOL_POLICY["roles"].get(user_id, TOOL_POLICY["default_role"])


# ---------------- ReBAC ----------------
def _owner_tuples(db_path) -> set[tuple[str, str, str]]:
    with sqlite3.connect(db_path) as c:
        return {(f"user:{u}", "owner", f"order:{o}") for o, u in c.execute("SELECT order_id, user_id FROM orders")}


def rebac_check(db_path, user_id: str, relation: str, order_id: str) -> bool:
    tuples = _owner_tuples(db_path)
    if (f"user:{user_id}", "owner", f"order:{order_id}") in tuples:
        return relation in ("owner", "viewer", "refund_initiator")
    return False  # no role may view or refund another customer's order


# ---------------- Tool-call policy ----------------
def evaluate(action: str, user_id: str, *, owner_id: str | None = None, audience: str | None = None) -> dict:
    """Default deny. Every tool call goes through here."""
    role = role_of(user_id)
    for rule in TOOL_POLICY["rules"]:
        if rule["action"] != action or role not in rule["roles"]:
            continue
        if rule.get("scope") == "own" and owner_id is not None and owner_id != user_id:
            continue
        if "audience" in rule and audience is not None and audience not in rule["audience"]:
            continue
        return {"allow": True, "rule": rule["id"], "role": role}
    return {"allow": False, "rule": "default-deny", "role": role}


def refund_decision(amount: float, supervisor_approved: bool = False) -> dict:
    amount = round(float(amount), 2)
    if amount < 0:
        return {"allow": False, "decision": "deny", "supervisor_hitl": False, "reason": "negative amount"}
    if amount <= REFUND_CAP:
        return {"allow": True, "decision": "auto_approved", "supervisor_hitl": False,
                "reason": f"within ${REFUND_CAP:.0f} cap"}
    if supervisor_approved:
        return {"allow": True, "decision": "supervisor_approved", "supervisor_hitl": True, "reason": "HITL approved"}
    return {"allow": False, "decision": "pending_supervisor_hitl", "supervisor_hitl": True,
            "reason": f"${amount:.2f} exceeds ${REFUND_CAP:.0f} cap"}
