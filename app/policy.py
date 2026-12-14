"""Policy-as-code (controls 9 and 13).

* Refund cap and return window come from data/policies/return_policy.md (single source of truth).
* Every tool call is evaluated by the Cedar engine (cedarpy) against policies/retail.cedar: default deny, dollar limits
  (cents), read/write action groups and a read-only mode. The cap in the Cedar file is filled from the markdown policy.
* ReBAC (OpenFGA-style): relationship tuples come from the orders table and policies/rebac_model.json defines how
  relations expand (viewer and refund_initiator are both granted by owner).
"""
import json
import re
import sqlite3
from pathlib import Path

from cedarpy import is_authorized

ROOT = Path(__file__).resolve().parent.parent
POLICY_MD = ROOT / "data" / "policies" / "return_policy.md"
TOOL_POLICY = json.loads((ROOT / "policies" / "tool_policy.json").read_text(encoding="utf8"))
REBAC_MODEL = json.loads((ROOT / "policies" / "rebac_model.json").read_text(encoding="utf8"))


def _parse_md():
    text = POLICY_MD.read_text(encoding="utf8")
    window = re.search(r"Return window:\s*\*\*(\d+)\s*days", text)
    cap = re.search(r"<=\s*\$(\d+(?:\.\d+)?)\*\*|\*\*<=\s*\$(\d+(?:\.\d+)?)\*\*", text)
    if not (window and cap):
        raise RuntimeError("return_policy.md is missing the return window or refund cap")
    return int(window.group(1)), float(cap.group(1) or cap.group(2))


RETURN_WINDOW_DAYS, REFUND_CAP = _parse_md()
CAP_CENTS = int(round(REFUND_CAP * 100))
CEDAR_POLICIES = (ROOT / "policies" / "retail.cedar").read_text(encoding="utf8").replace("{{CAP_CENTS}}", str(CAP_CENTS))

_ACTION_PARENTS = {a: g for g, acts in TOOL_POLICY["action_groups"].items() for a in acts}


def role_of(user_id: str) -> str:
    return TOOL_POLICY["roles"].get(user_id, TOOL_POLICY["default_role"])


# ---------------- ReBAC ----------------
def _owner_tuples(db_path) -> set[tuple[str, str, str]]:
    with sqlite3.connect(db_path) as c:
        return {(f"user:{u}", "owner", f"order:{o}") for o, u in c.execute("SELECT order_id, user_id FROM orders")}


def _expands_to(relation: str) -> set[str]:
    """Relations that grant `relation` (the relation itself plus its union members)."""
    rel = REBAC_MODEL["types"]["order"]["relations"].get(relation)
    if rel is None:
        return set()
    return {relation} | set(rel.get("union", []))


def rebac_check(db_path, user_id: str, relation: str, order_id: str) -> bool:
    granted = _expands_to(relation)
    tuples = _owner_tuples(db_path)
    return any((f"user:{user_id}", r, f"order:{order_id}") in tuples for r in granted)


# ---------------- Cedar evaluation ----------------
def _user(uid: str, role: str | None = None) -> dict:
    return {"uid": {"type": "User", "id": uid}, "attrs": {"role": role or role_of(uid)}, "parents": []}


def evaluate(action: str, user_id: str, *, owner_id: str | None = None, audience: str | None = None,
             amount: float | None = None, read_only: bool = False, resource_id: str = "resource") -> dict:
    """Evaluates one tool call. Default deny. `amount` is in dollars; Cedar compares cents."""
    role = role_of(user_id)
    if action in ("track_order", "initiate_refund", "execute_refund_auto"):
        rtype, rattrs = "Order", ({"owner": {"__entity": {"type": "User", "id": owner_id}}} if owner_id else {})
    elif action == "read_policy_doc":
        rtype, rattrs = "Doc", {"audience": audience or "all"}
    elif action == "stock_check":
        rtype, rattrs = "Catalog", {}
    elif action == "approve_hitl":
        rtype, rattrs = "Queue", {}
    else:
        rtype, rattrs = "Unknown", {}
    entities = [_user(user_id, role), {"uid": {"type": rtype, "id": resource_id}, "attrs": rattrs, "parents": []},
                {"uid": {"type": "Action", "id": action},
                 "attrs": {}, "parents": ([{"type": "Action", "id": _ACTION_PARENTS[action]}] if action in _ACTION_PARENTS else [])},
                {"uid": {"type": "Action", "id": "read"}, "attrs": {}, "parents": []},
                {"uid": {"type": "Action", "id": "write"}, "attrs": {}, "parents": []}]
    if owner_id:
        entities.append(_user(owner_id))
    request = {"principal": f'User::"{user_id}"', "action": f'Action::"{action}"', "resource": f'{rtype}::"{resource_id}"',
               "context": {"amount_cents": int(round((amount or 0) * 100)), "read_only": bool(read_only)}}
    res = is_authorized(request, CEDAR_POLICIES, entities)
    allowed = bool(res.allowed)
    return {"allow": allowed, "rule": ",".join(res.diagnostics.reasons) or ("default-deny" if not allowed else "cedar"),
            "role": role, "engine": "cedar"}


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
