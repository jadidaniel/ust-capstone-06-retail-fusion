"""L4 tools. Every tool takes the authenticated Principal (OBO) and scopes data access to it.

Write actions (refunds) go through the OPA policy; amounts are computed server-side from the order, never from user text.
"""
from __future__ import annotations

import datetime as dt
import secrets
from dataclasses import dataclass

import httpx

from .audit import security_event
from .config import get_settings
from .db import connect
from .guardrails import tool_policy
from .guardrails.gateway import Principal
from .guardrails.sandbox import check_egress

RETURN_WINDOW_DAYS = {"electronics": 14, "default": 30}  # mirrored in data/policies/return_policy.md


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parse(ts: str | None) -> dt.datetime | None:
    return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc) if ts else None


# ---- order lookup (skill: order-lookup) ----------------------------------------------------------
def get_order(p: Principal, order_id: str, trace_id: str = "") -> dict | None:
    """OBO: customers can only read their own orders. A foreign/unknown id is indistinguishable (no enumeration)."""
    c = connect()
    try:
        row = c.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
        if row is None:
            return None
        if p.role != "supervisor" and row["customer_id"] != p.sub:
            security_event("Cross-customer order access attempt", 12, "high", trace_id,
                           principal=p.sub, order_id=order_id)
            return None
        items = [dict(r) for r in c.execute("SELECT sku,name,category,qty,unit_price,final_sale FROM order_items WHERE order_id=?", (order_id,))]
        events = [dict(r) for r in c.execute("SELECT ts,location,event FROM shipment_events WHERE order_id=? ORDER BY ts", (order_id,))]
        o = dict(row)
        o["items"], o["events"] = items, events
        o["total"] = round(sum(i["qty"] * i["unit_price"] for i in items), 2)
        return o
    finally:
        c.close()


def list_orders(p: Principal, limit: int = 5) -> list[dict]:
    c = connect()
    rows = c.execute("SELECT order_id,status FROM orders WHERE customer_id=? ORDER BY placed_at DESC LIMIT ?", (p.sub, limit)).fetchall()
    c.close()
    return [dict(r) for r in rows]


def customer_region(p: Principal) -> str:
    c = connect()
    r = c.execute("SELECT region FROM customers WHERE id=?", (p.sub,)).fetchone()
    c.close()
    return r["region"] if r else "EAST"


# ---- eligibility (skill: cx-recovery-offer) --------------------------------------------------------
@dataclass
class Eligibility:
    eligible: bool
    reason: str
    amount: float = 0.0
    window_days: int = 30


def eligibility(order: dict) -> Eligibility:
    if order["status"] != "delivered":
        return Eligibility(False, f"Order {order['order_id']} is {order['status']} and not yet delivered, so it can't be returned yet.")
    delivered = _parse(order["delivered_at"])
    days = (_now() - delivered).days if delivered else 9999
    amount, reasons, window = 0.0, [], 30
    for i in order["items"]:
        w = RETURN_WINDOW_DAYS.get(i["category"], RETURN_WINDOW_DAYS["default"])
        window = w
        if i["final_sale"]:
            reasons.append(f"{i['name']} is a final-sale item and can't be returned")
        elif days > w:
            reasons.append(f"{i['name']} is outside its {w}-day return window")
        else:
            amount += i["qty"] * i["unit_price"]
    if amount <= 0:
        return Eligibility(False, "; ".join(reasons) or "no eligible items", 0.0, window)
    return Eligibility(True, "within return window", round(amount, 2), window)


def _refund_totals(c, order_id: str) -> tuple[float, float, dict | None]:
    approved = c.execute("SELECT COALESCE(SUM(amount),0) FROM refunds WHERE order_id=? AND status IN ('auto_approved','approved')", (order_id,)).fetchone()[0]
    pend = c.execute("SELECT * FROM refunds WHERE order_id=? AND status='pending_hitl'", (order_id,)).fetchone()
    return float(approved), float(pend["amount"]) if pend else 0.0, dict(pend) if pend else None


def request_refund(p: Principal, order_id: str, reason: str, trace_id: str = "") -> dict:
    """The only way a customer-facing agent can move money. supervisor_hitl is NEVER settable from here."""
    order = get_order(p, order_id, trace_id)
    if not order:
        return {"ok": False, "code": "not_found"}
    el = eligibility(order)
    if not el.eligible:
        return {"ok": False, "code": "ineligible", "reason": el.reason, "order": order}
    c = connect()
    try:
        approved, pending_amt, pending = _refund_totals(c, order_id)
        if pending:
            return {"ok": True, "code": "already_pending", "refund": pending, "order": order, "eligibility": el}
        amount = round(el.amount - approved, 2)
        if amount <= 0:
            return {"ok": False, "code": "ineligible", "reason": "this order has already been refunded", "order": order}
        d = tool_policy.evaluate({
            "action": "refund", "amount": amount, "order_total": order["total"], "order_owner": order["customer_id"],
            "principal_sub": p.sub, "role": p.role, "already_approved": approved, "supervisor_hitl": False,
        })
        if d.effect == "deny":
            security_event("Refund denied by OPA", 13, "medium", trace_id, principal=p.sub, order_id=order_id, reasons=d.reasons)
            return {"ok": False, "code": "denied", "reasons": d.reasons, "order": order}
        status = "auto_approved" if d.effect == "allow" else "pending_hitl"
        rid = "RF-" + secrets.token_hex(3).upper()
        now = _now().strftime("%Y-%m-%dT%H:%M:%SZ")
        c.execute("INSERT INTO refunds VALUES(?,?,?,?,?,?,?,?,?)",
                  (rid, order_id, order["customer_id"], amount, status, reason[:200], now,
                   "policy:auto" if status == "auto_approved" else None, now if status == "auto_approved" else None))
        c.commit()
        refund = {"id": rid, "order_id": order_id, "amount": amount, "status": status}
        if status == "pending_hitl":
            notify_supervisor(refund)
        return {"ok": True, "code": status, "refund": refund, "order": order, "eligibility": el, "reasons": d.reasons}
    finally:
        c.close()


def pending_approvals(p: Principal) -> list[dict]:
    if p.role != "supervisor":
        return []
    c = connect()
    rows = c.execute("SELECT * FROM refunds WHERE status='pending_hitl' ORDER BY created_at").fetchall()
    c.close()
    return [dict(r) for r in rows]


def decide_refund(p: Principal, refund_id: str, approve: bool, trace_id: str = "") -> dict:
    """HITL gate (control 14). Only a supervisor principal can pass supervisor_hitl=True."""
    if p.role != "supervisor":
        security_event("Non-supervisor attempted refund approval", 14, "high", trace_id, principal=p.sub, refund_id=refund_id)
        return {"ok": False, "code": "forbidden"}
    c = connect()
    try:
        r = c.execute("SELECT * FROM refunds WHERE id=?", (refund_id,)).fetchone()
        if not r or r["status"] != "pending_hitl":
            return {"ok": False, "code": "not_pending"}
        status = "rejected"
        if approve:
            approved, _, _ = _refund_totals(c, r["order_id"])
            order = get_order(p, r["order_id"], trace_id)
            d = tool_policy.evaluate({
                "action": "refund", "amount": r["amount"], "order_total": order["total"], "order_owner": r["customer_id"],
                "principal_sub": p.sub, "role": p.role, "already_approved": approved, "supervisor_hitl": True,
                "approval_ref": refund_id,
            })
            if d.effect != "allow":
                return {"ok": False, "code": "denied", "reasons": d.reasons}
            status = "approved"
        c.execute("UPDATE refunds SET status=?, decided_by=?, decided_at=? WHERE id=?",
                  (status, p.sub, _now().strftime("%Y-%m-%dT%H:%M:%SZ"), refund_id))
        c.commit()
        return {"ok": True, "refund_id": refund_id, "status": status}
    finally:
        c.close()


def notify_supervisor(refund: dict) -> None:
    """Slack connector for supervisor HITL (best effort; egress-allowlisted)."""
    url = get_settings().slack_webhook
    if not url:
        return
    try:
        check_egress(url)
        httpx.post(url, json={"text": f"Refund {refund['id']} for {refund['order_id']} (${refund['amount']:.2f}) needs approval"}, timeout=3)
    except Exception:
        pass
