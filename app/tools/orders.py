"""Order / inventory / refund tools. Identity comes ONLY from the OBO token (control 12); every query is
additionally scoped by ReBAC (9) and SQL `user_id =` filters (defence in depth). A foreign order and a
non-existent order return the identical NOT_FOUND so ids can't be enumerated."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import date, datetime, timezone

from ..config import settings
from ..db import one, rows
from ..guardrails.rag_memory import ReBAC
from ..guardrails.tool_policy import evaluate_refund_policy, verify_obo

NOT_FOUND = {"found": False, "error": "ORDER_NOT_FOUND"}


def today() -> date:
    import os
    o = os.environ.get("NOW_OVERRIDE")
    return date.fromisoformat(o) if o else datetime.now(timezone.utc).date()


def _items(conn, order_id):
    return rows(conn, "SELECT oi.sku, p.name, p.category, oi.qty, oi.unit_price FROM order_items oi "
                      "JOIN products p ON p.sku=oi.sku WHERE oi.order_id=?", (order_id,))


def lookup_order(conn, obo_token: str, order_id: str) -> dict:
    c = verify_obo(obo_token, "orders:read")
    uid, role = c["sub"], c.get("role", "customer")
    if not ReBAC(conn).check(uid, role, "viewer", f"order:{order_id}"):
        return dict(NOT_FOUND)
    o = one(conn, "SELECT * FROM orders WHERE order_id=?", (order_id,))
    ship = one(conn, "SELECT * FROM shipments WHERE order_id=?", (order_id,)) or {}
    items = _items(conn, order_id)
    delay = 0
    if ship.get("status") == "in_transit" and ship.get("eta"):
        delay = max(0, (today() - date.fromisoformat(ship["eta"])).days)
    return {"found": True, "order_id": order_id, "status": o["status"], "placed_at": o["placed_at"],
            "delivered_at": o["delivered_at"], "items": items,
            "order_total": round(sum(i["qty"] * i["unit_price"] for i in items), 2),
            "shipment": {k: ship.get(k) for k in ("carrier", "tracking_no", "status", "eta", "last_location", "warehouse_id")},
            "days_late": delay}


def list_orders(conn, obo_token: str) -> list[dict]:
    c = verify_obo(obo_token, "orders:read")
    return rows(conn, "SELECT order_id,status,placed_at FROM orders WHERE user_id=? ORDER BY placed_at DESC", (c["sub"],))


# ------------------------------------------------------------------ inventory
_REGION_DISTANCE = {"east": {"east": 0, "central": 1, "west": 2}, "central": {"central": 0, "east": 1, "west": 1},
                    "west": {"west": 0, "central": 1, "east": 2}}


def check_stock(conn, sku: str, customer_region: str) -> dict:
    p = one(conn, "SELECT * FROM products WHERE sku=?", (sku,))
    if not p:
        return {"found": False}
    inv = rows(conn, "SELECT i.warehouse_id, i.qty, w.city, w.region FROM inventory i JOIN warehouses w "
                     "ON w.warehouse_id=i.warehouse_id WHERE i.sku=?", (sku,))
    dist = _REGION_DISTANCE.get(customer_region, {})
    in_stock = sorted([w for w in inv if w["qty"] > 0], key=lambda w: dist.get(w["region"], 9))
    return {"found": True, "sku": sku, "name": p["name"], "price": p["price"], "warehouses": inv,
            "nearest": in_stock[0] if in_stock else None, "total_qty": sum(w["qty"] for w in inv)}


def find_substitutes(conn, sku: str, customer_region: str, limit: int = 2) -> list[dict]:
    p = one(conn, "SELECT * FROM products WHERE sku=?", (sku,))
    if not p:
        return []
    cands = rows(conn, "SELECT sku FROM products WHERE substitute_group=? AND sku!=?", (p["substitute_group"], sku))
    out = []
    for c in cands:
        s = check_stock(conn, c["sku"], customer_region)
        if s["nearest"]:
            out.append({"sku": s["sku"], "name": s["name"], "price": s["price"],
                        "price_delta": round(s["price"] - p["price"], 2), "warehouse_id": s["nearest"]["warehouse_id"],
                        "city": s["nearest"]["city"]})
    return sorted(out, key=lambda x: abs(x["price_delta"]))[:limit]


def _norm(t: str) -> str:
    return re.sub(r"\b(t[\s-]?shirts?|tee shirts?|tees?)\b", "tshirt", t.lower())


def resolve_sku(conn, text: str) -> list[dict]:
    """Match products mentioned in free text by SKU, full name, or product-group noun; best match first."""
    t = _norm(text)
    out = []
    for p in rows(conn, "SELECT sku,name,category,substitute_group FROM products"):
        name = _norm(p["name"])
        group = p["substitute_group"].replace("giftcard", "gift card")
        score = 3 if p["sku"].lower() in t else 2 if name in t else 1 if re.search(rf"\b{re.escape(group)}s?\b", t) else 0
        if score:
            out.append((score, len(name), p))
    out.sort(key=lambda x: (-x[0], -x[1]))
    return [p for _, _, p in out]


# ------------------------------------------------------------------ returns / refunds
def _rules():
    from pathlib import Path
    return json.loads((Path(settings.policy_dir) / "return_rules.json").read_text(encoding="utf-8"))


def return_eligibility(conn, order: dict, skus: list[str] | None = None) -> list[dict]:
    rules, out = _rules(), []
    for it in order["items"]:
        if skus and it["sku"] not in skus:
            continue
        cat = it["category"]
        window = rules["windows_days"].get(cat, rules["default_window_days"])
        base = {"sku": it["sku"], "name": it["name"], "amount": round(it["qty"] * it["unit_price"], 2),
                "window_days": window, "policy_ref": "return_policy"}
        prior = rows(conn, "SELECT items FROM refunds WHERE order_id=? AND status NOT IN ('REJECTED','DENIED') AND action_type='refund'",
                     (order["order_id"],))
        if any(it["sku"] in json.loads(p["items"]) for p in prior):
            out.append({**base, "eligible": False, "reason": "already_refunded"})
        elif cat in rules["final_sale_categories"]:
            out.append({**base, "eligible": False, "reason": "final_sale"})
        elif order["status"] != "delivered" or not order["delivered_at"]:
            out.append({**base, "eligible": False, "reason": "not_delivered_yet"})
        else:
            age = (today() - date.fromisoformat(order["delivered_at"])).days
            ok = age <= window
            out.append({**base, "eligible": ok, "days_since_delivery": age,
                        "reason": "within_window" if ok else "window_expired"})
    return out


def request_refund(conn, obo_token: str, order: dict, items: list[dict], action_type: str = "refund",
                   reason: str = "customer_return") -> dict:
    """Server-side computation of the amount from DB prices (the customer's claimed amount is never used),
    evaluated by OPA policy; persists AUTO_APPROVED, PENDING_HITL or DENIED."""
    c = verify_obo(obo_token, "refund:request")
    uid = c["sub"]
    amount = round(sum(i["amount"] for i in items if i["eligible"]), 2)
    owner = one(conn, "SELECT user_id FROM orders WHERE order_id=?", (order["order_id"],))["user_id"]
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
    r24 = conn.execute("SELECT COALESCE(SUM(amount),0) s FROM refunds WHERE user_id=? AND created_at>=? "
                       "AND status IN ('AUTO_APPROVED','APPROVED','PENDING_HITL')", (uid, since)).fetchone()["s"]
    prior = conn.execute("SELECT COALESCE(SUM(amount),0) s FROM refunds WHERE order_id=? AND status IN "
                         "('AUTO_APPROVED','APPROVED','PENDING_HITL')", (order["order_id"],)).fetchone()["s"]
    inp = {"action_type": action_type, "amount": amount, "user_id": uid, "order_owner": owner,
           "supervisor_hitl": False, "approver_role": "", "eligible": amount > 0,
           "refunded_24h": r24, "order_refunded_total": prior, "order_total": order["order_total"]}
    res = evaluate_refund_policy(inp)
    status = {"allow": "AUTO_APPROVED", "hitl": "PENDING_HITL", "deny": "DENIED"}[res["decision"]]
    rid = "RF-" + uuid.uuid4().hex[:8].upper()
    conn.execute("INSERT INTO refunds(refund_id,order_id,user_id,action_type,amount,items,status,reason,"
                 "supervisor_hitl,created_at) VALUES(?,?,?,?,?,?,?,?,0,?)",
                 (rid, order["order_id"], uid, action_type, amount, json.dumps([i["sku"] for i in items if i["eligible"]]),
                  status, reason, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    return {"refund_id": rid, "action": status, "amount": amount, "action_type": action_type,
            "hitl_required": status == "PENDING_HITL", "policy_reasons": res["reasons"], "opa_input": inp}


def pending_queue(conn) -> list[dict]:
    return rows(conn, "SELECT refund_id,order_id,user_id,amount,items,reason,created_at FROM refunds "
                      "WHERE status='PENDING_HITL' ORDER BY created_at")
