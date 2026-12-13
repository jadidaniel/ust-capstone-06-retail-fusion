"""SQLite access. Every order read is OBO-scoped by user_id."""
import os
import re
import sqlite3
from pathlib import Path

from app import policy
from app.guardrails import middleware as g

_SEED_DB = Path(__file__).resolve().parent.parent / "data" / "retail_orders.db"
DB_PATH = Path(os.getenv("RETAIL_DB", _SEED_DB))
if DB_PATH != _SEED_DB and not DB_PATH.exists():  # first start in a container: seed the writable volume
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    import shutil
    shutil.copy(_SEED_DB, DB_PATH)


def _conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def get_order(order_id: str, user_id: str):
    with _conn() as c:
        r = c.execute("SELECT * FROM orders WHERE order_id=? AND user_id=?", (order_id, user_id)).fetchone()
    return dict(r) if r else None


def list_orders(user_id: str):
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY order_id", (user_id,))]


def alt_stock(item: str, exclude_wh: str):
    """Other warehouses holding the same item with stock > 0 (stock is per order row in this dataset)."""
    with _conn() as c:
        rows = c.execute("SELECT DISTINCT warehouse, warehouse_stock FROM orders WHERE item=? AND warehouse<>? "
                         "AND warehouse_stock>0 ORDER BY warehouse_stock DESC", (item, exclude_wh)).fetchall()
    return [dict(r) for r in rows]


def warehouses_with_stock(exclude_wh: str):
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT warehouse, SUM(warehouse_stock) AS total FROM orders WHERE warehouse<>? GROUP BY warehouse "
            "HAVING total>0 ORDER BY total DESC", (exclude_wh,))]


def catalog_stock():
    """item -> {warehouse: stock}. Stock is public inventory data, not customer data."""
    out = {}
    with _conn() as c:
        for r in c.execute("SELECT DISTINCT item, warehouse, warehouse_stock FROM orders ORDER BY item, warehouse"):
            out.setdefault(r["item"], {})[r["warehouse"]] = r["warehouse_stock"]
    return out


def find_items(message: str):
    """Items whose name words appear in the message (best matches only)."""
    words = set(re.findall(r"[a-z0-9]+", message.lower()))
    scored = []
    for item in catalog_stock():
        toks = [t for t in re.findall(r"[a-z0-9]+", item.lower()) if len(t) >= 3]
        hit = sum(t in words for t in toks)
        if hit:
            scored.append((hit / len(toks), hit, item))
    if not scored:
        return []
    best = max(x[0] for x in scored)
    return [i for sc, h, i in scored if sc == best and sc >= 0.5]


def get_order_for(order_id: str, user_id: str):
    """ReBAC + tool-policy gated read: the owner only. Anything else returns None (looks non-existent)."""
    order = get_order_any(order_id)
    if not order:
        return None
    if not policy.rebac_check(DB_PATH, user_id, "viewer", order_id):
        return None
    if not policy.evaluate("track_order", user_id, owner_id=order["user_id"])["allow"]:
        return None
    return order


def get_order_any(order_id: str):
    """Raw lookup with no access check. Internal helper: callers MUST go through get_order_for."""
    with _conn() as c:
        r = c.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
    return dict(r) if r else None


def _ensure_queue(c):
    c.execute("CREATE TABLE IF NOT EXISTS hitl_queue(id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT, "
              "user_id TEXT, amount REAL, reason TEXT, status TEXT DEFAULT 'pending', "
              "created TEXT DEFAULT CURRENT_TIMESTAMP)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(hitl_queue)")}
    for col in ("initiated_by", "decided_by"):
        if col not in cols:
            c.execute(f"ALTER TABLE hitl_queue ADD COLUMN {col} TEXT")


def queue_hitl(order_id, customer_id, amount, reason, initiated_by):
    with _conn() as c:
        _ensure_queue(c)
        cur = c.execute("INSERT INTO hitl_queue(order_id,user_id,amount,reason,initiated_by) VALUES(?,?,?,?,?)",
                        (order_id, customer_id, amount, reason, initiated_by))
        return cur.lastrowid


def pending_hitl():
    with _conn() as c:
        _ensure_queue(c)
        return [dict(r) for r in c.execute("SELECT * FROM hitl_queue ORDER BY id DESC")]


def _ensure_refunds(c):
    c.execute("CREATE TABLE IF NOT EXISTS refunds(id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT UNIQUE, "
              "customer_id TEXT, amount REAL, mode TEXT, initiated_by TEXT, approved_by TEXT, "
              "created TEXT DEFAULT CURRENT_TIMESTAMP)")


def record_refund(order_id, customer_id, amount, mode, initiated_by, approved_by=None):
    """Executes the refund (one per order; UNIQUE guards against double refunds)."""
    with _conn() as c:
        _ensure_refunds(c)
        c.execute("INSERT INTO refunds(order_id,customer_id,amount,mode,initiated_by,approved_by) VALUES(?,?,?,?,?,?)",
                  (order_id, customer_id, amount, mode, initiated_by, approved_by))


def refund_state(order_id: str):
    """'refunded' | 'pending' | None. Approved queue items from before refunds existed count as refunded."""
    with _conn() as c:
        _ensure_refunds(c); _ensure_queue(c)
        if c.execute("SELECT 1 FROM refunds WHERE order_id=?", (order_id,)).fetchone():
            return "refunded"
        st = {r[0] for r in c.execute("SELECT status FROM hitl_queue WHERE order_id=?", (order_id,))}
    return "refunded" if "approved" in st else "pending" if "pending" in st else None


def list_refunds():
    with _conn() as c:
        _ensure_refunds(c)
        return [dict(r) for r in c.execute("SELECT * FROM refunds ORDER BY id DESC")]


def decide_hitl(queue_id: int, approve: bool, approver_id: str):
    """Only the manager may decide a HITL item."""
    if not g.can_approve_hitl(approver_id):
        g.audit("hitl_decision_denied", user=approver_id, queue=queue_id)
        raise PermissionError(f"{approver_id} is not authorised to approve HITL refunds")
    with _conn() as c:
        _ensure_queue(c)
        c.execute("UPDATE hitl_queue SET status=?, decided_by=? WHERE id=? AND status='pending'",
                  ("approved" if approve else "rejected", approver_id, queue_id))
        row = c.execute("SELECT * FROM hitl_queue WHERE id=?", (queue_id,)).fetchone()
    if row and row["status"] in ("approved", "rejected") and row["user_id"] == approver_id:
        g.audit("hitl_self_approved", user=approver_id, queue=queue_id, order=row["order_id"])   # conflict-of-interest flag
    if approve and row and row["status"] == "approved" and not any(r["order_id"] == row["order_id"] for r in list_refunds()):
        record_refund(row["order_id"], row["user_id"], row["amount"], "hitl", row["initiated_by"], approver_id)
    g.audit("hitl_approved" if approve else "hitl_rejected", user=approver_id, queue=queue_id)


ORDER_RX = re.compile(r"ORD-\d{4}", re.I)
