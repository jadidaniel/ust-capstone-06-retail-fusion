"""InventoryAgent: stock by warehouse, nearest fulfilment centre, alternative SKUs."""
from __future__ import annotations

import re

from ..db import connect
from ..guardrails.gateway import Principal
from .. import tools


def _find_sku(c, text: str, sku: str | None) -> dict | None:
    if sku:
        r = c.execute("SELECT * FROM skus WHERE sku=?", (sku,)).fetchone()
        if r:
            return dict(r)
    words = set(re.findall(r"[a-z]{4,}", text.lower())) - {"stock", "available", "availability", "there", "have", "does", "this", "that", "with", "wireless"}
    best, score = None, 0
    for r in c.execute("SELECT * FROM skus"):
        s = len(words & set(re.findall(r"[a-z]{4,}", r["name"].lower())))
        if s > score:
            best, score = dict(r), s
    return best


def stock_levels(c, sku: str, region: str) -> list[dict]:
    rows = c.execute(
        """SELECT i.warehouse_id, w.name, w.city, i.qty, COALESCE(d.km, 99999) AS km
           FROM inventory i JOIN warehouses w ON w.id=i.warehouse_id
           LEFT JOIN warehouse_distance d ON d.warehouse_id=i.warehouse_id AND d.region=?
           WHERE i.sku=? ORDER BY km""", (region, sku)).fetchall()
    return [dict(r) for r in rows]


def find(p: Principal, text: str, sku: str | None = None, order_id: str | None = None, trace_id: str = "") -> dict:
    region = tools.customer_region(p)
    if not sku and order_id:
        order = tools.get_order(p, order_id, trace_id)  # OBO also applies here
        if order and order["items"]:
            sku = order["items"][0]["sku"]
    c = connect()
    try:
        prod = _find_sku(c, text, sku)
        if not prod:
            return {"found": False}
        levels = stock_levels(c, prod["sku"], region)
        in_stock = [l for l in levels if l["qty"] > 0]
        out = {"found": True, "product": prod["name"], "sku": prod["sku"], "price": prod["price"],
               "levels": levels, "nearest": in_stock[0] if in_stock else None, "alternative": None}
        local_out = not in_stock or levels[0]["qty"] == 0
        if local_out and prod["alt_sku"]:
            alt = c.execute("SELECT * FROM skus WHERE sku=?", (prod["alt_sku"],)).fetchone()
            alt_levels = [l for l in stock_levels(c, prod["alt_sku"], region) if l["qty"] > 0]
            if alt and alt_levels:
                out["alternative"] = {"sku": alt["sku"], "name": alt["name"], "price": alt["price"], "nearest": alt_levels[0]}
        return out
    finally:
        c.close()
