"""InventoryAgent — warehouse stock, nearest fulfilment centre, substitute SKUs."""
from __future__ import annotations

from ..tools import orders as T


def run(conn, text: str, customer_region: str, order: dict | None = None) -> dict:
    skus = []
    if order:
        skus = [i["sku"] for i in order["items"]]
    if not skus:
        skus = [p["sku"] for p in T.resolve_sku(conn, text)][:1]
    if not skus:
        return {"found": False, "reason": "no_product_identified"}
    sku = skus[0]
    stock = T.check_stock(conn, sku, customer_region)
    if not stock["found"]:
        return {"found": False, "reason": "unknown_sku"}
    result = {"found": True, "sku": sku, "name": stock["name"], "price": stock["price"],
              "total_qty": stock["total_qty"], "nearest": stock["nearest"], "substitutes": []}
    if stock["total_qty"] == 0 or not stock["nearest"] or (order and order["status"] == "backordered"):
        result["substitutes"] = T.find_substitutes(conn, sku, customer_region)
    result["in_stock"] = bool(stock["nearest"])
    return result
