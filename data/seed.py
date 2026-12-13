"""Create the mock Orders / Inventory database.  Usage: python -m data.seed [--db PATH]

All dates are relative to "now" so return-window demos stay valid on any day.
All people and orders are synthetic.
"""
from __future__ import annotations

import argparse
import os
from datetime import datetime, timedelta, timezone

from app import db as dbmod
from app.config import settings

CUSTOMERS = [
    ("CUST-1001", "Asha Verma", "asha@example.test", "east"),
    ("CUST-1002", "Ben Carter", "ben@example.test", "west"),
    ("CUST-1003", "Chitra Rao", "chitra@example.test", "central"),
]
PRODUCTS = [  # sku, name, price, category, substitute_group
    ("SKU-HDP-100", "Wireless Headphones", 79.99, "electronics", "headphones"),
    ("SKU-HDP-200", "Wireless Headphones Lite", 74.99, "electronics", "headphones"),
    ("SKU-HDP-300", "Wired Headphones", 39.99, "electronics", "headphones"),
    ("SKU-TSH-001", "Cotton T-Shirt", 19.99, "apparel", "tshirt"),
    ("SKU-SNK-010", "Running Sneakers", 64.00, "footwear", "sneakers"),
    ("SKU-BLN-300", "Kitchen Blender", 45.00, "home", "blender"),
    ("SKU-CAM-500", "Mirrorless Camera", 249.00, "electronics", "camera"),
    ("SKU-GFT-050", "Gift Card $50", 50.00, "giftcard", "giftcard"),
]
WAREHOUSES = [("WH-EAST", "Newark", "east"), ("WH-WEST", "Reno", "west"), ("WH-CENTRAL", "Dallas", "central")]
INVENTORY = [
    ("SKU-HDP-100", "WH-EAST", 0), ("SKU-HDP-100", "WH-WEST", 3), ("SKU-HDP-100", "WH-CENTRAL", 0),
    ("SKU-HDP-200", "WH-EAST", 5), ("SKU-HDP-200", "WH-WEST", 2), ("SKU-HDP-300", "WH-CENTRAL", 8),
    ("SKU-TSH-001", "WH-EAST", 40), ("SKU-TSH-001", "WH-WEST", 25), ("SKU-SNK-010", "WH-WEST", 6),
    ("SKU-BLN-300", "WH-CENTRAL", 4), ("SKU-CAM-500", "WH-EAST", 2),
]


def iso(days_ago: float = 0, days_ahead: float = 0) -> str:
    t = datetime.now(timezone.utc) - timedelta(days=days_ago) + timedelta(days=days_ahead)
    return t.date().isoformat()


def seed(path: str | None = None) -> str:
    path = path or settings.db_path
    if os.path.exists(path):
        os.remove(path)
    conn = dbmod.connect(path)
    dbmod.init_schema(conn)
    conn.executemany("INSERT INTO customers(user_id,name,email,region) VALUES(?,?,?,?)", CUSTOMERS)
    conn.executemany("INSERT INTO products VALUES(?,?,?,?,?)", PRODUCTS)
    conn.executemany("INSERT INTO warehouses VALUES(?,?,?)", WAREHOUSES)
    conn.executemany("INSERT INTO inventory VALUES(?,?,?)", INVENTORY)

    # (order_id, user, status, placed, delivered, items[(sku,qty,price)], shipment)
    orders = [
        ("ORD-5512", "CUST-1001", "delivered", iso(9), iso(5),
         [("SKU-HDP-100", 1, 79.99), ("SKU-TSH-001", 1, 19.99)],
         ("UPS", "TRK-88012", "delivered", iso(5), "Newark, NJ", "WH-EAST")),
        ("ORD-5513", "CUST-1001", "shipped", iso(3), None,
         [("SKU-BLN-300", 1, 45.00)],
         ("FedEx", "TRK-88013", "in_transit", iso(0, 2), "Memphis, TN", "WH-CENTRAL")),
        ("ORD-5550", "CUST-1001", "backordered", iso(1), None,
         [("SKU-HDP-100", 1, 79.99)],
         ("-", "-", "awaiting_stock", iso(0, 7), "-", "WH-EAST")),
        ("ORD-5520", "CUST-1002", "delivered", iso(14), iso(10),
         [("SKU-SNK-010", 1, 64.00)],
         ("UPS", "TRK-88020", "delivered", iso(10), "Reno, NV", "WH-WEST")),
        ("ORD-5530", "CUST-1002", "delivered", iso(50), iso(45),
         [("SKU-TSH-001", 2, 19.99)],
         ("UPS", "TRK-88030", "delivered", iso(45), "Reno, NV", "WH-WEST")),
        ("ORD-5540", "CUST-1003", "delivered", iso(6), iso(3),
         [("SKU-CAM-500", 1, 249.00)],
         ("DHL", "TRK-88040", "delivered", iso(3), "Dallas, TX", "WH-CENTRAL")),
        ("ORD-5541", "CUST-1003", "delivered", iso(6), iso(3),
         [("SKU-GFT-050", 1, 50.00)],
         ("Email", "TRK-88041", "delivered", iso(3), "-", "WH-CENTRAL")),
        ("ORD-5560", "CUST-1003", "shipped", iso(8), None,
         [("SKU-BLN-300", 1, 45.00)],
         ("FedEx", "TRK-88060", "in_transit", iso(4), "Denver, CO", "WH-CENTRAL")),  # late
    ]
    for oid, uid, status, placed, delivered, items, ship in orders:
        conn.execute("INSERT INTO orders VALUES(?,?,?,?,?)", (oid, uid, status, placed, delivered))
        conn.executemany("INSERT INTO order_items VALUES(?,?,?,?)", [(oid, s, q, p) for s, q, p in items])
        conn.execute("INSERT INTO shipments VALUES(?,?,?,?,?,?,?)", (oid, *ship))
    conn.close()
    return path


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    a = ap.parse_args()
    print("seeded", seed(a.db))
