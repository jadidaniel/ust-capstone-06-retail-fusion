"""SQLite store: orders, inventory, refunds, memory. Seeded with mock retail data."""
from __future__ import annotations

import datetime as dt
import sqlite3

from .config import get_settings

SCHEMA = """
CREATE TABLE customers(id TEXT PRIMARY KEY, name TEXT, email TEXT, tier TEXT, region TEXT);
CREATE TABLE orders(order_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers(id),
  status TEXT, placed_at TEXT, delivered_at TEXT, carrier TEXT, tracking_no TEXT, eta TEXT);
CREATE TABLE order_items(id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT REFERENCES orders(order_id),
  sku TEXT, name TEXT, category TEXT, qty INTEGER, unit_price REAL, final_sale INTEGER DEFAULT 0);
CREATE TABLE shipment_events(id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT, ts TEXT, location TEXT, event TEXT);
CREATE TABLE skus(sku TEXT PRIMARY KEY, name TEXT, category TEXT, price REAL, alt_sku TEXT);
CREATE TABLE warehouses(id TEXT PRIMARY KEY, name TEXT, city TEXT, region TEXT);
CREATE TABLE warehouse_distance(region TEXT, warehouse_id TEXT, km INTEGER);
CREATE TABLE inventory(sku TEXT, warehouse_id TEXT, qty INTEGER, PRIMARY KEY(sku, warehouse_id));
CREATE TABLE refunds(id TEXT PRIMARY KEY, order_id TEXT, customer_id TEXT, amount REAL, status TEXT,
  reason TEXT, created_at TEXT, decided_by TEXT, decided_at TEXT);
CREATE TABLE memory(customer_id TEXT, key TEXT, value TEXT, created_at TEXT, PRIMARY KEY(customer_id, key));
"""


def connect() -> sqlite3.Connection:
    s = get_settings()
    s.db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(s.db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _iso(days: float) -> str:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(days: float) -> str:
    return _iso(days)[:10]


def seed() -> None:
    c = connect()
    c.executescript(SCHEMA)
    c.executemany("INSERT INTO customers VALUES(?,?,?,?,?)", [
        ("C-1001", "Alice Rao", "alice@example.com", "gold", "EAST"),
        ("C-1002", "Bob Mehta", "bob@example.com", "standard", "WEST"),
    ])
    c.executemany("INSERT INTO warehouses VALUES(?,?,?,?)", [
        ("WH-EAST", "East Fulfilment Center", "Newark", "EAST"),
        ("WH-WEST", "West Fulfilment Center", "Reno", "WEST"),
        ("WH-CENTRAL", "Central Fulfilment Center", "Dallas", "CENTRAL"),
    ])
    c.executemany("INSERT INTO warehouse_distance VALUES(?,?,?)", [
        ("EAST", "WH-EAST", 40), ("EAST", "WH-CENTRAL", 1900), ("EAST", "WH-WEST", 4000),
        ("WEST", "WH-WEST", 60), ("WEST", "WH-CENTRAL", 2300), ("WEST", "WH-EAST", 4000),
    ])
    c.executemany("INSERT INTO skus VALUES(?,?,?,?,?)", [
        ("SKU-HEAD-01", "Aurora Wireless Headphones", "electronics", 89.99, "SKU-HEAD-02"),
        ("SKU-HEAD-02", "Nimbus Wireless Headphones", "electronics", 84.99, None),
        ("SKU-CASE-01", "Shield Phone Case", "accessories", 19.99, "SKU-CASE-02"),
        ("SKU-CASE-02", "Armor Phone Case", "accessories", 21.99, None),
        ("SKU-SOCK-03", "Trail Running Socks 3-Pack", "apparel", 24.50, None),
        ("SKU-YOGA-01", "Zen Yoga Mat", "sports", 39.00, None),
        ("SKU-STND-01", "Ergo Laptop Stand", "electronics", 45.00, None),
        ("SKU-GIFT-01", "Holiday Gift Box", "seasonal", 29.00, None),
    ])
    c.executemany("INSERT INTO inventory VALUES(?,?,?)", [
        ("SKU-HEAD-01", "WH-EAST", 0), ("SKU-HEAD-01", "WH-WEST", 5), ("SKU-HEAD-01", "WH-CENTRAL", 2),
        ("SKU-HEAD-02", "WH-EAST", 12), ("SKU-HEAD-02", "WH-WEST", 3),
        ("SKU-CASE-01", "WH-EAST", 40), ("SKU-CASE-01", "WH-WEST", 15),
        ("SKU-CASE-02", "WH-EAST", 22),
        ("SKU-SOCK-03", "WH-EAST", 9), ("SKU-SOCK-03", "WH-WEST", 0),
        ("SKU-YOGA-01", "WH-CENTRAL", 7),
        ("SKU-STND-01", "WH-WEST", 0), ("SKU-STND-01", "WH-EAST", 0), ("SKU-STND-01", "WH-CENTRAL", 0),
    ])
    orders = [
        # id, cust, status, placed, delivered, carrier, tracking, eta
        ("ORD-5512", "C-1001", "delivered", _iso(-6), _iso(-3), "UST Express", "UST7788990012", None),
        ("ORD-5513", "C-1001", "shipped", _iso(-3), None, "UST Express", "UST7788990013", _day(2)),
        ("ORD-5514", "C-1001", "delivered", _iso(-8), _iso(-5), "UST Express", "UST7788990014", None),
        ("ORD-5515", "C-1001", "delivered", _iso(-50), _iso(-45), "UST Express", "UST7788990015", None),
        ("ORD-5520", "C-1002", "shipped", _iso(-2), None, "SwiftPost", "UST5500110020", _day(3)),
        ("ORD-5521", "C-1002", "delivered", _iso(-5), _iso(-2), "SwiftPost", "UST5500110021", None),
    ]
    c.executemany("INSERT INTO orders VALUES(?,?,?,?,?,?,?,?)", orders)
    c.executemany("INSERT INTO order_items(order_id,sku,name,category,qty,unit_price,final_sale) VALUES(?,?,?,?,?,?,?)", [
        ("ORD-5512", "SKU-HEAD-01", "Aurora Wireless Headphones", "electronics", 1, 89.99, 0),
        ("ORD-5513", "SKU-CASE-01", "Shield Phone Case", "accessories", 1, 19.99, 0),
        ("ORD-5514", "SKU-SOCK-03", "Trail Running Socks 3-Pack", "apparel", 1, 24.50, 0),
        ("ORD-5515", "SKU-YOGA-01", "Zen Yoga Mat", "sports", 1, 39.00, 0),
        ("ORD-5520", "SKU-STND-01", "Ergo Laptop Stand", "electronics", 1, 45.00, 0),
        ("ORD-5521", "SKU-GIFT-01", "Holiday Gift Box", "seasonal", 1, 29.00, 1),
    ])
    c.executemany("INSERT INTO shipment_events(order_id,ts,location,event) VALUES(?,?,?,?)", [
        ("ORD-5513", _iso(-3), "Newark, NJ", "Picked up by carrier"),
        ("ORD-5513", _iso(-2), "Philadelphia, PA", "Arrived at sort facility"),
        ("ORD-5513", _iso(-1), "Baltimore, MD", "In transit to destination"),
        ("ORD-5520", _iso(-2), "Reno, NV", "Picked up by carrier"),
        ("ORD-5520", _iso(-1), "Sacramento, CA", "In transit to destination"),
    ])
    c.commit()
    c.close()


def init_db(force: bool = False) -> None:
    s = get_settings()
    if force and s.db_path.exists():
        s.db_path.unlink()
    if not s.db_path.exists():
        seed()
