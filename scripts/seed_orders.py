"""Load orders from data/retail_orders.csv (the seed source) into the orders table.

Idempotent and additive: only orders whose order_id is not in the database yet are inserted. Existing orders,
refunds, the HITL queue and memory are never changed. Default target is the RETAIL_DB env var or
data/retail_orders.db; pass a path to seed another copy (for example the container's state volume).

    python scripts/seed_orders.py [path/to/retail_orders.db]
"""
import csv
import os
import sqlite3
import sys
from pathlib import Path

# Run from a file, or piped into a container (`python - < scripts/seed_orders.py`) with the app folder as working dir.
ROOT = Path(__file__).resolve().parent.parent if "__file__" in globals() and Path(__file__).is_file() else Path.cwd()
CSV = ROOT / "data" / "retail_orders.csv"
COLS = ["order_id", "user_id", "item", "price", "status", "order_date", "warehouse", "warehouse_stock"]


def load_rows() -> list[tuple]:
    with open(CSV, newline="", encoding="utf8") as f:
        rows = list(csv.DictReader(f))
    if not rows or list(rows[0]) != COLS:
        raise SystemExit(f"{CSV.name}: expected columns {COLS}")
    return [(r["order_id"], r["user_id"], r["item"], float(r["price"]), r["status"], r["order_date"],
             r["warehouse"], int(r["warehouse_stock"])) for r in rows]


def seed(db: Path) -> list[str]:
    rows = load_rows()
    with sqlite3.connect(db) as c:
        have = {r[0] for r in c.execute("SELECT order_id FROM orders")}
        new = [r for r in rows if r[0] not in have]
        c.executemany(f"INSERT INTO orders({','.join(COLS)}) VALUES({','.join('?' * len(COLS))})", new)
    return [r[0] for r in new]


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(os.getenv("RETAIL_DB", ROOT / "data" / "retail_orders.db"))
    added = seed(target)
    print(f"{target.name}: added {len(added)} order(s){': ' + ', '.join(added) if added else ' (already up to date)'}")
