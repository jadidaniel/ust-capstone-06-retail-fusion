"""SQLite access layer (swap the DSN for PostgreSQL in production)."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers(
  user_id TEXT PRIMARY KEY, name TEXT, email TEXT, region TEXT, erased INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS products(
  sku TEXT PRIMARY KEY, name TEXT, price REAL, category TEXT, substitute_group TEXT);
CREATE TABLE IF NOT EXISTS orders(
  order_id TEXT PRIMARY KEY, user_id TEXT, status TEXT, placed_at TEXT, delivered_at TEXT,
  FOREIGN KEY(user_id) REFERENCES customers(user_id));
CREATE TABLE IF NOT EXISTS order_items(
  order_id TEXT, sku TEXT, qty INTEGER, unit_price REAL, PRIMARY KEY(order_id, sku));
CREATE TABLE IF NOT EXISTS shipments(
  order_id TEXT PRIMARY KEY, carrier TEXT, tracking_no TEXT, status TEXT, eta TEXT,
  last_location TEXT, warehouse_id TEXT);
CREATE TABLE IF NOT EXISTS warehouses(warehouse_id TEXT PRIMARY KEY, city TEXT, region TEXT);
CREATE TABLE IF NOT EXISTS inventory(
  sku TEXT, warehouse_id TEXT, qty INTEGER, PRIMARY KEY(sku, warehouse_id));
CREATE TABLE IF NOT EXISTS refunds(
  refund_id TEXT PRIMARY KEY, order_id TEXT, user_id TEXT, action_type TEXT, amount REAL,
  items TEXT, status TEXT, reason TEXT, supervisor_hitl INTEGER DEFAULT 0,
  approver TEXT, note TEXT, created_at TEXT, decided_at TEXT);
CREATE TABLE IF NOT EXISTS agent_memory(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, key TEXT, value TEXT, source TEXT,
  created_at TEXT, UNIQUE(user_id, key));
CREATE TABLE IF NOT EXISTS pii_vault(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, token TEXT, entity_type TEXT,
  value_hash TEXT, created_at TEXT);
"""


def connect(path: str | None = None) -> sqlite3.Connection:
    p = path or settings.db_path
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


@contextmanager
def db():
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[dict]:
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def one(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> dict | None:
    r = conn.execute(sql, params).fetchone()
    return dict(r) if r else None
