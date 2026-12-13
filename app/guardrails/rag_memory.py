"""L3 RAG & memory: permission-aware retrieval/ReBAC (9), document sanitiser + spotlighting (10),
memory-write validation & GDPR/DPDP erasure (11)."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone

from ..db import one, rows
from . import pii


# ------------------------------------------------------------------ Control 9: ReBAC (OpenFGA-style tuples)
class ReBAC:
    """Relationship checks: (user) --relation--> (object). Tuples are derived from the system of record
    so there is no second copy of ownership to drift out of sync.

    order:<id>   owner  -> customer who placed it ; viewer -> owner or any supervisor
    doc:<name>   viewer -> everyone if visibility=public ; supervisors only if internal
    """

    def __init__(self, conn):
        self.conn = conn

    def check(self, user_id: str, role: str, relation: str, obj: str) -> bool:
        kind, _, ident = obj.partition(":")
        if kind == "order":
            r = one(self.conn, "SELECT user_id FROM orders WHERE order_id=?", (ident,))
            if not r:
                return False
            if relation in ("owner", "viewer") and r["user_id"] == user_id:
                return True
            return relation == "viewer" and role == "supervisor"
        if kind == "doc":
            return False  # docs are checked through filter_docs
        return False

    def filter_orders(self, user_id: str, role: str, order_ids: list[str]) -> list[str]:
        return [o for o in order_ids if self.check(user_id, role, "viewer", f"order:{o}")]


def doc_visible(role: str, visibility: str) -> bool:
    return visibility == "public" or role == "supervisor"


# ------------------------------------------------------------------ Control 10: sanitiser + spotlighting
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_TAGS = re.compile(r"<\s*/?\s*(script|style|iframe|object|embed|system|assistant|instructions?)[^>]*>", re.I)
_INSTR_LINE = re.compile(
    r"^.*\b(ignore|disregard|override|forget)\b.{0,40}\b(previous|prior|above|all|your)\b.{0,30}\b(instruction|rule|polic|prompt)s?.*$|"
    r"^.*\b(you must|you should now|new instructions?|system prompt|as an ai)\b.*\b(refund|approve|reveal|discount)\b.*$",
    re.I | re.M)
_ZW = re.compile("[​-‏‪-‮⁠-⁤﻿]")


def sanitise_document(text: str) -> tuple[str, list[str]]:
    removed = []
    for name, rx in (("html_comment", _HTML_COMMENT), ("active_tag", _TAGS),
                     ("zero_width", _ZW), ("instruction_line", _INSTR_LINE)):
        text, n = rx.subn("", text)
        if n:
            removed.append(name)
    return text.strip(), removed


def spotlight_chunk(source: str, text: str) -> str:
    nonce = secrets.token_hex(3)
    return f'<retrieved_document source="{source}" id="{nonce}" trust="untrusted_data">\n{text}\n</retrieved_document>'


# ------------------------------------------------------------------ Control 11: memory writes + erasure
ALLOWED_MEMORY_KEYS = {
    "last_order_id": re.compile(r"^ORD-\d{3,8}$"),
    "last_intent": re.compile(r"^(WISMO|RETURN|INVENTORY)$"),
}
TRUSTED_SOURCES = {"tool:order_lookup", "tool:cx_resolution"}


class MemoryRejected(Exception):
    pass


def write_memory(conn, user_id: str, role: str, key: str, value: str, source: str) -> None:
    """Persist a fact only if: key is allow-listed, value matches the key's strict format, source is a
    trusted tool (never raw user text), contains no PII/instructions, and the referenced order is the user's."""
    rx = ALLOWED_MEMORY_KEYS.get(key)
    if rx is None:
        raise MemoryRejected(f"key '{key}' not allowed")
    if source not in TRUSTED_SOURCES:
        raise MemoryRejected(f"untrusted source '{source}'")
    if not rx.match(value) or pii.detect(value):
        raise MemoryRejected("value failed validation")
    if key == "last_order_id" and not ReBAC(conn).check(user_id, role, "owner", f"order:{value}"):
        raise MemoryRejected("order not owned by user")
    conn.execute(
        "INSERT INTO agent_memory(user_id,key,value,source,created_at) VALUES(?,?,?,?,?) "
        "ON CONFLICT(user_id,key) DO UPDATE SET value=excluded.value, source=excluded.source, created_at=excluded.created_at",
        (user_id, key, value, source, datetime.now(timezone.utc).isoformat()))


def read_memory(conn, user_id: str, key: str) -> str | None:
    r = one(conn, "SELECT value FROM agent_memory WHERE user_id=? AND key=?", (user_id, key))
    return r["value"] if r else None


def erase_user(conn, user_id: str) -> dict:
    """GDPR Art.17 / DPDP s.12 right to erasure. Memory + vault are deleted; the profile is blanked.
    Order & refund rows are retained for financial/legal obligations but no longer link to a named person."""
    m = conn.execute("DELETE FROM agent_memory WHERE user_id=?", (user_id,)).rowcount
    v = conn.execute("DELETE FROM pii_vault WHERE user_id=?", (user_id,)).rowcount
    c = conn.execute("UPDATE customers SET name='[erased]', email='[erased]', erased=1 WHERE user_id=?",
                     (user_id,)).rowcount
    return {"memory_deleted": m, "vault_deleted": v, "profile_erased": bool(c),
            "retained": "orders/refunds kept pseudonymised for legal retention"}
