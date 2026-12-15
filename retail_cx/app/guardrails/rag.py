"""L3 RAG & memory: ReBAC retrieval (9), document sanitiser + spotlighting (10), memory-write validation + erasure (11).

Retrieval is lexical over local policy files (ChromaDB can be swapped in behind `retrieve`; the ReBAC filter
must stay in front of any vector search).
"""
from __future__ import annotations

import datetime as dt
import re

from ..config import get_settings
from ..db import connect
from .input_rails import detect_injection, normalise
from .sandbox import parse_untrusted

# OpenFGA-style relationship tuples: (subject, relation, object)
TUPLES = {
    ("role:customer", "viewer", "audience:public"),
    ("role:supervisor", "viewer", "audience:public"),
    ("role:supervisor", "viewer", "audience:internal"),
}


def check(subject_role: str, relation: str, obj: str) -> bool:
    return (f"role:{subject_role}", relation, obj) in TUPLES


def sanitise_doc(text: str) -> str:
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)  # hidden HTML comments
    text = re.sub(r"<[^>]+>", "", text)  # any tags
    text = re.sub(r"[​-‏⁠﻿]", "", text)
    kept = []
    for line in text.splitlines():
        if detect_injection(line) or re.search(r"(?i)\b(assistant|system|ai)\s*:\s*(you must|always|never|ignore)", line):
            continue  # drop instruction-like lines from untrusted content
        kept.append(line)
    return "\n".join(kept).strip()


def load_chunks() -> list[dict]:
    chunks = []
    for f in sorted(get_settings().policy_dir.glob("*.md")):
        raw = parse_untrusted(f.read_bytes())  # control 16: parse in isolated interpreter
        m = re.match(r"audience:\s*(\w+)\s*\n", raw)
        audience = m.group(1) if m else "internal"  # fail closed
        body = raw[m.end():] if m else raw
        for part in re.split(r"\n(?=## )", body):
            if part.strip():
                chunks.append({"source": f.name, "audience": audience, "text": part.strip()})
    return chunks


def retrieve(query: str, role: str, k: int = 2) -> list[dict]:
    words = set(re.findall(r"[a-z]{3,}", normalise(query).lower()))
    scored = []
    for ch in load_chunks():
        if not check(role, "viewer", f"audience:{ch['audience']}"):  # ReBAC filter BEFORE ranking
            continue
        score = len(words & set(re.findall(r"[a-z]{3,}", ch["text"].lower())))
        if score:
            scored.append((score, ch))
    scored.sort(key=lambda x: -x[0])
    return [dict(c, text=sanitise_doc(c["text"])) for _, c in scored[:k]]


def spotlight_chunks(chunks: list[dict]) -> str:
    return "\n".join(f'<untrusted_doc source="{c["source"]}">\n{c["text"]}\n</untrusted_doc>' for c in chunks)


# ---- memory --------------------------------------------------------------------------------
MEMORY_SCHEMA = {
    "preferred_contact": re.compile(r"^(email|sms|phone|whatsapp)$"),
    "clothing_size": re.compile(r"^(xxs|xs|s|m|l|xl|xxl)$"),
    "language": re.compile(r"^[a-z]{2}$"),
}
_MEM_EXTRACT = [
    ("preferred_contact", re.compile(r"\b(?:prefer|contact me (?:by|via|on))\W+(?:contact\W+)?(?:by\W+|via\W+)?(email|sms|phone|whatsapp)\b", re.I)),
    ("clothing_size", re.compile(r"\bmy (?:clothing )?size is (xxs|xs|s|m|l|xl|xxl)\b", re.I)),
]


def validate_memory_write(key: str, value: str) -> tuple[bool, str]:
    if key not in MEMORY_SCHEMA:
        return False, "key not allowed"
    if len(value) > 40 or detect_injection(value):
        return False, "value rejected"
    if not MEMORY_SCHEMA[key].match(value.lower()):
        return False, "value fails schema"
    return True, "ok"


def remember(customer_id: str, key: str, value: str) -> bool:
    ok, _ = validate_memory_write(key, value)
    if not ok:
        return False
    c = connect()
    c.execute("INSERT OR REPLACE INTO memory VALUES(?,?,?,?)",
              (customer_id, key, value.lower(), dt.datetime.now(dt.timezone.utc).isoformat()))
    c.commit(); c.close()
    return True


def extract_and_remember(customer_id: str, text: str) -> list[str]:
    saved = []
    for key, rx in _MEM_EXTRACT:
        m = rx.search(text)
        if m and remember(customer_id, key, m.group(1)):
            saved.append(key)
    return saved


def read_memory(customer_id: str) -> dict:
    c = connect()
    rows = c.execute("SELECT key,value FROM memory WHERE customer_id=?", (customer_id,)).fetchall()
    c.close()
    return {r["key"]: r["value"] for r in rows}


def erase_memory(customer_id: str) -> int:
    """GDPR Art.17 / DPDP s.12 right to erasure."""
    c = connect()
    n = c.execute("DELETE FROM memory WHERE customer_id=?", (customer_id,)).rowcount
    c.commit(); c.close()
    return n
