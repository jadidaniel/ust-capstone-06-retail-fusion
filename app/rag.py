"""Policy RAG: lexical TF-IDF retriever over data/policies/*.md with ReBAC visibility filtering (9),
document sanitising (10) and spotlighting. (Swap `PolicyIndex` for ChromaDB embeddings in production;
the filter -> sanitise -> spotlight pipeline stays identical.)"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path

from .config import settings
from .guardrails.rag_memory import doc_visible, sanitise_document, spotlight_chunk

_TOKEN = re.compile(r"[a-z0-9$]+")


@dataclass
class Chunk:
    doc: str
    heading: str
    text: str
    visibility: str
    cite: str


def _tok(s: str) -> list[str]:
    return _TOKEN.findall(s.lower())


def _parse(path: Path) -> list[Chunk]:
    raw = path.read_text(encoding="utf-8")
    meta, body = {}, raw
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", raw, re.S)
    if m:
        for line in m.group(1).splitlines():
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip()
        body = m.group(2)
    doc = path.stem
    chunks = []
    for part in re.split(r"(?m)^# ", body):
        if not part.strip():
            continue
        head, _, text = part.partition("\n")
        chunks.append(Chunk(doc, head.strip(), text.strip(), meta.get("visibility", "internal"), doc))
    return chunks


class PolicyIndex:
    def __init__(self, policy_dir: str | None = None):
        d = Path(policy_dir or settings.policy_dir)
        self.chunks = [c for p in sorted(d.glob("*.md")) for c in _parse(p)]
        n = len(self.chunks)
        df: dict[str, int] = {}
        for c in self.chunks:
            for t in set(_tok(c.heading + " " + c.text)):
                df[t] = df.get(t, 0) + 1
        self.idf = {t: math.log((1 + n) / (1 + v)) + 1 for t, v in df.items()}

    def search(self, query: str, role: str = "customer", k: int = 2) -> list[dict]:
        q = set(_tok(query))
        scored = []
        for c in self.chunks:
            if not doc_visible(role, c.visibility):  # permission-aware: filter BEFORE ranking
                continue
            toks = _tok(c.heading + " " + c.text)
            s = sum(self.idf.get(t, 0) for t in q if t in toks) / (1 + math.log(1 + len(toks)))
            if s > 0:
                scored.append((s, c))
        scored.sort(key=lambda x: -x[0])
        out = []
        for s, c in scored[:k]:
            clean, removed = sanitise_document(c.text)
            out.append({"cite": c.cite, "heading": c.heading, "text": clean, "sanitised": removed,
                        "spotlighted": spotlight_chunk(f"{c.doc}#{c.heading}", clean), "score": round(s, 3)})
        return out


_index: PolicyIndex | None = None


def get_index() -> PolicyIndex:
    global _index
    if _index is None:
        _index = PolicyIndex()
    return _index
