"""L3: permission-aware policy retrieval (ChromaDB) with document sanitising + spotlighting."""
import math
import re
import uuid
from pathlib import Path

from app import policy
from app.guardrails import middleware as g

POLICY_DIR = policy.ROOT / "data" / "policies"
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_HIDDEN = re.compile(r"[​-‏⁠﻿]")
_DIM = 256


def sanitise(text: str) -> tuple[str, list[str]]:
    """Strip hidden instructions/HTML comments/zero-width chars and drop lines that look like injections."""
    issues = []
    if _HTML_COMMENT.search(text):
        issues.append("html_comment_removed")
    text = _HIDDEN.sub("", _HTML_COMMENT.sub("", text))
    kept = []
    for line in text.splitlines():
        if g.detect_injection(line)["blocked"]:
            issues.append("injection_line_removed")
            continue
        kept.append(line)
    return "\n".join(kept), issues


def doc_audience(path: Path) -> str:
    text = path.read_text(encoding="utf8")
    return "internal" if re.search(r"audience:\s*internal", text, re.I) or path.name.startswith("internal_") else "all"


def chunk_file(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf8")
    audience = doc_audience(path)
    parts = re.split(r"(?m)^(?=#{1,3} )", text)
    return [{"id": f"{path.stem}:{i}", "text": p.strip(), "audience": audience, "source": path.name}
            for i, p in enumerate(parts) if p.strip()]


def _embed(text: str) -> list[float]:
    v = [0.0] * _DIM
    for w in re.findall(r"[a-z0-9$<>=]+", text.lower()):
        v[hash(w) % _DIM] += 1.0
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


class PolicyIndex:
    def __init__(self, directory: Path = POLICY_DIR):
        self.chunks = []
        for f in sorted(directory.glob("*.md")):
            for c in chunk_file(f):
                c["text"], c["issues"] = sanitise(c["text"])
                if c["text"].strip():
                    self.chunks.append(c)
        self.collection = None
        try:
            import chromadb
            client = chromadb.EphemeralClient()
            self.collection = client.create_collection(f"policies_{uuid.uuid4().hex[:12]}", embedding_function=None)
            self.collection.add(ids=[c["id"] for c in self.chunks], documents=[c["text"] for c in self.chunks],
                                embeddings=[_embed(c["text"]) for c in self.chunks],
                                metadatas=[{"audience": c["audience"], "source": c["source"]} for c in self.chunks])
        except Exception:
            self.collection = None

    def retrieve(self, query: str, user_id: str, k: int = 2) -> list[dict]:
        """ReBAC filter: only chunks whose audience the caller's role may read."""
        allowed = [a for a in ("all", "internal") if policy.evaluate("read_policy_doc", user_id, audience=a)["allow"]]
        if self.collection is not None:
            res = self.collection.query(query_embeddings=[_embed(query)], n_results=min(k, len(self.chunks)),
                                        where={"audience": {"$in": allowed}})
            return [{"id": i, "text": d, "source": m["source"]}
                    for i, d, m in zip(res["ids"][0], res["documents"][0], res["metadatas"][0])]
        qv = _embed(query)
        scored = sorted(((sum(a * b for a, b in zip(qv, _embed(c["text"]))), c) for c in self.chunks
                         if c["audience"] in allowed), key=lambda x: -x[0])
        return [{"id": c["id"], "text": c["text"], "source": c["source"]} for _, c in scored[:k]]


_index: PolicyIndex | None = None


def get_index() -> PolicyIndex:
    global _index
    if _index is None:
        _index = PolicyIndex()
    return _index


def policy_context(query: str, user_id: str) -> str:
    """Retrieved policy text, sanitised and wrapped as untrusted data for the LLM prompt."""
    return "\n".join(g.spotlight(c["text"], tag="untrusted_document") for c in get_index().retrieve(query, user_id))
