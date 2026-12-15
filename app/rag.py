"""L3: permission-aware policy retrieval (ChromaDB) with document sanitising + spotlighting.

Embeddings come from a LOCAL Ollama embedding model (semantic search; the text never leaves the host, so the
ZDR rule holds). If Ollama or the model is unavailable, retrieval falls back to hashed word vectors, so replies
never fail because of retrieval. Switches: EMBED_PROVIDER=ollama|hash, OLLAMA_EMBED_MODEL, OLLAMA_EMBED_TIMEOUT_S.
"""
import math
import os
import re
import time
import uuid
import zlib
from pathlib import Path

import httpx

from app import gateway, policy
from app.guardrails import middleware as g

POLICY_DIR = policy.ROOT / "data" / "policies"
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_HIDDEN = re.compile(r"[​-‏⁠﻿]")
_DIM = 256
RETRY_OLLAMA_AFTER_S = 60      # a hash-mode index retries Ollama at most this often


def embed_provider() -> str:
    return os.getenv("EMBED_PROVIDER", "ollama").strip().lower()


def embed_model() -> str:
    return os.getenv("OLLAMA_EMBED_MODEL", "nomic-embed-text")


def _ollama_embed_url() -> str:
    base = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    return base.split("/api")[0] + "/api/embed"


def ollama_embed(texts: list[str], kind: str = "document") -> list[list[float]]:
    """Embeds texts with the local Ollama model. Raises on any failure (callers fall back to hashing)."""
    model = embed_model()
    if "nomic" in model:                  # nomic-embed-text expects task prefixes
        texts = [f"search_{kind}: {t}" for t in texts]
    from app.llm_router import cap_timeout
    url = _ollama_embed_url()
    gateway.assert_egress_allowed(url)
    r = httpx.post(url, json={"model": model, "input": texts, "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "30m")},
                   timeout=cap_timeout(float(os.getenv("OLLAMA_EMBED_TIMEOUT_S", "20")), "embedding"))
    r.raise_for_status()
    vecs = r.json().get("embeddings") or []
    if len(vecs) != len(texts) or not all(vecs):
        raise ValueError("Ollama returned no embeddings")
    return vecs


def _cos(a: list[float], b: list[float]) -> float:
    na, nb = math.sqrt(sum(x * x for x in a)) or 1.0, math.sqrt(sum(x * x for x in b)) or 1.0
    return sum(x * y for x, y in zip(a, b)) / (na * nb)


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
    """Fallback embedding: hashed bag of words (matches words, not meaning)."""
    v = [0.0] * _DIM
    for w in re.findall(r"[a-z0-9$<>=]+", text.lower()):
        v[zlib.crc32(w.encode()) % _DIM] += 1.0      # stable across runs (built-in hash() is randomised per process)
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
        self.built_at = time.time()
        self.embedder, vectors = "hash", None
        if embed_provider() == "ollama" and self.chunks:
            try:
                vectors = ollama_embed([c["text"] for c in self.chunks], "document")
                self.embedder = f"ollama:{embed_model()}"
            except Exception:
                vectors = None
        self.vectors = vectors or [_embed(c["text"]) for c in self.chunks]
        self.collection = None
        try:
            import chromadb
            client = chromadb.EphemeralClient()
            self.collection = client.create_collection(f"policies_{uuid.uuid4().hex[:12]}", embedding_function=None,
                                                       metadata={"hnsw:space": "cosine"})
            self.collection.add(ids=[c["id"] for c in self.chunks], documents=[c["text"] for c in self.chunks],
                                embeddings=self.vectors,
                                metadatas=[{"audience": c["audience"], "source": c["source"]} for c in self.chunks])
        except Exception:
            self.collection = None
        self.last_query_embedder = self.embedder

    def _query_vector(self, query: str) -> tuple[list[float], bool]:
        """(vector, matches_index). Ollama failing at query time -> hashed vector, searched without ChromaDB."""
        if self.embedder.startswith("ollama:"):
            try:
                return ollama_embed([query], "query")[0], True
            except Exception:
                return _embed(query), False
        return _embed(query), True

    def retrieve(self, query: str, user_id: str, k: int = 2) -> list[dict]:
        """ReBAC filter: only chunks whose audience the caller's role may read."""
        allowed = [a for a in ("all", "internal") if policy.evaluate("read_policy_doc", user_id, audience=a)["allow"]]
        qv, same_space = self._query_vector(query)
        self.last_query_embedder = self.embedder if same_space else "hash (query-time fallback)"
        if self.collection is not None and same_space:
            res = self.collection.query(query_embeddings=[qv], n_results=min(k, len(self.chunks)),
                                        where={"audience": {"$in": allowed}})
            return [{"id": i, "text": d, "source": m["source"]}
                    for i, d, m in zip(res["ids"][0], res["documents"][0], res["metadatas"][0])]
        docs = self.vectors if same_space else [_embed(c["text"]) for c in self.chunks]
        scored = sorted(((_cos(qv, v), c) for v, c in zip(docs, self.chunks) if c["audience"] in allowed),
                        key=lambda x: -x[0])
        return [{"id": c["id"], "text": c["text"], "source": c["source"]} for _, c in scored[:k]]


_index: PolicyIndex | None = None


def get_index() -> PolicyIndex:
    """Cached index; a hash-mode index is rebuilt (at most once a minute) once Ollama embeddings become available."""
    global _index
    if _index is None or (_index.embedder == "hash" and embed_provider() == "ollama"
                          and time.time() - _index.built_at > RETRY_OLLAMA_AFTER_S):
        _index = PolicyIndex()
    return _index


def policy_context(query: str, user_id: str) -> str:
    """Retrieved policy text, sanitised and wrapped as untrusted data for the LLM prompt."""
    return "\n".join(g.spotlight(c["text"], tag="untrusted_document") for c in get_index().retrieve(query, user_id))
