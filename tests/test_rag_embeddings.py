"""Policy RAG with local Ollama embeddings (semantic) and the hashed-word fallback."""
import httpx
import pytest

from app import rag

# A tiny fake "semantic" space: each chunk/query maps to a concept, so synonyms land together.
CONCEPTS = {
    "return": ("return window", "send it back", "send back", "bring it back", "30 days"),
    "refund": ("refund limits", "money back", "reimburse", "$50"),
    "delay": ("delayed", "late", "running late", "where is my parcel"),
    "stock": ("out-of-stock", "substitut", "sold out"),
    "manager": ("playbook", "escalat", "supervisor"),
}


def _concept_vector(text: str) -> list[float]:
    t = text.lower()
    return [1.0 if any(w in t for w in words) else 0.0 for words in CONCEPTS.values()] + [0.01]


class FakeOllama:
    """Stands in for POST /api/embed. `fail` makes it raise like a down server."""

    def __init__(self):
        self.calls, self.fail = [], False

    def __call__(self, url, json=None, timeout=None, **_):
        self.calls.append({"url": url, **(json or {})})
        if self.fail:
            raise httpx.ConnectError("ollama down")
        return httpx.Response(200, json={"embeddings": [_concept_vector(t) for t in json["input"]]},
                              request=httpx.Request("POST", url))


@pytest.fixture
def fake_ollama(monkeypatch):
    fake = FakeOllama()
    monkeypatch.setenv("EMBED_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_EMBED_MODEL", "nomic-embed-text")
    monkeypatch.setattr(rag.httpx, "post", fake)
    return fake


def test_index_uses_ollama_embeddings_and_finds_synonyms(fake_ollama):
    idx = rag.PolicyIndex()
    assert idx.embedder == "ollama:nomic-embed-text"
    hits = idx.retrieve("Can I send it back?", "U-105", k=2)
    assert any(h["text"].startswith("## Eligibility") for h in hits)   # shares no words with the section
    assert idx.last_query_embedder == "ollama:nomic-embed-text"


def test_ollama_request_shape(fake_ollama):
    rag.PolicyIndex().retrieve("money back", "U-105")
    doc_call, query_call = fake_ollama.calls[0], fake_ollama.calls[-1]
    assert doc_call["url"].endswith("/api/embed") and doc_call["model"] == "nomic-embed-text"
    assert all(t.startswith("search_document: ") for t in doc_call["input"])
    assert query_call["input"] == ["search_query: money back"]


def test_docker_base_url_maps_to_embed_endpoint(monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama:11434/api/chat")
    assert rag._ollama_embed_url() == "http://ollama:11434/api/embed"


def test_rebac_still_filters_with_ollama_embeddings(fake_ollama):
    idx = rag.PolicyIndex()
    cust = {c["source"] for c in idx.retrieve("supervisor escalation playbook", "U-105", k=5)}
    mgr = {c["source"] for c in idx.retrieve("supervisor escalation playbook", "U-101", k=5)}
    assert "internal_manager_playbook.md" not in cust and "internal_manager_playbook.md" in mgr


def test_falls_back_to_hash_when_ollama_is_down_at_build(fake_ollama):
    fake_ollama.fail = True
    idx = rag.PolicyIndex()
    assert idx.embedder == "hash"
    assert idx.retrieve("return window", "U-105")               # retrieval still works


def test_falls_back_per_query_when_ollama_drops_later(fake_ollama):
    idx = rag.PolicyIndex()
    fake_ollama.fail = True
    hits = idx.retrieve("return window 30 days", "U-105", k=1)
    assert hits and "Return window" in hits[0]["text"]
    assert idx.last_query_embedder == "hash (query-time fallback)"
    assert {c["source"] for c in idx.retrieve("playbook escalation", "U-105", k=5)} == {"return_policy.md"}


def test_hash_provider_never_calls_ollama(monkeypatch):
    monkeypatch.setenv("EMBED_PROVIDER", "hash")
    monkeypatch.setattr(rag.httpx, "post", lambda *a, **k: pytest.fail("Ollama must not be called"))
    assert rag.PolicyIndex().embedder == "hash"


def test_egress_allowlist_is_enforced(fake_ollama, monkeypatch):
    monkeypatch.setattr(rag, "_ollama_embed_url", lambda: "http://evil.example.com:11434/api/embed")
    assert rag.PolicyIndex().embedder == "hash" and not fake_ollama.calls


def test_hash_index_retries_ollama_after_a_minute(fake_ollama, monkeypatch):
    fake_ollama.fail = True
    monkeypatch.setattr(rag, "_index", rag.PolicyIndex())
    assert rag.get_index().embedder == "hash"                    # within the minute: no rebuild
    fake_ollama.fail = False
    rag._index.built_at -= rag.RETRY_OLLAMA_AFTER_S + 1
    assert rag.get_index().embedder == "ollama:nomic-embed-text"


def _live_model_available() -> bool:
    try:
        rag.ollama_embed(["ping"], "query")
        return True
    except Exception:
        return False


LIVE_CASES = [("Can I send it back?", "## Eligibility"),
              ("How much money can I get back without approval?", "## Refund limits"),
              ("My parcel is running late", "## Delayed orders"),
              ("The thing I want is sold out", "## Out-of-stock"),
              ("return window", "## Eligibility"),
              ("Can I return my kettle after three weeks?", "## Eligibility"),
              ("Is the item available in another warehouse?", "## Out-of-stock"),
              ("Who approves a big refund?", "## Refund limits"),
              ("Can you change the price for me?", "## Prohibited"),
              ("I want a goodwill credit because it is late", "## Delayed orders")]


def _top2_hits(idx) -> int:
    """How often the right section is among the 2 chunks the app puts in the prompt."""
    return sum(any(h["text"].startswith(want) for h in idx.retrieve(q, "U-105", k=2)) for q, want in LIVE_CASES)


@pytest.mark.skipif(not _live_model_available(), reason="local Ollama embedding model not installed")
def test_live_semantic_retrieval(monkeypatch):
    monkeypatch.setenv("EMBED_PROVIDER", "ollama")
    sem = rag.PolicyIndex()
    assert sem.embedder.startswith("ollama:")
    monkeypatch.setenv("EMBED_PROVIDER", "hash")
    sem_hits, hash_hits = _top2_hits(sem), _top2_hits(rag.PolicyIndex())
    assert sem_hits >= 8 and sem_hits > hash_hits, (sem_hits, hash_hits)   # measured 2026-12-15: 9/10 vs 6/10


def test_startup_prewarm_loads_chat_model_before_the_index(monkeypatch):
    from app import api, llm_router
    order = []
    monkeypatch.setattr(llm_router, "prewarm_ollama", lambda: order.append("chat") or True)
    monkeypatch.setattr(rag, "get_index", lambda: order.append("index"))
    api._prewarm()
    assert order == ["chat", "index"]
