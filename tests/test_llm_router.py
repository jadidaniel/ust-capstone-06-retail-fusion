"""Claude is ALWAYS tried first; Ollama only runs when Claude fails (or the breaker is open / budget exhausted)."""
import types

import pytest

from app import gateway, llm_router as r


class _Resp:
    content = [types.SimpleNamespace(type="text", text='{"message": "Hello from Claude, your order is fine."}')]
    usage = types.SimpleNamespace(input_tokens=10, output_tokens=5)


def _patch(monkeypatch, claude_ok: bool):
    calls = {"claude": 0, "ollama": 0}

    class FakeAnthropic:
        def __init__(self, **kw):
            self.messages = self

        def create(self, **kw):
            calls["claude"] += 1
            if not claude_ok:
                raise RuntimeError("502 gateway down")
            return _Resp()

    def fake_post(url, json=None, timeout=None):
        calls["ollama"] += 1
        return types.SimpleNamespace(raise_for_status=lambda: None,
                                     json=lambda: {"message": {"content": '{"message": "Hello from Ollama fallback."}'}})

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-value")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://localhost:4000")
    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", FakeAnthropic)
    monkeypatch.setattr(r.httpx, "post", fake_post)
    monkeypatch.setattr(r, "BREAKER", gateway.CircuitBreaker(3, 30))
    monkeypatch.setattr(r, "BUDGET", gateway.Budget())
    return calls


def test_claude_first_and_ollama_untouched_when_claude_works(monkeypatch):
    calls = _patch(monkeypatch, True)
    out = r.call_llm("sys", "hi")
    assert out["provider"] == "claude" and calls == {"claude": 1, "ollama": 0}


def test_fallback_only_when_claude_fails(monkeypatch):
    calls = _patch(monkeypatch, False)
    out = r.call_llm("sys", "hi")
    assert out["provider"] == "ollama_fallback" and calls == {"claude": 1, "ollama": 1}
    assert "502" in out["fallback_reason"]


def test_every_request_tries_claude_first_until_breaker_opens(monkeypatch):
    calls = _patch(monkeypatch, False)
    for _ in range(3):
        r.call_llm("sys", "hi")
    assert calls["claude"] == 3 and calls["ollama"] == 3        # each of the first 3 requests hit Claude first
    r.call_llm("sys", "hi")
    assert calls["claude"] == 3 and calls["ollama"] == 4        # breaker open: skip the failing primary
    assert r.BREAKER.state == "open"


def test_both_fail_raises_for_template_fallback(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(r.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("down")))
    with pytest.raises(RuntimeError):
        r.call_llm("s", "u")   # caller (CXResolutionAgent.phrase) then uses the deterministic template
