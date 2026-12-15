"""Per-request deadline: every model call in one chat shares one budget, so replies finish before nginx gives up."""
import re
import time
from pathlib import Path

import httpx
import pytest

from app import llm_router, orchestrator

ROOT = Path(__file__).resolve().parent.parent


def test_cap_timeout_without_deadline_is_unchanged():
    assert llm_router.time_left() is None and llm_router.cap_timeout(110) == 110


def test_cap_timeout_shrinks_to_time_left():
    with llm_router.request_deadline(10):
        assert 9 < llm_router.cap_timeout(110) <= 10
        assert llm_router.cap_timeout(5) == 5
    assert llm_router.time_left() is None                       # reset after the request


def test_spent_budget_skips_the_call():
    with llm_router.request_deadline(1):                        # below MIN_STEP_S
        with pytest.raises(llm_router.DeadlineExceeded):
            llm_router.call_llm("s", "u")


def test_deadline_reaches_every_node_and_reply_degrades_safely(monkeypatch):
    """Budget already spent -> no model call is made anywhere in the LangGraph pipeline; the template answers."""
    monkeypatch.setenv("REQUEST_DEADLINE_S", "1")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("EMBED_PROVIDER", "ollama")
    calls = []
    monkeypatch.setattr(llm_router.httpx, "post", lambda *a, **k: calls.append(a) or pytest.fail("model called"))
    t = time.monotonic()
    out = orchestrator.handle("U-105", "where is ORD-1030?", use_llm=True)
    assert time.monotonic() - t < 5 and not calls
    assert "ORD-1030" in out["reply"]                           # deterministic template reply


def test_refund_goes_to_human_when_the_safety_check_had_no_time(monkeypatch):
    monkeypatch.setenv("REQUEST_DEADLINE_S", "1")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    out = orchestrator.handle("U-105", "refund ORD-1030", use_llm=True)
    assert out["decision"]["decision"] == "pending_supervisor_hitl"   # judge unavailable -> no auto refund


def test_slow_model_is_cut_at_the_deadline(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    seen = []

    def slow(url, json=None, timeout=None, **_):
        seen.append(timeout)
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(llm_router.httpx, "post", slow)
    with llm_router.request_deadline(8):
        with pytest.raises(RuntimeError):
            llm_router.call_llm("s", "u", fallback_timeout=110)
    assert seen and seen[0] <= 8                                 # Ollama was given the remaining budget, not 110 s


def test_shortened_claude_timeout_does_not_trip_the_breaker(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    monkeypatch.setenv("ZDR_REQUIRED", "false")
    monkeypatch.setenv("CLAUDE_TIMEOUT_S", "20")
    failures = []
    monkeypatch.setattr(llm_router.BREAKER, "failure", lambda: failures.append(1))
    monkeypatch.setattr(llm_router.BREAKER, "allow", lambda: True)
    import anthropic

    class Boom:
        def __init__(self, **kw):
            self.messages = self

        def create(self, **kw):
            raise TimeoutError("cut by deadline")

    monkeypatch.setattr(anthropic, "Anthropic", Boom)
    monkeypatch.setattr(llm_router.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("x")))
    with llm_router.request_deadline(5):
        with pytest.raises(RuntimeError):
            llm_router.call_llm("s", "u")
    assert not failures


def test_docker_deadline_stays_below_nginx_timeout():
    compose = (ROOT / "docker-compose.prod.yml").read_text(encoding="utf8")
    nginx = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf8")
    deadline = float(re.search(r'REQUEST_DEADLINE_S:\s*"?(\d+)', compose).group(1))
    read_timeout = float(re.search(r"proxy_read_timeout\s+(\d+)s", nginx).group(1))
    assert 0 < deadline <= read_timeout - 20, (deadline, read_timeout)
