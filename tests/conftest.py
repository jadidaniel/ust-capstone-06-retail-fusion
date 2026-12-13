import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("LLM_MODE", "offline")
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("RATE_LIMIT_RPM", "1000")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("NOW_OVERRIDE", raising=False)
    monkeypatch.delenv("OPA_URL", raising=False)
    from data.seed import seed
    seed()
    from app import llm_router
    from app.guardrails.gateway import gateway
    llm_router.breaker.reset()
    gateway.reset()
    yield


@pytest.fixture
def conn():
    from app.db import connect
    c = connect()
    yield c
    c.close()


def user(uid="CUST-1001", role="customer"):
    from app.guardrails.gateway import Principal
    return Principal(uid, role)


@pytest.fixture
def chat():
    from app.orchestrator import handle_chat

    def _chat(msg, uid="CUST-1001", role="customer"):
        return handle_chat(user(uid, role), msg)
    return _chat
