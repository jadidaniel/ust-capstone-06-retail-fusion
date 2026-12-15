import os
import tempfile
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="retailcx_"))
os.environ.update({
    "APP_ENV": "test", "DB_PATH": str(_tmp / "t.db"), "AUDIT_DIR": str(_tmp / "logs"),
    "JWT_SECRET": "test-secret-test-secret-test-secret-12345", "LLM_MODE": "off", "ANTHROPIC_API_KEY": "",
    "RATE_LIMIT_RPM": "1000", "GUARDRAILS_MODE": "FULL_PRODUCTION",
})

import pytest
from fastapi.testclient import TestClient

from app import db
from app.guardrails import gateway


@pytest.fixture(autouse=True)
def fresh_state():
    db.init_db(force=True)
    gateway.limiter.reset()
    gateway.breaker.reset()
    yield


@pytest.fixture
def alice():
    return gateway.Principal("C-1001", "customer", "Alice")


@pytest.fixture
def bob():
    return gateway.Principal("C-1002", "customer", "Bob")


@pytest.fixture
def sup():
    return gateway.Principal("S-9001", "supervisor", "Sam")


@pytest.fixture
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c


def auth(user_id="C-1001", role="customer"):
    return {"Authorization": "Bearer " + gateway.issue_token(user_id, role)}
