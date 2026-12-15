import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("RATE_LIMIT_PER_MIN", "100000")
os.environ.setdefault("EMBED_PROVIDER", "hash")   # deterministic retrieval; Ollama embeddings are tested in test_rag_embeddings.py


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    """Every test gets its own copy of the DB, audit DB, users DB and log dir (live data is never touched)."""
    from app import data, orchestrator, gateway
    from app.guardrails import middleware as g
    db = tmp_path / "t.db"
    shutil.copy(ROOT / "data" / "retail_orders.db", db)
    monkeypatch.setattr(data, "DB_PATH", db)
    monkeypatch.setenv("AUDIT_DB", str(tmp_path / "audit.db"))
    monkeypatch.setenv("USERS_DB", str(tmp_path / "users.db"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(orchestrator, "LIMITER", gateway.RateLimiter(100000))
    import sqlite3
    with sqlite3.connect(db) as c:
        for t in ("hitl_queue", "refunds", "memory"):
            c.execute(f"DROP TABLE IF EXISTS {t}")
    g.AUDIT_LOG.clear()
    yield
