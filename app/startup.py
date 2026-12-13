"""Fail-closed startup checks (MCP pins, ZDR endpoint, secrets, DB)."""
import os

from .config import settings
from .guardrails.gateway import enforce_zdr
from .guardrails.tool_policy import verify_mcp_pins


def run_startup_checks() -> list[str]:
    problems = [f"mcp:{p}" for p in verify_mcp_pins()]
    try:
        enforce_zdr(settings.ollama_url)
    except PermissionError as exc:
        problems.append(str(exc))
    if settings.is_prod:
        for k in ("OIDC_HS256_SECRET", "OBO_SECRET"):
            v = os.environ.get(k, "")
            if len(v) < 32 or "dev-only" in v or "REPLACE" in v:
                problems.append(f"weak_or_missing_secret:{k}")
        if settings.guardrails_mode != "FULL_PRODUCTION":
            problems.append("guardrails_mode_not_full")
    if not os.path.exists(settings.db_path):
        from data.seed import seed  # demo dataset; replace with a real PostgreSQL DSN in production
        seed()
    return problems
