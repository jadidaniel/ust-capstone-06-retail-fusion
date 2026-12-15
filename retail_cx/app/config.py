"""Runtime settings. Read from the environment on every call so tests can override."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEV_SECRET = "dev-secret-change-me"


def _f(key: str, default: str) -> str:
    return os.environ.get(key, default)


@dataclass(frozen=True)
class Settings:
    env: str
    db_path: Path
    policy_dir: Path
    audit_dir: Path
    jwt_secret: str
    oidc_issuer: str
    oidc_audience: str
    anthropic_api_key: str
    anthropic_base_url: str
    primary_model: str
    fallback_model: str
    llm_timeout: float
    llm_mode: str  # auto | off
    guardrails_mode: str  # FULL_PRODUCTION | DEV
    refund_cap: float
    rpm: int
    tpm: int
    daily_token_budget: int
    zdr_attested: bool
    egress_allowlist: tuple
    link_allowlist: tuple
    otlp_endpoint: str
    slack_webhook: str


def get_settings() -> Settings:
    return Settings(
        env=_f("APP_ENV", "dev"),
        db_path=Path(_f("DB_PATH", str(ROOT / "data" / "retail_orders.db"))),
        policy_dir=Path(_f("POLICY_DIR", str(ROOT / "data" / "policies"))),
        audit_dir=Path(_f("AUDIT_DIR", str(ROOT / "logs"))),
        jwt_secret=_f("JWT_SECRET", DEV_SECRET),
        oidc_issuer=_f("OIDC_ISSUER", "https://auth.ust-capstone.internal"),
        oidc_audience=_f("OIDC_AUDIENCE", "retail-cx"),
        anthropic_api_key=_f("ANTHROPIC_API_KEY", ""),
        anthropic_base_url=_f("ANTHROPIC_BASE_URL", ""),
        primary_model=_f("PRIMARY_MODEL", "claude-haiku-4-5"),
        fallback_model=_f("FALLBACK_MODEL", "claude-sonnet-4-5"),
        llm_timeout=float(_f("LLM_TIMEOUT", "8")),
        llm_mode=_f("LLM_MODE", "auto"),
        guardrails_mode=_f("GUARDRAILS_MODE", "FULL_PRODUCTION"),
        refund_cap=float(_f("REFUND_CAP", "50")),
        rpm=int(_f("RATE_LIMIT_RPM", "30")),
        tpm=int(_f("RATE_LIMIT_TPM", "40000")),
        daily_token_budget=int(_f("DAILY_TOKEN_BUDGET", "500000")),
        zdr_attested=_f("ZDR_ATTESTED", "false").lower() in ("1", "true", "yes"),
        egress_allowlist=tuple(
            h.strip() for h in _f("EGRESS_ALLOWLIST", "api.anthropic.com,hooks.slack.com").split(",") if h.strip()
        ),
        link_allowlist=tuple(
            h.strip() for h in _f("LINK_ALLOWLIST", "tracking.ust-retail.example,ust-retail.example").split(",") if h.strip()
        ),
        otlp_endpoint=_f("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
        slack_webhook=_f("SLACK_WEBHOOK_URL", ""),
    )


def validate_startup(s: Settings | None = None) -> list[str]:
    """Return fatal config problems (empty list == OK). Production is fail-closed."""
    s = s or get_settings()
    problems: list[str] = []
    if s.env == "production":
        if s.jwt_secret == DEV_SECRET or len(s.jwt_secret) < 32:
            problems.append("JWT_SECRET must be a strong secret (>=32 chars) in production")
        if s.guardrails_mode != "FULL_PRODUCTION":
            problems.append("GUARDRAILS_MODE must be FULL_PRODUCTION in production")
        if not s.zdr_attested and not s.anthropic_base_url:
            problems.append("Control 3: set ZDR_ATTESTED=true (org has Zero Data Retention) or ANTHROPIC_BASE_URL to a private endpoint")
    return problems
