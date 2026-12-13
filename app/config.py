"""Runtime settings, read lazily from the environment so tests can monkeypatch."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def env_float(key: str, default: float) -> float:
    try:
        return float(os.environ.get(key, default))
    except ValueError:
        return default


def env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, default))
    except ValueError:
        return default


class Settings:
    # ---- environment -------------------------------------------------
    @property
    def env(self) -> str:  # dev | prod
        return env("APP_ENV", "dev")

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"

    @property
    def guardrails_mode(self) -> str:
        return env("GUARDRAILS_MODE", "FULL_PRODUCTION")

    # ---- storage -----------------------------------------------------
    @property
    def db_path(self) -> str:
        return env("DB_PATH", str(ROOT / "data" / "retail_orders.db"))

    @property
    def policy_dir(self) -> str:
        return env("POLICY_DIR", str(ROOT / "data" / "policies"))

    @property
    def audit_log(self) -> str:
        return env("AUDIT_LOG", str(ROOT / "logs" / "audit.jsonl"))

    # ---- identity ----------------------------------------------------
    @property
    def oidc_issuer(self) -> str:
        return env("OIDC_ISSUER", "https://auth.ust-capstone.internal")

    @property
    def oidc_audience(self) -> str:
        return env("OIDC_AUDIENCE", "retail-cx-orchestrator")

    @property
    def oidc_secret(self) -> str:
        return env("OIDC_HS256_SECRET", "dev-only-oidc-secret-change-me")

    @property
    def obo_secret(self) -> str:
        return env("OBO_SECRET", "dev-only-obo-secret-change-me")

    # ---- LLM ---------------------------------------------------------
    @property
    def llm_mode(self) -> str:  # auto | offline
        return env("LLM_MODE", "auto")

    @property
    def anthropic_base_url(self) -> str:
        # SDK appends /v1/messages. Org policy: use the internal LLM proxy, never api.anthropic.com directly.
        return env("LLM_PROXY_BASE_URL","https://llmproxy.ustrnd.com")

    @property
    def primary_model(self) -> str:
        return env("PRIMARY_MODEL", "claude-sonnet-5-gama")

    @property
    def escalation_model(self) -> str:
        return env("ESCALATION_MODEL", "claude-sonnet-5-gama")

    @property
    def fallback_model(self) -> str:
        return env("FALLBACK_MODEL", "llama3.1:8b")

    @property
    def ollama_url(self) -> str:
        return env("OLLAMA_BASE_URL", "http://localhost:11434/api/chat")

    @property
    def claude_timeout(self) -> float:
        return env_float("CLAUDE_TIMEOUT", 20.0)

    @property
    def ollama_timeout(self) -> float:
        return env_float("OLLAMA_TIMEOUT", 30.0)

    @property
    def latency_trip_seconds(self) -> float:
        return env_float("LLM_LATENCY_TRIP_S", 10.0)

    # ---- policy ------------------------------------------------------
    @property
    def refund_auto_cap(self) -> float:
        return env_float("REFUND_AUTO_CAP", 50.0)

    @property
    def refund_hard_ceiling(self) -> float:
        return env_float("REFUND_HARD_CEILING", 1000.0)

    @property
    def opa_url(self) -> str:
        return env("OPA_URL", "")

    # ---- gateway -----------------------------------------------------
    @property
    def rpm_limit(self) -> int:
        return env_int("RATE_LIMIT_RPM", 30)

    @property
    def daily_token_budget(self) -> int:
        return env_int("DAILY_TOKEN_BUDGET", 200_000)

    @property
    def zdr_mode(self) -> bool:
        return env("ZDR_MODE", "true").lower() == "true"

    @property
    def egress_allowlist(self) -> set[str]:
        raw = env("EGRESS_ALLOWLIST", "llmproxy.ustrnd.com,localhost,127.0.0.1,ollama,hooks.slack.com")
        return {h.strip().lower() for h in raw.split(",") if h.strip()}

    @property
    def slack_webhook(self) -> str:
        return env("SLACK_WEBHOOK_URL", "")


settings = Settings()
