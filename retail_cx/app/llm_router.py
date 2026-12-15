"""LLM router: Claude Haiku primary -> Claude Sonnet fallback -> deterministic local fallback.

Honors circuit breaker (2), egress allowlist (17), ZDR gate (3). Key is read server-side only.
"""
from __future__ import annotations

import time

from .config import get_settings
from .guardrails.gateway import breaker
from .guardrails.sandbox import check_egress


def _local(reason: str) -> dict:
    return {"provider": "local-fallback", "model": "deterministic-template", "text": None, "reason": reason}


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 1200) -> dict:
    s = get_settings()
    if s.llm_mode == "off" or not s.anthropic_api_key:
        return _local("llm disabled / no key")
    if not breaker.allow():
        return _local("circuit open")
    try:
        check_egress(s.anthropic_base_url or "https://api.anthropic.com")
        from anthropic import Anthropic  # lazy: app runs without the SDK in fallback mode
    except Exception as exc:
        return _local(f"egress/sdk: {exc}")

    kwargs = {"api_key": s.anthropic_api_key, "timeout": s.llm_timeout, "max_retries": 0}
    if s.anthropic_base_url:
        kwargs["base_url"] = s.anthropic_base_url
    client = Anthropic(**kwargs)
    last = ""
    for model in (s.primary_model, s.fallback_model):
        t0 = time.perf_counter()
        try:
            resp = client.messages.create(
                model=model, max_tokens=max_tokens, system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            breaker.record(True)
            return {"provider": "claude", "model": model, "text": resp.content[0].text,
                    "latency_ms": round((time.perf_counter() - t0) * 1000)}
        except Exception as exc:  # noqa: BLE001
            breaker.record(False)
            last = type(exc).__name__
            if not breaker.allow():
                break
    return _local(f"claude failed: {last}")
