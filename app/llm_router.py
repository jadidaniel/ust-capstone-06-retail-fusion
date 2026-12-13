"""Claude primary -> Ollama local fallback with a real circuit breaker (control 2) and ZDR/egress checks (3, 17).

Order of resolution:  Claude (Haiku, or Sonnet when escalated)  ->  Ollama llama3.1:8b  ->  LLMUnavailable
The orchestrator turns LLMUnavailable into a deterministic template reply, so the bot never goes dark.
"""
from __future__ import annotations

import os
import threading
import time

import httpx

from .config import settings
from .guardrails.gateway import enforce_zdr, zdr_headers
from .guardrails.sandbox import check_egress


class LLMUnavailable(Exception):
    pass


class CircuitBreaker:
    """closed -> (N failures | latency spike) -> open -> (cooldown) -> half-open -> (1 success) -> closed"""

    def __init__(self, failure_threshold: int = 3, cooldown_s: float = 30.0):
        self.failure_threshold, self.cooldown_s = failure_threshold, cooldown_s
        self.failures, self.opened_at, self.lock = 0, 0.0, threading.Lock()

    @property
    def state(self) -> str:
        with self.lock:
            if self.failures < self.failure_threshold:
                return "closed"
            return "half_open" if time.time() - self.opened_at >= self.cooldown_s else "open"

    def allow(self) -> bool:
        return self.state in ("closed", "half_open")

    def record_success(self) -> None:
        with self.lock:
            self.failures = 0

    def record_failure(self) -> None:
        with self.lock:
            self.failures += 1
            if self.failures >= self.failure_threshold:
                self.opened_at = time.time()

    def trip(self) -> None:
        with self.lock:
            self.failures, self.opened_at = self.failure_threshold, time.time()

    def reset(self) -> None:
        with self.lock:
            self.failures, self.opened_at = 0, 0.0


breaker = CircuitBreaker()


def _call_claude(model: str, system_prompt: str, user_prompt: str, max_tokens: int) -> str:
    from anthropic import Anthropic  # lazy: keeps offline/test mode dependency-free

    check_egress(settings.anthropic_base_url)
    client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"], timeout=settings.claude_timeout,
                       default_headers=zdr_headers(), max_retries=0,
                       base_url=settings.anthropic_base_url)
    resp = client.messages.create(model=model, max_tokens=max_tokens, system=system_prompt,
                                  messages=[{"role": "user", "content": user_prompt}])
    return resp.content[0].text


def _call_ollama(system_prompt: str, user_prompt: str) -> str:
    enforce_zdr(settings.ollama_url)
    check_egress(settings.ollama_url)
    payload = {"model": settings.fallback_model, "stream": False,
               "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}]}
    r = httpx.post(settings.ollama_url, json=payload, timeout=settings.ollama_timeout)
    r.raise_for_status()
    return r.json()["message"]["content"]


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 1200, escalate: bool = False) -> dict:
    """Returns {"provider","model","text", ["fallback_reason"], "latency_ms"}. Raises LLMUnavailable if all tiers fail."""
    if settings.llm_mode == "offline":
        raise LLMUnavailable("LLM_MODE=offline")
    model = settings.escalation_model if escalate else settings.primary_model
    reason = "breaker_open"
    if breaker.allow() and os.environ.get("ANTHROPIC_API_KEY"):
        t0 = time.perf_counter()
        try:
            text = _call_claude(model, system_prompt, user_prompt, max_tokens)
            dt = time.perf_counter() - t0
            if dt > settings.latency_trip_seconds:  # latency spike counts against the breaker
                breaker.record_failure()
            else:
                breaker.record_success()
            return {"provider": "claude", "model": model, "text": text, "latency_ms": round(dt * 1000)}
        except Exception as exc:  # 429 / 5xx / timeout / network -> fallback
            breaker.record_failure()
            reason = f"{type(exc).__name__}: {str(exc)[:120]}"
    elif not os.environ.get("ANTHROPIC_API_KEY"):
        reason = "no_api_key"
    t0 = time.perf_counter()
    try:
        text = _call_ollama(system_prompt, user_prompt)
    except Exception as exc:
        raise LLMUnavailable(f"claude: {reason}; ollama: {type(exc).__name__}") from exc
    return {"provider": "ollama_fallback", "model": settings.fallback_model, "text": text,
            "fallback_reason": reason, "latency_ms": round((time.perf_counter() - t0) * 1000)}


def status() -> dict:
    return {"claude_configured": bool(os.environ.get("ANTHROPIC_API_KEY")), "breaker_state": breaker.state,
            "primary_model": settings.primary_model, "escalation_model": settings.escalation_model,
            "fallback_model": settings.fallback_model, "mode": settings.llm_mode,
            "zdr": settings.zdr_mode}
