"""LLM router: Claude (via company gateway) primary, local Ollama llama3.1:8b fallback."""
import contextvars
import os
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
from dotenv import load_dotenv

from app import gateway

_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent / ".env", Path.cwd() / ".env",
           Path.home() / "Desktop" / "UST-AgenticAI" / "UST1" / ".env"):
    if _p.exists():
        load_dotenv(_p, override=True)  # project .env wins over shell vars

FALLBACK_MODEL = os.getenv("RETAIL_FALLBACK_MODEL", "llama3.1:8b")
BREAKER = gateway.CircuitBreaker(threshold=int(os.getenv("BREAKER_THRESHOLD", "3")),
                                 reset_s=float(os.getenv("BREAKER_RESET_S", "30")))
BUDGET = gateway.Budget(max_calls=int(os.getenv("DAILY_CALL_BUDGET", "200")),
                        max_tokens=int(os.getenv("DAILY_TOKEN_BUDGET", "200000")))


def _ollama_chat_url() -> str:
    base = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    return base if base.endswith("/api/chat") else base.split("/api")[0] + "/api/chat"


SIMPLE_DECISIONS = {"status_info", "already_refunded", "already_pending", "not_eligible"}


def prewarm_ollama() -> bool:
    """Loads the fallback model into memory (empty chat) so the first fallback reply is not a cold start."""
    try:
        gateway.assert_egress_allowed(_ollama_chat_url())
        r = httpx.post(_ollama_chat_url(), json={"model": FALLBACK_MODEL, "messages": [], "stream": False,
                                                 "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "30m")},
                       timeout=float(os.getenv("OLLAMA_PREWARM_TIMEOUT_S", "600")))
        return r.status_code < 300
    except Exception:
        return False


def model_for(decision: str) -> str | None:
    """Cheaper/faster tier (Haiku-class) for routine status replies when ANTHROPIC_FAST_MODEL is set."""
    fast = os.getenv("ANTHROPIC_FAST_MODEL")
    return fast if fast and decision in SIMPLE_DECISIONS else None


def zdr_blocked() -> bool:
    """Control 3: with ZDR_REQUIRED=true, nothing goes to the external provider until the gateway owner has confirmed
    zero data retention (ZDR_CONFIRMED=true). Until then every call is served by the local Ollama model."""
    return (os.getenv("ZDR_REQUIRED", "false").lower() == "true"
            and os.getenv("ZDR_CONFIRMED", "false").lower() != "true")


def _redact_for_provider(text: str) -> str:
    """Last line of defence before data leaves the network: mask any PII/secret still in the prompt."""
    from app.guardrails import middleware as g
    return g.redact_pii(text)[0]


# ---- per-request deadline: every model call in one chat request shares one time budget ----
_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar("request_deadline", default=None)
MIN_STEP_S = 2.0           # less than this left: skip the call instead of starting one that cannot finish


class DeadlineExceeded(RuntimeError):
    """Raised instead of starting a model call when the request's time budget is spent (callers degrade safely)."""


@contextmanager
def request_deadline(seconds: float | None):
    """REQUEST_DEADLINE_S budget for one request; keep it below the reverse proxy's read timeout."""
    token = _DEADLINE.set(time.monotonic() + seconds if seconds and seconds > 0 else None)
    try:
        yield
    finally:
        _DEADLINE.reset(token)


def time_left() -> float | None:
    d = _DEADLINE.get()
    return None if d is None else d - time.monotonic()


def cap_timeout(seconds: float, step: str = "model call") -> float:
    """min(configured timeout, time left); raises DeadlineExceeded when the budget is (nearly) gone."""
    left = time_left()
    if left is None:
        return seconds
    if left < MIN_STEP_S:
        raise DeadlineExceeded(f"request deadline reached before {step}")
    return min(seconds, left)


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 600,
             allow_claude: bool = True, timeout: float | None = None, user: str = "anonymous",
             model: str | None = None, fallback_timeout: float | None = None) -> dict:
    """Returns {provider, model, text, fallback_reason?}. Raises RuntimeError if both fail
    (DeadlineExceeded, a RuntimeError, when the request's time budget is spent)."""
    cap_timeout(MIN_STEP_S, "the LLM call")
    reason = "claude disabled"
    key = os.getenv("ANTHROPIC_API_KEY")
    if allow_claude and key and zdr_blocked():
        reason = "ZDR required but not confirmed for the gateway (ZDR_CONFIRMED)"
    elif allow_claude and key and not BREAKER.allow():
        reason = f"circuit breaker {BREAKER.state}"
    elif allow_claude and key and not BUDGET.allow(user):
        reason = "daily budget exhausted"
    elif allow_claude and key:
        model = model or os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5")
        configured = timeout or float(os.getenv("CLAUDE_TIMEOUT_S", "20"))
        claude_timeout = cap_timeout(configured, "Claude")
        try:
            from anthropic import Anthropic
            gateway.assert_egress_allowed(os.getenv("ANTHROPIC_BASE_URL") or "https://api.anthropic.com")
            client = Anthropic(api_key=key, base_url=os.getenv("ANTHROPIC_BASE_URL") or None,
                               timeout=claude_timeout, max_retries=0, default_headers=gateway.zdr_headers())
            resp = client.messages.create(  # no temperature: gateway rejects it
                model=model, max_tokens=max_tokens, system=system_prompt,
                messages=[{"role": "user", "content": _redact_for_provider(user_prompt)}])
            text = "".join(b.text for b in resp.content if b.type == "text")
            if not text.strip():
                raise ValueError("no text block in response")
            BREAKER.success()
            BUDGET.charge(user, resp.usage.input_tokens + resp.usage.output_tokens)
            return {"provider": "claude", "model": model, "text": text}
        except Exception as exc:  # circuit-breaker style fallback
            if claude_timeout >= configured:   # a timeout we shortened for the deadline is not Claude's fault
                BREAKER.failure()
            reason = f"{type(exc).__name__}: {str(exc)[:120]}"
    elif allow_claude:
        reason = "no ANTHROPIC_API_KEY"

    payload = {"model": FALLBACK_MODEL, "stream": False,
               "messages": [{"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt}],
               "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "30m"), "options": {"num_predict": max_tokens}}
    ollama_timeout = cap_timeout(fallback_timeout or float(os.getenv("OLLAMA_TIMEOUT_S", "30")), "Ollama")
    try:
        gateway.assert_egress_allowed(_ollama_chat_url())
        r = httpx.post(_ollama_chat_url(), json=payload, timeout=ollama_timeout)
        r.raise_for_status()
        return {"provider": "ollama_fallback", "model": FALLBACK_MODEL,
                "fallback_reason": reason, "text": r.json()["message"]["content"]}
    except Exception as exc:
        raise RuntimeError(f"Both LLM providers failed. Claude: {reason}; Ollama: {exc}") from exc
