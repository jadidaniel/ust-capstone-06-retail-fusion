"""LLM router: Claude (via company gateway) primary, local Ollama llama3.1:8b fallback."""
import os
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


def model_for(decision: str) -> str | None:
    """Cheaper/faster tier (Haiku-class) for routine status replies when ANTHROPIC_FAST_MODEL is set."""
    fast = os.getenv("ANTHROPIC_FAST_MODEL")
    return fast if fast and decision in SIMPLE_DECISIONS else None


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 600,
             allow_claude: bool = True, timeout: float = 20.0, user: str = "anonymous",
             model: str | None = None) -> dict:
    """Returns {provider, model, text, fallback_reason?}. Raises RuntimeError if both fail."""
    reason = "claude disabled"
    key = os.getenv("ANTHROPIC_API_KEY")
    if allow_claude and key and not BREAKER.allow():
        reason = f"circuit breaker {BREAKER.state}"
    elif allow_claude and key and not BUDGET.allow(user):
        reason = "daily budget exhausted"
    elif allow_claude and key:
        model = model or os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5")
        try:
            from anthropic import Anthropic
            gateway.assert_egress_allowed(os.getenv("ANTHROPIC_BASE_URL") or "https://api.anthropic.com")
            client = Anthropic(api_key=key, base_url=os.getenv("ANTHROPIC_BASE_URL") or None,
                               timeout=timeout, max_retries=0, default_headers=gateway.zdr_headers())
            resp = client.messages.create(  # no temperature: gateway rejects it
                model=model, max_tokens=max_tokens, system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}])
            text = "".join(b.text for b in resp.content if b.type == "text")
            if not text.strip():
                raise ValueError("no text block in response")
            BREAKER.success()
            BUDGET.charge(user, resp.usage.input_tokens + resp.usage.output_tokens)
            return {"provider": "claude", "model": model, "text": text}
        except Exception as exc:  # circuit-breaker style fallback
            BREAKER.failure()
            reason = f"{type(exc).__name__}: {str(exc)[:120]}"
    elif allow_claude:
        reason = "no ANTHROPIC_API_KEY"

    payload = {"model": FALLBACK_MODEL, "stream": False,
               "messages": [{"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt}],
               "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "30m"), "options": {"num_predict": max_tokens}}
    try:
        gateway.assert_egress_allowed(_ollama_chat_url())
        r = httpx.post(_ollama_chat_url(), json=payload, timeout=110.0)
        r.raise_for_status()
        return {"provider": "ollama_fallback", "model": FALLBACK_MODEL,
                "fallback_reason": reason, "text": r.json()["message"]["content"]}
    except Exception as exc:
        raise RuntimeError(f"Both LLM providers failed. Claude: {reason}; Ollama: {exc}") from exc
