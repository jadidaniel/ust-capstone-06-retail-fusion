"""L1 AI gateway controls: rate limits, spend budgets, circuit breaker, egress allowlist, ZDR."""
import os
import time
from collections import defaultdict, deque
from urllib.parse import urlparse


class RateLimiter:
    def __init__(self, max_per_min: int = 20):
        self.max, self.hits = max_per_min, defaultdict(deque)

    def allow(self, key: str, now: float | None = None) -> bool:
        now = now or time.time()
        q = self.hits[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= self.max:
            return False
        q.append(now)
        return True


class Budget:
    """Daily cap on LLM calls and (estimated) tokens per user and globally."""
    def __init__(self, max_calls=200, max_tokens=200_000):
        self.max_calls, self.max_tokens = max_calls, max_tokens
        self.day, self.calls, self.tokens = time.strftime("%Y-%m-%d"), defaultdict(int), defaultdict(int)

    def _roll(self):
        d = time.strftime("%Y-%m-%d")
        if d != self.day:
            self.day, self.calls, self.tokens = d, defaultdict(int), defaultdict(int)

    def allow(self, key: str) -> bool:
        self._roll()
        return self.calls[key] < self.max_calls and self.tokens[key] < self.max_tokens

    def charge(self, key: str, tokens: int):
        self._roll()
        self.calls[key] += 1
        self.tokens[key] += tokens


class CircuitBreaker:
    """closed -> open after N consecutive failures; half-open after reset_s (one trial call)."""
    def __init__(self, threshold: int = 3, reset_s: float = 30.0):
        self.threshold, self.reset_s, self.failures, self.opened_at = threshold, reset_s, 0, None

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "half-open" if time.time() - self.opened_at >= self.reset_s else "open"

    def allow(self) -> bool:
        return self.state != "open"

    def success(self):
        self.failures, self.opened_at = 0, None

    def failure(self):
        self.failures += 1
        if self.failures >= self.threshold or self.state == "half-open":
            self.opened_at = time.time()


def egress_allowlist() -> set[str]:
    base = {"localhost", "127.0.0.1", "ollama", "host.docker.internal"}
    for var in ("ANTHROPIC_BASE_URL", "OLLAMA_BASE_URL"):
        host = urlparse(os.getenv(var, "") or "").hostname
        if host:
            base.add(host)
    base |= {h.strip() for h in os.getenv("EGRESS_ALLOWLIST", "").split(",") if h.strip()}
    return base


def assert_egress_allowed(url: str):
    host = urlparse(url).hostname
    if host not in egress_allowlist():
        raise PermissionError(f"Egress blocked: {host} is not in the allowlist")


def zdr_headers() -> dict:
    """Zero-data-retention request markers (honoured by the gateway/provider when enabled)."""
    return {"X-Data-Retention": "zero", "anthropic-zdr": "true"} if os.getenv("ZDR_MODE", "true") == "true" else {}
