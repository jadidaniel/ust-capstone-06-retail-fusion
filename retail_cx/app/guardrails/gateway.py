"""L1 AI Gateway: OIDC auth + virtual keys (1), rate/token/$ budgets + circuit breaker (2), ZDR gate (3)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from ..config import Settings, get_settings

ROLES = {"customer", "supervisor"}


class AuthError(Exception):
    pass


class RateLimitError(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    sub: str  # customer / supervisor id: the OBO identity passed to every tool
    role: str
    name: str = ""

    @property
    def virtual_key(self) -> str:
        """Scoped virtual key id. The raw Anthropic key never leaves the gateway."""
        return "vk_" + hashlib.sha256(f"{self.sub}:{self.role}".encode()).hexdigest()[:12]


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(sub: str, role: str = "customer", name: str = "", ttl: int = 3600, s: Settings | None = None) -> str:
    """Dev/test issuer standing in for the OIDC provider (HS256)."""
    s = s or get_settings()
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {"iss": s.oidc_issuer, "aud": s.oidc_audience, "sub": sub, "role": role, "name": name,
              "iat": now, "exp": now + ttl}
    signing = _b64e(json.dumps(header).encode()) + "." + _b64e(json.dumps(claims).encode())
    sig = hmac.new(s.jwt_secret.encode(), signing.encode(), hashlib.sha256).digest()
    return signing + "." + _b64e(sig)


def verify_token(token: str, s: Settings | None = None) -> Principal:
    s = s or get_settings()
    try:
        h, c, sig = token.split(".")
        header = json.loads(_b64d(h))
        claims = json.loads(_b64d(c))
        got = _b64d(sig)
    except Exception as exc:
        raise AuthError("malformed token") from exc
    if header.get("alg") != "HS256":  # blocks alg=none / alg confusion
        raise AuthError("unsupported alg")
    want = hmac.new(s.jwt_secret.encode(), f"{h}.{c}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(want, got):
        raise AuthError("bad signature")
    if claims.get("iss") != s.oidc_issuer or claims.get("aud") != s.oidc_audience:
        raise AuthError("bad issuer/audience")
    if int(claims.get("exp", 0)) < time.time():
        raise AuthError("token expired")
    if not claims.get("sub") or claims.get("role") not in ROLES:
        raise AuthError("missing sub/role")
    return Principal(sub=claims["sub"], role=claims["role"], name=claims.get("name", ""))


class RateLimiter:
    """Per-virtual-key RPM + TPM sliding window and daily token budget (control 2)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reqs: dict[str, deque] = defaultdict(deque)
        self.toks: dict[str, deque] = defaultdict(deque)
        self.daily: dict[tuple, int] = defaultdict(int)

    def reset(self) -> None:
        with self._lock:
            self.reqs.clear(); self.toks.clear(); self.daily.clear()

    def check(self, vk: str, est_tokens: int, s: Settings | None = None) -> None:
        s = s or get_settings()
        now = time.time()
        day = time.strftime("%Y-%m-%d")
        with self._lock:
            for dq in (self.reqs[vk], self.toks[vk]):
                while dq and now - dq[0][0] > 60:
                    dq.popleft()
            if len(self.reqs[vk]) >= s.rpm:
                raise RateLimitError("rpm exceeded")
            if sum(t for _, t in self.toks[vk]) + est_tokens > s.tpm:
                raise RateLimitError("tpm exceeded")
            if self.daily[(vk, day)] + est_tokens > s.daily_token_budget:
                raise RateLimitError("daily token budget exhausted")
            self.reqs[vk].append((now, 1))
            self.toks[vk].append((now, est_tokens))
            self.daily[(vk, day)] += est_tokens


class CircuitBreaker:
    """Opens after N consecutive LLM failures; half-opens after cooldown."""

    def __init__(self, threshold: int = 3, cooldown: float = 30.0) -> None:
        self.threshold, self.cooldown = threshold, cooldown
        self.failures, self.opened_at = 0, 0.0

    def reset(self) -> None:
        self.failures, self.opened_at = 0, 0.0

    @property
    def state(self) -> str:
        if self.failures >= self.threshold:
            return "half-open" if time.time() - self.opened_at >= self.cooldown else "open"
        return "closed"

    def allow(self) -> bool:
        return self.state != "open"

    def record(self, ok: bool) -> None:
        if ok:
            self.failures = 0
        else:
            self.failures += 1
            if self.failures >= self.threshold:
                self.opened_at = time.time()


limiter = RateLimiter()
breaker = CircuitBreaker()


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4) + 400  # + response headroom


def zdr_status(s: Settings | None = None) -> dict:
    """Control 3: ZDR is a contractual org setting at the provider; we enforce attestation / private endpoint."""
    s = s or get_settings()
    return {"zdr_attested": s.zdr_attested, "private_endpoint": bool(s.anthropic_base_url),
            "compliant": s.zdr_attested or bool(s.anthropic_base_url), "prompt_logging": False}
