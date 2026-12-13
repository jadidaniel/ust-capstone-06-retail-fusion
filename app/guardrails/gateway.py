"""L1 AI Gateway.

Control 1 — OIDC auth (HS256 for dev; terminate real RS256/JWKS OIDC at the edge) + scoped virtual keys.
Control 2 — rate limits and $/token budgets (the circuit breaker itself lives in app/llm_router.py).
Control 3 — ZDR / private-endpoint enforcement for model traffic.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..config import settings


class AuthError(Exception):
    status = 401


class RateLimited(Exception):
    status = 429


# ---------------------------------------------------------------- JWT (control 1)
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_jwt(claims: dict, secret: str) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def verify_jwt(token: str, secret: str, issuer: str | None = None, audience: str | None = None) -> dict:
    try:
        head_b, body_b, sig_b = token.split(".")
        head = json.loads(_unb64(head_b))
        if head.get("alg") != "HS256":  # blocks alg=none / alg confusion
            raise AuthError("unsupported alg")
        expect = hmac.new(secret.encode(), f"{head_b}.{body_b}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expect, _unb64(sig_b)):
            raise AuthError("bad signature")
        claims = json.loads(_unb64(body_b))
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError("malformed token") from exc
    if claims.get("exp", 0) < time.time():
        raise AuthError("token expired")
    if issuer and claims.get("iss") != issuer:
        raise AuthError("bad issuer")
    if audience and claims.get("aud") != audience:
        raise AuthError("bad audience")
    if not claims.get("sub"):
        raise AuthError("missing sub")
    return claims


def issue_oidc_token(user_id: str, role: str = "customer", ttl: int = 3600) -> str:
    """Dev-mode IdP. In production the IdP is external and this is never reachable."""
    now = int(time.time())
    return sign_jwt({"iss": settings.oidc_issuer, "aud": settings.oidc_audience, "sub": user_id,
                     "role": role, "iat": now, "exp": now + ttl}, settings.oidc_secret)


@dataclass
class Principal:
    user_id: str
    role: str  # customer | supervisor
    virtual_key: str = ""


def authenticate(authorization: str | None) -> Principal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AuthError("missing bearer token")
    claims = verify_jwt(authorization.split(" ", 1)[1].strip(), settings.oidc_secret,
                        settings.oidc_issuer, settings.oidc_audience)
    role = claims.get("role", "customer")
    if role not in ("customer", "supervisor"):
        raise AuthError("unknown role")
    return Principal(claims["sub"], role)


# ---------------------------------------------------------------- virtual keys + budgets (1, 2)
@dataclass
class VirtualKey:
    key_id: str
    user_id: str
    rpm: int
    daily_tokens: int
    window: list = field(default_factory=list)
    day: str = ""
    spent_tokens: int = 0


class Gateway:
    """Issues scoped virtual keys; the raw Anthropic key never leaves llm_router."""

    def __init__(self) -> None:
        self._keys: dict[str, VirtualKey] = {}
        self._lock = threading.Lock()

    def virtual_key_for(self, user_id: str) -> VirtualKey:
        with self._lock:
            vk = self._keys.get(user_id)
            if not vk:
                vk = VirtualKey("vk-" + secrets.token_hex(6), user_id, settings.rpm_limit,
                                settings.daily_token_budget)
                self._keys[user_id] = vk
            return vk

    def admit(self, user_id: str, est_tokens: int = 800) -> VirtualKey:
        vk = self.virtual_key_for(user_id)
        now = time.time()
        today = time.strftime("%Y-%m-%d", time.gmtime(now))
        with self._lock:
            vk.rpm, vk.daily_tokens = settings.rpm_limit, settings.daily_token_budget
            vk.window = [t for t in vk.window if now - t < 60]
            if len(vk.window) >= vk.rpm:
                raise RateLimited("rate limit exceeded (RPM)")
            if vk.day != today:
                vk.day, vk.spent_tokens = today, 0
            if vk.spent_tokens + est_tokens > vk.daily_tokens:
                raise RateLimited("daily token budget exhausted")
            vk.window.append(now)
            vk.spent_tokens += est_tokens
        return vk

    def reset(self) -> None:
        with self._lock:
            self._keys.clear()


gateway = Gateway()


# ---------------------------------------------------------------- ZDR / private endpoints (control 3)
def zdr_headers() -> dict:
    """Headers attached to every model call. ZDR itself is an org-level Anthropic agreement; this marks
    intent for audit and for gateways that honour it. Never put user PII in headers."""
    return {"x-data-retention": "zero", "x-cx-zdr": "enforced"} if settings.zdr_mode else {}


def is_private_endpoint(url: str) -> bool:
    host = urlparse(url).hostname or ""
    if host in ("localhost", "ollama") or host.endswith(".internal") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def enforce_zdr(fallback_url: str) -> None:
    """Fail closed: the local fallback must be a private endpoint so data never reaches a public host."""
    if settings.zdr_mode and not is_private_endpoint(fallback_url):
        raise PermissionError(f"ZDR violation: fallback endpoint {fallback_url} is not private")
