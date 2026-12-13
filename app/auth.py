"""Local OIDC-style identity provider: password login -> signed, expiring, scoped token (virtual key).
Real deployments swap this for the company OIDC issuer (OIDC_ISSUER); the token contract stays the same."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ISSUER = os.getenv("OIDC_ISSUER", "https://auth.ust-capstone.internal")
TOKEN_TTL = int(os.getenv("TOKEN_TTL_SECONDS", "28800"))


def _users_db() -> Path:
    return Path(os.getenv("USERS_DB", ROOT / "data" / "users.db"))


def _secret() -> bytes:
    env = os.getenv("AUTH_SECRET")
    if env:
        return env.encode()
    f = ROOT / "data" / ".auth_secret"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
    return f.read_text().strip().encode()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()


def set_password(user_id: str, role: str, password: str):
    salt = secrets.token_bytes(16)
    with sqlite3.connect(_users_db()) as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(user_id TEXT PRIMARY KEY, role TEXT, salt BLOB, pw_hash TEXT)")
        c.execute("INSERT OR REPLACE INTO users VALUES(?,?,?,?)", (user_id, role, salt, _hash(password, salt)))


def authenticate(user_id: str, password: str) -> dict:
    """Returns {'token', 'claims'}; raises PermissionError on any failure (constant-ish time)."""
    try:
        with sqlite3.connect(_users_db()) as c:
            row = c.execute("SELECT role, salt, pw_hash FROM users WHERE user_id=?", (user_id,)).fetchone()
    except sqlite3.Error:
        row = None
    salt = row[1] if row else b"\0" * 16
    ok = hmac.compare_digest(_hash(password or "", salt), row[2] if row else "0" * 64)
    if not (row and ok):
        raise PermissionError("Invalid credentials")
    return issue_token(user_id, row[0])


def issue_token(user_id: str, role: str, scopes=("chat",)) -> dict:
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": user_id, "role": role, "scope": list(scopes),
              "iat": now, "exp": now + TOKEN_TTL, "jti": secrets.token_hex(6)}
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(_secret(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return {"token": f"{head}.{body}.{sig}", "claims": claims}


def verify_token(token: str) -> dict:
    try:
        head, body, sig = token.split(".")
        good = _b64(hmac.new(_secret(), f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            raise ValueError("bad signature")
        claims = json.loads(_unb64(body))
        if claims.get("iss") != ISSUER or claims.get("exp", 0) < time.time():
            raise ValueError("expired or wrong issuer")
        return claims
    except Exception as exc:
        raise PermissionError(f"Invalid token: {exc}") from exc
