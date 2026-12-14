"""OIDC identity layer (control 1).

* Local IdP: password login issues short-lived RS256 JWTs with `iss`, `aud`, `sub`, `scope`, `exp`. The public key is
  published as OIDC discovery + JWKS (`/.well-known/...`), so every verifier uses the same path as a real issuer.
* External IdP: set OIDC_JWKS_URL (or OIDC_JWKS_FILE for air-gapped use), OIDC_EXPECTED_ISSUER and OIDC_AUDIENCE and the
  company's tokens are verified instead. Only RS256 is accepted (no HS256 / alg=none confusion).
* Virtual keys: tokens are scoped (`chat`, `mcp`, `service`); a token for one scope is refused for another, and callers
  never receive the raw gateway key. Service identities get their own short-lived scoped tokens.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ROOT = Path(__file__).resolve().parent.parent
ISSUER = os.getenv("OIDC_ISSUER", "https://auth.ust-capstone.internal")
AUDIENCE = os.getenv("OIDC_AUDIENCE", "retail-cx")
TOKEN_TTL = int(os.getenv("TOKEN_TTL_SECONDS", "28800"))
PUBLIC_URL = os.getenv("OIDC_PUBLIC_URL", "http://localhost:8000")
_KEYS: dict = {}


def _users_db() -> Path:
    return Path(os.getenv("USERS_DB", ROOT / "data" / "users.db"))


def _hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()


def set_password(user_id: str, role: str, password: str):
    salt = secrets.token_bytes(16)
    with sqlite3.connect(_users_db()) as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(user_id TEXT PRIMARY KEY, role TEXT, salt BLOB, pw_hash TEXT)")
        c.execute("INSERT OR REPLACE INTO users VALUES(?,?,?,?)", (user_id, role, salt, _hash(password, salt)))


def authenticate(user_id: str, password: str) -> dict:
    """Returns {'token', 'claims'}; raises PermissionError on any failure (same message for every cause)."""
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


# ---------------- keys, JWKS, discovery ----------------
def _key():
    path = Path(os.getenv("OIDC_KEY_PATH", ROOT / "data" / ".oidc_private.pem"))
    if path not in _KEYS:
        if path.exists():
            priv = serialization.load_pem_private_key(path.read_bytes(), None)
        else:
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        der = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        _KEYS[path] = (priv, hashlib.sha256(der).hexdigest()[:16])
    return _KEYS[path]


def jwks() -> dict:
    priv, kid = _key()
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    return {"keys": [{**jwk, "kid": kid, "use": "sig", "alg": "RS256"}]}


def discovery() -> dict:
    return {"issuer": ISSUER, "jwks_uri": f"{PUBLIC_URL}/.well-known/jwks.json",
            "token_endpoint": f"{PUBLIC_URL}/api/v1/login", "id_token_signing_alg_values_supported": ["RS256"],
            "grant_types_supported": ["password"], "scopes_supported": ["chat", "mcp", "service"],
            "subject_types_supported": ["public"]}


# ---------------- issuing ----------------
def issue_token(user_id: str, role: str, scopes=("chat",), ttl: int | None = None, token_use: str = "user") -> dict:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": user_id, "role": role, "scope": list(scopes),
              "token_use": token_use, "iat": now, "exp": now + (ttl or TOKEN_TTL), "jti": secrets.token_hex(6)}
    priv, kid = _key()
    return {"token": jwt.encode(claims, priv, algorithm="RS256", headers={"kid": kid}), "claims": claims}


def issue_service_token(service: str, scopes=("service",), ttl: int = 900) -> dict:
    """Scoped, short-lived virtual key for a service identity (no human OBO)."""
    return issue_token(f"svc:{service}", "service", scopes=scopes, ttl=ttl, token_use="service")


# ---------------- verifying ----------------
def _verification_key(token: str, header: dict):
    jwks_file = os.getenv("OIDC_JWKS_FILE")
    jwks_url = os.getenv("OIDC_JWKS_URL")
    if jwks_file:
        keyset = jwt.PyJWKSet.from_json(Path(jwks_file).read_text(encoding="utf8"))
        for k in keyset.keys:
            if k.key_id == header.get("kid"):
                return k.key
        raise ValueError("signing key not found in JWKS")
    if jwks_url:
        from app import gateway
        gateway.assert_egress_allowed(jwks_url)
        return jwt.PyJWKClient(jwks_url, cache_keys=True).get_signing_key_from_jwt(token).key
    priv, kid = _key()
    if header.get("kid") != kid:
        raise ValueError("unknown signing key")
    return priv.public_key()


def verify_token(token: str, required_scope: str | None = None) -> dict:
    """Verifies signature (RS256 only), issuer, audience and expiry. Raises PermissionError on any problem."""
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256":
            raise ValueError("only RS256 is accepted")
        claims = jwt.decode(token, _verification_key(token, header), algorithms=["RS256"],
                            audience=os.getenv("OIDC_AUDIENCE", AUDIENCE),
                            issuer=os.getenv("OIDC_EXPECTED_ISSUER", ISSUER),
                            options={"require": ["exp", "iat", "sub", "iss", "aud"]})
    except Exception as exc:
        raise PermissionError(f"Invalid token: {exc}") from exc
    scope = claims.get("scope", [])
    claims["scope"] = scope.split() if isinstance(scope, str) else list(scope)
    if required_scope and required_scope not in claims["scope"]:
        raise PermissionError(f"token lacks the '{required_scope}' scope")
    return claims
