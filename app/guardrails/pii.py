"""Control 4 — PII & secret redaction with checksum validation and a pseudonymisation vault.

20 entity types. Card numbers use Luhn, Aadhaar uses Verhoeff, IBAN uses mod-97. The vault stores only a
salted hash of each value (never the raw value), so tokens like [[EMAIL_1]] cannot be reversed from storage.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone

# ---------------------------------------------------------------- checksums
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_checksum(num: str) -> str:
    """Check digit to append to `num` (used by tests to build synthetic valid numbers)."""
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def iban_valid(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    r = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in r)) % 97 == 1
    except ValueError:
        return False


def ssn_valid(s: str) -> bool:
    a, g, n = s.split("-")
    return a not in ("000", "666") and not a.startswith("9") and g != "00" and n != "0000"


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# ---------------------------------------------------------------- detectors (priority order)
@dataclass
class Entity:
    type: str
    start: int
    end: int
    text: str


def _v_card(s):    d = _digits(s); return 13 <= len(d) <= 19 and luhn_valid(d)
def _v_aadhaar(s): d = _digits(s); return len(d) == 12 and d[0] in "23456789" and verhoeff_valid(d)
def _v_phone(s):   d = _digits(s); return 10 <= len(d) <= 13
def _v_ip(s):
    p = [int(x) for x in s.split(".")]
    return all(0 <= x <= 255 for x in p) and (p[0] == 10 or (p[0] == 172 and 16 <= p[1] <= 31)
                                               or (p[0] == 192 and p[1] == 168) or p[0] == 127)


DETECTORS: list[tuple[str, re.Pattern, object]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), None),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}"), None),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), None),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"), None),
    ("CREDIT_CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), _v_card),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), _v_aadhaar),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), iban_valid),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), ssn_valid),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("GSTIN", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"), None),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),
    ("DRIVING_LICENSE", re.compile(r"\b[A-Z]{2}[ -]?\d{2}[ -]?\d{4}[ -]?\d{7}\b"), None),
    ("PASSPORT", re.compile(r"(?i)\bpassport(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*([A-Z][0-9]{7,8})\b"), None),
    ("UPI_ID", re.compile(r"\b[\w.\-]{2,}@(?:upi|okaxis|okhdfcbank|oksbi|okicici|ybl|paytm|ibl|axl)\b"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), None),
    ("IPV4_INTERNAL", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), _v_ip),
    ("PHONE", re.compile(r"(?<![\w-])\+?\d[\d ()\-.]{8,16}\d(?![\w-])"), _v_phone),
]

ENTITY_TYPES = [d[0] for d in DETECTORS]
CARD_TYPES = {"CREDIT_CARD"}
SECRET_TYPES = {"PRIVATE_KEY", "ANTHROPIC_KEY", "AWS_ACCESS_KEY", "GITHUB_TOKEN", "SLACK_TOKEN", "JWT",
                "BEARER_TOKEN", "IPV4_INTERNAL"}


def detect(text: str) -> list[Entity]:
    found: list[Entity] = []
    taken: list[tuple[int, int]] = []
    for etype, rx, validator in DETECTORS:
        for m in rx.finditer(text):
            s, e = (m.start(1), m.end(1)) if m.groups() else (m.start(), m.end())
            if any(s < te and e > ts for ts, te in taken):
                continue
            val = text[s:e]
            if validator and not validator(val):
                continue
            found.append(Entity(etype, s, e, val))
            taken.append((s, e))
    return sorted(found, key=lambda x: x.start)


class PseudonymVault:
    """Per-request token vault. Raw values live only in memory for the duration of one request; the DB
    keeps only a salted SHA-256 so erasure/audit can prove a token existed without storing the value."""

    def __init__(self, user_id: str = "anon", salt: str = "cx-vault-v1"):
        self.user_id, self.salt = user_id, salt
        self._map: dict[str, str] = {}
        self._counts: dict[str, int] = {}

    def token_for(self, etype: str, value: str) -> str:
        for tok, v in self._map.items():
            if v == value and tok.startswith(f"[[{etype}_"):
                return tok
        n = self._counts.get(etype, 0) + 1
        self._counts[etype] = n
        tok = f"[[{etype}_{n}]]"
        self._map[tok] = value
        return tok

    def digest(self, value: str) -> str:
        return hashlib.sha256((self.salt + value).encode()).hexdigest()

    def persist(self, conn) -> None:
        now = datetime.now(timezone.utc).isoformat()
        for tok, val in self._map.items():
            conn.execute("INSERT INTO pii_vault(user_id,token,entity_type,value_hash,created_at) VALUES(?,?,?,?,?)",
                         (self.user_id, tok, tok[2:].rsplit("_", 1)[0], self.digest(val), now))

    def __len__(self) -> int:
        return len(self._map)


def redact(text: str, vault: PseudonymVault | None = None) -> tuple[str, list[Entity]]:
    ents = detect(text)
    if not ents:
        return text, []
    vault = vault if vault is not None else PseudonymVault()
    out, pos = [], 0
    for e in ents:
        out.append(text[pos:e.start])
        out.append(vault.token_for(e.type, e.text))
        pos = e.end
    out.append(text[pos:])
    return "".join(out), ents


def mask(text: str) -> tuple[str, list[Entity]]:
    """One-way mask for output DLP (no vault, nothing recoverable)."""
    ents = detect(text)
    for e in reversed(ents):
        text = text[:e.start] + f"[REDACTED:{e.type}]" + text[e.end:]
    return text, ents
