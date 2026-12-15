"""Control 4: PII & secret redaction with checksum validation and a pseudonymisation vault (also reused by output DLP)."""
from __future__ import annotations

import re

_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
      [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0,4,3,2,1,5,6,7,8,9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(num: str) -> bool:
    digits = [int(d) for d in num][::-1]
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return total % 10 == 0


def iban_valid(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not (15 <= len(s) <= 34):
        return False
    r = s[4:] + s[:4]
    return int("".join(str(int(ch, 36)) for ch in r)) % 97 == 1


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# (entity, regex, validator)  -- validated/specific patterns first, generic (phone) last
ENTITIES = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), None),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{8,}"), None),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), None),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), None),
    ("API_KEY", re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test)?[-_]?[A-Za-z0-9]{16,}\b"), None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), None),
    ("CREDENTIAL_URL", re.compile(r"\b[a-z]+://[^\s/:@]+:[^\s/@]+@[^\s]+"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), lambda m: iban_valid(m)),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ \-]?){13,19}\b"), lambda m: 13 <= len(_digits(m)) <= 19 and luhn_valid(_digits(m))),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}\b"), lambda m: verhoeff_valid(_digits(m))),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("PASSPORT", re.compile(r"\b[A-PR-WY][1-9]\d{6,7}\b"), None),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),
    ("INTERNAL_IP", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"), None),
    ("DOB", re.compile(r"\b(?:dob|date of birth)\s*[:\-]?\s*\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}\b", re.I), None),
    ("PHONE", re.compile(r"(?<![\w\-])\+?\d[\d\s\-]{8,14}\d(?![\w\-])"), lambda m: 10 <= len(_digits(m)) <= 15),
]


class Vault:
    """Pseudonymisation vault: token -> original. Lives only for one request; erase() wipes it."""

    def __init__(self) -> None:
        self.map: dict[str, str] = {}
        self.counts: dict[str, int] = {}

    def token(self, entity: str, value: str) -> str:
        for t, v in self.map.items():
            if v == value:
                return t
        n = self.counts[entity] = self.counts.get(entity, 0) + 1
        t = f"[[{entity}_{n}]]"
        self.map[t] = value
        return t

    def erase(self) -> None:
        self.map.clear(); self.counts.clear()


def redact(text: str, vault: Vault | None = None) -> tuple[str, list[str]]:
    vault = vault if vault is not None else Vault()
    found: list[str] = []
    for entity, rx, validator in ENTITIES:
        def sub(m, entity=entity, validator=validator):
            if validator and not validator(m.group(0)):
                return m.group(0)
            found.append(entity)
            return vault.token(entity, m.group(0))
        text = rx.sub(sub, text)
    return text, found
