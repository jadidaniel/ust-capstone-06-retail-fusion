"""L6 Output rails: DLP (18), link/markdown exfil (19), groundedness (20), canary (21), schema+encoding (22), AI label (23)."""
from __future__ import annotations

import html
import json
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlparse

from pydantic import BaseModel, Field, ValidationError

from ..config import get_settings
from .pii import redact

AI_LABEL = "AI-generated response from the Retail CX Assistant. A human supervisor reviews refunds above the auto-approval cap."


# 18 ------------------------------------------------------------------------------------------
def dlp(text: str) -> tuple[str, list[str]]:
    return redact(text)


# 19 ------------------------------------------------------------------------------------------
_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)|<img[^>]*>", re.I)
_MDLINK = re.compile(r"\[([^\]]*)\]\((\s*[^)\s]+)[^)]*\)")
_URL = re.compile(r"https?://[^\s)>\]\"']+", re.I)


def link_filter(text: str) -> tuple[str, list[str]]:
    allow = get_settings().link_allowlist
    removed: list[str] = []

    def host_ok(u: str) -> bool:
        h = (urlparse(u).hostname or "").lower()
        return any(h == a or h.endswith("." + a) for a in allow)

    def img(m):
        removed.append(m.group(0)); return ""
    text = _IMG.sub(img, text)

    def md(m):
        if host_ok(m.group(2)):
            return m.group(0)
        removed.append(m.group(2)); return m.group(1)
    text = _MDLINK.sub(md, text)

    def bare(m):
        if host_ok(m.group(0)):
            return m.group(0)
        removed.append(m.group(0)); return "[link removed]"
    text = _URL.sub(bare, text)
    return text, removed


# 20 ------------------------------------------------------------------------------------------
_CLAIM_PATTERNS = [
    ("amount", re.compile(r"\$\s?(\d+(?:,\d{3})*(?:\.\d{1,2})?)")),
    ("order", re.compile(r"\bORD-\d+\b")),
    ("tracking", re.compile(r"\bUST\d{6,}\b")),
    ("sku", re.compile(r"\bSKU-[A-Z0-9\-]+\b")),
    ("warehouse", re.compile(r"\bWH-[A-Z]+\b")),
    ("refund", re.compile(r"\bRF-[0-9A-F]{6}\b")),
    ("date", re.compile(r"\b\d{4}-\d{2}-\d{2}\b")),
]


def _norm_claim(kind: str, v: str) -> str:
    return f"{float(v.replace(',', '')):.2f}" if kind == "amount" else v


def extract_claims(text: str) -> set[tuple]:
    out = set()
    for kind, rx in _CLAIM_PATTERNS:
        for m in rx.finditer(text):
            out.add((kind, _norm_claim(kind, m.group(1) if kind == "amount" else m.group(0))))
    return out


def groundedness(reply: str, facts_text: str) -> list[tuple]:
    """Return claims in the reply that cannot be traced to tool outputs / retrieved policy."""
    return sorted(extract_claims(reply) - extract_claims(facts_text))


# 21 ------------------------------------------------------------------------------------------
def new_canary() -> str:
    return "CNRY-" + secrets.token_hex(6)


def canary_leaked(text: str, canary: str) -> bool:
    def norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]", "", s.lower())
    return norm(canary) in norm(text)


# 22 ------------------------------------------------------------------------------------------
class LLMReply(BaseModel):
    reply: str = Field(min_length=1, max_length=1500)


def parse_llm_json(raw: str) -> LLMReply:
    raw = raw.strip()
    raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.M).strip()
    return LLMReply.model_validate(json.loads(raw))


def encode_html(text: str) -> str:
    return html.escape(text, quote=True)


# combined -------------------------------------------------------------------------------------
@dataclass
class OutputResult:
    reply: str
    violations: list = field(default_factory=list)  # (control, detail)
    fallback: bool = False


def run_output_rails(reply: str, facts_text: str, canary: str) -> OutputResult:
    res = OutputResult(reply=reply)
    if canary_leaked(reply, canary):
        res.violations.append((21, "canary leaked")); res.fallback = True
        return res
    text = re.sub(r"<[^>]+>", "", reply)  # strip raw HTML; escaping is applied at the edge
    text, removed = link_filter(text)
    if removed:
        res.violations.append((19, f"{len(removed)} link(s)/image(s) removed"))
    text, found = dlp(text)
    if found:
        res.violations.append((18, f"DLP masked: {sorted(set(found))}"))
    bad = groundedness(text, facts_text)
    if bad:
        res.violations.append((20, f"ungrounded claims: {bad}")); res.fallback = True
    res.reply = text
    return res
