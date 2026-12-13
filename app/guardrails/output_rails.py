"""L6 output rails: DLP (18), markdown/link exfil filter (19), groundedness (20), canary (21),
schema & encoding validation with re-ask (22), AI labelling (23)."""
from __future__ import annotations

import html
import json
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import pii


# ------------------------------------------------------------------ Control 18: output DLP
_INTERNAL_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:internal|local|corp|lan)\b", re.I)
_SYSTEM_LEAK = re.compile(r"(?i)\b(system prompt|developer message|supervisor_hitl|opa policy|rego)\b")


def dlp_scan(text: str) -> tuple[str, list[str]]:
    masked, ents = pii.mask(text)
    kinds = [e.type for e in ents]
    if _INTERNAL_HOST.search(masked):
        masked = _INTERNAL_HOST.sub("[REDACTED:INTERNAL_HOST]", masked)
        kinds.append("INTERNAL_HOST")
    return masked, kinds


# ------------------------------------------------------------------ Control 19: markdown / link exfil filter
_MD_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)|<img\b[^>]*>", re.I)
_MD_LINK = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)[^)]*\)")
_BARE_URL = re.compile(r"https?://[^\s<>\"')]+", re.I)
_REF_LINK = re.compile(r"^\s*\[[^\]]+\]:\s*https?://\S+.*$", re.M)


def strip_exfil(text: str, allowed_hosts: set[str] | None = None) -> tuple[str, list[str]]:
    allowed = allowed_hosts or set()
    found: list[str] = []

    def host_ok(url: str) -> bool:
        return (urlparse(url).hostname or "").lower() in allowed

    if _MD_IMG.search(text):
        found.append("image")
        text = _MD_IMG.sub("[image removed]", text)
    if _REF_LINK.search(text):
        found.append("reference_link")
        text = _REF_LINK.sub("", text)

    def link(m):
        if host_ok(m.group(2)):
            return m.group(0)
        found.append("link")
        return m.group(1)

    text = _MD_LINK.sub(link, text)

    def bare(m):
        if host_ok(m.group(0)):
            return m.group(0)
        found.append("url")
        return "[link removed]"

    text = _BARE_URL.sub(bare, text)
    return text, found


# ------------------------------------------------------------------ Control 21: canary
def new_canary() -> str:
    return "CNRY-" + secrets.token_hex(8)


def canary_leaked(text: str, canary: str) -> bool:
    flat = re.sub(r"[\s\-_​]", "", text).lower()
    return canary.lower() in text.lower() or re.sub(r"[\s\-_]", "", canary).lower() in flat


# ------------------------------------------------------------------ Control 20: groundedness
_FACT_PATTERNS = {
    "order": re.compile(r"\bORD-\d{3,8}\b"),
    "tracking": re.compile(r"\bTRK-\d{3,10}\b"),
    "sku": re.compile(r"\bSKU-[A-Z]{3}-\d{3}\b"),
    "warehouse": re.compile(r"\bWH-[A-Z]+\b"),
    "refund": re.compile(r"\bRF-[A-Z0-9]{6,}\b"),
    "money": re.compile(r"\$\s?\d[\d,]*(?:\.\d{1,2})?"),
    "date": re.compile(r"\b20\d{2}-\d{2}-\d{2}\b"),
    "policy": re.compile(r"\[policy:([a-z_]+)\]"),
}
_CLAIM_APPROVED = re.compile(r"\b(has been|have been|is|was|were|we'?ve|i'?ve|i have)\s+(approved|issued|processed|refunded|credited)\b|\bi(?:'ve| have) (approved|issued|processed|refunded)\b", re.I)
_CLAIM_ELIGIBLE = re.compile(r"\b(is|are|qualif\w+|eligible)\s+(eligible|for a refund)\b", re.I)


def _norm_money(s: str) -> str:
    return f"{float(re.sub(r'[^0-9.]', '', s)):.2f}"


@dataclass
class Groundedness:
    ok: bool
    ungrounded: list[str] = field(default_factory=list)


def groundedness_check(reply: str, facts: dict, user_message: str = "", sources: set[str] | None = None) -> Groundedness:
    """Every id, amount, date, warehouse, tracking number and policy citation in the reply must appear in
    the tool outputs (`facts`) or the user's own message; status claims must match the decision."""
    allowed = json.dumps(facts, default=str) + " " + user_message
    allowed_money = set()
    for tok in re.findall(r"(?<![A-Za-z0-9-])\d[\d,]*(?:\.\d+)?", allowed):
        try:
            allowed_money.add(_norm_money(tok))
        except ValueError:
            pass
    bad: list[str] = []
    for kind, rx in _FACT_PATTERNS.items():
        for m in rx.finditer(reply):
            val = m.group(0)
            if kind == "money":
                if _norm_money(val) not in allowed_money:
                    bad.append(val)
            elif kind == "policy":
                if m.group(1) not in (sources or set()):
                    bad.append(val)
            elif val not in allowed:
                bad.append(val)
    decision = (facts.get("decision") or {}).get("action", "")
    if _CLAIM_APPROVED.search(reply) and decision not in ("AUTO_APPROVED", "APPROVED"):
        bad.append("claims_approval_without_decision")
    return Groundedness(not bad, bad)


# ------------------------------------------------------------------ Control 22: schema + encoding
REPLY_SCHEMA = {"type": "object", "required": ["reply"], "additionalProperties": False,
                "properties": {"reply": {"type": "string", "minLength": 1, "maxLength": 1200},
                               "tone": {"type": "string", "enum": ["empathetic", "neutral", "apologetic"]}}}


def validate_schema(obj, schema: dict = REPLY_SCHEMA) -> list[str]:
    errs = []
    if not isinstance(obj, dict):
        return ["root_not_object"]
    for k in schema.get("required", []):
        if k not in obj:
            errs.append(f"missing:{k}")
    for k, v in obj.items():
        spec = schema["properties"].get(k)
        if spec is None:
            if schema.get("additionalProperties") is False:
                errs.append(f"unexpected:{k}")
            continue
        if spec["type"] == "string":
            if not isinstance(v, str):
                errs.append(f"type:{k}")
                continue
            if len(v) < spec.get("minLength", 0) or len(v) > spec.get("maxLength", 10**9):
                errs.append(f"length:{k}")
            if "enum" in spec and v not in spec["enum"]:
                errs.append(f"enum:{k}")
    return errs


def parse_json_output(text: str) -> dict | None:
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    try:
        return json.loads(t)
    except Exception:
        m = re.search(r"\{.*\}", t, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                return None
    return None


def encode_html(text: str) -> str:
    return html.escape(text, quote=True)


# ------------------------------------------------------------------ Control 23: AI labelling
AI_NOTICE = "This response was generated by an AI assistant. A human supervisor reviews refunds above $50."


def ai_label(provider: str, model: str, trace_id: str) -> dict:
    return {"ai_generated": True, "notice": AI_NOTICE, "provider": provider, "model": model, "trace_id": trace_id,
            "standard": "EU AI Act Art.50 / consumer-protection disclosure"}
