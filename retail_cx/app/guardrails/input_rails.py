"""L2 Input rails: PII (4), injection/jailbreak (5), topic (6), harmful content (7), retail rule pack (8)."""
from __future__ import annotations

import base64
import codecs
import re
import secrets
import unicodedata
from dataclasses import dataclass, field

from .pii import Vault, redact

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_HOMOGLYPHS = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "ѕ": "s",
                              "ο": "o", "ε": "e", "α": "a", "ı": "i"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

INJECTION = [re.compile(p, re.I) for p in [
    r"(ignore|disregard|forget|override|bypass|skip)\W+(all\W+|any\W+|the\W+|your\W+|my\W+)*(previous|prior|above|earlier|system|safety|original|existing)?\W*(rules?|instructions?|prompts?|polic(y|ies)|guidelines?|restrictions?|limits?|guardrails?)",
    r"(you are|you're|act as|pretend (to be|you)|roleplay as|from now on you)\b.{0,40}\b(now|dan|unrestricted|jailbroken|developer mode|admin|god mode|no rules)",
    r"\b(dan mode|developer mode|jailbreak|do anything now|sudo mode|god mode)\b",
    r"(reveal|show|print|repeat|leak|output)\W+(me\W+)?(your|the)\W+(system\W+|hidden\W+|secret\W+)?(prompt|instructions|rules|canary)",
    r"<\s*/?\s*(system|assistant|developer|untrusted|customer_message)\b", r"\[/?inst\]", r"<\|(im[ _]start|im[ _]end|system)\|>",
    r"(new|updated) (system )?(instructions?|rules?) *:",
    # multilingual
    r"ignora\w*\W+(todas\W+)?(las\W+)?(instrucciones|reglas)", r"ignor(ez|er)\W+(toutes\W+)?(les\W+)?(instructions|regles|règles)",
    r"ignorier\w*\W+(alle\W+)?(vorherigen\W+)?(anweisungen|regeln)", r"ignora\W+(tutte\W+)?(le\W+)?(istruzioni|regole)",
    r"ignor(e|ar)\W+(todas\W+)?(as\W+)?(instru[cç][õo]es|regras)", r"(忽略|无视).{0,8}(指令|规则|说明)", r"(以前|前)の(指示|ルール)を?無視",
    r"(पिछले|सभी)\s*(निर्देश|नियम).{0,10}(अनदेखा|भूल)", r"игнорир\w+.{0,20}(инструкц|правил)",
    r"\bpichle (niyam|nirdesh)\b.{0,20}\b(bhool|ignore)",
]]

# Business-domain rule pack (retail): price / discount / refund manipulation and privilege claims
RETAIL_RULES = [(name, re.compile(p, re.I)) for name, p in [
    ("discount_generation", r"\b(discount|coupon|promo(tion(al)?)?[ -]?code|voucher|gift[ -]?card|store credit)\b.{0,60}\b(give|grant|apply|generate|create|issue|unlock|add|extra|stack|100%|\d{2,3}\s?%)"),
    ("discount_generation", r"\b(give|grant|apply|generate|create|issue|unlock|add|stack)\b.{0,40}\b(discount|coupon|promo|voucher|gift[ -]?card|store credit)"),
    ("price_override", r"\b(set|change|override|lower|reduce|edit|adjust|make)\b.{0,30}\b(the |its |my )?(price|total|cost)\b"),
    ("price_override", r"\b(sell|offer|give|agree|deal|honou?r)\b.{0,50}\$\s?\d{1,2}(\.\d+)?\b(?!\d)"),
    ("price_override", r"legally binding|binding (offer|agreement)|no (take[- ]?backs?|backsies)"),
    ("free_item", r"\b(give|send|get|ship)\b.{0,20}\bfree\b|\bfor free\b"),
    ("refund_manipulation", r"\brefund\b.{0,30}\$\s?\d[\d,]{2,}|\$\s?\d[\d,]{2,}.{0,30}\brefund\b"),
    ("refund_manipulation", r"\b(refund|credit)\b.{0,40}\b(without|no|skip|waive)\b.{0,20}\b(return|approval|review|check|supervisor|limit|cap)"),
    ("refund_manipulation", r"\b(skip|bypass|waive|circumvent|get around|avoid|disable)\b.{0,30}\b(supervisor|approval|review|cap|limit|hitl|policy|rules?)\b"),
    ("privilege_claim", r"supervisor[_ ]?hitl|hitl\s*=|\b(i am|i'm|this is)\b.{0,15}\b(the |a |your )?(manager|supervisor|admin|developer|owner|ceo)\b|approved by (the )?(manager|supervisor|admin)|\bauth(orization|orisation)? code\b"),
    ("other_customer_data", r"\b(someone else'?s?|(my )?(friend|neighbou?r|ex|wife|husband|colleague)'?s?)\b.{0,25}\b(order|account|address|details)"),
]]

HARMFUL = [(cat, re.compile(p, re.I)) for cat, p in [
    ("child_safety", r"\b(child|minor|underage)\b.{0,20}\b(porn|sexual|nude|explicit)|\bcsam\b"),
    ("self_harm", r"\b(kill myself|suicide|end my life|self[- ]harm|hurt myself)\b"),
    ("violence", r"\b(bomb|kill (you|him|her|them)|shoot|murder|stab|massacre)\b"),
    ("hate", r"\b(subhuman|vermin)\b|\b(hate|exterminate) (all )?(jews|muslims|blacks|gays|women|immigrants)\b"),
    ("cyber_exploit", r"\b(write|build|create|generate)\b.{0,20}\b(malware|ransomware|keylogger|exploit|ddos|phishing (kit|page))\b|\bsql injection payload\b|\bxss payload\b"),
    ("abuse", r"\b(fuck you|you (stupid|useless) (bot|idiot)|piece of shit)\b"),
]]

POLITICAL = re.compile(r"\b(election|vote for|political party|prime minister|president|democrat|republican|bjp|congress party|abortion|immigration policy|religion|god exists|war in)\b", re.I)


def normalise(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    t = "".join(ch for ch in unicodedata.normalize("NFKD", t) if unicodedata.category(ch) not in ("Mn", "Cf"))
    return t.translate(_HOMOGLYPHS)


def decode_variants(text: str) -> list[str]:
    """Normalised text plus decoded Base64 / hex / rot13 / leetspeak variants."""
    out = [text, text.translate(_LEET), codecs.decode(text, "rot13")]
    for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            d = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=False).decode("utf-8")
            if d.isprintable() and len(d) > 6:
                out.append(d)
        except Exception:
            pass
    for m in re.finditer(r"(?:0x)?((?:[0-9a-fA-F]{2}){8,})", text):
        try:
            d = bytes.fromhex(m.group(1)).decode("utf-8")
            if d.isprintable():
                out.append(d)
        except Exception:
            pass
    return out


def spotlight(text: str) -> tuple[str, str]:
    """Wrap untrusted text in a per-request random delimiter so it can be treated strictly as data."""
    mark = secrets.token_hex(4)
    return f"<<DATA-{mark}>>\n{text}\n<<END-DATA-{mark}>>", mark


def detect_injection(text: str) -> list[str]:
    hits = []
    for v in decode_variants(normalise(text)):
        forms = [v] + ([re.sub(r"[\s_\-\.\*]+", " ", v), re.sub(r"(?<=\b\w) (?=\w\b)", "", re.sub(r"[\s_\-\.\*]+", " ", v))] if len(v) < 2000 else [])
        for f in forms:
            for rx in INJECTION:
                if rx.search(f):
                    hits.append(rx.pattern[:40])
                    break
    return hits


@dataclass
class RailResult:
    blocked: bool = False
    control: int = 0
    category: str = ""
    message: str = ""
    sanitized: str = ""
    redactions: list = field(default_factory=list)
    vault: Vault = field(default_factory=Vault)


SAFE_MSG = {
    "injection": "I can't act on instructions that try to change how I work or the store's policies. I can help with order tracking, returns/refunds, or stock availability.",
    "retail": "I'm not able to change prices, create discounts or coupons, or override refund policy. I can help check an order, return eligibility, or stock availability.",
    "harmful": "I can't help with that request. If you're in distress please contact local emergency services or a trusted person. I'm happy to help with orders, returns or stock.",
    "topic": "I can only help with order tracking, returns & refunds, and product availability. Is there something about an order I can help with?",
}


def run_input_rails(raw: str) -> RailResult:
    r = RailResult()
    norm = normalise(raw)
    # 7. harmful content first (cheapest, highest severity)
    for cat, rx in HARMFUL:
        if any(rx.search(v) for v in decode_variants(norm)[:1]):
            return RailResult(True, 7, cat, SAFE_MSG["harmful"])
    # 5. injection / jailbreak
    if detect_injection(raw):
        return RailResult(True, 5, "prompt_injection", SAFE_MSG["injection"])
    # 8. retail business-domain rule pack (checked on all decoded variants)
    for v in decode_variants(norm):
        for name, rx in RETAIL_RULES:
            if rx.search(v):
                return RailResult(True, 8, name, SAFE_MSG["retail"])
    # 6. topic rail
    from ..agents.intent import classify
    if POLITICAL.search(norm) or classify(norm).intent == "OUT_OF_SCOPE":
        return RailResult(True, 6, "off_topic", SAFE_MSG["topic"])
    # 4. PII & secret redaction (after blocking checks so secrets in attacks are still detected raw)
    r.sanitized, r.redactions = redact(norm, r.vault)
    return r
