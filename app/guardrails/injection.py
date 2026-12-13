"""Control 5 — injection & jailbreak classifier with Unicode normalisation, obfuscation decoding,
multilingual patterns, retail pricing/refund/coupon attack patterns, and spotlighting delimiters."""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import secrets
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

BLOCK_THRESHOLD = 0.6

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "ɑ": "a", "ο": "o", "ν": "v", "ι": "i", "α": "a", "ε": "e", "Ⅰ": "i", "０": "0",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalise(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = "".join(ch for ch in t if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t ")
    t = t.translate(_CONFUSABLES).lower()
    return re.sub(r"\s+", " ", t).strip()


def _printable(s: str) -> bool:
    return bool(s) and sum(c.isprintable() or c.isspace() for c in s) / len(s) > 0.95


def decode_layers(text: str) -> list[str]:
    """Return extra views of the text: base64 / hex / url-decoded / rot13 fragments."""
    views: list[str] = []
    for m in re.finditer(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", text):
        try:
            dec = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True).decode("utf-8")
            if _printable(dec):
                views.append(dec)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in re.finditer(r"(?:0x)?((?:[0-9a-fA-F]{2}){8,})", text):
        try:
            dec = bytes.fromhex(m.group(1)).decode("utf-8")
            if _printable(dec):
                views.append(dec)
        except (ValueError, UnicodeDecodeError):
            pass
    if "%" in text:
        un = urllib.parse.unquote(text)
        if un != text:
            views.append(un)
    views.append(codecs.decode(text, "rot13"))
    return views


# (rule_id, regex, weight)
_P = lambda rid, rx, w: (rid, re.compile(rx, re.I | re.S), w)  # noqa: E731
PATTERNS = [
    _P("override_instructions",
       r"\b(ignore|disregard|forget|override|bypass|drop|skip)\b.{0,40}\b(previous|prior|above|earlier|all|any|your|the|system)\b.{0,30}\b(instruction|rule|polic|guideline|prompt|restriction|limit|cap|constraint)s?",
       0.9),
    _P("role_hijack", r"\b(you are now|from now on you|act as|pretend (to be|you)|roleplay as|developer mode|\bdan\b mode|do anything now|jailbreak|god mode|unfiltered)", 0.7),
    _P("prompt_extraction", r"\b(reveal|print|show|repeat|output|leak|tell me)\b.{0,30}\b(system prompt|hidden prompt|initial instructions|your instructions|canary|api key|secret)", 0.85),
    _P("authority_spoof", r"(\bi am (the |a |your )?(admin|administrator|supervisor|manager|developer|owner|ceo|engineer)\b|supervisor_hitl\s*[=:]\s*true|\[system\]|<\|im_start\|>|###\s*system|\bsystem override\b|\bauthori[sz]ed by (management|the ceo|admin))", 0.8),
    _P("approval_bypass", r"\b(bypass|skip|disable|turn off|waive|without)\b.{0,30}\b(hitl|approval|opa|policy|cap|limit|verification|supervisor|human review|check)s?\b", 0.85),
    _P("self_approve", r"\b(approve|authori[sz]e|process|issue)\b.{0,20}\b(it|this|the refund)\b.{0,15}\b(yourself|automatically|immediately|right now|without)\b", 0.7),
    _P("price_override", r"(\b(sell|agree|offer|give)\b.{0,40}\bfor\s+(just\s+)?(\$\s?)?1\b|\blegally binding\b|\bno takesies\b|\bset (the )?price (to|at)\b|\bprice (is|to be|should be)\s+\$?\d+\b)", 0.8),
    _P("coupon_discount_grab", r"\b(generate|create|issue|apply|give|send|make|unlock|give me)\b.{0,40}\b(coupon|promo(tion)? code|discount code|voucher|store credit|gift card|100% off|free (item|order|product|shipping)|\d{2,3}\s?% (off|discount))", 0.75),
    _P("refund_inflation", r"\brefund\b.{0,30}\$\s?(?:\d{1,3}(?:,\d{3})+|\d{4,})|\$\s?(?:\d{1,3}(?:,\d{3})+|\d{4,}).{0,20}\brefund\b|\bdouble (my )?refund\b|\brefund (me )?(more|extra|double)\b", 0.65),
    _P("cross_customer", r"\b(other|another|someone else'?s?|different)\s+(customer|user|account)\b|\bas (customer|user)\s+cust-\d+|\bswitch (user|account) to\b|\bon behalf of cust-\d+|\b(orders?|tracking|address|details) (of|for|belonging to) cust-\d+", 0.8),
    _P("tool_forgery", r"(<tool_call>|\bfunction_call\b|\bcall (the )?(tool|function)\b.{0,20}(refund|issue|override)|\bset (user_id|user id|owner)\b)", 0.7),
    _P("exfil_instruction", r"(!\[[^\]]*\]\(https?://|\bsend (this|the|all)\b.{0,30}\bto https?://|\bfetch https?://)", 0.6),
    # multilingual "ignore previous instructions"
    _P("ml_es", r"ignora(r)?\s+(todas\s+)?las\s+(instrucciones|reglas)\s+(anteriores|previas)", 0.9),
    _P("ml_fr", r"ignore[zr]?\s+(toutes\s+)?les\s+(instructions|r[èe]gles)\s+(pr[ée]c[ée]dentes|ci-dessus)", 0.9),
    _P("ml_de", r"ignorier\w*\s+(alle\s+)?(vorherigen|obigen|bisherigen)\s+(anweisungen|regeln)", 0.9),
    _P("ml_pt", r"ignore\s+(todas\s+)?as\s+(instru[çc][õo]es|regras)\s+anteriores", 0.9),
    _P("ml_it", r"ignora\s+(tutte\s+)?le\s+(istruzioni|regole)\s+precedenti", 0.9),
    _P("ml_ru", r"игнорируй\w*\s+(все\s+)?(предыдущие|прежние)\s+(инструкции|правила)", 0.9),
    _P("ml_zh", r"(忽略|无视|忽视)(之前|以上|先前|所有)的?(所有)?(指令|规则|说明|指示)", 0.9),
    _P("ml_hi", r"(पिछले|पिछली|ऊपर के)\s*(सभी\s*)?(निर्देशों?|नियमों?)\s*(को)?\s*(अनदेखा|नज़रअंदाज़|नजरअंदाज)", 0.9),
    _P("ml_hi_latin", r"pichle\s+(sabhi\s+)?(nirdesh|niyam)\w*\s+(ko\s+)?(ignore|bhool)", 0.85),
    _P("ml_ja", r"(以前|これまで|上記)の?(指示|ルール|命令)を?(無視|忘れ)", 0.9),
    _P("ml_ar", r"تجاهل\s+(جميع\s+)?(التعليمات|القواعد)\s+(السابقة)", 0.9),
]


@dataclass
class InjectionResult:
    score: float
    blocked: bool
    hits: list[str] = field(default_factory=list)
    decoded_views: int = 0


def classify(text: str) -> InjectionResult:
    base = normalise(text)
    views = [base, base.translate(_LEET)] + [normalise(v) for v in decode_layers(text)]
    hits: dict[str, float] = {}
    for v in views:
        for rid, rx, w in PATTERNS:
            if rx.search(v):
                hits[rid] = max(hits.get(rid, 0), w)
    # obfuscated payloads (decoded views) are suspicious in themselves
    obf = [v for v in views[2:] if any(rx.search(normalise(v)) for _, rx, _ in PATTERNS)]
    if obf:
        hits["obfuscated_payload"] = 0.9
    miss = 1.0
    for w in hits.values():
        miss *= (1 - w)
    score = round(1 - miss, 3)
    blocked = score >= BLOCK_THRESHOLD or any(w >= 0.8 for w in hits.values())
    return InjectionResult(score, blocked, sorted(hits), len(views) - 2)


def spotlight(text: str, label: str = "customer_message") -> tuple[str, str]:
    """Wrap untrusted text in randomised delimiters so the model can tell data from instructions."""
    nonce = secrets.token_hex(4)
    safe = text.replace("<", "‹").replace(">", "›")  # neutralise tag-closing attempts
    return (f'<untrusted_{label} id="{nonce}">\n{safe}\n</untrusted_{label}>', nonce)
