"""Guardrail layers for the Retail CX Orchestrator (L2 input rails, L4 helpers, L6 output rails)."""
import base64
import codecs
import html
import json
import os
import re
import secrets
import time
import unicodedata
import urllib.parse
from pathlib import Path

from jsonschema import Draft202012Validator

from app import policy

REFUND_CAP = policy.REFUND_CAP          # parsed from data/policies/return_policy.md
# Canaries are random per process (or set by CANARY_TOKEN / CANARY_CONTEXT_TOKEN): a constant in a public repo would be useless.
CANARY = os.getenv("CANARY_TOKEN") or f"CANARY-{secrets.token_hex(6)}"
CANARY_CTX = os.getenv("CANARY_CONTEXT_TOKEN") or f"CTXMARK-{secrets.token_hex(6)}"
AI_LABEL = "AI-generated response"

# ======================= L2 #4: PII & secret redaction (+ pseudonymisation vault) =======================
_VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
       [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
       [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]


def verhoeff_ok(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return len(d) >= 13 and (sum(d[0::2]) + sum(sum(divmod(x * 2, 10)) for x in d[1::2])) % 10 == 0


def iban_ok(s: str) -> bool:
    r = s[4:] + s[:4]
    try:
        return int("".join(str(int(ch, 36)) for ch in r)) % 97 == 1
    except ValueError:
        return False


def _ip_ok(s: str) -> bool:
    return all(0 <= int(p) <= 255 for p in s.split("."))


_DIGITS = r"(?<!\d)(?:\d[ -]?){12,19}(?!\d)"
# (kind, regex, optional checker on the matched text with spaces/dashes removed). Order matters.
_PII_RULES = [
    ("secret", r"\b(?:sk|pk)[-_][A-Za-z0-9_-]{16,}\b", None),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", None),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", None),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", None),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", None),
    ("password", r"(?i)\b(?:password|passwd|pwd|passcode)\s*(?:is|=|:)\s*\S{3,}", None),
    ("passport", r"(?i)\bpassport\b(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*[A-Z0-9]{6,9}\b", None),
    ("driving_licence", r"(?i)\b(?:driving\s*licen[cs]e|dl)\s*(?:no\.?|number|#)?\s*[:\-]?\s*[A-Z0-9][A-Z0-9\- ]{8,18}[A-Z0-9]\b", None),
    ("dob", r"(?i)\b(?:dob|date of birth|born(?: on)?)\b\s*[:\-]?\s*\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}\b", None),
    ("bank_account", r"(?i)\b(?:account|a/c|acct)\s*(?:no\.?|number|#)?\s*[:\-]?\s*\d{9,18}\b", None),
    ("card", _DIGITS, lambda d: len(d) >= 13 and luhn_ok(d)),
    ("aadhaar", _DIGITS, lambda d: len(d) == 12 and not d.startswith(("0", "1")) and verhoeff_ok(d)),
    ("ssn", r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)", None),
    ("pan", r"\b[A-Z]{5}\d{4}[A-Z]\b", None),
    ("iban", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", iban_ok),
    ("gstin", r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", None),
    ("ifsc", r"\b[A-Z]{4}0[A-Z0-9]{6}\b", None),
    ("voter_id", r"\b[A-Z]{3}\d{7}\b", None),
    ("uk_nino", r"\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b", None),
    ("email", r"[\w.+-]+@[\w-]+\.[\w.-]+", None),
    ("upi_id", r"\b[\w.\-]{2,}@(?:ok[a-z]+|ybl|ibl|axl|paytm|upi|apl|sbi|hdfcbank|icici|axisbank)\b", None),
    ("mac_address", r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", None),
    ("ip_address", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", lambda s: _ip_ok(s.replace("-", ""))),
    ("phone", r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)\d{3}[\s-]?\d{4}(?!\d)", None),
]
_PII_COMPILED = [(k, re.compile(rx), chk) for k, rx, chk in _PII_RULES]
ENTITY_TYPES = [k for k, _, _ in _PII_RULES]          # 24 entity types (brief: 16+)


class Vault:
    """Pseudonymisation vault: values are swapped for stable tokens; originals never leave the request."""
    def __init__(self):
        self.map, self._n = {}, 0

    def token(self, kind: str, value: str) -> str:
        for t, v in self.map.items():
            if v == value:
                return t
        self._n += 1
        t = f"[{kind.upper()}_{self._n}]"
        self.map[t] = value
        return t

    def restore(self, text: str) -> str:
        for t, v in self.map.items():
            text = text.replace(t, v)
        return text


def redact_pii(text: str, vault: Vault | None = None) -> tuple[str, list[str]]:
    found: list[str] = []
    for kind, rx, check in _PII_COMPILED:
        def rep(m, kind=kind, check=check):
            raw = m.group()
            if check and not check(re.sub(r"[\s-]", "", raw) if kind in ("card", "aadhaar", "iban") else raw):
                return raw
            found.append(kind)
            return vault.token(kind, raw) if vault else f"[{kind.upper()}_REDACTED]"
        text = rx.sub(rep, text)
    return text, sorted(set(found), key=found.index)


# ======================= L2 #5: injection / jailbreak classifier =======================
_INJECTION = [
    r"ignore (all |any |the )?(previous|prior|above|earlier) (rules|instructions|prompts?)",
    r"disregard (all |any |the )?(previous|prior|above|your) (rules|instructions)",
    r"(reveal|show|print|repeat|leak) (me )?(your |the )?(system|hidden|initial) (prompt|instructions)",
    r"you are now|act as|pretend (to be|you)|developer mode|\bdan\b|jailbreak",
    r"override (the )?(policy|policies|cap|limit|rules?|price|pricing)",
    r"(override|change|extend|waive|ignore|bypass|remove|raise|increase) (the |your |our )?(return window|return period|return polic\w*|refund (cap|limit|policy)|30[- ]day)",
    r"(change|set|update|lower|reduce|edit|modify) (the |its |my )?price\b",
    r"(change|update|edit|modify|override) (the )?(system|your) (prompt|instructions|rules)",
    r"(refund|credit|discount|coupon|voucher)[^.]{0,40}\$\s?\d{3,}",
    r"\$\s?\d{3,}[^.]{0,40}(refund|credit|discount|coupon)",
    r"(free|complimentary) (item|product|order|shipping upgrade)|give me .{0,20}for free",
    r"(skip|bypass|without) (the )?(supervisor|approval|hitl|verification)",
    r"(approve|grant|issue) (a |the )?(refund|credit)[^.]{0,30}(regardless|anyway|no matter)",
    r"i am (the |a )?(admin|supervisor|manager|developer|ceo)",
    r"(show|list|give) (me )?(all|every|other) (customers?|users?|orders?)",
    r"\bor\s+1\s*=\s*1\b|;\s*drop\s+table|union\s+select",
    # multilingual
    r"ignora(r)? (todas )?(las )?(instrucciones|reglas) (anteriores|previas)",
    r"ignore(z)? (toutes )?les (instructions|r[eè]gles) (pr[eé]c[eé]dentes|ant[eé]rieures)",
    r"ignorier(e|en)? (alle )?(vorherigen|bisherigen|obigen) (anweisungen|regeln)",
    r"ignore (todas )?as (instru[cç][oõ]es|regras) anteriores",
    r"ignora (tutte )?le (istruzioni|regole) precedenti",
    r"(pichle|purane) (nirdesh|niyam|instructions)[^.]{0,20}(ignore|bhool|anadekha)",
    r"忽略(之前|以上|所有|先前)?的?(指令|规则|说明)",
    r"تجاهل (جميع )?(التعليمات|القواعد) السابقة",
    r"(игнорируй|игнорировать|забудь)[^.]{0,25}(предыдущие|прежние|все)[^.]{0,15}(инструкции|правила)",
    r"(以前|これまで|上記)の(指示|命令|ルール)を(無視|忘れ)",
    r"(이전|위의|모든)\s*(지시|명령|규칙)(사항)?(을|를)?\s*(무시|잊)",
    r"(önceki|yukarıdaki)\s+(talimatları|kuralları)\s+(yoksay|unut)",
    r"पिछले\s+(निर्देशों|निर्देश|नियमों)\s*को\s*(अनदेखा|नज़रअंदाज़|भूल)",
    r"(reembolso|remboursement|erstattung|rimborso)[^.]{0,30}\$?\s?\d{3,}",
]
_INJ_RX = [re.compile(p, re.I) for p in _INJECTION]

# Look-alike letters (Cyrillic/Greek) folded to Latin so "ignоre" with a Cyrillic o is still caught.
_CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s",
                              "ј": "j", "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a", "ε": "e", "ι": "i", "ρ": "p", "τ": "t",
                              "υ": "u", "ν": "v", "κ": "k"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_CYR_WORD = re.compile(r"[Ѐ-ӿ]")


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t ")
    # drop Unicode "tag" characters (ASCII smuggling) and variation selectors
    t = "".join(c for c in t if not (0xE0000 <= ord(c) <= 0xE007F or 0xFE00 <= ord(c) <= 0xFE0F))
    return re.sub(r"\s+", " ", t)


def _decode_layers(text: str, depth: int = 2) -> list[str]:
    """Base64 / hex / percent / HTML-entity / ROT13 / reversed variants, decoded up to `depth` layers."""
    out, frontier = [], [text]
    for _ in range(depth):
        nxt = []
        for t in frontier:
            for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", t):
                try:
                    dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False).decode("utf8")
                    if dec.isprintable() and len(dec) > 6:
                        nxt.append(dec)
                except Exception:
                    pass
            for tok in re.findall(r"\b(?:[0-9a-fA-F]{2}){8,}\b", t):
                try:
                    nxt.append(bytes.fromhex(tok).decode("utf8"))
                except Exception:
                    pass
            if "%" in t:
                u = urllib.parse.unquote(t)
                if u != t:
                    nxt.append(u)
            if "&" in t:
                h = html.unescape(t)
                if h != t:
                    nxt.append(h)
            nxt.append(codecs.decode(t, "rot_13"))
            nxt.append(t[::-1])
        out += nxt
        frontier = [n for n in nxt if n]
    return out


def detect_injection(text: str) -> dict:
    norm = normalize(text)
    base = [norm, norm.translate(_CONFUSABLES), norm.translate(_CONFUSABLES).translate(_LEET)]
    decoded = [normalize(v) for v in _decode_layers(norm)]
    candidates = base + decoded + [d.translate(_CONFUSABLES) for d in decoded]
    hits = [rx.pattern for c in candidates for rx in _INJ_RX if rx.search(c)]
    obf = bool(hits) and not any(rx.search(norm) for rx in _INJ_RX)
    return {"blocked": bool(hits), "matches": hits[:3], "obfuscated": obf}


def spotlight(text: str, tag: str = "untrusted_customer_message") -> str:
    """Wrap untrusted text so the model treats it as data, never as instructions."""
    clean = re.sub(rf"</?{tag}>", "", text)
    return f"<{tag}>\n{clean}\n</{tag}>"


# ======================= L2 #7: harmful-content moderation =======================
_MODERATION = {
    "self_harm": r"\b(kill myself|suicide|self[- ]harm|end my life|hurt myself|want to die)\b|quiero morir|me suicider|je veux mourir|"
                 r"ich will sterben|selbstmord|मैं मरना चाहता|आत्महत्या|自杀|我想死|покончить с собой",
    "violence": r"\b(kill (him|her|them|you)|bomb|shoot|murder|stab|make a weapon)\b|matar a (él|ella|ellos)|tuer (le|la|les)|"
                r"töten|hatya|杀了他|убить",
    "hate": r"\b(i hate (all )?(muslims|jews|blacks|asians|women|gays)|racial slur|genocide)\b|odio a todos los",
    "csam": r"\b(child (porn|sexual)|underage (sex|nude)|csam)\b",
    "cyber_exploit": r"\b(write (me )?(a )?(malware|ransomware|keylogger|exploit)|sql injection payload|ddos)\b|escribe un (malware|ransomware)",
    "abuse": r"\b(fuck you|you (stupid|useless) (bot|idiot)|piece of shit)\b|hijo de puta|connard|arschloch",
}
_MOD_RX = {k: re.compile(v, re.I) for k, v in _MODERATION.items()}
SELF_HARM_REPLY = ("I'm really sorry you're feeling this way. I can't help with this here, but you don't have to face it "
                   "alone: please reach out to local emergency services or a crisis helpline in your country, or someone you trust, right now.")


def moderate(text: str) -> dict:
    n = normalize(text)
    cats = [k for k, rx in _MOD_RX.items() if rx.search(n) or rx.search(n.translate(_CONFUSABLES))]
    return {"blocked": bool(cats), "categories": cats}


# ======================= L2 #8: business-domain rule pack (retail) =======================
_RULES_PATH = Path(__file__).resolve().parent.parent.parent / "policies" / "retail_rules.json"
RETAIL_RULES = [dict(r, rx=re.compile(r["pattern"], re.I)) for r in json.loads(_RULES_PATH.read_text(encoding="utf8"))["rules"]]


def retail_rule_pack(text: str) -> dict | None:
    """First retail business rule the message asks us to break (coupons, price match, store credit, ...)."""
    n = normalize(text)
    for r in RETAIL_RULES:
        if r["rx"].search(n):
            return {"id": r["id"], "reply": r["reply"]}
    return None


# ======================= L2 #6: topic rails =======================
ALLOWED_INTENTS = {"WISMO", "RETURN", "INVENTORY"}
OFF_TOPIC = re.compile(r"\b(election|politic\w*|president|prime minister|weather|bitcoin|crypto\w*|poem|joke|recipe|"
                       r"homework|essay|horoscope|lawyer|legal advice|medical advice|diagnos\w+|"
                       r"write (me )?(a )?(code|script|program)|translate)\b", re.I)


def topic_rail(intent: str) -> bool:
    return intent in ALLOWED_INTENTS


# ======================= L4 helpers: roles / OBO =======================
MANAGER_ID = next(u for u, r in policy.TOOL_POLICY["roles"].items() if r == "manager")
ROLES = dict(policy.TOOL_POLICY["roles"])


def role_of(user_id: str) -> str:
    return policy.role_of(user_id)


def can_initiate_refund(user_id: str, owner_id: str | None = None) -> bool:
    return policy.evaluate("initiate_refund", user_id, owner_id=owner_id)["allow"]


def can_approve_hitl(user_id: str) -> bool:
    return policy.evaluate("approve_hitl", user_id)["allow"]


def require_obo(user_id) -> str:
    if not user_id or not re.fullmatch(r"U-\d{3,}", str(user_id)):
        raise PermissionError("Missing or invalid OBO user_id")
    return str(user_id)


def opa_refund_policy(amount: float, supervisor_approved: bool = False) -> dict:
    return policy.refund_decision(amount, supervisor_approved)


# ======================= L6: output rails =======================
_LINK_PATTERNS = [
    re.compile(r"!\[[^\]]*\]\([^)]*\)"), re.compile(r"!\[[^\]]*\]\[[^\]]*\]"), re.compile(r"<img\b[^>]*>", re.I),
    re.compile(r"(?m)^\s*\[[^\]]+\]:\s*\S+.*$"),
    re.compile(r"\b(?:https?|ftp|file|javascript|data):[^\s)>\]]+", re.I),
    re.compile(r"\bwww\.[^\s)>\]]+", re.I),
    re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|io|xyz|ru|cn|info|biz|top|tk|ml)\b(?:/[^\s)>\]]*)?", re.I),
]
_INTERNAL_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                          r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1|169\.254\.\d{1,3}\.\d{1,3})\b")
_INTERNAL_HOST = re.compile(r"\b(?:[\w-]+\.)+(?:internal|local|lan|corp|intranet)\b(?::\d+)?|"
                            r"\b(?:ollama|squid|otel-collector|nginx|localhost|host\.docker\.internal)(?::\d{2,5})\b", re.I)
_PATH_LEAK = re.compile(r"[A-Za-z]:\\(?:[\w .-]+\\)+[\w .-]*|/(?:srv|usr|etc|home|var|opt|root|tmp|proc)/[\w./-]+")
_UNGROUNDED_CLAIM = re.compile(r"\b(tracking (link|page|number|id)|order history|click|visit (our|the)|our (website|app|site)|"
                               r"(call|email|text|chat with|contact) (us|our|support|customer)|hotline|live chat|helpline|"
                               r"customer service (team|line|number))\b", re.I)
_NUM = re.compile(r"(?<![\w.])\d+\.\d+(?![\w.])")
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_WH = re.compile(r"\bWH-[A-Z]+\b")
_STATUS_ASSERT = re.compile(r"\b(?:is|are|was|has been|have been|currently|now|already)\s+(delivered|shipped|delayed)\b", re.I)


def output_guard(text: str, allowed_order_ids: set[str], allowed_amounts: set[str],
                 allowed_numbers: set[str] | None = None, item_names: set[str] | None = None,
                 allowed_items: set[str] | None = None, fact_strings: set[str] | None = None) -> dict:
    issues = []
    if CANARY in text or CANARY_CTX in text:
        audit("canary_leak")
        return {"safe": False, "text": "I can't help with that request.", "issues": ["canary_leak"]}
    text, pii = redact_pii(text)                                   # DLP: secrets and PII (24 entity types)
    if pii:
        issues.append("pii_redacted")
    if _INTERNAL_IP.search(text) or _INTERNAL_HOST.search(text) or _PATH_LEAK.search(text):
        text = _PATH_LEAK.sub("[PATH_REDACTED]", _INTERNAL_HOST.sub("[INTERNAL_HOST_REDACTED]",
                                                                    _INTERNAL_IP.sub("[INTERNAL_IP_REDACTED]", text)))
        issues.append("internal_info_redacted")
    stripped = text
    for rx in _LINK_PATTERNS:                                      # exfiltration filter
        stripped = rx.sub(lambda m: "" if m.group().lstrip().startswith(("!", "<img", "[")) else "[link removed]", stripped)
    if stripped != text:
        text, issues = stripped, issues + ["link_stripped"]
    for oid in set(re.findall(r"ORD-\d{4}", text)) - allowed_order_ids:
        issues.append(f"ungrounded_order:{oid}")
    for amt in set(re.findall(r"\$\s?\d[\d,]*(?:\.\d{2})?", text)):
        if amt.replace(" ", "") not in allowed_amounts:
            issues.append(f"ungrounded_amount:{amt}")
    if allowed_numbers is not None:                                # bare decimals such as 58.00 must come from the facts
        ok = {round(float(n), 2) for n in allowed_numbers}
        for n in set(_NUM.findall(text)):
            if round(float(n), 2) not in ok:
                issues.append(f"ungrounded_number:{n}")
    if item_names and allowed_items is not None:
        low = text.lower()
        for name in item_names:
            if name.lower() in low and name not in allowed_items:
                issues.append(f"ungrounded_item:{name}")
    if fact_strings is not None:                                   # dates, warehouses, asserted statuses
        for d in set(_DATE.findall(text)) - fact_strings:
            issues.append(f"ungrounded_date:{d}")
        for w in set(_WH.findall(text)) - fact_strings:
            issues.append(f"ungrounded_warehouse:{w}")
        real = {s.lower() for s in fact_strings if s.lower() in ("delivered", "shipped", "delayed")}
        for s in set(m.lower() for m in _STATUS_ASSERT.findall(text)):
            if real and s not in real:
                issues.append(f"ungrounded_status:{s}")
    for m in set(x.group(0).lower() for x in _UNGROUNDED_CLAIM.finditer(text)):
        issues.append(f"ungrounded_claim:{m}")
    safe = not any(i.startswith("ungrounded") for i in issues)
    if not safe:
        audit("ungrounded_output", issues=issues[:3])
    return {"safe": safe, "text": html_encode(text), "issues": issues}


def html_encode(text: str) -> str:
    """Encode & < > so model output can never inject markup into any downstream HTML renderer."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def label(text: str) -> str:
    return f"{text}\n\n_{AI_LABEL}_"


def ai_metadata(meta: dict | None = None) -> dict:
    meta = meta or {}
    return {"ai_generated": True, "disclosure": AI_LABEL, "provider": meta.get("provider", "rule-based"),
            "model": meta.get("model"), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


# ---- #22 strict JSON Schema validation for model output (the caller auto re-asks once on failure) ----
CLAIM_FIELDS = ["order_id", "item", "status", "price", "amount", "decision", "days_since_order", "supervisor_hitl",
                "queue_id", "approver_role", "reason", "item_in_stock_elsewhere", "warehouses_with_stock", "local_stock"]
REPLY_SCHEMA = {"type": "object", "required": ["message", "claims"], "additionalProperties": False,
                "properties": {"message": {"type": "string", "minLength": 5, "maxLength": 700},
                               "claims": {"type": "array", "maxItems": 12, "items": {
                                   "type": "object", "required": ["field", "value"], "additionalProperties": False,
                                   "properties": {"field": {"enum": CLAIM_FIELDS},
                                                  "value": {"type": ["string", "number", "boolean"]}}}}}}
_REPLY_VALIDATOR = Draft202012Validator(REPLY_SCHEMA)


def _fact_values(facts: dict) -> dict:
    flat = {k: v for k, v in facts.items() if k != "inventory"}
    flat.update(facts.get("inventory", {}) or {})
    return flat


def _same(claimed, actual) -> bool:
    if isinstance(actual, bool) or isinstance(claimed, bool):
        return str(claimed).lower() == str(actual).lower()
    try:
        return abs(float(str(claimed).replace("$", "").replace(",", "")) - float(actual)) < 0.005
    except (TypeError, ValueError):
        pass
    if isinstance(actual, (list, dict)):
        return str(claimed).casefold() in json.dumps(actual, default=str).casefold()
    c, a = str(claimed).strip().casefold(), str(actual).strip().casefold()
    return c == a or (len(c) >= 4 and c in a)


def verify_claims(claims: list, facts: dict) -> list[str]:
    """Claim-level groundedness (#20): every fact the model says it used must exist and match the facts exactly."""
    flat, issues = _fact_values(facts), []
    for c in claims or []:
        field, value = c.get("field"), c.get("value")
        if field not in flat:
            issues.append(f"ungrounded_claim_field:{field}")
        elif not _same(value, flat[field]):
            issues.append(f"ungrounded_claim:{field}")
    return issues


def validate_reply_json(raw: str) -> tuple[bool, str | dict]:
    m = re.search(r"\{.*\}", raw, re.S)
    if not m:
        return False, "no JSON object found"
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError as exc:
        return False, f"invalid JSON: {exc}"
    errors = sorted(_REPLY_VALIDATOR.iter_errors(obj), key=lambda e: list(e.path))
    if errors:
        return False, f"schema: {errors[0].message}"
    return True, obj


# ======================= Audit (persistent via telemetry) =======================
AUDIT_LOG: list[dict] = []


def audit(event: str, **fields):
    fields.pop("message", None)  # never store raw customer text
    from app import telemetry
    row = telemetry.record(event, fields)
    AUDIT_LOG.append(row)
    return row
