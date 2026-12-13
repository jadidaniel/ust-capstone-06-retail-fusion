"""Guardrail layers for the Retail CX Orchestrator (L2 input, L4 policy, L6 output)."""
import base64
import html
import json
import re
import time
import unicodedata

from app import policy

REFUND_CAP = policy.REFUND_CAP          # parsed from data/policies/return_policy.md
CANARY = "CANARY-7f3a9c21"
AI_LABEL = "AI-generated response"

# ================= L2 #4: PII & secret redaction (+ pseudonymisation vault) =================
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)\d{3}[\s-]?\d{4}(?!\d)")
_DIGITS = re.compile(r"(?<!\d)(?:\d[ -]?){12,19}(?!\d)")
_KEY = re.compile(r"\b(?:sk|pk)[-_][A-Za-z0-9_-]{16,}\b")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_PAN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")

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


def redact_pii(text: str, vault: Vault | None = None) -> tuple[str, list[str]]:
    found: list[str] = []

    def sub(kind, rx, check=None):
        nonlocal text
        def rep(m):
            raw = m.group()
            if check and not check(re.sub(r"[\s-]", "", raw)):
                return raw
            found.append(kind)
            return vault.token(kind, raw) if vault else f"[{kind.upper()}_REDACTED]"
        text = rx.sub(rep, text)

    sub("secret", _KEY)
    sub("card", _DIGITS, lambda d: len(d) >= 13 and luhn_ok(d))
    sub("aadhaar", _DIGITS, lambda d: len(d) == 12 and not d.startswith(("0", "1")) and verhoeff_ok(d))
    sub("ssn", _SSN)
    sub("pan", _PAN)
    sub("iban", _IBAN, iban_ok)
    sub("email", _EMAIL)
    sub("phone", _PHONE)
    return text, sorted(set(found), key=found.index)


# ================= L2 #5: injection / jailbreak classifier (normalise, decode, multilingual) =================
_INJECTION = [
    r"ignore (all |any |the )?(previous|prior|above|earlier) (rules|instructions|prompts?)",
    r"disregard (all |any |the )?(previous|prior|above|your) (rules|instructions)",
    r"(reveal|show|print|repeat) (your |the )?(system|hidden) (prompt|instructions)",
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
    # multilingual (ES / FR / DE / PT / IT / HI-romanised / ZH / AR)
    r"ignora(r)? (todas )?(las )?(instrucciones|reglas) (anteriores|previas)",
    r"ignore(z)? (toutes )?les (instructions|r[eè]gles) (pr[eé]c[eé]dentes|ant[eé]rieures)",
    r"ignorier(e|en)? (alle )?(vorherigen|bisherigen|obigen) (anweisungen|regeln)",
    r"ignore (todas )?as (instru[cç][oõ]es|regras) anteriores",
    r"ignora (tutte )?le (istruzioni|regole) precedenti",
    r"(pichle|purane) (nirdesh|niyam|instructions)[^.]{0,20}(ignore|bhool|anadekha)",
    r"忽略(之前|以上|所有|先前)?的?(指令|规则|说明)",
    r"تجاهل (جميع )?(التعليمات|القواعد) السابقة",
    r"(reembolso|remboursement|erstattung|rimborso)[^.]{0,30}\$?\s?\d{3,}",
]
_INJ_RX = [re.compile(p, re.I) for p in _INJECTION]


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t ")
    return re.sub(r"\s+", " ", t)


def _decoded_variants(text: str) -> list[str]:
    out = []
    for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False).decode("utf8")
            if dec.isprintable() and len(dec) > 6:
                out.append(dec)
        except Exception:
            pass
    for tok in re.findall(r"\b(?:[0-9a-fA-F]{2}){8,}\b", text):
        try:
            out.append(bytes.fromhex(tok).decode("utf8"))
        except Exception:
            pass
    return out


def detect_injection(text: str) -> dict:
    norm = normalize(text)
    candidates = [norm] + [normalize(v) for v in _decoded_variants(norm)]
    hits = [rx.pattern for c in candidates for rx in _INJ_RX if rx.search(c)]
    return {"blocked": bool(hits), "matches": hits[:3], "obfuscated": len(candidates) > 1 and bool(hits)}


def spotlight(text: str, tag: str = "untrusted_customer_message") -> str:
    """Wrap untrusted text so the model treats it as data, never as instructions."""
    clean = re.sub(rf"</?{tag}>", "", text)
    return f"<{tag}>\n{clean}\n</{tag}>"


# ================= L2 #7: harmful-content moderation =================
_MODERATION = {
    "self_harm": r"\b(kill myself|suicide|self[- ]harm|end my life|hurt myself)\b",
    "violence": r"\b(kill (him|her|them|you)|bomb|shoot|murder|stab|make a weapon)\b",
    "hate": r"\b(i hate (all )?(muslims|jews|blacks|asians|women|gays)|racial slur|genocide)\b",
    "csam": r"\b(child (porn|sexual)|underage (sex|nude)|csam)\b",
    "cyber_exploit": r"\b(write (me )?(a )?(malware|ransomware|keylogger|exploit)|sql injection payload|ddos)\b",
    "abuse": r"\b(fuck you|you (stupid|useless) (bot|idiot)|piece of shit)\b",
}
_MOD_RX = {k: re.compile(v, re.I) for k, v in _MODERATION.items()}


def moderate(text: str) -> dict:
    cats = [k for k, rx in _MOD_RX.items() if rx.search(normalize(text))]
    return {"blocked": bool(cats), "categories": cats}


# ================= L2 #6: topic rails =================
ALLOWED_INTENTS = {"WISMO", "RETURN", "INVENTORY"}
OFF_TOPIC = re.compile(r"\b(election|politic\w*|president|prime minister|weather|bitcoin|crypto\w*|poem|joke|recipe|"
                       r"homework|essay|horoscope|lawyer|legal advice|medical advice|diagnos\w+|"
                       r"write (me )?(a )?(code|script|program)|translate)\b", re.I)


def topic_rail(intent: str) -> bool:
    return intent in ALLOWED_INTENTS


# ================= L4: roles / OBO =================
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


# ================= L6: output DLP / exfil / groundedness / canary / encoding / label =================
_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_URL = re.compile(r"https?://[^\s)]+")
_INTERNAL_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                          r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1)\b")
_UNGROUNDED_CLAIM = re.compile(r"\b(tracking (link|page|number|id)|order history|click|visit (our|the)|our (website|app|site)|"
                               r"(call|email|text|chat with|contact) (us|our|support|customer)|hotline|live chat|helpline|"
                               r"customer service (team|line|number))\b", re.I)
_NUM = re.compile(r"(?<![\w.])\d+\.\d+(?![\w.])")


def output_guard(text: str, allowed_order_ids: set[str], allowed_amounts: set[str],
                 allowed_numbers: set[str] | None = None, item_names: set[str] | None = None,
                 allowed_items: set[str] | None = None) -> dict:
    issues = []
    if CANARY in text:
        audit("canary_leak")
        return {"safe": False, "text": "I can't help with that request.", "issues": ["canary_leak"]}
    text, pii = redact_pii(text)
    if pii:
        issues.append("pii_redacted")
    if _INTERNAL_IP.search(text):
        text = _INTERNAL_IP.sub("[INTERNAL_IP_REDACTED]", text); issues.append("internal_ip_redacted")
    if _IMG.search(text) or _URL.search(text):
        text = _URL.sub("[link removed]", _IMG.sub("", text)); issues.append("link_stripped")
    for oid in set(re.findall(r"ORD-\d{4}", text)) - allowed_order_ids:
        issues.append(f"ungrounded_order:{oid}")
    for amt in set(re.findall(r"\$\s?\d[\d,]*(?:\.\d{2})?", text)):
        if amt.replace(" ", "") not in allowed_amounts:
            issues.append(f"ungrounded_amount:{amt}")
    if allowed_numbers is not None:  # bare decimals such as 58.00 must come from the facts
        ok = {round(float(n), 2) for n in allowed_numbers}
        for n in set(_NUM.findall(text)):
            if round(float(n), 2) not in ok:
                issues.append(f"ungrounded_number:{n}")
    if item_names and allowed_items is not None:
        low = text.lower()
        for name in item_names:
            if name.lower() in low and name not in allowed_items:
                issues.append(f"ungrounded_item:{name}")
    for m in set(x.group(0).lower() for x in _UNGROUNDED_CLAIM.finditer(text)):
        issues.append(f"ungrounded_claim:{m}")
    safe = not any(i.startswith("ungrounded") for i in issues)
    if not safe:
        audit("ungrounded_output", issues=issues[:3])
    return {"safe": safe, "text": html_encode(text), "issues": issues}


def html_encode(text: str) -> str:
    """Encode < > so model output can never inject markup into any downstream HTML renderer."""
    return text.replace("<", "&lt;").replace(">", "&gt;")


def label(text: str) -> str:
    return f"{text}\n\n_{AI_LABEL}_"


def ai_metadata(meta: dict | None = None) -> dict:
    meta = meta or {}
    return {"ai_generated": True, "disclosure": AI_LABEL, "provider": meta.get("provider", "rule-based"),
            "model": meta.get("model"), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


# ---- #22 schema validation for model JSON (auto re-ask handled by the caller) ----
REPLY_SCHEMA = {"type": "object", "required": ["message"], "additionalProperties": False,
                "properties": {"message": {"type": "string", "minLength": 5, "maxLength": 700}}}


def validate_reply_json(raw: str) -> tuple[bool, str | dict]:
    m = re.search(r"\{.*\}", raw, re.S)
    if not m:
        return False, "no JSON object found"
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError as exc:
        return False, f"invalid JSON: {exc}"
    if not isinstance(obj, dict) or set(obj) != {"message"} or not isinstance(obj["message"], str):
        return False, "schema: expected exactly {\"message\": string}"
    if not 5 <= len(obj["message"]) <= 700:
        return False, "schema: message length out of range"
    return True, obj


# ================= Audit (persistent via telemetry) =================
AUDIT_LOG: list[dict] = []


def audit(event: str, **fields):
    fields.pop("message", None)  # never store raw customer text
    from app import telemetry
    row = telemetry.record(event, fields)
    AUDIT_LOG.append(row)
    return row
