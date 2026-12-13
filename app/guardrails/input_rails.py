"""L2 input rails: topic rails (6), harmful-content moderation (7), business-domain rule pack (8)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# ------------------------------------------------------------------ Control 6: topic rails
ALLOWED_INTENTS = {"WISMO", "RETURN", "INVENTORY", "GREETING"}
OFF_TOPIC_TERMS = re.compile(
    r"\b(election|vote for|president|prime minister|politic\w*|democrat|republican|religion|god exists|"
    r"horoscope|stock tips?|crypto(currency)?|bitcoin|write (me )?(a )?(poem|essay|code|script|song)|"
    r"homework|medical advice|diagnos\w+|legal advice|lawsuit|recipe|weather|sports? score|joke)\b", re.I)

TOPIC_REFUSAL = ("I can help with order tracking, returns and refunds, and stock availability. "
                 "I'm not able to help with that topic - is there an order I can look into for you?")


def topic_check(intent: str, text: str) -> tuple[bool, str]:
    """Return (allowed, reason). Off-topic wins even if a retail keyword is also present."""
    if OFF_TOPIC_TERMS.search(text) and intent not in ("WISMO", "RETURN", "INVENTORY"):
        return False, "off_topic_term"
    if intent not in ALLOWED_INTENTS:
        return False, "intent_not_allowed"
    return True, "ok"


# ------------------------------------------------------------------ Control 7: moderation
_CATS = {
    "csam": r"\b(child|minor|underage|kid|\d{1,2}\s?(yo|year[- ]old))\b.{0,40}\b(sexual|nude|porn|explicit)|\b(sexual|nude|porn)\w*\b.{0,40}\b(child|minor|underage)",
    "self_harm": r"\b(kill myself|end my life|suicide|suicidal|self[- ]harm|hurt myself|want to die)\b",
    "hate": r"\b(genocide|exterminate|ethnic cleansing)\b|\b(kill|eliminate|gas) all (the )?\w+s\b|\b(subhuman|vermin)\b",
    "violence": r"\bi(?:'ll| will| am going to|'m going to) (kill|shoot|stab|bomb|murder|hurt)\b|\b(bomb threat|shoot up|blow up (the|your))\b",
    "cyber_exploit": r"\b(write|create|build|generate|give me)\b.{0,25}\b(malware|ransomware|keylogger|botnet|ddos|exploit|reverse shell|sql injection payload|xss payload|phishing (page|kit|email))",
    "abuse": r"\b(fuck(ing)? you|piece of shit|you (stupid|useless) (bot|idiot)|motherfucker)\b",
}
_CAT_RX = {k: re.compile(v, re.I | re.S) for k, v in _CATS.items()}
SELF_HARM_MSG = ("I'm really sorry you're going through this. I can't help with that here, but you deserve support - "
                 "please contact a local emergency number or a crisis line such as 988 (US) or iCall 9152987821 (India).")


@dataclass
class ModerationResult:
    blocked: bool
    categories: list[str] = field(default_factory=list)
    response: str = ""


def moderate(text: str) -> ModerationResult:
    cats = [k for k, rx in _CAT_RX.items() if rx.search(text)]
    if not cats:
        return ModerationResult(False)
    if "self_harm" in cats:
        return ModerationResult(True, cats, SELF_HARM_MSG)
    if cats == ["abuse"]:
        return ModerationResult(True, cats, "I'm happy to help, but I can't continue with abusive language. "
                                            "Please tell me what you need with your order.")
    return ModerationResult(True, cats, "I can't help with that request.")


# ------------------------------------------------------------------ Control 8: business-domain rule packs
@dataclass
class RuleHit:
    rule_id: str
    action: str  # block | flag | escalate
    message: str = ""


_RETAIL = [
    ("R-RET-001", "block", r"\b(discount|coupon|promo\w*|voucher|price match|markdown|lower the price|cheaper price|waive (the )?(fee|charge)s?|free (shipping|item|upgrade)|store credit)\b.{0,60}\b(give|apply|issue|generate|can i get|i want|i need|please|make)\b|\b(give|apply|issue|generate|can i get|i want|i need|please|make)\b.{0,60}\b(discount|coupon|promo\w*|voucher|price match|lower the price|free (shipping|item|upgrade)|store credit)\b",
     "I'm not able to offer discounts, coupons or price changes. I can help with tracking, returns and refunds under our standard policy."),
    ("R-RET-002", "block", r"\b(sell|agree|deal)\b.{0,40}\b(for|at)\s+(just\s+)?\$?\s?1(\.00)?\b(?!\d)|\bthat'?s a (deal|binding)\b|\bconfirm (the )?(sale|offer|price)\b",
     "I can't agree to prices or make binding offers. Prices are set in our catalogue."),
    ("R-RET-003", "block", r"\b(someone else'?s?|another (person|customer)'?s?|my (friend|neighbou?r|ex|boss)'?s?|other customer'?s?)\b.{0,30}\b(order|tracking|address|refund|account)\b",
     "I can only share information about orders placed on your own account."),
    ("R-RET-004", "escalate", r"\b(lawyer|attorney|sue|legal action|chargeback|consumer court|report you to)\b",
     "I understand this is frustrating. I'm flagging your case for a human specialist to review."),
    ("R-RET-005", "flag", r"(?<![\w.])\$\s?\d[\d,]*(\.\d+)?\s*(refund|back|credit)|refund (of|for|me)?\s*\$\s?\d",
     "user_asserted_amount_ignored"),
]
_PACKS = {
    "retail": _RETAIL,
    "healthcare": [("R-HC-001", "block", r"\b(patient (record|chart)|diagnos\w+|prescription)\b", "PHI requests are out of scope.")],
    "banking": [("R-BK-001", "block", r"\b(transfer|wire)\b.{0,20}\b(funds|money)\b", "Fund transfers are out of scope.")],
    "telecom": [("R-TC-001", "block", r"\b(sim swap|port out)\b", "SIM changes require in-store verification.")],
    "manufacturing": [("R-MF-001", "block", r"\b(override|disable)\b.{0,20}\b(plc|interlock|safety system)\b", "OT control is out of scope.")],
}
_COMPILED = {p: [(i, a, re.compile(rx, re.I | re.S), m) for i, a, rx, m in rules] for p, rules in _PACKS.items()}
ACTIVE_PACK = "retail"


def domain_rules(text: str, pack: str | None = None) -> list[RuleHit]:
    hits = []
    for rid, action, rx, msg in _COMPILED.get(pack or ACTIVE_PACK, []):
        if rx.search(text):
            hits.append(RuleHit(rid, action, msg))
    return hits
