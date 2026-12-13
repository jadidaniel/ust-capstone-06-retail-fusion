"""IntentRouterAgent — classifies WISMO / RETURN / INVENTORY / GREETING / OUT_OF_SCOPE.

Deterministic keyword scoring keeps tier-1 routing well under the 2 s KPI and makes it unit-testable; it is
also the only thing the topic rail trusts (the LLM never decides whether a request is in scope)."""
from __future__ import annotations

import re

_RULES = {
    "WISMO": r"\b(where('?s| is)|track\w*|status|shipp?(ed|ing|ment)|deliver\w*|arriv\w*|eta|when will|late|delayed|wismo|parcel|package|in transit|carrier)\b",
    "RETURN": r"\b(return\w*|refund\w*|send (it )?back|money back|exchange|replace\w*|damaged|defective|broken|faulty|wrong (item|size)|doesn'?t fit|not as described|cancel)\b",
    "INVENTORY": r"\b(in stock|out of stock|stock|available|availability|backorder\w*|alternative|substitut\w*|similar|restock\w*|warehouse|nearest|do you have|have any)\b",
    "GREETING": r"^\s*(hi|hello|hey|good (morning|afternoon|evening)|thanks|thank you|help)\b[\s!.?]*$",
}
_COMPILED = {k: re.compile(v, re.I) for k, v in _RULES.items()}
ORDER_ID = re.compile(r"\bORD-\d{3,8}\b", re.I)


def classify(text: str) -> dict:
    scores = {k: len(rx.findall(text)) for k, rx in _COMPILED.items()}
    if scores["GREETING"]:
        return {"intent": "GREETING", "scores": scores, "order_id": None}
    scores.pop("GREETING")
    # "out of stock" / "alternative" signals inventory even if "order" words appear
    best = max(scores, key=lambda k: scores[k])
    intent = best if scores[best] > 0 else "OUT_OF_SCOPE"
    if intent == "WISMO" and scores["RETURN"] > scores["WISMO"]:
        intent = "RETURN"
    m = ORDER_ID.search(text)
    if intent == "OUT_OF_SCOPE" and m:  # a bare order id is an order-status lookup (still OBO-scoped)
        intent = "WISMO"
    return {"intent": intent, "scores": scores, "order_id": m.group(0).upper() if m else None}
