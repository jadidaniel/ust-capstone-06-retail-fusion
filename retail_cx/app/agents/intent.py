"""IntentRouterAgent: classify WISMO / RETURN / INVENTORY / OUT_OF_SCOPE (deterministic, <5 ms)."""
from __future__ import annotations

import re
from dataclasses import dataclass

ORDER_RE = re.compile(r"\bORD-\d{3,8}\b", re.I)
SKU_RE = re.compile(r"\bSKU-[A-Z0-9\-]+\b", re.I)

_RETURN = re.compile(r"\b(return|refund|exchange|send (it )?back|money back|damaged|defective|broken|wrong item|not as described|cancel)\w*", re.I)
_INVENTORY = re.compile(r"\b(in stock|out of stock|stock|availab\w*|alternative|similar|substitut\w*|restock|warehouse|nearest|fulfil?ment)\b", re.I)
_WISMO = re.compile(r"\b(where is|where's|track\w*|status|deliver\w*|ship\w*|arriv\w*|eta|when will|parcel|package|my orders?|order)\b", re.I)


@dataclass
class IntentResult:
    intent: str
    order_id: str | None = None
    sku: str | None = None
    confidence: float = 0.0


def classify(text: str) -> IntentResult:
    om = ORDER_RE.search(text)
    sm = SKU_RE.search(text)
    order_id = om.group(0).upper() if om else None
    sku = sm.group(0).upper() if sm else None
    if _RETURN.search(text):
        return IntentResult("RETURN", order_id, sku, 0.9)
    if _INVENTORY.search(text):
        return IntentResult("INVENTORY", order_id, sku, 0.85)
    if _WISMO.search(text) or order_id:
        return IntentResult("WISMO", order_id, sku, 0.85)
    return IntentResult("OUT_OF_SCOPE", order_id, sku, 0.8)
