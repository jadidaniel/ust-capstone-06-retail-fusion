"""Manager HITL notification (Slack incoming webhook). Off unless SLACK_WEBHOOK_URL is set.
Messages carry only ids and amounts, never customer text or PII."""
import os

import httpx

from app import gateway


def notify_hitl(queue_id: int, order_id: str, amount: float, initiated_by: str) -> bool:
    url = os.getenv("SLACK_WEBHOOK_URL")
    if not url:
        return False
    try:
        gateway.assert_egress_allowed(url)
        r = httpx.post(url, json={"text": f"Refund approval needed: queue #{queue_id}, order {order_id}, "
                                          f"${amount:.2f}, requested by {initiated_by}."}, timeout=5.0)
        return r.status_code < 300
    except Exception:
        return False
