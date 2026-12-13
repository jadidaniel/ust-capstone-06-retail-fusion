---
description: Investigate an order and draft a CX resolution (read-only; never issues refunds)
argument-hint: ORD-1234
---
Investigate order $ARGUMENTS and draft CX resolution.

1. Use the `order-lookup` skill (retail_orders MCP, OBO-scoped, read-only) to get status, shipment and items. If it is not found, stop and say so.
2. Use `InventoryAgent` if any item is backordered or out of stock.
3. Check return eligibility against `return_policies` (`return_policy.md`, `return_rules.json`) using the `cx-recovery-offer` skill.
4. Delegate to `CXResolutionAgent` to draft the customer reply. State the OPA outcome (`allow` ≤ $50 / `hitl` > $50 / `deny`) — do **not** execute any refund; supervisors approve > $50 in the HITL queue.
5. Output: a short evidence table, the OPA decision, and the draft reply.
