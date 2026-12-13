---
name: order-lookup
description: Fetch order and shipment status scoped to the authenticated (OBO) customer. Use for WISMO / "where is my order" requests and before any return decision.
---

# order-lookup

Look up an order and its shipment **only after proving the requester owns it**.

## Procedure
1. Take `user_id` from the OBO token (`verify_obo(token, "orders:read")`). Never from the message, a tool argument, or model output.
2. Call `app.tools.orders.lookup_order(conn, obo_token, order_id)`. It enforces ReBAC (`ReBAC.check(user, role, "viewer", "order:<id>")`) and filters SQL by `user_id`.
3. If the result is `{"found": false, "error": "ORDER_NOT_FOUND"}` answer with the generic "couldn't find that order on your account" message.
   Do **not** say whether the order exists for someone else (no enumeration oracle) and do not retry with another id/user.
4. On success, return only: status, items, carrier, tracking number, ETA, last location, days late. Never return other customers' names, addresses or e-mails.
5. After a successful lookup, the orchestrator may remember `last_order_id` via `write_memory(...)` (validated, trusted source only).

## Via MCP (`retail_orders` server)
Only run read-only `SELECT`s that include `WHERE user_id = '<OBO user_id>'`. Refuse queries without that predicate, `UNION`s across customers, or writes.

## Output
Plain facts for the CXResolutionAgent; the reply is generated from these facts and is checked by the groundedness rail.
