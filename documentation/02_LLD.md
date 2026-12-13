# 02. Low-Level Design (LLD)

## 1. Repository layout

```
app/
  api.py                 FastAPI routes
  auth.py                local OIDC-style IdP, signed tokens
  gateway.py             RateLimiter, Budget, CircuitBreaker, egress allowlist, ZDR headers
  llm_router.py          call_llm(): Claude first, Ollama fallback
  orchestrator.py        LangGraph pipeline, handle(), handle_token()
  policy.py              policy parsing, evaluate(), refund_decision(), ReBAC
  rag.py                 PolicyIndex (ChromaDB), sanitise(), policy_context()
  data.py                SQLite access, refunds, HITL queue
  memory.py              validated memory, erase()
  telemetry.py           OTel spans, audit_log, Sigma events
  notify.py              optional Slack webhook
  config.py              startup validation (GUARDRAILS_MODE=FULL_PRODUCTION enforcement)
  agents/agents.py       IntentRouterAgent, InventoryAgent, CXResolutionAgent
  guardrails/middleware.py   L2 + L6 controls, schema validation, audit()
  guardrails/mcp_guard.py    MCP pinning + description scan
mcp_servers/               retail_orders_server.py, return_policies_server.py (read-only MCP servers)
policies/                tool_policy.json, rebac_model.json, mcp_manifest.json
data/                    retail_orders.db/.csv, policies/*.md, users.db (generated)
ui/streamlit_app.py      UI
scripts/seed_users.py    demo users; scripts/hooks/*.py Claude Code hooks
tests/                   pytest suites
deploy/                  nginx.conf, squid.conf, otel-collector.yaml
Dockerfile, docker-compose.prod.yml, .github/workflows/ci.yml
```

## 2. Orchestration pipeline (`app/orchestrator.py`)

LangGraph `StateGraph` over a `State` TypedDict. Nodes run in order; any node may set `result` to stop the run (a conditional edge routes to END).

| Node | Function | Stops the run when |
|---|---|---|
| `rate` | `n_rate` | per-user limit exceeded (`blocked="rate_limit"`) |
| `input` | `n_input` | moderation hit (`moderation`) or injection (`injection`) |
| `route` | `n_route` | intent is OUT_OF_SCOPE (`topic`) |
| `stock_or_list` | `n_stock_or_list` | no order id in message: answers stock questions, or lists own orders |
| `resolve` | `n_resolve` | order not visible to caller ("can't find"); otherwise decides, queues or executes refund |
| `phrase` | `n_phrase` | never |
| `output` | `n_output` | always ends the run with the final reply |

Each node is wrapped in an OpenTelemetry span `cx.<node>` and the whole request in `cx.request`.

Entry points:
- `handle(current_user_id, message, use_llm=True, today=None)`: trusted path. The user id must already be verified.
- `handle_token(token, message, ...)`: verifies the signed token, requires the `chat` scope, then calls `handle` with the `sub` claim.

Result dictionary (stable contract): `reply`, `intent`, `blocked`, `decision`, `llm`, `dlp_issues`, `hitl_queue_id`, `pii_redacted`, `stock`, `ai` (AI-disclosure metadata).

## 3. Agents (`app/agents/agents.py`)

### IntentRouterAgent.classify(message) -> str
1. If the off-topic regex matches (politics, weather, poems, code requests, legal/medical advice, and similar) return `OUT_OF_SCOPE`.
2. Otherwise first matching rule wins in this order: `RETURN`, `INVENTORY`, `WISMO`; no match gives `OUT_OF_SCOPE`.

### InventoryAgent
- `alternatives(order)`: other warehouses holding the same item, plus warehouses with the most total stock.
- `stock_for(message)`: matches item names in the message; returns `{items, stock, catalog}`.

### CXResolutionAgent
- `decide(order, today, kind)`: deterministic. Order of checks:
  1. kind WISMO gives `status_info`.
  2. `data.refund_state(order_id)` is `refunded`/`pending` gives `already_refunded`/`already_pending`.
  3. status not Delivered gives `replacement_or_wait`.
  4. days since order > `RETURN_WINDOW_DAYS` (30) gives `not_eligible`.
  5. else `policy.refund_decision(price)`: `auto_approved` (<= cap) or `pending_supervisor_hitl` (> cap).
- `phrase(facts, use_llm, customer_message, policy_ctx, user)`: builds a prompt with the facts, retrieved policy excerpts (spotlighted) and the customer message (spotlighted). Calls the LLM, validates the JSON reply (`{"message": str}`), and re-asks once on schema failure. Falls back to `template(facts)` when the LLM is off, fails, or fails validation twice.
- `template(facts)`: fixed safe wording for every decision. It never contains links or contact channels (enforced by a test).

The system prompt embeds the canary token and instructs the model to treat tagged text as data.

## 4. Policy engine (`app/policy.py`)

| Item | Detail |
|---|---|
| Single source of truth | `data/policies/return_policy.md`: `Return window: **30 days**` and `**<= $50.00**` are parsed at import (`RETURN_WINDOW_DAYS`, `REFUND_CAP`). Import fails loudly if either is missing. |
| Roles | `policies/tool_policy.json` `roles` map (only U-101 manager); everyone else is `customer`. There is no supervisor role. |
| `evaluate(action, user_id, owner_id=None, audience=None)` | Default deny. Walks the rules; returns `{allow, rule, role}`. Scope `own` requires `owner_id == user_id`. |
| `refund_decision(amount, supervisor_approved=False)` | `auto_approved` if <= cap; `pending_supervisor_hitl` if above; `supervisor_approved` after human approval; `deny` for negative amounts. |
| `rebac_check(db, user, relation, order_id)` | OpenFGA-style tuples derived from the orders table plus the role map. Only the owner may `owner`/`viewer`/`refund_initiator`; no role may act on another customer's order. |

Actions defined in `tool_policy.json`: `track_order` (own), `stock_check` (public), `initiate_refund` (own, any customer), `approve_hitl` (manager only), `read_policy_doc` (audience `all`, or `internal` for the manager). The identifier `supervisor_hitl` and decision `pending_supervisor_hitl` are kept from the brief; they mean "human approval required".

## 5. Guardrails (`app/guardrails/middleware.py`)

| Function | Purpose |
|---|---|
| `redact_pii(text, vault=None)` | Redacts secrets, cards (Luhn), Aadhaar (Verhoeff), SSN, PAN, IBAN (mod-97), email, phone. With a `Vault`, replaces values with stable tokens (`[EMAIL_1]`) kept only in memory. Returns `(text, kinds_found)`. |
| `detect_injection(text)` | Unicode NFKC normalisation, strips zero-width/control characters, decodes Base64 and hex, then runs about 30 patterns incl. Spanish, French, German, Portuguese, Italian, Hindi (romanised), Chinese and Arabic. |
| `spotlight(text, tag)` | Wraps untrusted text in tags and removes any attempt to close the tag early. |
| `moderate(text)` | Regex categories: self-harm, violence, hate, CSAM, cyber-exploit generation, abuse. |
| `output_guard(text, order_ids, amounts, numbers, item_names, allowed_items)` | Canary leak, PII/secret/internal-IP redaction, link/image removal, groundedness (order ids, `$` amounts, bare decimals, item names, invented channels), HTML encoding of `<` `>`. Returns `{safe, text, issues}`. |
| `validate_reply_json(raw)` | Strict schema check for the model reply. |
| `label()`, `ai_metadata()` | Visible AI label and machine-readable disclosure. |
| `audit(event, **fields)` | Drops raw message text, writes to `telemetry.record()`. |

## 6. Gateway controls (`app/gateway.py`, `app/llm_router.py`)

- `RateLimiter(max_per_min)`: sliding 60 s window per key (default 30/min, `RATE_LIMIT_PER_MIN`).
- `Budget(max_calls, max_tokens)`: daily per-user counters (`DAILY_CALL_BUDGET`, `DAILY_TOKEN_BUDGET`).
- `CircuitBreaker(threshold=3, reset_s=30)`: states `closed`, `open`, `half-open`.
- `assert_egress_allowed(url)`: host must be localhost/ollama or in `ANTHROPIC_BASE_URL`, `OLLAMA_BASE_URL`, `EGRESS_ALLOWLIST`.
- `zdr_headers()`: sends `X-Data-Retention: zero` and `anthropic-zdr: true` when `ZDR_MODE=true` (default). Honoured only if the gateway implements them.

`call_llm(system, user, max_tokens, allow_claude, timeout, user)`:
1. If a key exists and the breaker allows and the budget allows: call Claude (20 s timeout, no retries, no `temperature`). On success reset the breaker and charge the budget. On failure record a breaker failure and remember the reason.
2. Call Ollama `/api/chat` (110 s timeout, `keep_alive` 30 m) and return it with `fallback_reason`.
3. If both fail raise `RuntimeError` (the agent then uses the template).

## 7. Sequence: customer asks about their order

```mermaid
sequenceDiagram
  participant UI
  participant API as orchestrator.handle_token
  participant G as guardrails
  participant D as data
  participant L as llm_router
  UI->>API: token + "Where is ORD-1009?"
  API->>API: verify token, scope chat
  API->>G: rate, redact, moderate, injection
  API->>API: intent WISMO
  API->>D: get_order_for(ORD-1009, user): ReBAC + tool policy
  D-->>API: order (own) or None
  API->>L: call_llm(facts, spotlighted message, policy excerpts)
  L-->>API: JSON {"message": ...} (Claude, else Ollama, else template)
  API->>G: output_guard (DLP, groundedness, encode)
  API-->>UI: reply + ai metadata; audit event written
```

## 8. Refund state machine

```mermaid
stateDiagram-v2
  [*] --> None
  None --> Refunded: price <= cap (auto, started by the owner)
  None --> Pending: price > cap (queued, started by the owner)
  Pending --> Refunded: manager approves (refund row written)
  Pending --> Rejected: manager rejects
  Rejected --> None: new request allowed
  Refunded --> [*]
```
`data.refund_state(order_id)` returns `refunded` if a refunds row exists or an old queue item was approved, `pending` if a queue item is pending, else `None`. The refunds table has `UNIQUE(order_id)`, so a second refund cannot be recorded.

## 9. Authentication (`app/auth.py`)

- Users in `users.db`: PBKDF2-HMAC-SHA256, 200,000 iterations, random 16-byte salt.
- `authenticate(user, password)` compares hashes in constant time and treats unknown users the same as bad passwords.
- Token = `base64url(header).base64url(claims).base64url(HMAC-SHA256)`. Claims: `iss`, `sub`, `role`, `scope`, `iat`, `exp` (default 8 h), `jti`.
- `verify_token` checks signature, issuer and expiry. The HMAC secret comes from `AUTH_SECRET` or a generated `data/.auth_secret`.

## 10. Telemetry (`app/telemetry.py`)

- Spans: custom JSONL exporter to `<LOG_DIR>/otel_spans.jsonl`; OTLP export is added when `OTEL_EXPORTER_OTLP_ENDPOINT` is set and the exporter package is installed.
- Audit: table `audit_log` in `AUDIT_DB` (event, user, JSON data, `erased` flag).
- SIEM: events in a catalogue (`SIGMA`) also append to `<LOG_DIR>/security_events.jsonl` with `rule_id`, `level`, `tags`.

| Event | Rule id | Level |
|---|---|---|
| `blocked_injection` | retail-llm-prompt-injection | high |
| `blocked_moderation` | retail-harmful-content | medium |
| `obo_denied` | retail-obo-violation | high |
| `refund_initiation_denied` | retail-refund-role-violation | medium |
| `hitl_decision_denied` | retail-hitl-approval-violation | high |
| `canary_leak` | retail-system-prompt-leak | critical |
| `rate_limited` | retail-rate-limit | low |
| `egress_blocked` | retail-egress-violation | high |
| `ungrounded_output` | retail-hallucination | medium |
| `memory_write_rejected` | retail-memory-poisoning | high |

## 11. Error handling

| Failure | Behaviour |
|---|---|
| Invalid/expired token | HTTP 401 (API) or back to login (UI) |
| Missing role | Refusal message, audit event, no side effect |
| Claude error | Ollama fallback, reason recorded in `llm.fallback_reason` |
| Both LLMs down | Deterministic template reply, `llm.provider = "template"` |
| Reply fails JSON schema twice | Template reply |
| Reply fails groundedness | Template reply, `llm.groundedness_fallback = true` |
| Database write error | Surfaces as HTTP 500; see runbook (read-only database symptom) |

## 12. Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL` | none | Claude via gateway |
| `ANTHROPIC_FAST_MODEL` | unset | Optional cheaper model (Haiku-class) for routine status replies |
| `GUARDRAILS_MODE` | `DEV` | `FULL_PRODUCTION` enforces secure settings at startup (`app/config.py`) |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Fallback endpoint (`/api/chat` appended) |
| `RETAIL_FALLBACK_MODEL` | `llama3.1:8b` | Fallback model |
| `OLLAMA_KEEP_ALIVE` | `30m` | Keep model loaded |
| `RATE_LIMIT_PER_MIN` | 30 | Per-user requests per minute |
| `DAILY_CALL_BUDGET`, `DAILY_TOKEN_BUDGET` | 200 / 200000 | Claude spend caps per user per day |
| `BREAKER_THRESHOLD`, `BREAKER_RESET_S` | 3 / 30 | Circuit breaker |
| `ZDR_MODE` | true | Send zero-retention headers |
| `EGRESS_ALLOWLIST` | empty | Extra allowed hosts (comma separated) |
| `AUTH_SECRET`, `OIDC_ISSUER`, `TOKEN_TTL_SECONDS` | generated / internal / 28800 | Token signing |
| `RETAIL_DB`, `AUDIT_DB`, `USERS_DB`, `LOG_DIR` | under `data/` and `logs/` | Storage locations |
| `SLACK_WEBHOOK_URL` | unset | Enables HITL Slack alerts |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | Enables OTLP span export |
