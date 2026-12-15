# 04. API Specification

Machine-readable contract: [`openapi.json`](openapi.json) (generated from `app/api.py`; regenerate with `python -c "import json,sys;sys.path.insert(0,'.');from app.api import app;json.dump(app.openapi(),open('documentation/openapi.json','w'),indent=1)"`).

Base URL: `http://localhost:8000` (uvicorn, development) or `https://localhost` (through nginx in the Docker stack; port 80 redirects; the development certificate is self-signed, so use `-k`).

## Authentication

1. `POST /api/v1/login` returns a bearer token.
2. Send `Authorization: Bearer <token>` on every other call except `/healthz`.
3. Tokens expire after 8 hours (`TOKEN_TTL_SECONDS`). The user id and role come from the signed claims, never from the request body.

Token claims: `iss`, `sub` (user id), `role`, `scope` (`["chat"]`), `iat`, `exp`, `jti`.

## Endpoints

| Method | Path | Auth | Role | Purpose |
|---|---|---|---|---|
| GET | `/healthz` | none | any | Liveness plus circuit-breaker state and fallback model |
| POST | `/api/v1/login` | none | any | Exchange user id and password for a token |
| POST | `/api/v1/chat` | bearer | any | Send a customer message |
| GET | `/api/v1/hitl` | bearer | **manager only** | List queue items |
| POST | `/api/v1/hitl/{queue_id}` | bearer | **manager only** | Approve or reject a queued refund |
| DELETE | `/api/v1/me` | bearer | any | Right to erasure for the caller |
| POST | `/api/v1/smoke-test` | bearer | any | Deploy gate: runs one rule-based chat |

### POST /api/v1/login
Request: `{"user_id": "U-105", "password": "<password>"}` (`user_id` must match `^U-\d{3,}$`).
Response 200: `{"access_token": "<token>", "token_type": "bearer"}`.
Errors: 401 `Invalid credentials` (same message for unknown user and wrong password).

### POST /api/v1/chat
Request: `{"message": "Where is ORD-1009?", "use_llm": true}` (`message` 1 to 2000 characters).
Response 200 (fields):

| Field | Meaning |
|---|---|
| `reply` | Customer-facing text, ends with the AI label |
| `intent` | `WISMO`, `RETURN`, `INVENTORY` or `null` |
| `blocked` | `null`, `injection`, `moderation`, `topic`, `rate_limit` |
| `decision` | Present for order flows: `decision`, `amount`, `supervisor_hitl`, `reason`, `order_id`, `item`, `status`, `price`, `days_since_order` |
| `llm` | `{provider, model, fallback_reason?, schema_retries?, groundedness_fallback?}`; `provider` is `claude`, `ollama_fallback` or `template` |
| `dlp_issues` | Output checks that fired (e.g. `link_stripped`) |
| `hitl_queue_id` | Queue id when a refund went to the manager |
| `stock` | Per-warehouse counts for stock questions |
| `ai` | `{ai_generated, disclosure, provider, model, generated_at}` |

Decision values: `status_info`, `auto_approved`, `pending_supervisor_hitl`, `already_refunded`, `already_pending`, `not_eligible`, `replacement_or_wait`.

### POST /api/v1/hitl/{queue_id}
Request: `{"approve": true}`. Response 200: `{"queue_id": 5, "approved": true}`.
Errors: 403 if the caller is not the manager; 401 for bad tokens. Only a `pending` item changes; the approval creates the refund record.

### DELETE /api/v1/me
Deletes the caller's long-term memory, anonymises their audit rows. Response: `{"memory_rows": n, "audit_rows": n}`.

### GET /healthz
`{"status": "ok", "breaker": "closed|open|half-open", "fallback_model": "llama3.1:8b"}`

## Status codes

| Code | When |
|---|---|
| 200 | Success (a refusal by a guardrail is still 200; check `blocked`) |
| 401 | Missing, invalid or expired token; bad credentials |
| 403 | Not the manager (HITL decision, HITL list) |
| 422 | Request body fails validation |
| 500 | Unexpected server error (see Operations Runbook) |
| 504 | Gateway timeout at nginx (limit 300 s). Should not happen since v1.6: the app's per-request budget (`REQUEST_DEADLINE_S`, 270 s in Docker) ends every chat with a reply first, falling back to the template when the models run out of time |

## Examples

```powershell
$t = (Invoke-RestMethod -SkipCertificateCheck -Method Post https://localhost/api/v1/login -ContentType application/json `
      -Body '{"user_id":"U-105","password":"<demo password>"}').access_token
Invoke-RestMethod -SkipCertificateCheck -Method Post https://localhost/api/v1/chat -ContentType application/json `
      -Headers @{Authorization="Bearer $t"} -Body '{"message":"Where is ORD-1009?","use_llm":false}'
```

## Contract rules

- New fields may be added to responses; existing fields are not removed or renamed without a version bump (`/api/v2`).
- Guardrail refusals never reveal which rule fired; the reason is only in the audit log.
- Rate limit: 30 chat requests per user per minute by default. Over the limit the API still returns 200 with `blocked: "rate_limit"`.
