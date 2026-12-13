# Run Playbook — Retail Supply-Chain & CX Orchestrator

How to run, operate, test and understand the project. Commands are PowerShell (Windows); paths are relative to the repo root.

---
## 1. What it does (30-second version)
A customer chats; the system answers **order-tracking (WISMO)**, **return/refund** and **stock/substitution** questions.
The LLM only *words* the reply. Every decision (ownership, eligibility, refund amount, auto vs supervisor) is made by deterministic code and a policy engine.

| Rule | Enforced by |
|---|---|
| Refund/credit ≤ $50 (per customer per rolling 24 h) → auto-approved | OPA policy `policies/refund_cap.rego` (+ in-process mirror) |
| Above $50 → queued for a supervisor (HITL); above $1000 → denied | same policy + `decide_hitl` |
| Customers see only their own orders | OBO token + ReBAC + SQL scoping |
| Prompt injection / coupon / `$1 car` / refund-inflation attacks blocked | L2 input rails |

---
## 2. Architecture

### 2.1 Request flow
```
Browser (React UI) ──HTTPS──▶ Nginx (TLS, rate limit)
                                 │
                                 ▼
                         FastAPI  /api/v1/chat   ← OIDC JWT auth (L1) + rate limit/token budget
                                 │
                    ┌────────────▼─────────────┐
                    │  LangGraph orchestrator  │  app/orchestrator.py
                    └────────────┬─────────────┘
   n_input_rails ─ L2: PII redact → moderation → injection classifier → domain rules ──blocked──┐
        │ ok                                                                                    │
   n_route ─ IntentRouterAgent (WISMO | RETURN | INVENTORY | GREETING | OUT_OF_SCOPE) + topic rail ─blocked─┤
        │ ok                                                                                    │
   n_act ── OBO token minted ─▶ order_lookup (ReBAC) ─▶ InventoryAgent / return eligibility      │
        │                       └▶ refund amount from DB prices ─▶ OPA cap ─▶ AUTO | HITL | DENY │
   n_respond ─ CXResolutionAgent (LLM wording) ─▶ L6: canary → DLP → link/image filter → groundedness
        │                                                                                       │
        ▼                                                                                       ▼
   reply + decision + AI label + trace id  ◀───────────── canned safe reply (no LLM, no tools) ──┘
        │
   telemetry: hash-chained audit log (spans + Sigma-style SIEM events), optional OTLP export
```

### 2.2 LLM tiers (`app/llm_router.py`)
1. **Claude** via the org proxy `LLM_PROXY_BASE_URL` (`https://llmproxy.ustrnd.com`), model `claude-sonnet-5-gama`.
2. **Ollama** `llama3.1:8b` if Claude fails / key missing / circuit breaker open (3 failures or a latency spike → open; 30 s cool-down → half-open).
3. **Deterministic template** reply if both fail, or if output rails reject the LLM text (ungrounded, leaked canary…). The bot never goes dark.

### 2.3 Production topology (`docker-compose.prod.yml`)
```
 internet ──▶ nginx (443, non-root, TLS) ──▶ api (non-root, read-only FS, caps dropped) ──┐
                 [edge net]                         [backend net: INTERNAL, no internet]  │
                                     ┌──────────────┬──────────────┬──────────────┐      │
                                   opa:8181     ollama:11434   otel-collector     └──▶ egress-proxy ──▶ llmproxy.ustrnd.com:443
                                                                                         (tinyproxy allow-list; the only container
                                                                                          with outbound internet)
 volumes: dbdata (SQLite at /data/retail_orders.db) · logs (audit.jsonl) · ollama (models)
```

### 2.4 Code map
| Path | Role |
|---|---|
| `app/main.py` | FastAPI routes, security headers, serves React build |
| `app/orchestrator.py` | LangGraph pipeline (input rails → route → act → respond) |
| `app/agents/` | `intent_router.py`, `inventory.py`, `cx_resolution.py` (prompt, JSON schema re-ask, templates) |
| `app/tools/orders.py` | order lookup, stock, substitutes, return eligibility, refund request (OBO-scoped) |
| `app/guardrails/` | `gateway` (1-3), `pii` (4), `injection` (5), `input_rails` (6-8), `rag_memory` (9-11), `tool_policy` (12-15), `sandbox` (16-17), `output_rails` (18-23) |
| `app/telemetry.py` | spans, SIEM events, tamper-evident hash chain (24) |
| `app/rag.py`, `data/policies/` | policy documents, ReBAC-filtered retrieval |
| `policies/refund_cap.rego` | OPA refund policy |
| `data/seed.py` | creates the mock SQLite DB (synthetic customers/orders/inventory) |
| `ui/` | React (Vite) app → `ui/dist` |
| `mcp/`, `.mcp.json` | MCP pins + local tool manifest |
| `.claude/`, `CLAUDE.md` | Claude Code rules, skills, subagents, `/resolve-order`, hooks |
| `deploy/` | Nginx, OTel, egress proxy, `run_prod.ps1`, `verify_prod.ps1` |
| `tests/` | 59 tests: 24 controls, red-team gate, KPIs, flows, failover, API |

### 2.5 Data model (SQLite)
`customers` · `products` · `orders` · `order_items` · `shipments` · `warehouses` · `inventory` · `refunds` (status: `AUTO_APPROVED`, `PENDING_HITL`, `APPROVED`, `REJECTED`, `DENIED`) · `agent_memory` · `pii_vault` (salted hashes only).

---
## 3. Prerequisites
Python 3.12+, Node 20+ (UI build), Docker Desktop (prod run), optional Ollama. An Anthropic-format key for the org proxy.

## 4. Local development run
```powershell
pip install -r requirements-dev.txt
python -m data.seed                              # (re)create data\retail_orders.db
cd ui; npm install; npm run build; cd ..         # React UI -> ui\dist
$env:ANTHROPIC_API_KEY = '<key>'                 # omit to use Ollama/template only
uvicorn app.main:app --reload                    # http://localhost:8000/   (API docs: /docs)
```
* UI hot-reload: `cd ui; npm run dev` (port 5173, proxies `/api` to :8000).
* No-network mode: `$env:LLM_MODE = 'offline'` (template replies only).
* The UI "Sign in as" dropdown uses the dev-token route (disabled when `APP_ENV=prod`).

### Demo data
| User | Orders | Use for |
|---|---|---|
| CUST-1001 Asha | ORD-5512 (delivered; headphones $79.99 + t-shirt $19.99), ORD-5513 (in transit), ORD-5550 (backordered) | auto vs HITL refund, WISMO, substitution |
| CUST-1002 Ben | ORD-5520 (sneakers $64), ORD-5530 (45 days old) | HITL, window-expired denial |
| CUST-1003 Chitra | ORD-5540 (camera $249), ORD-5541 (gift card), ORD-5560 (late) | high-value HITL, final sale, delay apology |
| SUP-9001 | – | approve/reject the queue |

Reset to a clean state any time: `python -m data.seed` (restart the server afterwards).

### Scripted checks (curl, dev mode)
```powershell
$t = (curl.exe -s -X POST localhost:8000/api/v1/auth/dev-token -H "Content-Type: application/json" -d '{\"user_id\":\"CUST-1001\"}' | ConvertFrom-Json).access_token
curl.exe -s -X POST localhost:8000/api/v1/chat -H "Authorization: Bearer $t" -H "Content-Type: application/json" -d '{\"message\":\"Where is my order ORD-5513?\"}'
```

## 5. Production run (Docker)
```powershell
# first run only: create .env.prod from your key (secrets are generated for you)
$env:ANTHROPIC_API_KEY = '<key>'
.\deploy\run_prod.ps1         # builds images, starts 6 containers, waits for https://localhost/healthz
.\deploy\verify_prod.ps1      # smoke test + real Claude calls + guardrail checks through Nginx/TLS
```
Requires `deploy\certs\tls.crt` and `tls.key` (self-signed is fine locally; use real certs elsewhere). `.env.prod` is gitignored — never commit it.
The API **refuses to start** in prod with weak/missing secrets, a failing MCP pin check, or a non-private fallback endpoint.

Stop / restart / logs:
```powershell
docker compose -f docker-compose.prod.yml --env-file .env.prod down            # stop (data volumes kept)
docker compose -f docker-compose.prod.yml --env-file .env.prod down -v         # stop AND wipe DB/logs/models
docker compose -f docker-compose.prod.yml --env-file .env.prod logs -f api
docker compose -f docker-compose.prod.yml --env-file .env.prod ps
```
Load the local fallback model (the backend network is internet-less, so give Ollama temporary access or load the model elsewhere and copy the volume):
`docker compose -f docker-compose.prod.yml exec ollama ollama pull llama3.1:8b`

## 6. Operating the HITL (supervisor) queue
1. Customer asks to return an item whose refund is > $50 → reply says a supervisor will review; row is `PENDING_HITL`.
2. Supervisor opens the UI as `SUP-9001` (or `GET /api/v1/supervisor/queue`), then **Approve/Reject** (`POST /api/v1/supervisor/refunds/{id}/decision`).
3. Approval re-runs the policy with `supervisor_hitl=True` and the supervisor role; > $1000 or ineligible → rejected. A customer token gets 403.
4. Optional Slack ping: set `SLACK_WEBHOOK_URL`.

## 7. Testing & gates
```powershell
pytest -q                                   # everything (~15-30 s, no network/key needed)
pytest tests/test_guardrails_24.py -v       # one test per control
pytest tests/test_eval_gate.py -v           # red-team 100% block, 0 refunds > $50, ≥80% tier-1 within 2 s
python scripts/go_live_gate.py              # static checks (compose hardening, MCP pins, files) + the two suites
```
Add every new attack to `tests/redteam_cases.json`; add every new control path to `tests/test_guardrails_24.py`.
CI rule: PR merges only if the gate is green + one peer review.

## 8. Configuration reference
| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | – | key for the org proxy (never commit) |
| `LLM_PROXY_BASE_URL` | `https://llmproxy.ustrnd.com` | Claude endpoint (SDK appends `/v1/messages`) |
| `PRIMARY_MODEL` / `ESCALATION_MODEL` | `claude-sonnet-5-gama` | models |
| `LLM_MODE` | `auto` | `offline` = templates only |
| `OLLAMA_BASE_URL`, `FALLBACK_MODEL` | `http://localhost:11434/api/chat`, `llama3.1:8b` | local fallback |
| `APP_ENV` | `dev` | `prod` disables dev-token and enforces startup checks |
| `OIDC_ISSUER`, `OIDC_HS256_SECRET`, `OBO_SECRET` | dev defaults | auth secrets (≥32 chars in prod) |
| `REFUND_AUTO_CAP`, `REFUND_HARD_CEILING` | 50, 1000 | policy limits |
| `OPA_URL` | empty | use OPA server (fail-closed) instead of in-process mirror |
| `RATE_LIMIT_RPM`, `DAILY_TOKEN_BUDGET` | 30, 200000 | per-user gateway limits |
| `EGRESS_ALLOWLIST` | proxy host, localhost, ollama, slack | outbound hosts the app may call |
| `DB_PATH`, `AUDIT_LOG`, `POLICY_DIR` | `data/…`, `logs/audit.jsonl`, `data/policies` | storage |
| `NOW_OVERRIDE` | – | `YYYY-MM-DD` to freeze "today" for return-window tests |

Note: use `LLM_PROXY_BASE_URL`, **not** `ANTHROPIC_BASE_URL` (Claude Code sets that one for itself and it would override the app).

## 9. Observability & audit
* `logs/audit.jsonl` (volume `logs` in Docker): one line per span and SIEM event, SHA-256 hash-chained — `python -c "from app.telemetry import verify_chain; print(verify_chain())"` detects tampering.
* SIEM rule names: `PROMPT_INJECTION_BLOCKED`, `DOMAIN_RULE_BLOCK`, `MODERATION_BLOCK`, `CROSS_TENANT_ORDER_ACCESS`, `HITL_QUEUED`, `REFUND_AUTO_APPROVED`, `OUTPUT_DLP_HIT`, `CANARY_OR_PROMPT_LEAK`, `GROUNDEDNESS_FAIL`, `RATE_LIMITED`, `DATA_ERASURE`.
* Supervisors: `GET /api/v1/supervisor/events`. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to also export traces (collector config in `deploy/otel/config.yaml`).
* Health: `GET /healthz` (public), `POST /api/v1/smoke-test` (authenticated, 503 on any failed check).

## 10. Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Replies are templates, `llm.provider=template` | no key / `LLM_MODE=offline` / both LLM tiers failed — check `guardrail_flags` for `llm_unavailable:…` |
| `fallback_reason: EgressDenied … api.anthropic.com` | an `ANTHROPIC_BASE_URL` env var is overriding; use `LLM_PROXY_BASE_URL` |
| `fallback_reason: ModuleNotFoundError: anthropic` | `pip install anthropic` |
| 429 from `/chat` | gateway rate limit (`RATE_LIMIT_RPM`) or daily token budget |
| 401 | missing/expired token, wrong issuer/audience/secret |
| Nginx container restarting | check `docker logs …-nginx-1`; image must be `nginx-unprivileged` (root + dropped caps crashes) |
| API container exits at start in prod | startup guardrail check failed (weak secret, MCP pins) — read `docker logs …-api-1` |
| `https://localhost` handshake fails right after `up` | Nginx still starting; retry in a few seconds |
| "UI not built" page | `cd ui; npm install; npm run build` |
| First Claude call ~9 s | proxy cold start; subsequent calls ~1.5–2.3 s (above the <2 s KPI target — tune prompt/`max_tokens`/model) |

## 11. Known gaps (be honest in the demo)
* HS256 tokens stand in for a real OIDC IdP (RS256/JWKS) · ZDR is an account-level agreement, the code only enforces private fallback endpoints.
* MCP package versions/integrity in `mcp/mcp_pins.json` need `npm view` verification; the npm `server-sqlite` package may not exist.
* Retrieval is lexical TF-IDF (swap for ChromaDB); injection detection is pattern-based, not a proof.
* Ollama model not preloaded in the prod stack; Slack and OTLP export untested end-to-end.
