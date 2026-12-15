# 07. Operations Runbook

Audience: operators and on-call engineers. Commands are PowerShell, run from the repository root.

## 1. Service map

| Service | Container | Port | Health signal |
|---|---|---|---|
| nginx | `retail-cx-nginx-1` | 443 (80 redirects) | `curl.exe -k https://localhost/healthz` |
| app (FastAPI) | `retail-cx-app-1` | 8000 (internal) | container health check on `/healthz` |
| ollama | `retail-cx-ollama-1` | 11434 (internal) | `docker exec retail-cx-ollama-1 ollama ps` |
| squid | `retail-cx-squid-1` | 3128 (internal) | `docker logs retail-cx-squid-1` |
| otel-collector | `retail-cx-otel-collector-1` | 4317 (internal) | `docker logs` |
| Streamlit UI (dev) | host process | 8501 | open http://localhost:8501 |

## 2. Daily and routine checks

| Check | Command | Healthy result |
|---|---|---|
| All containers up | `docker compose -f docker-compose.prod.yml ps` | app `healthy`, others `Up` |
| API health | `curl.exe -k https://localhost/healthz` | `status ok`, `breaker closed` |
| Claude primary working | chat with `use_llm=true`, read `llm.provider` | `claude` |
| Fallback model present | `docker exec retail-cx-ollama-1 ollama list` | `llama3.1:8b` listed |
| Pending approvals | UI HITL tab, or `GET /api/v1/hitl` as the manager | no items older than the agreed SLA |
| Security events | `Get-Content logs\security_events.jsonl -Tail 20` (dev) | no unexpected `high`/`critical` |
| Tests still green | `python -m pytest tests -q` | all pass |

## 3. Start, stop, restart

```powershell
docker compose -f docker-compose.prod.yml up -d --build   # start or update
docker compose -f docker-compose.prod.yml restart app     # restart app only
docker compose -f docker-compose.prod.yml down            # stop (volumes kept)
docker compose -f docker-compose.prod.yml logs -f app     # follow app logs
```
Dev UI: stop with Ctrl+C; start with `streamlit run ui/streamlit_app.py`. **Restart Streamlit after any change under `app/`**; it caches imported modules and shows errors such as "module has no attribute".

## 4. Routine tasks

### 4.1 Rotate the LLM gateway key
1. Put the new key into `.env.prod` (and `UST1\.env` for local runs). Never paste it into chat or tickets.
2. `docker compose -f docker-compose.prod.yml up -d app` (recreates with the new env).
3. Verify a chat with `use_llm=true` shows `provider: claude`.
4. Revoke the old key at the gateway.

### 4.2 Rotate `AUTH_SECRET`
Changing it invalidates every issued token (users must sign in again). Update `.env.prod`, recreate the app.

### 4.3 Add or reset a user
`python scripts/seed_users.py` regenerates all demo users with new random passwords and rewrites `data/demo_credentials.json`. Rebuild the app image to ship the new `users.db`. For a single user use `app.auth.set_password(user_id, role, password)` in a Python shell.

### 4.4 Change the approver (manager)
Edit `policies/tool_policy.json` (`roles`), rebuild the app, and update the 24-control tests if the ids change. There is exactly one privileged role (manager). The manager can also be a customer; their own over-cap requests are approved by themselves but flagged as `hitl_self_approved` in the audit, so review those.

### 4.5 Change policy numbers (cap, window)
Edit `data/policies/return_policy.md` only (`Return window: **N days**`, refund line `**<= $X**`). Restart the app. The app refuses to start if the numbers cannot be parsed.

### 4.6 Approve or reject a queued refund
Sign in as the manager (U-101), open the HITL queue tab, press Approve or Reject. API equivalent: `POST /api/v1/hitl/{id}` with `{"approve": true|false}`. Approval writes the refund record.

### 4.7 Handle a customer erasure request
Sign in as that customer and use "Erase my data", or call `DELETE /api/v1/me` with their token. Orders and refunds are retained as financial records.

### 4.8 Backup and restore volumes
```powershell
# backup
docker run --rm -v retail-cx_state_data:/d -v ${PWD}:/b alpine tar czf /b/state_data.tgz -C /d .
docker run --rm -v retail-cx_audit_data:/d -v ${PWD}:/b alpine tar czf /b/audit_data.tgz -C /d .
# restore (stop the app first)
docker run --rm -v retail-cx_state_data:/d -v ${PWD}:/b alpine sh -c "cd /d && tar xzf /b/state_data.tgz"
```
Store backups outside the repository.

### 4.9 Update the pinned MCP server
Pick the new exact version, update `.mcp.json` and `policies/mcp_manifest.json` (version and integrity from `npm view <pkg>@<ver> dist.integrity`), then run `python -m app.guardrails.mcp_guard --live` (launches both servers; first run downloads the pinned package) and re-record tool hashes in the manifest if the tools legitimately changed.

## 5. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Replies show `provider: ollama_fallback` or `template` and `fallback_reason` says 401 | Gateway key wrong/expired, or the key in `.env.prod` is still a placeholder | Section 4.1. 401 `token_not_found_in_db` means the key is not registered on the gateway |
| Claude replies 400 about `temperature` | Something sends `temperature` | The app never sends it; check for custom code |
| `fallback_reason: circuit breaker open` | 3 consecutive Claude failures; breaker skips Claude for 30 s | Wait 30 s or fix the gateway; check `/healthz` `breaker` |
| HTTP 504 from nginx on chat | Request outlived nginx's 300 s `proxy_read_timeout`. Since v1.6 the app stops model calls at `REQUEST_DEADLINE_S` (270 s) and answers from the template, so a 504 means the two values drifted apart (`tests/test_request_deadline.py` checks them) or the app itself hung | Check both values, then the app logs; to make LLM replies faster, set `ZDR_CONFIRMED=true` once confirmed (Claude answers in seconds) or use a smaller Ollama model |
| Chat replies in Docker use the template even with the LLM on | CPU-only Ollama could not finish judge + reply + groundedness check within `REQUEST_DEADLINE_S` | Expected on this 4-CPU host until Claude is allowed (ZDR); refunds whose safety check ran out of time go to the manager queue |
| First fallback reply takes minutes | Ollama loading the 8B model on a 2-core CPU | Keep `OLLAMA_KEEP_ALIVE=30m`; warm after restarts |
| HTTP 500 `attempt to write a readonly database` | Mutable DB on the read-only filesystem | Ensure `RETAIL_DB` points to the `state_data` volume (compose sets it) |
| Streamlit: `module ... has no attribute` | Stale module cache after editing code | Restart the Streamlit process |
| Login always fails | Wrong password, or `users.db` missing | Re-run `scripts/seed_users.py` and read `data/demo_credentials.json` |
| `Egress blocked: <host>` | Host not allowlisted | Add to `EGRESS_ALLOWLIST` (app level) and `deploy/squid.conf` (network level) |
| Queue item cannot be approved | Caller is not U-101, or item already decided | Use the manager account; only `pending` items change |
| Customer says "can't find my order" | Order belongs to another user (by design) or wrong id | No one else can look it up; confirm the id and the signed-in user |
| `docker compose` complains `.env.prod not found` | File missing | Create it (Deployment Guide 3.2) |
| App container exits at start with `Refusing to start in FULL_PRODUCTION mode` | A required security setting is missing or weak (message lists which) | Fix `.env.prod` (`AUTH_SECRET`, real gateway key, `OIDC_ISSUER`, `ZDR_MODE=true`) or the MCP scan problem shown |
| nginx will not start, cert error | `deploy/certs/server.crt` or `server.key` missing | `python scripts/make_dev_cert.py` |
| Order id from the brief (`ORD-5512`) not found in the container | The `state_data` volume was seeded before the order was added | `docker volume rm retail-cx_state_data` (resets queue and refunds) and restart |
| Chroma error `Collection does not exist` | Two policy indexes shared a collection name (fixed) | Update to the current code |
| Hook blocks a command in Claude Code | A command mentions a refund above the cap, or writes to retail tables | Rephrase, or use the file tools; hooks are in `.claude/settings.json` |

## 6. Capacity and limits (current)

| Item | Value |
|---|---|
| Chat rate limit | 30 per user per minute |
| Daily Claude budget | 200 calls / 200,000 tokens per user (in memory) |
| Message size | 2000 characters |
| Claude timeout | 20 s; Ollama timeout 110 s; nginx 120 s |
| Observed latency | rule-based under 100 ms; Claude 1.5 to 10 s; Ollama (2 cores) about 50 s |

## 7. Escalation
Application issues: lead engineer. Security events rated high or critical: follow [08_Incident_Response_Runbook.md](08_Incident_Response_Runbook.md). Gateway or model outages: the gateway owner.
