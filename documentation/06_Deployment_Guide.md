# 06. Deployment Guide

## 1. Prerequisites

| Tool | Version used | Notes |
|---|---|---|
| Python | 3.12 or newer (3.13 on the dev VM) | For local runs and tests |
| Node.js | LTS | Only needed for the pinned filesystem MCP server |
| Docker Desktop | 29.x / 4.9x | For the production-like stack |
| Ollama | 0.40+ (host) | For local development fallback; the Docker stack has its own |
| Git | any recent | |

Network: access to the company LLM gateway host (the `ANTHROPIC_BASE_URL` host).

## 2. Local development run (no Docker)

```powershell
pip install -r requirements.txt
python scripts/seed_users.py                 # creates data/users.db and data/demo_credentials.json
ollama pull llama3.1:8b                      # optional: local fallback
streamlit run ui/streamlit_app.py            # UI on http://localhost:8501
uvicorn app.api:app --port 8000              # API on http://localhost:8000
```
Configuration is read from environment variables. `app/llm_router.py` also loads the first `.env` it finds (project root, current directory, or the lab folder `UST-AgenticAI\UST1\.env`); a value in the `.env` overrides one already set in the shell.

## 3. Production-like stack (Docker Compose)

### 3.1 Files
`Dockerfile`, `docker-compose.prod.yml`, `deploy/nginx.conf`, `deploy/squid.conf`, `deploy/otel-collector.yaml`, `.env.prod` (you create it, never commit).

### 3.2 Create `.env.prod`
Start from `.env.prod.example`:
```
ANTHROPIC_API_KEY=<gateway key>
ANTHROPIC_BASE_URL=https://llmproxy.ustrnd.com/
ANTHROPIC_MODEL=<gateway model alias>
AUTH_SECRET=<64 random hex characters>
```
Generate the secret: `python -c "import secrets;print(secrets.token_hex(32))"`.

### 3.3 Build and start
```powershell
python scripts/make_dev_cert.py        # self-signed certificate into deploy/certs (use a real one in production)
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
curl.exe -k https://localhost/healthz   # -k only because the dev certificate is self-signed
```
Port 80 redirects to HTTPS. In `GUARDRAILS_MODE=FULL_PRODUCTION` (set in the compose file) the API refuses to start unless `AUTH_SECRET` is 32+ characters, the gateway key is real, `ZDR_MODE` is true, `OIDC_ISSUER` is set and the MCP scan is clean.

### 3.4 Load the fallback model (one time)
The Ollama container is on an internal network with no internet, so pull the model with a short, deliberate attachment to the internet-facing network:
```powershell
docker network connect retail-cx_edge retail-cx-ollama-1
docker exec retail-cx-ollama-1 ollama pull llama3.1:8b
docker network disconnect retail-cx_edge retail-cx-ollama-1
docker exec retail-cx-ollama-1 ollama list
```
The model (4.9 GB) lives in the `ollama_models` volume and survives restarts. The first load after a restart is slow on small CPUs (observed about 4.5 minutes on 2 cores).

### 3.5 Seed users in the stack
Users are baked into the image from `data/users.db` at build time (password hashes only). To change users, rerun `python scripts/seed_users.py` and rebuild the app image. `data/demo_credentials.json` is excluded from the image.

### 3.6 Smoke test (deploy gate)
```powershell
# obtain a token with /api/v1/login, then:
curl.exe -k -X POST https://localhost/api/v1/smoke-test -H "Authorization: Bearer <token>"
```
Expect `{"ok": true, ...}`.

## 4. Network and isolation design

| Network | Type | Members | Purpose |
|---|---|---|---|
| `backend` | internal | app, ollama, otel-collector, nginx | service traffic, no internet |
| `egress` | internal | app, squid | app reaches the internet only via squid |
| `edge` | external | squid | squid to the internet |
| `public` | external | nginx | published port 80 |

Squid (`deploy/squid.conf`) allows only `llmproxy.ustrnd.com` and `api.anthropic.com`; everything else is `deny all`. To add a host, edit the ACL and restart squid. The app sets `HTTPS_PROXY=http://squid:3128` and `NO_PROXY` for internal services.

Container hardening: non-root user 10001, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, 1 GB memory limit, 256 pids.

## 4b. Claude Desktop MCP configuration
`python scripts/install_desktop_mcp_config.py` writes `%APPDATA%\Claude\claude_desktop_config.json` (backup saved as `.json.bak`) with two in-repo, read-only servers: `retail_orders` and `return_policies`. It uses no npm packages. Quit and reopen Claude Desktop afterwards. The Claude Code `.mcp.json` keeps the pinned third-party filesystem server with write tools denied.

## 5. Configuration reference
See the variable table at the end of [02_LLD.md](02_LLD.md#12-configuration-environment-variables). Compose sets, among others, `OLLAMA_BASE_URL`, `HTTPS_PROXY`, `RETAIL_DB`, `AUDIT_DB`, `LOG_DIR`, `OIDC_ISSUER`.

## 6. Go-live pre-checks (summary)
1. `pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v` all green.
2. `python -m app.guardrails.mcp_guard` prints PASS (add `--live` to launch both servers and verify tool hashes).
3. `.env.prod` has real values; `AUTH_SECRET` is unique per environment.
4. TLS terminated in front of nginx (see 7).
5. Demo users removed or passwords rotated.
6. Full checklist: [09_Test_Strategy_and_Go_Live_Checklist.md](09_Test_Strategy_and_Go_Live_Checklist.md).

## 7. Things you must add for a real production
- **TLS certificate:** nginx already serves TLS 1.2/1.3 with HSTS; replace `deploy/certs/server.crt` and `server.key` (self-signed) with a certificate from your CA.
- **Real identity provider:** replace `app/auth.py` with the company OIDC issuer; keep the claims (`sub`, `role`, `scope`).
- **Database:** move SQLite to PostgreSQL for concurrent writers and backups.
- **Persistent metrics and SIEM shipping:** point `OTEL_EXPORTER_OTLP_ENDPOINT` at a real collector and ship `security_events.jsonl`.
- **Secrets:** use the platform secret store instead of `.env.prod`.

## 8. Stop, restart, remove

```powershell
docker compose -f docker-compose.prod.yml restart app     # restart one service
docker compose -f docker-compose.prod.yml down            # stop, keep volumes
docker compose -f docker-compose.prod.yml down -v         # stop and DELETE volumes (data, model)
```
After editing `deploy/nginx.conf` run `docker exec retail-cx-nginx-1 nginx -s reload`.

## 9. CI/CD
`.github/workflows/ci.yml` runs on pull requests and pushes: install, seed users, MCP scan, the 24-control file with the eval gate, then the full suite. It has not been run on GitHub from this environment.
