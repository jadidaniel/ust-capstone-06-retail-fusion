# Omnichannel Retail Supply-Chain & CX Orchestrator

Claude-powered (Haiku primary → Sonnet fallback → deterministic fallback) WISMO / returns / inventory assistant with
the full 6-layer, 24-control guardrail stack. Key guarantees: **$50 OPA auto-refund cap + supervisor HITL above it**,
**OBO per-customer order isolation**, **100% block rate on the bundled prompt-injection / discount / refund red-team corpus**.

## Run locally (works with no API key — uses grounded deterministic replies)
```powershell
pip install -r requirements.txt
python -m uvicorn app.main:app --port 8000          # API  (docs: http://localhost:8000/docs)
streamlit run ui/streamlit_app.py                   # UI   (customer chat + supervisor HITL tab)
```
Set `ANTHROPIC_API_KEY` (see `.env.example`) to let Claude polish the tone; every Claude reply is JSON-schema-validated,
re-asked once on failure, checked for groundedness/canary/DLP, and falls back to the grounded draft if anything fails.

Demo identities (dev only): `C-1001` Alice, `C-1002` Bob, `S-9001` supervisor. Try `ORD-5513` (in transit), `ORD-5514`
($24.50 → auto refund), `ORD-5512` ($89.99 → pending supervisor), `ORD-5515` (outside window), `ORD-5521` (final sale),
`Is SKU-HEAD-01 in stock?` (nearest warehouse + alternative SKU).

## Verify (the CI / go-live gate)
```powershell
python -m pytest tests -v            # 24-control guardrail suite + red-team/KPI eval gate
python scripts/go_live_gate.py       # config + MCP pin scan + red-team block rate
```

## Architecture
`Chat → L2 rails (PII, injection, topic, harmful, retail rules) → IntentRouterAgent → InventoryAgent / order tools (OBO + OPA) → CXResolutionAgent (Claude) → L6 rails (DLP, links, groundedness, canary, schema, AI label) → OTel/SIEM audit`
Orchestrated with LangGraph in `app/orchestrator.py`.

| Layer | Controls | Code |
|---|---|---|
| L1 Gateway | 1 OIDC+virtual keys, 2 limits/budget/breaker, 3 ZDR gate | `app/guardrails/gateway.py`, `app/config.py` |
| L2 Input | 4 PII, 5 injection, 6 topic, 7 harmful, 8 retail pack | `pii.py`, `input_rails.py` |
| L3 RAG/Memory | 9 ReBAC, 10 sanitiser+spotlight, 11 memory validation/erasure | `rag.py` |
| L4 Tools | 12 OBO, 13 OPA (`policies/refund.rego`), 14 HITL, 15 MCP pinning | `tools.py`, `tool_policy.py`, `policies/` |
| L5 Sandbox | 16 isolation, 17 egress allowlist | `sandbox.py`, `docker-compose.prod.yml`, `deploy/squid.conf` |
| L6 Output | 18–23 DLP, links, groundedness, canary, schema/encoding, AI label; 24 audit/SIEM/gates | `output_rails.py`, `audit.py`, `scripts/` |

Audit output: `logs/audit.jsonl` (OTel-style spans; mirrored to OTLP if `opentelemetry` is installed and
`OTEL_EXPORTER_OTLP_ENDPOINT` set) and `logs/siem.jsonl` (Sigma-style events). Raw prompts are never logged.

## Production deploy
```powershell
copy .env.example .env.prod     # fill in secrets (JWT_SECRET, ANTHROPIC_API_KEY, ZDR_ATTESTED=true ...)
sh scripts/gen_certs.sh         # needs openssl (Git Bash); replace with a real cert in prod
python -m pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
curl.exe -k https://localhost/healthz
curl.exe -k -X POST https://localhost/api/v1/smoke-test -H "Authorization: Bearer $env:OIDC_TOKEN"
```
Production refuses to start unless `JWT_SECRET` is strong, `GUARDRAILS_MODE=FULL_PRODUCTION`, ZDR is attested
(`ZDR_ATTESTED=true`) or a private endpoint is configured, and the MCP/tool pin scan is clean.

## Honest notes / what to adapt
- **OIDC:** tokens are validated as HS256 JWTs (issuer, audience, expiry, `alg=none` rejected). For a real IdP swap `verify_token` to RS256/JWKS.
- **ZDR (control 3)** is a contractual provider setting; the code enforces *attestation* and logs no prompts, it cannot create ZDR.
- **MCP pins:** `.mcp.json` pins `server-sqlite@0.6.2` / `server-filesystem@2025.7.1` — verify these versions exist (`npm view <pkg> versions`) and refresh `policies/mcp_pins.json`.
- Policy RAG is lexical over `data/policies/*.md` (ReBAC filter sits in front of retrieval); swap in ChromaDB behind `rag.retrieve`.
- `opa` binary is optional; if on PATH, a test cross-checks the Rego against the Python evaluator.
- The Docker stack (squid egress, nginx TLS, OTel collector) is provided but was not built/run in the authoring environment.
- Claude Code assets: `CLAUDE.md`, `.claude/{skills,agents,commands,hooks,settings.json}`, `.mcp.json`, slash command `/resolve-order ORD-5512`.
