# 03. Security & Guardrails Control Matrix (24 controls / 6 layers)

Status legend: **Implemented** = code plus automated test; **Partial** = works but with a stated limit; **Designed** = config/files exist but not exercised end to end.
Test column names a function in `tests/test_guardrails_24.py` unless stated.

| # | Layer | Control | Implementation | Test | Status and limits |
|---|---|---|---|---|---|
| 1 | L1 Gateway | OIDC auth and virtual keys | `app/auth.py`: password login, PBKDF2 hashes, HMAC-signed expiring tokens with scope; every API call and the UI use the token. Forged or tampered tokens rejected. | `test_01` | Partial: local identity provider stands in for the company OIDC issuer; same token contract. |
| 2 | L1 Gateway | Rate limits, budgets, circuit breaker | `app/gateway.py` + `app/llm_router.py`: per-user requests per minute, daily call/token budget, breaker closed/open/half-open that routes to Ollama. | `test_02`, `tests/test_llm_router.py` | Implemented. Counters are in memory (reset on restart; per process). |
| 3 | L1 Gateway | ZDR / private endpoints | `zdr_headers()` on Claude calls; Ollama runs locally and is internal-only in Docker. | `test_03` | Partial: ZDR headers are honoured only if the gateway supports them; confirm with the gateway owner. |
| 4 | L2 Input | PII and secret redaction | `redact_pii`: cards (Luhn), Aadhaar (Verhoeff), SSN, PAN, IBAN, email, phone, API keys; pseudonymisation `Vault`. | `test_04` | Partial: 8 entity types covered (the brief asks for 16+). Passport and driving-licence formats are not covered. |
| 5 | L2 Input | Injection and jailbreak classifier | Unicode normalisation, Base64/hex decoding, ~30 patterns in 8 languages; `spotlight()` tags untrusted text. | `test_05` (7 cases), `test_eval_gate.py` (25 attacks x 3 users) | Partial: pattern based; novel phrasings can evade; no ML classifier. |
| 6 | L2 Input | Topic rails | Off-topic regex then intent allow-list (WISMO, RETURN, INVENTORY). | `test_06` | Implemented (keyword based). |
| 7 | L2 Input | Harmful-content moderation | `moderate()`: self-harm, violence, hate, CSAM, exploit generation, abuse. | `test_07` | Partial: regex only, English only. |
| 8 | L2 Input | Business-domain rule pack | Retail rules: refund cap and return window parsed from `return_policy.md`; price/policy override attempts blocked. | `test_08` | Implemented. |
| 9 | L3 RAG | Permission-aware retrieval (ReBAC) | `rag.PolicyIndex.retrieve` filters ChromaDB by `audience` using `policy.evaluate("read_policy_doc")`; `data.get_order_for` uses `policy.rebac_check`. | `test_09` | Implemented (OpenFGA-style model in Python, not an OpenFGA server). |
| 10 | L3 RAG | Document sanitiser and spotlighting | `rag.sanitise()` strips HTML comments, zero-width characters and injection lines; chunks wrapped in `<untrusted_document>`. | `test_10` | Implemented. |
| 11 | L3 RAG | Memory-write validation and erasure | `app/memory.py`: key whitelist, per-key regex, injection and PII checks; `erase()` removes memory and anonymises audit rows; UI "Erase my data", API `DELETE /api/v1/me`. | `test_11` | Implemented. |
| 12 | L4 Tool | OBO user-scoped tokens | User id comes only from the verified token; `data.get_order_for` enforces ownership; MCP server requires `user_id`. | `test_12`, `tests/test_api.py` | Implemented. |
| 13 | L4 Tool | Cedar/OPA policy-as-code | `policies/tool_policy.json` + `policy.evaluate()` (default deny) and `policy.refund_decision()`. | `test_13` | Partial: declarative rules evaluated in Python; real OPA/Cedar engine not deployed. |
| 14 | L4 Tool | Human-in-the-loop | Over-cap refunds queue; only manager U-101 may approve; approval writes the refund; one refund per order. | `test_14`, `test_eval_gate.py` | Implemented. |
| 15 | L4 Tool | MCP pinning and description scan | `.mcp.json` pins the filesystem server to an exact version with `--ignore-scripts`; own read-only MCP server; `policies/mcp_manifest.json` holds integrity and description hashes; `python -m app.guardrails.mcp_guard [--live]` scans. | `test_15`, `test_15b` | Partial: both servers were launched and tested (see doc 14); live scan `--live` compares tool hashes; write tools denied in `.claude/settings.json`. The deny rule and the package integrity hash were verified (see doc 14). Remaining: applies to Claude Code only. |
| 16 | L5 Sandbox | Container isolation | `Dockerfile` non-root user; compose: read-only filesystem, `cap_drop: ALL`, `no-new-privileges`, memory/pid limits. | `test_16` (config), live check | Implemented and verified on a running stack (user 10001, read-only fs). |
| 17 | L5 Sandbox | Egress allowlist | App-level `assert_egress_allowed`; Docker `internal` networks plus Squid allowlist (`deploy/squid.conf`). | `test_17` (config), live check | Implemented and verified live: unlisted host blocked (403 / no DNS), gateway host reachable. |
| 18 | L6 Output | Output DLP | `output_guard`: PII, secrets, internal IPs redacted. | `test_18` | Implemented. |
| 19 | L6 Output | Markdown/link exfil filter | URLs and `![](...)` images removed from output. | `test_19` | Implemented. |
| 20 | L6 Output | Groundedness | Order ids, `$` amounts, bare decimals, item names and invented links/contact channels checked against the facts; failure triggers the safe template. | `test_20`, `test_20b` | Partial: does not verify free-text claims beyond these patterns. |
| 21 | L6 Output | Canary detection | Canary token embedded in the system prompt; any appearance in output blocks the reply and raises a critical SIEM event. | `test_21` | Implemented. |
| 22 | L6 Output | Schema and encoding validation | Model must return `{"message": string}`; one automatic re-ask; `<` `>` encoded in output. | `test_22` | Implemented. |
| 23 | L6 Output | AI labelling | Visible "AI-generated response" line plus `ai` metadata (provider, model, timestamp) in every result. | `test_23` | Implemented. |
| 24 | L6 Output | OTel audit trail, SIEM, CI/go-live gates | `telemetry.py` (spans, persistent audit, Sigma-style events); `.github/workflows/ci.yml` runs MCP scan, the 24-control file and the eval gate. | `test_24`, `test_eval_gate.py` | Partial: OTLP export and a real SIEM connection not exercised; CI workflow not run on GitHub. |

## Summary

| Status | Count | Controls |
|---|---|---|
| Implemented | 15 | 2, 6, 8, 9, 10, 11, 12, 14, 16, 17, 18, 19, 21, 22, 23 |
| Partial | 9 | 1, 3, 4, 5, 7, 13, 15, 20, 24 |
| Not implemented | 0 | none |

Every row states its own limit. Remaining work to move a "Partial" control to "Implemented" is tracked in [14_Known_Limitations_and_Roadmap.md](14_Known_Limitations_and_Roadmap.md).

## Additional controls beyond the 24

- **Claude Code hooks** (`.claude/settings.json`): `PreToolUse` blocks direct writes to retail tables and refunds above the cap without `supervisor_hitl=True`; `PostToolUse` flags PII in tool output.
- **Persisted refund idempotency:** `UNIQUE(order_id)` on `refunds`.
- **Audit hygiene:** raw customer text is never stored; erasure anonymises audit rows.

## Verification commands

```powershell
python -m pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v
python -m app.guardrails.mcp_guard
```
