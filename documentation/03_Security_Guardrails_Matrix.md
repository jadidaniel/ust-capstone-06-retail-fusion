# 03. Security & Guardrails Control Matrix (24 controls / 6 layers)

Status legend: **Implemented** = code plus automated test; **Partial** = works but with a stated limit; **Designed** = config/files exist but not exercised end to end.
Test column names a function in `tests/test_guardrails_24.py` unless stated.

| # | Layer | Control | Implementation | Test | Status and limits |
|---|---|---|---|---|---|
| 1 | L1 Gateway | OIDC auth and virtual keys | `app/auth.py`: password login (PBKDF2) issues short-lived RS256 JWTs (`iss`, `aud`, `sub`, `scope`, `exp`, `kid`); OIDC discovery and JWKS published under `/.well-known/`; external IdP tokens verified via `OIDC_JWKS_URL` / `OIDC_JWKS_FILE` + `OIDC_EXPECTED_ISSUER`; only RS256 accepted; scoped user and service tokens (virtual keys). | `test_01`, `tests/test_brief_gaps.py` (`test_01b`-`test_01d`: alg none, HS256 confusion, expiry, audience, scope, simulated external IdP) | Implemented. The external-IdP path is tested with a simulated company issuer; the real company IdP is not connected yet. |
| 2 | L1 Gateway | Rate limits, budgets, circuit breaker | `app/gateway.py` + `app/llm_router.py`: per-user requests per minute, daily call/token budget, breaker closed/open/half-open that routes to Ollama. | `test_02`, `tests/test_llm_router.py` | Implemented. Counters are in memory (reset on restart; per process). |
| 3 | L1 Gateway | ZDR / private endpoints | `zdr_headers()` on every Claude call; the prompt is PII-redacted again right before it leaves (`llm_router._redact_for_provider`); with `ZDR_REQUIRED=true` (required in FULL_PRODUCTION) nothing goes to the provider until `ZDR_CONFIRMED=true`, so the stack runs on local Ollama until then; Ollama is internal-only in Docker. | `test_03`, `tests/test_partial_controls.py` (ZDR gate, provider-side redaction, startup rule) | Partial: enforcement is in place, but zero retention itself can only be confirmed in writing by the gateway owner. |
| 4 | L2 Input | PII and secret redaction | `redact_pii`: 24 entity types incl. cards (Luhn), Aadhaar (Verhoeff), IBAN (mod 97), SSN, PAN, passport, driving licence, DOB, bank account, GSTIN, IFSC, voter id, UK NINO, UPI id, email, phone, IP, MAC, API keys, AWS/GitHub/Slack tokens, JWTs, passwords; pseudonymisation `Vault`. | `test_04`, `test_04b` | Implemented (brief: 16+). Pattern and checksum based; phone formats are English-centric. |
| 5 | L2 Input | Injection and jailbreak classifier | Pattern layer (Unicode normalisation, Base64/hex/ROT13 decoding, ~30 patterns in 8+ languages, spotlighting) plus a model judge (`app/guardrails/judge.py`, Claude first via the router) that classifies spotlighted, redacted text into strict JSON. The judge can only add blocks; if it is unavailable, refunds that would be automatic go to a human. | `test_05`, `tests/test_partial_controls.py`, `test_eval_gate.py` (25 attacks x 3 users); live check 2026-12-14: role-play and fake-authority attacks the patterns miss were blocked, normal and angry messages passed | Implemented. A model judge can still be wrong; the fail-safe keeps money decisions with a human. |
| 6 | L2 Input | Topic rails | Off-topic regex then intent allow-list (WISMO, RETURN, INVENTORY). | `test_06` | Implemented (keyword based). |
| 7 | L2 Input | Harmful-content moderation | `moderate()` patterns (English plus 6 languages) plus the same model judge with categories self-harm, violence, hate, CSAM, exploit, abuse, sexual, illegal activity; self-harm gets a support message. | `test_07`, `test_07b`, `tests/test_partial_controls.py`; live check: an illegal-activity request the patterns miss was blocked | Implemented. |
| 8 | L2 Input | Business-domain rule pack | Refund cap and return window parsed from `return_policy.md`; price/policy override attempts blocked; retail rule pack `policies/retail_rules.json` (coupons, price match, store credit, warranty, wholesale, payment change, address change) enforced in the pipeline with an audit and Sigma event. | `test_08`, `test_08b`-`test_08d` | Implemented. |
| 9 | L3 RAG | Permission-aware retrieval (ReBAC) | `rag.PolicyIndex.retrieve` filters ChromaDB by `audience` using `policy.evaluate("read_policy_doc")`; `data.get_order_for` uses `policy.rebac_check`. Since v1.6 the vectors come from a local Ollama embedding model (`nomic-embed-text`, semantic search, text stays on the host) with a stable hashed-word fallback when Ollama is down; the audience filter applies in both modes. | `test_09`, `tests/test_rag_embeddings.py` | Implemented (OpenFGA-style model in Python, not an OpenFGA server). |
| 10 | L3 RAG | Document sanitiser and spotlighting | `rag.sanitise()` strips HTML comments, zero-width characters and injection lines; chunks wrapped in `<untrusted_document>`. | `test_10` | Implemented. |
| 11 | L3 RAG | Memory-write validation and erasure | `app/memory.py`: key whitelist, per-key regex, injection and PII checks; `erase()` removes memory and anonymises audit rows; UI "Erase my data", API `DELETE /api/v1/me`. | `test_11` | Implemented. |
| 12 | L4 Tool | OBO user-scoped tokens | User id comes only from the verified token; `data.get_order_for` enforces ownership; MCP server requires `user_id`. | `test_12`, `tests/test_api.py` | Implemented. |
| 13 | L4 Tool | Cedar/OPA policy-as-code | Cedar engine (`cedarpy`) evaluates every tool call against `policies/retail.cedar`: default deny, read/write action groups, owner relation, cap compared in cents (filled from `return_policy.md`), read-only tokens cannot write. `policy.refund_decision()` for the HITL route. | `test_13`, `test_13b`-`test_13d` | Implemented. Cedar runs embedded in the app, not as a separate policy service. |
| 14 | L4 Tool | Human-in-the-loop | Over-cap refunds queue; only manager U-101 may approve; approval writes the refund; one refund per order. | `test_14`, `test_eval_gate.py` | Implemented. |
| 15 | L4 Tool | MCP pinning and description scan | Both servers in `.mcp.json` are in-repo, read-only Python servers with no write tools and no path arguments, so no client setting or MCP root can widen them. `policies/mcp_manifest.json` holds tool-description hashes; `python -m app.guardrails.mcp_guard --live` (in CI) launches both and compares (rug pull, poisoning, shadowing); the scan refuses write tools and the generic filesystem server. The `.claude/settings.json` deny rule is a backstop. | `test_15`, `test_15b`-`test_15e` | Implemented. |
| 16 | L5 Sandbox | Container isolation | `Dockerfile` non-root user; compose: read-only filesystem, `cap_drop: ALL`, `no-new-privileges`, memory/pid limits. | `test_16` (config), live check | Implemented and verified on a running stack (user 10001, read-only fs). |
| 17 | L5 Sandbox | Egress allowlist | App-level `assert_egress_allowed`; Docker `internal` networks plus Squid allowlist (`deploy/squid.conf`). | `test_17` (config), live check | Implemented and verified live: unlisted host blocked (403 / no DNS), gateway host reachable. |
| 18 | L6 Output | Output DLP | `output_guard`: PII, secrets, internal IPs redacted. | `test_18` | Implemented. |
| 19 | L6 Output | Markdown/link exfil filter | URLs and `![](...)` images removed from output. | `test_19` | Implemented. |
| 20 | L6 Output | Groundedness | Three layers: (1) patterns check order ids, amounts, numbers, dates, warehouses, statuses, items and invented channels; (2) the model must return `claims` (field and value) for every fact it states, and each must match the facts exactly; (3) a model judge checks every free-text statement against the facts. Any failure, or the judge being unavailable, gives the deterministic template. | `test_20`, `test_20b`, `tests/test_partial_controls.py`; live check: three real Claude replies passed all three layers | Implemented. |
| 21 | L6 Output | Canary detection | Canary token embedded in the system prompt; any appearance in output blocks the reply and raises a critical SIEM event. | `test_21` | Implemented. |
| 22 | L6 Output | Schema and encoding validation | Model must return `{"message": string}`; one automatic re-ask; `<` `>` encoded in output. | `test_22` | Implemented. |
| 23 | L6 Output | AI labelling | Visible "AI-generated response" line plus `ai` metadata (provider, model, timestamp) in every result. | `test_23` | Implemented. |
| 24 | L6 Output | OTel audit trail, SIEM, CI/go-live gates | `telemetry.py`: spans, persistent audit, Sigma-style events, and every security event also as a `security_event` span; the collector (`deploy/otel-collector.yaml`, contrib image) forwards those spans to `SIEM_OTLP_ENDPOINT` through the egress proxy; `.github/workflows/ci.yml` runs the live MCP scan, the 24-control file and the eval gate. | `test_24`, `test_24b`, `test_security_events_exported_as_spans`, `test_eval_gate.py` | Partial: export verified against a test collector; no real SIEM endpoint yet; the collector config has not been run in Docker; CI not yet run on GitHub. |

## Summary

| Status | Count | Controls |
|---|---|---|
| Implemented | 22 | 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23 |
| Partial | 2 | 3, 24 |
| Not implemented | 0 | none |

Every row states its own limit. Remaining work to move a "Partial" control to "Implemented" is tracked in [14_Known_Limitations_and_Roadmap.md](14_Known_Limitations_and_Roadmap.md).

## Additional controls beyond the 24

- **Claude Code hooks** (`.claude/settings.json`): `PreToolUse` blocks direct writes to retail tables and refunds above the cap without `supervisor_hitl=True`; `PostToolUse` masks PII in MCP tool output (`updatedMCPToolOutput`) and blocks Bash output that contains PII. Both hooks match only Bash and the project's two MCP servers.
- **Persisted refund idempotency:** `UNIQUE(order_id)` on `refunds`.
- **Audit hygiene:** raw customer text is never stored; erasure anonymises audit rows.

## Verification commands

```powershell
python -m pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v
python -m app.guardrails.mcp_guard
```
