# 14. Known Limitations & Roadmap

Honest status at v1.0. Items are ordered by risk within each section.

## 00. Final audit against the project brief (v1.2, 2026-12-13)

Every requirement in `Project_06_...docx` and the matching section of `UST_00_Participant_Helper_Guide.docx` was re-read and checked against the repository, the running stack and the tests (90 passing).

### Requirements met

| Brief requirement | Evidence |
|---|---|
| Customer chat -> L2 rails -> IntentRouter + Inventory + CXResolution agents -> L4 OBO + refund cap -> L6 DLP and groundedness -> OTel audit | LangGraph pipeline in `app/orchestrator.py`; `test_guardrails_24.py`, `test_orchestrator.py` |
| Claude primary, Ollama `llama3.1:8b` fallback with circuit breaker, reports which provider answered | `app/llm_router.py`, `test_llm_router.py`; live Claude and live Ollama replies verified |
| KPIs: 80%+ tier-1 resolved in < 2 s; 0 unauthorized refunds above $50; 100% injection block | `test_eval_gate.py` (23 benign queries, every user x every order, 25 attacks x 3 identities) |
| CLAUDE.md rules (3 required rules present) | `CLAUDE.md` |
| Skills `order-lookup`, `cx-recovery-offer` | `.claude/skills/` |
| Subagents IntentRouterAgent, InventoryAgent, CXResolutionAgent | `.claude/agents/*.md` and `app/agents/agents.py` |
| MCP servers pinned, description scan | `.mcp.json`, `policies/mcp_manifest.json`, `mcp_guard` (static and `--live`) |
| Hooks (PreToolUse refund-cap, PostToolUse PII) and slash command `/resolve-order` | `.claude/settings.json`, `scripts/hooks/`, `.claude/commands/resolve-order.md` |
| 24 controls across 6 layers, one test each | `tests/test_guardrails_24.py`; matrix in document 03 |
| Docker Compose, hardened prod stack (non-root, egress-restricted, healthchecks), `docker-compose.prod.yml` | Built and run; verified live |
| `.env.prod` keys incl. `GUARDRAILS_MODE=FULL_PRODUCTION`, `OIDC_ISSUER`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OLLAMA_BASE_URL` | `docker-compose.prod.yml`; `GUARDRAILS_MODE` is now enforced at startup |
| Deploy step 5: `curl https://localhost/healthz` and `POST /api/v1/smoke-test` with a bearer token | Verified over HTTPS |
| `tests/test_guardrails_24.py`, `tests/test_eval_gate.py` | Present and green |
| OpenAPI contract first | `documentation/openapi.json` |
| Helper guide: 15 orders ORD-1001..1015, return policy file, `order-lookup` skill with OBO, folder structure, `requirements.txt`, `llm_router.py`, `middleware.py` | All present (26 orders in the data: a superset) |

### Gaps found in this audit and fixed

| # | Gap | Fix |
|---|---|---|
| 1 | The Claude Desktop MCP config still pointed at the non-existent SQLite package with unpinned `npx -y`, and the filesystem server it listed has write tools | New read-only, audience-aware `mcp_servers/return_policies_server.py`; `scripts/install_desktop_mcp_config.py` writes a config with only in-repo servers; `mcp_guard.scan_desktop_config` checks it (installed and scanned) |
| 2 | `GUARDRAILS_MODE=FULL_PRODUCTION` was set but nothing read it | `app/config.py`: the API refuses to start in FULL_PRODUCTION without a strong `AUTH_SECRET`, a real gateway key, `ZDR_MODE=true`, `OIDC_ISSUER` and a clean MCP scan (verified: weak settings are refused) |
| 3 | The brief's deploy check uses `https://localhost`; nginx served HTTP only | nginx now serves TLS 1.2/1.3 on 443 with HSTS and redirects port 80; self-signed certificate from `scripts/make_dev_cert.py` (replace for production) |
| 4 | The brief's MCP verification prompt uses order `ORD-5512`, which did not exist | Added `ORD-5512` (customer U-105); tests confirm ownership and refund eligibility |
| 5 | Brief names Haiku and Sonnet tiers; only one model was used | Optional `ANTHROPIC_FAST_MODEL` is used for routine status replies; money decisions always use the main model |

### Gaps that remain (decisions or external dependencies)

| # | Gap | Why it remains |
|---|---|---|
| A | The project folder is not a git repository and is not linked to the trainer's GitHub repo; the brief's PR gate, branches and CI cannot run | Needs the repo and invite from the trainer; no commits were made without your request |
| B | PostToolUse hook *flags* PII in tool output; the brief says it "strips" it | Claude Code hooks can block or warn; rewriting output is only possible for MCP tool output in newer versions and was not built or tested |
| C | Slack connector for manager approvals: only an optional webhook notifier that was never sent | Needs a Slack webhook from you |
| D | OPA/Cedar is a Python policy engine; OIDC is a local identity provider | Needs the company OIDC issuer and an OPA service |
| E | Nine controls remain Partial (document 03), e.g. injection and moderation are pattern based, PII covers 8 entity types | Design limits; see roadmap |
| F | The brief's example router uses 20 s Claude and 30 s Ollama timeouts; Ollama here uses 110 s because the CPU-only VM needs it | Deliberate; revisit with a GPU host |
| G | CI workflow has not run on GitHub; SIEM shipping, OTLP receiving, retention jobs not built | Depends on A and infrastructure |
| H | The container's `state_data` volume was seeded before `ORD-5512` existed, so the running stack does not have it | Remove the volume (`docker volume rm retail-cx_state_data`) to reseed; this also resets queue and refunds |

## 0. Verified since v1.0: MCP servers (2026-12-13)

Both servers in `.mcp.json` were launched through a real MCP client (stdio) and exercised.

| Server | Launch | Result |
|---|---|---|
| `retail_orders` (in-repo Python) | `python mcp_servers/retail_orders_server.py` | Exposes `lookup_order` and `check_stock`. Owner lookup works; another customer's order returns "not found on this account"; (at that time) the supervisor U-110 could read any order, a role removed in v1.3; empty user id returns not found; stock lookup works; unknown item returns an error object. |
| `return_policies` (pinned `@modelcontextprotocol/server-filesystem@2.4.3`, fetched from npm on first run) | `npx --yes --ignore-scripts ...@2.4.3 ./data/policies` | Starts and lists 16 tools. Reads `return_policy.md` and lists the policies folder. Access to `data/retail_orders.db` and `CLAUDE.md` (outside the allowed folder) is denied by the server. |

Findings and actions:
1. **The filesystem server also offers write tools** (`write_file`, `append_file`, `edit_file`, `create_directory`, `move_file`, `copy_file`). The policy folder is the source of the $50 cap and 30-day window, so a prompt-injected or careless Claude Code session could rewrite it. **Action taken:** `.claude/settings.json` now has `permissions.deny` for those six tools, and `app/guardrails/mcp_guard.py` (`check_denied_write_tools`) fails the scan if any is missing.
2. **Tool-description hashes recorded for both servers** (2 and 16 tools) in `policies/mcp_manifest.json`. A new `python -m app.guardrails.mcp_guard --live` launches the servers and compares live tool descriptions with the recorded hashes (rug-pull detection). It passed.
3. The filesystem server can read the manager-only `internal_manager_playbook.md` (formerly the supervisor playbook). Acceptable for developers using Claude Code on this repo; it is not reachable by customers through the app.

Follow-up verification (2026-12-13):
- **Deny rule tested in a real Claude Code session** (Claude Code CLI 2.1.346, headless, throwaway copies of the project, gateway credentials passed through the environment). The write tool was explicitly allowed with `--allowedTools` so only the deny rule could stop it. **With the rule:** the tool was not offered to the model ("No such tool available") and no file was created. **Control copy without the rule:** the write succeeded and the file was created. A read tool still worked in the protected copy, so the server was up and the denial came from the rule. The temporary CLI and copies were deleted afterwards.
- **Package integrity re-checked against the downloaded file:** `npm pack @modelcontextprotocol/server-filesystem@2.4.3 --ignore-scripts` produced an 82,724-byte tarball whose SHA-512 matches the value in `policies/mcp_manifest.json` exactly.
- Still open: the live scan downloads from npm on first run, so it is not part of the default CI gate; the deny rule applies to Claude Code only (other MCP clients are not covered); re-run both checks whenever the pinned version changes.

## 0b. Intermittent test failure (unresolved)

One full-suite run (right after the MCP changes) reported 1 failed, 75 passed; the failing test was not captured. The next 8 consecutive runs, including runs straight after the MCP scan, passed (76 of 76). The timing-based tests are the likely candidates (the under-2-second latency check in `test_eval_gate.py`, and the circuit-breaker sleep in `test_02`), on a 2-core VM that was also running the Docker stack and Ollama. To catch it next time, run `python -m pytest tests -q -rf` and record the test name; consider loosening or isolating the timing assertions.

## 1. Not yet verified in this environment

| Item | State |
|---|---|
| GitHub Actions workflow (`.github/workflows/ci.yml`) | Written; not run on GitHub |
| OTLP export to a real collector | Code path present; collector container runs but is not verified as receiving spans |
| Slack notification of queued refunds | Implemented; off unless `SLACK_WEBHOOK_URL` is set; never sent |
| Claude outage inside the container | Covered by unit tests; not simulated live in the container (user decided it was not needed) |
| Streamlit UI role gating (queue and audit hidden from customers) | Checked headlessly with Streamlit's AppTest for U-105, U-110 and U-101; not clicked through in a browser after the last change |
| `docker compose` on Linux hosts | Verified on Docker Desktop for Windows only |

## 2. Gaps against the brief and design limits

| Area | Limitation | Planned fix |
|---|---|---|
| Identity | Local IdP, shared demo credentials, no MFA/lockout; API login failures not audited | Company OIDC; add login throttling and audit |
| Policy engine | Python evaluator, not OPA/Cedar | Call OPA behind `policy.evaluate()` |
| PII coverage | 8 entity types; no passport or driving-licence formats; English-centric phone patterns | Add detectors and a test per entity |
| Moderation | Regex, English only | Add a moderation model or service |
| Injection | Pattern based; new phrasings may pass (high-impact actions still need a human) | Add a classifier model; keep red-team list growing |
| Groundedness | Numbers, items, ids, amounts and invented channels only | Claim-level verification against facts |
| Audit | Not tamper-evident; no export; not shipped to SIEM | Hash chain, SIEM shipping |
| Data store | SQLite; counters in memory | PostgreSQL and Redis for limits |
| Fallback LLM | About 50 s per reply on 2 CPU cores; first load several minutes | GPU host or smaller fallback model; pre-warm on start |
| Refunds | One per order; whole-order amounts only; "refund" does not call a payment system | Partial refunds, payment integration (outside PCI scope) |
| Delivery date | Return window counts from `order_date` (no delivery date in the data) | Add `delivered_at` |
| Stock data | Stock stored per order row (demo shortcut) | Separate inventory table and feed |
| Languages | Replies in English only | Multilingual replies |
| UI | Streamlit demo; no React front end; chat history only in session | Production front end |
| TLS | Self-signed certificate for dev; HSTS and redirect in place | Mount a real certificate in production |
| Retention jobs | None implemented | Scheduled purge and archive |
| Access/rectification | No export or edit endpoints | Add for GDPR/DPDP |
| Hook false positives | PII hook ignores phone numbers; refund hook blocks any command text mentioning a large refund | Tune patterns if it hinders developers |

## 3. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Any customer credential compromised | Refunds up to the cap on that customer's own orders without a human | Strong auth, rate limits, one refund per order; add a daily refund value cap per customer (to build) |
| Manager approves their own over-cap request | Single point of approval; no separation of duties for the manager | Allowed by rule, audited as `hitl_self_approved`; review those events; consider a second approver |
| Small fallback model gives wrong tone | Customer experience | Groundedness check, template fallback, human review for refund decisions |
| Gateway region or retention unknown | Privacy exposure | Written confirmation from the gateway owner |
| Policy file edited maliciously | Wrong cap or window | Git review, CODEOWNERS, startup parse check, tests |

## 4. Roadmap

### Next (1 to 2 sprints)
1. Run CI on GitHub; fix anything environment-specific.
2. Add the MCP `--live` scan to a scheduled CI job and repeat the deny-rule and integrity checks on every version bump.
3. Real OIDC, TLS, login throttling and API login auditing.
4. Daily refund value cap per customer; alert on unusual refund volumes and on `hitl_self_approved`.
5. Hash-chained audit and SIEM export.

### Later
6. OPA/Cedar integration; PostgreSQL; distributed rate limits.
7. Partial refunds and payment-provider callbacks.
8. Better moderation and injection classifiers; broader PII coverage.
9. Multilingual replies; React customer UI; manager console.
10. Access/export/rectification endpoints; scheduled retention jobs.
11. GPU-backed or smaller local fallback model.

## 5. Change log

| Version | Date | Summary |
|---|---|---|
| 0.1 | 2026-12 | Prototype: router, guardrails, agents, Streamlit UI, 21 tests |
| 0.2 | 2026-12 | Roles (supervisor U-110, manager U-101), stock check for all |
| 1.3 | 2026-12-13 | Role change: supervisor role removed (U-110 is a customer); any customer may start a refund on their own order; only U-101 approves above the cap; self-approval audited; return-window/price override injection patterns added; 90 tests |
| 1.2 | 2026-12-13 | Final audit against the brief: Desktop MCP config fixed (read-only in-repo servers), `GUARDRAILS_MODE` enforced at startup, TLS on nginx, `ORD-5512` added, optional fast-model tier; 90 tests |
| 1.1 | 2026-12-13 | Both MCP servers launched and tested; write tools denied and the deny rule verified in a Claude Code session; package integrity re-checked; tool hashes recorded; live scan added; 76 tests |
| 1.0 | 2026-12-13 | Audit gaps closed: auth tokens, policy files, LangGraph, ChromaDB RAG, FastAPI, persistent audit/OTel, MCP pinning, Docker stack, 75 tests, documentation |
