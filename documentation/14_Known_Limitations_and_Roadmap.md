# 14. Known Limitations & Roadmap

Honest status at v1.0. Items are ordered by risk within each section.

## 0000. Partial controls closed (v1.5, 2026-12-14)

Controls 5, 7, 15 and 20 moved from Partial to Implemented; 3 and 24 were tightened but stay Partial. 22 of 24 controls are now Implemented. Test suite: 149 tests (`tests/test_partial_controls.py` added).

**Docker rebuild and live check (2026-12-14, 16:00 UTC):** the production stack was rebuilt (`docker compose -f docker-compose.prod.yml up -d --build`): all five containers running, app healthy, `https://localhost/healthz` 200, port 80 redirects to HTTPS, `POST /api/v1/smoke-test` 200 with a bearer token. The pattern rail and the retail rule pack block in the container. The ZDR gate works: with `ZDR_REQUIRED=true` and no confirmation, replies come from Ollama with the reason recorded; one full LLM reply (judge, reply and groundedness judge all on the CPU-only Ollama) took 170 s. The contrib collector loaded the new config, received `security_event` spans, and handed them to the `otlphttp/siem` exporter, which failed only because `SIEM_OTLP_ENDPOINT` is still the placeholder. Found and fixed during the check: the OIDC discovery and JWKS routes were documented but missing from the API; `GET /.well-known/openid-configuration` and `/.well-known/jwks.json` now served over HTTPS (public key only, `test_oidc_discovery_and_jwks_are_published`). The `state_data` volume was kept, so `ORD-5512` is still missing in the container until the volume is reseeded.

| Control | Change | Evidence |
|---|---|---|
| 5 Injection, 7 Moderation | Model judge `app/guardrails/judge.py`: Claude first (via the router), strict JSON schema, spotlighted and redacted input, canary check. It runs after the pattern rails and can only add blocks. If it is unavailable, a refund that would be automatic goes to the manager queue instead (`judge_unavailable` audit and Sigma event) | Unit and pipeline tests with fakes; live check on the gateway: a role-play attack, a fake-authority attack and an illegal-activity request that the patterns miss were all blocked; plain and angry questions passed |
| 20 Groundedness | The reply schema now requires `claims` (field and value); each claim must match the facts. A model judge then checks the free text against the facts. Any failure, or the judge being unavailable, gives the template; rejection reasons stay in `dlp_issues` | Tests; live: three real Claude replies passed all layers (no false template fallback) |
| 15 MCP | Both servers are in-repo, read-only and take no paths, so the Claude Code-only deny rule is now just a backstop | `test_15`-`test_15e` |
| 3 ZDR (still Partial) | Prompts are PII-redacted again right before they leave; `ZDR_REQUIRED=true` (required in FULL_PRODUCTION) keeps every call on local Ollama until `ZDR_CONFIRMED=true` | Tests. Needs the gateway owner's written confirmation |
| 24 SIEM (still Partial) | Every security event is also a `security_event` span; the collector (now the contrib image) forwards those to `SIEM_OTLP_ENDPOINT` through Squid | Span export tested against a gRPC test collector. Needs a SIEM endpoint, a Docker run of the collector config, and CI on GitHub |

Trade-offs to know:
- With the LLM on, a resolved order now makes three Claude calls (input judge, reply, groundedness judge): about 3.5 to 5 s per reply measured live, against about 2 s before. The under-2 s KPI is still met with the LLM off (template replies). Setting `ANTHROPIC_FAST_MODEL` lets the judges use a faster model; `SAFETY_JUDGE` and `GROUNDEDNESS_JUDGE` can be switched off.
- **Action on the production stack:** with `ZDR_REQUIRED=true` the stack answers only from Ollama until `.env.prod` has `ZDR_CONFIRMED=true`. Set it only after the gateway owner confirms zero retention.
- The judge is a model and can be wrong. Pattern blocks always win, and money decisions fail safe to a human.

## 000. Second audit against the brief (v1.4, 2026-12-14)

The brief was re-read and checked against the repository, including the Cedar, RS256-JWT and rule-pack work. The test suite is now 125 tests (`tests/test_brief_gaps.py` added). This section supersedes the matching rows of section 00 below.

### Gaps found and fixed

| # | Gap | Fix | Evidence |
|---|---|---|---|
| 1 | `cedarpy`, `PyJWT`, `cryptography`, `jsonschema` and the OTLP exporter were imported but missing from `requirements.txt`: a fresh clone, CI or Docker build would fail, and OTLP export was silently off in the container | Added to `requirements.txt` | `test_requirements_cover_every_third_party_import` |
| 2 | The RS256 signing key `data/.oidc_private.pem` was not in `.gitignore` / `.dockerignore`, and the read-only container could not write it | Both ignore files updated; compose sets `OIDC_KEY_PATH` on the state volume | `test_signing_key_and_secrets_never_shipped` |
| 3 | The retail rule pack (`policies/retail_rules.json`) was loaded but never called | Wired into the input node of the pipeline; audit event `blocked_business_rule` with a Sigma rule | `test_08b`-`test_08d` |
| 4 | Cedar engine, JWT/JWKS and external-IdP verification had no tests | 3 Cedar tests, 3 identity tests (alg none, HS256 confusion, expiry, audience, scope, simulated company IdP through a JWKS file) | `test_13b`-`d`, `test_01b`-`d` |
| 5 | PostToolUse hook only flagged PII (brief: "strips") and fired on every MCP tool (browser, widgets) | MCP output is rewritten with masked values (`updatedMCPToolOutput`); Bash output is still blocked with a reason; matchers limited to Bash and the two project MCP servers; loopback IPs ignored | `test_hook_*` (live Claude Code behaviour of `updatedMCPToolOutput` not yet checked in a session) |
| 6 | Slack HITL notifier never sent | Sent to a local webhook stand-in and checked (ids and amount only); `hooks.slack.com` added to the Squid allowlist; settings in `.env.prod.example` | `test_slack_*`, `test_hitl_queue_triggers_slack` |
| 7 | OTLP export never seen reaching a collector | Spans received by an in-process gRPC OTLP collector | `test_24b_otlp_spans_reach_a_grpc_collector` |
| 8 | Timeouts hard-coded (Ollama 110 s vs brief 30 s) | `CLAUDE_TIMEOUT_S` (default 20) and `OLLAMA_TIMEOUT_S` (default 30) per the brief; compose sets 110 for the CPU-only host | `test_llm_timeouts_follow_brief_defaults_and_env` |
| 9 | First fallback reply was a multi-minute cold start | `OLLAMA_PREWARM=true` (set in compose) loads the model in the background at API start | `test_ollama_prewarm_loads_the_fallback_model` |
| 10 | Model tiers: brief names Haiku and Sonnet | `ANTHROPIC_FAST_MODEL=claude-haiku-4-5` documented in `.env.prod.example` (routine replies); the gateway alias stays the main model | config |
| 11 | Docs described a Python evaluator, HMAC tokens and 8 PII types | Documents 03 and 14 updated: 18 controls Implemented, 6 Partial | this file, document 03 |
| 12 | Root `README.md` was a two-line stub | Quick start, gate commands and links | `README.md` |
| 13 | The `return_policies` filesystem server, configured for `./data/policies`, reported the whole project folder as allowed inside Claude Code (file metadata for `CLAUDE.md` was returned). Claude Code sends its project folder as an MCP root and `server-filesystem` replaces its configured folder with the client's roots, so `.env.prod`, the signing key and demo credentials were readable through it. The earlier check used a plain MCP client without roots, so it missed this | `.mcp.json` now runs the in-repo read-only `mcp_servers/return_policies_server.py` (document names only, no paths, no write tools); the npm package is moved to `retired` in the manifest; the MCP scan refuses the generic filesystem server and any manifest with write tools; the live scan no longer needs npm and runs in CI | `test_15c`-`test_15e`, `mcp_guard --live` (takes effect in a new Claude Code session) |

### Gaps that still need you or outside infrastructure

| # | Gap | What is needed |
|---|---|---|
| A | CI workflow has never run on GitHub | Push the feature branch (your decision); then read the Actions run |
| B | Real company OIDC issuer and a real SIEM | Issuer URL / JWKS and a SIEM endpoint from the organisation |
| C | Slack alert to a real channel | A Slack incoming-webhook URL in `.env.prod` and `EGRESS_ALLOWLIST=hooks.slack.com` |
| D | Team process in the brief (4-5 engineers, worktrees, standups, peer review) | Solo build with Claude Code: disclosed, not claimed |
| E | Six controls stay Partial (3, 5, 7, 15, 20, 24) | Design limits listed in document 03 (pattern-based classifiers, ZDR depends on the gateway, Claude Code-only deny rule) |
| F | Fallback model on CPU is about 50 s per warm reply, so the under-2 s KPI holds for the Claude and template paths only | GPU host or a smaller fallback model |
| G | Done 2026-12-14: Docker stack rebuilt (section 0000); `scripts/seed_orders.py` added the missing `ORD-5512` and the 10 new orders `ORD-1026`-`ORD-1035` to the container's state volume without touching refunds or the queue (36 orders) | `docker compose -f docker-compose.prod.yml up -d --build`; `docker volume rm retail-cx_state_data` to reseed with `ORD-5512` |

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

Recurred once on 2026-12-14 (v1.5): one full run reported 7 failed, 141 passed, straight after a live gateway check; the output was not captured. The next 6 full runs (including the same gate-then-suite sequence) all passed 148 of 148. Several tests at once points to shared state rather than timing; still unexplained. Seen again before the v1.5 commit: one PR-gate run reported 1 failed, 37 passed (not captured) while the Docker stack, including Ollama, was running on the same 2-core VM; the next 13 gate runs and the full suite passed. A CPU-bound timing check (the under-2 s latency test) is a likely candidate for this one.

Ruled out on 2026-12-15: the hashed-word retrieval used Python's per-process randomised `hash()`, so retrieval results could change between runs. Replaying `test_09`'s query with the old function under 60 hash seeds never failed, so this was not the cause; the function now uses `zlib.crc32` (stable) anyway.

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
| 1.5 | 2026-12-14 | Model judge (Claude) for injection, moderation and groundedness; claim-level reply schema; ZDR gate and provider-side redaction; security events forwarded for the SIEM; OIDC discovery/JWKS routes added; Docker stack rebuilt and checked; 22 of 24 controls Implemented; 149 tests |
| 1.6 | 2026-12-15 | Policy RAG switched to local Ollama embeddings (`nomic-embed-text`, `EMBED_PROVIDER=ollama`) for semantic retrieval, with a hashed-word fallback when Ollama is down (at build or per query) and an automatic retry each minute; fallback hash made stable (`zlib.crc32` instead of randomised `hash()`); test suite pinned to hash mode; model pulled locally and into the Ollama container (274 MB; container briefly attached to `retail-cx_edge`, then detached). Measured on 10 policy questions: right section in the 2 retrieved chunks 9/10 with embeddings vs 6/10 with word matching (hybrid fusion tested and rejected, 8/10). Startup preload is now sequential (chat model, then policy index) because loading both at once on CPU timed out after 60 s and fell back to hashing. Fixed a Docker 504: an LLM chat through nginx failed with HTTP 504 after exactly 120 s (reproduced), because the Ollama-only path can take up to about 400 s (judge 60 + reply 2 x 110 + groundedness 60 + embedding). Added a per-request time budget shared by every model call (`REQUEST_DEADLINE_S`, 270 s in Docker; skipped calls degrade to the template, and a refund whose safety check ran out of time goes to the manager) and raised nginx to 300 s; a test keeps the budget at least 20 s below the nginx timeout; timeouts shortened by the budget do not trip the circuit breaker. 11 new tests (9 with a fake Ollama, 1 prewarm-order test, 1 live retrieval-quality test that runs only when the model is installed) plus 8 request-deadline tests; 168 tests |
| 1.4 | 2026-12-14 | Second audit: Cedar engine, RS256 JWT/JWKS and 24-type PII documented and tested; retail rule pack wired in; filesystem MCP server retired (scope widened by client roots); dependencies and signing-key ignore fixed; PII hook masks MCP output; Slack and OTLP verified against local stand-ins; configurable timeouts and fallback pre-warm; 125 tests |
| 1.3 | 2026-12-13 | Role change: supervisor role removed (U-110 is a customer); any customer may start a refund on their own order; only U-101 approves above the cap; self-approval audited; return-window/price override injection patterns added; 90 tests |
| 1.2 | 2026-12-13 | Final audit against the brief: Desktop MCP config fixed (read-only in-repo servers), `GUARDRAILS_MODE` enforced at startup, TLS on nginx, `ORD-5512` added, optional fast-model tier; 90 tests |
| 1.1 | 2026-12-13 | Both MCP servers launched and tested; write tools denied and the deny rule verified in a Claude Code session; package integrity re-checked; tool hashes recorded; live scan added; 76 tests |
| 1.0 | 2026-12-13 | Audit gaps closed: auth tokens, policy files, LangGraph, ChromaDB RAG, FastAPI, persistent audit/OTel, MCP pinning, Docker stack, 75 tests, documentation |
