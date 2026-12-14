# 13. Architecture Decision Records (ADRs)

Format: context, decision, consequences. Status: Accepted unless stated.

## ADR-001: The model never makes business decisions
- **Context:** The brief's main risk is prompt injection producing refunds or discounts.
- **Decision:** Eligibility, amounts, roles and approvals are computed in code from policy. The LLM only phrases the result, and its output is checked against the facts.
- **Consequences:** Injection can at worst change wording, not money. Replies are less free-form; some phrasing quality depends on the model.

## ADR-002: Claude first, Ollama only on failure, template as last resort
- **Context:** Continuity requirement with a company gateway that can return 401/5xx.
- **Decision:** Every request tries Claude first. Any failure, an open circuit breaker or an exhausted budget routes to local `llama3.1:8b`. If that fails too, a fixed template answers.
- **Consequences:** Service stays up; fallback replies are slow on small hardware (about 50 s on 2 cores). The breaker skips Claude for 30 s after 3 failures to avoid waiting on a dead gateway.

## ADR-003: Do not send `temperature` to the gateway
- **Context:** The gateway model rejects `temperature` with HTTP 400.
- **Decision:** Never send it. Behaviour is made predictable by deterministic facts and strict JSON output instead.
- **Consequences:** No temperature tuning available.

## ADR-004: One role rule per duty, held in a policy file
- **Context:** Requirement (revised, see ADR-018): any customer starts refunds for their own orders; only U-101 may approve above the cap.
- **Decision:** `policies/tool_policy.json` is the role/action table; `policy.evaluate()` is default-deny; the cap and window are parsed from `return_policy.md`.
- **Consequences:** Policy changes are file changes reviewed in Git. Roles are by user id for the demo; a real IdP would map groups to roles.

## ADR-005: Local OIDC-style identity provider for the demo
- **Context:** The UI let anyone pick the privileged user from a dropdown. A company IdP is not available in this environment.
- **Decision:** Password login with PBKDF2 hashes issues HMAC-signed, expiring, scoped tokens. All identity comes from verified claims.
- **Consequences:** Same contract as OIDC, easy to swap. Not production grade (no MFA, no lockout, no refresh tokens).

## ADR-006: Policy engine in Python, not OPA/Cedar binaries
- **Context:** The brief asks for OPA/Cedar policy-as-code. Installing and running OPA needs a download and another service.
- **Decision:** Declarative JSON rules evaluated by a small Python engine with default deny; same shape as a future Rego/Cedar port.
- **Consequences:** Control 13 is marked Partial. Migration path: keep `evaluate()` as the interface and call OPA behind it.

## ADR-007: ChromaDB with local hash embeddings
- **Context:** The stack names ChromaDB; its default embedding model downloads files from the internet.
- **Decision:** Use ChromaDB with our own hashed bag-of-words embedding computed locally; metadata `audience` drives permission filtering.
- **Consequences:** No downloads and deterministic tests. Retrieval quality is basic; fine for a small policy set. Swap in a real embedding model for larger corpora.

## ADR-008: Replace the brief's SQLite MCP package with an in-repo read-only MCP server
- **Context:** `@modelcontextprotocol/server-sqlite` does not exist on npm (404), so the configuration could never work and the name is a typosquatting opportunity. A generic SQL server would also bypass ownership checks.
- **Decision:** `mcp_servers/retail_orders_server.py` exposes only `lookup_order(order_id, user_id)` and `check_stock(item)` through the same ReBAC policy. The filesystem server is pinned to an exact version with its integrity hash and `--ignore-scripts`. A scanner verifies pins and tool-description hashes.
- **Consequences:** No direct SQL for Claude Code. Both servers were launched through an MCP client and tested (2026-12-13). The filesystem server exposes write tools, so Claude Code is configured to deny them (`permissions.deny`), and `mcp_guard` fails if that rule is removed. The rule was verified in a real Claude Code session (denied tools are not offered to the model) and the pinned package hash matches the downloaded tarball.

## ADR-009: Persist audit data and drop raw text
- **Context:** An in-memory audit list is lost on restart and can leak customer text.
- **Decision:** `audit_log` table plus Sigma-style JSONL events; raw message text is dropped before writing; erasure anonymises rows instead of deleting them.
- **Consequences:** Security evidence is kept while personal links are removed. Not tamper-evident yet.

## ADR-010: Mutable data lives on a volume; the container filesystem is read-only
- **Context:** The hardened container has a read-only root filesystem; refunds, queue and memory need writes. A first deployment test failed with "readonly database".
- **Decision:** `RETAIL_DB` points to the `state_data` volume, seeded from the image on first start; audit uses `audit_data`.
- **Consequences:** Data survives restarts and image updates; reseeding requires removing the volume.

## ADR-011: Egress through an allowlist proxy on internal networks
- **Context:** Agent containers must not reach arbitrary hosts.
- **Decision:** `backend` and `egress` Docker networks are internal; only Squid joins an external network and allows two hosts. App also checks hosts in code.
- **Consequences:** Verified live (unlisted host blocked, gateway reachable). Adding a host needs two edits (Squid ACL and `EGRESS_ALLOWLIST`). The Ollama model pull requires a temporary network attachment.

## ADR-012: One refund per order, enforced in the database
- **Context:** Early testing showed the same order queued and approved twice.
- **Decision:** `refunds.order_id` is UNIQUE; `refund_state()` blocks new requests when a refund exists or is pending.
- **Consequences:** Partial refunds and multi-item refunds are not supported (roadmap).

## ADR-013: Rule-based intent routing
- **Context:** KPI of resolution under 2 s and the need to keep decisions auditable.
- **Decision:** Keyword/regex intent routing with an off-topic list; no model call to classify.
- **Consequences:** Fast and testable; less flexible for unusual phrasing (returns "unknown" rather than guessing).

## ADR-014: Claude Code hooks protect development, not runtime
- **Context:** The brief asks for PreToolUse/PostToolUse hooks.
- **Decision:** `.claude/settings.json` hooks block direct writes to retail tables and large refund text; scan tool output for PII (phone numbers excluded because of false positives on file names).
- **Consequences:** Protects developers using Claude Code on this repo; they also block legitimate commands that merely mention large refunds (use file tools instead).

## ADR-015: Claude Desktop uses an in-repo read-only policy server
- **Context:** The final audit found the Desktop MCP config still referenced the non-existent SQLite package, and the third-party filesystem server cannot have its write tools denied in Claude Desktop (the deny rule exists only in Claude Code settings).
- **Decision:** `mcp_servers/return_policies_server.py` offers only `list_policies` and `read_policy` (sanitised, audience-aware, no path traversal). `scripts/install_desktop_mcp_config.py` installs a config with only in-repo servers. Claude Code keeps the pinned filesystem server with the write tools denied.
- **Consequences:** No npm dependency for Desktop; two clients use two policy servers by design.

## ADR-016: Enforce `GUARDRAILS_MODE=FULL_PRODUCTION` at startup
- **Context:** The brief sets `GUARDRAILS_MODE=FULL_PRODUCTION` but nothing used it.
- **Decision:** `app/config.py` makes the API refuse to start in that mode without a strong signing secret, a real gateway key, ZDR on, an issuer and a clean MCP scan.
- **Consequences:** Misconfigured production deployments fail fast; the check runs in a worker thread because the MCP scan uses `asyncio.run`.

## ADR-017: TLS terminated at nginx with HSTS
- **Context:** The brief's deploy verification uses HTTPS.
- **Decision:** nginx serves TLS 1.2/1.3 on 443 and redirects port 80; a self-signed certificate is generated for development and staging only.
- **Consequences:** Clients must trust or skip the dev certificate; production needs a CA certificate.

## ADR-018: Remove the supervisor role; any customer may start a refund on their own order
- **Context:** The earlier rule made U-110 the only user who could start refunds, for any customer. The business changed the rule: U-110 becomes an ordinary customer, any customer can initiate a refund, and refunds above the cap can be approved only by U-101.
- **Decision:** `policies/tool_policy.json` has one privileged role (manager). `initiate_refund` is allowed to customers and the manager with scope `own`, so the order owner must be the requester. Nobody can read or refund another customer's order (the earlier supervisor read-all path was removed from policy and ReBAC). The internal playbook audience was renamed `internal` and is readable by the manager only. Identifiers `supervisor_hitl` and `pending_supervisor_hitl` stay because the brief names them.
- **Consequences:** Simpler model and no all-orders superuser. Refunds up to $50 are now self-service for every customer, so abuse is limited by the cap, one refund per order, the 30-day window and rate limits. **Risk:** with a single approver, a manager can approve their own request; this is allowed (as specified) but audited as `hitl_self_approved`. The earlier separation of duties between initiator and approver exists only for everyone except the manager.

## Superseded or rejected options
- **Drop-down user selection in the UI:** rejected (ADR-005).
- **Pulling embeddings from a hosted model:** rejected (ADR-007).
- **Generic SQL MCP server:** rejected (ADR-008).

### Update 2026-12-14: Claude Code uses the same in-repo policy server
- **Context:** inside Claude Code the pinned `@modelcontextprotocol/server-filesystem@2.4.3` served the whole project folder, because the client sends its project folder as an MCP root and the server replaces its configured folder (`./data/policies`) with the client's roots.
- **Decision:** `.mcp.json` now runs `mcp_servers/return_policies_server.py` for Claude Code too. Its tools take document names, never paths, so client roots cannot widen it. `mcp_guard` refuses the generic filesystem server and any manifest that lists write tools.
- **Consequence:** Claude Code loses the generic file tools on this server (`read_file`, `search_files` and so on); it uses `list_policies` and `read_policy` with an OBO `user_id` instead.

## ADR: Claude as a second-opinion judge for input safety and groundedness (2026-12-14)
- **Context:** injection, moderation and groundedness were pattern based (controls 5, 7, 20 Partial). The alternative, a local Llama Guard model, would keep text local but takes seconds per check on the CPU-only host.
- **Decision:** `app/guardrails/judge.py` asks Claude (through the router, so Ollama is the fallback) for strict-JSON verdicts. The judge runs after the pattern rails and can only add blocks. Replies must list `claims` that are checked against the facts, and a second judge call checks the free text.
- **Consequences:** two extra model calls per LLM reply (about 1 s each, warm). If the judge is unavailable, automatic refunds go to the manager and replies use the template. Both judges can be switched off (`SAFETY_JUDGE`, `GROUNDEDNESS_JUDGE`) and can use `ANTHROPIC_FAST_MODEL`.
