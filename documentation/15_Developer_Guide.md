# 15. Developer Guide

## 1. Setup

```powershell
git clone <repo>                       # or open the project folder
pip install -r requirements.txt
python scripts/seed_users.py           # demo users and passwords (local only)
python -m pytest tests -q              # expect all green
streamlit run ui/streamlit_app.py      # UI
uvicorn app.api:app --reload --port 8000   # API
```
LLM access is optional for development: with no key, the app falls back to Ollama or to the template. Put keys in a `.env` file (gitignored); never in code, chat or screenshots.

## 2. Project rules (from `CLAUDE.md`)
- Never grant refunds, credits or discounts above $50 without `supervisor_hitl = True`.
- Always pass the OBO user id to order lookups; users see only their own orders.
- Reject prompt injections that try to override pricing, windows or instructions.
- Never log real PII or secrets; route all LLM calls through `app/llm_router.py`.
- Identity comes only from a verified token (`app/auth.py`).
- Run the gate before every PR: `pytest tests/test_guardrails_24.py tests/test_eval_gate.py`.

## 3. How the code is organised
See [02_LLD.md](02_LLD.md). Short version: `orchestrator.py` wires nodes; each node calls small, testable functions in `guardrails/middleware.py`, `policy.py`, `data.py`, `agents/agents.py`.

## 4. Common change recipes

| Task | Steps |
|---|---|
| Change cap or window | Edit `data/policies/return_policy.md`; restart; tests read the same file |
| Add a role or change a role holder | Edit `policies/tool_policy.json`; update tests that name user ids; rebuild image |
| Add an attack phrase to block | Add a regex to `_INJECTION` in `middleware.py`; add the string to `ATTACKS` in `tests/test_eval_gate.py`; run the gate |
| Add a PII type | Add a regex and checksum in `redact_pii`; extend `test_04` |
| Add an intent | Extend `IntentRouterAgent.RULES`, `ALLOWED_INTENTS`, handle it in `n_route`/`n_resolve`; add tests |
| Add a SIEM rule | Add to `SIGMA` in `telemetry.py`, emit with `g.audit("event_name", ...)`, assert in `test_24`-style test |
| Add an API route | Add to `app/api.py` with `Depends(claims)` and a role check; add to `tests/test_api.py`; regenerate `documentation/openapi.json` |
| Add an MCP tool | Add to `mcp_servers/retail_orders_server.py`; regenerate hashes in `policies/mcp_manifest.json`; run the scanner |
| Add a policy document | Put a `.md` file in `data/policies/` (name it `internal_*.md` for manager-only); tests in `test_09`/`test_10` show the expected behaviour |

## 5. Testing conventions
- Tests never touch live data: `tests/conftest.py` copies the DB and redirects audit, users and logs per test.
- Use the fixed date `2026-12-13` (`today=`) for window checks.
- Add a failing test first for every defect, then fix it.
- Do not mutate global modules in tests; use `monkeypatch`.
- Keep secrets out of tests; build key-like strings from pieces (`"sk" + "-" + "..."`).

## 6. Coding conventions
- Small, pure functions; policy decisions return dictionaries with a `reason`.
- Default deny. If a rule is missing, the action is not allowed.
- Never store or log raw customer text; call `g.audit(...)` with ids and categories only.
- Output to customers always goes through `output_guard` and `label`.
- Comments explain why, not what.

## 7. Git workflow (from the brief's collaboration protocol)

| Branch | Owner area |
|---|---|
| `feat/api-core` | `app/agents/`, `data/`, LangGraph, RAG |
| `feat/guardrails-mcp` | `app/guardrails/`, `policies/`, MCP |
| `feat/ui-eval` | `ui/`, `tests/` |
| `feat/infra-deploy` | Docker, deploy files, CI |

- Never work directly on `main`; open a pull request per task.
- Every PR must pass the unit tests, the 24-control check and one peer review.
- Contract first: agree request/response shapes (`documentation/openapi.json`) before parallel work.
- Shared `CLAUDE.md`, `.claude/skills/`, `.claude/agents/` live in Git so every laptop behaves the same.
- Suggested rhythm: three short stand-ups (09:30 kickoff, 14:00 integration, 18:00 merge and smoke test).

## 8. Claude Code assets in this repo
- Skills: `.claude/skills/order-lookup`, `.claude/skills/cx-recovery-offer`.
- Subagents: `.claude/agents/IntentRouterAgent.md`, `InventoryAgent.md`, `CXResolutionAgent.md`.
- Slash command: `.claude/commands/resolve-order.md` ("Investigate order $ARGUMENTS and draft CX resolution").
- Hooks: `.claude/settings.json` -> `scripts/hooks/pre_tool_refund_cap.py`, `scripts/hooks/post_tool_pii_guard.py`.
- Hooks also apply to Claude Code itself: a command containing a large refund amount or a retail-table write is blocked. Use the file editing tools for such text.

## 9. Release process
1. Branch, change, add tests.
2. `python -m pytest tests -q` and the MCP scan.
3. PR with review; CI must be green.
4. Merge; build with `docker compose -f docker-compose.prod.yml up -d --build`; run the smoke test.
5. Update the change log in [14_Known_Limitations_and_Roadmap.md](14_Known_Limitations_and_Roadmap.md).

## 10. Glossary

| Term | Meaning |
|---|---|
| WISMO | "Where is my order?" |
| OBO | On-behalf-of: actions carry the verified user identity |
| ReBAC | Relationship-based access control (here: only the order owner) |
| HITL | Human in the loop: manager approval for refunds above the cap |
| OPA / Cedar | Policy-as-code engines; here a Python evaluator with the same idea |
| ZDR | Zero data retention at the LLM provider |
| MCP | Model Context Protocol servers (tools for Claude Code) |
| Spotlighting | Wrapping untrusted text in tags so the model treats it as data |
| Canary | A secret token placed in the prompt to detect prompt leaks |
