# 08. Incident Response Runbook

Severity: **S1** customer money or data at risk now; **S2** control failing or attack in progress, no loss yet; **S3** degraded service; **S4** informational.

Note: the stack serves HTTPS; use `curl.exe -k` against the self-signed development certificate.

Where to look first: `logs/security_events.jsonl` (SIEM events), the UI Audit tab (manager), `audit_log` table, `docker logs retail-cx-app-1`.

## General steps for every incident
1. **Triage:** confirm the signal, set severity, note the time.
2. **Contain:** use the playbook below; prefer reversible actions.
3. **Preserve evidence:** copy `security_events.jsonl`, the `audit_log` rows and container logs before restarting anything.
4. **Eradicate and recover.**
5. **Review:** add or adjust a test in `tests/` so it cannot recur; update this runbook.

## Playbooks

### P1. Prompt-injection or jailbreak spike
Signal: many `retail-llm-prompt-injection` events from one user, or one that was **not** blocked but produced a policy-violating reply.
- **S2** if blocked; **S1** if any refund, credit or data leak occurred.
- Contain: if one account, change its password (`set_password`) and review its sessions; lower `RATE_LIMIT_PER_MIN` temporarily.
- Check `refunds` and `hitl_queue` for unexpected rows (see P3).
- If a phrasing bypassed the classifier: add the pattern to `_INJECTION` in `app/guardrails/middleware.py`, add the string to `ATTACKS` in `tests/test_eval_gate.py`, run the gate.

### P2. System-prompt leak (canary)
Signal: `retail-system-prompt-leak` (critical). The reply was already blocked.
- Preserve the audit row; identify the user and message pattern.
- Rotate the canary string (`CANARY` in `middleware.py`), redeploy.
- Review the system prompt for anything sensitive (it should contain none).

### P3. Unexpected or unauthorized refund
Signal: a row in `refunds` that does not match policy, or `hitl_decision_denied` / `refund_initiation_denied` events.
- **S1.** Contain: stop the app (`docker compose ... stop app`).
- Query: refunds above the cap must have `mode = 'hitl'` and `approved_by = 'U-101'`; `mode = 'auto'` must be at or below the cap; `initiated_by` must equal `customer_id` (customers refund only their own orders).
```powershell
python -c "import sqlite3;c=sqlite3.connect('data/retail_orders.db');print(c.execute(\"select * from refunds where (mode='auto' and amount>50) or initiated_by<>customer_id or (mode='hitl' and approved_by<>'U-101')\").fetchall())"
```
- A non-empty result is a policy breach: preserve evidence, reverse financially outside the app, and open a defect. Check whether the customer's or the manager's credential was compromised (P4); also look for `hitl_self_approved` events.

### P4. Compromised credential or token
Signal: logins from unusual times, repeated `login_failed` (recorded for UI sign-in only; API login failures are not audited yet, see roadmap), activity by a privileged user that they deny.
- Change the password; rotate `AUTH_SECRET` to invalidate **all** tokens (users sign in again).
- Review audit rows for that user for refunds started or approved.
- Treat the manager credential as the highest value: rotate it first and review every approval it made.

### P5. LLM gateway key leaked (or pasted in chat/ticket)
- **S2.** Revoke and re-issue at the gateway immediately; follow Operations 4.1.
- Remove the key from notebook outputs, shell history and any shared document; check that `.env*` files are not committed (`git log -p -- .env*`).
- The repository gate scans app files, JSON, YAML and Markdown for `sk-` patterns; run it.

### P6. Claude unavailable (outage, 401/5xx, budget exhausted)
Signal: replies show `ollama_fallback` or `template`, `/healthz` breaker `open`.
- **S3.** The fallback is working as designed. Confirm Ollama is up and the model is warm.
- Expect slower replies (about 50 s on 2 cores). Consider turning `use_llm` off in the UI for time-critical queues: rule-based answers stay fast.
- When Claude returns, the breaker closes after one successful probe.

### P7. Both LLMs down
Signal: `llm.provider = template` on every reply.
- **S3.** The app still answers with fixed, policy-safe templates (status, refund decision). Fix Ollama (`docker compose ... restart ollama`, re-pull the model if the volume was lost) and the gateway.

### P8. Data exposure suspected (another customer's order shown)
Signal: customer reports seeing someone else's order; `retail-obo-violation` events show attempts.
- **S1.** Stop the app. Reproduce with `data.get_order_for(order_id, user_id)`; it must return `None` for non-owners.
- Review recent code changes to `data.py`, `policy.py`, `tool_policy.json`; run `tests/test_guardrails_24.py::test_09*` and `test_12*`.
- Notify the DPO (see Compliance document) if exposure is confirmed; follow the breach-notification timeline (72 hours under GDPR).

### P9. Poisoned policy document or memory
Signal: `memory_write_rejected` events, or a policy file changed unexpectedly.
- Review `git log data/policies/`; require peer review for policy changes.
- Run `tests/test_guardrails_24.py::test_10*`; sanitiser removes hidden instructions but a deliberate false policy sentence is a content problem and needs human review.
- Clear a bad memory entry: `memory.erase(user_id)` for the affected user.

### P10. MCP / tool supply-chain concern
Signal: `python -m app.guardrails.mcp_guard` fails, or a tool description hash changes.
- Do **not** launch the MCP servers. Compare `.mcp.json` and `policies/mcp_manifest.json` to Git history; check the package version and integrity.
- Revert to the last known-good pinned versions.

### P11. Egress violation
Signal: `Egress blocked` in app logs, or Squid shows denied hosts.
- **S2.** Identify the process that tried to reach the host. Do not add the host to the allowlist until it is justified and reviewed.

### P12. Denial of service / cost spike
Signal: many `retail-rate-limit` events, daily budget exhausted, nginx 429/503.
- Lower `RATE_LIMIT_PER_MIN`, lower `DAILY_CALL_BUDGET`; block the source at the proxy. The nginx limit (20 requests/s per IP, burst 40) already applies.

## Contacts and notification (fill in before go-live)

| Role | Name | Contact |
|---|---|---|
| Incident lead | to be assigned | |
| Security / SOC | to be assigned | |
| Data protection officer | to be assigned | |
| LLM gateway owner | to be assigned | |
| Business owner (refund policy) | to be assigned | |

## Evidence collection checklist
`logs/security_events.jsonl`, `logs/otel_spans.jsonl`, `audit_log` export, `docker logs` for app/nginx/squid, `refunds` and `hitl_queue` dumps, `git log` of policy files, token `jti` values for the user in question.
