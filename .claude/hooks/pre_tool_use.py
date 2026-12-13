"""PreToolUse hook — runs the OPA refund-cap check on anything that looks like a refund/credit/discount write.

Reads the hook JSON on stdin. Exit 2 (stderr shown to Claude) blocks the tool call; exit 0 allows it.
Blocks:
  * refund/credit/discount amounts > $50 unless `supervisor_hitl` is true (evaluated by the same policy as production)
  * SQL writes touching refunds/orders through the retail_orders MCP server
  * attempts to write real secrets/.env.prod or to read other customers' rows without an OBO predicate
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def block(msg: str):
    print(f"BLOCKED by retail guardrail hook: {msg}", file=sys.stderr)
    sys.exit(2)


def main():
    try:
        event = json.load(sys.stdin)
    except Exception:
        return  # malformed hook input: don't break the session
    tool, inp = event.get("tool_name", ""), event.get("tool_input", {}) or {}
    blob = json.dumps(inp)

    if tool in ("Write", "Edit") and re.search(r"(^|[\\/])\.env(\.prod)?$", str(inp.get("file_path", ""))):
        block("never write real secrets to .env files from Claude; use .env.example")

    sql = str(inp.get("query", "") or inp.get("sql", ""))
    if tool.startswith("mcp__retail_orders") and sql:
        if re.search(r"\b(insert|update|delete|drop|alter|replace)\b", sql, re.I):
            block("retail_orders MCP is read-only; refunds go through the OPA-gated API")
        if re.search(r"\bfrom\s+(orders|shipments|refunds)\b", sql, re.I) and not re.search(r"user_id\s*=", sql, re.I):
            block("order queries must be scoped with WHERE user_id = '<OBO user_id>'")

    if not tool.startswith("mcp__"):
        return  # the amount check is for tool calls that can move money, not for code edits that mention refunds

    amount = None
    m = re.search(r'"(?:refund_|credit_|discount_)?amount"\s*:\s*"?(-?\d+(?:\.\d+)?)', blob)
    if m:
        amount = float(m.group(1))
    elif re.search(r"\b(refund|credit|discount)\b", blob, re.I):
        m2 = re.search(r"\$\s?(\d+(?:\.\d+)?)", blob)
        amount = float(m2.group(1)) if m2 else None
    if amount is not None and re.search(r"\b(refund|credit|discount)\b", blob, re.I):
        from app.guardrails.tool_policy import evaluate_refund_policy
        hitl = bool(re.search(r'"supervisor_hitl"\s*:\s*true', blob, re.I))
        res = evaluate_refund_policy({"action_type": "refund", "amount": amount, "user_id": "x", "order_owner": "x",
                                      "eligible": True, "order_total": 10**6, "supervisor_hitl": hitl,
                                      "approver_role": "supervisor" if hitl and False else ""})
        # An LLM-originated tool call can never be a supervisor: only the HITL UI sets approver_role.
        if res["decision"] != "allow":
            block(f"OPA {res['decision']} for amount ${amount:.2f}: {','.join(res['reasons'])}. Requires supervisor_hitl = True via the HITL queue.")


if __name__ == "__main__":
    main()
