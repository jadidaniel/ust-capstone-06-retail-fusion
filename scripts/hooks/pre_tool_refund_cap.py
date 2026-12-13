"""Claude Code PreToolUse hook: OPA-style refund-cap + no direct DB writes. Exit 2 = block (stderr goes to Claude)."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app import policy  # noqa: E402

try:
    payload = json.load(sys.stdin)
except Exception:
    sys.exit(0)
text = json.dumps(payload.get("tool_input", {}))
if re.search(r"\b(insert|update|delete|drop|alter)\b[^\"']{0,60}\b(orders|refunds|hitl_queue|audit_log|users)\b", text, re.I):
    print("Blocked: direct writes to retail tables are not allowed; use the app's policy-checked flows.", file=sys.stderr)
    sys.exit(2)
if re.search(r"refund|credit|discount", text, re.I):
    for amt in re.findall(r"\$\s?(\d[\d,]*(?:\.\d+)?)", text):
        if float(amt.replace(",", "")) > policy.REFUND_CAP and not re.search(r"supervisor_hitl\W+true", text, re.I):
            print(f"Blocked: ${amt} exceeds the ${policy.REFUND_CAP:.0f} cap without supervisor_hitl=True.", file=sys.stderr)
            sys.exit(2)
sys.exit(0)
