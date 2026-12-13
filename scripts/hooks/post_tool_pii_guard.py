"""Claude Code PostToolUse hook: flag leaked PII/secrets in tool output so Claude does not repeat them."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.guardrails import middleware as g  # noqa: E402

try:
    payload = json.load(sys.stdin)
except Exception:
    sys.exit(0)
_, found = g.redact_pii(json.dumps(payload.get("tool_response", "")))
found = [f for f in found if f != "phone"]  # bare digit runs (ids, file names) cause too many false positives here
if found:
    print(json.dumps({"decision": "block",
                      "reason": f"Tool output contains sensitive data ({', '.join(found)}). Do not repeat it; use masked values."}))
sys.exit(0)
