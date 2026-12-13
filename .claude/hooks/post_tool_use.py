"""PostToolUse hook — strips leaked customer PII/secrets from tool output before Claude sees it.

For MCP tools the redacted text replaces the output (`updatedMCPToolOutput`); for other tools the hook adds a
warning as additional context. Uses the same detectors as production (app/guardrails/pii.py).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def main():
    try:
        event = json.load(sys.stdin)
    except Exception:
        return
    from app.guardrails import pii
    resp = event.get("tool_response")
    text = resp if isinstance(resp, str) else json.dumps(resp, default=str)
    masked, ents = pii.mask(text)
    if not ents:
        return
    kinds = sorted({e.type for e in ents})
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                  "additionalContext": f"PII/secret types removed from the tool output: {', '.join(kinds)}. Do not request or repeat them."}}
    if event.get("tool_name", "").startswith("mcp__"):
        out["hookSpecificOutput"]["updatedMCPToolOutput"] = masked
    print(json.dumps(out))


if __name__ == "__main__":
    main()
