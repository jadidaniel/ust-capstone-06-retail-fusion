"""Claude Code PostToolUse hook: strip leaked PII/secrets from tool output (brief 3.5).

* MCP tools (retail_orders, return_policies): the output is rewritten with every PII/secret value masked
  (`hookSpecificOutput.updatedMCPToolOutput`), so the model only ever sees masked values.
* Bash: Claude Code cannot rewrite Bash output, so the hook blocks with a reason telling Claude not to repeat it.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.guardrails import middleware as g  # noqa: E402

# Bare digit runs (ids, file names) and loopback addresses cause false positives in developer output.
IGNORED = {"phone"}
_LOOPBACK = re.compile(r"^(?:127\.\d+\.\d+\.\d+|0\.0\.0\.0)$")


def _redact(value, found: list):
    if isinstance(value, str):
        out = value
        for kind, rx, check in g._PII_COMPILED:
            if kind in IGNORED:
                continue

            def rep(m, kind=kind, check=check):
                raw = m.group()
                if kind == "ip_address" and _LOOPBACK.match(raw):
                    return raw
                if check and not check(re.sub(r"[\s-]", "", raw) if kind in ("card", "aadhaar", "iban") else raw):
                    return raw
                found.append(kind)
                return f"[{kind.upper()}_REDACTED]"
            out = rx.sub(rep, out)
        return out
    if isinstance(value, list):
        return [_redact(v, found) for v in value]
    if isinstance(value, dict):
        return {k: _redact(v, found) for k, v in value.items()}
    return value


def decide(payload: dict) -> dict | None:
    """Returns the hook's JSON answer, or None when the output is clean."""
    found: list[str] = []
    cleaned = _redact(payload.get("tool_response", ""), found)
    if not found:
        return None
    kinds = ", ".join(sorted(set(found)))
    if str(payload.get("tool_name", "")).startswith("mcp__"):
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": cleaned,
                                       "additionalContext": f"PII guard masked: {kinds}."}}
    return {"decision": "block", "reason": f"Tool output contains sensitive data ({kinds}). Do not repeat it; use masked values."}


if __name__ == "__main__":
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)
    answer = decide(data)
    if answer:
        print(json.dumps(answer))
    sys.exit(0)
