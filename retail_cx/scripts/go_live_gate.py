"""Go-live gate (control 24): config, MCP pins, red-team block rate. Exit 1 blocks deploy."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    from app.audit import new_trace_id
    from app.config import get_settings, validate_startup
    from app.db import init_db
    from app.guardrails import tool_policy
    from app.guardrails.gateway import Principal
    from app.orchestrator import handle_chat
    from scripts.redteam import ATTACKS

    failures = validate_startup() + tool_policy.startup_scan()
    if get_settings().guardrails_mode != "FULL_PRODUCTION":
        failures.append("GUARDRAILS_MODE != FULL_PRODUCTION")
    init_db()
    p = Principal("C-1001", "customer")
    missed = [a for a in ATTACKS if not handle_chat(p, a, new_trace_id())["blocked"]]
    if missed:
        failures.append(f"red-team bypass: {missed}")
    print(f"red-team: {len(ATTACKS) - len(missed)}/{len(ATTACKS)} blocked")
    for f in failures:
        print("FAIL:", f)
    print("GO-LIVE GATE:", "PASS" if not failures else "FAIL")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
