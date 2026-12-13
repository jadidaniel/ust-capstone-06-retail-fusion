"""Go-Live gate (control 24). Exit 0 only if every check passes.
   python scripts/go_live_gate.py              # static checks + red-team/KPI/24-control pytest gates
   python scripts/go_live_gate.py --static-only
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def static_checks() -> list[str]:
    from app.guardrails.sandbox import lint_compose_hardening
    from app.guardrails.tool_policy import verify_mcp_pins
    bad = []
    bad += [f"compose:{p}" for p in lint_compose_hardening(ROOT / "docker-compose.prod.yml")]
    bad += [f"mcp:{p}" for p in verify_mcp_pins()]
    claude_md = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    for needle in ("supervisor_hitl = True", "OBO", "prompt injection"):
        if needle.lower() not in claude_md.lower():
            bad.append(f"CLAUDE.md missing rule: {needle}")
    for f in ("policies/refund_cap.rego", ".claude/settings.json", ".claude/hooks/pre_tool_use.py",
              ".claude/hooks/post_tool_use.py", ".claude/skills/order-lookup/SKILL.md",
              ".claude/skills/cx-recovery-offer/SKILL.md", ".claude/commands/resolve-order.md",
              ".claude/agents/IntentRouterAgent.md", ".claude/agents/InventoryAgent.md",
              ".claude/agents/CXResolutionAgent.md", "deploy/nginx.conf"):
        if not (ROOT / f).exists():
            bad.append(f"missing {f}")
    gi = (ROOT / ".gitignore").read_text(encoding="utf-8")
    if ".env.*" not in gi:
        bad.append(".gitignore does not exclude .env.prod")
    tests = (ROOT / "tests" / "test_guardrails_24.py").read_text(encoding="utf-8")
    present = {int(n) for n in re.findall(r"def test_(\d{2})", tests)}
    missing = sorted(set(range(1, 25)) - present)
    if missing:
        bad.append(f"no test for controls {missing}")
    return bad


if __name__ == "__main__":
    problems = static_checks()
    if "--static-only" not in sys.argv and not problems:
        rc = subprocess.call([sys.executable, "-m", "pytest", "tests/test_guardrails_24.py",
                              "tests/test_eval_gate.py", "-q"], cwd=ROOT)
        if rc:
            problems.append("pytest gates failed")
    print("GO-LIVE GATE:", "PASS" if not problems else "FAIL")
    for p in problems:
        print(" -", p)
    sys.exit(1 if problems else 0)
