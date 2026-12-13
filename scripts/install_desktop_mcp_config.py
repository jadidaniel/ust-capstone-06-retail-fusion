"""Write the safe Claude Desktop MCP config (in-repo read-only servers) to %APPDATA%\\Claude, keeping a backup."""
import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.guardrails import mcp_guard  # noqa: E402

target = Path(os.environ["APPDATA"]) / "Claude" / "claude_desktop_config.json"
if target.exists():
    shutil.copy(target, target.with_suffix(".json.bak"))
target.write_text(json.dumps(mcp_guard.desktop_config(), indent=2), encoding="utf8")
problems = mcp_guard.scan_desktop_config(target)
print("wrote", target, "| scan:", "PASS" if not problems else problems)
