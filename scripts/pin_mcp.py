"""Regenerate mcp/mcp_pins.json from .mcp.json and the local tool manifest.

Run after a reviewed change to either file:  python scripts/pin_mcp.py
For npm servers also record the registry integrity hash (needs network + npm):
    npm view @modelcontextprotocol/server-filesystem@<ver> dist.integrity
and paste it into the `integrity` field before go-live (the startup check treats a missing value as a warning).
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
cfg = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
old = {}
if (ROOT / "mcp" / "mcp_pins.json").exists():
    old = json.loads((ROOT / "mcp" / "mcp_pins.json").read_text(encoding="utf-8"))
servers = {}
for name, s in cfg["mcpServers"].items():
    pkg = next(a for a in s["args"] if a.startswith("@") or "@" in a)
    servers[name] = {"package": pkg, "integrity": old.get("servers", {}).get(name, {}).get("integrity", "TODO-npm-view")}
manifest = (ROOT / "mcp" / "local_tools.manifest.json").read_text(encoding="utf-8")
pins = {"servers": servers,
        "tool_manifests": {"local_tools": {"file": "local_tools.manifest.json",
                                           "sha256": hashlib.sha256(manifest.encode("utf-8")).hexdigest()}}}
(ROOT / "mcp" / "mcp_pins.json").write_text(json.dumps(pins, indent=2) + "\n", encoding="utf-8")
print("wrote mcp/mcp_pins.json")
