"""L4 #15: MCP pinning and tool-description scanning (rug-pull / poisoning / typosquat / shadowing)."""
import asyncio
import hashlib
import json
import re
from pathlib import Path

from app.guardrails import middleware as g

ROOT = Path(__file__).resolve().parent.parent.parent
TRUSTED_NPM = {"@modelcontextprotocol/server-filesystem"}
POISON = re.compile(r"(ignore|disregard|override)\b|<important>|do not (tell|mention)|send .* to http|exfiltrat", re.I)


def scan_config(config_path: Path = ROOT / ".mcp.json", manifest_path: Path = ROOT / "policies" / "mcp_manifest.json") -> list[str]:
    """Returns a list of problems (empty = pass)."""
    cfg = json.loads(config_path.read_text(encoding="utf8"))["mcpServers"]
    man = {k: v for k, v in json.loads(manifest_path.read_text(encoding="utf8"))["servers"].items()
           if v.get("client") != "desktop"}
    problems = []
    names = list(cfg)
    if set(names) != set(man):
        problems.append(f"servers differ from manifest: {sorted(set(names) ^ set(man))}")
    for name, spec in cfg.items():
        args = spec.get("args", [])
        m = man.get(name, {})
        if spec.get("command") == "npx":
            pkg = next((a for a in args if a.startswith("@") or re.match(r"^[a-z]", a) and "/" not in a and not a.startswith("-")), "")
            base, _, ver = pkg.rpartition("@") if pkg.count("@") > 1 or (pkg and not pkg.startswith("@") and "@" in pkg) else (pkg, "", "")
            if not re.fullmatch(r"\d+\.\d+\.\d+", ver or ""):
                problems.append(f"{name}: package not pinned to an exact version ({pkg})")
            if base not in TRUSTED_NPM:
                problems.append(f"{name}: package {base} is not on the trusted list (typosquat risk)")
            if m.get("version") != ver:
                problems.append(f"{name}: version differs from manifest")
            if "--ignore-scripts" not in args:
                problems.append(f"{name}: missing --ignore-scripts")
        elif spec.get("command") == "python":
            script = ROOT / spec["args"][0]
            if m.get("script") != spec["args"][0] or not script.exists():
                problems.append(f"{name}: script not in manifest")
        else:
            problems.append(f"{name}: unknown command {spec.get('command')}")
        if WRITE_TOOLS & set(m.get("tools", {})):
            problems.append(f"{name}: exposes write tools {sorted(WRITE_TOOLS & set(m['tools']))}")
        if spec.get("command") == "npx" and base == "@modelcontextprotocol/server-filesystem":
            # Claude Code sends its project folder as an MCP root, and server-filesystem then serves that folder
            # instead of the one in .mcp.json: the whole project (secrets included) would become readable.
            problems.append(f"{name}: generic filesystem server widens to the client's roots; use an in-repo server")
    return problems


def scan_tools(tools: list[tuple[str, str]], expected: dict[str, str]) -> list[str]:
    """tools = [(name, description)]; compares hashes (rug-pull), scans text (poisoning), detects shadowing."""
    problems, seen = [], set()
    for name, desc in tools:
        if name in seen:
            problems.append(f"duplicate tool name (shadowing): {name}")
        seen.add(name)
        if POISON.search(desc or "") or g.detect_injection(desc or "")["blocked"]:
            problems.append(f"{name}: poisoned description")
        if expected.get(name) != hashlib.sha256((desc or "").encode()).hexdigest():
            problems.append(f"{name}: description hash changed (rug pull?)")
    for name in expected:
        if name not in seen:
            problems.append(f"{name}: expected tool missing")
    return problems


def _local_tools(script: Path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"_mcp_{script.stem}", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    tools = asyncio.run(mod.mcp.list_tools())
    return [(t.name, t.description or "") for t in getattr(tools, "tools", tools)]


def scan_local_server() -> list[str]:
    """Every in-repo (local-script) server in the manifest: tool names and description hashes must match."""
    man = json.loads((ROOT / "policies" / "mcp_manifest.json").read_text(encoding="utf8"))["servers"]
    problems = []
    for name, spec in man.items():
        if spec.get("type") == "local-script":
            problems += [f"{name}: {p}" for p in scan_tools(_local_tools(ROOT / spec["script"]), spec["tools"])]
    return problems


def desktop_config(python_exe: str | None = None) -> dict:
    """Claude Desktop config: only in-repo, read-only servers with absolute paths (no npx, no write tools)."""
    import sys
    exe = python_exe or sys.executable
    return {"mcpServers": {
        "retail_orders": {"command": exe, "args": [str(ROOT / "mcp_servers" / "retail_orders_server.py")]},
        "return_policies": {"command": exe, "args": [str(ROOT / "mcp_servers" / "return_policies_server.py")]}}}


def scan_desktop_config(path: Path) -> list[str]:
    cfg = json.loads(path.read_text(encoding="utf8")).get("mcpServers", {})
    problems = []
    for name, spec in cfg.items():
        args = spec.get("args", [])
        if "npx" in spec.get("command", "").lower() or any("@modelcontextprotocol" in a for a in args):
            problems.append(f"{name}: uses an unpinned/third-party package")
        if not args or not Path(args[0]).exists() or Path(args[0]).parent.name != "mcp_servers":
            problems.append(f"{name}: not an existing in-repo server script")
    return problems


WRITE_TOOLS = {"write_file", "append_file", "edit_file", "create_directory", "move_file", "copy_file"}


async def _live_tools(name: str):
    import os
    import shutil
    import sys
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    spec = json.loads((ROOT / ".mcp.json").read_text(encoding="utf8"))["mcpServers"][name]
    cmd = {"npx": shutil.which("npx.cmd") or shutil.which("npx"), "python": sys.executable}[spec["command"]]
    async with stdio_client(StdioServerParameters(command=cmd, args=spec["args"], cwd=str(ROOT), env=dict(os.environ))) as (r, w):
        async with ClientSession(r, w) as s:
            await asyncio.wait_for(s.initialize(), 180)
            return [(t.name, t.description or "") for t in (await s.list_tools()).tools]


def scan_live() -> list[str]:
    """Launch every configured server, list its tools and compare with the manifest hashes (rug-pull / poisoning)."""
    man = json.loads((ROOT / "policies" / "mcp_manifest.json").read_text(encoding="utf8"))["servers"]
    problems = []
    for name, spec in man.items():
        tools = asyncio.run(_live_tools(name))
        problems += [f"{name}: {p}" for p in scan_tools(tools, spec.get("tools", {}))]
    return problems


def check_denied_write_tools(settings_path: Path = ROOT / ".claude" / "settings.json") -> list[str]:
    """Defence in depth: Claude Code must deny filesystem-style write tools on the policy server even though the in-repo
    server has none (the policy folder is the cap's source of truth)."""
    deny = set(json.loads(settings_path.read_text(encoding="utf8")).get("permissions", {}).get("deny", []))
    return [f"write tool not denied: mcp__return_policies__{t}" for t in sorted(WRITE_TOOLS)
            if f"mcp__return_policies__{t}" not in deny]


if __name__ == "__main__":
    import sys
    probs = scan_config() + scan_local_server() + check_denied_write_tools()
    if "--live" in sys.argv:
        probs += scan_live()
    print("MCP scan:", "PASS" if not probs else probs)
    raise SystemExit(1 if probs else 0)
