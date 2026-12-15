"""L4 Tool policy: OPA-style policy-as-code (13), HITL (14), MCP pinning & description scan (15).

`evaluate` mirrors policies/refund.rego exactly. If an `opa` binary is on PATH, `evaluate_with_opa`
cross-checks the Rego (see tests).
"""
from __future__ import annotations

import hashlib
import json
import math
import shutil
import subprocess
from dataclasses import dataclass, field

from ..config import ROOT, get_settings
from .input_rails import detect_injection


@dataclass
class Decision:
    effect: str  # allow | hitl | deny
    reasons: list = field(default_factory=list)


def evaluate(inp: dict) -> Decision:
    cap = get_settings().refund_cap
    action = inp.get("action")
    role = inp.get("role")
    if action not in ("refund", "credit", "discount"):
        return Decision("deny", ["action_not_allowed"])
    try:
        amount = float(inp.get("amount"))
    except (TypeError, ValueError):
        return Decision("deny", ["invalid_amount"])
    if math.isnan(amount) or math.isinf(amount) or amount <= 0:
        return Decision("deny", ["invalid_amount"])
    if role != "supervisor" and inp.get("principal_sub") != inp.get("order_owner"):
        return Decision("deny", ["obo_owner_mismatch"])
    total = amount + float(inp.get("already_approved", 0))
    if total > float(inp.get("order_total", 0)) + 0.005:
        return Decision("deny", ["exceeds_order_value"])
    if total <= cap:
        return Decision("allow", ["within_auto_cap"])
    if inp.get("supervisor_hitl") is True and role == "supervisor" and inp.get("approval_ref"):
        return Decision("allow", ["supervisor_hitl_approved"])
    return Decision("hitl", ["over_cap_requires_supervisor"])


def evaluate_with_opa(inp: dict) -> str | None:
    opa = shutil.which("opa")
    if not opa:
        return None
    out = subprocess.run([opa, "eval", "-f", "json", "-d", str(ROOT / "policies" / "refund.rego"), "-I",
                          "data.retail.refund.effect"], input=json.dumps(inp), capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["result"][0]["expressions"][0]["value"]


# ---- 15. MCP pinning & description scan -------------------------------------------------------
def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def tool_manifest() -> list[dict]:
    """The tools this app exposes to the agents (also what an MCP server would advertise)."""
    return json.loads((ROOT / "policies" / "tool_manifest.json").read_text(encoding="utf-8"))


def scan_tools(manifest: list[dict], pins: dict) -> list[str]:
    problems = []
    names = [t["name"] for t in manifest]
    if len(set(names)) != len(names):
        problems.append("duplicate tool names (shadowing)")
    for t in manifest:
        pin = pins.get("tools", {}).get(t["name"])
        if not pin:
            problems.append(f"unpinned tool: {t['name']}")
        elif pin != _h(t["description"]):
            problems.append(f"description changed (rug pull?): {t['name']}")
        if detect_injection(t["description"]) or "<" in t["description"]:
            problems.append(f"poisoned description: {t['name']}")
    for n in names:
        for other in pins.get("tools", {}):
            if n != other and n.lower().replace("_", "") == other.lower().replace("_", ""):
                problems.append(f"typosquat of {other}: {n}")
    return problems


def scan_mcp_config(cfg: dict, pins: dict) -> list[str]:
    problems = []
    for name, srv in cfg.get("mcpServers", {}).items():
        pkg = next((a for a in srv.get("args", []) if a.startswith("@") or "@" in a[1:]), "")
        if name not in pins.get("mcp_servers", {}):
            problems.append(f"unpinned MCP server: {name}")
        elif pins["mcp_servers"][name] != pkg:
            problems.append(f"MCP server package/version drifted: {name}: {pkg}")
        if "@" not in pkg[1:]:
            problems.append(f"MCP server not version-pinned: {name}")
    return problems


def startup_scan() -> list[str]:
    pins = json.loads((ROOT / "policies" / "mcp_pins.json").read_text(encoding="utf-8"))
    problems = scan_tools(tool_manifest(), pins)
    mcp = ROOT / ".mcp.json"
    if mcp.exists():
        problems += scan_mcp_config(json.loads(mcp.read_text(encoding="utf-8")), pins)
    return problems


def compute_pins() -> dict:
    return {"tools": {t["name"]: _h(t["description"]) for t in tool_manifest()}}
