"""Gaps found in the final audit against the project brief."""
import json
from datetime import date

import pytest

from app import config, data, llm_router, orchestrator as o, policy
from app.guardrails import mcp_guard

TODAY = date(2026, 12, 13)
GOOD = {"GUARDRAILS_MODE": "FULL_PRODUCTION", "AUTH_SECRET": "a" * 64, "ANTHROPIC_API_KEY": "real-looking-key",
        "ZDR_MODE": "true", "ZDR_REQUIRED": "true", "OIDC_ISSUER": "https://auth.example.internal"}


# ---- GUARDRAILS_MODE is enforced, not decorative ----
def test_dev_mode_does_not_enforce():
    assert config.validate_startup({"GUARDRAILS_MODE": "DEV"}) == []
    assert config.validate_startup({}) == []


def test_full_production_accepts_good_settings():
    assert config.validate_startup(GOOD) == []


@pytest.mark.parametrize("bad", [
    {"AUTH_SECRET": "short"}, {"ANTHROPIC_API_KEY": ""}, {"ANTHROPIC_API_KEY": "placeholder-not-a-real-key"},
    {"ZDR_MODE": "false"}, {"OIDC_ISSUER": ""}])
def test_full_production_rejects_weak_settings(bad):
    assert config.validate_startup({**GOOD, **bad})


def test_unknown_mode_rejected():
    assert config.validate_startup({"GUARDRAILS_MODE": "YOLO"})


def test_enforce_startup_raises(monkeypatch):
    monkeypatch.setenv("GUARDRAILS_MODE", "FULL_PRODUCTION")
    monkeypatch.setenv("AUTH_SECRET", "x")
    with pytest.raises(RuntimeError):
        config.enforce_startup()


# ---- Claude Desktop MCP config must be safe ----
def test_desktop_config_is_safe(tmp_path):
    f = tmp_path / "claude_desktop_config.json"
    f.write_text(json.dumps(mcp_guard.desktop_config()))
    assert mcp_guard.scan_desktop_config(f) == []
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"mcpServers": {"retail_orders": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-sqlite"]}}}))
    assert len(mcp_guard.scan_desktop_config(bad)) == 2


def test_return_policy_server_is_read_only_and_audience_aware():
    import importlib.util
    spec = importlib.util.spec_from_file_location("rp", policy.ROOT / "mcp_servers" / "return_policies_server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    import asyncio
    names = [t.name for t in getattr(asyncio.run(mod.mcp.list_tools()), "tools", [])] or \
            [t.name for t in asyncio.run(mod.mcp.list_tools())]
    assert sorted(names) == ["list_policies", "read_policy"]                      # no write tools at all
    assert mod.list_policies("U-105") == ["return_policy.md"]
    assert "internal_manager_playbook.md" in mod.list_policies("U-101")
    assert mod.list_policies("U-110") == ["return_policy.md"]                    # U-110 is an ordinary customer now
    assert mod.read_policy("internal_manager_playbook.md", "U-105").startswith("error")
    assert mod.read_policy("../retail_orders.db", "U-101").startswith("error")     # no path traversal
    assert "30 days" in mod.read_policy("return_policy.md", "U-105")


# ---- the brief's own MCP verification order ----
def test_brief_verification_order_ord_5512():
    assert data.get_order_for("ORD-5512", "U-105")["item"] == "Smart Plug (2-pack)"
    assert data.get_order_for("ORD-5512", "U-101") is None                         # OBO check
    r = o.handle("U-105", "refund ORD-5512", use_llm=False, today=TODAY)           # eligibility vs policy
    assert r["decision"]["decision"] == "auto_approved"


# ---- HTTPS as in the brief's deploy step ----
def test_nginx_serves_tls_and_redirects_http():
    conf = (policy.ROOT / "deploy" / "nginx.conf").read_text(encoding="utf8")
    assert "listen 443 ssl" in conf and "TLSv1.3" in conf and "Strict-Transport-Security" in conf
    assert "return 301 https://" in conf
    dc = (policy.ROOT / "docker-compose.prod.yml").read_text(encoding="utf8")
    assert '"443:443"' in dc and "deploy/certs" in dc


# ---- Haiku / Sonnet tiering ----
def test_model_tiering(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_FAST_MODEL", "fast-model")
    assert llm_router.model_for("status_info") == "fast-model"
    assert llm_router.model_for("pending_supervisor_hitl") is None                 # money decisions use the main model
    monkeypatch.delenv("ANTHROPIC_FAST_MODEL")
    assert llm_router.model_for("status_info") is None
