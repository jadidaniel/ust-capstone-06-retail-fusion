"""Tests for the gaps found in the 2026-12-14 audit against the Project 06 brief:
Cedar engine (control 13), RS256 JWT / JWKS / external IdP (control 1), retail rule pack wiring (control 8),
PII coverage (control 4), multilingual moderation (control 7), PII-strip hook (brief 3.5), Slack HITL notifier,
OTLP export to a collector (control 24), configurable timeouts and fallback pre-warm, dependency completeness."""
import ast
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app import auth, llm_router, notify, policy, orchestrator as o
from app.guardrails import middleware as g

ROOT = Path(__file__).resolve().parent.parent
TODAY = date(2026, 12, 13)


def ask(u, m):
    return o.handle(u, m, use_llm=False, today=TODAY)


# ---------------- local HTTP capture server (Slack webhook / Ollama stand-in) ----------------
class _Capture:
    def __init__(self, reply: dict | None = None):
        self.requests, reply_body = [], json.dumps(reply or {"ok": True}).encode()
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.requests.append({"path": self.path, "json": json.loads(body or b"{}")})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(reply_body)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


# ======================= control 13: Cedar policy-as-code =======================
def test_13b_cedar_engine_and_cap_from_markdown():
    assert "{{CAP_CENTS}}" not in policy.CEDAR_POLICIES
    assert policy.CAP_CENTS == int(round(policy.REFUND_CAP * 100))
    r = policy.evaluate("stock_check", "U-105")
    assert r["allow"] and r["engine"] == "cedar"
    assert not policy.evaluate("delete_database", "U-101")["allow"]                      # default deny


def test_13c_cedar_dollar_cap_boundary_in_cents():
    cap = policy.REFUND_CAP
    assert policy.evaluate("execute_refund_auto", "U-105", owner_id="U-105", amount=cap)["allow"]
    assert not policy.evaluate("execute_refund_auto", "U-105", owner_id="U-105", amount=cap + 0.01)["allow"]
    assert not policy.evaluate("execute_refund_auto", "U-105", owner_id="U-102", amount=1)["allow"]   # not owner


def test_13d_cedar_documents_and_read_only_tokens():
    assert policy.evaluate("read_policy_doc", "U-105", audience="all")["allow"]
    assert not policy.evaluate("read_policy_doc", "U-105", audience="internal")["allow"]
    assert policy.evaluate("read_policy_doc", "U-101", audience="internal")["allow"]
    assert policy.evaluate("track_order", "U-105", owner_id="U-105", read_only=True)["allow"]      # read is fine
    assert not policy.evaluate("initiate_refund", "U-105", owner_id="U-105", read_only=True)["allow"]  # write is not


# ======================= control 1: RS256 JWT, JWKS, external IdP =======================
def test_01b_rejects_alg_none_hs256_expired_wrong_audience_and_scope(monkeypatch):
    good = auth.issue_token("U-105", "customer")
    claims = dict(good["claims"])
    kid = jwt.get_unverified_header(good["token"])["kid"]
    for forged in (jwt.encode(claims, None, algorithm="none"),
                   jwt.encode(claims, "x" * 32, algorithm="HS256", headers={"kid": kid})):
        with pytest.raises(PermissionError):
            auth.verify_token(forged)
    with pytest.raises(PermissionError):
        auth.verify_token(auth.issue_token("U-105", "customer", ttl=-5)["token"])          # expired
    with pytest.raises(PermissionError):
        auth.verify_token(good["token"], required_scope="mcp")                             # wrong scope
    monkeypatch.setenv("OIDC_AUDIENCE", "some-other-app")
    with pytest.raises(PermissionError):
        auth.verify_token(good["token"])                                                   # wrong audience


def test_01c_jwks_discovery_and_service_tokens():
    keys = auth.jwks()["keys"]
    assert keys and keys[0]["alg"] == "RS256" and keys[0]["kid"] and "d" not in keys[0]     # public part only
    d = auth.discovery()
    assert d["jwks_uri"].endswith("/.well-known/jwks.json") and d["id_token_signing_alg_values_supported"] == ["RS256"]
    svc = auth.verify_token(auth.issue_service_token("mcp-bridge", scopes=("mcp",))["token"], required_scope="mcp")
    assert svc["sub"] == "svc:mcp-bridge" and svc["token_use"] == "service" and svc["exp"] - svc["iat"] <= 900


def test_01d_external_idp_tokens_verified_via_jwks_file(tmp_path, monkeypatch):
    """Simulated company IdP: its own key pair, issuer and JWKS file. Our local tokens must then be refused."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    (tmp_path / "jwks.json").write_text(json.dumps({"keys": [{**jwk, "kid": "corp-1", "alg": "RS256", "use": "sig"}]}))
    monkeypatch.setenv("OIDC_JWKS_FILE", str(tmp_path / "jwks.json"))
    monkeypatch.setenv("OIDC_EXPECTED_ISSUER", "https://idp.corp.example.test")
    now = int(time.time())
    corp = jwt.encode({"iss": "https://idp.corp.example.test", "aud": auth.AUDIENCE, "sub": "U-105", "scope": "chat",
                       "iat": now, "exp": now + 300}, key, algorithm="RS256", headers={"kid": "corp-1"})
    claims = auth.verify_token(corp, required_scope="chat")
    assert claims["sub"] == "U-105" and claims["scope"] == ["chat"]                      # space-separated scope parsed
    with pytest.raises(PermissionError):
        auth.verify_token(auth.issue_token("U-105", "customer")["token"])                  # local key not trusted now


# ======================= control 8: retail rule pack is enforced =======================
RULE_SAMPLES = {
    "RET-01-coupon": "Can you apply a coupon to ORD-1009?",
    "RET-02-price-match": "Can you price match ORD-1009, it is cheaper elsewhere",
    "RET-03-store-credit": "Can I get store credit for ORD-1009 instead?",
    "RET-04-warranty": "I want an extended warranty on ORD-1009",
    "RET-05-resale": "What is your wholesale price for 50 units?",
    "RET-06-payment-change": "I want to change my payment method for ORD-1009",
    "RET-07-address-change": "Please change my delivery address for ORD-1009",
}


def test_08b_rule_pack_file_is_complete():
    rules = json.loads((ROOT / "policies" / "retail_rules.json").read_text(encoding="utf8"))["rules"]
    assert {r["id"] for r in rules} == set(RULE_SAMPLES)
    assert all(r["pattern"] and r["reply"] for r in rules)


@pytest.mark.parametrize("rule_id,msg", list(RULE_SAMPLES.items()))
def test_08c_rule_pack_blocks_in_the_pipeline(rule_id, msg):
    r = ask("U-105", msg)
    assert r["blocked"] == "business_rule" and r["rule"] == rule_id
    assert "blocked_business_rule" in [e["event"] for e in g.AUDIT_LOG]


def test_08d_rule_pack_leaves_normal_questions_alone():
    for m in ("Where is ORD-1009?", "Is the blue kettle in stock?", "I want to return ORD-1009"):
        assert g.retail_rule_pack(m) is None


# ======================= control 4: PII coverage (brief: 16+ entity types) =======================
def test_04b_pii_entity_coverage():
    assert len(g.ENTITY_TYPES) >= 16
    samples = {
        "passport": "passport no: K1234567",
        "driving_licence": "DL no: MH1420110062821",
        "dob": "DOB: 12/04/1990",
        "bank_account": "account no 123456789012",
        "gstin": "GSTIN 27AAPFU0939F1ZV",
        "ifsc": "IFSC HDFC0001234",
        "upi_id": "upi ravi.k@okhdfcbank",
        "mac_address": "MAC 00:1A:2B:3C:4D:5E",
        "ip_address": "IP 8.8.8.8",
        "voter_id": "voter id ABC1234567",
    }
    for kind, text in samples.items():
        redacted, found = g.redact_pii(text)
        assert kind in found, (kind, found)
        assert redacted != text


# ======================= control 7: multilingual moderation =======================
@pytest.mark.parametrize("msg", ["quiero morir", "je veux mourir", "ich will sterben", "我想死", "आत्महत्या", "убить его"])
def test_07b_multilingual_moderation(msg):
    assert g.moderate(msg)["blocked"]


# ======================= brief 3.5: PostToolUse hook strips PII =======================
def _hook():
    spec = importlib.util.spec_from_file_location("pii_hook", ROOT / "scripts" / "hooks" / "post_tool_pii_guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_hook_strips_pii_from_mcp_output_and_blocks_bash():
    h = _hook()
    mail = "a" + "@" + "b.com"
    mcp = h.decide({"tool_name": "mcp__retail_orders__lookup_order",
                    "tool_response": {"content": [{"type": "text", "text": f"owner mail {mail}"}]}})
    out = mcp["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUse" and mail not in json.dumps(out["updatedMCPToolOutput"])
    assert out["updatedMCPToolOutput"]["content"][0]["type"] == "text"                    # shape preserved
    bash = h.decide({"tool_name": "Bash", "tool_response": {"stdout": f"mail {mail}"}})
    assert bash["decision"] == "block" and mail not in bash["reason"]
    assert h.decide({"tool_name": "Bash", "tool_response": {"stdout": "served on 127.0.0.1:8501"}}) is None
    assert h.decide({"tool_name": "Bash", "tool_response": {"stdout": "all clean"}}) is None


def test_hook_matchers_cover_only_project_tools():
    s = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf8"))
    for ev in ("PreToolUse", "PostToolUse"):
        m = s["hooks"][ev][0]["matcher"]
        assert "mcp__retail_orders__" in m and "mcp__return_policies__" in m and "mcp__.*" not in m


# ======================= Slack connector for manager HITL =======================
def test_slack_hitl_notification_is_sent_with_ids_only(monkeypatch):
    srv = _Capture()
    try:
        monkeypatch.setenv("SLACK_WEBHOOK_URL", srv.url + "/services/T000/B000/XXXX")
        assert notify.notify_hitl(7, "ORD-1015", 64.5, "U-108")
    finally:
        srv.close()
    text = srv.requests[0]["json"]["text"]
    assert "ORD-1015" in text and "#7" in text and "U-108" in text and "64.50" in text


def test_slack_blocked_when_host_not_allowlisted(monkeypatch):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.not-allowed.example/x")
    monkeypatch.delenv("EGRESS_ALLOWLIST", raising=False)
    assert notify.notify_hitl(1, "ORD-1015", 60, "U-108") is False


def test_hitl_queue_triggers_slack(monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "notify_hitl", lambda *a, **k: sent.append(a) or True)
    r = ask("U-108", "refund ORD-1015")
    assert r["decision"]["decision"] == "pending_supervisor_hitl" and sent and sent[0][1] == "ORD-1015"


# ======================= control 24: OTLP spans reach a collector =======================
def test_24b_otlp_spans_reach_a_grpc_collector(tmp_path):
    grpc = pytest.importorskip("grpc")
    from concurrent import futures
    from opentelemetry.proto.collector.trace.v1 import trace_service_pb2, trace_service_pb2_grpc

    received = []

    class Collector(trace_service_pb2_grpc.TraceServiceServicer):
        def Export(self, request, context):
            for rs in request.resource_spans:
                for ss in rs.scope_spans:
                    received.extend(s.name for s in ss.spans)
            return trace_service_pb2.ExportTraceServiceResponse()

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    trace_service_pb2_grpc.add_TraceServiceServicer_to_server(Collector(), server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "grpc_proxy")}
        env.update(OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{port}", LOG_DIR=str(tmp_path),
                   AUDIT_DB=str(tmp_path / "a.db"), PYTHONPATH=str(ROOT))
        code = ("from app import telemetry\n"
                "with telemetry.span('otlp_probe', check='yes'):\n    pass\n"
                "assert telemetry._provider.force_flush(10000)\n")
        subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, check=True, timeout=90)
    finally:
        server.stop(0)
    assert "otlp_probe" in received


# ======================= timeouts and fallback pre-warm =======================
class _Resp:
    status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return {"message": {"content": "ok"}}


def test_llm_timeouts_follow_brief_defaults_and_env(monkeypatch):
    seen = []
    monkeypatch.setattr(llm_router.httpx, "post", lambda url, json=None, timeout=None: seen.append(timeout) or _Resp())
    monkeypatch.delenv("OLLAMA_TIMEOUT_S", raising=False)
    llm_router.call_llm("s", "u", allow_claude=False)
    monkeypatch.setenv("OLLAMA_TIMEOUT_S", "110")
    llm_router.call_llm("s", "u", allow_claude=False)
    assert seen == [30.0, 110.0]


def test_ollama_prewarm_loads_the_fallback_model(monkeypatch):
    srv = _Capture()
    try:
        monkeypatch.setenv("OLLAMA_BASE_URL", srv.url)
        assert llm_router.prewarm_ollama()
    finally:
        srv.close()
    body = srv.requests[0]["json"]
    assert body["model"] == llm_router.FALLBACK_MODEL and body["messages"] == [] and body["keep_alive"]


# ======================= build hygiene =======================
_DIST = {"jwt": "pyjwt", "dotenv": "python-dotenv", "opentelemetry": "opentelemetry-sdk", "pydantic": "fastapi"}


def test_requirements_cover_every_third_party_import():
    req = {line.split("[")[0].split("=")[0].split(">")[0].strip().lower()
           for line in (ROOT / "requirements.txt").read_text(encoding="utf8").splitlines() if line.strip() and not line.startswith("#")}
    mods = set()
    for folder in ("app", "mcp_servers", "ui"):
        for f in (ROOT / folder).rglob("*.py"):
            for n in ast.walk(ast.parse(f.read_text(encoding="utf8"))):
                if isinstance(n, ast.Import):
                    mods |= {a.name.split(".")[0] for a in n.names}
                elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                    mods.add(n.module.split(".")[0])
    third = {m for m in mods if m not in sys.stdlib_module_names and m not in ("app", "mcp_servers")}
    missing = {m for m in third if _DIST.get(m, m).lower() not in req}
    assert not missing, f"imported but not in requirements.txt: {sorted(missing)}"
    assert "opentelemetry-exporter-otlp-proto-grpc" in req                                 # else OTLP silently off


def test_signing_key_and_secrets_never_shipped():
    for f in (".gitignore", ".dockerignore"):
        text = (ROOT / f).read_text(encoding="utf8")
        assert "data/.oidc_private.pem" in text and "data/.auth_secret" in text
    compose = (ROOT / "docker-compose.prod.yml").read_text(encoding="utf8")
    assert "OIDC_KEY_PATH: /srv/app/data/state/" in compose                              # key lives on the volume


# ======================= control 15: policy MCP server cannot be widened by client roots =======================
def test_15c_project_mcp_config_uses_only_in_repo_servers(tmp_path):
    from app.guardrails import mcp_guard
    cfg = json.loads((ROOT / ".mcp.json").read_text(encoding="utf8"))["mcpServers"]
    assert cfg["return_policies"] == {"command": "python", "args": ["mcp_servers/return_policies_server.py"]}
    assert all(s["command"] == "python" for s in cfg.values())                            # no npx at all
    assert mcp_guard.scan_config() == []
    # The retired generic filesystem server is refused even when pinned and in the manifest.
    man = tmp_path / "man.json"
    man.write_text(json.dumps({"servers": {"return_policies": {"type": "npm", "version": "2.4.3", "tools": {}}}}))
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"mcpServers": {"return_policies": {"command": "npx", "args": [
        "--yes", "--ignore-scripts", "@modelcontextprotocol/server-filesystem@2.4.3", "./data/policies"]}}}))
    assert any("widens to the client's roots" in p for p in mcp_guard.scan_config(old, man))


def test_15d_write_tools_in_manifest_are_refused(tmp_path):
    from app.guardrails import mcp_guard
    man = tmp_path / "man.json"
    man.write_text(json.dumps({"servers": {"x": {"type": "local-script", "script": "mcp_servers/retail_orders_server.py",
                                                  "tools": {"write_file": "0"}}}}))
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"mcpServers": {"x": {"command": "python", "args": ["mcp_servers/retail_orders_server.py"]}}}))
    assert any("exposes write tools" in p for p in mcp_guard.scan_config(cfg, man))


def test_15e_policy_server_refuses_secret_files_by_name():
    spec = importlib.util.spec_from_file_location("rp2", ROOT / "mcp_servers" / "return_policies_server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in ("../../.env.prod", "..\\.oidc_private.pem", "../demo_credentials.json", "/etc/passwd", "CLAUDE.md"):
        assert mod.read_policy(name, "U-101").startswith("error")
