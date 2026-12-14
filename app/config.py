"""Startup validation. GUARDRAILS_MODE=FULL_PRODUCTION refuses to start with weak or missing security settings."""
import os

MODES = {"DEV", "FULL_PRODUCTION"}


def validate_startup(env=None) -> list[str]:
    """Returns the list of problems; empty means OK. Only FULL_PRODUCTION enforces them."""
    env = os.environ if env is None else env
    mode = env.get("GUARDRAILS_MODE", "DEV")
    if mode not in MODES:
        return [f"GUARDRAILS_MODE must be one of {sorted(MODES)}, got {mode!r}"]
    if mode != "FULL_PRODUCTION":
        return []
    problems = []
    secret = env.get("AUTH_SECRET", "")
    if len(secret) < 32:
        problems.append("AUTH_SECRET must be set to at least 32 characters")
    key = env.get("ANTHROPIC_API_KEY", "")
    if not key or key.lower().startswith(("placeholder", "replace")):
        problems.append("ANTHROPIC_API_KEY is missing or a placeholder")
    if env.get("ZDR_MODE", "true") != "true":
        problems.append("ZDR_MODE must be true")
    if env.get("ZDR_REQUIRED", "false") != "true":
        problems.append("ZDR_REQUIRED must be true (Claude is used only after ZDR_CONFIRMED=true)")
    if not env.get("OIDC_ISSUER"):
        problems.append("OIDC_ISSUER must be set")
    from app.guardrails import mcp_guard
    problems += [f"MCP: {p}" for p in mcp_guard.scan_config() + mcp_guard.scan_local_server()
                 + mcp_guard.check_denied_write_tools()]
    return problems


def enforce_startup():
    problems = validate_startup()
    if problems:
        raise RuntimeError("Refusing to start in FULL_PRODUCTION mode: " + "; ".join(problems))
