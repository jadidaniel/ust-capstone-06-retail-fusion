"""L5 sandbox: container isolation verification (16) and egress allowlist (17)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ..config import settings


# ------------------------------------------------------------------ Control 16: isolation
def lint_compose_hardening(compose_path: str | Path) -> list[str]:
    """Static check of docker-compose.prod.yml: app-tier services must be non-root, read-only, cap-dropped,
    no-new-privileges and must not be on a network with direct internet access."""
    import yaml  # PyYAML
    doc = yaml.safe_load(Path(compose_path).read_text(encoding="utf-8"))
    problems = []
    for name in ("api", "ui"):
        s = doc.get("services", {}).get(name)
        if not s:
            continue
        if not s.get("user") or str(s["user"]).split(":")[0] in ("0", "root"):
            problems.append(f"{name}:runs_as_root")
        if s.get("read_only") is not True:
            problems.append(f"{name}:rootfs_writable")
        if "ALL" not in (s.get("cap_drop") or []):
            problems.append(f"{name}:caps_not_dropped")
        if "no-new-privileges:true" not in (s.get("security_opt") or []):
            problems.append(f"{name}:no_new_privileges_missing")
        if s.get("privileged"):
            problems.append(f"{name}:privileged")
    for nname, net in (doc.get("networks") or {}).items():
        if nname == "backend" and not (net or {}).get("internal"):
            problems.append("backend_network_not_internal")
    return problems


def run_isolated_parse(code_path: str, data: bytes, timeout: float = 5.0) -> str:
    """Parse untrusted content in a throw-away subprocess: empty env, isolated mode (-I), hard timeout,
    stdin/stdout only. In production this subprocess runs inside the non-root, read-only container
    (and can be pointed at a microVM runtime such as gVisor/Firecracker via the container runtime)."""
    p = subprocess.run([sys.executable, "-I", code_path], input=data, capture_output=True, timeout=timeout,
                       env={}, check=True)
    return p.stdout.decode("utf-8", "replace")


# ------------------------------------------------------------------ Control 17: egress allowlist
class EgressDenied(PermissionError):
    pass


def check_egress(url: str) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host not in settings.egress_allowlist:
        raise EgressDenied(f"egress to '{host}' blocked (not in allowlist)")


def guarded_post(url: str, json_body: dict, **kw) -> httpx.Response:
    check_egress(url)
    return httpx.post(url, json=json_body, **kw)
