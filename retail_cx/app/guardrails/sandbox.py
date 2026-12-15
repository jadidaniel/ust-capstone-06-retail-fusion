"""L5 Sandbox: isolated untrusted-file parsing (16) and egress allowlist (17).

Container-level isolation (non-root, read-only rootfs, cap_drop, internal network + squid egress proxy)
is declared in docker-compose.prod.yml; this module is the in-process enforcement.
"""
from __future__ import annotations

import os
import subprocess
import sys
from urllib.parse import urlparse

from ..config import get_settings


_ENV = {k: os.environ[k] for k in ('SYSTEMROOT',) if k in os.environ}  # empty on POSIX; Windows needs SYSTEMROOT


class EgressDenied(Exception):
    pass


def check_egress(url: str, allow: tuple | None = None) -> str:
    host = (urlparse(url).hostname or "").lower()
    allow = allow if allow is not None else get_settings().egress_allowlist
    if not host or host not in allow:
        raise EgressDenied(f"egress to '{host}' blocked (not in allowlist)")
    return host


_PARSER_PORTABLE = r"""
import sys
data = sys.stdin.buffer.read(1_000_000)
sys.stdout.buffer.write(data.decode("utf-8", "replace").encode("utf-8"))
"""


def parse_untrusted(raw: bytes, timeout: float = 5.0) -> str:
    """Parse untrusted bytes in a separate, isolated (-I), empty-env, time-boxed interpreter, never in the API process."""
    if len(raw) > 1_000_000:
        raise ValueError("file too large")
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _PARSER_PORTABLE], input=raw, capture_output=True, timeout=timeout,
        env=_ENV, cwd=None, check=True,
    )
    return proc.stdout.decode("utf-8", "replace")
