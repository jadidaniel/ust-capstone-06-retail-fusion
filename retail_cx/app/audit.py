"""Control 24: OTel-style spans + Sigma-style security events written as JSONL (SIEM-ingestable).

If the opentelemetry SDK is installed and OTEL_EXPORTER_OTLP_ENDPOINT is set, spans are mirrored to OTLP.
Raw prompts are never logged: only sanitised text hashes/lengths.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone

from .config import get_settings

_lock = threading.Lock()
_otel_tracer = None
_otel_tried = False


def _tracer():
    global _otel_tracer, _otel_tried
    if _otel_tried:
        return _otel_tracer
    _otel_tried = True
    s = get_settings()
    if not s.otlp_endpoint:
        return None
    try:  # optional dependency
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": "retail-cx-orchestrator"}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=s.otlp_endpoint, insecure=True)))
        trace.set_tracer_provider(provider)
        _otel_tracer = trace.get_tracer("retail_cx")
    except Exception:
        _otel_tracer = None
    return _otel_tracer


def _write(filename: str, record: dict) -> None:
    d = get_settings().audit_dir
    d.mkdir(parents=True, exist_ok=True)
    with _lock, open(d / filename, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")


def new_trace_id() -> str:
    return secrets.token_hex(16)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16]


@contextlib.contextmanager
def span(name: str, trace_id: str, **attrs):
    rec = {"type": "span", "name": name, "trace_id": trace_id, "span_id": secrets.token_hex(8),
           "start": datetime.now(timezone.utc).isoformat(), "attributes": dict(attrs)}
    t0 = time.perf_counter()
    otel_cm = None
    tr = _tracer()
    if tr:
        otel_cm = tr.start_as_current_span(name, attributes={k: str(v) for k, v in attrs.items()})
        otel_cm.__enter__()
    try:
        yield rec["attributes"]
        rec["status"] = "ok"
    except Exception as exc:
        rec["status"] = "error"
        rec["attributes"]["error"] = type(exc).__name__
        raise
    finally:
        rec["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        _write("audit.jsonl", rec)
        if otel_cm:
            otel_cm.__exit__(None, None, None)


def security_event(title: str, control: int, level: str, trace_id: str, **fields) -> dict:
    """Sigma-style detection event."""
    ev = {
        "type": "security_event", "id": str(uuid.uuid4()), "title": title, "status": "experimental",
        "level": level, "tags": [f"guardrail.control_{control}", "attack.initial_access"],
        "logsource": {"product": "retail-cx-orchestrator", "service": "guardrails"},
        "detection": {"selection": fields, "condition": "selection"},
        "trace_id": trace_id, "ts": datetime.now(timezone.utc).isoformat(),
    }
    _write("siem.jsonl", ev)
    return ev


def read_events(filename: str = "siem.jsonl") -> list[dict]:
    p = get_settings().audit_dir / filename
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
