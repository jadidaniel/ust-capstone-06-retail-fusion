"""Control 24 — OpenTelemetry spans, tamper-evident audit trail and Sigma-style SIEM events.

Spans are always written to a hash-chained JSONL audit log. If the OpenTelemetry SDK is installed and
OTEL_EXPORTER_OTLP_ENDPOINT is set, spans are also exported over OTLP.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .config import env, settings

_lock = threading.Lock()
_last_hash: dict[str, str] = {}
_otel_tracer = None


def _init_otel():
    global _otel_tracer
    endpoint = env("OTEL_EXPORTER_OTLP_ENDPOINT")
    if _otel_tracer is not None or not endpoint:
        return
    try:  # optional dependency
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": "retail-cx-orchestrator"}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint, insecure=True)))
        trace.set_tracer_provider(provider)
        _otel_tracer = trace.get_tracer("retail-cx")
    except Exception:
        _otel_tracer = False  # don't retry


def _write(record: dict) -> None:
    path = Path(settings.audit_log)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        key = str(path)
        if key not in _last_hash:
            prev = "0" * 64
            if path.exists() and path.stat().st_size:
                prev = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])["hash"]
            _last_hash[key] = prev
        record["prev_hash"] = _last_hash[key]
        body = json.dumps(record, sort_keys=True, default=str)
        record["hash"] = hashlib.sha256(body.encode()).hexdigest()
        _last_hash[key] = record["hash"]
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, default=str) + "\n")


def new_trace_id() -> str:
    return uuid.uuid4().hex


@contextmanager
def span(name: str, trace_id: str, **attrs):
    _init_otel()
    start = time.perf_counter()
    otel_cm = _otel_tracer.start_as_current_span(name) if _otel_tracer else None
    otel_span = otel_cm.__enter__() if otel_cm else None
    box = dict(attrs)
    try:
        yield box
        box.setdefault("status", "ok")
    except Exception as exc:
        box["status"] = "error"
        box["error"] = type(exc).__name__
        raise
    finally:
        dur = round((time.perf_counter() - start) * 1000, 2)
        if otel_span is not None:
            for k, v in box.items():
                otel_span.set_attribute(f"cx.{k}", str(v))
            otel_cm.__exit__(None, None, None)
        _write({"kind": "span", "ts": time.time(), "trace_id": trace_id, "name": name,
                "duration_ms": dur, "attrs": box})


def siem_event(rule: str, severity: str, trace_id: str, **fields) -> dict:
    """Sigma-style detection event (title/id/level + fields) for the SIEM pipeline."""
    ev = {"kind": "siem", "ts": time.time(), "trace_id": trace_id, "rule": rule,
          "level": severity, "logsource": {"product": "retail-cx-orchestrator", "service": "guardrails"},
          "detection": fields}
    _write(dict(ev))
    return ev


def verify_chain(path: str | None = None) -> bool:
    """Recompute the hash chain; False if any audit line was altered or removed."""
    prev = "0" * 64
    p = Path(path or settings.audit_log)
    if not p.exists():
        return True
    for line in p.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        h = rec.pop("hash")
        if rec.get("prev_hash") != prev:
            return False
        if hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest() != h:
            return False
        prev = h
    return True


def recent_events(limit: int = 50) -> list[dict]:
    p = Path(settings.audit_log)
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8").splitlines()[-limit:]
    return [json.loads(x) for x in lines]
