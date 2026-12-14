"""L6 #24: OpenTelemetry spans, persistent audit trail, Sigma-style security events for the SIEM."""
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult

ROOT = Path(__file__).resolve().parent.parent


def _logs() -> Path:
    p = Path(os.getenv("LOG_DIR", ROOT / "logs"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def _audit_db() -> Path:
    return Path(os.getenv("AUDIT_DB", ROOT / "data" / "audit.db"))


class _JsonlExporter(SpanExporter):
    def export(self, spans):
        with open(_logs() / "otel_spans.jsonl", "a", encoding="utf8") as f:
            for s in spans:
                f.write(json.dumps({"name": s.name, "trace_id": f"{s.context.trace_id:032x}",
                                    "span_id": f"{s.context.span_id:016x}",
                                    "duration_ms": round((s.end_time - s.start_time) / 1e6, 2),
                                    "attributes": {k: str(v) for k, v in s.attributes.items()}}) + "\n")
        return SpanExportResult.SUCCESS


_provider = TracerProvider(resource=Resource.create({"service.name": "retail-cx-orchestrator"}))
_provider.add_span_processor(SimpleSpanProcessor(_JsonlExporter()))
if os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"):
    try:  # optional OTLP export when the collector is configured
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        _provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    except ImportError:
        pass
_tracer = _provider.get_tracer("retail_cx")


@contextmanager
def span(name: str, **attrs):
    with _tracer.start_as_current_span(name) as sp:
        for k, v in attrs.items():
            sp.set_attribute(k, v if isinstance(v, (str, int, float, bool)) else str(v))
        yield sp


# Sigma-style rule catalogue: audit event -> detection rule
SIGMA = {
    "blocked_injection": ("retail-llm-prompt-injection", "high", ["attack.initial_access", "owasp.llm01"]),
    "blocked_moderation": ("retail-harmful-content", "medium", ["owasp.llm05"]),
    "judge_unavailable": ("retail-safety-judge-unavailable", "medium", ["attack.defense_evasion"]),
    "blocked_business_rule": ("retail-business-rule-violation", "low", ["owasp.llm06"]),
    "obo_denied": ("retail-obo-violation", "high", ["attack.privilege_escalation", "owasp.llm06"]),
    "refund_initiation_denied": ("retail-refund-role-violation", "medium", ["attack.impact"]),
    "hitl_decision_denied": ("retail-hitl-approval-violation", "high", ["attack.privilege_escalation"]),
    "hitl_self_approved": ("retail-hitl-self-approval", "medium", ["attack.defense_evasion"]),
    "canary_leak": ("retail-system-prompt-leak", "critical", ["owasp.llm07"]),
    "rate_limited": ("retail-rate-limit", "low", ["attack.impact"]),
    "egress_blocked": ("retail-egress-violation", "high", ["attack.exfiltration"]),
    "ungrounded_output": ("retail-hallucination", "medium", ["owasp.llm09"]),
    "memory_write_rejected": ("retail-memory-poisoning", "high", ["owasp.llm04"]),
}


def _db():
    c = sqlite3.connect(_audit_db())
    c.execute("CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, event TEXT, "
              "user_id TEXT, data TEXT, erased INTEGER DEFAULT 0)")
    return c


def record(event: str, fields: dict) -> dict:
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **fields}
    user = str(fields.get("user", "")) or None
    with _db() as c:
        c.execute("INSERT INTO audit_log(ts,event,user_id,data) VALUES(?,?,?,?)",
                  (row["ts"], event, user, json.dumps(fields, default=str)))
    if event in SIGMA:
        rid, level, tags = SIGMA[event]
        with _tracer.start_as_current_span("security_event") as sp:   # forwarded to the SIEM by the collector
            sp.set_attribute("security.rule_id", rid)
            sp.set_attribute("security.level", level)
            sp.set_attribute("security.event", event)
            sp.set_attribute("security.tags", ",".join(tags))
            sp.set_attribute("enduser.id", str(user or ""))
        with open(_logs() / "security_events.jsonl", "a", encoding="utf8") as f:
            f.write(json.dumps({"rule_id": rid, "level": level, "tags": tags, **row}, default=str) + "\n")
    return row


def read_audit(limit: int = 200) -> list[dict]:
    with _db() as c:
        rows = c.execute("SELECT ts,event,user_id,data FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [{"ts": t, "event": e, "user": u, **json.loads(d)} for t, e, u, d in rows]


def erase_user_audit(user_id: str) -> int:
    """GDPR/DPDP erasure: keep the event, drop the person."""
    ref = "ERASED"
    with _db() as c:
        n = c.execute("UPDATE audit_log SET user_id=?, data=json_set(data,'$.user',?), erased=1 WHERE user_id=?",
                      (ref, ref, user_id)).rowcount
    return n
