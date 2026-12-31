"""Structured logs, Prometheus metrics and optional OpenTelemetry tracing."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import uuid
from contextvars import ContextVar

from opentelemetry import trace
from prometheus_client import Counter, Gauge, Histogram

correlation_id: ContextVar[str | None] = ContextVar("correlation_id", default=None)
tracer = trace.get_tracer("nexus")

_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30)

REQUESTS = Counter("nexus_tool_requests_total", "Tool calls by outcome of admission", ["decision", "source"])
EXECUTIONS = Counter("nexus_tool_executions_total", "Finished upstream tool calls", ["server", "status"])
POLICY_SECONDS = Histogram("nexus_policy_evaluation_seconds", "Policy and risk evaluation time", buckets=_BUCKETS)
GATEWAY_SECONDS = Histogram("nexus_gateway_overhead_seconds", "Latency added by NEXUS before the upstream call", buckets=_BUCKETS)
UPSTREAM_SECONDS = Histogram("nexus_upstream_call_seconds", "Time spent in the upstream MCP server", ["server"], buckets=_BUCKETS)
APPROVAL_WAIT_SECONDS = Histogram(
    "nexus_approval_wait_seconds", "Time from approval request to decision",
    buckets=(1, 10, 30, 60, 300, 900, 1800, 3600, 14400, 86400),
)
CONNECTIONS = Gauge("nexus_mcp_connections", "Live upstream MCP connections")
PENDING_APPROVALS = Gauge("nexus_pending_approvals", "Approvals waiting for a decision")
QUEUE_DEPTH = Gauge("nexus_execution_queue_depth", "Approved executions not yet started")
DB_POOL_IN_USE = Gauge("nexus_db_pool_connections_in_use", "Database connections checked out")

_REQUEST_ID = re.compile(r"[A-Za-z0-9._\-]{8,64}")


def new_correlation_id(candidate: str | None = None) -> str:
    return candidate if candidate and _REQUEST_ID.fullmatch(candidate) else uuid.uuid4().hex


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        from .audit.redaction import redact_text

        entry = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        if cid := correlation_id.get():
            entry["correlation_id"] = cid
        if record.exc_info:
            entry["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(entry)


def configure_logging() -> None:
    root = logging.getLogger("nexus")
    if root.handlers:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JSONFormatter())
    root.addHandler(handler)
    root.setLevel(os.environ.get("NEXUS_LOG_LEVEL", "INFO").upper())
    root.propagate = False


def configure_tracing() -> None:
    """Export spans over OTLP/HTTP when OTEL_EXPORTER_OTLP_ENDPOINT is set; otherwise tracing is a no-op."""
    if not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    if isinstance(trace.get_tracer_provider(), TracerProvider):
        return
    provider = TracerProvider(resource=Resource.create({"service.name": "nexus-gateway"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
