"""OpenTelemetry tracing (optional extra ``otel``). Exports only when an OTLP endpoint is set.

Every span attribute that is a string is scrubbed before export."""

import os
from typing import Any

from gojeta.observability import scrub


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, tuple | list):
        return tuple(scrub(v) if isinstance(v, str) else v for v in value)
    return value


try:
    from opentelemetry.sdk.trace import ReadableSpan, SpanProcessor

    class ScrubbingSpanProcessor(SpanProcessor):
        """Wraps an export processor and hands it a copy of each span with scrubbed attributes."""

        def __init__(self, inner: SpanProcessor) -> None:
            self.inner = inner

        def on_start(self, span: Any, parent_context: Any = None) -> None:
            self.inner.on_start(span, parent_context=parent_context)

        def on_end(self, span: ReadableSpan) -> None:
            attrs = {k: _scrub_value(v) for k, v in (span.attributes or {}).items()}
            clean = ReadableSpan(
                name=span.name,
                context=span.context,
                parent=span.parent,
                resource=span.resource,
                attributes=attrs,
                events=span.events,
                links=span.links,
                kind=span.kind,
                status=span.status,
                start_time=span.start_time,
                end_time=span.end_time,
                instrumentation_scope=span.instrumentation_scope,
            )
            self.inner.on_end(clean)

        def shutdown(self) -> None:
            self.inner.shutdown()

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            return self.inner.force_flush(timeout_millis)

except ImportError:  # pragma: no cover - the extra is not installed
    ScrubbingSpanProcessor = None  # type: ignore[assignment,misc]


def configure_tracing(service: str) -> bool:
    """Set up a tracer provider that exports over OTLP/HTTP, if the extra is installed and
    ``OTEL_EXPORTER_OTLP_ENDPOINT`` is set. Returns whether tracing is on."""
    if not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or ScrubbingSpanProcessor is None:
        return False
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": f"gojeta-{service}"}))
    provider.add_span_processor(ScrubbingSpanProcessor(BatchSpanProcessor(OTLPSpanExporter())))
    trace.set_tracer_provider(provider)
    return True


def instrument_fastapi(app: Any) -> None:
    """Add server spans for API requests when tracing is on (needs the ``otel`` extra).

    Request and response headers are not captured, so credentials never reach span data."""
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    except ImportError:  # pragma: no cover
        return
    FastAPIInstrumentor.instrument_app(app, excluded_urls="/v1/health/.*,/metrics")
