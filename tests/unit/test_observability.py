"""M9: log scrubbing and trace attribute scrubbing reuse redact() plus credential patterns."""

import io
import json
import logging

import pytest

from gojeta.observability import JsonFormatter, ScrubbingFilter, configure_logging, scrub

KEY = "gjk_live_" + "A" * 43


@pytest.mark.parametrize(
    ("raw", "leak"),
    [
        (f"auth with {KEY}", KEY),
        ("Authorization: Bearer abc.def-ghi", "abc.def-ghi"),
        ("password=hunter2 next", "hunter2"),
        ('{"client_secret": "s3cr3t-value"}', "s3cr3t-value"),
        ("mail priya@example.in now", "priya@example.in"),
        ("token " + "sk-" + "a" * 30, "sk-" + "a" * 30),
    ],
)
def test_scrub_removes_credentials_and_personal_data(raw: str, leak: str) -> None:
    out = scrub(raw)
    assert leak not in out
    assert "[REDACTED" in out


def test_scrub_keeps_ordinary_text() -> None:
    assert scrub("assessment asm_01 finished in 3s") == "assessment asm_01 finished in 3s"


def _logger() -> tuple[logging.Logger, io.StringIO]:
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter(service="api"))
    handler.addFilter(ScrubbingFilter(context=lambda: {"request_id": "req_abc"}))
    log = logging.getLogger("gojeta.test.obs")
    log.handlers = [handler]
    log.propagate = False
    log.setLevel(logging.INFO)
    return log, buf


def test_log_records_are_scrubbed_including_args_and_extras() -> None:
    log, buf = _logger()
    log.info("key %s used", KEY, extra={"organisation_id": "org_1", "detail": f"x {KEY}"})
    line = json.loads(buf.getvalue())
    assert KEY not in buf.getvalue()
    assert line["service"] == "api" and line["request_id"] == "req_abc"
    assert line["organisation_id"] == "org_1"
    assert line["level"] == "INFO" and line["logger"] == "gojeta.test.obs"


def test_exception_text_is_scrubbed() -> None:
    log, buf = _logger()
    try:
        raise ValueError(f"bad key {KEY}")
    except ValueError:
        log.exception("failed")
    assert KEY not in buf.getvalue()
    assert "ValueError" in buf.getvalue()


def test_configure_logging_installs_scrubbing_root_handler() -> None:
    buf = io.StringIO()
    configure_logging("scheduler", stream=buf)
    logging.getLogger("gojeta.any").warning("leak %s", KEY)
    assert KEY not in buf.getvalue() and '"service": "scheduler"' in buf.getvalue()


def test_span_attributes_are_scrubbed() -> None:
    pytest.importorskip("opentelemetry.sdk")
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from gojeta.observability.tracing import ScrubbingSpanProcessor

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(ScrubbingSpanProcessor(SimpleSpanProcessor(exporter)))
    with provider.get_tracer("t").start_as_current_span("s") as span:
        span.set_attribute("http.request.header.authorization", f"Bearer {KEY}")
        span.set_attribute("organisation_id", "org_1")
        span.set_attribute("count", 3)
    (done,) = exporter.get_finished_spans()
    assert KEY not in str(done.attributes)
    assert done.attributes["organisation_id"] == "org_1" and done.attributes["count"] == 3
