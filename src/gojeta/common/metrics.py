"""Prometheus metrics (G-ADR-025). One registry for the process; imports nothing from gojeta.

Label values are always drawn from fixed sets (route templates, job types, outcomes, stream
names, event codes). Never put an ID, a URL, a tenant name or any user input in a label.
"""

import logging
import re
import socket
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from wsgiref.simple_server import WSGIServer

from prometheus_client import CollectorRegistry, Counter, Histogram, start_http_server
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily, Metric
from prometheus_client.registry import Collector

logger = logging.getLogger("gojeta.common.metrics")
REGISTRY = CollectorRegistry(auto_describe=True)

JOB_TYPES = frozenset({"connector.validate", "connector.health", "test.execute"})
JOB_OUTCOMES = frozenset({"completed", "failed", "cancelled", "rejected"})
UNMATCHED = "unmatched"
_EVENT = re.compile(r"^[a-z0-9_.:]{1,64}$")

HTTP_REQUESTS = Counter(
    "http_requests",
    "HTTP requests by matched route template, method and status class.",
    ["route", "method", "status_class"],
    registry=REGISTRY,
)
HTTP_DURATION = Histogram(
    "http_request_duration_seconds",
    "HTTP request latency by matched route template and method.",
    ["route", "method"],
    registry=REGISTRY,
)
JOBS_PROCESSED = Counter(
    "jobs_processed",
    "Jobs finished by the worker, by job type and outcome (rejected = dead-lettered).",
    ["job_type", "outcome"],
    registry=REGISTRY,
)
JOB_DURATION = Histogram(
    "job_duration_seconds",
    "Time from claim to result, by job type.",
    ["job_type"],
    registry=REGISTRY,
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300),
)
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def job_type_label(value: str) -> str:
    return value if value in JOB_TYPES else "unknown"


def record_http(route: str, method: str, status: int, seconds: float) -> None:
    method = method if method in _METHODS else "OTHER"
    status_class = f"{status // 100}xx" if 100 <= status <= 599 else "other"
    HTTP_REQUESTS.labels(route, method, status_class).inc()
    HTTP_DURATION.labels(route, method).observe(seconds)


def record_job(job_type: str, outcome: str, seconds: float | None) -> None:
    label = job_type_label(job_type)
    JOBS_PROCESSED.labels(label, outcome if outcome in JOB_OUTCOMES else "failed").inc()
    if seconds is not None:
        JOB_DURATION.labels(label).observe(max(seconds, 0.0))


class QueueDepthCollector(Collector):
    """`queue_depth{stream}`, read at scrape time. A failed read yields no samples."""

    def __init__(self, depths: Callable[[], Mapping[str, int]], streams: Iterable[str]) -> None:
        self._depths = depths
        self._streams = frozenset(streams)

    def collect(self) -> Iterator[Metric]:
        family = GaugeMetricFamily(
            "queue_depth",
            "Entries in each job stream, the dead letters and results.",
            labels=["stream"],
        )
        try:
            depths = self._depths()
        except Exception as e:  # noqa: BLE001 - a scrape must not fail because Redis is down
            # The class name only: a Redis error message can carry server-side detail.
            logger.warning("queue depth read failed", extra={"error": type(e).__name__})
            depths = {}
        for stream, depth in sorted(depths.items()):
            if stream in self._streams:
                family.add_metric([stream], float(depth))
        yield family

    def describe(self) -> Iterator[Metric]:
        return iter(())


class EventCounterCollector(Collector):
    """Exposes a service's in-process event counter as `service_events_total{service,event}`.

    For the ingestor it also derives `results_dropped_total{reason}` from the drop events.
    """

    DROPPED = frozenset({"invalid_result", "unknown_job", "dropped_poison"})

    def __init__(self, service: str, counts: Mapping[str, int], *, results: bool = False) -> None:
        self._service = service
        self._counts = counts
        self._results = results

    def collect(self) -> Iterator[Metric]:
        events = CounterMetricFamily(
            "service_events", "Events counted by a background service.", labels=["service", "event"]
        )
        dropped = CounterMetricFamily(
            "results_dropped", "Job results acknowledged without being applied.", labels=["reason"]
        )
        for event, count in sorted(dict(self._counts).items()):
            if not _EVENT.match(event):
                continue
            events.add_metric([self._service, event], float(count))
            if event in self.DROPPED:
                dropped.add_metric([event], float(count))
            elif event.startswith("discarded:"):
                dropped.add_metric([event.removeprefix("discarded:")], float(count))
        yield events
        if self._results:
            yield dropped

    def describe(self) -> Iterator[Metric]:
        return iter(())


def serve(port: int, bind: str) -> tuple[WSGIServer, threading.Thread]:
    """Serve REGISTRY over HTTP on `bind` (a host name is resolved once, to an IPv4 address)."""
    address = socket.gethostbyname(bind)
    return start_http_server(port, addr=address, registry=REGISTRY)
