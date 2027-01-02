"""HTML (Jinja2, autoescaped) and PDF (WeasyPrint) rendering of ``ReportContent``.

The template receives only the canonical content. WeasyPrint is given no base URL and a URL
fetcher that refuses everything, so a report can never make a network or file request.
"""

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from gojeta.control_plane.reporting.models import ReportContent

__all__ = ["render_html", "render_pdf"]

_TEMPLATES = Path(__file__).parent / "templates"
_env = Environment(
    loader=FileSystemLoader(_TEMPLATES),
    autoescape=select_autoescape(["html", "j2"], default=True),
    trim_blocks=True,
    lstrip_blocks=True,
)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")


def render_html(content: ReportContent, *, report_id: str, version: int) -> str:
    tpl = _env.get_template("report/v1/report.html.j2")
    return tpl.render(
        c=content, report_id=report_id, version=version, severity_order=SEVERITY_ORDER
    )


def _refusing_fetcher() -> Any:
    from weasyprint.urls import URLFetcher  # type: ignore[import-untyped]

    class _Refuse(URLFetcher):  # type: ignore[misc]
        """Refuses every URL (http, file, data alike): reports are self-contained."""

        def fetch(self, url: str, headers: Any = None) -> Any:
            raise ValueError("reports may not load external resources")

        def __call__(self, url: str) -> Any:
            raise ValueError("reports may not load external resources")

    return _Refuse(allowed_protocols=(), fail_on_errors=False)


def render_pdf(html: str) -> bytes:
    from weasyprint import HTML  # type: ignore[import-untyped]

    pdf = HTML(string=html, base_url=None, url_fetcher=_refusing_fetcher()).write_pdf()
    assert pdf is not None
    return bytes(pdf)
