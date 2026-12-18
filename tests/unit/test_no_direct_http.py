import dataclasses
import inspect
import re
from pathlib import Path

from gojeta.common.net import HttpPolicy, SafeHttpClient

SRC = Path(__file__).resolve().parents[2] / "src" / "gojeta"
NET_DIR = SRC / "common" / "net"

FORBIDDEN_IMPORT = re.compile(
    r"^\s*(?:import|from)\s+"
    r"(?:httpx|requests|aiohttp|urllib3|urllib\.request|http\.client)\b",
    re.MULTILINE,
)
FORBIDDEN_FROM_URLLIB = re.compile(r"^\s*from\s+urllib\s+import\s+[^\n]*\brequest\b", re.MULTILINE)
FORBIDDEN_FROM_HTTP = re.compile(r"^\s*from\s+http\s+import\s+[^\n]*\bclient\b", re.MULTILINE)
DYNAMIC_IMPORT = re.compile(
    r"""(?:import_module|__import__)\(\s*["'](?:httpx|requests|aiohttp|urllib3"""
    r"""|urllib\.request|http\.client)"""
)


def _source_files() -> list[Path]:
    return sorted(p for p in SRC.rglob("*.py") if NET_DIR not in p.parents)


def test_httpx_is_only_imported_in_common_net() -> None:
    files = _source_files()
    assert files, "no source files found; the test path is wrong"
    offenders = [
        str(p.relative_to(SRC))
        for p in files
        if any(
            rx.search(p.read_text(encoding="utf-8"))
            for rx in (FORBIDDEN_IMPORT, FORBIDDEN_FROM_URLLIB, FORBIDDEN_FROM_HTTP, DYNAMIC_IMPORT)
        )
    ]
    assert offenders == []


def test_guard_pattern_catches_the_forms_it_claims_to() -> None:
    for sample in (
        "import httpx",
        "from httpx import AsyncClient",
        "import requests",
        "import urllib.request",
        "from urllib.request import urlopen",
        "from urllib import request",
        "import http.client",
        "from http import client",
        "import urllib3",
        "import aiohttp",
        '    importlib.import_module("httpx")',
        "__import__('requests')",
    ):
        assert any(
            rx.search(sample)
            for rx in (FORBIDDEN_IMPORT, FORBIDDEN_FROM_URLLIB, FORBIDDEN_FROM_HTTP, DYNAMIC_IMPORT)
        ), sample
    for fine in ("import json", "# we use requests per second", "from urllib.parse import quote"):
        assert not any(
            rx.search(fine)
            for rx in (FORBIDDEN_IMPORT, FORBIDDEN_FROM_URLLIB, FORBIDDEN_FROM_HTTP, DYNAMIC_IMPORT)
        ), fine


def test_test_only_constructor_is_not_referenced_in_src() -> None:
    hits: list[tuple[str, str]] = []
    for path in SRC.rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "_for_tests" in line:
                hits.append((str(path.relative_to(SRC)), line.strip()))
    assert len(hits) == 1, hits
    rel, line = hits[0]
    assert rel == "common/net/safe_http.py"
    assert line.startswith("def _for_tests(")


def test_policy_and_cloud_factory_expose_no_private_network_option() -> None:
    names = {f.name for f in dataclasses.fields(HttpPolicy)}
    params = set(inspect.signature(SafeHttpClient.for_cloud).parameters)
    for name in names | params:
        assert not re.search(r"private|internal|loopback|local|unsafe", name), name
    assert params == {"policy", "resolver", "transport", "transport_factory"}
