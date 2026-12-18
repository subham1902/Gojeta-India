import ast
import dataclasses
import inspect
import re
from pathlib import Path

from gojeta.common.net import HttpPolicy, SafeHttpClient

SRC = Path(__file__).resolve().parents[2] / "src" / "gojeta"
NET_DIR = SRC / "common" / "net"

FORBIDDEN_MODULES = ("httpx", "requests", "aiohttp", "urllib3", "urllib.request", "http.client")
DYNAMIC_IMPORT = re.compile(
    r"""(?:import_module|__import__)\(\s*["'](?:httpx|requests|aiohttp|urllib3"""
    r"""|urllib\.request|http\.client)"""
)


def _forbidden(name: str) -> bool:
    return any(name == m or name.startswith(m + ".") for m in FORBIDDEN_MODULES)


def violations(source: str) -> bool:
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import) and any(_forbidden(a.name) for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level == 0 and (
                _forbidden(base) or any(_forbidden(f"{base}.{a.name}") for a in node.names)
            ):
                return True
    return bool(DYNAMIC_IMPORT.search(source))


def _source_files() -> list[Path]:
    return sorted(p for p in SRC.rglob("*.py") if NET_DIR not in p.parents)


def test_httpx_is_only_imported_in_common_net() -> None:
    files = _source_files()
    assert files, "no source files found; the test path is wrong"
    offenders = [
        str(p.relative_to(SRC)) for p in files if violations(p.read_text(encoding="utf-8"))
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
        "import os, httpx",
        "import json; import httpx",
        "x = 1; import httpx",
        "def f():\n    import httpx",
        "import httpx as h",
        '    importlib.import_module("httpx")'.strip(),
        "__import__('requests')",
    ):
        assert violations(sample), sample
    for fine in (
        "import json",
        "# we use requests per second",
        "from urllib.parse import quote",
        "from . import httpx_helpers",
        "import httpx_like",
    ):
        assert not violations(fine), fine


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
