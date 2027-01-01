"""Test-only launcher: the real worker process (`gojeta.execution.worker.run`) with its HTTP
client wired to the in-process fake OpenAI target, so a subprocess test can drive a successful
validation without any network. Everything else (settings, Redis, verification, grants, limits,
signals) is the production path.

Usage: python tests/worker_proc.py  (environment as for the real worker)
"""

import httpx
from fixtures.targets.fake_openai import make_app

from gojeta.common.net import HttpPolicy, SafeHttpClient
from gojeta.execution.worker import run

HOST = "fake-openai.test"


def _http() -> SafeHttpClient:
    async def resolver(host: str, port: int) -> list[str]:
        if host == HOST:
            return ["203.0.113.10"]
        raise OSError("unknown host")

    return SafeHttpClient.for_cloud(
        HttpPolicy(max_redirects=0),
        resolver=resolver,
        transport=httpx.ASGITransport(app=make_app("echo")),
    )


if __name__ == "__main__":
    run(http_factory=_http)
