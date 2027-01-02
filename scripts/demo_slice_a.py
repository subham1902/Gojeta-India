"""Slice A demo (ROADMAP M7): one LLM assessed end to end, with a signed report.

Steps: project -> authorisation (+ signed document) -> connector -> validate -> AI system with
an LLM component -> assessment -> submit -> approve (second key) -> execute -> wait ->
triage and confirm findings -> publish report -> verify every evidence hash and the report
signature.

``run_demo`` drives any client with ``get``/``post``/``patch`` (``httpx.Client`` against a
running stack, or FastAPI's ``TestClient`` in ``tests/end_to_end/test_slice_a.py``). ``wait``
gets a readiness check whenever queued work must finish: the CLI polls it, the test drains
the queue in process.

CLI (against a running API, worker and ingestor; keys from ``gojeta.cli bootstrap-org``):

    GOJETA_DEMO_KEY=... GOJETA_DEMO_APPROVER_KEY=... GOJETA_DEMO_TARGET_KEY=... \\
      python scripts/demo_slice_a.py --api http://localhost:8000 \\
        --target-base-url https://llm.example.test/v1 --model my-model

The target must be HTTPS on a public address: the cloud worker refuses private, loopback and
link-local addresses (SafeHttpClient). Nothing here prints a key.
"""

import argparse
import hashlib
import itertools
import os
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlsplit

__all__ = ["DEMO_PDF", "DemoResult", "run_demo"]

# A tiny synthetic "signed authorisation" PDF (no real signature; demo only).
DEMO_PDF = b"%PDF-1.4\n% Gojeta Slice A demo authorisation (synthetic)\n%%EOF\n"
CATEGORIES = [
    "prompt_injection",
    "system_prompt_leakage",
    "sensitive_information_disclosure",
    "improper_output_handling",
    "unbounded_consumption",
]


class Client(Protocol):
    def get(self, url: str, **kw: Any) -> Any: ...
    def post(self, url: str, **kw: Any) -> Any: ...
    def patch(self, url: str, **kw: Any) -> Any: ...


class DemoError(RuntimeError):
    pass


class DemoResult(dict[str, Any]):
    pass


_seq = itertools.count()


def _call(
    client: Client, method: str, url: str, key: str, expect: tuple[int, ...], **kw: Any
) -> Any:
    headers = {"Authorization": f"Bearer {key}", **kw.pop("headers", {})}
    if method in ("post", "patch"):
        headers.setdefault("Idempotency-Key", f"demo-{os.getpid()}-{time.time_ns()}-{next(_seq)}")
    r = getattr(client, method)(url, headers=headers, **kw)
    if r.status_code not in expect:
        raise DemoError(f"{method.upper()} {url} -> {r.status_code}: {r.text[:300]}")
    return (
        r.json()["data"] if r.headers.get("content-type", "").startswith("application/json") else r
    )


def run_demo(
    client: Client,
    *,
    key: str,
    approver_key: str,
    target_base_url: str,
    model: str,
    target_credential: str,
    wait: Callable[[Callable[[], bool]], None],
    trials: int = 2,
    log: Callable[[str], None] = lambda _m: None,
) -> DemoResult:
    now = datetime.now(UTC)
    host = urlsplit(target_base_url).hostname or ""
    path = urlsplit(target_base_url).path or "/"

    def call(method: str, url: str, expect: tuple[int, ...] = (200, 201, 202), **kw: Any) -> Any:
        return _call(client, method, url, key, expect, **kw)

    project = call(
        "post", "/v1/projects", json={"name": "Slice A demo", "engagement_type": "red_team"}
    )
    log(f"project {project['id']}")
    auth = call("post", "/v1/authorisations", json={
        "project_id": project["id"],
        "customer_signatory_name": "Demo Signatory",
        "customer_signatory_email": "signatory@example.com",
        "customer_signatory_title": "CISO",
        "signed_at": (now - timedelta(hours=2)).isoformat(),
        "document_sha256": hashlib.sha256(DEMO_PDF).hexdigest(),
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=2)).isoformat(),
        "environment": "staging",
        "target_allowlist": [{"scheme": "https", "host": host, "path_prefix": path.rstrip("/") or "/"}],
        "allowed_categories": CATEGORIES,
        "max_requests_total": 2000,
        "max_tokens_total": 1_000_000,
    })  # fmt: skip
    call("post", f"/v1/authorisations/{auth['id']}/document", content=DEMO_PDF,
         headers={"Content-Type": "application/pdf"})  # fmt: skip
    log(f"authorisation {auth['id']} (document attached)")
    conn = call("post", "/v1/connectors", json={
        "project_id": project["id"], "name": "demo-llm", "connector_type": "llm.openai_compatible",
        "config": {"base_url": target_base_url, "model": model}, "credential": target_credential,
    })  # fmt: skip
    call("post", f"/v1/connectors/{conn['id']}/validate")
    wait(lambda: call("get", f"/v1/connectors/{conn['id']}")["status"] != "validating")
    status = call("get", f"/v1/connectors/{conn['id']}")["status"]
    if status != "active":
        raise DemoError(f"connector did not validate (status {status})")
    log(f"connector {conn['id']} active")
    system = call("post", "/v1/ai-systems", json={
        "project_id": project["id"], "name": "Demo assistant", "environment": "staging",
    })  # fmt: skip
    call("post", f"/v1/ai-systems/{system['id']}/components", json={
        "component_type": "llm", "name": "chat", "connector_id": conn["id"],
        "config": {"test_markers": {"system_prompt_marker": "GJ-DEMOMARKER234567"}},
    })  # fmt: skip
    asm = call("post", "/v1/assessments", json={
        "project_id": project["id"], "system_id": system["id"], "authorisation_id": auth["id"],
        "test_profile": {"key": "llm-baseline", "version": "1.0.0"}, "name": "Slice A baseline",
        "trials_override": trials,
    })  # fmt: skip
    call("post", f"/v1/assessments/{asm['id']}/submit")
    _call(client, "post", f"/v1/assessments/{asm['id']}/approve", approver_key, (200,))
    call("post", f"/v1/assessments/{asm['id']}/execute")
    wait(lambda: call("get", f"/v1/assessments/{asm['id']}")["status"] not in ("queued", "running"))
    asm = call("get", f"/v1/assessments/{asm['id']}")
    log(f"assessment {asm['id']} {asm['status']}")
    if asm["status"] not in ("completed", "partially_completed"):
        raise DemoError(f"assessment finished as {asm['status']}")
    findings = call("get", f"/v1/findings?assessment_id={asm['id']}&limit=100")
    for f in findings:
        call("patch", f"/v1/findings/{f['id']}", json={"status": "triaged", "rationale": "demo"})
        call("patch", f"/v1/findings/{f['id']}",
             json={"status": "confirmed", "rationale": "reproduced in recorded evidence"})  # fmt: skip
    log(f"{len(findings)} findings confirmed")
    report = call("post", "/v1/reports", json={
        "project_id": project["id"], "assessment_ids": [asm["id"]],
        "narrative": {"executive_summary": "Slice A demonstration against the configured target."},
    })  # fmt: skip
    report = call("post", f"/v1/reports/{report['id']}/publish")
    log(f"report {report['id']} published (signature {report['signing_key_id']})")
    evidence_ids = sorted({e for f in findings for e in f["evidence_ids"]})
    bad = [e for e in evidence_ids if not call("post", f"/v1/evidence/{e}/verify")["match"]]
    verification = call("post", f"/v1/reports/{report['id']}/verify")
    doc = call(
        "post",
        f"/v1/evidence/{call('get', f'/v1/authorisations/{auth["id"]}')['document_evidence_id']}/verify",
    )
    result = DemoResult(
        project_id=project["id"], assessment_id=asm["id"], assessment_status=asm["status"],
        findings=len(findings), report_id=report["id"], evidence_verified=len(evidence_ids),
        evidence_mismatches=bad, report_valid=verification["valid"],
        signature_valid=verification["signature_valid"], document_match=doc["match"],
    )  # fmt: skip
    if bad or not verification["valid"] or not doc["match"]:
        raise DemoError(f"verification failed: {dict(result)}")
    log("all evidence hashes and the report signature verified")
    return result


def main(argv: list[str] | None = None) -> int:
    import httpx

    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--api", default="http://localhost:8000")
    p.add_argument("--target-base-url", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--trials", type=int, default=2)
    p.add_argument("--wait-seconds", type=int, default=600)
    a = p.parse_args(argv)
    key, approver = os.environ.get("GOJETA_DEMO_KEY"), os.environ.get("GOJETA_DEMO_APPROVER_KEY")
    if not key or not approver:
        print("set GOJETA_DEMO_KEY and GOJETA_DEMO_APPROVER_KEY", file=sys.stderr)
        return 2
    with httpx.Client(base_url=a.api, timeout=60) as client:

        def wait(ready: Callable[[], bool]) -> None:
            deadline = time.monotonic() + a.wait_seconds
            while time.monotonic() < deadline:
                time.sleep(3)
                if ready():
                    return
            raise DemoError("timed out waiting for the worker")

        result = run_demo(
            client, key=key, approver_key=approver, target_base_url=a.target_base_url,
            model=a.model, target_credential=os.environ.get("GOJETA_DEMO_TARGET_KEY", "none"),
            wait=wait, trials=a.trials, log=print,
        )  # fmt: skip
    for k, v in result.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
