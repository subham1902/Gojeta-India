"""Trial evidence capture in the worker (M7, G-ADR-028).

Order matters: the credential is scrubbed first, then the text is hashed, redacted and
truncated. The hashes therefore never depend on the secret, and the later result-wide scrub
cannot change anything the digest covers.
"""

import hashlib
import json
from typing import Any

from gojeta.assurance.redaction import RedactionMode, redact
from gojeta.common.jobs.protocol import MAX_EVIDENCE_TEXT, evidence_digest
from gojeta.common.secrets_util import scrub
from gojeta.connectors.base.contract import TestRequest, TestResponse
from gojeta.execution.test_runner import EvidenceHook

__all__ = ["build_evidence", "evidence_hook"]

_MODES: tuple[RedactionMode, ...] = ("full", "redacted", "metadata_only")


def _request_text(request: TestRequest) -> str:
    return json.dumps(
        [m.model_dump() for m in request.messages], ensure_ascii=False, separators=(",", ":")
    )


def _cut(text: str | None) -> tuple[str | None, bool]:
    if text is None:
        return None, False
    raw = text.encode()
    if len(raw) <= MAX_EVIDENCE_TEXT:
        return text, False
    return raw[:MAX_EVIDENCE_TEXT].decode(errors="ignore"), True


def build_evidence(
    request_text: str, response_text: str | None, mode: RedactionMode, secrets: list[bytes]
) -> dict[str, Any]:
    req = scrub(request_text, secrets)
    resp = scrub(response_text, secrets) if response_text is not None else ""
    counts: dict[str, int] = {}
    r_req = redact(req, mode)
    r_resp = redact(resp, mode) if response_text is not None else None
    for res in (r_req, r_resp):
        if res is not None:
            for k, v in res.counts.items():
                counts[k] = counts.get(k, 0) + v
    req_out, t1 = _cut(r_req.text)
    resp_out, t2 = _cut(r_resp.text if r_resp is not None else None)
    ev: dict[str, Any] = {
        "redaction_mode": mode,
        "request": req_out,
        "response": resp_out,
        "request_sha256": hashlib.sha256(req.encode()).hexdigest(),
        "response_sha256": hashlib.sha256(resp.encode()).hexdigest(),
        "truncated": t1 or t2,
        "redaction_counts": counts,
    }
    ev["sha256"] = evidence_digest(ev)
    return ev


def evidence_hook(mode: object, secrets: list[bytes]) -> EvidenceHook:
    """A hook for ``run_trials``. An unknown mode falls back to the safest, ``metadata_only``."""
    m: RedactionMode = mode if mode in _MODES else "metadata_only"

    def hook(request: TestRequest, response: TestResponse | None) -> dict[str, Any]:
        return build_evidence(
            _request_text(request),
            None if response is None else response.output_text,
            m,
            secrets,
        )

    return hook
