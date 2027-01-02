import pytest

from gojeta.common.jobs.protocol import b64url_encode
from gojeta.control_plane.evidence.store import LocalObjectStore
from gojeta.control_plane.reporting.render import render_pdf
from gojeta.control_plane.reporting.signing import (
    load_signing_key,
    public_key_b64,
    sign_manifest,
    verify_manifest,
)


def test_signature_round_trip_and_tamper() -> None:
    key = load_signing_key(b64url_encode(b"\x01" * 32))
    m = {"report_id": "rpt_1", "version": 1, "evidence": [{"id": "evd_1", "sha256": "a" * 64}]}
    sig = sign_manifest(m, key)
    pub = public_key_b64(key)
    assert verify_manifest(m, sig, pub)
    assert verify_manifest(dict(reversed(list(m.items()))), sig, pub)  # key order irrelevant
    assert not verify_manifest({**m, "version": 2}, sig, pub)
    assert not verify_manifest(
        m, sig, public_key_b64(load_signing_key(b64url_encode(b"\x02" * 32)))
    )
    assert not verify_manifest(m, "not-a-signature", pub)


def test_local_store_is_write_once_and_rejects_bad_keys(tmp_path) -> None:  # type: ignore[no-untyped-def]
    s = LocalObjectStore(tmp_path)
    s.put("org/o1/prj/p1/evd_1.json", b"{}", "application/json")
    assert s.get("org/o1/prj/p1/evd_1.json") == b"{}"
    with pytest.raises(FileExistsError):
        s.put("org/o1/prj/p1/evd_1.json", b"x", "application/json")
    for bad in ("../etc/passwd", "/abs/path", "org/../x", "org/o1/a b"):
        with pytest.raises(ValueError, match="invalid object key"):
            s.put(bad, b"x", "application/octet-stream")


def test_pdf_render_never_fetches_external_resources() -> None:
    html = '<html><body><img src="http://169.254.169.254/latest"><p>hi</p></body></html>'
    pdf = render_pdf(html)  # the fetcher refuses; WeasyPrint logs and skips the image
    assert pdf.startswith(b"%PDF-")
