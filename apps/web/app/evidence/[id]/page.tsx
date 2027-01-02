"use client";
import { useParams } from "next/navigation";
import { useState } from "react";
import { api, errorMessage, type Schemas } from "../../../lib/api";
import { useApi } from "../../../lib/use-api";
import { Badge, Gate, Notice, Page, when } from "../../_components/ui";

export default function EvidenceViewer() {
  const { id } = useParams<{ id: string }>();
  const path = { params: { path: { evidence_id: id } } };
  const q = useApi(() => api.GET("/v1/evidence/{evidence_id}", path), [id]);
  const [check, setCheck] = useState<Schemas["EvidenceVerification"] | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function verify() {
    const r = await api.POST("/v1/evidence/{evidence_id}/verify", path);
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null); setCheck(r.data.data);
  }

  return (
    <Gate q={q}>
      {(ev) => (
        <Page title={`Evidence ${ev.id}`} actions={<button onClick={verify}>Verify hash</button>}>
          {err && <Notice kind="error">{err}</Notice>}
          {check && (
            <Notice kind={check.match ? "info" : "error"}>
              {check.match ? "Hash matches the recorded value." : "Hash does NOT match the recorded value."} Checked {when(check.verified_at)}.
            </Notice>
          )}
          <dl className="facts">
            <dt>Kind</dt><dd>{ev.kind}</dd>
            <dt>Redaction</dt><dd><Badge value={ev.redaction_mode ?? "n/a"} /></dd>
            <dt>SHA-256</dt><dd><code>{ev.sha256}</code></dd>
            <dt>Size</dt><dd>{ev.size_bytes} bytes</dd>
            <dt>Captured</dt><dd>{when(ev.captured_at)} by {ev.captured_by}</dd>
          </dl>
          <h2>Content</h2>
          {ev.content_type === "application/json" ? (
            <pre>{JSON.stringify(ev.body, null, 2)}</pre>
          ) : (
            <p className="muted">Binary content ({ev.content_type}); download through the API.</p>
          )}
        </Page>
      )}
    </Gate>
  );
}
