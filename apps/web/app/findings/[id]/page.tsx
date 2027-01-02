"use client";
import { useParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, errorMessage, type Schemas } from "../../../lib/api";
import { useApi } from "../../../lib/use-api";
import { Badge, Gate, IdLink, Notice, Page, Table, when } from "../../_components/ui";

type Status = Schemas["FindingStatus"];
// Moves a reviewer can make through the API (G-ADR-017); verification needs a retest.
const MOVES: Partial<Record<Status, Status[]>> = {
  detected: ["triaged"],
  triaged: ["confirmed", "false_positive", "accepted_risk"],
  confirmed: ["remediation_in_progress", "accepted_risk"],
  remediation_in_progress: ["remediated"],
};
const NEEDS_RATIONALE = new Set<Status>(["false_positive", "accepted_risk"]);

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>();
  const path = { params: { path: { finding_id: id } } };
  const f = useApi(() => api.GET("/v1/findings/{finding_id}", path), [id]);
  const h = useApi(() => api.GET("/v1/findings/{finding_id}/history", path), [id]);
  const [to, setTo] = useState<Status | "">("");
  const [rationale, setRationale] = useState("");
  const [err, setErr] = useState<string | null>(null);

  async function move(e: FormEvent) {
    e.preventDefault();
    if (!to) return;
    const r = await api.PATCH("/v1/findings/{finding_id}", {
      ...path, body: { status: to, rationale: rationale || undefined },
    });
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null); setTo(""); setRationale(""); f.reload(); h.reload();
  }

  return (
    <Gate q={f}>
      {(fd) => (
        <Page title={fd.title}>
          <dl className="facts">
            <dt>Severity</dt><dd><Badge value={fd.severity} /> {fd.severity_rationale}</dd>
            <dt>Status</dt><dd><Badge value={fd.status} /></dd>
            <dt>Test case</dt><dd>{fd.test_case_key} {fd.test_case_version}</dd>
            <dt>Confidence</dt><dd>{fd.confidence}</dd>
          </dl>
          <h2>Description</h2><p>{fd.description}</p>
          <h2>Impact</h2><p>{fd.impact}</p>
          <h2>Remediation</h2><p>{fd.remediation_recommendation}</p>
          {(MOVES[fd.status] ?? []).length > 0 && (
            <form className="inline" onSubmit={move}>
              <select aria-label="Move to" value={to} onChange={(e) => setTo(e.target.value as Status)} required>
                <option value="">Move to…</option>
                {(MOVES[fd.status] ?? []).map((s) => <option key={s} value={s}>{s.replaceAll("_", " ")}</option>)}
              </select>
              <input aria-label="Rationale" placeholder={to && NEEDS_RATIONALE.has(to) ? "Rationale (required)" : "Rationale"}
                value={rationale} onChange={(e) => setRationale(e.target.value)} required={!!to && NEEDS_RATIONALE.has(to)} />
              <button type="submit">Update</button>
            </form>
          )}
          {err && <Notice kind="error">{err}</Notice>}
          <h2>Evidence</h2>
          {fd.evidence_ids.length === 0 ? <p className="muted">No evidence linked.</p> : (
            <ul>{fd.evidence_ids.map((e) => <li key={e}><IdLink href={`/evidence/${e}`} id={e} /></li>)}</ul>
          )}
          <h2>History</h2>
          <Gate q={h}>
            {(rows) => (
              <Table rows={rows} empty="No history." columns={[
                { label: "When", render: (r) => when(r.created_at) },
                { label: "From", render: (r) => <Badge value={r.from_status} /> },
                { label: "To", render: (r) => <Badge value={r.to_status} /> },
                { label: "Rationale", render: (r) => r.rationale ?? "" },
              ]} />
            )}
          </Gate>
        </Page>
      )}
    </Gate>
  );
}
