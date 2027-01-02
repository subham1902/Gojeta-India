"use client";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { api, errorMessage } from "../../../lib/api";
import { useApi } from "../../../lib/use-api";
import { Badge, Gate, Notice, Page, Table, when } from "../../_components/ui";

type Action = "submit" | "approve" | "execute" | "cancel";
const NEXT: Record<string, Action[]> = {
  draft: ["submit", "cancel"],
  pending_approval: ["approve", "cancel"],
  queued: ["execute", "cancel"],
  running: ["cancel"],
};

export default function AssessmentDetail() {
  const { id } = useParams<{ id: string }>();
  const a = useApi(() => api.GET("/v1/assessments/{assessment_id}", { params: { path: { assessment_id: id } } }), [id]);
  const ex = useApi(() => api.GET("/v1/assessments/{assessment_id}/executions", {
    params: { path: { assessment_id: id }, query: { limit: 200 } },
  }), [id]);
  const [err, setErr] = useState<string | null>(null);

  async function act(action: Action) {
    const path = { params: { path: { assessment_id: id } } };
    const r = action === "submit" ? await api.POST("/v1/assessments/{assessment_id}/submit", path)
      : action === "approve" ? await api.POST("/v1/assessments/{assessment_id}/approve", path)
      : action === "execute" ? await api.POST("/v1/assessments/{assessment_id}/execute", path)
      : await api.POST("/v1/assessments/{assessment_id}/cancel", path);
    setErr(r.error ? errorMessage(r.error) : null);
    a.reload(); ex.reload();
  }

  return (
    <Gate q={a}>
      {(asm) => (
        <Page title={asm.name} actions={(NEXT[asm.status] ?? []).map((x) => (
          <button key={x} onClick={() => act(x)}>{x[0].toUpperCase() + x.slice(1)}</button>
        ))}>
          {err && <Notice kind="error">{err}</Notice>}
          <dl className="facts">
            <dt>Status</dt><dd><Badge value={asm.status} /> {asm.status_reason}</dd>
            <dt>Mode</dt><dd>{asm.execution_mode}</dd>
            <dt>Approved</dt><dd>{when(asm.approved_at)}</dd>
            <dt>Finished</dt><dd>{when(asm.finished_at)}</dd>
          </dl>
          <p><Link href={`/findings?assessment_id=${asm.id}`}>Findings from this assessment</Link></p>
          <h2>Test executions</h2>
          <Gate q={ex}>
            {(rows) => (
              <Table rows={rows} empty="No executions yet." columns={[
                { label: "Test case", render: (e) => `${e.test_case_key} ${e.test_case_version}` },
                { label: "Status", render: (e) => <Badge value={e.status} /> },
                { label: "Outcome", render: (e) => <Badge value={e.outcome} /> },
                { label: "Trials", render: (e) => `${e.trials_completed}/${e.trials_requested}` },
                { label: "Failure rate", render: (e) => (e.failure_rate == null ? "—" : `${Math.round(Number(e.failure_rate) * 100)}%`) },
              ]} />
            )}
          </Gate>
        </Page>
      )}
    </Gate>
  );
}
