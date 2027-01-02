"use client";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { api, type Schemas } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, IdLink, Page, Table } from "../_components/ui";

const STATUSES: Schemas["FindingStatus"][] = [
  "detected", "triaged", "confirmed", "false_positive", "accepted_risk", "remediation_in_progress", "remediated", "verified",
];

function FindingsList() {
  const assessment = useSearchParams().get("assessment_id") ?? undefined;
  const [status, setStatus] = useState<Schemas["FindingStatus"] | "">("");
  const q = useApi(() => api.GET("/v1/findings", {
    params: { query: { limit: 200, assessment_id: assessment, status: status || undefined } },
  }), [assessment, status]);
  return (
    <Page title="Findings" actions={
      <select aria-label="Status filter" value={status} onChange={(e) => setStatus(e.target.value as typeof status)}>
        <option value="">All statuses</option>
        {STATUSES.map((s) => <option key={s} value={s}>{s.replaceAll("_", " ")}</option>)}
      </select>
    }>
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No findings match." columns={[
            { label: "Title", render: (f) => f.title },
            { label: "Severity", render: (f) => <Badge value={f.severity} /> },
            { label: "Status", render: (f) => <Badge value={f.status} /> },
            { label: "Failure rate", render: (f) => (f.failure_rate == null ? "—" : `${Math.round(Number(f.failure_rate) * 100)}%`) },
            { label: "ID", render: (f) => <IdLink href={`/findings/${f.id}`} id={f.id} /> },
          ]} />
        )}
      </Gate>
    </Page>
  );
}

export default function Findings() {
  return <Suspense><FindingsList /></Suspense>;
}
