"use client";
import { api } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, IdLink, Page, Table, when } from "../_components/ui";
import { NewAssessment } from "./new-form";

export default function Assessments() {
  const q = useApi(() => api.GET("/v1/assessments", { params: { query: { limit: 100 } } }));
  return (
    <Page title="Assessments">
      <NewAssessment onCreated={q.reload} />
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No assessments." columns={[
            { label: "Name", render: (a) => a.name },
            { label: "Status", render: (a) => <Badge value={a.status} /> },
            { label: "Submitted", render: (a) => when(a.submitted_at) },
            { label: "Finished", render: (a) => when(a.finished_at) },
            { label: "ID", render: (a) => <IdLink href={`/assessments/${a.id}`} id={a.id} /> },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
