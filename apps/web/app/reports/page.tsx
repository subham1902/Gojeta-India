"use client";
import { api } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, IdLink, Page, Table, when } from "../_components/ui";

export default function Reports() {
  const q = useApi(() => api.GET("/v1/reports", { params: { query: { limit: 100 } } }));
  return (
    <Page title="Reports">
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No reports." columns={[
            { label: "Version", render: (r) => r.version },
            { label: "Status", render: (r) => <Badge value={r.status} /> },
            { label: "Published", render: (r) => when(r.published_at) },
            { label: "ID", render: (r) => <IdLink href={`/reports/${r.id}`} id={r.id} /> },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
