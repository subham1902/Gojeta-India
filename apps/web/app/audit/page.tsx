"use client";
import { api } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, Page, Table, when } from "../_components/ui";

export default function Audit() {
  const q = useApi(() => api.GET("/v1/audit-events", { params: { query: { limit: 100 } } }));
  return (
    <Page title="Audit log">
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No audit events." columns={[
            { label: "When", render: (e) => when(e.occurred_at) },
            { label: "Action", render: (e) => <code>{e.action}</code> },
            { label: "Actor", render: (e) => `${e.actor_type} ${e.actor_id ?? ""}` },
            { label: "Resource", render: (e) => `${e.resource_type} ${e.resource_id ?? ""}` },
            { label: "Outcome", render: (e) => <Badge value={e.outcome} /> },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
