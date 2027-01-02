"use client";
import { api } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, Page, Table } from "../_components/ui";

export default function AiSystems() {
  const q = useApi(() => api.GET("/v1/ai-systems", { params: { query: { limit: 100 } } }));
  return (
    <Page title="AI systems">
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No AI systems registered." columns={[
            { label: "Name", render: (s) => s.name },
            { label: "Environment", render: (s) => s.environment },
            { label: "Config version", render: (s) => s.current_config_version },
            { label: "Status", render: (s) => <Badge value={s.status} /> },
            { label: "ID", render: (s) => <code>{s.id}</code> },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
