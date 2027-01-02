"use client";
import { useState } from "react";
import { api, errorMessage } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, Notice, Page, Table, when } from "../_components/ui";

export default function Connectors() {
  const q = useApi(() => api.GET("/v1/connectors", { params: { query: { limit: 100 } } }));
  const [msg, setMsg] = useState<{ kind: "error" | "info"; text: string } | null>(null);
  async function validate(id: string) {
    const r = await api.POST("/v1/connectors/{connector_id}/validate", { params: { path: { connector_id: id } } });
    setMsg(r.error ? { kind: "error", text: errorMessage(r.error) } : { kind: "info", text: "Validation started." });
    q.reload();
  }
  return (
    <Page title="Connectors">
      {msg && <Notice kind={msg.kind}>{msg.text}</Notice>}
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No connectors." columns={[
            { label: "Name", render: (c) => c.name },
            { label: "Type", render: (c) => `${c.connector_type} ${c.connector_version}` },
            { label: "Status", render: (c) => <Badge value={c.status} /> },
            { label: "Credential", render: (c) => (c.credential_configured ? "configured" : "missing") },
            { label: "Last validated", render: (c) => when(c.last_validated_at) },
            { label: "", render: (c) => (c.status === "revoked" ? null : <button onClick={() => validate(c.id)}>Validate</button>) },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
