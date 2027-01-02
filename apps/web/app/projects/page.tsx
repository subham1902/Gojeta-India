"use client";
import { useState, type FormEvent } from "react";
import { api, errorMessage, type Schemas } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, Notice, Page, Table } from "../_components/ui";

const TYPES: Schemas["ProjectCreate"]["engagement_type"][] = [
  "risk_snapshot", "red_team", "certin_readiness", "continuous", "value_audit",
];

export default function Projects() {
  const q = useApi(() => api.GET("/v1/projects", { params: { query: { limit: 100 } } }));
  const [name, setName] = useState("");
  const [type, setType] = useState(TYPES[0]);
  const [err, setErr] = useState<string | null>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    const r = await api.POST("/v1/projects", { body: { name, engagement_type: type } });
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null); setName(""); q.reload();
  }

  return (
    <Page title="Projects">
      <form className="inline" onSubmit={create}>
        <input aria-label="Project name" placeholder="New project name" value={name} onChange={(e) => setName(e.target.value)} required />
        <select aria-label="Engagement type" value={type} onChange={(e) => setType(e.target.value as typeof type)}>
          {TYPES.map((t) => <option key={t} value={t}>{t.replaceAll("_", " ")}</option>)}
        </select>
        <button type="submit">Create project</button>
      </form>
      {err && <Notice kind="error">{err}</Notice>}
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No projects yet." columns={[
            { label: "Name", render: (p) => p.name },
            { label: "Type", render: (p) => p.engagement_type.replaceAll("_", " ") },
            { label: "Status", render: (p) => <Badge value={p.status} /> },
            { label: "ID", render: (p) => <code>{p.id}</code> },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
