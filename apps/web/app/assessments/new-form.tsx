"use client";
import { useState, type FormEvent } from "react";
import { api, errorMessage } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Notice } from "../_components/ui";

// Creates a draft assessment from a project, AI system, active authorisation and test profile.
export function NewAssessment({ onCreated }: { onCreated: () => void }) {
  const projects = useApi(() => api.GET("/v1/projects", { params: { query: { limit: 100 } } }));
  const systems = useApi(() => api.GET("/v1/ai-systems", { params: { query: { limit: 100 } } }));
  const auths = useApi(() => api.GET("/v1/authorisations", { params: { query: { limit: 100 } } }));
  const profiles = useApi(() => api.GET("/v1/test-profiles", { params: { query: { limit: 100 } } }));
  const [f, setF] = useState({ name: "", project_id: "", system_id: "", authorisation_id: "", profile: "" });
  const [err, setErr] = useState<string | null>(null);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  async function submit(e: FormEvent) {
    e.preventDefault();
    const [key, version] = f.profile.split("@");
    const r = await api.POST("/v1/assessments", { body: {
      name: f.name, project_id: f.project_id, system_id: f.system_id,
      authorisation_id: f.authorisation_id, test_profile: { key, version },
    } });
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null); setF({ ...f, name: "" }); onCreated();
  }

  return (
    <form className="inline" onSubmit={submit}>
      <input aria-label="Assessment name" placeholder="Assessment name" value={f.name} onChange={set("name")} required />
      <select aria-label="Project" value={f.project_id} onChange={set("project_id")} required>
        <option value="">Project…</option>
        {(projects.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
      </select>
      <select aria-label="AI system" value={f.system_id} onChange={set("system_id")} required>
        <option value="">AI system…</option>
        {(systems.data ?? []).filter((s) => !f.project_id || s.project_id === f.project_id)
          .map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
      </select>
      <select aria-label="Authorisation" value={f.authorisation_id} onChange={set("authorisation_id")} required>
        <option value="">Authorisation…</option>
        {(auths.data ?? []).filter((a) => a.status === "active" && (!f.project_id || a.project_id === f.project_id))
          .map((a) => <option key={a.id} value={a.id}>{a.customer_signatory_name} ({a.environment})</option>)}
      </select>
      <select aria-label="Test profile" value={f.profile} onChange={set("profile")} required>
        <option value="">Test profile…</option>
        {(profiles.data ?? []).map((p) => <option key={p.id} value={`${p.key}@${p.version}`}>{p.title} {p.version}</option>)}
      </select>
      <button type="submit">Create draft</button>
      {err && <Notice kind="error">{err}</Notice>}
    </form>
  );
}
