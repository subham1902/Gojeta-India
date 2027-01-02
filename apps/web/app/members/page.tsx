"use client";
import { useState, type FormEvent } from "react";
import { api, errorMessage, type Schemas } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, Notice, Page, Table, when } from "../_components/ui";

type Role = Schemas["MembershipCreate"]["role"];
const ROLES: Role[] = ["org_admin", "lead_assessor", "assessor", "approver", "viewer"];

export default function Members() {
  const q = useApi(() => api.GET("/v1/memberships"));
  const g = useApi(() => api.GET("/v1/operator-grants"));
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [err, setErr] = useState<string | null>(null);

  async function invite(e: FormEvent) {
    e.preventDefault();
    const r = await api.POST("/v1/memberships", { body: { email, role, display_name: "" } });
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null); setEmail(""); q.reload();
  }
  async function remove(id: string) {
    const r = await api.POST("/v1/memberships/{membership_id}/remove", { params: { path: { membership_id: id } } });
    setErr(r.error ? errorMessage(r.error) : null); q.reload();
  }
  async function revoke(id: string) {
    const r = await api.POST("/v1/operator-grants/{grant_id}/revoke", { params: { path: { grant_id: id } } });
    setErr(r.error ? errorMessage(r.error) : null); g.reload();
  }

  return (
    <Page title="Members">
      <form className="inline" onSubmit={invite}>
        <input aria-label="Email" type="email" placeholder="person@example.com" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <select aria-label="Role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          {ROLES.map((r) => <option key={r} value={r}>{r.replaceAll("_", " ")}</option>)}
        </select>
        <button type="submit">Add member</button>
      </form>
      {err && <Notice kind="error">{err}</Notice>}
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No members." columns={[
            { label: "Email", render: (m) => m.email },
            { label: "Role", render: (m) => m.role.replaceAll("_", " ") },
            { label: "Status", render: (m) => <Badge value={m.status} /> },
            { label: "Last sign-in", render: (m) => when(m.last_login_at) },
            { label: "", render: (m) => m.status === "active" ? <button onClick={() => remove(m.id)}>Remove</button> : null },
          ]} />
        )}
      </Gate>
      <h2>Gojeta operator access</h2>
      <Gate q={g}>
        {(rows) => (
          <Table rows={rows} empty="No operator grants." columns={[
            { label: "Operator", render: (x) => <code>{x.operator_user_id}</code> },
            { label: "Reason", render: (x) => x.reason },
            { label: "Expires", render: (x) => when(x.expires_at) },
            { label: "State", render: (x) => (x.revoked_at ? "revoked" : "active") },
            { label: "", render: (x) => (!x.revoked_at ? <button onClick={() => revoke(x.id)}>Revoke</button> : null) },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
