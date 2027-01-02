"use client";
import Link from "next/link";
import { api } from "../lib/api";
import { useApi } from "../lib/use-api";
import { Badge, Gate, Page } from "./_components/ui";

export default function Overview() {
  const org = useApi(() => api.GET("/v1/organisations/current"));
  const asm = useApi(() => api.GET("/v1/assessments", { params: { query: { limit: 100 } } }));
  const fnd = useApi(() => api.GET("/v1/findings", { params: { query: { limit: 100 } } }));
  return (
    <Page title="Overview">
      <Gate q={org}>
        {(o) => (
          <p>
            <strong>{o.name}</strong> <Badge value={o.kind} />
          </p>
        )}
      </Gate>
      <div className="cards">
        <Gate q={asm}>
          {(rows) => (
            <Link className="card" href="/assessments">
              <span className="big">{rows.filter((a) => !["completed", "cancelled", "failed"].includes(a.status)).length}</span>
              assessments in progress
            </Link>
          )}
        </Gate>
        <Gate q={fnd}>
          {(rows) => (
            <Link className="card" href="/findings">
              <span className="big">{rows.filter((f) => f.status === "detected" || f.status === "triaged").length}</span>
              findings waiting for triage
            </Link>
          )}
        </Gate>
      </div>
    </Page>
  );
}
