"use client";
import { api } from "../../lib/api";
import { useApi } from "../../lib/use-api";
import { Badge, Gate, IdLink, Page, Table, when } from "../_components/ui";

export default function Authorisations() {
  const q = useApi(() => api.GET("/v1/authorisations", { params: { query: { limit: 100 } } }));
  return (
    <Page title="Authorisations">
      <p className="muted">Signed permission to test. Create and sign them through the API; the signed PDF is attached once.</p>
      <Gate q={q}>
        {(rows) => (
          <Table rows={rows} empty="No authorisations." columns={[
            { label: "Signatory", render: (a) => `${a.customer_signatory_name} (${a.customer_signatory_title})` },
            { label: "Environment", render: (a) => a.environment },
            { label: "Valid", render: (a) => `${when(a.valid_from)} to ${when(a.valid_until)}` },
            { label: "Status", render: (a) => <Badge value={a.status} /> },
            { label: "Signed PDF", render: (a) => a.document_evidence_id
              ? <IdLink href={`/evidence/${a.document_evidence_id}`} id={a.document_evidence_id} /> : "not attached" },
          ]} />
        )}
      </Gate>
    </Page>
  );
}
