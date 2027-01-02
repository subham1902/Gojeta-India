"use client";
import { useParams } from "next/navigation";
import { useState } from "react";
import { api, errorMessage, type Schemas } from "../../../lib/api";
import { useApi } from "../../../lib/use-api";
import { Badge, Gate, Notice, Page, when } from "../../_components/ui";

export default function ReportDetail() {
  const { id } = useParams<{ id: string }>();
  const path = { params: { path: { report_id: id } } };
  const q = useApi(() => api.GET("/v1/reports/{report_id}", path), [id]);
  const [check, setCheck] = useState<Schemas["ReportVerification"] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [draft, setDraft] = useState<Record<string, string> | null>(null);

  async function saveNarrative() {
    if (!draft) return;
    const r = await api.PATCH("/v1/reports/{report_id}", { ...path, body: { narrative: draft } });
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null); setDraft(null); q.reload();
  }

  async function run(kind: "publish" | "verify" | "revise") {
    const r = kind === "publish" ? await api.POST("/v1/reports/{report_id}/publish", path)
      : kind === "revise" ? await api.POST("/v1/reports/{report_id}/revise", path)
      : await api.POST("/v1/reports/{report_id}/verify", path);
    if (r.error) return setErr(errorMessage(r.error));
    setErr(null);
    if (kind === "verify") setCheck(r.data.data as Schemas["ReportVerification"]);
    else if (kind === "revise") window.location.href = `/reports/${(r.data.data as Schemas["ReportOut"]).id}`;
    else q.reload();
  }

  return (
    <Gate q={q}>
      {(rep) => (
        <Page title={`Report v${rep.version}`} actions={
          <>
            {rep.status === "draft" && <button onClick={() => run("publish")}>Publish and sign</button>}
            {rep.status === "published" && (
              <>
                <a className="button" href={`/v1/reports/${rep.id}/pdf`}>Download PDF</a>
                <button onClick={() => run("verify")}>Verify signature</button>
                <button onClick={() => run("revise")}>Start revision</button>
              </>
            )}
          </>
        }>
          {err && <Notice kind="error">{err}</Notice>}
          {check && (
            <Notice kind={check.valid ? "info" : "error"}>
              {check.valid ? "Signature, PDF and evidence all check out." : "Verification failed."} Signature {check.signature_valid ? "valid" : "invalid"},
              PDF {check.pdf_match ? "matches" : "differs"}, {check.evidence_checked} evidence items checked,
              {" "}{check.evidence_mismatches.length} mismatched.
            </Notice>
          )}
          <dl className="facts">
            <dt>Status</dt><dd><Badge value={rep.status} /></dd>
            <dt>Published</dt><dd>{when(rep.published_at)}</dd>
            <dt>Signing key</dt><dd>{rep.signing_key_id ?? "—"}</dd>
            <dt>Template</dt><dd>{rep.template_version}</dd>
          </dl>
          {rep.status === "draft" && (
            <>
              <h2>Narrative</h2>
              {(["executive_summary", "notes"] as const).map((k) => (
                <label key={k} className="field">
                  {k === "executive_summary" ? "Executive summary" : "Notes"}
                  <textarea rows={5} value={(draft ?? rep.narrative)[k] ?? ""}
                    onChange={(e) => setDraft({ ...(draft ?? rep.narrative), [k]: e.target.value })} />
                </label>
              ))}
              <button disabled={!draft} onClick={saveNarrative}>Save narrative</button>
            </>
          )}
          <h2>Content</h2>
          <pre>{JSON.stringify(rep.content, null, 2)}</pre>
        </Page>
      )}
    </Gate>
  );
}
