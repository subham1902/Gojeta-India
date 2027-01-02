"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type ReactNode } from "react";
import { api, errorMessage, LOGIN_PATH } from "../../lib/api";
import { useApi } from "../../lib/use-api";

const NAV: [string, string][] = [
  ["/", "Overview"],
  ["/projects", "Projects"],
  ["/ai-systems", "AI systems"],
  ["/connectors", "Connectors"],
  ["/authorisations", "Authorisations"],
  ["/assessments", "Assessments"],
  ["/findings", "Findings"],
  ["/reports", "Reports"],
  ["/audit", "Audit log"],
  ["/members", "Members"],
];

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const me = useApi(() => api.GET("/v1/auth/me"));
  const [msg, setMsg] = useState<string | null>(null);

  async function switchOrg(id: string) {
    const r = await api.POST("/v1/auth/switch-org", { body: { organisation_id: id } });
    if (r.error) setMsg(errorMessage(r.error));
    else window.location.reload();
  }
  async function logout() {
    await api.POST("/v1/auth/logout");
    window.location.href = "/";
  }

  return (
    <div className="shell">
      <aside>
        <div className="brand">Gojeta</div>
        <nav>
          {NAV.map(([href, label]) => (
            <Link key={href} href={href} className={path === href || (href !== "/" && path.startsWith(href)) ? "active" : ""}>
              {label}
            </Link>
          ))}
        </nav>
      </aside>
      <div className="main">
        <div className="topbar">
          {me.data ? (
            <>
              <label>
                Organisation{" "}
                <select
                  aria-label="Organisation"
                  value={me.data.active_organisation_id}
                  onChange={(e) => switchOrg(e.target.value)}
                >
                  {me.data.organisations.map((o) => (
                    <option key={o.organisation_id} value={o.organisation_id}>
                      {o.name} ({o.via === "operator_grant" ? "operator grant" : o.role})
                    </option>
                  ))}
                </select>
              </label>
              {!me.data.mfa && <span className="badge badge-warn">no MFA</span>}
              <button onClick={logout}>Sign out</button>
            </>
          ) : me.loading ? null : (
            <a className="button" href={`${LOGIN_PATH}?return_to=${encodeURIComponent(path)}`}>Sign in</a>
          )}
          {msg && <span className="notice-error">{msg}</span>}
        </div>
        <main>{children}</main>
      </div>
    </div>
  );
}
