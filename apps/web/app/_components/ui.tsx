"use client";
import Link from "next/link";
import type { ReactNode } from "react";
import { LOGIN_PATH } from "../../lib/api";
import type { Loaded } from "../../lib/use-api";

export function Page({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <header className="page-head">
        <h1>{title}</h1>
        <div>{actions}</div>
      </header>
      {children}
    </section>
  );
}

export function Badge({ value }: { value: string | null | undefined }) {
  const v = value ?? "none";
  return <span className={`badge badge-${v.replace(/[^a-z_]/g, "")}`}>{v.replaceAll("_", " ")}</span>;
}

export function Notice({ kind, children }: { kind: "error" | "info"; children: ReactNode }) {
  return <p role={kind === "error" ? "alert" : "status"} className={`notice notice-${kind}`}>{children}</p>;
}

// Shows loading, sign-in and error states for a request; renders children only with data.
export function Gate<T>({ q, children }: { q: Loaded<T>; children: (data: T) => ReactNode }) {
  if (q.loading && q.data === undefined) return <p className="muted">Loading…</p>;
  if (q.status === 401) {
    const back = typeof window === "undefined" ? "/" : window.location.pathname;
    return (
      <Notice kind="info">
        You are signed out. <a href={`${LOGIN_PATH}?return_to=${encodeURIComponent(back)}`}>Sign in</a>
      </Notice>
    );
  }
  if (q.status === 403) return <Notice kind="error">Your role does not allow this view.</Notice>;
  if (q.error) return <Notice kind="error">{q.error}</Notice>;
  if (q.data === undefined) return null;
  return <>{children(q.data)}</>;
}

export type Column<T> = { label: string; render: (row: T) => ReactNode };

export function Table<T extends { id: string }>({ rows, columns, empty }: {
  rows: T[]; columns: Column<T>[]; empty: string;
}) {
  if (rows.length === 0) return <p className="muted">{empty}</p>;
  return (
    <table>
      <thead><tr>{columns.map((c) => <th key={c.label}>{c.label}</th>)}</tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>{columns.map((c) => <td key={c.label}>{c.render(r)}</td>)}</tr>
        ))}
      </tbody>
    </table>
  );
}

export function IdLink({ href, id }: { href: string; id: string }) {
  return <Link href={href}><code>{id}</code></Link>;
}

export function when(ts: string | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts).toLocaleString();
}
