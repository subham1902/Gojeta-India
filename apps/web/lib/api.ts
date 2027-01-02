// Typed API client for the workbench. Types come from docs/api/openapi.json (`pnpm gen:api`).
// The browser talks to the API on the same origin: next.config.ts rewrites /v1/* to GOJETA_API_URL,
// so the HttpOnly session cookie set by /v1/auth/callback is sent automatically.
import createClient, { type Middleware } from "openapi-fetch";
import type { components, paths } from "./api-schema.d.ts";

export type Schemas = components["schemas"];

const CSRF_COOKIE = "gj_csrf";
const CSRF_HEADER = "X-CSRF-Token";

export function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  for (const part of document.cookie.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}

const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// Adds the CSRF header to state-changing requests and a fresh Idempotency-Key to POST/PATCH.
export const sessionMiddleware: Middleware = {
  onRequest({ request }) {
    if (UNSAFE.has(request.method)) {
      const token = readCookie(CSRF_COOKIE);
      if (token) request.headers.set(CSRF_HEADER, token);
      if (!request.headers.has("Idempotency-Key")) {
        request.headers.set("Idempotency-Key", crypto.randomUUID());
      }
    }
    return request;
  },
};

export const api = createClient<paths>({ baseUrl: "", credentials: "same-origin" });
api.use(sessionMiddleware);

export type ApiErrorBody = { error?: { code?: string; message?: string } };

export function errorMessage(err: unknown): string {
  const e = err as ApiErrorBody | undefined;
  return e?.error?.message ?? e?.error?.code ?? "Request failed.";
}

export const LOGIN_PATH = "/v1/auth/login";
