// Run: pnpm test (node --test with type stripping). Checks the request middleware the workbench relies on.
import assert from "node:assert/strict";
import { test } from "node:test";
import { errorMessage, sessionMiddleware } from "./api.ts";

function withCookie(cookie: string) {
  (globalThis as { document?: { cookie: string } }).document = { cookie };
}

async function run(method: string, headers: Record<string, string> = {}) {
  const request = new Request("http://web.test/v1/findings", { method, headers });
  const onRequest = sessionMiddleware.onRequest!;
  const out = await onRequest({ request } as Parameters<typeof onRequest>[0]);
  return out as Request;
}

test("unsafe requests carry the CSRF token and an idempotency key", async () => {
  withCookie("other=1; gj_csrf=tok%2Fabc");
  const r = await run("PATCH");
  assert.equal(r.headers.get("X-CSRF-Token"), "tok/abc");
  assert.match(r.headers.get("Idempotency-Key") ?? "", /^[0-9a-f-]{36}$/);
});

test("GET requests carry neither", async () => {
  withCookie("gj_csrf=tok");
  const r = await run("GET");
  assert.equal(r.headers.get("X-CSRF-Token"), null);
  assert.equal(r.headers.get("Idempotency-Key"), null);
});

test("an explicit idempotency key is kept", async () => {
  withCookie("");
  const r = await run("POST", { "Idempotency-Key": "fixed" });
  assert.equal(r.headers.get("Idempotency-Key"), "fixed");
  assert.equal(r.headers.get("X-CSRF-Token"), null);
});

test("error text comes from the API error envelope", () => {
  assert.equal(errorMessage({ error: { code: "CONFLICT", message: "Already approved." } }), "Already approved.");
  assert.equal(errorMessage(undefined), "Request failed.");
});
