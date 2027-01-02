import type { NextConfig } from "next";
import path from "node:path";

// The browser only talks to the web origin; /v1/* is proxied to the API so the
// session cookie stays first-party (G-ADR-028 §3, BFF pattern).
// Rewrites are resolved at build time for the standalone server, so the container
// image is built per environment or GOJETA_API_URL is set at build time.
const apiUrl = process.env.GOJETA_API_URL ?? "http://localhost:8000";

const config: NextConfig = {
  output: "standalone",
  outputFileTracingRoot: path.join(__dirname, "../.."),
  poweredByHeader: false,
  async rewrites() {
    return [{ source: "/v1/:path*", destination: `${apiUrl}/v1/:path*` }];
  },
  async headers() {
    return [{
      source: "/:path*",
      headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        { key: "Referrer-Policy", value: "no-referrer" },
        { key: "Content-Security-Policy", value: "frame-ancestors 'none'; base-uri 'self'; form-action 'self'" },
      ],
    }];
  },
};
export default config;
