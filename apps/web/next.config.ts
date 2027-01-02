import type { NextConfig } from "next";

// The browser only talks to the web origin; /v1/* is proxied to the API so the
// session cookie stays first-party (G-ADR-028 §3, BFF pattern).
const apiUrl = process.env.GOJETA_API_URL ?? "http://localhost:8000";

const config: NextConfig = {
  async rewrites() {
    return [{ source: "/v1/:path*", destination: `${apiUrl}/v1/:path*` }];
  },
};
export default config;
