# Subprocessors

**Status:** proposal (M9). It follows the hosting proposal in G-ADR-028 §4, which the owner has not ratified. Nothing here is deployed yet, and no customer data has been processed.

A subprocessor is a third party that stores or processes customer data on Gojeta's behalf.

| Subprocessor | Purpose | Customer data | Location (proposal) | Status |
|---|---|---|---|---|
| Amazon Web Services | Hosting: database, Redis, evidence storage, containers, KMS | Yes: all control-plane data and evidence | India (`ap-south-1` Mumbai, backups `ap-south-2` Hyderabad) | Proposed |
| Vercel | Hosting the workbench web app (G-ADR-025) | Pass-through only: pages and API calls proxied to the API; no storage of customer data intended | To be confirmed: edge locations may be outside India | Proposed; needs a residency check |
| Identity provider (Keycloak self-hosted, or a managed IdP chosen by the owner) | Sign-in for users | User names, emails, sign-in events | Same as hosting if self-hosted | Open (G-ADR-028 §3) |

## Not subprocessors
- **GitHub** (source code, CI): no customer data; CI uses fake targets only.
- **The customer's own model providers.** Targets under test, and the optional attacker model for adaptive tests (G-ADR-029), are chosen and contracted by the customer. Gojeta sends test traffic to them under the customer's authorisation; it does not engage them.
- **Open-source components** (garak prompts, WeasyPrint, PyRIT, promptfoo, OpenTelemetry): run inside Gojeta's systems and receive no data.

Adding a subprocessor needs the owner's approval and notice to customers as their contracts require.
