# Device sensor: design and milestone plan (proposal)

**Status:** proposal for [G-ADR-026](../adr/G-ADR-026.md), written 2 Jan 2027. Not yet accepted. Placement chosen: after M13. Nothing here is to be built until the owner accepts the ADR.

## 1. What the owner asked for
> a security connector able to connect to any device (laptop, phone, PC) … find all the data that is going out from a device to the internet, the possible ways that are open which can lead to that, and permissions allowed to autonomous agents.

That gives three questions, one collector each:

| Question | Collector | Output |
|---|---|---|
| What data leaves the device? | `egress` | Per app, per destination: bytes out and in, protocol, port, first and last seen, destination category |
| What paths are open that could let data leave? | `exposure` | Listening ports, firewall, remote access, proxy/VPN/DNS, sync clients, broad browser extensions, removable media |
| What may autonomous agents do? | `agents` | Agent clients, MCP servers, allowed tools and commands, approval and sandbox modes, OS privileges, API-key presence |

## 2. What it can and cannot tell you
**It can show** which program sent how much data to which host, and when. It can show which doors are open and which AI agents can run shell commands, read files or reach the network without asking.

**It cannot show:**
- **Content.** Almost all traffic is TLS. The sensor sees the destination host (DNS or TLS SNI) and the byte counts, not what was sent, and it will not intercept TLS (G-ADR-026 Alternatives).
- **Every leak.** It cannot guarantee that no data leaks. It misses:
  - kernel-level malware that hides from OS APIs
  - covert channels inside allowed traffic (DNS tunnelling is flagged only heuristically)
  - data leaving through another device, or through a screen or camera
  - traffic while the sensor is stopped or uninstalled (the gap is reported)
- **A personal iPhone.** Apple does not let an App Store app inspect other apps' traffic on an unmanaged iPhone (see §4).

Reports must carry these limits. The claim is "observed egress and exposure", never "no leaks".

## 3. Architecture
```
 device                                   Gojeta control plane
 ┌──────────────────────────────┐          ┌───────────────────────────────┐
 │ gojeta-sensor (service)      │  HTTPS   │ /v1/runner/* (M13 protocol)   │
 │  collectors: egress,         │ ───────► │  enrolment, JWT, heartbeat    │
 │   exposure, agents           │ outbound │  POST snapshot (signed)       │
 │  local store (encrypted,     │   only   │         │                     │
 │   bounded, 7-day ring)       │          │         ▼                     │
 │  privacy filter (floor)      │          │ evidence: device_snapshot     │
 │  uploader (Ed25519 signed)   │          │ gojeta.assurance.device       │
 └──────────────────────────────┘          │  analysers → findings (M7)    │
                                           │ devices ↔ ai_systems (M5)     │
                                           └───────────────────────────────┘
```
- **Identity and transport.** This is M13 as written:
  - a one-time enrolment token (1 h), an Ed25519 keypair generated on the device, and 15-minute JWTs from a signed challenge
  - the control-plane key pinned at enrolment
  - no inbound port

  A device is a runner with `kind='device'`. Its only job types are `device.collect` (collect now) and `device.configure`, and both are signed like every other job.
- **Snapshots.** A snapshot is canonical JSON, signed by the device key, capped (default 2 MiB compressed), and uploaded through a presigned URL or the runner result endpoint. It is stored as evidence with a SHA-256, like every other artefact (G-ADR-008).
- **Analysers** live in `gojeta.assurance.device`. They are pure functions from a snapshot (plus org policy such as approved AI providers) to `detected` findings, and they fit the G-ADR-017 review lifecycle.
- **Registry link.** An agent found on a device (for example "Claude Code with 4 MCP servers") can be linked to an AI system as `agent` and `tool` components, with `execution_location='device'`. That needs a new enum value, added when the D1 plan is written.
- **Tables** (all tenant tables; RLS as ROADMAP §1.4):
  - `devices`: `id (dev_), organisation_id, project_id, runner_id, hostname_hash, display_name, platform ('windows'|'macos'|'linux'|'android'|'ios'), os_version, sensor_version, managed BOOL, consent_record_id, status ('enrolled'|'active'|'stale'|'retired'), last_seen_at, created_at, updated_at`
  - `device_snapshots`: `id (dsn_), organisation_id, device_id, evidence_id, period_start, period_end, collectors TEXT[], created_at`
  - `device_consents`: `id, organisation_id, device_id, consent_text_version, accepted_by, accepted_at`
- **API (sketch):** `POST /v1/devices/enrolment-tokens`, `GET /v1/devices`, `GET /v1/devices/{id}`, `GET /v1/devices/{id}/snapshots`, `POST /v1/devices/{id}/collect`, `DELETE /v1/devices/{id}` (retire: revokes the runner identity).

## 4. Platform feasibility (checked 2 Jan 2027; recheck when each milestone's plan is written)

| Platform | Egress per app | Exposure | Agent permissions | What it needs | Verdict |
|---|---|---|---|---|---|
| **Windows 10/11** | Yes. ETW kernel network provider (per-PID TCP/UDP send and receive with sizes) plus the DNS client ETW for host names; fallback: poll the TCP tables | Yes. Firewall COM API, listening ports with owner PID, services (RDP, SMB, WinRM), proxy and VPN settings | Yes. Config files of MCP clients; `odr.exe` / on-device agent registry (prerelease in Microsoft docs) | Admin install as a Windows service; an Authenticode code-signing certificate; no driver | **Best first target** |
| **macOS** | Yes. Network Extension content filter (`NEFilterDataProvider`, a system extension) gives the source app per flow | Yes. `socketfilterfw`, listening sockets, sharing services, profiles | Yes. Config files; TCC grants (Accessibility, Screen Recording, Full Disk Access) need Full Disk Access to read | Developer ID and notarisation; user approval of the system extension (or MDM); the Endpoint Security entitlement only if process-exec events are wanted (Apple approval) | Good, but with a signing and approval lead time |
| **Linux** | Yes. eBPF (`tcp_sendmsg` and friends) with a fallback to `/proc/net` plus `ss` polling | Yes. nftables/iptables, `ss -lntup`, sshd config | Yes. Config files | root (or CAP_BPF plus CAP_NET_ADMIN); kernel ≥ 5.8 for the eBPF path | Good |
| **Android** | Partly. A local `VpnService` sees every flow; app attribution through `getConnectionOwnerUid` (API 29+); per-app byte totals through `NetworkStatsManager` (usage-access grant) | Limited: no root, so no firewall or port view beyond the app's own | Limited. Listing all apps and their permissions needs `QUERY_ALL_PACKAGES`, which Google Play allows only for listed uses (antivirus is listed) | Only one VPN can be active at a time; enterprise distribution (Managed Google Play / MDM) is the clean route | Possible, with a narrower view |
| **iPhone/iPad** | Not on a personal device. Content filters run only on **supervised** devices with an MDM profile, and per-app filtering needs an MDM-installed app (Apple DTS, TN3134) | No | No (apps cannot see other apps) | Supervision plus MDM; or integrate the customer's MDM instead | **Managed devices only**; otherwise report "not observable" |

Sources:
- Apple: [TN3134 Network Extension provider deployment](https://developer.apple.com/forums/thread/717736), [content filters on unsupervised iOS (DTS)](https://developer.apple.com/forums/thread/775112), [Endpoint Security entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client.md)
- Android: [NetworkStatsManager](https://developer.android.com/reference/android/app/usage/NetworkStatsManager), [Play policy on QUERY_ALL_PACKAGES](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en)
- Windows: [MCP on Windows overview (prerelease)](https://learn.microsoft.com/en-us/windows/ai/mcp/overview)
- ETW provider names, eBPF hook points and each MCP client's config path are from general knowledge. Each milestone plan must confirm them against current documentation before coding (AGENTS.md "no fabrication").

## 5. Collector detail (Windows v1; other platforms mirror it)
**Egress**
- The sources are ETW `Microsoft-Windows-Kernel-Network` (send and receive with PID and size) and `Microsoft-Windows-DNS-Client` (query to answer IPs). Each PID is resolved to an image path, a signer and a product name.
- Flows are aggregated per hour by key `(app signer + image hash, destination host or IP, port, protocol)`, giving `bytes_out, bytes_in, connections, first_seen, last_seen`.
- Each destination is categorised from a versioned, signed list shipped with the sensor:
  - `ai_provider` (for example the OpenAI, Anthropic and Google AI API hosts)
  - `cloud_storage`, `paste_or_share`, `messaging`, `telemetry`, `cdn`, `unknown`
- Heuristics flag an unusual bytes-out/bytes-in ratio per app, and long or high-entropy DNS labels (a possible tunnel).

**Exposure**
- listening TCP/UDP sockets with the owning process, and whether the bind is to `0.0.0.0`/`::` or to loopback
- firewall: profile state, default inbound action, and inbound allow rules that are enabled and broad
- RDP, SMB shares, WinRM and OpenSSH server: enabled or not
- proxy (WinHTTP, per user), VPN adapters, and DNS servers (including DoH settings)
- cloud-sync clients installed and running (OneDrive, Dropbox, Google Drive and others)
- browser extensions in Chrome, Edge and Firefox profiles with `<all_urls>` or similar broad host access
- removable-storage policy (write allowed or not) and Bluetooth file transfer

**Agents**
- MCP and agent client configs, read-only and parsed with strict size limits:
  - Claude Desktop, Claude Code (user, project and managed settings: permission allow and deny lists, MCP servers)
  - Cursor, VS Code (`mcp.json` and settings), Windsurf
  - Codex CLI (approval policy, sandbox mode), Gemini CLI
  - the Windows on-device agent registry via `odr.exe`, where present
- For each server: transport (stdio or HTTP), command and arguments (with paths under the user's home redacted), env var **names** only, remote URL host, and whether tools are auto-approved.
- Risk flags:
  - shell or exec tools without approval
  - filesystem tools rooted at `/` or the home folder
  - network-fetch tools without an allow list
  - `--dangerously-skip-permissions`-style modes
  - agents running as a scheduled task or service
- Secrets: API keys in env files or config are reported as `(file, key name, fingerprint)`. The value never leaves the device.

## 6. Privacy and legal guardrails
- The floor is enforced in the sensor and cannot be overridden from the server: no payloads, no full URLs, no file contents, no screen or keyboard capture.
- **Consent.** Enrolment records which consent text version the device user accepted. On a personal device the user can pause the sensor or uninstall it; the pause is reported as a coverage gap, not hidden.
- **Lawful basis.** Employee device monitoring in India needs a lawful basis and notice under the DPDP Act 2023 and Rules. The exact obligations must be verified against the source text (ROADMAP §1.1) before any client deployment. This is added to G-ADR-019 as an open decision.
- **Residency.** Device snapshots are customer data, so the M9 hosting and residency decision applies; no real device data before M9.

## 7. Proposed milestones

| # | Milestone | Depends on | Exit |
|---|---|---|---|
| D1 | Sensor core and **Windows** sensor: enrolment over the M13 protocol, the three collectors, privacy floor, local preview, signed snapshot upload, `devices` tables and API, analysers for the first 10 `device.*` checks | M13 identity and enrolment; M7 evidence and findings | On a Windows 11 VM in CI (GitHub `windows-latest`), against a local fake control plane: the sensor enrols, a scripted test app's egress to a fake AI-provider host is attributed to that app with a byte count within ±5 %, an MCP config with an unrestricted shell tool produces `device.agent.mcp_unrestricted_shell`, and no planted secret appears in any snapshot |
| D2 | **macOS and Linux** sensors | D1; Apple Developer ID; decision on the Endpoint Security entitlement | The same exit tests on macOS and Linux runners (the macOS Network Extension path is tested on a notarised build, manually, until CI can approve system extensions) |
| D3 | **Android** sensor (VpnService, enterprise distribution) | D1 | Per-app flows on an emulator attributed to the right UID; coexistence with a second VPN is documented |
| D4 | **iOS** on supervised devices, or an MDM/EDR integration connector (`device.edr`) instead | D1; a customer with MDM | Decided when reached: build the iOS filter only if a customer has supervised devices; otherwise ingest from their MDM/EDR |

**Placement: after M13, chosen by the owner on 2 Jan 2027 (option 1 below).** The options considered were:
1. **After M13** (v0.2, alongside M14/M15). D1 reuses M13's enrolment code and v0.1 is not delayed. *Recommended.*
2. **A local-only Windows prototype now**, in `sensors/desktop/`, that prints a JSON report and does not talk to the platform. It gives an early demo, is then wired in at D1, and touches no milestone. Cost: roughly the collector half of D1 is done early and the transport half waits.
3. **Pull D1 into v0.1** (after M7). This is the fastest full integration, but it delays M8–M12 and the first paid engagement, and it needs M13's identity work pulled forward too.

## 8. Open questions for the owner
- Rust or Go for the desktop sensor (Rust recommended, G-ADR-026 §6).
- Who signs and distributes the sensor: an Authenticode certificate (organisation validation needed) and an Apple Developer account. Both are paid, outward-facing steps for the owner.
- Whether the first customers' devices are company-managed (this decides whether iOS is worth anything, and how install and consent work).
