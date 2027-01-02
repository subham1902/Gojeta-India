# G-ADR-026: Device sensor for outbound data, exposure paths and agent permissions

**Status:** Proposed, 2 Jan 2027. **Placement chosen by the owner on 2 Jan 2027: after M13** (the customer-side runner). Acceptance of the design and the Rust-or-Go choice are still open; nothing here may be built before acceptance, and in any case not before M13 is done. Design detail: [`../architecture/device-sensor.md`](../architecture/device-sensor.md).

## Context
On 2 Jan 2027 the owner asked for a connector that can connect to any device (laptop, phone, PC) and find:
1. all the data going out from the device to the internet
2. the open paths that could lead to data leaving
3. the permissions given to autonomous agents on the device

Every connector so far reaches an AI system over its API from Gojeta's side (G-ADR-002). A device cannot be observed that way: something has to run on it. That touches several frozen or accepted decisions:
- **G-ADR-006** (unified initial target: LLM, RAG and agent systems). Devices are a new kind of target. On-device AI agents (MCP clients, coding agents, OS agent features) are the link back to the current scope.
- **G-ADR-021** (v0.1 scope cut). Adding devices to v0.1 would delay the first paid engagement.
- **G-ADR-003 / M13** (customer-side runner). The runner already specifies an outbound-only, Ed25519-identified, signed-job channel from a customer environment. A device sensor needs the same channel.
- **G-ADR-010** (human-authorised intrusive testing). Watching a person's device is monitoring, not testing, but it needs at least the same written authorisation, plus the device user's consent.
- **Baseline §12 tech stack** (Python). A Python runtime is a poor fit for a low-footprint, signed endpoint program.

## Decision (proposed)
1. **A passive, read-only device sensor.** A small signed program, the Gojeta Sensor, is installed on each device with the device owner's consent. It observes and reports. It never blocks traffic, never changes settings, never decrypts TLS, and never reads message, file or page contents. In v1 it uses no kernel driver.
2. **Three collectors**, one per question the owner asked:
   - **Egress:** per-app, per-destination flow metadata (app identity and signer, destination domain and IP, port, protocol, bytes out and in, first and last seen), aggregated per hour.
   - **Exposure:** the configured paths that let data leave: listening ports and their owning programs, firewall state and inbound allow rules, remote-access services, proxy, VPN and DNS settings, cloud-sync clients, browser extensions with broad site access, and removable-media policy.
   - **Agent permissions:** the AI agents configured on the device and what they may do. That covers MCP servers registered with known clients (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Codex CLI, Gemini CLI, and the Windows on-device agent registry), their commands, the auto-approve and allow lists, sandbox and approval modes, and the OS privileges granted to agent apps. API keys are reported by presence and location only, never by value.
3. **Transport reuses the M13 runner protocol.** It uses one-time enrolment tokens, an Ed25519 device keypair generated on the device, short-lived JWTs, outbound HTTPS only, signed uploads and no inbound ports. A device is a runner with `kind='device'` that uploads snapshots instead of executing test jobs. The control plane never sends the sensor a command beyond "collect now" and configuration updates (collector on or off, upload interval).
4. **Data model.** A new tenant table `devices` (prefix `dev`) is added, and snapshots are stored as evidence (`evidence.kind='device_snapshot'`). Analysers in `gojeta.assurance.device` turn snapshots into ordinary `detected` findings, with test-case keys `device.*` (for example `device.egress.unapproved_ai_provider`, `device.agent.mcp_unrestricted_shell`, `device.exposure.inbound_remote_access`). Agents discovered on a device can be linked to an AI system in the M5 registry as `agent` and `tool` components.
5. **Platform order: Windows first**, then macOS and Linux, then Android, then iOS only on company-managed (supervised) devices. The reasons are in the design doc: Windows offers per-process network attribution from user mode (ETW) without a driver or vendor entitlement, while Apple platforms need entitlements, MDM or both.
6. **Sensor language: Rust** for Windows, macOS and Linux, in a new top-level `sensors/desktop/` workspace with its own CI job. Android uses Kotlin and iOS uses Swift, when reached. This is a deviation from baseline §12 for the sensor binary only; the control-plane side stays Python.
7. **Privacy floor**, enforced on the device and not overridable by the org policy:
   - metadata only: no payloads, no screenshots, no keystrokes, no file contents, no browsing URLs beyond the host
   - user names in paths replaced by `<user>`
   - secrets detected by the `redact` detectors are dropped, with only their fingerprint kept
   - a local "what will be sent" preview command
   - a visible indicator (tray icon on desktops)
   - uninstallable by the device user unless the device is company-managed
8. **Honest claims.** Reports must say that the sensor shows where data goes and how much, not what it contains, and that it cannot detect every leak (see "Limits" in the design doc). No report may claim that a device "does not leak data".

## Alternatives
- **Agentless network view** (a gateway, firewall or DNS logs). No install is needed, but it cannot attribute traffic to an app, sees nothing about local agent permissions, and misses devices off the corporate network. Kept as a possible later input (ingest firewall or DNS logs like traces), not instead of the sensor.
- **Integrate with an existing EDR or MDM** (Microsoft Defender for Endpoint, Intune, Jamf and others). These are rich and already deployed at many customers, but each needs its own licence and API, and none reports AI-agent permissions. Recommended as a later connector family (`device.edr`) once demand is known. It also remains the only realistic route on iPhones.
- **A Python sensor** (PyInstaller or similar). It shares code with the platform, but the binary is large, hard to sign and harden, and gives weak access to ETW, Network Extension and eBPF. Rejected for the desktop sensor.
- **Go instead of Rust.** It is a reasonable choice with faster builds and an easier hiring pool. Rust is preferred for memory safety without a GC, and for the mature Windows API and ETW bindings. The owner may choose Go; the protocol does not depend on it.
- **Content inspection (TLS interception)** to show what data leaves. Rejected: it breaks certificate pinning, creates a huge privacy and legal surface, and its own root CA becomes a target.

## Impact
- **Scope:** if accepted, devices become a post-v0.1 product line. G-ADR-006 and G-ADR-021 stay as they are for v0.1.
- **Roadmap:** new milestones D1–D4 (in the design doc), placed after M13 (owner's choice, 2 Jan 2027), because D1 reuses M13's enrolment and identity code. They go on the milestone table once this ADR is accepted.
- **Enumerations (ROADMAP §1.8) gain:** connector family `device`, evidence kind `device_snapshot`, prefix `dev` (and `dsn` for snapshots).
- **Scopes gain:** `devices:read|write`, plus `devices:enrol`, held by org admins only.
- **Open decisions added to G-ADR-019:** sensor code signing and update channel (Authenticode certificate, Apple Developer ID and Endpoint Security entitlement request), and the device-monitoring consent text and lawful basis (DPDP Act 2023 and Rules to be checked against the source before any client use).
- **No migration of existing code.**
