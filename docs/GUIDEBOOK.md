# OctaGuard v2.0.0 Operator Guidebook & Training Manual

> For the **interactive graphical version** (with live Floating Dock hover simulator, architecture diagrams, and Print-to-PDF support), open **[`docs/OCTAGUARD_GUIDEBOOK.html`](./OCTAGUARD_GUIDEBOOK.html)** in your browser or VSCode Live Preview.

---

## 1. Roles, Demo Accounts & Granular RBAC Matrix

OctaGuard enforces **server-authoritative Role-Based Access Control (RBAC)** across all 5 roles via `src/lib/rbac.ts` and backend `requirePermission(...)` guards. Manage team members, issue invite links, and adjust roles in **Reports Studio → Team & RBAC**.

| Capability | Super Admin (`admin@octesy.com` / `OctaGuard@2026`) | IT Admin (`it@dhakafintech.com` / `ClientPass@123`) | SOC Analyst (`analyst@octesy.com` / `Analyst@2026`) | Read-Only Auditor (`auditor@dhakafintech.com` / `Auditor@2026`) | Home / Pro (`home@octaguard.io` / `HomeSafe@123`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Organization Scope | All Orgs | Own Org | Own Org | Own Org | Personal |
| View 14 Modules & Telemetry | Yes | Yes | Yes | Yes | Yes |
| Export Excel / PDF / PPTX Reports | Yes | Yes | Yes | Yes | Yes |
| Approve / Eject USB Devices | Yes | Yes | Yes | Blocked (403) | Blocked (403) |
| Isolate Hosts & Kill Processes | Yes | Yes | Yes | Blocked (403) | Blocked (403) |
| Manage Static Endpoints / Bulk Import | Yes | Yes | Blocked (403) | Blocked (403) | Blocked (403) |
| Send Live Warning Broadcasts | Yes | Yes | Yes | Blocked (403) | Blocked (403) |
| Manage Web Rules & Policies | Yes | Yes | Blocked (403) | Blocked (403) | Blocked (403) |
| Invite Users & Change Roles | Yes | Yes | Blocked (403) | Blocked (403) | Blocked (403) |
| Schedules, Webhooks, SIEM & STIX | Yes | Yes | Read Only | Read Only | Blocked (403) |
| Verify SHA-256 Audit Chain | Yes | Yes | Yes | Yes | View Own |

### User Invite Workflow
1. Navigate to **Reports Studio → Team & RBAC**.
2. Enter the operator's **Name**, **Email**, **Role** (`Admin`, `SOC Analyst`, or `Read-Only Auditor`), and **Organization**.
3. Click **Send Invite** — OctaGuard generates a tracked invite link with a SHA-256 hashed token and logs the action in the immutable audit ledger.
4. Change or revoke an existing user's role at any time from the Active Operators table.

---

## 2. Floating Dock Navigation & Shortcuts

- **`Ctrl+G` / `⌘G`** — Opens the **14-Module Command Matrix** (Observe, Protect, Respond, Govern).
- **`Ctrl+S` / `⌘S`** — Opens **Global Search** across modules, endpoints, IPs, MAC IDs, CVEs, network nodes, USB events, and quick actions.
- **Top-Left Critical SOC Badge** — Live pulsating counter aggregating pending USB holds, open critical CVEs, rogue LAN devices, and critical warnings. Click it to jump straight into the Alert Center.
- **Top-Right Version Pill (`v2.0.0`)** — Opens the **About OctaGuard** modal showing the live version sourced directly from `package.json`.

| Dock Icon | Sub-Menus & Quick Actions |
| :--- | :--- |
| **OctaGuard Emblem** | All 14 Modules, Quick Jumps |
| **Dashboard** | Overview, Analytics & SLA, MITRE ATT&CK Matrix, File Integrity Monitoring |
| **Network Map** | Network Map & Scanner, CIS Configuration Assessment |
| **Endpoints & CVEs** | Endpoints & CVEs, Bulk Import, Malware & Brute Force, Remote PC Control, `+ Add Static Endpoint` |
| **USB Control** | USB Device Queue, Simulate USB Insert |
| **Web Blocker** | Web Blocker & Scanner, Malicious IOC Intel, Email Shield |
| **Reports Studio** | Reports, Audit Chain, Team & RBAC, Schedules & Webhooks, SIEM & STIX, 2FA & Sessions, Policy & Fonts |

---

## 3. Automated Report Scheduling & Alert Webhooks

Open **Reports Studio → Schedules & Webhooks** to automate recurring executive reporting and incident paging.

### Scheduled Report Deliveries
- Choose any report type (Executive Posture, CVE Assessment, USB Control, etc.), format (**PDF**, **Excel `.xlsx`**, or **PowerPoint `.pptx`**), cadence (**Weekly** or **Monthly**), and recipient email list.
- Click **Run Now** to trigger an immediate dispatch test and verify status timestamps.

### Critical Alert Webhooks (Slack, Teams, PagerDuty & Generic)
- Add a webhook target using a validated public `https://` endpoint (internal/loopback/metadata addresses are automatically blocked).
- Stored webhook URLs are masked in API responses and UI tables so secrets are never re-exposed.
- Critical **Endpoint Isolation**, **Zero-Trust USB Quarantine**, and **Rogue LAN Device** alerts automatically dispatch provider-formatted payloads. Use **Test** to send a synthetic ping.

---

## 4. SIEM / Syslog Export & STIX/TAXII Threat Feeds

Open **Reports Studio → SIEM & STIX** to integrate OctaGuard with external SOC tooling.

### Audit Ledger Streaming & Export
- Register SIEM forwarder targets (`CEF`, `RFC 5424 Syslog`, or `NDJSON`).
- Download formatted audit exports immediately via:
  - `GET /api/integrations/siem/export?format=cef`
  - `GET /api/integrations/siem/export?format=rfc5424`
  - `GET /api/integrations/siem/export?format=ndjson`
- All exported fields sanitize control characters and newlines (`CR`/`LF`) to keep syslog streams intact.

### STIX 2.1 Bundle Export & TAXII Feed Sync
- Export OctaGuard's active IOCs and web block rules as a standards-compliant **STIX 2.1 JSON bundle** (`GET /api/integrations/stix/bundle`).
- Register TAXII / STIX feed URLs and click **Sync Feed** to automatically ingest new malicious domains, IPs, and hashes into OctaGuard's live IOC intel and Web Blocker rules.

---

## 5. Bulk Endpoint Import & Real LAN Health Probing

Open **Endpoints & CVEs** to onboard large fleets and test host reachability.

### Bulk CSV / JSON Import
1. Click **Bulk Import** next to **Add Static Endpoint**.
2. Download the sample **CSV** or **JSON** template, upload your file, or paste up to **200 rows** directly.
3. OctaGuard validates every row (`hostname`, `ip`, optional `mac`, `os`, `connectionMode`), skips duplicates automatically, and displays a per-row status table (`imported`, `duplicate`, `invalid`).

### Selectable LAN Health Probes
- Use the **Probe Mode** selector in the Endpoints toolbar:
  - **`Simulated`** — Fast deterministic heartbeat refresh for demos and sandboxes.
  - **`TCP Socket`** — Server-side TCP connect check against a chosen port (e.g., `443`, `22`, `3389`, `445`) with a 1.2s timeout.
  - **`ICMP Ping`** — Server-side ICMP echo check strictly restricted to validated IPv4 addresses.
- In restricted cloud sandboxes where outbound LAN routing is unavailable, probe errors are reported gracefully without crashing or stalling the console.

---

## 6. Browser Extension (Chrome/Edge MV3) & `/enroll` PWA Portal

### Zero-Install Enrollment Portal (`/enroll`)
1. Generate a 24-hour pairing key via the **Enroll Agent** modal (`Key` icon in the bottom dock).
2. Share the pre-filled link: `https://<your-host>/enroll?token=octg_...`
3. Remote, Chromebook, or BYOD users open the link, confirm their auto-detected OS and hostname, and click **Pair Browser-Managed Endpoint** with zero native installation.

### Progressive Web App (PWA)
- OctaGuard ships with a compliant Web App Manifest, standalone icons (`192x192`, `512x512`, maskable `512x512`, `180x180` Apple touch icon), and auto-updating service worker.
- Click **Install App** in the top-right pill or on `/enroll` (or **Share → Add to Home Screen** on iOS Safari) for offline-ready standalone launch.

### Chrome / Edge Manifest V3 Web Shield Extension
1. Visit `/enroll` and download the extension files (or copy `public/extension/` from the repository).
2. Open `chrome://extensions` or `edge://extensions`.
3. Enable **Developer mode** → click **Load unpacked** → select the extension folder.
4. The extension blocks known phishing, crypto-miner, and malicious domains via `declarativeNetRequest` and exposes a compact status popup.

---

## 7. Enhanced Auth (TOTP / QR 2FA, Sessions) & Automated Testing

Open **Reports Studio → 2FA & Sessions** to harden operator accounts.

### TOTP / QR 2FA Enrollment (RFC 6238)
1. Click **Enable 2FA** to generate a Base32 secret, an offline-rendered QR code, and 8 single-use recovery codes.
2. Scan the QR code with Google Authenticator, 1Password, Microsoft Authenticator, or Authy.
3. Enter the 6-digit code to activate 2FA. Subsequent logins require either a live 6-digit TOTP code or one of your unused recovery codes.
4. Save your recovery codes securely before leaving the screen.

### Active Session Revocation
- Every session token includes a unique server-tracked ID (`jti`).
- Inspect active sessions with device/IP and issue timestamps.
- Revoke any single session immediately, click **Sign Out All Other Sessions**, or sign out — revoked sessions are dropped from both HTTP APIs and live WebSocket streams instantly.

### Automated Regression Test Suites
Run unit and end-to-end checks locally or in CI:

```bash
# Vitest unit tests (auth, TOTP, RBAC matrix, URL/IPv4 guards, SIEM sanitization, audit chain)
npm test

# Watch mode during development
npm run test:watch

# Playwright E2E regression tests (login, pulsating badge, About v2.0.0, Ctrl+S, Auditor RBAC, /enroll)
npm run test:e2e
```
