<div align="center">

<img src="./public/octaguard-hero.svg" alt="OctaGuard — Enterprise EDR, Network Defense & Zero-Trust Control Plane" width="100%" />

<br/>

<p>
  <img src="https://img.shields.io/badge/Version-2.0.0-10B981?style=flat-square" alt="Version 2.0.0" />
  <img src="https://img.shields.io/badge/React-19-06B6D4?style=flat-square&logo=react&logoColor=white" alt="React 19" />
  <img src="https://img.shields.io/badge/TypeScript-7-34D399?style=flat-square&logo=typescript&logoColor=0B0E11" alt="TypeScript 7" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-v4-0EA5E9?style=flat-square&logo=tailwindcss&logoColor=white" alt="Tailwind CSS v4" />
  <img src="https://img.shields.io/badge/Control_Plane-Express_%2B_WS-F59E0B?style=flat-square&logo=node.js&logoColor=0B0E11" alt="Express + WebSocket" />
  <img src="https://img.shields.io/badge/Agent-Go_1.22%2B-10B981?style=flat-square&logo=go&logoColor=white" alt="Go Agent" />
  <img src="https://img.shields.io/badge/Tests-Vitest_%2B_Playwright-6366F1?style=flat-square" alt="Vitest + Playwright" />
</p>

<p>
  <a href="#why-octaguard">Overview</a> &nbsp;·&nbsp;
  <a href="#security-modules">Modules (15)</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#security-model">Security Model</a> &nbsp;·&nbsp;
  <a href="#rbac--user-lifecycle">RBAC</a> &nbsp;·&nbsp;
  <a href="#ecosystem">Ecosystem</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#testing--verification">Testing</a>
</p>

</div>

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Why OctaGuard

**OctaGuard** (`Powered by Octesy`) is a multi-tenant **Endpoint Detection & Response (EDR), Network Security, Zero-Trust USB Control, and Remote Containment** platform built for SOC teams, MSPs, enterprise IT operations, and home-lab defenders.

| Traditional EDR Tools                           | OctaGuard Command Console                                                                                                                                                                                                  |
| :---------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rigid nested sidebars and sluggish page reloads | **Full-viewport command canvas** with a **Floating Command Dock**, animated colorful module icons, hover sub-menus, **Command Matrix (`Ctrl+G`)**, and **Spotlight Search (`Ctrl+S`)**                                     |
| Static fixed dashboards                         | **Draggable, resizable 12-column Overview Dashboard** — reorder, resize (`1/4` → `Full`), hide/restore panels, and apply layout presets saved **per user**                                                                 |
| Weak role boundaries & opaque actions           | **5-role RBAC + per-menu access control**, editable auto-assigned User IDs, strict 12+ char passwords with generator, active/inactive revocation, and **Activity Monitor** tracking logins, settings, and report downloads |
| Disconnected compliance & alerting              | **SHA-256 hash-chained audit ledger**, 7 compliance reports × 3 formats (`.xlsx`, `.pdf`, `.pptx`), RFC 5424 Syslog / CEF SIEM export, STIX/TAXII feeds, and webhook scheduling                                            |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Security Modules

All **15 modules** are organized across four security domains, individually gated by role and per-user menu permissions.

### Observe — Visibility & Hunting

| Module                    | Key Capabilities                                                                                                                                                                       |
| :------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Dashboard Overview**    | Customizable drag-and-drop widget grid (saved per user), interactive Recharts telemetry, radial posture gauges, live topographic mesh map, severity waves, and quick remediation queue |
| **Network Map & Scanner** | Interactive ARP/TCP topology map, rogue device detection, open-port inspection, trust allow/block toggles, and real optional server-side ICMP/TCP health probes                        |
| **Analytics & SLA**       | Mean Time to Detect/Respond (MTTD/MTTR) KPIs, containment ratios, weekly block trends, and fleet SLA adherence                                                                         |
| **MITRE ATT&CK Matrix**   | Technique hunting matrix mapping live endpoint alerts to adversary tactics (`T1003`, `T1021.004`, `T1059`, `T1078`, `T1110.001`, `T1187`, `T1548`, `T1574.001`)                        |

### Protect — Zero-Trust Defense

| Module                          | Key Capabilities                                                                                                                                                                       |
| :------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Endpoints & CVEs**            | Cross-platform fleet inventory (Windows, macOS, Linux), LAN Static / Go Agent / Browser Probe modes, bulk CSV/JSON import, CVE severity tracking, patch remediation, and live warnings |
| **Zero-Trust USB Control**      | Real-time USB quarantine queue — Approve (R/W), Allow Read-Only, Block/Eject, and serial-number allowlist rules                                                                        |
| **Web Blocker & Phishing Scan** | DNS/hosts policy engine, toggleable threat category feeds, SSRF-safe URL phishing reputation scanner, and Chrome/Edge Manifest V3 extension sync                                       |
| **Email Shield**                | SPF, DKIM, and DMARC telemetry monitoring, phishing trend visibility, and suspicious message quarantine                                                                                |

### Respond — Containment & Threat Intel

| Module                        | Key Capabilities                                                                                                                                                               |
| :---------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Malware & Brute Force**     | Ransomware shield status, quarantined threat records, failed authentication spikes, and brute-force defense controls                                                           |
| **Malicious IOC Intel**       | Centralized hashes, IPs, and domains blocklist with automatic STIX/TAXII feed ingestion and fleet propagation                                                                  |
| **File Integrity Mon. (FIM)** | SHA-256 baseline tracking on critical system paths with instant drift detection and acknowledgement                                                                            |
| **Remote PC Control**         | HMAC-SHA256 replay-resistant remote operations — isolate/reconnect host, lock screen, scheduled restart/shutdown countdown with user message, and live process PID termination |

### Govern — Compliance, Access & Operations

| Module                           | Key Capabilities                                                                                                                                                                                                                                                                                                                   |
| :------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Conf. Assessment (CIS)**       | Automated CIS benchmark hardening posture checks with guided remediation and one-click hardening actions                                                                                                                                                                                                                           |
| **Reports Studio & Audit Chain** | **7 executive & compliance reports** exported in **Excel (`.xlsx`)**, **PDF (`.pdf`)**, and **PowerPoint (`.pptx`)** (automatically logged as `REPORT_DOWNLOADED`), scheduled delivery rules, CEF/RFC 5424 SIEM export, and tamper-evident SHA-256 ledger verification                                                             |
| **Users & Settings**             | Complete operator lifecycle: create users, **auto-assigned editable User IDs**, **strict 12+ char passwords** + CSPRNG auto-generator, **active/inactive toggle**, admin password reset, granular **role + per-menu RBAC**, **Activity Monitor**, **RFC 6238 TOTP 2FA & session revocation**, and workspace branding/font settings |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Architecture

```mermaid
flowchart LR
    UI["Command Console<br/>React 19 · Vite 8 · Tailwind v4<br/>Lazy Modules · Framer Motion"]
    API["Control Plane<br/>Express + WebSocket (ws)<br/>server.ts & server/"]
    DB[("Persistence<br/>Firebase Firestore / Auth<br/>+ Coalesced In-Memory Buffer")]
    GO["Go Privilege-Split Agent<br/>agents/octaguard-agent/"]
    EXT["Browser Extension (MV3)<br/>public/extension/"]
    SIEM["External SIEM / Webhooks<br/>CEF · RFC 5424 · STIX · Slack"]

    UI <-->|"REST + Live WS"| API
    API <--> DB
    GO <-->|"HMAC-SHA256 Commands<br/>& 20s Heartbeats"| API
    EXT -->|"URL Policy Sync"| API
    API -->|"Signed Exports & Alerts"| SIEM
```

### Repository Structure

```text
octaguard/
├── agents/octaguard-agent/    # Cross-platform privilege-split Go agent (Win/macOS/Linux)
├── docs/                      # GUIDEBOOK.md, OCTAGUARD_GUIDEBOOK.html & GALLERY.html
├── public/
│   ├── extension/             # Manifest V3 Chrome/Edge web-protection extension
│   ├── octaguard-hero.svg     # Vector README hero banner
│   └── screenshots/           # Drop 1.png–10.png here for docs/GALLERY.html
├── server/
│   ├── probing.ts             # Strict IPv4 validation & optional TCP/ICMP LAN probes
│   ├── security.ts            # scrypt, strict passwords, TOTP, HMAC, CEF/Syslog, SSRF guard
│   └── store.ts               # Multi-tenant store, RBAC lifecycle, sessions & SHA-256 chain
├── src/
│   ├── components/            # CommandNavigation, FloatingUtilities, Modals, Logo, Admin
│   ├── components/modules/    # All 15 lazy-loaded SOC modules
│   ├── lib/                   # api.ts, audio.ts (Web Audio engine), rbac.ts, firebase.ts
│   └── App.tsx                # Boot sequence, WS control plane, shortcuts & shell
├── tests/                     # Vitest unit tests & Playwright E2E regression tests
├── firestore.rules            # Tenant-isolated Firestore security rules
└── server.ts                  # Unified Express + Vite dev/prod server on port 3000
```

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Security Model

OctaGuard is hardened by design across authentication, transport, execution, and auditing:

- **Strict Password Policy:** Client and server both enforce **minimum 12 characters** containing uppercase, lowercase, numeric, and special characters. Passwords are stored using per-user random salted **`scrypt`** hashes with timing-safe verification.
- **CSPRNG Auto-Password Generator:** Admins can generate cryptographically random compliant passwords during user creation or reset with one-click copy and show/hide controls.
- **Immediate Session & WebSocket Revocation:** Deactivating a user, resetting their password, or renaming their User ID immediately revokes all active JWT/session `jti` tokens and closes live WebSocket connections.
- **RFC 6238 TOTP 2FA & Recovery Codes:** QR enrollment URI generation, time-windowed 6-digit verification, single-use recovery codes, and per-session revocation controls.
- **Privilege-Split Go Agent:** Separates the privileged OS adapter (USB hold/eject, hosts/firewall sync, containment) from the unprivileged network/JSON worker.
- **HMAC-SHA256 Replay-Resistant Commands:** Remote actions (isolate, lock, restart, PID termination) carry signatures and timestamp nonces to prevent tampering and replay.
- **Append-Only SHA-256 Audit Ledger:** Every critical action—including logins, USB decisions, remote commands, settings updates, RBAC changes, password resets, and **report downloads**—is linked sequentially via SHA-256 hashes with live tamper-detection verification.
- **SSRF & Injection Guards:** Outbound webhooks block loopback, private RFC 1918, metadata (`169.254.169.254`), and non-HTTP schemes; LAN probes enforce strict IPv4 validation with zero shell interpolation; CEF/Syslog exports strip CRLF sequences.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## RBAC & User Lifecycle

Admins manage operators directly inside **Users & Settings → Users & RBAC**:

- **Auto-Assigned Editable User ID:** Automatically generates clean IDs (e.g., `usr_<hex>`), with inline editing validated against `^[a-zA-Z0-9._-]{3,40}$` and uniqueness checks.
- **Active / Inactive Status:** Toggle operators off without deleting history. Self-deactivation and `super_admin` lockout are blocked server-side.
- **Per-Menu Access Control:** Assign any subset of the 15 menus independently of role defaults. Restricted modules are hidden in navigation and blocked in the route shell.
- **Activity Monitor:** Organization-scoped searchable stream filterable by **operator**, **category** (`Logins & 2FA`, `Report Downloads`, `Settings & Policy`, `RBAC & Users`, `USB / Remote / Response`), and free-text query.

| Capability                                         | `super_admin` | `tenant_admin` | `soc_analyst` | `auditor` | `home_user` |
| :------------------------------------------------- | :-----------: | :------------: | :-----------: | :-------: | :---------: |
| Cross-organization switcher                        |      Yes      |       —        |       —       |     —     |      —      |
| Manage users, IDs, passwords & menus               |      Yes      |   Yes (org)    |       —       |     —     |      —      |
| View Activity Monitor                              |      Yes      |   Yes (org)    |       —       |     —     |      —      |
| Manage endpoints & bulk import                     |      Yes      |      Yes       |       —       |     —     |      —      |
| Approve/eject USB & isolate hosts                  |      Yes      |      Yes       |      Yes      |     —     |      —      |
| Remediate vulnerabilities                          |      Yes      |      Yes       |      Yes      |     —     |      —      |
| Export compliance reports (`.xlsx`/`.pdf`/`.pptx`) |      Yes      |      Yes       |       —       |    Yes    |      —      |
| Manage org security policies & webhooks            |      Yes      |      Yes       |       —       |     —     |      —      |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Console UX & Performance

- **Floating Command Dock:** Replaces sidebars with instant hover flyouts, colorful animated module icons, and a kinetic **OctaGuard launcher** that continuously orbits and smoothly pauses & zooms on hover/click.
- **Keyboard-First Navigation:**
  - `Ctrl+G` / `⌘G` — Toggle **OctaGuard Command Matrix** (all 15 modules)
  - `Ctrl+S` / `⌘S` — Open **Spotlight Global Search** (modules, endpoints, IPs, MACs, CVEs, USBs, quick actions)
  - `Esc` — Dismiss active overlay or flyout
- **Draggable Per-User Dashboard:** Customize widget order, resize widths (`1/4`, `1/3`, `1/2`, `2/3`, `Full`), hide/restore panels, or switch presets — persisted per user.
- **Scroll-to-Top & Web Audio Engine:** Fixed bottom-right **Sound & Ambient Music** toggle (zero external MP3 dependencies, separate Ambient Music & UI Effects controls + volume slider) paired with a scroll-progress **Go to Top** button that appears as you scroll.
- **Performance Optimizations:** Code-split lazy-loaded modules (keeping heavy `xlsx`/`jspdf`/`pptxgenjs` bundles out of the initial load), passive `requestAnimationFrame`-throttled scroll handlers, compositor-only GPU animations, memoized org-scoped selectors, and full `prefers-reduced-motion` compliance.
- **Dual Theme & Installable PWA:** Complete Light/Dark mode pairs with `@custom-variant dark` and offline-capable service worker registration.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Ecosystem

- **Privilege-Split Go Agent (`agents/octaguard-agent/`):** Lightweight endpoint binary for Windows, macOS, and Linux.
- **Manifest V3 Browser Extension (`public/extension/`):** Chrome & Edge real-time web phishing/domain blocking synced with the control plane.
- **Zero-Install Onboarding (`/enroll`):** Self-service PWA enrollment portal for browser-managed endpoints.
- **Automated Report Scheduling & Webhooks:** Weekly/monthly PDF or Excel deliveries and critical incident pushes to Slack, Microsoft Teams, or PagerDuty.
- **SIEM / Syslog & STIX/TAXII:** Export the SHA-256 audit chain in CEF or RFC 5424 Syslog formats and synchronize live IOC feeds.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Quick Start

### Prerequisites

- **Node.js `20 LTS` or `22 LTS`** (`npm 10+`)
- **Go `1.22+`** _(optional — only for compiling `agents/octaguard-agent`)_

### 1. Install & Run Locally

```bash
npm install
cp .env.example .env   # Optional: set persistent secrets
npm run dev            # Launches API + WebSocket + Vite console on http://localhost:3000
```

### 2. Environment Variables (`.env.example`)

| Variable              | Purpose                                                                            |
| :-------------------- | :--------------------------------------------------------------------------------- |
| `SESSION_SECRET`      | Signs session tokens (`jti` + HMAC). Auto-generated ephemerally in dev if omitted. |
| `COMMAND_HMAC_SECRET` | Signs replay-resistant remote endpoint commands.                                   |
| `PORT`                | Server port (defaults to `3000`).                                                  |
| `ALLOW_LAN_PROBING`   | Enables optional server-side ICMP/TCP health probes for on-prem deployments.       |

> **Never commit `.env` or `firebase-applet-config.json`.** Both are excluded in `.gitignore`.

### 3. Production Build & Start

```bash
npm run lint     # TypeScript type-check (tsc --noEmit)
npm run build    # Production Vite bundle -> dist/
npm start        # Serves compiled frontend + Express/WS control plane on port 3000
```

### 4. Cross-Compile the Go Agent (Optional)

```bash
cd agents/octaguard-agent
GOOS=windows GOARCH=amd64 go build -o dist/octaguard-agent-windows-amd64.exe .
GOOS=darwin  GOARCH=arm64 go build -o dist/octaguard-agent-darwin-arm64 .
GOOS=linux   GOARCH=amd64 go build -o dist/octaguard-agent-linux-amd64 .
```

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Testing & Verification

```bash
npm test              # Vitest unit tests (security, TOTP, strict passwords, RBAC, hash chain)
npm run test:watch    # Interactive Vitest watch mode
npm run test:e2e      # Playwright end-to-end regression suite
npm run lint          # Strict TypeScript check (tsc --noEmit)
```

Current unit coverage (`tests/unit/security-rbac.test.ts`) validates:

- Per-user salted `scrypt` hashing & tamper-evident session tokens
- Strict 12+ char multi-class password policy enforcement
- RFC 6238 TOTP generation/verification & unique recovery codes
- Outbound URL SSRF blocking, strict IPv4 checks & CRLF-safe CEF/Syslog exports
- 5-role RBAC matrix, custom editable User IDs, active/inactive revocation & Activity Monitor filtering
- Sequential SHA-256 audit hash-chain tamper detection

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Demo Access

For security, **1-click demo autofill is enabled for Super Admin only**. All additional tenant admins, SOC analysts, auditors, and standard users must be provisioned by an administrator inside **Users & Settings → Users & RBAC** with assigned roles, strict passwords, and menu permissions.

| Role                         | Email              | Password         | Scope             |
| :--------------------------- | :----------------- | :--------------- | :---------------- |
| **Super Admin (Octesy SOC)** | `admin@octesy.com` | `OctaGuard@2026` | All organizations |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## Documentation

- **[Graphical Training Guidebook (`docs/OCTAGUARD_GUIDEBOOK.html`)](./docs/OCTAGUARD_GUIDEBOOK.html)** — Interactive manual with dock simulator, RBAC matrix, module guide, and Print-to-PDF support.
- **[Markdown Guidebook (`docs/GUIDEBOOK.md`)](./docs/GUIDEBOOK.md)** — Quick-reference operational handbook.
- **[Screenshot Lightbox Viewer (`docs/GALLERY.html`)](./docs/GALLERY.html)** — Animated carousel viewer with keyboard navigation _(place captures `1.png`–`10.png` in `public/screenshots/` to populate)_.

### Official Octesy Zero-Red Palette

| Role                      | Name              | Hex       |
| :------------------------ | :---------------- | :-------- |
| Primary Canvas            | Obsidian Charcoal | `#0B0E11` |
| Elevated Surface          | Slate Onyx        | `#14191F` |
| Structural Borders        | Tactical Ash      | `#232B35` |
| Primary Accent            | Cyber Emerald     | `#10B981` |
| Secondary Accent          | Matrix Mint       | `#34D399` |
| Warning / Elevated        | Signal Amber      | `#F59E0B` |
| Critical Alert (Zero-Red) | Flare Orange      | `#F97316` |
| Network / Info Accent     | Precision Cyan    | `#06B6D4` |

---

<div align="center">

<sub>Engineered by <strong>Octesy</strong> &nbsp;·&nbsp; <strong>OctaGuard End Point Security v2.0.0</strong></sub>

</div>
