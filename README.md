<a id="top"></a>

<div align="center">

<img src="./public/octaguard-hero.svg" alt="OctaGuard — Enterprise EDR, Network Defense &amp; Zero-Trust Control Plane" width="100%" />

<br/>

<p>
  <img src="https://img.shields.io/badge/VERSION-3.0.0-8B5CF6?style=for-the-badge&labelColor=09080F" alt="Version 3.0.0" />
  <img src="https://img.shields.io/badge/REACT-19-A78BFA?style=for-the-badge&logo=react&logoColor=F3F2F8&labelColor=09080F" alt="React 19" />
  <img src="https://img.shields.io/badge/TYPESCRIPT-7-6366F1?style=for-the-badge&logo=typescript&logoColor=F3F2F8&labelColor=09080F" alt="TypeScript 7" />
  <img src="https://img.shields.io/badge/TAILWIND-v4-8B5CF6?style=for-the-badge&logo=tailwindcss&logoColor=F3F2F8&labelColor=09080F" alt="Tailwind CSS v4" />
</p>
<p>
  <img src="https://img.shields.io/badge/Control_Plane-Express_%2B_WS-6366F1?style=flat-square&logo=node.js&logoColor=white&labelColor=12101C" alt="Express + WebSocket" />
  <img src="https://img.shields.io/badge/Persistence-Postgres_%7C_SQLite_%7C_Firestore-10B981?style=flat-square&labelColor=12101C" alt="Postgres | SQLite | Firestore" />
  <img src="https://img.shields.io/badge/Agent-Go_1.22%2B-A78BFA?style=flat-square&logo=go&logoColor=white&labelColor=12101C" alt="Go Agent" />
  <img src="https://img.shields.io/badge/Deploy-Railway_%7C_Docker-F59E0B?style=flat-square&logo=docker&logoColor=white&labelColor=12101C" alt="Railway | Docker" />
  <img src="https://img.shields.io/badge/Tests-Vitest_%2B_Playwright-10B981?style=flat-square&labelColor=12101C" alt="Vitest + Playwright" />
  <img src="https://img.shields.io/badge/Theme-Dark_Cyber--SOC-8B5CF6?style=flat-square&labelColor=12101C" alt="Dark Cyber-SOC Theme" />
</p>

<br/>

<p>
  <strong>Multi-Tenant Endpoint Detection &amp; Response (EDR) · Network Defense · Zero-Trust USB Control · Remote Containment</strong>
</p>

<p>
  <a href="#01--why-octaguard">Overview</a> &nbsp;◈&nbsp;
  <a href="#02--security-modules">Modules (15)</a> &nbsp;◈&nbsp;
  <a href="#03--architecture">Architecture</a> &nbsp;◈&nbsp;
  <a href="#04--security-model">Security</a> &nbsp;◈&nbsp;
  <a href="#05--rbac--user-lifecycle">RBAC</a> &nbsp;◈&nbsp;
  <a href="#08--deployment">Deployment</a> &nbsp;◈&nbsp;
  <a href="#09--quick-start">Quick Start</a> &nbsp;◈&nbsp;
  <a href="#10--testing--verification">Testing</a> &nbsp;◈&nbsp;
  <a href="#12--documentation--design-system">Docs</a>
</p>

</div>

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `01` // Why OctaGuard

**OctaGuard** (`Powered by Octesy`) is a unified, production-hardened **Endpoint Detection & Response (EDR), Network Security, Zero-Trust USB Control, and Remote Containment** command console designed for SOC teams, MSPs, enterprise IT operations, and security-conscious labs.

| Capability             | Traditional EDR Tools                     | OctaGuard Command Console                                                                                                                                                       |
| :--------------------- | :---------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Navigation & UX**    | Nested sidebars and sluggish page reloads | **Full-viewport command canvas** with **Floating Command Dock**, animated icons, hover flyouts, **Command Matrix (`Ctrl+G`)**, and **Spotlight Search (`Ctrl+S`)**              |
| **Dashboarding**       | Static, locked-down widget layouts        | **Draggable, resizable 12-column Overview Grid** — reorder, resize (`1/4` → `Full`), hide/restore panels, and apply layout presets saved **per user**                           |
| **Access Control**     | Coarse roles & opaque user actions        | **5-role RBAC + per-menu access gates**, editable auto-assigned User IDs, strict 12+ char passwords with CSPRNG generator, instant session revocation, and **Activity Monitor** |
| **Compliance & Audit** | Disconnected reports & CSV dumps          | **SHA-256 hash-chained audit ledger**, **7 compliance reports × 3 formats** (`.xlsx`, `.pdf`, `.pptx`), **RFC 5424 Syslog / CEF SIEM**, **STIX/TAXII**, and webhooks            |
| **Deployment Freedom** | Cloud lock-in & fragile scripts           | **One-click Railway + PostgreSQL**, **Docker Compose + Caddy HTTPS**, **Node 22 SQLite WAL**, or **Clean Mode** zero-data customer onboarding                                   |

<div align="center">

|      `15`       |        `3`         |      `5`       |      `256-bit`       |             `0`             |
| :-------------: | :----------------: | :------------: | :------------------: | :-------------------------: |
| **SOC Modules** | **Export Formats** | **RBAC Tiers** | **HMAC + SHA Chain** | **Mandatory Cloud Lock-In** |

</div>

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `02` // Security Modules

All **15 modules** are organized across four tactical defense domains, individually gated by role and per-user menu permissions.

### Observe — Visibility & Threat Hunting

| Module                    | Tactical Capabilities                                                                                                                                                                    |
| :------------------------ | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Dashboard Overview**    | Customizable drag-and-drop widget grid (saved per user), interactive Recharts telemetry, radial posture gauges, live topographic mesh map, severity waves, and urgent quarantine banners |
| **Network Map & Scanner** | Interactive ARP/TCP topology map, rogue device isolation, open-port inspection, trust allow/block toggles, and optional server-side ICMP/TCP LAN probes                                  |
| **Analytics & SLA**       | Mean Time to Detect/Respond (MTTD/MTTR) KPIs, containment ratios, weekly block trends, and fleet SLA adherence charts                                                                    |
| **MITRE ATT&CK Matrix**   | Technique hunting matrix mapping live endpoint alerts to adversary tactics (`T1003`, `T1021.004`, `T1059`, `T1078`, `T1110.001`, `T1187`, `T1548`, `T1574.001`)                          |

### Protect — Zero-Trust Defense

| Module                          | Tactical Capabilities                                                                                                                                                                                                     |
| :------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Endpoints & CVEs**            | Cross-platform fleet inventory (Windows, macOS, Linux), LAN Static / Go Agent / Browser Probe modes, smart CSV/TSV/Excel/JSON bulk import with auto-chunking, CVE severity tracking, patch remediation, and live warnings |
| **Zero-Trust USB Control**      | Real-time USB quarantine queue — Approve (R/W), Allow Read-Only, Block/Eject, and serial-number allowlist rules                                                                                                           |
| **Web Blocker & Phishing Scan** | DNS/hosts policy engine, toggleable threat category feeds, SSRF-safe URL phishing reputation scanner, and Chrome/Edge Manifest V3 extension sync                                                                          |
| **Email Shield**                | SPF, DKIM, and DMARC telemetry monitoring, phishing trend visibility, and suspicious message quarantine                                                                                                                   |

### Respond — Containment & Threat Intel

| Module                        | Tactical Capabilities                                                                                                                                                          |
| :---------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Malware & Brute Force**     | Ransomware shield status, quarantined threat records, failed authentication spikes, and brute-force defense controls                                                           |
| **Malicious IOC Intel**       | Centralized hashes, IPs, and domains blocklist with automatic STIX/TAXII feed ingestion and fleet propagation                                                                  |
| **File Integrity Mon. (FIM)** | SHA-256 baseline tracking on critical system paths with instant drift detection and hash approval workflows                                                                    |
| **Remote PC Control**         | HMAC-SHA256 replay-resistant remote operations — isolate/reconnect host, lock screen, scheduled restart/shutdown countdown with user message, and live process PID termination |

### Govern — Compliance, Access & Operations

| Module                           | Tactical Capabilities                                                                                                                                                                                                                                                                                          |
| :------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Conf. Assessment (CIS)**       | Automated CIS benchmark hardening posture checks with guided remediation and one-click hardening actions                                                                                                                                                                                                       |
| **Reports Studio & Audit Chain** | **7 executive & compliance reports** exported in **Excel (`.xlsx`)**, **PDF (`.pdf`)**, and **PowerPoint (`.pptx`)** (logged as `REPORT_DOWNLOADED`), scheduled delivery rules, CEF/RFC 5424 SIEM export, and tamper-evident SHA-256 ledger verification                                                       |
| **Users & Settings**             | Complete operator lifecycle: create users, **auto-assigned editable User IDs**, **strict 12+ char passwords** + CSPRNG generator, **active/inactive toggle**, admin password reset, granular **role + per-menu RBAC**, **Activity Monitor**, **RFC 6238 TOTP 2FA**, and workspace branding/typography settings |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `03` // Architecture

```mermaid
flowchart LR
    UI["Command Console<br/>React 19 · Vite 8 · Tailwind v4<br/>Dark Cyber-SOC Theme"]
    API["Control Plane<br/>Express + WebSocket (ws)<br/>server.ts & server/"]
    DB[("Persistence Layer<br/>PostgreSQL · SQLite WAL<br/>Optional Firestore Sync")]
    GO["Go Privilege-Split Agent<br/>agents/octaguard-agent/"]
    EXT["Browser Extension (MV3)<br/>public/extension/"]
    SIEM["External SIEM / Webhooks<br/>CEF · RFC 5424 · STIX · Slack"]

    UI <-->|"REST + Live WS"| API
    API <--> DB
    GO <-->|"HMAC-SHA256 Commands<br/>& Heartbeats"| API
    EXT -->|"URL Policy Sync"| API
    API -->|"Signed Exports & Alerts"| SIEM
```

### Repository Structure

```text
octaguard/
├── agents/octaguard-agent/    # Cross-platform privilege-split Go agent (Win / macOS / Linux)
├── docs/                      # GUIDEBOOK.md, OCTAGUARD_GUIDEBOOK.html & GALLERY.html
├── public/
│   ├── extension/             # Manifest V3 Chrome/Edge web-protection extension
│   ├── octaguard-hero.svg     # Animated Dark Cyber-SOC README hero banner
│   ├── octaguard-divider.svg  # Cyber HUD circuit section divider
│   ├── octaguard-footer.svg   # Enriched Cyber-SOC README footer banner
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
├── Dockerfile                 # Multi-stage Node 22 Alpine production container
├── docker-compose.yml         # Full-stack Postgres + OctaGuard + Caddy HTTPS
├── railway.json               # Railway cloud deployment configuration
├── Caddyfile                  # Reverse proxy & automatic TLS termination
├── firestore.rules            # Tenant-isolated Firestore security rules (optional)
└── server.ts                  # Unified Express + Vite dev/prod server on port 3000
```

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `04` // Security Model

OctaGuard is hardened by design across authentication, transport, execution, and immutable auditing:

- **Blank-by-Default Login Form:** Sign-in inputs never prefill credentials automatically — values stay empty unless explicitly entered or saved by the user's browser password manager.
- **Strict Password Policy:** Client and server enforce **minimum 12 characters** containing uppercase, lowercase, numeric, and special characters. Passwords are stored using per-user random salted **`scrypt`** hashes with timing-safe verification.
- **CSPRNG Auto-Password Generator:** Admins can generate cryptographically random compliant passwords during user creation or reset with one-click copy and visibility toggles.
- **Immediate Session & WebSocket Revocation:** Deactivating a user, resetting their password, or renaming their User ID immediately revokes active `jti` session tokens and closes live WebSocket connections.
- **RFC 6238 TOTP 2FA & Recovery Codes:** QR enrollment URI generation, time-windowed 6-digit verification, single-use recovery codes, and per-session revocation controls.
- **Privilege-Split Go Agent:** Separates the privileged OS adapter (USB hold/eject, hosts/firewall sync, containment) from the unprivileged network/JSON worker.
- **HMAC-SHA256 Replay-Resistant Commands:** Remote actions (isolate, lock, restart, PID termination) carry signatures and timestamp nonces to prevent tampering and replay.
- **Append-Only SHA-256 Audit Ledger:** Every critical event — logins, USB decisions, remote commands, settings updates, RBAC changes, password resets, and **report downloads** — is chained sequentially via SHA-256 with live tamper-detection verification.
- **SSRF & Injection Guards:** Outbound webhooks block loopback, private RFC 1918, metadata (`169.254.169.254`), and non-HTTP schemes; LAN probes enforce strict IPv4 validation with zero shell interpolation; CEF/Syslog exports strip CRLF sequences.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `05` // RBAC & User Lifecycle

Admins manage operators directly inside **Users & Settings → Users & RBAC**:

- **Auto-Assigned Editable User ID:** Automatically generates clean IDs (e.g., `usr_<hex>`), with inline editing validated against `^[a-zA-Z0-9._-]{3,40}$` and uniqueness checks.
- **Active / Inactive Status:** Disable operators without deleting historical audit trails. Self-deactivation and `super_admin` lockout are blocked server-side.
- **Per-Menu Access Control:** Assign any subset of the 15 menus independently of role defaults. Restricted modules are hidden in navigation and blocked in the route shell.
- **Activity Monitor:** Organization-scoped searchable stream filterable by **operator**, **category** (`Logins & 2FA`, `Report Downloads`, `Settings & Policy`, `RBAC & Users`, `USB / Remote / Response`), and free-text query.

| Capability                                             | `super_admin` | `tenant_admin` | `soc_analyst` | `auditor` | `home_user` |
| :----------------------------------------------------- | :-----------: | :------------: | :-----------: | :-------: | :---------: |
| Cross-organization switcher                            |      ✅       |       —        |       —       |     —     |      —      |
| Manage users, IDs, passwords & menus                   |      ✅       |    ✅ (org)    |       —       |     —     |      —      |
| View Activity Monitor                                  |      ✅       |    ✅ (org)    |       —       |     —     |      —      |
| Manage endpoints & bulk import                         |      ✅       |       ✅       |       —       |     —     |      —      |
| Approve/eject USB & isolate hosts                      |      ✅       |       ✅       |      ✅       |     —     |      —      |
| Remediate vulnerabilities                              |      ✅       |       ✅       |      ✅       |     —     |      —      |
| Export compliance reports (`.xlsx` / `.pdf` / `.pptx`) |      ✅       |       ✅       |       —       |    ✅     |      —      |
| Manage org security policies & webhooks                |      ✅       |       ✅       |       —       |     —     |      —      |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `06` // Console UX & Performance

- **Floating Command Dock:** Full-viewport SOC canvas with hover flyouts, colorful animated module icons, and a kinetic **OctaGuard launcher** that orbits and pauses smoothly on hover/click.
- **Keyboard-First Command Palette:**

|    Shortcut     | Action                                                                                      |
| :-------------: | :------------------------------------------------------------------------------------------ |
| `Ctrl+G` / `⌘G` | Toggle **OctaGuard Command Matrix** (all 15 modules)                                        |
| `Ctrl+S` / `⌘S` | Open **Spotlight Global Search** (modules, endpoints, IPs, MACs, CVEs, USBs, quick actions) |
|      `Esc`      | Dismiss active overlay, modal, or flyout                                                    |

- **Draggable Per-User Dashboard:** Reorder widgets, resize widths (`1/4`, `1/3`, `1/2`, `2/3`, `Full`), hide/restore panels, or switch presets — saved per user.
- **Scroll-to-Top & Web Audio Engine:** Fixed bottom-right **Sound & Ambient Music** toggle (zero external MP3 dependencies, separate Music & UI SFX controls + volume slider) paired with a circular scroll-progress **Go to Top** button.
- **Performance Optimizations:** Code-split lazy-loaded modules (keeping heavy `xlsx`/`jspdf`/`pptxgenjs` bundles out of the initial load), passive `requestAnimationFrame`-throttled scroll handlers, GPU-composited animations, memoized org-scoped selectors, and full `prefers-reduced-motion` support.
- **Dual Theme & Installable PWA:** Complete **Dark Cyber-SOC** and crisp **Light Mode** palettes using `@custom-variant dark`, plus offline-capable service worker registration.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `07` // Ecosystem

- **Privilege-Split Go Agent (`agents/octaguard-agent/`):** Lightweight endpoint binary for Windows, macOS, and Linux.
- **Manifest V3 Browser Extension (`public/extension/`):** Chrome & Edge real-time web phishing/domain blocking synced with the control plane.
- **Zero-Install Onboarding (`/enroll`):** Self-service PWA enrollment portal for browser-managed endpoints.
- **Smart Auto-Import:** Drop messy CSV, TSV, Excel (`.xlsx`/`.xls`), or JSON inventories — auto-maps headers, classifies servers/workstations/printers/routers/cameras/rogues, and uploads in safe 200-row batches.
- **Automated Report Scheduling & Webhooks:** Weekly/monthly PDF or Excel deliveries and critical incident pushes to Slack, Microsoft Teams, or PagerDuty.
- **SIEM / Syslog & STIX/TAXII:** Export the SHA-256 audit chain in CEF or RFC 5424 Syslog formats and synchronize live IOC feeds.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `08` // Deployment

OctaGuard supports **cloud, container, and air-gapped on-prem deployments** out of the box — no mandatory external SaaS dependencies.

| Target                     | Best For                                 | Stack                                                                            |
| :------------------------- | :--------------------------------------- | :------------------------------------------------------------------------------- |
| **Railway Cloud**          | Fastest managed production hosting       | `Dockerfile` + `railway.json` + **PostgreSQL** (`PERSISTENCE_DRIVER=postgres`)   |
| **Docker Compose**         | Self-hosted / on-prem enterprise servers | `docker-compose.yml` + **PostgreSQL** + **Caddy HTTPS** (`:3000` / `:8443`)      |
| **Local / Single-Node**    | Dev, QA, or compact lab appliances       | Node.js `22 LTS` built-in **SQLite WAL** (`PERSISTENCE_DRIVER=sqlite`)           |
| **Clean Mode (Zero-Data)** | Fresh client production & QC launches    | `CLEAN_MODE=true`, `SEED_DEMO_DATA=false`, `HIDE_DEMO_LOGIN=true` + Setup Wizard |

> **Tip (Railway Clean Mode):** When switching an existing database from Demo Mode to Clean Mode, set the environment variables above and run `TRUNCATE TABLE octaguard_state, octaguard_audit_log;` inside Postgres to trigger the browser Setup Wizard cleanly on restart.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `09` // Quick Start

### Prerequisites

- **Node.js `20 LTS` or `22 LTS`** (`npm 10+`)
- **Go `1.22+`** _(optional — only for compiling `agents/octaguard-agent`)_

### 1. Install & Run Locally

```bash
npm install
cp .env.example .env   # Optional: configure database & secrets
npm run dev            # Launches API + WebSocket + Vite console on http://localhost:3000
```

### 2. Core Environment Variables (`.env.example`)

| Variable             | Purpose                                                                                     |
| :------------------- | :------------------------------------------------------------------------------------------ |
| `APP_URL`            | Public or LAN URL where OctaGuard is hosted (e.g., `http://localhost:3000` or HTTPS domain) |
| `PERSISTENCE_DRIVER` | `postgres` (with `DATABASE_URL`), `sqlite` (default WAL), `file`, or `memory`               |
| `DATABASE_URL`       | PostgreSQL connection string for Railway or Docker deployments                              |
| `SQLITE_PATH`        | File path for SQLite database (defaults to `./data/octaguard.db`)                           |
| `CLEAN_MODE`         | Set `true` for zero-data customer/QC deployments (disables demo seeding)                    |
| `SEED_DEMO_DATA`     | Set `false` alongside `CLEAN_MODE=true` to start completely clean                           |
| `HIDE_DEMO_LOGIN`    | Set `true` to hide demo autofill cards on the Sign In screen                                |
| `SESSION_SECRET`     | Strong random secret used to sign session tokens (`jti` + HMAC)                             |
| `AGENT_HMAC_SECRET`  | Strong random secret for replay-resistant Go agent command signing                          |
| `BOOTSTRAP_*`        | Optional headless first-run org & Super Admin creation (leave blank for Setup Wizard)       |
| `FIREBASE_API_KEY`   | Optional Google SSO / Firebase Web API key (not required for username/password login)       |

> **Security Note:** Never commit `.env` or `firebase-applet-config.json`. Both are excluded in `.gitignore`, and the app builds cleanly without `firebase-applet-config.json` on Docker and Railway.

### 3. Production Build & Start

```bash
npm run lint     # Strict TypeScript check (tsc --noEmit)
npm run build    # Production Vite bundle -> dist/
npm start        # Serves compiled frontend + Express/WS control plane on port 3000
```

### 4. Generate Strong Secrets

```bash
# Node.js (cross-platform)
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"

# OpenSSL (Linux / macOS / Git Bash)
openssl rand -hex 48
```

### 5. Cross-Compile the Go Agent _(Optional)_

```bash
cd agents/octaguard-agent
GOOS=windows GOARCH=amd64 go build -o dist/octaguard-agent-windows-amd64.exe .
GOOS=darwin  GOARCH=arm64 go build -o dist/octaguard-agent-darwin-arm64 .
GOOS=linux   GOARCH=amd64 go build -o dist/octaguard-agent-linux-amd64 .
```

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `10` // Testing & Verification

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

## `11` // Demo Access

When running in **Demo Mode** (`CLEAN_MODE=false`), login inputs remain **blank by default** and 1-click autofill is restricted to **Super Admin** only. All additional tenant admins, SOC analysts, auditors, and users must be provisioned inside **Users & Settings → Users & RBAC**.

| Role                         | Email              | Password         | Scope             |
| :--------------------------- | :----------------- | :--------------- | :---------------- |
| **Super Admin (Octesy SOC)** | `admin@octesy.com` | `OctaGuard@2026` | All organizations |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `12` // Documentation & Design System

- **[Interactive v3.0.0 Guidebook (`docs/OCTAGUARD_GUIDEBOOK.html`)](./docs/OCTAGUARD_GUIDEBOOK.html)** — Illustrated manual with embedded walkthrough video, dock simulator, CSV template download, and RBAC matrix _(also served live at `/guidebook`)_.
- **[Downloadable PDF Guidebook (`public/octaguard-v3-guidebook.pdf`)](./public/octaguard-v3-guidebook.pdf)** — Print-ready A4 edition for client IT teams and executives.
- **[Walkthrough Video (`public/octaguard-v3-walkthrough.mp4`)](./public/octaguard-v3-walkthrough.mp4)** — 1280×720 H.264 MP4 covering Clean Mode, Smart Import, LAN Discovery, Defense & Docker deployment.
- **[Markdown Guidebook (`docs/GUIDEBOOK.md`)](./docs/GUIDEBOOK.md)** — Quick-reference operational handbook.
- **[Screenshot Lightbox Viewer (`docs/GALLERY.html`)](./docs/GALLERY.html)** — Animated carousel viewer with keyboard navigation _(place captures `1.png`–`10.png` in `public/screenshots/` to populate)_.

### Official Dark Cyber-SOC + Purple Accent Palette

Incident Red, Shield Green, and Warning Amber remain **strictly isolated** from the purple brand hue so SOC analysts spot critical compromises instantly.

| Role                         | Token               |                Hex                | Usage                                       |
| :--------------------------- | :------------------ | :-------------------------------: | :------------------------------------------ |
| **Canvas Background**        | `--bg-canvas`       |             `#09080F`             | Deep purple-tinted obsidian base            |
| **Elevated Surface**         | `--bg-surface`      |             `#12101C`             | Cards, panels, dock, telemetry tables       |
| **Borders & Dividers**       | `--border-subtle`   |             `#262238`             | Grid lines, input borders, card outlines    |
| **Primary Brand / Action**   | `--accent-primary`  |             `#8B5CF6`             | Primary buttons, active tabs, focus rings   |
| **Hover / Highlight**        | `--accent-bright`   |             `#A78BFA`             | Active links, chart lines, hover states     |
| **Secondary / Info**         | `--accent-indigo`   |             `#6366F1`             | Secondary badges, policy tags, filter pills |
| **Primary Text**             | `--text-primary`    |             `#F3F2F8`             | Headings, hostnames, primary table data     |
| **Muted Text**               | `--text-muted`      |             `#948FA8`             | Timestamps, labels, secondary metadata      |
| **Incident Red (Critical)**  | `--status-critical` | `#450A0A` · `#EF4444` · `#FCA5A5` | Row/banner fill · border/badge · alert text |
| **Shield Green (Healthy)**   | `--status-healthy`  |       `#022C22` · `#10B981`       | Surface tint · badge/status dot             |
| **Warning Amber (Isolated)** | `--status-warning`  |       `#451A03` · `#F59E0B`       | Surface tint · badge/status dot             |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

<!-- ENRICHED CYBER-SOC FOOTER -->
<div align="center">

<img src="./public/octaguard-footer.svg" alt="OctaGuard — Engineered by Octesy Security" width="100%" />

<br/>

<table>
  <tr>
    <th align="left">&nbsp;◈&nbsp; Platform</th>
    <th align="left">&nbsp;◈&nbsp; Deployment</th>
    <th align="left">&nbsp;◈&nbsp; Documentation</th>
    <th align="left">&nbsp;◈&nbsp; Controls</th>
  </tr>
  <tr>
    <td valign="top" align="left">
      <sub>
        <a href="#01--why-octaguard">Overview &amp; Highlights</a><br/>
        <a href="#02--security-modules">15 SOC Modules</a><br/>
        <a href="#03--architecture">System Architecture</a><br/>
        <a href="#05--rbac--user-lifecycle">RBAC &amp; User Lifecycle</a>
      </sub>
    </td>
    <td valign="top" align="left">
      <sub>
        <a href="#08--deployment">Railway Cloud + Postgres</a><br/>
        <a href="#08--deployment">Docker Compose + Caddy</a><br/>
        <a href="#08--deployment">Clean Mode (Zero-Data)</a><br/>
        <a href="#09--quick-start">Quick Start &amp; Secrets</a>
      </sub>
    </td>
    <td valign="top" align="left">
      <sub>
        <a href="./docs/OCTAGUARD_GUIDEBOOK.html">Interactive Guidebook</a><br/>
        <a href="./public/octaguard-v3-guidebook.pdf">PDF Guidebook (A4)</a><br/>
        <a href="./public/octaguard-v3-walkthrough.mp4">Walkthrough Video</a><br/>
        <a href="./docs/GALLERY.html">Screenshot Gallery</a>
      </sub>
    </td>
    <td valign="top" align="left">
      <sub>
        <code>Ctrl+G</code> Command Matrix<br/>
        <code>Ctrl+S</code> Spotlight Search<br/>
        <code>Esc</code> Dismiss Overlay<br/>
        <code>/enroll</code> Device Pairing
      </sub>
    </td>
  </tr>
</table>

<br/>

<p>
  <a href="#top">
    <img src="https://img.shields.io/badge/▲_BACK_TO_TOP-12101C?style=flat-square&logoColor=A78BFA" alt="Back to Top" />
  </a>
  <img src="https://img.shields.io/badge/STATUS-PRODUCTION_READY-10B981?style=flat-square&labelColor=022C22" alt="Production Ready" />
  <img src="https://img.shields.io/badge/AUDIT-SHA--256_CHAINED-8B5CF6?style=flat-square&labelColor=12101C" alt="SHA-256 Chained" />
  <img src="https://img.shields.io/badge/SIGNING-HMAC--SHA256-6366F1?style=flat-square&labelColor=12101C" alt="HMAC-SHA256 Signed" />
  <img src="https://img.shields.io/badge/BUILD-NODE_22_%7C_VITE_8-A78BFA?style=flat-square&labelColor=12101C" alt="Node 22 | Vite 8" />
</p>

<p>
  <img src="https://img.shields.io/badge/HEALTHY-COMPLIANT-10B981?style=flat-square&labelColor=022C22" alt="Healthy / Compliant" />
  <img src="https://img.shields.io/badge/WARNING-ISOLATED_%2F_PENDING-F59E0B?style=flat-square&labelColor=451A03" alt="Isolated / Pending" />
  <img src="https://img.shields.io/badge/CRITICAL-COMPROMISED-EF4444?style=flat-square&labelColor=450A0A" alt="Critical / Compromised" />
</p>

<sub>
  <strong>OctaGuard End Point Security v3.0.0</strong> &nbsp;◈&nbsp; Engineered with precision by <strong>Octesy</strong> &nbsp;◈&nbsp; Unified EDR · Network Defense · Zero-Trust Control Plane<br/>
  <em>Built for SOC teams, MSPs, and enterprise defenders who demand clarity under pressure.</em>
</sub>

</div>
