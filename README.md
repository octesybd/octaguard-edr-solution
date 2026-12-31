<a id="top"></a>

<div align="center">

<img src="./public/octaguard-hero.svg" alt="OctaGuard — Enterprise EDR, Network Defense &amp; Zero-Trust Control Plane" width="100%" />

<br/>

<p>
  <img src="https://img.shields.io/badge/VERSION-3.2.0--UNIFIED-8B5CF6?style=for-the-badge&labelColor=09080F" alt="Version 3.2.0 Unified" />
  <img src="https://img.shields.io/badge/ENGINES-7_UNIFIED-10B981?style=for-the-badge&labelColor=09080F" alt="7 Unified Engines" />
  <img src="https://img.shields.io/badge/REACT-19-A78BFA?style=for-the-badge&logo=react&logoColor=F3F2F8&labelColor=09080F" alt="React 19" />
  <img src="https://img.shields.io/badge/TYPESCRIPT-7-6366F1?style=for-the-badge&logo=typescript&logoColor=F3F2F8&labelColor=09080F" alt="TypeScript 7" />
</p>
<p>
  <img src="https://img.shields.io/badge/Control_Plane-Express_%2B_WS-6366F1?style=flat-square&logo=node.js&logoColor=white&labelColor=12101C" alt="Express + WebSocket" />
  <img src="https://img.shields.io/badge/Agent-Go_1.22%2B_Privilege--Split-A78BFA?style=flat-square&logo=go&logoColor=white&labelColor=12101C" alt="Go Agent" />
  <img src="https://img.shields.io/badge/Detection-Sigma_%7C_osquery_%7C_Suricata_%7C_Falco-8B5CF6?style=flat-square&labelColor=12101C" alt="Detection Stack" />
  <img src="https://img.shields.io/badge/AV_%26_DFIR-YARA--X_%7C_ClamAV_%7C_Velociraptor-10B981?style=flat-square&labelColor=12101C" alt="AV and DFIR Stack" />
  <img src="https://img.shields.io/badge/Persistence-Postgres_%7C_SQLite_%7C_Firestore-F59E0B?style=flat-square&labelColor=12101C" alt="Postgres | SQLite | Firestore" />
  <img src="https://img.shields.io/badge/Theme-Dark_Cyber--SOC-8B5CF6?style=flat-square&labelColor=12101C" alt="Dark Cyber-SOC Theme" />
</p>

<br/>

<p>
  <strong>Multi-Tenant Endpoint Detection &amp; Response (EDR) · 7-Engine Unified Agent · Network Defense · Zero-Trust USB · Live Forensics</strong>
</p>

<p>
  <a href="#01--why-octaguard">Overview</a> &nbsp;◈&nbsp;
  <a href="#02--unified-detection-stack">7-Engine Stack</a> &nbsp;◈&nbsp;
  <a href="#03--security-modules">Modules (15)</a> &nbsp;◈&nbsp;
  <a href="#04--architecture">Architecture</a> &nbsp;◈&nbsp;
  <a href="#05--security-model">Security</a> &nbsp;◈&nbsp;
  <a href="#06--rbac--user-lifecycle">RBAC</a> &nbsp;◈&nbsp;
  <a href="#09--deployment-targets">Deployment</a> &nbsp;◈&nbsp;
  <a href="#11--documentation--design-system">Docs</a>
</p>

</div>

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `01` // Why OctaGuard

**OctaGuard** (`Powered by Octesy`) is a unified, multi-tenant **Endpoint Detection & Response (EDR), Network Security, Zero-Trust USB Control, Malware Triage, and Live Forensics** command console engineered for SOC teams, MSPs, and enterprise IT operations.

| Capability                     | Traditional EDR Tools                     | OctaGuard Command Console                                                                                                                                                       |
| :----------------------------- | :---------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Unified Endpoint Telemetry** | Siloed agents per vendor and alert stream | **Single privilege-split Go agent** uniting **7 detection & DFIR engines** across Phases 1–4 with normalized alert routing                                                      |
| **Navigation & UX**            | Nested sidebars and sluggish page reloads | **Full-viewport command canvas** with **Floating Command Dock**, animated icons, hover flyouts, **Command Matrix (`Ctrl+G`)**, and **Spotlight Search (`Ctrl+S`)**              |
| **Dashboarding**               | Static, locked-down widget layouts        | **Draggable, resizable 12-column Overview Grid** — reorder, resize (`1/4` → `Full`), hide/restore panels, and apply layout presets saved **per user**                           |
| **Access Control**             | Coarse roles & opaque operator actions    | **5-role RBAC + per-menu access gates**, editable auto-assigned User IDs, strict 12+ char passwords with CSPRNG generator, instant session revocation, and **Activity Monitor** |
| **Compliance & Audit**         | Disconnected reports & CSV dumps          | **SHA-256 hash-chained audit ledger**, **7 compliance reports × 3 formats** (`.xlsx`, `.pdf`, `.pptx`), **RFC 5424 Syslog / CEF SIEM**, **STIX/TAXII**, and webhooks            |
| **Deployment Freedom**         | Mandatory cloud lock-in                   | **Cloud, container, single-node, or Clean Mode** zero-data onboarding — no required external SaaS dependencies                                                                  |

<div align="center">

|         `7`         |      `15`       |        `3`         |      `5`       |      `256-bit`       |
| :-----------------: | :-------------: | :----------------: | :------------: | :------------------: |
| **Unified Engines** | **SOC Modules** | **Export Formats** | **RBAC Tiers** | **HMAC + SHA Chain** |

</div>

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `02` // Unified Detection Stack

OctaGuard integrates seven industry-standard detection, antivirus, network intrusion, and forensic triage engines inside a single **supervised, privilege-split Go agent (`v3.2.0-unified`)**. Every engine emits normalized alerts into an offline-resilient `queue.jsonl` buffer, uploads via **HMAC-SHA256 replay-protected batches**, and automatically routes into its target SOC module.

|    Phase    | Engine                 | Primary Purpose                                   | Integration Method                                                                  | Target Module         | Telemetry Tag   |
| :---------: | :--------------------- | :------------------------------------------------ | :---------------------------------------------------------------------------------- | :-------------------- | :-------------- |
| **Phase 1** | **Sigma**              | Log & event correlation with MITRE ATT&CK rules   | Embedded pure-Go YAML compiler & rule evaluator (hot-reloadable, 6 built-in rules)  | MITRE ATT&CK          | `SIGMA ALERT`   |
| **Phase 1** | **osquery**            | SQL OS instrumentation & configuration drift      | Managed daemon/CLI adapter with strict read-only `SELECT` guard & 5 drift packs     | Endpoints & CVEs      | `OSQUERY DRIFT` |
| **Phase 2** | **Suricata**           | Host-based NIDS & deep packet alert ingestion     | Rotation-safe, checkpointed `eve.json` sidecar tailer (Win / macOS / Linux)         | Network Map           | `SURICATA NIDS` |
| **Phase 2** | **Falco**              | eBPF kernel, container & syscall runtime security | Checkpointed JSON stream tailer capturing container/process evidence (Linux)        | MITRE ATT&CK          | `FALCO EBPF`    |
| **Phase 3** | **YARA-X**             | Malware pattern matching on files & droppers      | Build-tagged static C-API/FFI binding (`libyara_x_capi`) with pure-Go fallback stub | Malware & Brute Force | `YARAX MATCH`   |
| **Phase 3** | **ClamAV**             | Signature-based commodity malware scanning        | Native `clamd` Unix/TCP socket client (`zPING`, `zVERSION`, chunked `zINSTREAM`)    | Malware & Brute Force | `CLAMAV HIT`    |
| **Phase 4** | **Velociraptor (VQL)** | On-demand live forensic artifact collection       | Shell-free runner with **strict artifact allowlist**, JSON/JSONL parsing & timeout  | File Integrity Mon.   | `VQL TRIAGE`    |

### Unified Control-Plane API Surface

| Endpoint                                                         | Security                   | Purpose                                                                                                  |
| :--------------------------------------------------------------- | :------------------------- | :------------------------------------------------------------------------------------------------------- |
| `POST /api/agent/alerts`                                         | **HMAC-SHA256 + Nonce**    | Ingests normalized alerts and live health heartbeats from all 7 engines                                  |
| `GET /api/agent/bundles/unified`                                 | **SHA-256 + HMAC-SHA256**  | Signed configuration bundle uniting Phases 1–4 rules, drift packs, sensors, scanners & VQL allowlist     |
| `GET /api/agent/bundles/phase1` · `phase2` · `phase3` · `phase4` | **SHA-256 + HMAC-SHA256**  | Backward-compatible per-phase signed bundles for staged rollouts                                         |
| `GET /api/engines/status`                                        | **RBAC / Org-Scoped Auth** | Live fleet health matrix, active host counts per engine, and recent alerts                               |
| `POST /api/endpoints/:id/action`                                 | **RBAC + HMAC-SHA256**     | Dispatches containment commands plus on-demand `yarax_scan`, `clamav_scan`, and allowlisted `vql_triage` |

### Supervision & Resilience Guarantees

- **Graceful Degradation:** Optional external engines (`osquery`, `Suricata`, `Falco`, `YARA-X`, `ClamAV`, `Velociraptor`) cleanly report `unavailable` when absent instead of crash-looping the agent.
- **Panic Recovery & Backoff:** Every engine executes in an isolated goroutine supervised with exponential restart backoff and automatic panic recovery.
- **Alert Storm Deduplication:** Rolling 60-second fingerprint deduplication suppresses noisy repeats while preserving unique process, path, port, and host evidence.
- **Rotation-Safe Checkpointing:** Persistent byte-offset markers survive log rotation and agent restarts without duplicating or losing events.
- **Strict Injection Guards:** Read-only `SELECT`-only osquery guard, shell-free Velociraptor execution against a fixed artifact allowlist, and traversal-safe remote scan paths.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `03` // Security Modules

All **15 modules** are organized across four tactical defense domains, individually gated by role and per-user menu permissions.

### Observe — Visibility & Threat Hunting

| Module                    | Tactical Capabilities                                                                                                                                                                     |
| :------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Dashboard Overview**    | Customizable drag-and-drop widget grid (saved per user), interactive Recharts telemetry, radial posture gauges, live topographic mesh map, severity waves, and urgent quarantine banners  |
| **Network Map & Scanner** | Interactive ARP/TCP topology map, **Suricata NIDS** alert stream, rogue device isolation, open-port inspection, trust allow/block toggles, and LAN ICMP/TCP probes                        |
| **Analytics & SLA**       | Mean Time to Detect/Respond (MTTD/MTTR) KPIs, containment ratios, weekly block trends, and fleet SLA adherence charts                                                                     |
| **MITRE ATT&CK Matrix**   | Technique hunting matrix aggregating **Sigma** and **Falco eBPF** alerts mapped to adversary tactics (`T1003`, `T1021.004`, `T1059`, `T1078`, `T1110.001`, `T1187`, `T1548`, `T1574.001`) |

### Protect — Zero-Trust Defense

| Module                          | Tactical Capabilities                                                                                                                                                                                         |
| :------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Endpoints & CVEs**            | Cross-platform fleet inventory (Windows, macOS, Linux), **osquery SQL drift tracking**, LAN Static / Go Agent / Browser Probe modes, smart CSV/TSV/Excel/JSON bulk import, CVE remediation, and live warnings |
| **Zero-Trust USB Control**      | Real-time USB quarantine queue — Approve (R/W), Allow Read-Only, Block/Eject, and serial-number allowlist rules                                                                                               |
| **Web Blocker & Phishing Scan** | DNS/hosts policy engine, toggleable threat category feeds, SSRF-safe URL phishing reputation scanner, and Chrome/Edge Manifest V3 extension sync                                                              |
| **Email Shield**                | SPF, DKIM, and DMARC telemetry monitoring, phishing trend visibility, and suspicious message quarantine                                                                                                       |

### Respond — Containment, Malware & Live Forensics

| Module                        | Tactical Capabilities                                                                                                                                                                                                                                 |
| :---------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Malware & Brute Force**     | **YARA-X** and **ClamAV `INSTREAM`** hit feeds, ransomware shield posture, quarantined threat records, and brute-force defense controls                                                                                                               |
| **Malicious IOC Intel**       | Centralized hashes, IPs, and domains blocklist with automatic STIX/TAXII feed ingestion and fleet propagation                                                                                                                                         |
| **File Integrity Mon. (FIM)** | SHA-256 baseline tracking on critical paths paired with **Velociraptor VQL** live forensic artifact triage and drift approval workflows                                                                                                               |
| **Remote PC Control**         | **Unified Detection Engines panel (Phases 1–4)** plus HMAC-SHA256 replay-resistant operations — on-demand **YARA-X Scan**, **ClamAV Scan**, **VQL Triage**, isolate/reconnect host, lock screen, restart/shutdown countdown, and live PID termination |

### Govern — Compliance, Access & Operations

| Module                           | Tactical Capabilities                                                                                                                                                                                                                                                                                          |
| :------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Conf. Assessment (CIS)**       | Automated CIS benchmark hardening posture checks with guided remediation and one-click hardening actions                                                                                                                                                                                                       |
| **Reports Studio & Audit Chain** | **7 executive & compliance reports** exported in **Excel (`.xlsx`)**, **PDF (`.pdf`)**, and **PowerPoint (`.pptx`)** (logged as `REPORT_DOWNLOADED`), scheduled delivery rules, CEF/RFC 5424 SIEM export, and tamper-evident SHA-256 ledger verification                                                       |
| **Users & Settings**             | Complete operator lifecycle: create users, **auto-assigned editable User IDs**, **strict 12+ char passwords** + CSPRNG generator, **active/inactive toggle**, admin password reset, granular **role + per-menu RBAC**, **Activity Monitor**, **RFC 6238 TOTP 2FA**, and workspace branding/typography settings |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `04` // Architecture

```mermaid
flowchart TB
    subgraph Endpoint["Endpoint Fleet (Windows · macOS · Linux)"]
        direction LR
        subgraph Worker["Unprivileged Go Worker"]
            direction TB
            P1["Phase 1: Sigma · osquery"]
            P2["Phase 2: Suricata · Falco"]
            P3["Phase 3: YARA-X · ClamAV"]
            P4["Phase 4: Velociraptor (VQL)"]
            MGR["Engine Manager · Dedup · queue.jsonl"]
            P1 & P2 & P3 & P4 --> MGR
        end
        PARENT["Privileged Parent Adapter<br/>USB · Firewall · Containment"]
        EXT["Browser Extension (MV3)"]
        Worker <-->|"Local IPC (Allowlisted)"| PARENT
    end

    subgraph Plane["OctaGuard Control Plane"]
        API["Express + WebSocket (ws)<br/>HMAC Verifier · Bundle Signer"]
        UI["Command Console<br/>React 19 · Tailwind v4 · Dark Cyber-SOC"]
        DB[("Persistence Layer<br/>PostgreSQL · SQLite WAL · Firestore")]
        SIEM["External SIEM & Webhooks<br/>CEF · RFC 5424 · STIX · Slack · Teams"]
    end

    MGR <-->|"Signed Alerts & Bundles<br/>HMAC-SHA256 + Nonce"| API
    EXT -->|"URL Policy Sync"| API
    UI <-->|"REST + Live WS"| API
    API <--> DB
    API -->|"Signed Exports & Alerts"| SIEM
```

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `05` // Security Model

OctaGuard is hardened by design across authentication, agent IPC, transport, execution, and immutable auditing:

- **Blank-by-Default Login Form:** Sign-in inputs never prefill credentials automatically — values stay empty unless entered manually or supplied by the browser's password manager.
- **Strict Password Policy:** Client and server enforce **minimum 12 characters** containing uppercase, lowercase, numeric, and special characters, stored with per-user random salted **`scrypt`** hashes and timing-safe verification.
- **CSPRNG Password Generator:** Generates cryptographically random compliant passwords during operator onboarding or reset with one-click copy and visibility toggles.
- **Immediate Session & WebSocket Revocation:** Deactivating a user, resetting their password, or renaming their User ID immediately revokes active `jti` session tokens and closes live WebSocket sessions.
- **RFC 6238 TOTP 2FA & Recovery Codes:** QR enrollment URI generation, time-windowed 6-digit verification, single-use recovery codes, and per-session revocation controls.
- **Privilege-Split Agent Architecture:** Isolates the privileged OS enforcement adapter from the unprivileged parser/network/engine worker behind a strict IPC allowlist.
- **HMAC-SHA256 Replay-Resistant Signing:** Both remote containment/triage commands and inbound detection alert batches carry HMAC-SHA256 signatures, UTC timestamps, and unique nonces.
- **Append-Only SHA-256 Audit Ledger:** Every critical action — logins, USB decisions, remote commands, forensic triage dispatches, settings updates, RBAC changes, password resets, and **report downloads** — is sequentially hash-chained with live tamper detection.
- **Injection & SSRF Guards:** Outbound webhooks block loopback, RFC 1918, metadata (`169.254.169.254`), and non-HTTP schemes; osquery permits read-only `SELECT` only; Velociraptor accepts strictly allowlisted artifact IDs; remote scan paths reject traversal and shell metacharacters; CEF/Syslog exports strip CRLF sequences.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `06` // RBAC & User Lifecycle

Operators are managed directly inside **Users & Settings → Users & RBAC**:

- **Auto-Assigned Editable User ID:** Clean generated IDs (`usr_<hex>`) with inline editing validated against `^[a-zA-Z0-9._-]{3,40}$` and uniqueness checks.
- **Active / Inactive Lifecycle:** Suspend operators without losing historical audit trails; self-deactivation and `super_admin` lockout are prevented server-side.
- **Per-Menu Access Control:** Assign any subset of the 15 SOC menus independently of default roles; restricted views stay hidden and route-blocked.
- **Activity Monitor:** Organization-scoped searchable stream filterable by **operator**, **category** (`Logins & 2FA`, `Report Downloads`, `Settings & Policy`, `RBAC & Users`, `USB / Remote / Response`), and free-text query.

| Capability                                             | `super_admin` | `tenant_admin` | `soc_analyst` | `auditor` | `home_user` |
| :----------------------------------------------------- | :-----------: | :------------: | :-----------: | :-------: | :---------: |
| Cross-organization switcher                            |      ✅       |       —        |       —       |     —     |      —      |
| Manage users, IDs, passwords & menus                   |      ✅       |    ✅ (org)    |       —       |     —     |      —      |
| View Activity Monitor                                  |      ✅       |    ✅ (org)    |       —       |     —     |      —      |
| Manage endpoints & bulk import                         |      ✅       |       ✅       |       —       |     —     |      —      |
| Approve/eject USB, isolate hosts & trigger scans/VQL   |      ✅       |       ✅       |      ✅       |     —     |      —      |
| Remediate vulnerabilities                              |      ✅       |       ✅       |      ✅       |     —     |      —      |
| Export compliance reports (`.xlsx` / `.pdf` / `.pptx`) |      ✅       |       ✅       |       —       |    ✅     |      —      |
| Manage org security policies & webhooks                |      ✅       |       ✅       |       —       |     —     |      —      |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `07` // Console UX & Performance

- **Floating Command Dock:** Full-viewport SOC canvas with hover flyouts, colorful animated module icons, and a kinetic **OctaGuard launcher** that orbits and pauses smoothly on hover/click.
- **Keyboard-First Command Palette:**

|    Shortcut     | Action                                                                                      |
| :-------------: | :------------------------------------------------------------------------------------------ |
| `Ctrl+G` / `⌘G` | Toggle **OctaGuard Command Matrix** (all 15 modules)                                        |
| `Ctrl+S` / `⌘S` | Open **Spotlight Global Search** (modules, endpoints, IPs, MACs, CVEs, USBs, quick actions) |
|      `Esc`      | Dismiss active overlay, modal, or flyout                                                    |

- **Draggable Per-User Dashboard:** Reorder widgets, resize widths (`1/4`, `1/3`, `1/2`, `2/3`, `Full`), hide/restore panels, or switch presets — persisted per user.
- **Web Audio Engine & Scroll Progress:** Fixed bottom-right **Sound & Ambient Music** toggle (zero external MP3 dependencies, separate Music & UI SFX controls + volume slider) paired with a circular scroll-progress **Go to Top** control.
- **Performance Engineering:** Code-split lazy-loaded modules (keeping heavy `xlsx`/`jspdf`/`pptxgenjs` bundles out of the initial load), passive `requestAnimationFrame`-throttled scroll handlers, GPU-composited animations, memoized org-scoped selectors, and `prefers-reduced-motion` support.
- **Dual Theme & Installable PWA:** Complete **Dark Cyber-SOC** and crisp **Light Mode** palettes using `@custom-variant dark`, plus offline-capable service worker registration.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `08` // Ecosystem & Integrations

- **Unified Go Agent (`v3.2.0-unified`):** Single cross-platform binary for Windows, macOS, and Linux orchestrating all 7 detection & forensic engines.
- **Manifest V3 Browser Extension (`public/extension/`):** Chrome & Edge real-time web phishing/domain blocking synced with the control plane.
- **Zero-Install Onboarding (`/enroll`):** Self-service PWA enrollment portal for browser-managed endpoints.
- **Smart Auto-Import:** Accepts messy CSV, TSV, Excel (`.xlsx`/`.xls`), or JSON inventories — auto-maps headers, classifies asset types, and ingests in safe 200-row batches.
- **Automated Report Scheduling & Webhooks:** Weekly/monthly PDF or Excel deliveries and critical incident notifications to Slack, Microsoft Teams, or PagerDuty.
- **SIEM / Syslog & STIX/TAXII:** Exports the SHA-256 audit ledger in CEF or RFC 5424 Syslog formats and synchronizes live IOC feeds.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `09` // Deployment Targets

OctaGuard supports cloud-managed, containerized, single-node, and air-gapped on-premises topologies with zero mandatory external SaaS lock-in.

| Target                     | Best For                        | Architecture                                                                     |
| :------------------------- | :------------------------------ | :------------------------------------------------------------------------------- |
| **Railway Cloud**          | Managed production hosting      | Containerized control plane + **PostgreSQL** (`PERSISTENCE_DRIVER=postgres`)     |
| **Docker Compose**         | Self-hosted enterprise servers  | **PostgreSQL** + **OctaGuard Control Plane** + **Caddy automatic HTTPS**         |
| **Single-Node Appliance**  | Isolated labs or branch offices | Node.js `22 LTS` with built-in **SQLite WAL** persistence                        |
| **Clean Mode (Zero-Data)** | Fresh client & QC deployments   | Zero demo seed data, hidden autofill cards, browser-based first-run Setup Wizard |

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `10` // Quality & Verification Coverage

OctaGuard ships with automated unit and end-to-end verification suites covering both the control plane and the unified agent engines:

- **Security & RBAC Suite:** Per-user salted `scrypt`, strict 12+ char passwords, RFC 6238 TOTP & recovery codes, SSRF blocking, IPv4 validation, CRLF-safe CEF/Syslog, 5-role RBAC, editable User IDs, revocation, and SHA-256 audit hash-chain tamper detection.
- **Phase 1 Engine Suite:** Sigma YAML parsing, boolean/modifier evaluation, osquery read-only SQL guards, drift detection, HMAC alert batch verification, and org isolation.
- **Phase 2 Engine Suite:** Rotation-safe checkpointed tailing, Suricata `eve.json` severity mapping, Falco eBPF container/syscall evidence extraction, and signed Phase 2 bundles.
- **Phase 3 & 4 Unified Engine Suite:** YARA-X rule matching & SHA-256 evidence, real TCP mock `clamd` (`zPING`, `zVERSION`, chunked `zINSTREAM`, EICAR detection), Velociraptor VQL allowlist rejection & JSONL parsing, all 7 engine summary counters, signed unified bundles, and triage remote-action validation.
- **End-to-End Regression Suite:** Playwright workflows exercising authentication, navigation, module permissions, and console integrity.

<img src="./public/octaguard-divider.svg" alt="" width="100%" />

## `11` // Documentation & Design System

- **[Interactive Guidebook (`docs/OCTAGUARD_GUIDEBOOK.html`)](./docs/OCTAGUARD_GUIDEBOOK.html)** — Illustrated manual with embedded walkthrough video, dock simulator, CSV template, and RBAC matrix _(served live at `/guidebook`)_.
- **[Downloadable PDF Guidebook (`public/octaguard-v3-guidebook.pdf`)](./public/octaguard-v3-guidebook.pdf)** — Print-ready A4 edition for client IT teams and executives.
- **[Walkthrough Video (`public/octaguard-v3-walkthrough.mp4`)](./public/octaguard-v3-walkthrough.mp4)** — 1280×720 H.264 MP4 overview of Clean Mode, Smart Import, LAN Discovery & Defense.
- **[Operational Handbook (`docs/GUIDEBOOK.md`)](./docs/GUIDEBOOK.md)** — Quick-reference operational manual.
- **[Screenshot Lightbox Viewer (`docs/GALLERY.html`)](./docs/GALLERY.html)** — Animated carousel viewer with keyboard navigation.

### Official Dark Cyber-SOC + Purple Accent Palette

Incident Red, Shield Green, and Warning Amber remain **strictly isolated** from the purple brand hue so SOC analysts immediately distinguish active compromises from platform chrome.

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
    <th align="left">&nbsp;◈&nbsp; Detection Stack</th>
    <th align="left">&nbsp;◈&nbsp; Documentation</th>
    <th align="left">&nbsp;◈&nbsp; Command Palette</th>
  </tr>
  <tr>
    <td valign="top" align="left">
      <sub>
        <a href="#01--why-octaguard">Overview &amp; Highlights</a><br/>
        <a href="#03--security-modules">15 SOC Modules</a><br/>
        <a href="#04--architecture">System Architecture</a><br/>
        <a href="#06--rbac--user-lifecycle">RBAC &amp; User Lifecycle</a>
      </sub>
    </td>
    <td valign="top" align="left">
      <sub>
        <a href="#02--unified-detection-stack">P1: Sigma &amp; osquery</a><br/>
        <a href="#02--unified-detection-stack">P2: Suricata &amp; Falco</a><br/>
        <a href="#02--unified-detection-stack">P3: YARA-X &amp; ClamAV</a><br/>
        <a href="#02--unified-detection-stack">P4: Velociraptor (VQL)</a>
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
  <img src="https://img.shields.io/badge/RELEASE-v3.2.0--UNIFIED-8B5CF6?style=flat-square&labelColor=12101C" alt="v3.2.0 Unified" />
  <img src="https://img.shields.io/badge/STATUS-PRODUCTION_READY-10B981?style=flat-square&labelColor=022C22" alt="Production Ready" />
  <img src="https://img.shields.io/badge/AUDIT-SHA--256_CHAINED-8B5CF6?style=flat-square&labelColor=12101C" alt="SHA-256 Chained" />
  <img src="https://img.shields.io/badge/SIGNING-HMAC--SHA256-6366F1?style=flat-square&labelColor=12101C" alt="HMAC-SHA256 Signed" />
</p>

<p>
  <img src="https://img.shields.io/badge/HEALTHY-COMPLIANT-10B981?style=flat-square&labelColor=022C22" alt="Healthy / Compliant" />
  <img src="https://img.shields.io/badge/WARNING-ISOLATED_%2F_PENDING-F59E0B?style=flat-square&labelColor=451A03" alt="Isolated / Pending" />
  <img src="https://img.shields.io/badge/CRITICAL-COMPROMISED-EF4444?style=flat-square&labelColor=450A0A" alt="Critical / Compromised" />
</p>

<br/>

<sub>
  <strong>OctaGuard Endpoint Security v3.2.0-unified</strong> &nbsp;◈&nbsp; Engineered by <strong>Octesy Security</strong> &nbsp;◈&nbsp; 7-Engine Unified EDR · Network Defense · Live DFIR · Zero-Trust Control Plane<br/>
  <em>Clarity under pressure. Zero blind spots across every endpoint, socket, artifact, and operator action.</em>
</sub>

</div>
