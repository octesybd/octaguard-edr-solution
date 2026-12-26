# OctaGuard v3.0.0 Official Guidebook & Training Manual

<div align="center">

<img src="../public/octaguard-hero.svg" alt="OctaGuard v3.0.0 — Enterprise EDR, Network Defense &amp; Zero-Trust Control Plane" width="100%" />

**Version 3.0.0** · **Interactive HTML (`/guidebook`)** · **[Download PDF](../public/octaguard-v3-guidebook.pdf)** · **[Download Walkthrough Video (MP4)](../public/octaguard-v3-walkthrough.mp4)**

</div>

<img src="../public/octaguard-divider.svg" alt="" width="100%" />

## What's New in v3.0.0

1. **Clean Mode (`CLEAN_MODE=true` / `SEED_DEMO_DATA=false`) + First-Run Setup Wizard** — Zero demo data for every new customer; 2-step wizard creates Organization #1 and Super Admin #1 automatically and locks after setup.
2. **Smart CSV / Excel Auto-Import & Categorizer** — Accepts `.csv`, `.tsv`, `.xlsx`, `.xls`, and `.json`, auto-maps messy headers, chunks files larger than 200 rows sequentially, and classifies devices into `server`, `workstation`, `printer`, `network_gear`, `camera`, `mobile`, and `rogue`.
3. **Real LAN Subnet Auto-Discovery** — Safely scans RFC1918 private subnets (`/24`–`/30`, max 254 hosts) with bounded TCP probes, ARP lookup, MAC OUI vendor detection, reverse DNS, and one-click registration.
4. **Persistent On-Prem Database + Docker Compose** — Built-in SQLite WAL (`data/octaguard.db`) by default, automatic PostgreSQL 16 switching via `DATABASE_URL`, and one-command `docker compose up -d --build` with Caddy internal TLS on port `8443`.
5. **Deep Obsidian Live Backdrop & Hardened Setup Boot** — Toggleable 30fps radar/aurora backdrop (`Ambience & Audio` console), `no-store` setup-status API, and Workbox `NetworkOnly` rules for `/api/` and `/ws`.

---

## 1. Clean Zero-Data Onboarding

<img src="../public/guidebook/setup-wizard.jpg" alt="OctaGuard First-Run Setup Wizard" width="100%" />

### Windows PowerShell
```powershell
Remove-Item -Force -ErrorAction SilentlyContinue data\octaguard.db, data\octaguard.db-shm, data\octaguard.db-wal
$env:CLEAN_MODE="true"
$env:SEED_DEMO_DATA="false"
$env:HIDE_DEMO_LOGIN="true"
npm start
```

### Linux / macOS
```bash
rm -f data/octaguard.db*
CLEAN_MODE=true SEED_DEMO_DATA=false HIDE_DEMO_LOGIN=true npm start
```

### Separate Demo Database for Sales Pitches
```bash
CLEAN_MODE=false SQLITE_PATH=./data/octaguard-demo.db npm start
```

Open `http://localhost:3000` (or `https://<SERVER-IP>:8443`) to complete the 2-step **Setup Wizard**:
1. **Organization & Subnet** — Name, segment (`enterprise` / `smb` / `home`), private LAN CIDR, optional white-label name.
2. **First Super Admin** — Full name, username, email, and strict 12+ character password (or click **Generate**).

---

## 2. Smart CSV / Excel Auto-Import

<img src="../public/guidebook/smart-import.jpg" alt="Smart Auto-Import & Asset Categorizer" width="100%" />

Navigate to **Endpoints & CVEs → Bulk Import → Upload CSV / Excel / JSON**.

| Column | Required | Example | Purpose |
| :--- | :--- | :--- | :--- |
| `hostname` | Yes | `FIN-LAPTOP-01` | Device / computer name |
| `ip` | Yes | `192.168.10.25` | IPv4 LAN address |
| `mac` | Recommended | `00:1B:44:11:3A:B7` | Hardware address for vendor detection |
| `os` | Recommended | `Windows 11 Pro 24H2` | OS or firmware version |
| `owner` | Optional | `Amina Rahman` | Assigned custodian |
| `department` | Optional | `Finance` | Branch or department |
| `connection_mode` | Optional | `agent` | `agent`, `static_lan`, or `browser_probe` |
| `role` | Optional | `workstation` | Optional category hint |
| `open_ports` | Optional | `443,3389` | Comma-separated TCP ports |
| `vendor` | Optional | `Dell` | Hardware manufacturer |
| `notes` | Optional | `HQ Floor 3 Desk 12` | Location or asset tag |

---

## 3. Real LAN Subnet Auto-Discovery

<img src="../public/guidebook/lan-discovery.jpg" alt="Real RFC1918 LAN Auto-Discovery" width="100%" />

Navigate to **Network Map & Scanner → Real LAN Auto-Discovery**:
1. Pick a detected local private IPv4 interface or enter a `/24`–`/30` CIDR (`10.x`, `172.16–31.x`, `192.168.x`).
2. Click **Scan Subnet** to run bounded TCP probes across 16 curated ports, ARP inspection, reverse DNS, and OUI vendor classification.
3. Enable **Auto-register discovered devices** to populate both Network Map and Endpoints in one click.

---

## 4. Complete 15-Module Guide

<img src="../public/guidebook/defense-plane.jpg" alt="OctaGuard Zero-Trust Defense Plane" width="100%" />

- **Observe:** Dashboard Overview (draggable grid), Network Map & Scanner, Analytics & SLA, MITRE ATT&CK Matrix.
- **Protect:** Endpoints & CVEs, Zero-Trust USB Control, Web Blocker & Phishing Scan, Email Shield.
- **Respond:** Malware & Brute Force, Malicious IOC Intel (STIX/TAXII), File Integrity Monitoring (FIM), Remote PC Control.
- **Govern:** Conf. Assessment (CIS), Reports Studio & Audit Chain (`.xlsx`, `.pdf`, `.pptx`, CEF/Syslog), Users & Settings (RBAC, TOTP 2FA, Activity Monitor).

### Keyboard Shortcuts
- **`Ctrl+G` / `⌘G`** — 15-Module Command Matrix
- **`Ctrl+S` / `⌘S`** — Spotlight Global Search
- **`Esc`** — Close active modal or flyout

---

## 5. Roles & RBAC Matrix

| Capability | `super_admin` | `tenant_admin` | `soc_analyst` | `auditor` | `home_user` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Cross-organization switcher & org creation | Yes | — | — | — | — |
| Manage users, editable User IDs, passwords & menus | Yes | Org | — | — | — |
| View Activity Monitor | Yes | Org | — | — | — |
| Endpoints CRUD, Smart Import & LAN Discovery | Yes | Yes | — | — | — |
| Approve / eject USB & isolate / control hosts | Yes | Yes | Yes | — | — |
| Remediate CVEs & CIS hardening checks | Yes | Yes | Yes | — | — |
| Export XLSX / PDF / PPTX compliance reports | Yes | Yes | — | Yes | — |
| Policies, webhooks, SIEM & STIX feeds | Yes | Yes | — | — | — |

---

## 6. On-Prem Docker Compose & Agent Ecosystem

```bash
cp .env.example .env
docker compose up -d --build
# Browse HTTPS: https://<SERVER-IP>:8443
# Browse HTTP:  http://<SERVER-IP>:3000
```

- **Zero-Install `/enroll` Portal** — Share `https://<host>/enroll?token=octg_...` for BYOD/Chromebook onboarding.
- **Go Privilege-Split Agent** — Build from `agents/octaguard-agent/` for Windows, macOS, and Linux.
- **Chrome / Edge MV3 Extension** — Load unpacked from `public/extension/`.

---

## 7. Downloads & Viewer

- **Interactive HTML Guidebook:** Open `/guidebook` in the running app or `docs/OCTAGUARD_GUIDEBOOK.html` locally.
- **Printable PDF Guidebook:** `public/octaguard-v3-guidebook.pdf` (`/octaguard-v3-guidebook.pdf`).
- **Shareable Walkthrough Video (MP4):** `public/octaguard-v3-walkthrough.mp4` (`/octaguard-v3-walkthrough.mp4`).
