# OctaGuard Operator Guidebook & Training Manual

> For the **interactive graphical version** (with live Floating Dock hover simulator, diagrams, and Print-to-PDF support), open **[`docs/OCTAGUARD_GUIDEBOOK.html`](./OCTAGUARD_GUIDEBOOK.html)** in your browser or VSCode Live Preview.

---

## 1. Roles, Demo Accounts & Permissions

| Capability | Super Admin (`admin@octesy.com` / `OctaGuard@2026`) | Company IT Manager (`it@dhakafintech.com` / `ClientPass@123`) | Home / Pro User (`home@octaguard.io` / `HomeSafe@123`) |
| :--- | :---: | :---: | :---: |
| Organization Scope | All Orgs | Own Company Only | Personal Network Only |
| View 14 Modules & Live Charts | Yes | Yes | Yes |
| Export Excel / PDF / PPTX Reports | Yes | Yes | Yes |
| Add / Edit / Remove Static Endpoints | Yes | Yes | Blocked (403) |
| Run Endpoint Health Probe & Inspect | Yes | Yes | Yes |
| Send Live Warning Broadcasts | Yes | Yes | Blocked (403) |
| Verify SHA-256 Audit Chain | Yes | Yes | View Own Logs |

---

## 2. Floating Dock Navigation & Sub-Menus

- **`⌘G` / `Ctrl+G`** — Opens the **14-Module Command Matrix** (4 domains: Observe, Protect, Respond, Govern).
- **`⌘K` / `Ctrl+K`** — Opens **Global Search** across modules, endpoints, static IPs, MAC IDs, CVEs, network devices, USB events, and quick actions.
- Hover any pinned bottom dock icon to reveal its name and sub-menu flyout:

| Dock Icon | Sub-Menus & Quick Actions | What You Monitor / Evaluate |
| :--- | :--- | :--- |
| **OctaGuard Emblem** | Open All 14 Modules, Quick Jumps | Switch across any security domain |
| **Dashboard** | Overview, Analytics & SLA, MITRE ATT&CK Matrix, File Integrity Mon. (FIM) | Risk trends, MTTR, adversary techniques, SHA-256 file drift |
| **Network Map** | Network Map & Scanner, Conf. Assessment (CIS) | Subnet IPs, open TCP ports, rogue MACs, CIS hardening |
| **Endpoints & CVEs** | Endpoints & CVEs, Malware & Brute Force, Remote PC Control, `+ Add Static Endpoint` | Static IPs, MACs, OS encryption, live processes, latency probes, CVE patching, signed remote isolation |
| **USB Control** | USB Device Queue, Simulate USB Insert | Removable media VID/PID, serial allowlists, R/W, Read-Only, Eject |
| **Web Blocker** | Web Blocker & Scanner, Malicious IOC Intel, Email Shield | DNS/hosts blocks, SSRF-safe URL phishing scans, IOCs, SPF/DKIM/DMARC |
| **Reports Studio** | Reports Studio (7 types × XLSX/PDF/PPTX), Audit Chain & Policy | Executive/compliance exports and tamper-evident SHA-256 ledger |

---

## 3. Report Generation (Excel, PDF & PowerPoint)

Open **Reports Studio** from the bottom dock and export any of these **7 report types** in **`.xlsx`**, **`.pdf`**, or **`.pptx`**:

1. **Executive Security Posture**
2. **Incident & Threat Telemetry**
3. **Vulnerability & CVE Assessment**
4. **Endpoint Fleet & Asset Inventory**
5. **Zero-Trust USB & Device Control**
6. **Network Map & Rogue Devices**
7. **Immutable SHA-256 Audit Ledger**

---

## 4. Adding Devices with LAN Static IP or Hostname

You can open **Register LAN / Static Endpoint** from **3 places** (Admin / IT Manager only):

1. Hover the **Endpoints** icon in the bottom dock → click **`+ Add Static Endpoint`**.
2. Go to **Endpoints & CVEs** → click **`+ Add Static Endpoint`** (top-right).
3. Press **`⌘K`** → type **`Add`** → select **Add Static Endpoint**.

**Enhancements included:**
- **MAC ID is optional** — leave blank or click **Auto** to assign a locally-administered MAC (`02:xx:...`) when you only know the LAN Static IP or hostname.
- **Connection Mode** — choose **`LAN Static`**, **`Go Agent`**, or **`Browser Probe`**.
- **Edit in-place** — click the pencil icon on any endpoint row (or inside its slide-over drawer) to update IP, hostname, MAC, OS, department/VLAN, posture, or notes.
- **Health Probe (`Activity` icon)** — tests reachability, refreshes `lastHeartbeatAt`, and records RTT latency.
- **Copy Enroll / Heartbeat Command** — one click inside the endpoint inspection drawer.

---

## 5. Future Roadmap: Using Endpoints From a Browser

Because browsers sandbox OS-level APIs (e.g., USB blocking and kernel process listing require a local privilege-split binary), deploy browser-based endpoint support in progressive layers:

1. **Browser Probe Mode (Available Now):** Register an endpoint with mode `Browser Probe` and send authenticated HTTPS heartbeats every 20s to `POST /api/endpoints/heartbeat`.
2. **Browser Extension (Chrome / Edge MV3):** Enforce phishing/URL blocking, download inspection, and live admin warning banners directly in the browser with zero admin privileges.
3. **One-Click Enrollment Portal (PWA):** Share a signed HTTPS link (`/enroll?token=...`) so users enroll their device, authenticate via SSO/2FA, and optionally download the full Go agent.
4. **Browser Remote Console:** Pair **xterm.js** / **noVNC** / **Apache Guacamole** over WebSocket behind your existing HMAC-SHA256 command signer for clientless remote shells and screens.
