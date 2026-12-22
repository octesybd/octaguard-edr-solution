<div align="center">

<!-- Minimal 8-Blade Kinetic OctaGuard Mark -->
<svg width="72" height="72" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="og1" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34D399"/>
      <stop offset="100%" stop-color="#10B981"/>
    </linearGradient>
    <linearGradient id="og2" x1="64" y1="0" x2="0" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#10B981"/>
      <stop offset="100%" stop-color="#047857"/>
    </linearGradient>
  </defs>
  <g transform="translate(32,32)">
    <path d="M 4,-26 L 17,-18 L 10,-6 L 2,-14 Z" fill="url(#og1)"/>
    <path d="M 21,-15 L 26,0 L 14,5 L 11,-7 Z" fill="url(#og2)"/>
    <path d="M 24,8 L 14,22 L 4,14 L 11,4 Z" fill="url(#og1)"/>
    <path d="M 9,25 L -6,26 L -5,14 L 6,13 Z" fill="url(#og2)"/>
    <path d="M -11,24 L -23,12 L -14,3 L -5,12 Z" fill="url(#og1)"/>
    <path d="M -25,6 L -24,-10 L -12,-7 L -13,5 Z" fill="url(#og2)"/>
    <path d="M -20,-15 L -7,-25 L -1,-14 L -11,-7 Z" fill="url(#og1)"/>
    <path d="M -1,-26 L 12,-23 L 7,-12 L -2,-15 Z" fill="url(#og2)"/>
    <circle r="7.5" fill="#0B0E11" stroke="#34D399" stroke-width="1.5"/>
    <circle r="3" fill="#34D399"/>
  </g>
</svg>

# OctaGuard

**Multi-Tenant Endpoint Detection, Network Security, Zero-Trust USB Control & Remote Containment**

*Powered by Octesy*

[![React](https://img.shields.io/badge/React-19-10B981?style=flat-square&logo=react&logoColor=white)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-7-34D399?style=flat-square&logo=typescript&logoColor=0B0E11)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v4-10B981?style=flat-square&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Express + WS](https://img.shields.io/badge/Control_Plane-Express_%2B_WebSocket-F59E0B?style=flat-square&logo=node.js&logoColor=0B0E11)](https://expressjs.com/)
[![Firebase](https://img.shields.io/badge/Persistence-Firestore_%2B_Auth-F97316?style=flat-square&logo=firebase&logoColor=white)](https://firebase.google.com/)
[![Go Agent](https://img.shields.io/badge/Agent-Go_1.22%2B-10B981?style=flat-square&logo=go&logoColor=white)](https://go.dev/)

</div>

---

## Overview

**OctaGuard** (`OctaGuard • Powered by Octesy`) is a full-stack, multi-tenant cybersecurity command console built for MSPs, corporate SOC teams, and personal home/office networks. It replaces cluttered legacy sidebars with a **Floating Command Dock** featuring hover sub-menus, a **4-Domain Command Matrix (`⌘G`)**, and **Spotlight Global Search (`⌘K`)**.

### Key Highlights

- **14 Security Modules** organized across 4 domains:
  - **Observe:** Dashboard Overview (interactive Recharts + MITRE matrix + Network Map), Analytics & SLA, MITRE ATT&CK Matrix, File Integrity Monitoring (FIM)
  - **Protect:** Endpoints & CVEs (with manual Static IP / Hostname / MAC registration), Zero-Trust USB Control, Web Blocker & SSRF-Safe URL Scanner, Email Shield (SPF/DKIM/DMARC)
  - **Respond:** Malware & Brute Force Defense, Malicious IOC Intel, Remote PC Control (isolate, lock, restart, signed kill commands)
  - **Govern:** CIS Configuration Assessment, Reports Studio (**Excel `.xlsx`**, **PDF `.pdf`**, **PowerPoint `.pptx`** exports across 7 report types), Append-Only SHA-256 Audit Chain
- **Real-Time Control Plane:** Express + `ws` WebSocket server streaming live alerts, admin warning broadcasts (`Send Warning`), and device events to scoped organizations.
- **Enterprise-Grade Hardening:**
  - Salted `scrypt` password hashing + optional 2FA check + rate limiting
  - Replay-resistant **HMAC-SHA256 + timestamp nonce** remote command signing
  - **Append-only SHA-256 hash-chained** `audit_logs` ledger (zero `UPDATE`/`DELETE` routes)
  - **Coalesced in-place heartbeat buffering** (20s batch flush keeps DB writes flat)
- **Privilege-Split Go Endpoint Agent (`agents/octaguard-agent/`):** Single binary supporting self-forking daemon/watchdog supervision separating the privileged OS adapter (USB, hosts/DNS, containment) from the unprivileged WebSocket worker.
- **Custom Octesy Design System:** Zero-red alert palette (`#0B0E11` Obsidian Charcoal, `#14191F` Slate Onyx, `#232B35` Tactical Ash, `#10B981` Cyber Emerald, `#34D399` Matrix Mint, `#F59E0B` Signal Amber, `#F97316` Flare Orange) with switchable Dark Cyber-SOC & Corporate Light modes and OFL typography vibes (`Plus Jakarta Sans` + `IBM Plex Mono`, `Geist`, `IBM Plex Sans` + `Fira Code`).

---

## Architecture

```text
┌────────────────────────────────────────────────────────────────────┐
│  src/ — Command Console (React 19 · Vite 8 · Tailwind v4 · Motion) │
│  • Full-viewport canvas + Floating Command Dock w/ hover sub-menus │
│  • Command Matrix (⌘G) · Spotlight Search (⌘K) · Reports Studio    │
└───────────────────────────┬────────────────────────────────────────┘
                            │ HTTPS REST + WebSocket (ws://localhost:3000)
┌───────────────────────────▼────────────────────────────────────────┐
│  server.ts + server/ — Real-Time Control Plane (Express + ws)      │
│  • Multi-tenant RBAC (Super Admin, Tenant Admin, Home/Pro User)    │
│  • HMAC-SHA256 signed commands · SHA-256 hash-chained audit logs   │
│  • 20s coalesced heartbeat flush · SSRF-safe URL phishing scanner  │
└──────────────┬──────────────────────────────────┬──────────────────┘
               │                                  │
┌──────────────▼──────────────┐    ┌──────────────▼──────────────────┐
│  Firebase (Firestore/Auth)  │    │  agents/octaguard-agent/ (Go)   │
│  • Rules & schema blueprint │    │  • Privileged parent adapter    │
│  • Multi-tenant persistence │    │  • Unprivileged WS worker       │
└─────────────────────────────┘    └─────────────────────────────────┘
```

### Project Structure

```text
octaguard/
├── server.ts                  # Unified Express + WebSocket + Vite entry point
├── server/
│   ├── security.ts            # scrypt auth, sessions, HMAC signing, audit chain verify
│   ├── store.ts               # Multi-tenant store & 20s heartbeat coalescing
│   └── urlScanner.ts          # SSRF-safe static URL reputation & phishing analyzer
├── src/
│   ├── App.tsx                # App shell, WS sync, dock & modal orchestration
│   ├── components/
│   │   ├── CommandNavigation.tsx  # FloatingCommandDock, hover sub-menus, ⌘G & ⌘K
│   │   ├── LoginScreen.tsx        # Constellation canvas login + 1-click demo autofill
│   │   ├── OctaGuardLogo.tsx      # 8-blade kinetic emblem & boot loader
│   │   ├── AddEndpointModal.tsx   # Manual static endpoint registration
│   │   ├── SendWarningModal.tsx   # Broadcast live admin warning messages
│   │   ├── EnrollmentModal.tsx    # Agent enrollment token generator
│   │   └── modules/               # All 14 security dashboard & SOC modules
│   └── lib/
│       ├── api.ts                 # Typed REST client
│       ├── audio.ts               # Critical alert chime synthesizer
│       ├── firebase.ts            # Firebase SDK initialization
│       └── reportGenerator.ts     # Excel (.xlsx), PDF (.pdf) & PPTX (.pptx) engine
├── agents/octaguard-agent/    # Cross-platform Go endpoint agent (go 1.22+)
├── firebase-blueprint.json    # Firestore data schema blueprint
├── firestore.rules            # Firestore security rules
└── package.json               # Unified dependencies & npm scripts
```

---

## Demo Credentials

The login screen includes **1-click autofill** buttons for instant testing:

| Role | Email | Password | Scope |
| :--- | :--- | :--- | :--- |
| **Super Admin (Octesy SOC)** | `admin@octesy.com` | `OctaGuard@2026` | All organizations |
| **Company IT Manager** | `it@dhakafintech.com` | `ClientPass@123` | Dhaka FinTech Ltd. |
| **Home / Pro User** | `home@octaguard.io` | `HomeSafe@123` | Personal Home Network |

---

## Local Setup (VSCode)

### Prerequisites

| Tool | Version | Required? | Purpose |
| :--- | :--- | :--- | :--- |
| **Node.js** | `20 LTS` or `22 LTS` | Yes | Runs Express control plane, WebSocket server & Vite |
| **npm** | `10+` (bundled with Node) | Yes | Installs JS/TS dependencies |
| **Git** | Latest | Yes | Version control & GitHub upload |
| **Go** | `1.22+` | Optional | Only if compiling `agents/octaguard-agent` |

### 1. Install Dependencies

Open the extracted project folder in VSCode, open the integrated terminal (`` Ctrl+` ``), and run:

```bash
npm install
```

### 2. Environment Variables (Optional for Local Dev)

Copy `.env.example` to `.env` if you want persistent session/HMAC secrets across server restarts:

```bash
cp .env.example .env
```

Variables read by the server:

```env
PORT=3000
NODE_ENV=development
SESSION_SECRET=replace-with-a-random-32-byte-hex-string
AGENT_HMAC_SECRET=replace-with-another-random-32-byte-hex-string
```

> If `SESSION_SECRET` and `AGENT_HMAC_SECRET` are omitted locally, `server/security.ts` automatically generates secure random keys at startup.

### 3. Run Locally

```bash
npm run dev
```

Open **http://localhost:3000** in your browser. Both the React Command Console and the Express + WebSocket API run together on port `3000`.

### 4. Verify & Build

```bash
npm run lint     # TypeScript type-check (tsc --noEmit)
npm run build    # Production Vite frontend build -> dist/
npm start        # Starts the unified server on port 3000
```

### 5. Cross-Compile the Go Endpoint Agent (Optional)

```bash
cd agents/octaguard-agent
GOOS=windows GOARCH=amd64 go build -o dist/octaguard-agent-windows-amd64.exe .
GOOS=darwin  GOARCH=arm64 go build -o dist/octaguard-agent-darwin-arm64 .
GOOS=linux   GOARCH=amd64 go build -o dist/octaguard-agent-linux-amd64 .
```

---

## Tech Stack

- **Frontend:** `react`, `react-dom`, `framer-motion`, `lucide-react`, `recharts`, `@tailwindcss/vite`, `tailwindcss`
- **Reports Engine:** `xlsx` (Excel), `jspdf` + `jspdf-autotable` (PDF), `pptxgenjs` (PowerPoint)
- **Backend & Real-Time:** `express`, `ws`, `zod`, `dotenv`, `tsx`
- **Persistence & Auth:** `firebase` (Firestore + Auth)
- **Build Tooling:** `vite`, `typescript`, `esbuild`, `autoprefixer`

---

## Publishing to GitHub

```bash
git init
git add .
git commit -m "feat: initial OctaGuard command console & control plane"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

> **Security Tip:** Keep `.env` files out of Git (already excluded by `.gitignore`). Before sharing a public repository, review `firestore.rules` and `firebase-applet-config.json`—add `firebase-applet-config.json` to `.gitignore` if you want to keep your Firebase project identifiers private.

---

## Recommended VSCode Extensions

- **Tailwind CSS IntelliSense** (`bradlc.vscode-tailwindcss`)
- **ES7+ React/Redux/React-Native snippets** (`dsznajder.es7-react-js-snippets`)
- **Prettier - Code formatter** (`esbenp.prettier-vscode`)
- **Go** (`golang.go`) — if working on the endpoint agent

---

<div align="center">

Built by **Octesy** · **OctaGuard End Point Security**

</div>
