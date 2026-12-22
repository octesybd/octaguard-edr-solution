# OctaGuard Web Shield — Chrome & Edge Extension (Manifest V3)

This folder contains the ready-to-load **Manifest V3** browser extension for real-time phishing detection, domain blocking (`declarativeNetRequest`), and browser endpoint heartbeat sync.

## Load Unpacked (Chrome / Edge / Brave)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Toggle **Developer mode** ON (top-right).
3. Click **Load unpacked** and select this `public/extension` directory.
4. Click the **OctaGuard Web Shield** icon in your toolbar, enter your OctaGuard **Control Plane URL** and enrolled **Endpoint ID** (from `/enroll`), and click **Save & Sync**.

## Included Safeguards

- Declarative Net Request rules block known phishing/mining domains at the network layer.
- Content script checks hostnames locally and displays a dismissible warning banner on lookalike phishing lures.
- Background alarm sends lightweight browser heartbeats every 5 minutes when paired.
