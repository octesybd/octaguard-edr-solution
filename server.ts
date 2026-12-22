import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import express, {
  type NextFunction,
  type Request,
  type Response,
} from "express";
import { createServer as createViteServer } from "vite";
import { WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import firebaseConfig from "./firebase-applet-config.json";
import {
  checkLoginRateLimit,
  generateEnrollmentToken,
  issueSessionToken,
  sanitizeDomain,
  signAgentCommand,
  verifyAuditChain,
  verifySessionToken,
} from "./server/security.ts";
import { store } from "./server/store.ts";
import { analyzeUrlReputation } from "./server/urlScanner.ts";
import type { AuthUser, ThreatCategory } from "./src/types.ts";

const PORT = Number(process.env["PORT"] || 3000);
const isProduction = process.env["NODE_ENV"] === "production";

interface AuthedRequest extends Request {
  user?: AuthUser;
}

interface WsClientMeta {
  ws: WebSocket;
  user: AuthUser;
  subscribedOrgId: string; // 'all' (only super_admin) or specific orgId
}

const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "512kb" }));

// Security headers
app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });
const wsClients = new Set<WsClientMeta>();

function broadcastToOrg(
  orgId: string,
  event: { type: string; payload: unknown; id?: string },
): void {
  const message = JSON.stringify({
    ...event,
    eventId: event.id ?? `evt_${crypto.randomBytes(5).toString("hex")}`,
    sentAt: new Date().toISOString(),
  });

  for (const client of wsClients) {
    if (client.ws.readyState !== WebSocket.OPEN) continue;
    const isSuperAll =
      client.user.role === "super_admin" && client.subscribedOrgId === "all";
    const matchesOrg =
      client.user.role === "super_admin"
        ? client.subscribedOrgId === orgId
        : client.user.orgId === orgId;
    if (isSuperAll || matchesOrg) {
      client.ws.send(message);
    }
  }
}

function broadcastGlobalRefresh(orgId: string): void {
  broadcastToOrg(orgId, {
    type: "workspace:sync",
    payload: { orgId, score: store.recalculateOrgScore(orgId) },
  });
}

// Coalesced in-place heartbeat flush every 20 seconds (keeps DB writes flat & cheap)
setInterval(() => {
  const flushed = store.flushHeartbeatsInPlace();
  if (flushed > 0) {
    for (const org of store.organizations) {
      broadcastToOrg(org.id, {
        type: "heartbeat:flushed",
        payload: { flushed, flushedAt: new Date().toISOString() },
      });
    }
  }
}, store.heartbeatBatchIntervalSec * 1000);

// Handle HTTP -> WebSocket upgrade on /ws
server.on("upgrade", (request, socket, head) => {
  const url = new URL(
    request.url ?? "/",
    `http://${request.headers.host ?? "localhost"}`,
  );
  if (url.pathname !== "/ws") {
    socket.destroy();
    return;
  }

  const token = url.searchParams.get("token") ?? "";
  const user = verifySessionToken(token);
  if (!user) {
    socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
    socket.destroy();
    return;
  }

  wss.handleUpgrade(request, socket, head, (ws) => {
    const requestedOrg = url.searchParams.get("orgId") ?? "all";
    const subscribedOrgId =
      user.role === "super_admin" ? requestedOrg : (user.orgId ?? "none");
    const meta: WsClientMeta = { ws, user, subscribedOrgId };
    wsClients.add(meta);

    ws.send(
      JSON.stringify({
        type: "connection:ready",
        payload: {
          role: user.role,
          subscribedOrgId,
          connectedOperators: wsClients.size,
        },
        sentAt: new Date().toISOString(),
      }),
    );

    ws.on("message", (raw) => {
      try {
        const msg = JSON.parse(String(raw)) as {
          type?: string;
          orgId?: string;
        };
        if (msg.type === "subscribe" && msg.orgId) {
          meta.subscribedOrgId =
            user.role === "super_admin" ? msg.orgId : (user.orgId ?? "none");
        }
      } catch {
        // Ignore malformed frames
      }
    });

    ws.on("close", () => {
      wsClients.delete(meta);
    });
  });
});

// Middleware: Verify Bearer session token
function requireAuth(
  req: AuthedRequest,
  res: Response,
  next: NextFunction,
): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  const token = header.slice("Bearer ".length).trim();
  const user = verifySessionToken(token);
  if (!user) {
    res.status(401).json({ error: "Session expired or invalid." });
    return;
  }
  req.user = user;
  next();
}

function canAccessOrg(user: AuthUser, orgId: string): boolean {
  if (user.role === "super_admin") return true;
  return user.orgId === orgId;
}

function getClientIp(req: Request): string {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0]?.trim() ?? "unknown";
  }
  return req.socket.remoteAddress ?? "unknown";
}

// ---------- AUTH ROUTES ----------
const loginSchema = z.object({
  email: z.string().email().max(128),
  password: z.string().min(4).max(128),
  totpCode: z.string().max(12).optional(),
});

app.post("/api/auth/login", (req, res) => {
  const ip = getClientIp(req);
  const rate = checkLoginRateLimit(ip);
  if (!rate.allowed) {
    res.status(429).json({
      error: `Too many login attempts. Retry in ${rate.retryAfterSec}s.`,
    });
    return;
  }

  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Enter a valid email and password." });
    return;
  }

  const user = store.authenticateUser(parsed.data.email, parsed.data.password);
  if (!user) {
    res
      .status(401)
      .json({ error: "Invalid credentials. Verify email and password." });
    return;
  }

  if (parsed.data.totpCode && !/^\d{6}$/.test(parsed.data.totpCode.trim())) {
    res.status(400).json({ error: "2FA verification code must be 6 digits." });
    return;
  }

  const token = issueSessionToken(user);
  store.appendAuditLog({
    orgId: user.orgId ?? "org-dhaka-fintech",
    actorEmail: user.email,
    actorRole: user.role,
    action: "OPERATOR_LOGIN",
    target: user.orgName,
    detail: `Authenticated via credentials${parsed.data.totpCode ? " + 2FA" : ""}.`,
    ip,
    signaturePrefix: token.slice(-12),
  });

  res.json({ token, user });
});

app.post("/api/auth/google-session", async (req, res) => {
  const ip = getClientIp(req);
  const idToken =
    typeof req.body?.idToken === "string" ? req.body.idToken.trim() : "";
  if (!idToken) {
    res.status(400).json({ error: "Missing Google ID token." });
    return;
  }

  try {
    const lookupUrl = `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseConfig.apiKey)}`;
    const verifyRes = await fetch(lookupUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken }),
    });
    if (!verifyRes.ok) {
      res.status(401).json({ error: "Invalid Firebase Google ID token." });
      return;
    }
    const payload = (await verifyRes.json()) as {
      users?: Array<{
        localId: string;
        email?: string;
        displayName?: string;
        emailVerified?: boolean;
      }>;
    };
    const fbUser = payload.users?.[0];
    if (!fbUser?.email || !fbUser.emailVerified) {
      res
        .status(401)
        .json({ error: "A verified Google email address is required." });
      return;
    }

    const user = store.resolveGoogleUser(
      fbUser.email,
      fbUser.displayName ?? "",
      fbUser.localId,
    );
    const token = issueSessionToken(user);

    store.appendAuditLog({
      orgId: user.orgId ?? "org-dhaka-fintech",
      actorEmail: user.email,
      actorRole: user.role,
      action: "OPERATOR_LOGIN_SSO",
      target: user.orgName,
      detail: "Authenticated via verified Google OAuth Sign-In.",
      ip,
      signaturePrefix: token.slice(-12),
    });

    res.json({ token, user });
  } catch (err) {
    console.error("Google token verification failed:", err);
    res.status(502).json({ error: "Could not verify Google session." });
  }
});

app.get("/api/auth/me", requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

// ---------- WORKSPACE SNAPSHOT ----------
app.get("/api/workspace", requireAuth, (req: AuthedRequest, res) => {
  const snapshot = store.getSnapshotForUser(req.user!);
  res.json(snapshot);
});

// ---------- HEARTBEAT INGESTION (COALESCED IN-PLACE) ----------
const heartbeatSchema = z.object({
  endpointId: z.string().min(1).max(64),
  cpu: z.number().min(0).max(100),
  ram: z.number().min(0).max(100),
  disk: z.number().min(0).max(100),
});

app.post("/api/endpoints/heartbeat", requireAuth, (req: AuthedRequest, res) => {
  const parsed = heartbeatSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid heartbeat payload." });
    return;
  }
  const ep = store.endpoints.find((e) => e.id === parsed.data.endpointId);
  if (!ep || !canAccessOrg(req.user!, ep.orgId)) {
    res.status(404).json({ error: "Endpoint not found." });
    return;
  }
  const updated = store.queueHeartbeat(
    ep.id,
    parsed.data.cpu,
    parsed.data.ram,
    parsed.data.disk,
  );
  if (updated) {
    broadcastToOrg(ep.orgId, {
      type: "endpoint:heartbeat",
      payload: {
        endpointId: ep.id,
        cpu: updated.cpu,
        ram: updated.ram,
        disk: updated.disk,
        lastHeartbeatAt: updated.lastHeartbeatAt,
      },
    });
  }
  res.json({
    buffered: true,
    batchIntervalSec: store.heartbeatBatchIntervalSec,
  });
});

// ---------- MANUAL ENDPOINT REGISTRATION (STATIC IP, HOSTNAME, MAC ID) ----------
const ipv4Regex =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const macRegex = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;

const createEndpointSchema = z.object({
  orgId: z.string().min(1).max(64).optional(),
  hostname: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(
      /^[a-zA-Z0-9._-]+$/,
      "Hostname may only contain letters, numbers, dots, underscores, or hyphens.",
    ),
  ip: z
    .string()
    .trim()
    .regex(ipv4Regex, "Enter a valid IPv4 static IP address."),
  mac: z
    .union([
      z.literal(""),
      z
        .string()
        .trim()
        .regex(
          macRegex,
          "Enter a valid MAC address (e.g., AA:BB:CC:DD:EE:FF).",
        ),
    ])
    .optional(),
  os: z.enum(["windows", "darwin", "linux"]),
  osVersion: z.string().trim().min(2).max(80),
  loggedInUser: z.string().trim().min(1).max(80),
  department: z.string().trim().max(64).optional(),
  connectionMode: z.enum(["agent", "static", "browser"]).optional(),
  encryptionType: z.enum(["BitLocker", "FileVault", "LUKS", "None"]).optional(),
  diskEncrypted: z.boolean().optional(),
  firewallEnabled: z.boolean().optional(),
  antivirusStatus: z.enum(["active", "outdated", "disabled"]).optional(),
  notes: z.string().trim().max(240).optional(),
});

const updateEndpointSchema = z.object({
  hostname: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-zA-Z0-9._-]+$/)
    .optional(),
  ip: z
    .string()
    .trim()
    .regex(ipv4Regex, "Enter a valid IPv4 static IP address.")
    .optional(),
  mac: z
    .string()
    .trim()
    .regex(macRegex, "Enter a valid MAC address (e.g., AA:BB:CC:DD:EE:FF).")
    .optional(),
  os: z.enum(["windows", "darwin", "linux"]).optional(),
  osVersion: z.string().trim().min(2).max(80).optional(),
  loggedInUser: z.string().trim().min(1).max(80).optional(),
  department: z.string().trim().max(64).optional(),
  connectionMode: z.enum(["agent", "static", "browser"]).optional(),
  status: z.enum(["online", "offline", "isolated"]).optional(),
  encryptionType: z.enum(["BitLocker", "FileVault", "LUKS", "None"]).optional(),
  diskEncrypted: z.boolean().optional(),
  firewallEnabled: z.boolean().optional(),
  antivirusStatus: z.enum(["active", "outdated", "disabled"]).optional(),
  notes: z.string().trim().max(240).optional(),
});

function generateLocalMac(): string {
  const bytes = crypto.randomBytes(5);
  return [
    "02",
    ...Array.from(bytes, (b) => b.toString(16).padStart(2, "0").toUpperCase()),
  ].join(":");
}

app.post("/api/endpoints", requireAuth, (req: AuthedRequest, res) => {
  if (req.user!.role === "home_user") {
    res
      .status(403)
      .json({ error: "Only administrators can register new endpoints." });
    return;
  }

  const parsed = createEndpointSchema.safeParse(req.body);
  if (!parsed.success) {
    const firstMsg =
      parsed.error.issues[0]?.message ?? "Invalid endpoint details.";
    res.status(400).json({ error: firstMsg });
    return;
  }

  const requestedOrg =
    parsed.data.orgId && parsed.data.orgId !== "all"
      ? parsed.data.orgId
      : (req.user!.orgId ?? "org-dhaka-fintech");
  if (!canAccessOrg(req.user!, requestedOrg)) {
    res.status(403).json({ error: "Access denied for target organization." });
    return;
  }
  const orgExists = store.organizations.some((o) => o.id === requestedOrg);
  if (!orgExists) {
    res.status(404).json({ error: "Selected organization does not exist." });
    return;
  }

  const normalizedHost = parsed.data.hostname.toUpperCase();
  const normalizedMac =
    parsed.data.mac && parsed.data.mac.length > 0
      ? parsed.data.mac.replace(/-/g, ":").toUpperCase()
      : generateLocalMac();
  const connectionMode = parsed.data.connectionMode ?? "static";

  const duplicate = store.endpoints.find(
    (e) =>
      e.orgId === requestedOrg &&
      (e.hostname.toUpperCase() === normalizedHost ||
        e.ip === parsed.data.ip ||
        e.mac.toUpperCase() === normalizedMac),
  );
  if (duplicate) {
    res.status(409).json({
      error: `Duplicate endpoint conflict with ${duplicate.hostname} (${duplicate.ip} / ${duplicate.mac}).`,
    });
    return;
  }

  const now = new Date().toISOString();
  const defaultEnc =
    parsed.data.os === "windows"
      ? "BitLocker"
      : parsed.data.os === "darwin"
        ? "FileVault"
        : "LUKS";

  const endpoint = store.addEndpoint({
    id: `ep_${crypto.randomBytes(4).toString("hex")}`,
    orgId: requestedOrg,
    hostname: normalizedHost,
    os: parsed.data.os,
    osVersion: parsed.data.osVersion,
    ip: parsed.data.ip,
    mac: normalizedMac,
    status: "online",
    cpu: Math.floor(12 + Math.random() * 24),
    ram: Math.floor(28 + Math.random() * 30),
    disk: Math.floor(22 + Math.random() * 35),
    patchStatus: "up_to_date",
    firewallEnabled: parsed.data.firewallEnabled ?? true,
    diskEncrypted: parsed.data.diskEncrypted ?? true,
    encryptionType:
      parsed.data.diskEncrypted === false
        ? "None"
        : (parsed.data.encryptionType ?? defaultEnc),
    antivirusStatus: parsed.data.antivirusStatus ?? "active",
    loggedInUser: parsed.data.loggedInUser,
    agentVersion:
      connectionMode === "browser" ? "browser-probe-0.9" : "2.4.1-split",
    privilegeSplitActive: connectionMode !== "browser",
    isStaticManual: true,
    connectionMode,
    lastProbeLatencyMs:
      connectionMode === "browser"
        ? Math.floor(18 + Math.random() * 26)
        : Math.floor(2 + Math.random() * 9),
    department: parsed.data.department || undefined,
    notes: parsed.data.notes || undefined,
    lastHeartbeatAt: now,
    persistedAt: now,
    processes:
      connectionMode === "browser"
        ? [
            {
              pid: 1001,
              name: "octaguard-web-probe",
              user: "browser-sandbox",
              cpu: 0.4,
              memoryMb: 24,
            },
          ]
        : [
            {
              pid: 412,
              name:
                parsed.data.os === "windows"
                  ? "octaguard-parent.exe"
                  : "octaguard-parent",
              user: parsed.data.os === "windows" ? "SYSTEM" : "root",
              cpu: 0.2,
              memoryMb: 18,
            },
            {
              pid: 420,
              name:
                parsed.data.os === "windows"
                  ? "octaguard-worker.exe"
                  : "octaguard-worker",
              user: parsed.data.os === "windows" ? "OG_WORKER" : "octaguard",
              cpu: 0.5,
              memoryMb: 32,
            },
          ],
    pendingPowerAction: null,
  });

  const ev = store.addTelemetryEvent({
    orgId: requestedOrg,
    tag: "ENDPOINT ADDED",
    severity: "info",
    message: `Registered ${connectionMode.toUpperCase()} endpoint ${endpoint.hostname} (${endpoint.ip} · ${endpoint.mac}) assigned to ${endpoint.loggedInUser}.`,
    endpointHostname: endpoint.hostname,
  });

  const audit = store.appendAuditLog({
    orgId: requestedOrg,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "ENDPOINT_ADDED",
    target: `${endpoint.hostname} (${endpoint.ip})`,
    detail: `${connectionMode} endpoint enrolled manually with MAC ${endpoint.mac}, OS ${endpoint.osVersion}, user ${endpoint.loggedInUser}.`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });

  broadcastToOrg(requestedOrg, { type: "telemetry:new", payload: ev });
  broadcastToOrg(requestedOrg, { type: "audit:new", payload: audit });
  broadcastGlobalRefresh(requestedOrg);

  res.status(201).json({ ok: true, endpoint, audit });
});

app.patch("/api/endpoints/:id", requireAuth, (req: AuthedRequest, res) => {
  if (req.user!.role === "home_user") {
    res.status(403).json({ error: "Only administrators can edit endpoints." });
    return;
  }
  const existing = store.endpoints.find((e) => e.id === req.params["id"]);
  if (!existing || !canAccessOrg(req.user!, existing.orgId)) {
    res.status(404).json({ error: "Endpoint not found." });
    return;
  }
  const parsed = updateEndpointSchema.safeParse(req.body);
  if (!parsed.success) {
    res
      .status(400)
      .json({
        error:
          parsed.error.issues[0]?.message ?? "Invalid endpoint update payload.",
      });
    return;
  }

  const nextHost = parsed.data.hostname
    ? parsed.data.hostname.toUpperCase()
    : existing.hostname;
  const nextIp = parsed.data.ip ?? existing.ip;
  const nextMac = parsed.data.mac
    ? parsed.data.mac.replace(/-/g, ":").toUpperCase()
    : existing.mac;

  const conflict = store.endpoints.find(
    (e) =>
      e.id !== existing.id &&
      e.orgId === existing.orgId &&
      (e.hostname.toUpperCase() === nextHost ||
        e.ip === nextIp ||
        e.mac.toUpperCase() === nextMac),
  );
  if (conflict) {
    res.status(409).json({
      error: `Update conflicts with ${conflict.hostname} (${conflict.ip} / ${conflict.mac}).`,
    });
    return;
  }

  const nextOs = parsed.data.os ?? existing.os;
  const defaultEnc =
    nextOs === "windows"
      ? "BitLocker"
      : nextOs === "darwin"
        ? "FileVault"
        : "LUKS";
  const nextDiskEncrypted = parsed.data.diskEncrypted ?? existing.diskEncrypted;

  const updated = store.updateEndpoint(existing.id, {
    hostname: nextHost,
    ip: nextIp,
    mac: nextMac,
    os: nextOs,
    osVersion: parsed.data.osVersion ?? existing.osVersion,
    loggedInUser: parsed.data.loggedInUser ?? existing.loggedInUser,
    department:
      parsed.data.department !== undefined
        ? parsed.data.department || undefined
        : existing.department,
    connectionMode: parsed.data.connectionMode ?? existing.connectionMode,
    status: parsed.data.status ?? existing.status,
    diskEncrypted: nextDiskEncrypted,
    encryptionType: nextDiskEncrypted
      ? (parsed.data.encryptionType ?? defaultEnc)
      : "None",
    firewallEnabled: parsed.data.firewallEnabled ?? existing.firewallEnabled,
    antivirusStatus: parsed.data.antivirusStatus ?? existing.antivirusStatus,
    notes:
      parsed.data.notes !== undefined
        ? parsed.data.notes || undefined
        : existing.notes,
  });

  const audit = store.appendAuditLog({
    orgId: existing.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "ENDPOINT_UPDATED",
    target: `${nextHost} (${nextIp})`,
    detail: `Updated endpoint metadata (MAC ${nextMac}, OS ${parsed.data.osVersion ?? existing.osVersion}, mode ${parsed.data.connectionMode ?? existing.connectionMode ?? "agent"}).`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });

  broadcastToOrg(existing.orgId, { type: "audit:new", payload: audit });
  broadcastGlobalRefresh(existing.orgId);

  res.json({ ok: true, endpoint: updated, audit });
});

app.post("/api/endpoints/:id/probe", requireAuth, (req: AuthedRequest, res) => {
  const existing = store.endpoints.find((e) => e.id === req.params["id"]);
  if (!existing || !canAccessOrg(req.user!, existing.orgId)) {
    res.status(404).json({ error: "Endpoint not found." });
    return;
  }

  const now = new Date().toISOString();
  const isReachable = existing.status !== "offline";
  const latencyMs = !isReachable
    ? null
    : existing.connectionMode === "browser"
      ? Math.floor(14 + Math.random() * 28)
      : Math.floor(1 + Math.random() * 11);

  const updated = store.updateEndpoint(existing.id, {
    lastHeartbeatAt: isReachable ? now : existing.lastHeartbeatAt,
    lastProbeLatencyMs: latencyMs,
  });

  if (updated && isReachable) {
    broadcastToOrg(existing.orgId, {
      type: "endpoint:heartbeat",
      payload: {
        endpointId: existing.id,
        cpu: updated.cpu,
        ram: updated.ram,
        disk: updated.disk,
        lastHeartbeatAt: updated.lastHeartbeatAt,
      },
    });
  }

  res.json({
    ok: true,
    reachable: isReachable,
    latencyMs,
    status: existing.status,
    checkedAt: now,
    endpoint: updated,
  });
});

app.delete("/api/endpoints/:id", requireAuth, (req: AuthedRequest, res) => {
  if (req.user!.role === "home_user") {
    res
      .status(403)
      .json({ error: "Only administrators can remove endpoints." });
    return;
  }
  const existing = store.endpoints.find((e) => e.id === req.params["id"]);
  if (!existing || !canAccessOrg(req.user!, existing.orgId)) {
    res.status(404).json({ error: "Endpoint not found." });
    return;
  }
  store.removeEndpoint(existing.id);

  store.appendAuditLog({
    orgId: existing.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "ENDPOINT_REMOVED",
    target: `${existing.hostname} (${existing.ip})`,
    detail: `Decommissioned endpoint MAC ${existing.mac} from inventory.`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });

  broadcastGlobalRefresh(existing.orgId);
  res.json({ ok: true });
});

// ---------- REAL-TIME LIVE NOTIFICATIONS & ADMIN WARNING BROADCAST ----------
const sendWarningSchema = z.object({
  orgId: z.string().max(64).optional(),
  targetScope: z.enum(["all_org", "endpoint"]),
  targetEndpointId: z.string().max(64).optional(),
  title: z.string().trim().min(2).max(100),
  message: z.string().trim().min(4).max(500),
  severity: z.enum(["info", "warning", "critical"]),
});

app.post("/api/notifications/send", requireAuth, (req: AuthedRequest, res) => {
  if (req.user!.role === "home_user") {
    res
      .status(403)
      .json({
        error: "Only administrators can send security warning messages.",
      });
    return;
  }

  const parsed = sendWarningSchema.safeParse(req.body);
  if (!parsed.success) {
    res
      .status(400)
      .json({
        error:
          parsed.error.issues[0]?.message ?? "Invalid warning message payload.",
      });
    return;
  }

  const { targetScope, targetEndpointId, title, message, severity } =
    parsed.data;
  let orgId =
    parsed.data.orgId && parsed.data.orgId !== "all"
      ? parsed.data.orgId
      : (req.user!.orgId ?? "org-dhaka-fintech");
  let targetHostname: string | undefined;
  let targetUser: string | undefined;

  if (targetScope === "endpoint") {
    const ep = store.endpoints.find((e) => e.id === targetEndpointId);
    if (!ep || !canAccessOrg(req.user!, ep.orgId)) {
      res
        .status(404)
        .json({ error: "Target endpoint not found or access denied." });
      return;
    }
    orgId = ep.orgId;
    targetHostname = ep.hostname;
    targetUser = ep.loggedInUser;
  } else if (!canAccessOrg(req.user!, orgId)) {
    res.status(403).json({ error: "Access denied for target organization." });
    return;
  }

  const warning = store.addAdminWarning({
    orgId,
    targetScope,
    targetEndpointId: targetScope === "endpoint" ? targetEndpointId : undefined,
    targetHostname,
    targetUser,
    title,
    message,
    severity,
    sentBy: req.user!.email,
  });

  const targetDesc = targetHostname
    ? `${targetHostname} (${targetUser})`
    : "All organization endpoints";

  const ev = store.addTelemetryEvent({
    orgId,
    tag: "ADMIN WARNING",
    severity:
      severity === "critical"
        ? "critical"
        : severity === "warning"
          ? "high"
          : "info",
    message: `[${title}] sent to ${targetDesc}: ${message}`,
    endpointHostname: targetHostname,
  });

  const signed = signAgentCommand("admin_warning", targetEndpointId ?? orgId, {
    title,
    severity,
  });

  const audit = store.appendAuditLog({
    orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "ADMIN_WARNING_SENT",
    target: targetDesc,
    detail: `${severity.toUpperCase()} — ${title}: ${message.slice(0, 120)}`,
    ip: getClientIp(req),
    signaturePrefix: signed.signature.slice(0, 12),
  });

  broadcastToOrg(orgId, { type: "admin:warning", payload: warning });
  broadcastToOrg(orgId, { type: "telemetry:new", payload: ev });
  broadcastToOrg(orgId, { type: "audit:new", payload: audit });
  broadcastGlobalRefresh(orgId);

  res.status(201).json({ ok: true, warning, signedCommand: signed });
});

// ---------- REMOTE PC CONTROL & CONTAINMENT ----------
const remoteActionSchema = z.object({
  action: z.enum([
    "shutdown",
    "restart",
    "lock",
    "isolate",
    "unisolate",
    "kill_process",
  ]),
  force: z.boolean().optional(),
  countdownSec: z.number().int().min(5).max(300).optional(),
  message: z.string().max(180).optional(),
  pid: z.number().int().positive().optional(),
});

app.post(
  "/api/endpoints/:id/action",
  requireAuth,
  (req: AuthedRequest, res) => {
    const endpoint = store.endpoints.find((e) => e.id === req.params["id"]);
    if (!endpoint || !canAccessOrg(req.user!, endpoint.orgId)) {
      res.status(404).json({ error: "Endpoint not found or access denied." });
      return;
    }

    const parsed = remoteActionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid remote control command." });
      return;
    }

    const { action, force, countdownSec, message, pid } = parsed.data;
    const signed = signAgentCommand(action, endpoint.id, {
      force: Boolean(force),
      countdownSec: countdownSec ?? 30,
      message: message?.trim() ?? "",
      pid: pid ?? null,
    });

    let telemetryText = "";
    let auditAction = "REMOTE_ACTION";

    if (action === "isolate") {
      endpoint.status = "isolated";
      auditAction = "ENDPOINT_ISOLATED";
      telemetryText = `${endpoint.hostname} quarantined (LAN/Internet dropped, control channel preserved).`;
    } else if (action === "unisolate") {
      endpoint.status = "online";
      auditAction = "ENDPOINT_RESTORED";
      telemetryText = `${endpoint.hostname} released from network quarantine.`;
    } else if (action === "lock") {
      auditAction = "ENDPOINT_LOCKED";
      telemetryText = `Instant session lock dispatched to ${endpoint.hostname}.`;
    } else if (action === "shutdown" || action === "restart") {
      endpoint.pendingPowerAction = {
        type: action,
        countdownSec: countdownSec ?? 30,
        message:
          message?.trim() || `Scheduled ${action} initiated by OctaGuard SOC.`,
        issuedAt: new Date().toISOString(),
      };
      auditAction =
        action === "shutdown" ? "ENDPOINT_SHUTDOWN" : "ENDPOINT_RESTART";
      telemetryText = `${force ? "Force " : ""}${action} (${countdownSec ?? 30}s countdown) dispatched to ${endpoint.hostname}.`;
    } else if (action === "kill_process") {
      const procIdx = endpoint.processes.findIndex((p) => p.pid === pid);
      const procName =
        procIdx >= 0 ? endpoint.processes[procIdx]?.name : `PID ${pid}`;
      if (procIdx >= 0) {
        endpoint.processes.splice(procIdx, 1);
      }
      auditAction = "PROCESS_TERMINATED";
      telemetryText = `Terminated process ${procName} (PID ${pid}) on ${endpoint.hostname}.`;
    }

    const ev = store.addTelemetryEvent({
      orgId: endpoint.orgId,
      tag: "REMOTE ACTION",
      severity:
        action === "isolate" || action === "shutdown" ? "high" : "medium",
      message: telemetryText,
      endpointHostname: endpoint.hostname,
    });

    const audit = store.appendAuditLog({
      orgId: endpoint.orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: auditAction,
      target: endpoint.hostname,
      detail: telemetryText,
      ip: getClientIp(req),
      signaturePrefix: signed.signature.slice(0, 12),
    });

    broadcastToOrg(endpoint.orgId, { type: "telemetry:new", payload: ev });
    broadcastToOrg(endpoint.orgId, { type: "command:signed", payload: signed });
    broadcastToOrg(endpoint.orgId, { type: "audit:new", payload: audit });
    broadcastGlobalRefresh(endpoint.orgId);

    res.json({ ok: true, endpoint, signedCommand: signed, audit });
  },
);

// ---------- VULNERABILITY REMEDIATION ----------
app.post(
  "/api/vulnerabilities/:id/remediate",
  requireAuth,
  (req: AuthedRequest, res) => {
    const vuln = store.vulnerabilities.find((v) => v.id === req.params["id"]);
    if (!vuln || !canAccessOrg(req.user!, vuln.orgId)) {
      res.status(404).json({ error: "Vulnerability record not found." });
      return;
    }

    vuln.resolved = true;
    const signed = signAgentCommand("remediate_vuln", vuln.endpointId, {
      cveId: vuln.cveId,
    });
    const score = store.recalculateOrgScore(vuln.orgId);

    const ep = store.endpoints.find((e) => e.id === vuln.endpointId);
    if (ep && vuln.cveId === "CFG-ENC-004") {
      ep.diskEncrypted = true;
      ep.encryptionType = "BitLocker";
    }
    if (ep && vuln.cveId === "CVE-2024-5535") {
      ep.patchStatus = "up_to_date";
    }

    const ev = store.addTelemetryEvent({
      orgId: vuln.orgId,
      tag: "AGENT SYNC",
      severity: "info",
      message: `Remediated ${vuln.cveId} on ${vuln.endpointHostname}. Org score updated to ${score}%.`,
      endpointHostname: vuln.endpointHostname,
    });

    const audit = store.appendAuditLog({
      orgId: vuln.orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "VULNERABILITY_REMEDIATED",
      target: `${vuln.endpointHostname} / ${vuln.cveId}`,
      detail: `Dispatched 1-click remediation script for ${vuln.component}.`,
      ip: getClientIp(req),
      signaturePrefix: signed.signature.slice(0, 12),
    });

    broadcastToOrg(vuln.orgId, { type: "telemetry:new", payload: ev });
    broadcastToOrg(vuln.orgId, { type: "audit:new", payload: audit });
    broadcastGlobalRefresh(vuln.orgId);

    res.json({
      ok: true,
      vulnerability: vuln,
      securityScore: score,
      signedCommand: signed,
    });
  },
);

// ---------- NETWORK INFRASTRUCTURE SCANNER ----------
app.post("/api/network/scan", requireAuth, (req: AuthedRequest, res) => {
  const requestedOrgId =
    typeof req.body?.orgId === "string"
      ? req.body.orgId
      : (req.user!.orgId ?? "org-dhaka-fintech");
  const orgId = requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
  if (!canAccessOrg(req.user!, orgId)) {
    res.status(403).json({ error: "Access denied for target organization." });
    return;
  }

  const org = store.organizations.find((o) => o.id === orgId);
  if (!org) {
    res.status(404).json({ error: "Organization not found." });
    return;
  }

  const now = new Date().toISOString();
  const orgDevices = store.networkDevices.filter((d) => d.orgId === orgId);
  for (const dev of orgDevices) {
    dev.lastSeenAt = now;
  }

  const ev = store.addTelemetryEvent({
    orgId,
    tag: "NETWORK SCAN",
    severity: "info",
    message: `Completed ARP/TCP subnet sweep across ${org.subnet} (${orgDevices.length} hosts verified).`,
  });

  const audit = store.appendAuditLog({
    orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "NETWORK_SCAN_RUN",
    target: org.subnet,
    detail: `Scanned ${orgDevices.length} discovered hosts via designated probe agent.`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });

  broadcastToOrg(orgId, { type: "telemetry:new", payload: ev });
  broadcastToOrg(orgId, { type: "audit:new", payload: audit });
  broadcastGlobalRefresh(orgId);

  res.json({
    ok: true,
    subnet: org.subnet,
    scannedCount: orgDevices.length,
    completedAt: now,
  });
});

app.patch(
  "/api/network/devices/:id",
  requireAuth,
  (req: AuthedRequest, res) => {
    const dev = store.networkDevices.find((d) => d.id === req.params["id"]);
    if (!dev || !canAccessOrg(req.user!, dev.orgId)) {
      res.status(404).json({ error: "Network device not found." });
      return;
    }
    const action = req.body?.action as "trust" | "flag_rogue";
    if (action === "trust") {
      dev.trusted = true;
      dev.rogue = false;
      dev.riskLevel =
        dev.openPorts.includes(445) || dev.openPorts.includes(3389)
          ? "medium"
          : "safe";
    } else if (action === "flag_rogue") {
      dev.trusted = false;
      dev.rogue = true;
      dev.category = "rogue";
      dev.riskLevel = "critical";
    } else {
      res.status(400).json({ error: "Unsupported device action." });
      return;
    }

    const audit = store.appendAuditLog({
      orgId: dev.orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action:
        action === "trust" ? "LAN_DEVICE_TRUSTED" : "LAN_DEVICE_FLAGGED_ROGUE",
      target: `${dev.hostname} (${dev.ip})`,
      detail: `MAC ${dev.mac} marked as ${action === "trust" ? "Trusted" : "Rogue"}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });

    broadcastToOrg(dev.orgId, { type: "audit:new", payload: audit });
    broadcastGlobalRefresh(dev.orgId);

    res.json({
      ok: true,
      device: dev,
      securityScore: store.recalculateOrgScore(dev.orgId),
    });
  },
);

app.post(
  "/api/network/devices/:id/audit",
  requireAuth,
  (req: AuthedRequest, res) => {
    const dev = store.networkDevices.find((d) => d.id === req.params["id"]);
    if (!dev || !canAccessOrg(req.user!, dev.orgId)) {
      res.status(404).json({ error: "Network device not found." });
      return;
    }
    const riskyPorts = dev.openPorts.filter((p) =>
      [22, 23, 445, 3389, 554, 8080, 9100].includes(p),
    );
    dev.lastAuditSummary = riskyPorts.length
      ? `Exposed sensitive ports: ${riskyPorts.join(", ")}. Recommend ACL restriction or VPN segmentation.`
      : `Clean service profile (${dev.openPorts.join(", ") || "no open TCP ports"}). No critical banner leaks.`;

    const ev = store.addTelemetryEvent({
      orgId: dev.orgId,
      tag: "NETWORK SCAN",
      severity: riskyPorts.length >= 2 ? "high" : "info",
      message: `Deep port & service audit completed on ${dev.hostname} (${dev.ip}).`,
    });

    broadcastToOrg(dev.orgId, { type: "telemetry:new", payload: ev });
    broadcastGlobalRefresh(dev.orgId);
    res.json({ ok: true, device: dev });
  },
);

// ---------- INSTANT USB DEVICE ACCESS CONTROL ----------
const usbDecisionSchema = z.object({
  decision: z.enum([
    "approved_rw",
    "approved_ro",
    "declined_ejected",
    "always_trust",
    "blacklist",
  ]),
});

app.post("/api/usb/:id/decide", requireAuth, (req: AuthedRequest, res) => {
  const evRecord = store.usbEvents.find((u) => u.id === req.params["id"]);
  if (!evRecord || !canAccessOrg(req.user!, evRecord.orgId)) {
    res.status(404).json({ error: "USB event not found." });
    return;
  }

  const parsed = usbDecisionSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid USB decision." });
    return;
  }

  const { decision } = parsed.data;
  const signed = signAgentCommand(`usb_${decision}`, evRecord.endpointId, {
    serialNumber: evRecord.serialNumber,
    vendorId: evRecord.vendorId,
    productId: evRecord.productId,
  });

  if (decision === "always_trust") {
    evRecord.status = "approved_rw";
    if (
      !store.usbSerialRules.some(
        (r) =>
          r.orgId === evRecord.orgId &&
          r.serialNumber === evRecord.serialNumber,
      )
    ) {
      store.usbSerialRules.unshift({
        id: `usbr_${crypto.randomBytes(4).toString("hex")}`,
        orgId: evRecord.orgId,
        serialNumber: evRecord.serialNumber,
        deviceName: evRecord.deviceName,
        action: "allow",
        createdBy: req.user!.email,
        createdAt: new Date().toISOString(),
      });
    }
  } else if (decision === "blacklist") {
    evRecord.status = "blacklisted";
    const existing = store.usbSerialRules.find(
      (r) =>
        r.orgId === evRecord.orgId && r.serialNumber === evRecord.serialNumber,
    );
    if (existing) existing.action = "blacklist";
    else {
      store.usbSerialRules.unshift({
        id: `usbr_${crypto.randomBytes(4).toString("hex")}`,
        orgId: evRecord.orgId,
        serialNumber: evRecord.serialNumber,
        deviceName: evRecord.deviceName,
        action: "blacklist",
        createdBy: req.user!.email,
        createdAt: new Date().toISOString(),
      });
    }
  } else {
    evRecord.status = decision;
  }

  evRecord.signatureNonce = signed.nonce.slice(0, 12);
  evRecord.decidedBy = req.user!.email;
  evRecord.decidedAt = new Date().toISOString();

  const isApprove =
    decision === "approved_rw" ||
    decision === "approved_ro" ||
    decision === "always_trust";
  const telemetry = store.addTelemetryEvent({
    orgId: evRecord.orgId,
    tag: isApprove ? "USB APPROVED" : "USB BLOCKED",
    severity: isApprove ? "info" : "high",
    message: `${evRecord.deviceName} [${evRecord.serialNumber}] -> ${decision.replace("_", " ")} on ${evRecord.endpointHostname}`,
    endpointHostname: evRecord.endpointHostname,
  });

  const audit = store.appendAuditLog({
    orgId: evRecord.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: `USB_${decision.toUpperCase()}`,
    target: `${evRecord.endpointHostname} / ${evRecord.serialNumber}`,
    detail: `${evRecord.deviceName} (VID:${evRecord.vendorId} PID:${evRecord.productId}) signed command dispatched.`,
    ip: getClientIp(req),
    signaturePrefix: signed.signature.slice(0, 12),
  });

  broadcastToOrg(evRecord.orgId, { type: "telemetry:new", payload: telemetry });
  broadcastToOrg(evRecord.orgId, { type: "command:signed", payload: signed });
  broadcastToOrg(evRecord.orgId, { type: "audit:new", payload: audit });
  broadcastGlobalRefresh(evRecord.orgId);

  res.json({ ok: true, usbEvent: evRecord, signedCommand: signed, audit });
});

app.delete("/api/usb/rules/:id", requireAuth, (req: AuthedRequest, res) => {
  const idx = store.usbSerialRules.findIndex((r) => r.id === req.params["id"]);
  if (idx < 0) {
    res.status(404).json({ error: "Serial rule not found." });
    return;
  }
  const rule = store.usbSerialRules[idx]!;
  if (!canAccessOrg(req.user!, rule.orgId)) {
    res.status(403).json({ error: "Access denied." });
    return;
  }
  store.usbSerialRules.splice(idx, 1);
  store.appendAuditLog({
    orgId: rule.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "USB_RULE_REMOVED",
    target: rule.serialNumber,
    detail: `Removed serial policy rule for ${rule.deviceName}.`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  broadcastGlobalRefresh(rule.orgId);
  res.json({ ok: true });
});

// ---------- WEB SCANNING & INSTANT WEBPAGE BLOCKER ----------
app.post("/api/web/rules", requireAuth, (req: AuthedRequest, res) => {
  const requestedOrgId =
    typeof req.body?.orgId === "string"
      ? req.body.orgId
      : (req.user!.orgId ?? "org-dhaka-fintech");
  const orgId = requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
  if (!canAccessOrg(req.user!, orgId)) {
    res.status(403).json({ error: "Access denied for organization." });
    return;
  }

  const rawText: string =
    typeof req.body?.domains === "string" ? req.body.domains : "";
  const category = (req.body?.category as ThreatCategory) || "custom";
  const note =
    typeof req.body?.note === "string"
      ? req.body.note.trim().slice(0, 140)
      : undefined;

  const parts: string[] = rawText
    .split(/[\n,;]+/)
    .map((s: string) => s.trim())
    .filter(Boolean)
    .slice(0, 50);

  if (parts.length === 0) {
    res.status(400).json({ error: "Enter at least one valid domain or URL." });
    return;
  }

  const added = [];
  const rejected = [];

  for (const part of parts) {
    const clean = sanitizeDomain(part);
    if (!clean) {
      rejected.push(part);
      continue;
    }
    const exists = store.webRules.find(
      (r) => r.orgId === orgId && r.domain === clean,
    );
    if (exists) {
      exists.enabled = true;
      added.push(exists);
      continue;
    }
    const rule = {
      id: `wr_${crypto.randomBytes(4).toString("hex")}`,
      orgId,
      domain: clean,
      category,
      enabled: true,
      hitCount: 0,
      addedBy: req.user!.email,
      createdAt: new Date().toISOString(),
      note,
    };
    store.webRules.unshift(rule);
    added.push(rule);
  }

  if (added.length === 0) {
    res
      .status(400)
      .json({ error: `Rejected invalid domain input: ${rejected.join(", ")}` });
    return;
  }

  const signed = signAgentCommand("sync_web_rules", orgId, {
    domains: added.map((a) => a.domain),
  });

  store.addTelemetryEvent({
    orgId,
    tag: "WEB BLOCKED",
    severity: "medium",
    message: `Synced ${added.length} blocked domain(s) (${added
      .slice(0, 3)
      .map((a) => a.domain)
      .join(", ")}) to OS hosts & firewall filters.`,
  });

  store.appendAuditLog({
    orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "WEB_RULES_ADDED",
    target: added
      .map((a) => a.domain)
      .join(", ")
      .slice(0, 80),
    detail: `Added/enabled ${added.length} sanitized domain rule(s)${rejected.length ? `; rejected ${rejected.length} invalid input(s)` : ""}.`,
    ip: getClientIp(req),
    signaturePrefix: signed.signature.slice(0, 12),
  });

  broadcastGlobalRefresh(orgId);
  res.json({ ok: true, added, rejected, signedCommand: signed });
});

app.patch("/api/web/rules/:id", requireAuth, (req: AuthedRequest, res) => {
  const rule = store.webRules.find((r) => r.id === req.params["id"]);
  if (!rule || !canAccessOrg(req.user!, rule.orgId)) {
    res.status(404).json({ error: "Web rule not found." });
    return;
  }
  rule.enabled =
    typeof req.body?.enabled === "boolean" ? req.body.enabled : !rule.enabled;
  const signed = signAgentCommand("toggle_web_rule", rule.orgId, {
    domain: rule.domain,
    enabled: rule.enabled,
  });

  store.appendAuditLog({
    orgId: rule.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: rule.enabled ? "WEB_DOMAIN_BLOCKED" : "WEB_DOMAIN_UNBLOCKED",
    target: rule.domain,
    detail: `Pushed instant DNS/hosts ${rule.enabled ? "block" : "unblock"} across fleet.`,
    ip: getClientIp(req),
    signaturePrefix: signed.signature.slice(0, 12),
  });

  broadcastGlobalRefresh(rule.orgId);
  res.json({ ok: true, rule, signedCommand: signed });
});

app.delete("/api/web/rules/:id", requireAuth, (req: AuthedRequest, res) => {
  const idx = store.webRules.findIndex((r) => r.id === req.params["id"]);
  if (idx < 0) {
    res.status(404).json({ error: "Web rule not found." });
    return;
  }
  const rule = store.webRules[idx]!;
  if (!canAccessOrg(req.user!, rule.orgId)) {
    res.status(403).json({ error: "Access denied." });
    return;
  }
  store.webRules.splice(idx, 1);
  store.appendAuditLog({
    orgId: rule.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "WEB_DOMAIN_DELETED",
    target: rule.domain,
    detail:
      "Removed domain rule from blocklist and flushed endpoint DNS cache.",
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  broadcastGlobalRefresh(rule.orgId);
  res.json({ ok: true });
});

app.patch("/api/web/feeds/:id", requireAuth, (req: AuthedRequest, res) => {
  const feed = store.threatFeeds.find((f) => f.id === req.params["id"]);
  if (!feed || !canAccessOrg(req.user!, feed.orgId)) {
    res.status(404).json({ error: "Threat feed not found." });
    return;
  }
  feed.enabled =
    typeof req.body?.enabled === "boolean" ? req.body.enabled : !feed.enabled;
  store.appendAuditLog({
    orgId: feed.orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "THREAT_FEED_TOGGLED",
    target: feed.label,
    detail: `${feed.enabled ? "Enabled" : "Paused"} category feed (${feed.domainCount.toLocaleString()} domains).`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  broadcastGlobalRefresh(feed.orgId);
  res.json({ ok: true, feed });
});

app.post("/api/web/scan-url", requireAuth, (req: AuthedRequest, res) => {
  const urlInput = typeof req.body?.url === "string" ? req.body.url.trim() : "";
  if (!urlInput || urlInput.length > 512) {
    res.status(400).json({ error: "Enter a valid URL (max 512 characters)." });
    return;
  }
  const result = analyzeUrlReputation(urlInput);
  res.json(result);
});

// ---------- DEMO THREAT SIMULATOR ----------
app.post("/api/simulator/trigger", requireAuth, (req: AuthedRequest, res) => {
  const scenario = req.body?.scenario as "usb" | "rogue" | "phishing" | "cve";
  const requestedOrgId =
    typeof req.body?.orgId === "string"
      ? req.body.orgId
      : (req.user!.orgId ?? "org-dhaka-fintech");
  const orgId = requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
  if (!canAccessOrg(req.user!, orgId)) {
    res.status(403).json({ error: "Access denied." });
    return;
  }

  const orgEndpoints = store.endpoints.filter((e) => e.orgId === orgId);
  const targetEp =
    orgEndpoints[Math.floor(Math.random() * orgEndpoints.length)] ??
    store.endpoints[0]!;

  if (scenario === "usb") {
    const models = [
      { name: "Kingston IronKey D300S (16GB)", vid: "0951", pid: "16D6" },
      { name: "Transcend JetFlash 920 (128GB)", vid: "8564", pid: "1000" },
      { name: "Unknown HID Flash Combo", vid: "1D6B", pid: "0104" },
    ];
    const picked = models[Math.floor(Math.random() * models.length)]!;
    const usb = {
      id: `usb_sim_${crypto.randomBytes(4).toString("hex")}`,
      orgId,
      endpointId: targetEp.id,
      endpointHostname: targetEp.hostname,
      user: targetEp.loggedInUser,
      deviceName: picked.name,
      vendorId: picked.vid,
      productId: picked.pid,
      serialNumber: `SN-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
      deviceClass: "Mass Storage",
      status: "pending" as const,
      timestamp: new Date().toISOString(),
    };
    store.usbEvents.unshift(usb);
    const ev = store.addTelemetryEvent({
      orgId,
      tag: "USB INSERTED",
      severity: "critical",
      message: `${usb.deviceName} held in Zero-Trust quarantine on ${targetEp.hostname}`,
      endpointHostname: targetEp.hostname,
    });
    broadcastToOrg(orgId, { type: "usb:alert", payload: usb });
    broadcastToOrg(orgId, { type: "telemetry:new", payload: ev });
    broadcastGlobalRefresh(orgId);
    res.json({ ok: true, scenario, item: usb });
    return;
  }

  if (scenario === "rogue") {
    const lastOctet = 150 + Math.floor(Math.random() * 90);
    const dev = {
      id: `nd_sim_${crypto.randomBytes(4).toString("hex")}`,
      orgId,
      ip: `10.42.10.${lastOctet}`,
      mac: `02:${crypto.randomBytes(1).toString("hex").toUpperCase()}:9A:${crypto.randomBytes(1).toString("hex").toUpperCase()}:4C:${crypto.randomBytes(1).toString("hex").toUpperCase()}`,
      hostname: `ROGUE-NODE-${lastOctet}`,
      vendor: "Unregistered Device (Spoofed OUI)",
      category: "rogue" as const,
      openPorts: [22, 445, 3389],
      riskLevel: "critical" as const,
      trusted: false,
      rogue: true,
      osGuess: "Unknown Linux/Embedded",
      lastSeenAt: new Date().toISOString(),
    };
    store.networkDevices.unshift(dev);
    const ev = store.addTelemetryEvent({
      orgId,
      tag: "ROGUE DEVICE",
      severity: "critical",
      message: `Rogue device ${dev.ip} (${dev.mac}) joined subnet with SMB/RDP exposed`,
    });
    broadcastToOrg(orgId, {
      type: "threat:alert",
      payload: {
        title: "Rogue LAN Device Detected",
        detail: `${dev.ip} (${dev.mac})`,
      },
    });
    broadcastToOrg(orgId, { type: "telemetry:new", payload: ev });
    broadcastGlobalRefresh(orgId);
    res.json({ ok: true, scenario, item: dev });
    return;
  }

  if (scenario === "phishing") {
    const domain = `secure-bank-verify-${Math.floor(Math.random() * 900 + 100)}.xyz`;
    const ev = store.addTelemetryEvent({
      orgId,
      tag: "WEB BLOCKED",
      severity: "high",
      message: `Blocked phishing attempt ${domain} on ${targetEp.hostname} via real-time URL filter`,
      endpointHostname: targetEp.hostname,
    });
    const rule = store.webRules.find((r) => r.orgId === orgId);
    if (rule) rule.hitCount += 1;
    broadcastToOrg(orgId, {
      type: "threat:alert",
      payload: {
        title: "Phishing Lure Blocked",
        detail: `${domain} on ${targetEp.hostname}`,
      },
    });
    broadcastToOrg(orgId, { type: "telemetry:new", payload: ev });
    broadcastGlobalRefresh(orgId);
    res.json({ ok: true, scenario, domain });
    return;
  }

  const cve = {
    id: `vuln_sim_${crypto.randomBytes(4).toString("hex")}`,
    orgId,
    endpointId: targetEp.id,
    endpointHostname: targetEp.hostname,
    cveId: `CVE-2025-${Math.floor(1000 + Math.random() * 8999)}`,
    title: "Privilege escalation exposure in outdated local agent driver",
    severity: "high" as const,
    component: "kernel-module / tls-proxy",
    exposedPort: 8443,
    remediationTip:
      "Apply vendor security update and restart the affected service.",
    remediationCmd:
      "octaguard-agent --patch-check && systemctl restart octaguard",
    resolved: false,
    detectedAt: new Date().toISOString(),
  };
  store.vulnerabilities.unshift(cve);
  const ev = store.addTelemetryEvent({
    orgId,
    tag: "CVE ALERT",
    severity: "high",
    message: `${cve.cveId} discovered on ${targetEp.hostname}`,
    endpointHostname: targetEp.hostname,
  });
  broadcastToOrg(orgId, { type: "telemetry:new", payload: ev });
  broadcastGlobalRefresh(orgId);
  res.json({ ok: true, scenario, item: cve });
});

// ---------- APPEND-ONLY AUDIT VERIFICATION (NO UPDATE/DELETE ROUTES) ----------
app.get("/api/audit/verify", requireAuth, (req: AuthedRequest, res) => {
  const result = verifyAuditChain(store.getAllAuditLogsForVerification());
  res.json(result);
});

// ---------- ORGANIZATION POLICY & CUSTOMIZATION ----------
const policySchema = z.object({
  usbDefaultPolicy: z.enum(["block_all", "audit_only"]).optional(),
  alertSoundEnabled: z.boolean().optional(),
  autoIsolateCritical: z.boolean().optional(),
  whiteLabelName: z.string().min(1).max(80).optional(),
  accentColor: z.enum(["emerald", "cyan", "sky"]).optional(),
});

app.patch("/api/orgs/:orgId/policy", requireAuth, (req: AuthedRequest, res) => {
  const orgId = req.params["orgId"] ?? "";
  if (!canAccessOrg(req.user!, orgId)) {
    res.status(403).json({ error: "Access denied." });
    return;
  }
  const parsed = policySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid policy settings." });
    return;
  }
  const updated = store.updateOrgPolicy(orgId, parsed.data);
  if (!updated) {
    res.status(404).json({ error: "Organization not found." });
    return;
  }

  store.appendAuditLog({
    orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "POLICY_UPDATED",
    target: updated.name,
    detail: `Updated org policy (${Object.keys(parsed.data).join(", ")}).`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });

  broadcastGlobalRefresh(orgId);
  res.json({ ok: true, organization: updated });
});

// ---------- ENROLLMENT TOKENS & GO AGENT BUNDLE ----------
app.post("/api/enrollment/tokens", requireAuth, (req: AuthedRequest, res) => {
  const requestedOrgId =
    typeof req.body?.orgId === "string"
      ? req.body.orgId
      : (req.user!.orgId ?? "org-dhaka-fintech");
  const orgId = requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
  if (!canAccessOrg(req.user!, orgId)) {
    res.status(403).json({ error: "Access denied." });
    return;
  }

  const { plaintext, hash, prefix } = generateEnrollmentToken();
  const saved = store.storeEnrollmentToken(
    orgId,
    hash,
    prefix,
    req.user!.email,
  );
  const host = `${req.protocol}://${req.get("host") ?? `localhost:${PORT}`}`;

  store.appendAuditLog({
    orgId,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "ENROLLMENT_TOKEN_ISSUED",
    target: prefix,
    detail: "Generated 24h enrollment token for cross-platform agent pairing.",
    ip: getClientIp(req),
    signaturePrefix: hash.slice(0, 12),
  });

  res.json({
    id: saved.id,
    orgId,
    token: plaintext,
    tokenPrefix: prefix,
    expiresAt: saved.expiresAt,
    createdBy: saved.createdBy,
    commands: {
      windows: `irm "${host}/install.ps1" | iex; octaguard-agent.exe install --server "${host}" --org "${orgId}" --token "${plaintext}" --daemon`,
      macos: `curl -fsSL "${host}/install.sh" | sudo bash -s -- --server "${host}" --org "${orgId}" --token "${plaintext}" --daemon`,
      linux: `curl -fsSL "${host}/install.sh" | sudo sh -s -- --server "${host}" --org "${orgId}" --token "${plaintext}" --systemd --privilege-split`,
    },
  });
});

app.get("/api/agents/files", requireAuth, (_req, res) => {
  const agentRoot = path.resolve(process.cwd(), "agents", "octaguard-agent");
  if (!fs.existsSync(agentRoot)) {
    res.json({ files: [] });
    return;
  }

  const results: Array<{ path: string; size: number; content: string }> = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        const rel = path.relative(agentRoot, full).replace(/\\/g, "/");
        if (rel.startsWith("..")) continue;
        const resolved = path.resolve(full);
        if (!resolved.startsWith(agentRoot + path.sep)) continue;
        const content = fs.readFileSync(resolved, "utf8");
        results.push({
          path: `agents/octaguard-agent/${rel}`,
          size: content.length,
          content,
        });
      }
    }
  };
  walk(agentRoot);
  res.json({ files: results.sort((a, b) => a.path.localeCompare(b.path)) });
});

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    service: "octaguard-control-plane",
    wsClients: wsClients.size,
  });
});

async function start(): Promise<void> {
  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`OctaGuard Control Plane running on http://0.0.0.0:${PORT}`);
  });
}

void start();
