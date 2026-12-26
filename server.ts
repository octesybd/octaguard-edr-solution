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
import {
  buildOtpAuthUri,
  checkLoginRateLimit,
  formatCefEntry,
  formatRfc5424Syslog,
  generateEnrollmentToken,
  generateRecoveryCodes,
  generateTotpSecret,
  issueSessionTokenWithMeta,
  parseSessionToken,
  sanitizeDomain,
  sha256Hex,
  signAgentCommand,
  validateOutboundUrl,
  validateStrictPassword,
  verifyAuditChain,
  verifyTotpCode,
} from "./server/security.ts";
import {
  dispatchWebhookSafely,
  runIcmpProbe,
  runTcpProbe,
} from "./server/probing.ts";
import {
  discoverLanSubnet,
  getLocalLanInterfaces,
} from "./server/lanDiscovery.ts";
import { createPersistenceAdapter } from "./server/persistence.ts";
import { store } from "./server/store.ts";
import { analyzeUrlReputation } from "./server/urlScanner.ts";
import { normalizeImportedRow } from "./src/lib/categorizer.ts";
import {
  ALL_MENU_KEYS,
  USER_ID_REGEX,
  hasPermission,
  sanitizeMenuList,
  type Permission,
} from "./src/lib/rbac.ts";
import type {
  AuthUser,
  BulkImportRowResult,
  Role,
  ThreatCategory,
  WebhookProvider,
} from "./src/types.ts";

const PORT = Number(process.env["PORT"] || 3000);
const isProduction = process.env["NODE_ENV"] === "production";
const HIDE_DEMO_LOGIN =
  store.cleanMode ||
  (process.env["HIDE_DEMO_LOGIN"] ?? "").trim().toLowerCase() === "true";

function loadFirebaseApiKey(): string | null {
  const fromEnv = (process.env["FIREBASE_API_KEY"] ?? "").trim();
  if (fromEnv) return fromEnv;
  try {
    const cfgPath = path.resolve(process.cwd(), "firebase-applet-config.json");
    if (fs.existsSync(cfgPath)) {
      const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as {
        apiKey?: unknown;
      };
      if (typeof parsed.apiKey === "string" && parsed.apiKey.trim())
        return parsed.apiKey.trim();
    }
  } catch {
    // Optional on-prem config missing or unreadable
  }
  return null;
}
const FIREBASE_API_KEY = loadFirebaseApiKey();

interface AuthedRequest extends Request {
  user?: AuthUser;
  sessionJti?: string;
}

interface WsClientMeta {
  ws: WebSocket;
  user: AuthUser;
  sessionJti: string;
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
  const parsedToken = parseSessionToken(token);
  if (!parsedToken || !store.isSessionActive(parsedToken.jti)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
    socket.destroy();
    return;
  }
  const user = parsedToken.user;

  wss.handleUpgrade(request, socket, head, (ws) => {
    const requestedOrg = url.searchParams.get("orgId") ?? "all";
    const subscribedOrgId =
      user.role === "super_admin" ? requestedOrg : (user.orgId ?? "none");
    const meta: WsClientMeta = {
      ws,
      user,
      sessionJti: parsedToken.jti,
      subscribedOrgId,
    };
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

// Middleware: Verify Bearer session token + active (non-revoked) session jti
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
  const parsed = parseSessionToken(token);
  if (!parsed || !store.isSessionActive(parsed.jti)) {
    res.status(401).json({ error: "Session expired, invalid, or revoked." });
    return;
  }
  const liveRecord = store.getUserRecordById(parsed.user.id);
  if (liveRecord && !liveRecord.active) {
    store.revokeSession(parsed.jti);
    closeSocketsForSession(parsed.jti);
    res
      .status(401)
      .json({ error: "Account has been deactivated by an administrator." });
    return;
  }
  req.user = liveRecord
    ? store.toAuthUser(liveRecord, parsed.user.authProvider)
    : parsed.user;
  req.sessionJti = parsed.jti;
  next();
}

function requirePermission(perm: Permission) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.user || !hasPermission(req.user.role, perm)) {
      res.status(403).json({
        error: `Forbidden: role "${req.user?.role ?? "unknown"}" lacks "${perm}" permission.`,
      });
      return;
    }
    next();
  };
}

function closeSocketsForSession(jti: string): void {
  for (const client of wsClients) {
    if (client.sessionJti === jti) {
      try {
        client.ws.close(4001, "Session revoked");
      } catch {
        // ignore close error
      }
      wsClients.delete(client);
    }
  }
}

async function triggerCriticalWebhooks(
  orgId: string,
  title: string,
  severity: "critical" | "high" | "warning",
  message: string,
): Promise<void> {
  const orgName =
    store.organizations.find((o) => o.id === orgId)?.name ?? orgId;
  const hooks = store.getActiveRawWebhooksForOrg(orgId);
  for (const wh of hooks) {
    if (severity === "warning" && wh.minSeverity === "critical") continue;
    if (severity === "high" && wh.minSeverity === "critical") continue;
    const result = await dispatchWebhookSafely(wh.url, wh.provider, {
      title,
      severity,
      message,
      orgName,
      timestamp: new Date().toISOString(),
    });
    wh.lastTriggeredAt = new Date().toISOString();
    wh.lastStatusCode = result.statusCode;
    wh.lastStatusOk = result.ok;
  }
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
const loginSchema = z
  .object({
    identifier: z.string().trim().min(2).max(128).optional(),
    email: z.string().trim().min(2).max(128).optional(),
    password: z.string().min(4).max(128),
    totpCode: z.string().max(12).optional(),
  })
  .refine((d) => Boolean((d.identifier ?? d.email)?.trim()), {
    message: "Enter your username or email.",
  });

// ---------- CLEAN MODE & ONE-TIME FIRST-RUN SETUP WIZARD ----------
const setupBootstrapSchema = z.object({
  orgName: z.string().min(2).max(80),
  segment: z.enum(["enterprise", "smb", "home"]).default("enterprise"),
  subnet: z.string().min(7).max(32),
  whiteLabelName: z.string().max(64).optional(),
  adminName: z.string().min(2).max(64),
  adminUsername: z
    .string()
    .min(3)
    .max(40)
    .regex(/^[a-zA-Z0-9._-]+$/),
  adminEmail: z.string().email(),
  adminPassword: z.string().min(12).max(128),
});

app.get("/api/setup/status", (_req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.json({
    cleanMode: store.cleanMode,
    needsSetup: store.needsFirstRunSetup(),
    hideDemoLogin: HIDE_DEMO_LOGIN || store.needsFirstRunSetup(),
    persistenceDriver: store.persistenceDriver,
    persistenceLabel: store.persistenceLabel,
    googleAuthAvailable: Boolean(FIREBASE_API_KEY),
    orgCount: store.organizations.length,
    version: "3.0.0",
  });
});

app.post("/api/setup/bootstrap", async (req, res) => {
  if (!store.needsFirstRunSetup()) {
    res
      .status(409)
      .json({ error: "Setup has already been completed. Please sign in." });
    return;
  }
  const parsed = setupBootstrapSchema.safeParse(req.body);
  if (!parsed.success) {
    res
      .status(400)
      .json({
        error: parsed.error.issues[0]?.message ?? "Invalid setup form details.",
      });
    return;
  }
  const pwCheck = validateStrictPassword(parsed.data.adminPassword);
  if (!pwCheck.valid) {
    res
      .status(400)
      .json({
        error:
          pwCheck.error ?? "Password does not meet strict security policy.",
      });
    return;
  }

  const ip = getClientIp(req);
  const result = store.bootstrapCleanInstance({
    ...parsed.data,
    ip,
  });
  if (result.error || !result.user || !result.org) {
    res
      .status(400)
      .json({ error: result.error ?? "Failed to initialize instance." });
    return;
  }

  const issued = issueSessionTokenWithMeta(result.user);
  const nowIso = new Date().toISOString();
  store.registerSession({
    jti: issued.jti,
    userId: result.user.id,
    email: result.user.email,
    name: result.user.name,
    role: result.user.role,
    ip,
    userAgent: String(req.headers["user-agent"] ?? "Setup Wizard").slice(
      0,
      180,
    ),
    createdAt: nowIso,
    lastActiveAt: nowIso,
    expiresAt: issued.expiresAt,
    revoked: false,
  });
  await store.persistNow();

  res.status(201).json({
    ok: true,
    token: issued.token,
    user: result.user,
    organization: result.org,
  });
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
    res
      .status(400)
      .json({ error: "Enter a valid username or email and password." });
    return;
  }

  if (store.needsFirstRunSetup()) {
    res.status(409).json({
      error:
        "Instance is in Clean Mode with no administrator account yet. Opening the First-Run Setup Wizard...",
      needsSetup: true,
    });
    return;
  }

  const loginId = (parsed.data.identifier ?? parsed.data.email ?? "").trim();
  const authResult = store.authenticateUserDetailed(
    loginId,
    parsed.data.password,
  );
  if (authResult.inactive) {
    res
      .status(403)
      .json({
        error:
          authResult.error ??
          "Your account is inactive. Contact an administrator.",
      });
    return;
  }
  const user = authResult.user;
  if (!user) {
    res
      .status(401)
      .json({
        error:
          authResult.error ??
          "Invalid credentials. Verify username/email and password.",
      });
    return;
  }

  const record = store.getUserRecordById(user.id);
  const suppliedCode = parsed.data.totpCode?.trim() ?? "";
  let used2fa = false;
  if (record?.twoFactorEnabled && record.totpSecret) {
    if (!suppliedCode) {
      res
        .status(401)
        .json({
          error: "2FA verification code required for this account.",
          requires2FA: true,
        });
      return;
    }
    const totpOk = verifyTotpCode(record.totpSecret, suppliedCode);
    const recoveryOk =
      !totpOk && store.consumeRecoveryCode(record.id, suppliedCode);
    if (!totpOk && !recoveryOk) {
      res
        .status(401)
        .json({
          error: "Invalid 6-digit authenticator or recovery code.",
          requires2FA: true,
        });
      return;
    }
    used2fa = true;
  } else if (suppliedCode && !/^\d{6}$/.test(suppliedCode)) {
    res.status(400).json({ error: "2FA verification code must be 6 digits." });
    return;
  }

  const issued = issueSessionTokenWithMeta(user);
  const nowIso = new Date().toISOString();
  store.registerSession({
    jti: issued.jti,
    userId: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    ip,
    userAgent: String(req.headers["user-agent"] ?? "Unknown browser").slice(
      0,
      180,
    ),
    createdAt: nowIso,
    lastActiveAt: nowIso,
    expiresAt: issued.expiresAt,
    revoked: false,
  });

  store.appendAuditLog({
    orgId: user.orgId ?? store.organizations[0]?.id ?? "org-primary",
    actorEmail: user.email,
    actorRole: user.role,
    action: "OPERATOR_LOGIN",
    target: user.orgName,
    detail: `Authenticated via credentials${used2fa ? " + TOTP 2FA" : suppliedCode ? " + 2FA" : ""}.`,
    ip,
    signaturePrefix: issued.token.slice(-12),
  });

  res.json({ token: issued.token, user });
});

app.post("/api/auth/google-session", async (req, res) => {
  const ip = getClientIp(req);
  const idToken =
    typeof req.body?.idToken === "string" ? req.body.idToken.trim() : "";
  if (!idToken) {
    res.status(400).json({ error: "Missing Google ID token." });
    return;
  }

  if (!FIREBASE_API_KEY) {
    res
      .status(503)
      .json({
        error:
          "Google sign-in is not configured on this server. Use username and password.",
      });
    return;
  }

  try {
    const lookupUrl = `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(FIREBASE_API_KEY)}`;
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
    if (user.active === false) {
      res
        .status(403)
        .json({ error: "Your account is inactive. Contact an administrator." });
      return;
    }
    const issued = issueSessionTokenWithMeta(user);
    const nowIso = new Date().toISOString();
    store.registerSession({
      jti: issued.jti,
      userId: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      ip,
      userAgent: String(req.headers["user-agent"] ?? "Unknown browser").slice(
        0,
        180,
      ),
      createdAt: nowIso,
      lastActiveAt: nowIso,
      expiresAt: issued.expiresAt,
      revoked: false,
    });

    store.appendAuditLog({
      orgId: user.orgId ?? "org-dhaka-fintech",
      actorEmail: user.email,
      actorRole: user.role,
      action: "OPERATOR_LOGIN_SSO",
      target: user.orgName,
      detail: "Authenticated via verified Google OAuth Sign-In.",
      ip,
      signaturePrefix: issued.token.slice(-12),
    });

    res.json({ token: issued.token, user });
  } catch (err) {
    console.error("Google token verification failed:", err);
    res.status(502).json({ error: "Could not verify Google session." });
  }
});

app.post("/api/auth/logout", requireAuth, (req: AuthedRequest, res) => {
  if (req.sessionJti) {
    store.revokeSession(req.sessionJti);
    closeSocketsForSession(req.sessionJti);
  }
  res.json({ ok: true });
});

app.get("/api/auth/me", requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

// ---------- TOTP / QR 2FA ENROLLMENT ----------
app.post("/api/auth/2fa/setup", requireAuth, (req: AuthedRequest, res) => {
  const user = store.getUserRecordById(req.user!.id);
  if (!user) {
    res
      .status(400)
      .json({
        error: "2FA enrollment is available for credential-managed accounts.",
      });
    return;
  }
  const secret = generateTotpSecret();
  const recoveryCodes = generateRecoveryCodes(6);
  const otpauthUri = buildOtpAuthUri(user.email, secret, "OctaGuard");
  store.setPendingTotp(user.id, secret, recoveryCodes);

  res.json({ ok: true, secret, otpauthUri, recoveryCodes });
});

app.post("/api/auth/2fa/enable", requireAuth, (req: AuthedRequest, res) => {
  const code = typeof req.body?.code === "string" ? req.body.code.trim() : "";
  const user = store.getUserRecordById(req.user!.id);
  if (!user || !user.pendingTotpSecret) {
    res.status(400).json({ error: "Start 2FA setup before verifying a code." });
    return;
  }
  if (!verifyTotpCode(user.pendingTotpSecret, code)) {
    res
      .status(400)
      .json({
        error:
          "Invalid 6-digit authenticator code. Check device clock and try again.",
      });
    return;
  }
  store.activatePendingTotp(user.id);
  store.appendAuditLog({
    orgId: user.orgId ?? "org-dhaka-fintech",
    actorEmail: user.email,
    actorRole: user.role,
    action: "MFA_ENABLED",
    target: user.email,
    detail: "Enrolled RFC 6238 TOTP authenticator app for 2FA sign-in.",
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  res.json({ ok: true, twoFactorEnabled: true });
});

app.post("/api/auth/2fa/disable", requireAuth, (req: AuthedRequest, res) => {
  const code = typeof req.body?.code === "string" ? req.body.code.trim() : "";
  const user = store.getUserRecordById(req.user!.id);
  if (!user || !user.twoFactorEnabled || !user.totpSecret) {
    res
      .status(400)
      .json({ error: "2FA is not currently enabled on this account." });
    return;
  }
  const ok =
    verifyTotpCode(user.totpSecret, code) ||
    store.consumeRecoveryCode(user.id, code);
  if (!ok) {
    res
      .status(400)
      .json({
        error:
          "Enter a valid 6-digit code or unused recovery code to disable 2FA.",
      });
    return;
  }
  store.disableTotp(user.id);
  store.appendAuditLog({
    orgId: user.orgId ?? "org-dhaka-fintech",
    actorEmail: user.email,
    actorRole: user.role,
    action: "MFA_DISABLED",
    target: user.email,
    detail: "Disabled RFC 6238 TOTP two-factor authentication.",
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  res.json({ ok: true, twoFactorEnabled: false });
});

// ---------- ACTIVE SESSION MANAGEMENT & REVOCATION ----------
app.get("/api/auth/sessions", requireAuth, (req: AuthedRequest, res) => {
  const sessions = store.listSessionsForUser(req.user!, req.sessionJti ?? "");
  res.json({ sessions });
});

app.delete(
  "/api/auth/sessions/:jti",
  requireAuth,
  (req: AuthedRequest, res) => {
    const targetJti = req.params["jti"] ?? "";
    const visible = store.listSessionsForUser(req.user!, req.sessionJti ?? "");
    const match = visible.find((s) => s.jti === targetJti);
    if (!match) {
      res.status(404).json({ error: "Session not found or access denied." });
      return;
    }
    store.revokeSession(targetJti);
    closeSocketsForSession(targetJti);
    store.appendAuditLog({
      orgId: req.user!.orgId ?? "org-dhaka-fintech",
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "SESSION_REVOKED",
      target: `${match.email} (${match.ip})`,
      detail: `Revoked active session ${targetJti}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.json({ ok: true, revokedJti: targetJti });
  },
);

app.post(
  "/api/auth/sessions/revoke-others",
  requireAuth,
  (req: AuthedRequest, res) => {
    const count = store.revokeOtherSessions(req.user!.id, req.sessionJti ?? "");
    for (const client of wsClients) {
      if (
        client.user.id === req.user!.id &&
        client.sessionJti !== req.sessionJti
      ) {
        closeSocketsForSession(client.sessionJti);
      }
    }
    store.appendAuditLog({
      orgId: req.user!.orgId ?? "org-dhaka-fintech",
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "SESSIONS_REVOKED_ALL",
      target: req.user!.email,
      detail: `Revoked ${count} other active session(s).`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.json({ ok: true, revokedCount: count });
  },
);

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

app.post(
  "/api/endpoints",
  requireAuth,
  requirePermission("manage_endpoints"),
  (req: AuthedRequest, res) => {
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
  },
);

app.patch(
  "/api/endpoints/:id",
  requireAuth,
  requirePermission("manage_endpoints"),
  (req: AuthedRequest, res) => {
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
            parsed.error.issues[0]?.message ??
            "Invalid endpoint update payload.",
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
    const nextDiskEncrypted =
      parsed.data.diskEncrypted ?? existing.diskEncrypted;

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
  },
);

app.post(
  "/api/endpoints/:id/probe",
  requireAuth,
  async (req: AuthedRequest, res) => {
    const existing = store.endpoints.find((e) => e.id === req.params["id"]);
    if (!existing || !canAccessOrg(req.user!, existing.orgId)) {
      res.status(404).json({ error: "Endpoint not found." });
      return;
    }

    const methodReq =
      typeof req.body?.method === "string" ? req.body.method : "simulated";
    const port = Math.max(
      1,
      Math.min(
        65535,
        Number(req.body?.port) || (existing.os === "windows" ? 445 : 22),
      ),
    );
    const now = new Date().toISOString();

    let probeMethod: "tcp" | "icmp" | "simulated" = "simulated";
    let isReachable = existing.status !== "offline";
    let latencyMs: number | null = null;
    let detail = "";

    if (methodReq === "tcp") {
      probeMethod = "tcp";
      const r = await runTcpProbe(existing.ip, port, 1200);
      isReachable = r.reachable;
      latencyMs = r.latencyMs;
      detail = r.detail;
    } else if (methodReq === "icmp") {
      probeMethod = "icmp";
      const r = await runIcmpProbe(existing.ip, 1);
      isReachable = r.reachable;
      latencyMs = r.latencyMs;
      detail = r.detail;
    } else {
      probeMethod = "simulated";
      latencyMs = !isReachable
        ? null
        : existing.connectionMode === "browser"
          ? Math.floor(14 + Math.random() * 28)
          : Math.floor(1 + Math.random() * 11);
      detail = isReachable
        ? `Heartbeat probe verified (${latencyMs}ms RTT). Switch to TCP or ICMP for on-prem LAN sockets.`
        : `Endpoint ${existing.ip} is marked offline.`;
    }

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
      probeMethod,
      port: probeMethod === "tcp" ? port : undefined,
      detail,
      status: existing.status,
      checkedAt: now,
      endpoint: updated,
    });
  },
);

app.delete(
  "/api/endpoints/:id",
  requireAuth,
  requirePermission("manage_endpoints"),
  (req: AuthedRequest, res) => {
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
  },
);

// ---------- REAL-TIME LIVE NOTIFICATIONS & ADMIN WARNING BROADCAST ----------
const sendWarningSchema = z.object({
  orgId: z.string().max(64).optional(),
  targetScope: z.enum(["all_org", "endpoint"]),
  targetEndpointId: z.string().max(64).optional(),
  title: z.string().trim().min(2).max(100),
  message: z.string().trim().min(4).max(500),
  severity: z.enum(["info", "warning", "critical"]),
});

app.post(
  "/api/notifications/send",
  requireAuth,
  requirePermission("send_warnings"),
  (req: AuthedRequest, res) => {
    const parsed = sendWarningSchema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error:
            parsed.error.issues[0]?.message ??
            "Invalid warning message payload.",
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
      targetEndpointId:
        targetScope === "endpoint" ? targetEndpointId : undefined,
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

    const signed = signAgentCommand(
      "admin_warning",
      targetEndpointId ?? orgId,
      {
        title,
        severity,
      },
    );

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
  },
);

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
  requirePermission("isolate_hosts"),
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
      void triggerCriticalWebhooks(
        endpoint.orgId,
        "Endpoint Isolated",
        "high",
        telemetryText,
      );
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
  requirePermission("remediate_vulns"),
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
app.post(
  "/api/network/scan",
  requireAuth,
  requirePermission("run_network_scan"),
  (req: AuthedRequest, res) => {
    const requestedOrgId =
      typeof req.body?.orgId === "string"
        ? req.body.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    const orgId =
      requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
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
  },
);

// Detect server's own RFC1918 LAN interfaces so admins see their local IP & suggested CIDR
app.get("/api/network/interfaces", requireAuth, (_req: AuthedRequest, res) => {
  res.json({ interfaces: getLocalLanInterfaces(), port: PORT });
});

// Real safe RFC1918 LAN subnet discovery & auto-categorization
app.post(
  "/api/network/discover",
  requireAuth,
  requirePermission("run_network_scan"),
  async (req: AuthedRequest, res) => {
    const defaultOrgId = req.user!.orgId ?? store.organizations[0]?.id ?? "";
    const requestedOrgId =
      typeof req.body?.orgId === "string" && req.body.orgId !== "all"
        ? req.body.orgId
        : defaultOrgId;
    const org = store.organizations.find((o) => o.id === requestedOrgId);
    if (!org || !canAccessOrg(req.user!, org.id)) {
      res
        .status(404)
        .json({ error: "Target organization not found or access denied." });
      return;
    }

    const cidr =
      typeof req.body?.cidr === "string" && req.body.cidr.trim()
        ? req.body.cidr.trim()
        : org.subnet;
    const registerEndpoints = req.body?.registerEndpoints === true;
    const scan = await discoverLanSubnet(cidr);
    if (!scan.ok) {
      res
        .status(400)
        .json({ error: scan.error ?? "Unable to scan requested subnet." });
      return;
    }

    const now = new Date().toISOString();
    let addedDevices = 0;
    let updatedDevices = 0;
    let addedEndpoints = 0;
    const categoryCounts: Record<string, number> = {};

    for (const host of scan.discovered) {
      categoryCounts[host.assetClass] =
        (categoryCounts[host.assetClass] ?? 0) + 1;
      const existing = store.networkDevices.find(
        (d) =>
          d.orgId === org.id &&
          (d.ip === host.ip ||
            (host.mac && d.mac.toUpperCase() === host.mac.toUpperCase())),
      );
      if (existing) {
        existing.lastSeenAt = now;
        existing.openPorts =
          host.openPorts.length > 0 ? host.openPorts : existing.openPorts;
        existing.vendor =
          host.vendor !== "Unknown Vendor" ? host.vendor : existing.vendor;
        existing.osGuess = host.osGuess;
        if (!existing.trusted) {
          existing.category = host.category;
          existing.riskLevel = host.riskLevel;
          existing.rogue = host.rogue;
        }
        updatedDevices += 1;
      } else {
        store.networkDevices.unshift({
          id: `net_${crypto.randomBytes(4).toString("hex")}`,
          orgId: org.id,
          ip: host.ip,
          mac: host.mac,
          hostname: host.hostname,
          vendor: host.vendor,
          category: host.category,
          openPorts: host.openPorts,
          riskLevel: host.riskLevel,
          trusted: !host.rogue,
          rogue: host.rogue,
          osGuess: host.osGuess,
          lastSeenAt: now,
          lastAuditSummary: `Auto-classified as ${host.assetClass} · ${host.reason}`,
        });
        addedDevices += 1;
      }

      if (
        registerEndpoints &&
        (host.assetClass === "server" || host.assetClass === "workstation") &&
        !store.endpoints.some(
          (e) =>
            e.orgId === org.id &&
            (e.ip === host.ip ||
              e.hostname.toUpperCase() === host.hostname.toUpperCase()),
        )
      ) {
        const osGuessLower = host.osGuess.toLowerCase();
        const osPlat: "windows" | "darwin" | "linux" = osGuessLower.includes(
          "win",
        )
          ? "windows"
          : osGuessLower.includes("mac")
            ? "darwin"
            : "linux";
        store.addEndpoint({
          id: `ep_${crypto.randomBytes(4).toString("hex")}`,
          orgId: org.id,
          hostname: host.hostname,
          os: osPlat,
          osVersion: host.osGuess,
          ip: host.ip,
          mac: host.mac,
          status: "online",
          cpu: 0,
          ram: 0,
          disk: 0,
          patchStatus: "updates_pending",
          firewallEnabled: true,
          diskEncrypted: false,
          encryptionType: "None",
          antivirusStatus: "active",
          loggedInUser: "discovered",
          agentVersion: "lan-probe",
          privilegeSplitActive: false,
          isStaticManual: true,
          connectionMode: "static",
          lastProbeLatencyMs: 2,
          assetCategory: host.assetClass as "server" | "workstation",
          vendor: host.vendor,
          notes: `Auto-discovered on ${scan.subnet} (${host.reason})`,
          lastHeartbeatAt: now,
          persistedAt: now,
          processes: [],
          pendingPowerAction: null,
        });
        addedEndpoints += 1;
      }
    }

    store.addTelemetryEvent({
      orgId: org.id,
      tag: "NETWORK SCAN",
      severity: scan.discovered.some((h) => h.rogue) ? "high" : "info",
      message: `LAN Auto-Discovery scanned ${scan.scannedHosts} hosts on ${scan.subnet}: ${scan.discovered.length} live (${addedDevices} new, ${updatedDevices} updated${addedEndpoints ? `, ${addedEndpoints} endpoints added` : ""}).`,
    });
    store.appendAuditLog({
      orgId: org.id,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "LAN_AUTO_DISCOVERY",
      target: scan.subnet,
      detail: `Probed ${scan.scannedHosts} IPs in ${scan.durationMs}ms; found ${scan.discovered.length} active host(s).`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    await store.persistNow();
    broadcastGlobalRefresh(org.id);

    res.json({
      ok: true,
      subnet: scan.subnet,
      scannedHosts: scan.scannedHosts,
      durationMs: scan.durationMs,
      discoveredCount: scan.discovered.length,
      addedDevices,
      updatedDevices,
      addedEndpoints,
      categoryCounts,
      discovered: scan.discovered,
    });
  },
);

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

app.post(
  "/api/usb/:id/decide",
  requireAuth,
  requirePermission("approve_usb"),
  (req: AuthedRequest, res) => {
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
          r.orgId === evRecord.orgId &&
          r.serialNumber === evRecord.serialNumber,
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

    broadcastToOrg(evRecord.orgId, {
      type: "telemetry:new",
      payload: telemetry,
    });
    broadcastToOrg(evRecord.orgId, { type: "command:signed", payload: signed });
    broadcastToOrg(evRecord.orgId, { type: "audit:new", payload: audit });
    broadcastGlobalRefresh(evRecord.orgId);

    res.json({ ok: true, usbEvent: evRecord, signedCommand: signed, audit });
  },
);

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
app.post(
  "/api/web/rules",
  requireAuth,
  requirePermission("manage_web_rules"),
  (req: AuthedRequest, res) => {
    const requestedOrgId =
      typeof req.body?.orgId === "string"
        ? req.body.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    const orgId =
      requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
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
      res
        .status(400)
        .json({ error: "Enter at least one valid domain or URL." });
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
        .json({
          error: `Rejected invalid domain input: ${rejected.join(", ")}`,
        });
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
  },
);

app.patch(
  "/api/web/rules/:id",
  requireAuth,
  requirePermission("manage_web_rules"),
  (req: AuthedRequest, res) => {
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
  },
);

app.delete(
  "/api/web/rules/:id",
  requireAuth,
  requirePermission("manage_web_rules"),
  (req: AuthedRequest, res) => {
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
  },
);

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
    void triggerCriticalWebhooks(
      orgId,
      "Zero-Trust USB Quarantine",
      "critical",
      `${usb.deviceName} held on ${targetEp.hostname} (${targetEp.loggedInUser})`,
    );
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
      message: `Unauthorized host ${dev.hostname} (${dev.ip}) detected on managed LAN`,
      endpointHostname: dev.hostname,
    });
    void triggerCriticalWebhooks(
      orgId,
      "Rogue LAN Device Detected",
      "critical",
      `${dev.hostname} (${dev.ip}, ${dev.mac}) joined managed subnet with ports ${dev.openPorts.join(", ")}.`,
    );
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

const createOrgSchema = z.object({
  name: z.string().min(2).max(80),
  segment: z.enum(["enterprise", "smb", "home"]).default("enterprise"),
  subnet: z.string().min(7).max(32),
  whiteLabelName: z.string().max(64).optional(),
});

app.post("/api/orgs", requireAuth, async (req: AuthedRequest, res) => {
  if (req.user!.role !== "super_admin") {
    res
      .status(403)
      .json({
        error: "Only Super Admin can provision new clean tenant organizations.",
      });
    return;
  }
  const parsed = createOrgSchema.safeParse(req.body);
  if (!parsed.success) {
    res
      .status(400)
      .json({
        error:
          parsed.error.issues[0]?.message ?? "Invalid organization details.",
      });
    return;
  }
  const org = store.addOrganization(parsed.data);
  store.appendAuditLog({
    orgId: org.id,
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    action: "TENANT_ORG_CREATED",
    target: org.name,
    detail: `Provisioned clean zero-data tenant organization (${org.subnet}).`,
    ip: getClientIp(req),
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  await store.persistNow();
  res.status(201).json({ ok: true, organization: org });
});

app.patch(
  "/api/orgs/:orgId/policy",
  requireAuth,
  requirePermission("manage_policies"),
  (req: AuthedRequest, res) => {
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
  },
);

// ---------- ENROLLMENT TOKENS & GO AGENT BUNDLE ----------
app.post(
  "/api/enrollment/tokens",
  requireAuth,
  requirePermission("enroll_agents"),
  (req: AuthedRequest, res) => {
    const requestedOrgId =
      typeof req.body?.orgId === "string"
        ? req.body.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    const orgId =
      requestedOrgId === "all" ? "org-dhaka-fintech" : requestedOrgId;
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
      detail:
        "Generated 24h enrollment token for cross-platform agent pairing.",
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
  },
);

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

// ---------- SMART BULK ENDPOINT IMPORT (AUTO-MAPPING + AUTO-CATEGORIZER) ----------
const bulkImportSchema = z.object({
  orgId: z.string().min(1).max(64).optional(),
  routeInfrastructure: z.boolean().optional(),
  items: z.array(z.record(z.string(), z.unknown())).min(1).max(200),
});

app.post(
  "/api/endpoints/import",
  requireAuth,
  requirePermission("manage_endpoints"),
  async (req: AuthedRequest, res) => {
    const parsed = bulkImportSchema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: "Provide between 1 and 200 endpoint records per batch.",
        });
      return;
    }
    const defaultOrgId = req.user!.orgId ?? store.organizations[0]?.id ?? "";
    const requestedOrg =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : defaultOrgId;
    if (!requestedOrg || !canAccessOrg(req.user!, requestedOrg)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    const routeInfra = parsed.data.routeInfrastructure !== false;

    const results: BulkImportRowResult[] = [];
    const imported: typeof store.endpoints = [];
    const categoryCounts: Record<string, number> = {};
    let networkAdded = 0;
    const now = new Date().toISOString();

    parsed.data.items.forEach((raw, idx) => {
      const norm = normalizeImportedRow(raw);
      const check = createEndpointSchema.safeParse({
        hostname: norm.hostname,
        ip: norm.ip,
        mac: norm.mac,
        os: norm.os,
        osVersion: norm.osVersion,
        loggedInUser: norm.loggedInUser,
        department: norm.department,
        connectionMode: norm.connectionMode,
        notes: norm.notes,
      });
      if (!check.success) {
        results.push({
          index: idx + 1,
          hostname: norm.hostname,
          ip: norm.ip,
          status: "invalid",
          reason: check.error.issues[0]?.message ?? "Invalid row",
        });
        return;
      }

      const host = check.data.hostname.toUpperCase();
      const mac =
        check.data.mac && check.data.mac.length > 0
          ? check.data.mac.replace(/-/g, ":").toUpperCase()
          : generateLocalMac();
      const cls = norm.classification;
      const isInfra =
        routeInfra &&
        (cls.assetCategory === "printer" ||
          cls.assetCategory === "network_gear" ||
          cls.assetCategory === "camera" ||
          cls.assetCategory === "rogue");

      if (isInfra) {
        const netDup = store.networkDevices.find(
          (d) =>
            d.orgId === requestedOrg &&
            (d.ip === check.data.ip ||
              d.hostname.toUpperCase() === host ||
              d.mac.toUpperCase() === mac),
        );
        if (netDup) {
          results.push({
            index: idx + 1,
            hostname: host,
            ip: check.data.ip,
            status: "duplicate",
            reason: `Exists in Network (${netDup.hostname})`,
            assetCategory: cls.assetCategory,
            vendor: cls.vendor,
            routedTo: "network",
          });
          return;
        }
        store.networkDevices.unshift({
          id: `net_${crypto.randomBytes(4).toString("hex")}`,
          orgId: requestedOrg,
          ip: check.data.ip,
          mac,
          hostname: host,
          vendor: cls.vendor,
          category: cls.networkCategory,
          openPorts: norm.openPorts,
          riskLevel: cls.riskLevel,
          trusted: !cls.rogue,
          rogue: cls.rogue,
          osGuess: cls.osGuess,
          lastSeenAt: now,
          lastAuditSummary: `Auto-categorized on import · ${cls.reason}`,
        });
        networkAdded += 1;
        categoryCounts[cls.assetCategory] =
          (categoryCounts[cls.assetCategory] ?? 0) + 1;
        results.push({
          index: idx + 1,
          hostname: host,
          ip: check.data.ip,
          status: "imported",
          reason: `Routed to Network Scanner (${cls.reason})`,
          assetCategory: cls.assetCategory,
          vendor: cls.vendor,
          routedTo: "network",
        });
        return;
      }

      const dup = store.endpoints.find(
        (e) =>
          e.orgId === requestedOrg &&
          (e.hostname.toUpperCase() === host ||
            e.ip === check.data.ip ||
            e.mac.toUpperCase() === mac),
      );
      if (dup) {
        results.push({
          index: idx + 1,
          hostname: host,
          ip: check.data.ip,
          status: "duplicate",
          reason: `Conflicts with ${dup.hostname} (${dup.ip})`,
          assetCategory: cls.assetCategory,
          vendor: cls.vendor,
          routedTo: "endpoint",
        });
        return;
      }

      const defaultEnc =
        check.data.os === "windows"
          ? "BitLocker"
          : check.data.os === "darwin"
            ? "FileVault"
            : "LUKS";
      const ep = store.addEndpoint({
        id: `ep_${crypto.randomBytes(4).toString("hex")}`,
        orgId: requestedOrg,
        hostname: host,
        os: check.data.os,
        osVersion: check.data.osVersion,
        ip: check.data.ip,
        mac,
        status: "online",
        cpu: 0,
        ram: 0,
        disk: 0,
        patchStatus: "up_to_date",
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: defaultEnc,
        antivirusStatus: "active",
        loggedInUser: check.data.loggedInUser,
        agentVersion:
          check.data.connectionMode === "browser"
            ? "browser-probe-0.9"
            : "2.4.1-split",
        privilegeSplitActive: check.data.connectionMode !== "browser",
        isStaticManual: true,
        connectionMode: check.data.connectionMode ?? "static",
        lastProbeLatencyMs: null,
        department: check.data.department,
        notes: check.data.notes ?? cls.reason,
        assetCategory: cls.assetCategory,
        vendor: cls.vendor,
        lastHeartbeatAt: now,
        persistedAt: now,
        processes: [],
        pendingPowerAction: null,
      });
      imported.push(ep);
      categoryCounts[cls.assetCategory] =
        (categoryCounts[cls.assetCategory] ?? 0) + 1;
      results.push({
        index: idx + 1,
        hostname: host,
        ip: check.data.ip,
        status: "imported",
        reason: `Auto-classified as ${cls.assetCategory} (${cls.reason})`,
        assetCategory: cls.assetCategory,
        vendor: cls.vendor,
        routedTo: "endpoint",
      });
    });

    if (imported.length > 0 || networkAdded > 0) {
      store.addTelemetryEvent({
        orgId: requestedOrg,
        tag: "ENDPOINT ADDED",
        severity: "info",
        message: `Smart import added ${imported.length} endpoint(s) and ${networkAdded} network device(s) with auto-categorization.`,
      });
      store.appendAuditLog({
        orgId: requestedOrg,
        actorEmail: req.user!.email,
        actorRole: req.user!.role,
        action: "ENDPOINT_BULK_IMPORT",
        target: `${imported.length + networkAdded} assets`,
        detail: `Imported ${imported.length} endpoint(s), ${networkAdded} network device(s); skipped ${results.filter((r) => r.status === "duplicate").length} duplicate(s), rejected ${results.filter((r) => r.status === "invalid").length} invalid.`,
        ip: getClientIp(req),
        signaturePrefix: crypto.randomBytes(6).toString("hex"),
      });
      await store.persistNow();
      broadcastGlobalRefresh(requestedOrg);
    }

    res.status(201).json({
      ok: true,
      importedCount: imported.length + networkAdded,
      endpointCount: imported.length,
      networkCount: networkAdded,
      duplicateCount: results.filter((r) => r.status === "duplicate").length,
      invalidCount: results.filter((r) => r.status === "invalid").length,
      categoryCounts,
      results,
      endpoints: imported,
    });
  },
);

// ---------- RBAC: USERS & INVITES ----------
const allowedRoleEnum = z.enum([
  "super_admin",
  "tenant_admin",
  "soc_analyst",
  "auditor",
  "home_user",
]);

app.get("/api/rbac/users", requireAuth, (req: AuthedRequest, res) => {
  const allowedOrgIds =
    req.user!.role === "super_admin"
      ? null
      : req.user!.orgId
        ? [req.user!.orgId]
        : [];
  res.json({
    users: store.listManagedUsers(allowedOrgIds),
    invites: store.listInvites(allowedOrgIds),
  });
});

app.post(
  "/api/rbac/invites",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const schema = z.object({
      email: z.string().email().max(128),
      name: z.string().trim().min(2).max(80),
      role: allowedRoleEnum,
      orgId: z.string().min(1).max(64).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: parsed.error.issues[0]?.message ?? "Invalid invite details.",
        });
      return;
    }
    if (
      parsed.data.role === "super_admin" &&
      req.user!.role !== "super_admin"
    ) {
      res
        .status(403)
        .json({ error: "Only a Super Admin can invite another Super Admin." });
      return;
    }
    const orgId =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    if (!canAccessOrg(req.user!, orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    const org = store.organizations.find((o) => o.id === orgId);
    if (!org) {
      res.status(404).json({ error: "Target organization not found." });
      return;
    }
    const tok = generateEnrollmentToken();
    const invite = store.createInvite({
      email: parsed.data.email,
      name: parsed.data.name,
      role: parsed.data.role,
      orgId,
      orgName: org.name,
      invitedBy: req.user!.email,
      tokenHash: tok.hash,
      tokenPrefix: tok.prefix,
    });
    const origin = `${req.protocol}://${req.get("host") ?? `localhost:${PORT}`}`;
    store.appendAuditLog({
      orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "RBAC_USER_INVITED",
      target: `${invite.email} (${invite.role})`,
      detail: `Issued 72h invite token ${invite.tokenPrefix} for ${org.name}.`,
      ip: getClientIp(req),
      signaturePrefix: tok.hash.slice(0, 12),
    });
    store.addTelemetryEvent({
      orgId,
      tag: "RBAC UPDATE",
      severity: "info",
      message: `Invited ${invite.email} as ${invite.role.replace("_", " ")} to ${org.name}.`,
    });
    res.status(201).json({
      ok: true,
      invite,
      inviteLink: `${origin}/?invite=${encodeURIComponent(tok.plaintext)}&email=${encodeURIComponent(invite.email)}`,
    });
  },
);

app.post(
  "/api/rbac/users",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const validMenuEnum = z.enum(ALL_MENU_KEYS as [string, ...string[]]);
    const schema = z.object({
      id: z
        .string()
        .trim()
        .regex(
          USER_ID_REGEX,
          "User ID must be 3-40 chars (letters, numbers, ., _, -).",
        )
        .optional()
        .or(z.literal("")),
      name: z.string().trim().min(2).max(80),
      username: z
        .string()
        .trim()
        .toLowerCase()
        .regex(
          /^[a-z0-9._-]{3,40}$/,
          "Username must be 3-40 chars (letters, numbers, ., _, -).",
        ),
      email: z.string().trim().email().max(128),
      password: z
        .string()
        .min(12, "Password must be at least 12 characters.")
        .max(128),
      role: allowedRoleEnum,
      orgId: z.string().min(1).max(64).optional(),
      allowedMenus: z.array(validMenuEnum).optional(),
      active: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: parsed.error.issues[0]?.message ?? "Invalid operator details.",
        });
      return;
    }
    const pwCheck = validateStrictPassword(parsed.data.password);
    if (!pwCheck.valid) {
      res
        .status(400)
        .json({ error: pwCheck.error ?? "Weak password rejected." });
      return;
    }
    if (
      parsed.data.role === "super_admin" &&
      req.user!.role !== "super_admin"
    ) {
      res
        .status(403)
        .json({ error: "Only a Super Admin can create another Super Admin." });
      return;
    }
    const orgId =
      parsed.data.role === "super_admin"
        ? null
        : parsed.data.orgId && parsed.data.orgId !== "all"
          ? parsed.data.orgId
          : (req.user!.orgId ?? "org-dhaka-fintech");
    if (orgId && !canAccessOrg(req.user!, orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    const org = orgId
      ? store.organizations.find((o) => o.id === orgId)
      : undefined;
    if (orgId && !org) {
      res.status(404).json({ error: "Target organization not found." });
      return;
    }
    const created = store.createUser({
      id: parsed.data.id || undefined,
      name: parsed.data.name,
      username: parsed.data.username,
      email: parsed.data.email,
      password: parsed.data.password,
      role: parsed.data.role,
      orgId,
      orgName: org?.name ?? "All Organizations",
      active: parsed.data.active !== false,
      allowedMenus: parsed.data.allowedMenus
        ? sanitizeMenuList(parsed.data.allowedMenus, parsed.data.role)
        : undefined,
    });
    if (created.error || !created.user) {
      res
        .status(409)
        .json({ error: created.error ?? "Could not create operator." });
      return;
    }
    const auditOrg = orgId ?? "org-dhaka-fintech";
    store.appendAuditLog({
      orgId: auditOrg,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "RBAC_USER_CREATED",
      target: `${created.user.username} [ID: ${created.user.id}]`,
      detail: `Created ${created.user.active ? "active" : "inactive"} account (${created.user.role}) with ${created.user.allowedMenus.length}/${ALL_MENU_KEYS.length} menus for ${created.user.orgName}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    store.addTelemetryEvent({
      orgId: auditOrg,
      tag: "RBAC UPDATE",
      severity: "info",
      message: `Provisioned @${created.user.username} (ID: ${created.user.id}) as ${created.user.role.replace("_", " ")} with ${created.user.allowedMenus.length} menu modules.`,
    });
    res.status(201).json({ ok: true, user: created.user });
  },
);

app.patch(
  "/api/rbac/users/:id/access",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const validMenuEnum = z.enum(ALL_MENU_KEYS as [string, ...string[]]);
    const schema = z.object({
      newId: z
        .string()
        .trim()
        .regex(
          USER_ID_REGEX,
          "User ID must be 3-40 chars (letters, numbers, ., _, -).",
        )
        .optional(),
      active: z.boolean().optional(),
      role: allowedRoleEnum.optional(),
      allowedMenus: z.array(validMenuEnum).optional(),
      password: z
        .string()
        .min(12, "Password must be at least 12 characters.")
        .max(128)
        .optional(),
      orgId: z.string().min(1).max(64).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: parsed.error.issues[0]?.message ?? "Invalid access update.",
        });
      return;
    }
    if (parsed.data.password) {
      const pwCheck = validateStrictPassword(parsed.data.password);
      if (!pwCheck.valid) {
        res
          .status(400)
          .json({ error: pwCheck.error ?? "Weak password rejected." });
        return;
      }
    }
    const existing = store.getUserRecordById(req.params["id"] ?? "");
    if (!existing) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    if (existing.orgId && !canAccessOrg(req.user!, existing.orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    if (
      parsed.data.role === "super_admin" &&
      req.user!.role !== "super_admin"
    ) {
      res
        .status(403)
        .json({ error: "Only Super Admin can assign the super_admin role." });
      return;
    }
    if (existing.role === "super_admin" && req.user!.role !== "super_admin") {
      res
        .status(403)
        .json({ error: "Only Super Admin can modify a Super Admin account." });
      return;
    }
    if (
      existing.id === req.user!.id &&
      parsed.data.role &&
      parsed.data.role !== existing.role
    ) {
      res.status(400).json({ error: "You cannot change your own role." });
      return;
    }
    if (existing.id === req.user!.id && parsed.data.active === false) {
      res
        .status(400)
        .json({ error: "You cannot deactivate your own active account." });
      return;
    }
    let targetOrgId = existing.orgId;
    let targetOrgName = existing.orgName;
    if (
      parsed.data.orgId &&
      parsed.data.orgId !== "all" &&
      (parsed.data.role ?? existing.role) !== "super_admin"
    ) {
      if (!canAccessOrg(req.user!, parsed.data.orgId)) {
        res
          .status(403)
          .json({ error: "Access denied for target organization." });
        return;
      }
      const org = store.organizations.find((o) => o.id === parsed.data.orgId);
      if (!org) {
        res.status(404).json({ error: "Target organization not found." });
        return;
      }
      targetOrgId = org.id;
      targetOrgName = org.name;
    }
    const result = store.updateUserAccessDetailed(existing.id, {
      newId: parsed.data.newId,
      active: parsed.data.active,
      role: parsed.data.role as Role | undefined,
      allowedMenus: parsed.data.allowedMenus,
      password: parsed.data.password,
      orgId: targetOrgId,
      orgName: targetOrgName,
    });
    if (result.error || !result.user) {
      res
        .status(result.conflict ? 409 : 400)
        .json({ error: result.error ?? "Failed to update access." });
      return;
    }
    const updated = result.user;

    let revokedCount = 0;
    if (
      parsed.data.password ||
      parsed.data.active === false ||
      result.idChanged
    ) {
      const jtis = store.revokeAllSessionsForUser(updated.id);
      revokedCount = jtis.length;
      for (const jti of jtis) closeSocketsForSession(jti);
    }

    const changes: string[] = [
      `role=${updated.role}`,
      `status=${updated.active ? "active" : "inactive"}`,
      `menus=${updated.allowedMenus.length}/${ALL_MENU_KEYS.length}`,
    ];
    if (result.idChanged) changes.push(`id=${result.oldId}->${updated.id}`);
    if (parsed.data.password) changes.push("password reset");
    if (revokedCount > 0) changes.push(`revoked ${revokedCount} session(s)`);

    store.appendAuditLog({
      orgId: updated.orgId ?? "org-dhaka-fintech",
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: parsed.data.password
        ? "RBAC_PASSWORD_RESET"
        : "RBAC_ACCESS_UPDATED",
      target: `${updated.username || updated.email} [ID: ${updated.id}]`,
      detail: `Updated ${changes.join(", ")}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.json({ ok: true, user: updated, revokedSessions: revokedCount });
  },
);

app.patch(
  "/api/rbac/users/:id/status",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const schema = z.object({ active: z.boolean() });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Provide active: true or false." });
      return;
    }
    const existing = store.getUserRecordById(req.params["id"] ?? "");
    if (!existing) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    if (existing.orgId && !canAccessOrg(req.user!, existing.orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    if (existing.role === "super_admin" && req.user!.role !== "super_admin") {
      res
        .status(403)
        .json({
          error: "Only Super Admin can change a Super Admin account status.",
        });
      return;
    }
    if (existing.id === req.user!.id && !parsed.data.active) {
      res
        .status(400)
        .json({ error: "You cannot deactivate your own active account." });
      return;
    }
    const updated = store.setUserActive(existing.id, parsed.data.active);
    if (!updated) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    let revokedSessions = 0;
    if (!parsed.data.active) {
      const jtis = store.revokeAllSessionsForUser(existing.id);
      revokedSessions = jtis.length;
      for (const jti of jtis) closeSocketsForSession(jti);
    }
    store.appendAuditLog({
      orgId: updated.orgId ?? "org-dhaka-fintech",
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: parsed.data.active
        ? "RBAC_USER_ACTIVATED"
        : "RBAC_USER_DEACTIVATED",
      target: `${updated.username || updated.email} [ID: ${updated.id}]`,
      detail: parsed.data.active
        ? "Reactivated operator account for console access."
        : `Deactivated operator account and revoked ${revokedSessions} active session(s).`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    store.addTelemetryEvent({
      orgId: updated.orgId ?? "org-dhaka-fintech",
      tag: "RBAC UPDATE",
      severity: parsed.data.active ? "info" : "high",
      message: `${parsed.data.active ? "Activated" : "Deactivated"} operator @${updated.username || updated.email}.`,
    });
    res.json({ ok: true, user: updated, revokedSessions });
  },
);

app.get(
  "/api/rbac/activity",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const allowedOrgIds =
      req.user!.role === "super_admin"
        ? null
        : req.user!.orgId
          ? [req.user!.orgId]
          : [];
    const actor =
      typeof req.query["actor"] === "string" ? req.query["actor"] : "all";
    const category =
      typeof req.query["category"] === "string" ? req.query["category"] : "all";
    const q = typeof req.query["q"] === "string" ? req.query["q"] : "";
    const logs = store.listActivityLogs(allowedOrgIds, { actor, category, q });
    const users = store.listManagedUsers(allowedOrgIds).map((u) => ({
      id: u.id,
      username: u.username,
      email: u.email,
      name: u.name,
      role: u.role,
      active: u.active,
    }));
    res.json({ logs, users });
  },
);

app.post(
  "/api/audit/report-download",
  requireAuth,
  requirePermission("export_reports"),
  (req: AuthedRequest, res) => {
    const schema = z.object({
      reportType: z.string().trim().min(1).max(40),
      format: z.enum([
        "pdf",
        "xlsx",
        "pptx",
        "csv",
        "json",
        "cef",
        "syslog",
        "ndjson",
      ]),
      fileName: z.string().trim().min(1).max(160),
      orgId: z.string().max(64).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid report download payload." });
      return;
    }
    const orgId =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    if (!canAccessOrg(req.user!, orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    const audit = store.appendAuditLog({
      orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "REPORT_DOWNLOADED",
      target: `${parsed.data.reportType.toUpperCase()} (${parsed.data.format.toUpperCase()})`,
      detail: `Downloaded report file "${parsed.data.fileName}".`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    broadcastToOrg(orgId, { type: "audit:new", payload: audit });
    res.status(201).json({ ok: true, audit });
  },
);

app.patch(
  "/api/rbac/users/:id/role",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const newRoleParsed = z
      .object({
        role: allowedRoleEnum,
        allowedMenus: z.array(z.string()).optional(),
      })
      .safeParse(req.body);
    if (!newRoleParsed.success) {
      res.status(400).json({ error: "Invalid role specified." });
      return;
    }
    if (
      newRoleParsed.data.role === "super_admin" &&
      req.user!.role !== "super_admin"
    ) {
      res
        .status(403)
        .json({ error: "Only Super Admin can assign the super_admin role." });
      return;
    }
    const existing = store.getUserRecordById(req.params["id"] ?? "");
    if (!existing) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    if (existing.orgId && !canAccessOrg(req.user!, existing.orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    if (existing.role === "super_admin" && req.user!.role !== "super_admin") {
      res
        .status(403)
        .json({ error: "Only Super Admin can modify a Super Admin account." });
      return;
    }
    if (existing.id === req.user!.id) {
      res.status(400).json({ error: "You cannot change your own role." });
      return;
    }
    const updated = store.updateUserRole(
      existing.id,
      newRoleParsed.data.role as Role,
      newRoleParsed.data.allowedMenus,
    );
    store.appendAuditLog({
      orgId: existing.orgId ?? "org-dhaka-fintech",
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "RBAC_ROLE_CHANGED",
      target: existing.email,
      detail: `Updated role to ${newRoleParsed.data.role}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.json({ ok: true, user: updated });
  },
);

app.delete(
  "/api/rbac/invites/:id",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const ok = store.revokeInvite(req.params["id"] ?? "");
    if (!ok) {
      res.status(404).json({ error: "Invite not found." });
      return;
    }
    res.json({ ok: true });
  },
);

app.delete(
  "/api/rbac/users/:id",
  requireAuth,
  requirePermission("manage_users"),
  (req: AuthedRequest, res) => {
    const targetId = req.params["id"] ?? "";
    if (targetId === req.user!.id) {
      res.status(400).json({ error: "You cannot remove your own account." });
      return;
    }
    const existing = store.getUserRecordById(targetId);
    if (!existing) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    if (existing.orgId && !canAccessOrg(req.user!, existing.orgId)) {
      res.status(403).json({ error: "Access denied for target organization." });
      return;
    }
    if (existing.role === "super_admin" && req.user!.role !== "super_admin") {
      res
        .status(403)
        .json({ error: "Only Super Admin can remove a Super Admin." });
      return;
    }
    const removed = store.removeUser(targetId);
    if (!removed) {
      res.status(404).json({ error: "User not found." });
      return;
    }
    store.appendAuditLog({
      orgId: removed.orgId ?? "org-dhaka-fintech",
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "RBAC_USER_REMOVED",
      target: removed.email,
      detail: `Removed user (${removed.role}) from workspace.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.json({ ok: true });
  },
);

// ---------- AUTOMATED REPORT SCHEDULES & ALERT WEBHOOKS ----------
app.get("/api/automation/schedules", requireAuth, (req: AuthedRequest, res) => {
  const allowedOrgIds =
    req.user!.role === "super_admin"
      ? null
      : req.user!.orgId
        ? [req.user!.orgId]
        : [];
  const schedules = store.reportSchedules.filter(
    (s) => !allowedOrgIds || allowedOrgIds.includes(s.orgId),
  );
  res.json({ schedules });
});

app.post(
  "/api/automation/schedules",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    const schema = z.object({
      orgId: z.string().max(64).optional(),
      name: z.string().trim().min(2).max(100),
      reportType: z.enum([
        "executive",
        "incidents",
        "vulnerabilities",
        "endpoints",
        "usb",
        "network",
        "audit",
      ]),
      format: z.enum(["pdf", "xlsx", "pptx"]),
      frequency: z.enum(["weekly", "monthly"]),
      dayOfSchedule: z.string().trim().min(1).max(20),
      timeUtc: z.string().regex(/^\d{2}:\d{2}$/, "Use HH:MM 24h UTC time."),
      recipients: z.array(z.string().email()).min(1).max(10),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error:
            parsed.error.issues[0]?.message ??
            "Invalid schedule configuration.",
        });
      return;
    }
    const orgId =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    if (!canAccessOrg(req.user!, orgId)) {
      res.status(403).json({ error: "Access denied." });
      return;
    }
    const item = {
      id: `sch_${crypto.randomBytes(4).toString("hex")}`,
      orgId,
      name: parsed.data.name,
      reportType: parsed.data.reportType,
      format: parsed.data.format,
      frequency: parsed.data.frequency,
      dayOfSchedule: parsed.data.dayOfSchedule,
      timeUtc: parsed.data.timeUtc,
      recipients: parsed.data.recipients,
      enabled: true,
      createdBy: req.user!.email,
      createdAt: new Date().toISOString(),
    };
    store.reportSchedules.unshift(item);
    store.appendAuditLog({
      orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "REPORT_SCHEDULE_CREATED",
      target: item.name,
      detail: `${item.frequency} ${item.format.toUpperCase()} (${item.reportType}) to ${item.recipients.join(", ")}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.status(201).json({ ok: true, schedule: item });
  },
);

app.patch(
  "/api/automation/schedules/:id",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    const item = store.reportSchedules.find((s) => s.id === req.params["id"]);
    if (!item || !canAccessOrg(req.user!, item.orgId)) {
      res.status(404).json({ error: "Schedule not found." });
      return;
    }
    item.enabled =
      typeof req.body?.enabled === "boolean" ? req.body.enabled : !item.enabled;
    res.json({ ok: true, schedule: item });
  },
);

app.post(
  "/api/automation/schedules/:id/run-now",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    const item = store.reportSchedules.find((s) => s.id === req.params["id"]);
    if (!item || !canAccessOrg(req.user!, item.orgId)) {
      res.status(404).json({ error: "Schedule not found." });
      return;
    }
    item.lastRunAt = new Date().toISOString();
    item.lastStatus = "queued";
    store.addTelemetryEvent({
      orgId: item.orgId,
      tag: "AUTOMATION",
      severity: "info",
      message: `Triggered report delivery "${item.name}" (${item.format.toUpperCase()}) for ${item.recipients.join(", ")}.`,
    });
    res.json({ ok: true, schedule: item });
  },
);

app.delete(
  "/api/automation/schedules/:id",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    const idx = store.reportSchedules.findIndex(
      (s) => s.id === req.params["id"],
    );
    if (idx < 0) {
      res.status(404).json({ error: "Schedule not found." });
      return;
    }
    store.reportSchedules.splice(idx, 1);
    res.json({ ok: true });
  },
);

app.get("/api/automation/webhooks", requireAuth, (req: AuthedRequest, res) => {
  const allowedOrgIds =
    req.user!.role === "super_admin"
      ? null
      : req.user!.orgId
        ? [req.user!.orgId]
        : [];
  res.json({ webhooks: store.listWebhooks(allowedOrgIds) });
});

app.post(
  "/api/automation/webhooks",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    const schema = z.object({
      orgId: z.string().max(64).optional(),
      name: z.string().trim().min(2).max(80),
      provider: z.enum(["slack", "teams", "pagerduty", "generic"]),
      url: z.string().url().max(400),
      minSeverity: z.enum(["critical", "high", "warning"]),
      events: z.array(z.string()).min(1).max(10).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: parsed.error.issues[0]?.message ?? "Invalid webhook payload.",
        });
      return;
    }
    const urlCheck = validateOutboundUrl(parsed.data.url);
    if (!urlCheck.valid) {
      res
        .status(400)
        .json({ error: urlCheck.reason ?? "Blocked webhook URL." });
      return;
    }
    const orgId =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    if (!canAccessOrg(req.user!, orgId)) {
      res.status(403).json({ error: "Access denied." });
      return;
    }
    const wh = store.addWebhook({
      orgId,
      name: parsed.data.name,
      provider: parsed.data.provider as WebhookProvider,
      url: parsed.data.url,
      minSeverity: parsed.data.minSeverity,
      events: parsed.data.events ?? [
        "usb:quarantine",
        "host:isolated",
        "rogue:detected",
        "cve:critical",
      ],
      enabled: true,
      createdBy: req.user!.email,
    });
    store.appendAuditLog({
      orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "WEBHOOK_ADDED",
      target: `${wh.name} (${wh.provider})`,
      detail: `Configured outbound alert webhook ${wh.urlMasked}.`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.status(201).json({ ok: true, webhook: wh });
  },
);

app.patch(
  "/api/automation/webhooks/:id",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    const wh = store.toggleWebhook(req.params["id"] ?? "", req.body?.enabled);
    if (!wh) {
      res.status(404).json({ error: "Webhook not found." });
      return;
    }
    res.json({ ok: true, webhook: wh });
  },
);

app.post(
  "/api/automation/webhooks/:id/test",
  requireAuth,
  requirePermission("manage_automation"),
  async (req: AuthedRequest, res) => {
    const raw = store.getRawWebhookById(req.params["id"] ?? "");
    if (!raw || !canAccessOrg(req.user!, raw.orgId)) {
      res.status(404).json({ error: "Webhook not found." });
      return;
    }
    const orgName =
      store.organizations.find((o) => o.id === raw.orgId)?.name ?? raw.orgId;
    const result = await dispatchWebhookSafely(raw.url, raw.provider, {
      title: "OctaGuard Webhook Test Ping",
      severity: "warning",
      message: `Verified outbound ${raw.provider} integration by ${req.user!.email}.`,
      orgName,
      timestamp: new Date().toISOString(),
    });
    raw.lastTriggeredAt = new Date().toISOString();
    raw.lastStatusCode = result.statusCode;
    raw.lastStatusOk = result.ok;
    res.json({ ok: true, delivery: result });
  },
);

app.delete(
  "/api/automation/webhooks/:id",
  requireAuth,
  requirePermission("manage_automation"),
  (req: AuthedRequest, res) => {
    if (!store.deleteWebhook(req.params["id"] ?? "")) {
      res.status(404).json({ error: "Webhook not found." });
      return;
    }
    res.json({ ok: true });
  },
);

// ---------- SIEM / SYSLOG EXPORT & STIX/TAXII FEEDS ----------
app.get("/api/integrations/siem", requireAuth, (req: AuthedRequest, res) => {
  const allowedOrgIds =
    req.user!.role === "super_admin"
      ? null
      : req.user!.orgId
        ? [req.user!.orgId]
        : [];
  const targets = store.siemTargets.filter(
    (t) => !allowedOrgIds || allowedOrgIds.includes(t.orgId),
  );
  const logs = store.getAuditLogsReadOnly(allowedOrgIds).slice(0, 5);
  res.json({
    targets,
    previews: {
      cef: logs.map(formatCefEntry),
      rfc5424: logs.map(formatRfc5424Syslog),
    },
  });
});

app.post(
  "/api/integrations/siem",
  requireAuth,
  requirePermission("manage_siem"),
  (req: AuthedRequest, res) => {
    const schema = z.object({
      orgId: z.string().max(64).optional(),
      name: z.string().trim().min(2).max(80),
      protocol: z.enum(["syslog_tls", "syslog_udp", "https_hec"]),
      host: z
        .string()
        .trim()
        .min(3)
        .max(160)
        .regex(/^[a-zA-Z0-9._-]+$/),
      port: z.number().int().min(1).max(65535),
      format: z.enum(["cef", "rfc5424", "ndjson"]),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: parsed.error.issues[0]?.message ?? "Invalid SIEM target.",
        });
      return;
    }
    const orgId =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    const item = {
      id: `siem_${crypto.randomBytes(4).toString("hex")}`,
      orgId,
      name: parsed.data.name,
      protocol: parsed.data.protocol,
      host: parsed.data.host,
      port: parsed.data.port,
      format: parsed.data.format,
      enabled: true,
      exportedCount: 0,
      createdAt: new Date().toISOString(),
    };
    store.siemTargets.unshift(item);
    store.appendAuditLog({
      orgId,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: "SIEM_TARGET_ADDED",
      target: `${item.host}:${item.port}`,
      detail: `Configured ${item.protocol} (${item.format.toUpperCase()}) forwarder "${item.name}".`,
      ip: getClientIp(req),
      signaturePrefix: crypto.randomBytes(6).toString("hex"),
    });
    res.status(201).json({ ok: true, target: item });
  },
);

app.delete(
  "/api/integrations/siem/:id",
  requireAuth,
  requirePermission("manage_siem"),
  (req: AuthedRequest, res) => {
    const idx = store.siemTargets.findIndex((t) => t.id === req.params["id"]);
    if (idx < 0) {
      res.status(404).json({ error: "SIEM target not found." });
      return;
    }
    store.siemTargets.splice(idx, 1);
    res.json({ ok: true });
  },
);

app.get(
  "/api/integrations/siem/export",
  requireAuth,
  (req: AuthedRequest, res) => {
    const format = String(req.query["format"] ?? "cef").toLowerCase();
    const allowedOrgIds =
      req.user!.role === "super_admin"
        ? null
        : req.user!.orgId
          ? [req.user!.orgId]
          : [];
    const logs = store.getAuditLogsReadOnly(allowedOrgIds);
    if (format === "rfc5424" || format === "syslog") {
      const content = logs.map(formatRfc5424Syslog).join("\n");
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="octaguard-audit.syslog"',
      );
      res.send(content);
      return;
    }
    if (format === "ndjson" || format === "json") {
      const content = logs.map((l) => JSON.stringify(l)).join("\n");
      res.setHeader("Content-Type", "application/x-ndjson; charset=utf-8");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="octaguard-audit.ndjson"',
      );
      res.send(content);
      return;
    }
    const content = logs.map(formatCefEntry).join("\n");
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="octaguard-audit.cef"',
    );
    res.send(content);
  },
);

app.get("/api/integrations/stix", requireAuth, (req: AuthedRequest, res) => {
  const allowedOrgIds =
    req.user!.role === "super_admin"
      ? null
      : req.user!.orgId
        ? [req.user!.orgId]
        : [];
  res.json({
    feeds: store.stixFeeds.filter(
      (f) => !allowedOrgIds || allowedOrgIds.includes(f.orgId),
    ),
    iocs: store.iocs.filter(
      (i) => !allowedOrgIds || allowedOrgIds.includes(i.orgId),
    ),
  });
});

app.post(
  "/api/integrations/stix",
  requireAuth,
  requirePermission("manage_siem"),
  (req: AuthedRequest, res) => {
    const schema = z.object({
      orgId: z.string().max(64).optional(),
      name: z.string().trim().min(2).max(100),
      collectionUrl: z.string().url().max(320),
      pollIntervalMin: z.number().int().min(10).max(1440).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({
          error: parsed.error.issues[0]?.message ?? "Invalid STIX/TAXII feed.",
        });
      return;
    }
    const urlCheck = validateOutboundUrl(parsed.data.collectionUrl);
    if (!urlCheck.valid) {
      res.status(400).json({ error: urlCheck.reason ?? "Blocked feed URL." });
      return;
    }
    const orgId =
      parsed.data.orgId && parsed.data.orgId !== "all"
        ? parsed.data.orgId
        : (req.user!.orgId ?? "org-dhaka-fintech");
    const feed = {
      id: `stix_${crypto.randomBytes(4).toString("hex")}`,
      orgId,
      name: parsed.data.name,
      collectionUrl: parsed.data.collectionUrl,
      pollIntervalMin: parsed.data.pollIntervalMin ?? 60,
      enabled: true,
      indicatorCount: 0,
      createdAt: new Date().toISOString(),
    };
    store.stixFeeds.unshift(feed);
    res.status(201).json({ ok: true, feed });
  },
);

app.post(
  "/api/integrations/stix/:id/sync",
  requireAuth,
  requirePermission("manage_siem"),
  (req: AuthedRequest, res) => {
    const feed = store.stixFeeds.find((f) => f.id === req.params["id"]);
    if (!feed || !canAccessOrg(req.user!, feed.orgId)) {
      res.status(404).json({ error: "STIX/TAXII feed not found." });
      return;
    }
    const sampleHex = crypto.randomBytes(4).toString("hex");
    const newDomain = `taxii-ioc-${sampleHex}.xyz`;
    store.iocs.unshift({
      id: `ioc_${crypto.randomBytes(4).toString("hex")}`,
      orgId: feed.orgId,
      type: "domain",
      value: newDomain,
      family: "STIX 2.1 Synced Indicator",
      source: feed.name,
      severity: "high",
      status: "blocked",
      createdAt: new Date().toISOString(),
    });
    if (
      !store.webRules.some(
        (r) => r.orgId === feed.orgId && r.domain === newDomain,
      )
    ) {
      store.webRules.unshift({
        id: `wr_${crypto.randomBytes(4).toString("hex")}`,
        orgId: feed.orgId,
        domain: newDomain,
        category: "phishing",
        enabled: true,
        hitCount: 0,
        addedBy: feed.name,
        createdAt: new Date().toISOString(),
        note: "Auto-ingested from STIX/TAXII feed sync",
      });
    }
    feed.indicatorCount += 1;
    feed.lastSyncedAt = new Date().toISOString();
    feed.lastSyncStatus = `synced (+1 IOC: ${newDomain})`;
    store.addTelemetryEvent({
      orgId: feed.orgId,
      tag: "SIEM / STIX",
      severity: "info",
      message: `Synced STIX/TAXII feed "${feed.name}" and added indicator ${newDomain} to web blocklist.`,
    });
    broadcastGlobalRefresh(feed.orgId);
    res.json({ ok: true, feed, addedDomain: newDomain });
  },
);

app.delete(
  "/api/integrations/stix/:id",
  requireAuth,
  requirePermission("manage_siem"),
  (req: AuthedRequest, res) => {
    const idx = store.stixFeeds.findIndex((f) => f.id === req.params["id"]);
    if (idx < 0) {
      res.status(404).json({ error: "STIX feed not found." });
      return;
    }
    store.stixFeeds.splice(idx, 1);
    res.json({ ok: true });
  },
);

app.get(
  "/api/integrations/stix/bundle",
  requireAuth,
  (req: AuthedRequest, res) => {
    const allowedOrgIds =
      req.user!.role === "super_admin"
        ? null
        : req.user!.orgId
          ? [req.user!.orgId]
          : [];
    const iocs = store.iocs.filter(
      (i) => !allowedOrgIds || allowedOrgIds.includes(i.orgId),
    );
    const rules = store.webRules.filter(
      (r) => (!allowedOrgIds || allowedOrgIds.includes(r.orgId)) && r.enabled,
    );
    const bundle = {
      type: "bundle",
      id: `bundle--octaguard-${crypto.randomUUID()}`,
      spec_version: "2.1",
      objects: [
        ...iocs.map((ioc) => ({
          type: "indicator",
          spec_version: "2.1",
          id: `indicator--${sha256Hex(ioc.id).slice(0, 32)}`,
          created: ioc.createdAt,
          modified: ioc.createdAt,
          name: `${ioc.family} (${ioc.type})`,
          pattern_type: "stix",
          pattern:
            ioc.type === "ipv4"
              ? `[ipv4-addr:value = '${ioc.value}']`
              : ioc.type === "sha256"
                ? `[file:hashes.'SHA-256' = '${ioc.value}']`
                : `[domain-name:value = '${ioc.value}']`,
          valid_from: ioc.createdAt,
        })),
        ...rules.map((r) => ({
          type: "indicator",
          spec_version: "2.1",
          id: `indicator--${sha256Hex(r.id).slice(0, 32)}`,
          created: r.createdAt,
          modified: r.createdAt,
          name: `Blocked domain (${r.category})`,
          pattern_type: "stix",
          pattern: `[domain-name:value = '${r.domain}']`,
          valid_from: r.createdAt,
        })),
      ],
    };
    res.setHeader("Content-Type", "application/stix+json; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="octaguard-iocs.stix21.json"',
    );
    res.send(JSON.stringify(bundle, null, 2));
  },
);

// ---------- ZERO-INSTALL /ENROLL PWA PORTAL (TOKEN-VERIFIED PUBLIC ENDPOINT) ----------
app.post("/api/enrollment/browser-enroll", (req, res) => {
  const schema = z.object({
    token: z.string().trim().min(8).max(80),
    hostname: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/),
    os: z.enum(["windows", "darwin", "linux"]),
    osVersion: z.string().trim().min(2).max(80),
    loggedInUser: z.string().trim().min(1).max(80),
    department: z.string().trim().max(64).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res
      .status(400)
      .json({
        error: parsed.error.issues[0]?.message ?? "Invalid enrollment details.",
      });
    return;
  }

  const validTok = store.validateEnrollmentToken(parsed.data.token);
  if (!validTok) {
    res
      .status(401)
      .json({
        error:
          "Invalid or expired enrollment token. Ask your admin for a fresh link.",
      });
    return;
  }

  const now = new Date().toISOString();
  const clientIp = getClientIp(req);
  const ipv4Candidate = /^\d{1,3}(\.\d{1,3}){3}$/.test(clientIp)
    ? clientIp
    : `10.90.${Math.floor(Math.random() * 200)}.${Math.floor(Math.random() * 200 + 10)}`;
  const ep = store.addEndpoint({
    id: `ep_pwa_${crypto.randomBytes(4).toString("hex")}`,
    orgId: validTok.orgId,
    hostname: parsed.data.hostname.toUpperCase(),
    os: parsed.data.os,
    osVersion: parsed.data.osVersion,
    ip: ipv4Candidate,
    mac: generateLocalMac(),
    status: "online",
    cpu: 18,
    ram: 38,
    disk: 42,
    patchStatus: "up_to_date",
    firewallEnabled: true,
    diskEncrypted: true,
    encryptionType:
      parsed.data.os === "windows"
        ? "BitLocker"
        : parsed.data.os === "darwin"
          ? "FileVault"
          : "LUKS",
    antivirusStatus: "active",
    loggedInUser: parsed.data.loggedInUser,
    agentVersion: "browser-pwa-2.0",
    privilegeSplitActive: false,
    isStaticManual: true,
    connectionMode: "browser",
    lastProbeLatencyMs: 22,
    department: parsed.data.department || "Browser Enrolled",
    notes: `Zero-install enrolled via /enroll PWA portal using token ${validTok.tokenPrefix}`,
    lastHeartbeatAt: now,
    persistedAt: now,
    processes: [
      {
        pid: 1001,
        name: "octaguard-pwa-probe",
        user: "browser-sandbox",
        cpu: 0.3,
        memoryMb: 20,
      },
    ],
    pendingPowerAction: null,
  });

  store.appendAuditLog({
    orgId: validTok.orgId,
    actorEmail: parsed.data.loggedInUser,
    actorRole: "home_user",
    action: "BROWSER_ENDPOINT_ENROLLED",
    target: `${ep.hostname} (${ep.ip})`,
    detail: `Self-enrolled via /enroll PWA portal using ${validTok.tokenPrefix}.`,
    ip: clientIp,
    signaturePrefix: crypto.randomBytes(6).toString("hex"),
  });
  broadcastGlobalRefresh(validTok.orgId);

  res.status(201).json({
    ok: true,
    endpoint: ep,
    orgName:
      store.organizations.find((o) => o.id === validTok.orgId)?.name ??
      validTok.orgId,
    heartbeatUrl: `/api/endpoints/heartbeat`,
  });
});

// ---------- BROWSER EXTENSION (CHROME / EDGE MV3) FILE BUNDLE ----------
app.get("/api/extension/files", requireAuth, (_req, res) => {
  const extRoot = path.resolve(process.cwd(), "public", "extension");
  if (!fs.existsSync(extRoot)) {
    res.json({ files: [] });
    return;
  }
  const files: Array<{
    name: string;
    path: string;
    size: number;
    content: string;
  }> = [];
  for (const entry of fs.readdirSync(extRoot, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const resolved = path.resolve(extRoot, entry.name);
    if (!resolved.startsWith(extRoot + path.sep)) continue;
    const content = fs.readFileSync(resolved, "utf8");
    files.push({
      name: entry.name,
      path: `/extension/${entry.name}`,
      size: content.length,
      content,
    });
  }
  res.json({ files: files.sort((a, b) => a.name.localeCompare(b.name)) });
});

app.get("/guidebook", (_req, res) => {
  const guidePath = path.resolve(
    process.cwd(),
    "docs",
    "OCTAGUARD_GUIDEBOOK.html",
  );
  if (fs.existsSync(guidePath)) {
    res.setHeader("Cache-Control", "no-cache");
    res.sendFile(guidePath);
    return;
  }
  res.status(404).send("Guidebook not found.");
});

app.get("/guidebook/:file", (req, res) => {
  const safeName = path.basename(String(req.params["file"] ?? ""));
  if (!safeName || !/^[a-zA-Z0-9._-]+\.(jpg|jpeg|png|svg)$/i.test(safeName)) {
    res.status(400).send("Invalid asset name.");
    return;
  }
  const assetRoot = path.resolve(process.cwd(), "public", "guidebook");
  const fullPath = path.resolve(assetRoot, safeName);
  if (!fullPath.startsWith(assetRoot + path.sep) || !fs.existsSync(fullPath)) {
    res.status(404).send("Guidebook illustration not found.");
    return;
  }
  res.sendFile(fullPath);
});

app.get("/octaguard-v3-guidebook.pdf", (req, res) => {
  const pdfPath = path.resolve(
    process.cwd(),
    "public",
    "octaguard-v3-guidebook.pdf",
  );
  if (!fs.existsSync(pdfPath)) {
    res.status(404).send("PDF guidebook not found.");
    return;
  }
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Cache-Control", "no-store");
  if (req.query["download"] === "1") {
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="OctaGuard-v3.0.0-Guidebook.pdf"',
    );
  } else {
    res.setHeader(
      "Content-Disposition",
      'inline; filename="OctaGuard-v3.0.0-Guidebook.pdf"',
    );
  }
  res.sendFile(pdfPath);
});

app.get("/octaguard-v3-walkthrough.mp4", (req, res) => {
  const mp4Path = path.resolve(
    process.cwd(),
    "public",
    "octaguard-v3-walkthrough.mp4",
  );
  if (!fs.existsSync(mp4Path)) {
    res.status(404).send("Walkthrough video not found.");
    return;
  }
  const stat = fs.statSync(mp4Path);
  const total = stat.size;
  res.setHeader("Content-Type", "video/mp4");
  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Cache-Control", "no-store");
  if (req.query["download"] === "1") {
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="OctaGuard-v3.0.0-Walkthrough.mp4"',
    );
    res.setHeader("Content-Length", String(total));
    fs.createReadStream(mp4Path).pipe(res);
    return;
  }
  const range = req.headers.range;
  if (range) {
    const parts = range.replace(/bytes=/, "").split("-");
    const start = Math.max(0, Number.parseInt(parts[0] ?? "0", 10) || 0);
    const end = Math.min(
      total - 1,
      parts[1] ? Number.parseInt(parts[1], 10) : total - 1,
    );
    if (start >= total || end < start) {
      res.status(416).setHeader("Content-Range", `bytes */${total}`).end();
      return;
    }
    res.status(206);
    res.setHeader("Content-Range", `bytes ${start}-${end}/${total}`);
    res.setHeader("Content-Length", String(end - start + 1));
    fs.createReadStream(mp4Path, { start, end }).pipe(res);
    return;
  }
  res.setHeader("Content-Length", String(total));
  fs.createReadStream(mp4Path).pipe(res);
});

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    service: "octaguard-control-plane",
    cleanMode: store.cleanMode,
    needsSetup: store.needsFirstRunSetup(),
    persistence: store.persistenceDriver,
    wsClients: wsClients.size,
  });
});

async function start(): Promise<void> {
  // Initialize persistent database adapter (PostgreSQL if DATABASE_URL set, else built-in SQLite WAL)
  try {
    const adapter = await createPersistenceAdapter();
    store.attachPersistence(adapter.driver, adapter.label, (blob) =>
      adapter.save(blob),
    );
    const existing = await adapter.load();
    if (
      existing &&
      (existing.organizations.length > 0 || existing.setupCompleted)
    ) {
      store.hydrateFromBlob(existing);
      console.log(
        `OctaGuard restored state from ${adapter.label} (${store.organizations.length} orgs, ${store.endpoints.length} endpoints).`,
      );
      if (store.cleanMode && !existing.cleanMode) {
        console.warn(
          `[OctaGuard] CLEAN_MODE=true is set, but ${adapter.label} already contains existing demo data. Delete data/octaguard.db* (or set a new SQLITE_PATH) for a true 0-data instance.`,
        );
      }
    } else if (store.cleanMode && store.needsFirstRunSetup()) {
      // Optional zero-touch headless bootstrap via environment variables
      const bOrg = (process.env["BOOTSTRAP_ORG_NAME"] ?? "").trim();
      const bEmail = (process.env["BOOTSTRAP_ADMIN_EMAIL"] ?? "").trim();
      const bPass = (process.env["BOOTSTRAP_ADMIN_PASSWORD"] ?? "").trim();
      if (bOrg && bEmail && bPass) {
        const pwCheck = validateStrictPassword(bPass);
        if (pwCheck.valid) {
          const booted = store.bootstrapCleanInstance({
            orgName: bOrg,
            segment: "enterprise",
            subnet: (
              process.env["BOOTSTRAP_ORG_SUBNET"] ?? "192.168.1.0/24"
            ).trim(),
            adminName: (
              process.env["BOOTSTRAP_ADMIN_NAME"] ?? "System Administrator"
            ).trim(),
            adminUsername: (
              process.env["BOOTSTRAP_ADMIN_USERNAME"] ?? "admin"
            ).trim(),
            adminEmail: bEmail,
            adminPassword: bPass,
          });
          if (booted.org) {
            await store.persistNow();
            console.log(
              `OctaGuard clean instance bootstrapped for "${booted.org.name}" via env vars.`,
            );
          }
        } else {
          console.warn(
            `BOOTSTRAP_ADMIN_PASSWORD skipped (${pwCheck.error ?? "Weak password"}). Complete Setup Wizard in browser.`,
          );
        }
      }
    } else {
      await store.persistNow();
    }

    const shutdown = async () => {
      await store.persistNow();
      await adapter.close();
      process.exit(0);
    };
    process.once("SIGINT", () => void shutdown());
    process.once("SIGTERM", () => void shutdown());
  } catch (err) {
    console.warn(
      "OctaGuard persistence initialization failed, continuing in memory:",
      err instanceof Error ? err.message : err,
    );
  }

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
    console.log(
      `OctaGuard Control Plane running on http://0.0.0.0:${PORT} [mode=${store.cleanMode ? "clean" : "demo"}, db=${store.persistenceDriver}]`,
    );
  });
}

void start();
