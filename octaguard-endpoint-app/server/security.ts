import crypto from 'node:crypto';
import net from 'node:net';
import type { AuditLogEntry, AuditVerificationResult, AuthUser, SignedCommandPayload } from '../src/types.ts';
import { checkPasswordStrength } from '../src/lib/rbac.ts';

// Runtime-only signing secrets (prefer env vars, fall back to CSPRNG in memory)
const SESSION_SECRET = process.env['SESSION_SECRET'] || crypto.randomBytes(32).toString('hex');
const AGENT_HMAC_SECRET = process.env['AGENT_HMAC_SECRET'] || crypto.randomBytes(32).toString('hex');

export function validateStrictPassword(password: string): { valid: boolean; error?: string } {
  const check = checkPasswordStrength(password);
  if (check.valid) return { valid: true };
  return {
    valid: false,
    error: `Password does not meet strict security policy. Missing: ${check.missing.join(', ')}.`,
  };
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export interface SessionTokenBody {
  jti: string;
  user: AuthUser;
  iat: number;
  exp: number;
  nonce: string;
}

export interface IssuedSessionResult {
  token: string;
  jti: string;
  expiresAt: string;
}

export function issueSessionTokenWithMeta(user: AuthUser, ttlSeconds = 60 * 60 * 8): IssuedSessionResult {
  const now = Math.floor(Date.now() / 1000);
  const jti = `ses_${crypto.randomBytes(10).toString('hex')}`;
  const exp = now + ttlSeconds;
  const body: SessionTokenBody = {
    jti,
    user,
    iat: now,
    exp,
    nonce: crypto.randomBytes(8).toString('hex'),
  };
  const payload = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return {
    token: `${payload}.${sig}`,
    jti,
    expiresAt: new Date(exp * 1000).toISOString(),
  };
}

export function issueSessionToken(user: AuthUser, ttlSeconds = 60 * 60 * 8): string {
  return issueSessionTokenWithMeta(user, ttlSeconds).token;
}

export function parseSessionToken(token: string): SessionTokenBody | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, providedSig] = parts;
  if (!payload || !providedSig) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');

  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as SessionTokenBody;
    const now = Math.floor(Date.now() / 1000);
    if (!parsed.exp || parsed.exp < now) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function verifySessionToken(token: string): AuthUser | null {
  return parseSessionToken(token)?.user ?? null;
}

export function signAgentCommand(
  action: string,
  endpointId: string,
  params: Record<string, unknown> = {},
): SignedCommandPayload {
  const commandId = `cmd_${crypto.randomBytes(6).toString('hex')}`;
  const timestamp = new Date().toISOString();
  const nonce = crypto.randomBytes(12).toString('hex');
  const canonical = JSON.stringify({ commandId, action, endpointId, params, timestamp, nonce });
  const signature = crypto
    .createHmac('sha256', AGENT_HMAC_SECRET)
    .update(canonical)
    .digest('hex');

  return {
    commandId,
    action,
    endpointId,
    params,
    timestamp,
    nonce,
    signature,
    algorithm: 'HMAC-SHA256',
  };
}

const agentNonceCache = new Map<string, number>();

export function signAgentPayload(rawBody: string | Buffer, secret = AGENT_HMAC_SECRET): string {
  return crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
}

export function verifyAgentRequest(
  rawBody: string | Buffer,
  providedSig: string | undefined,
  timestamp: string | undefined,
  nonce: string | undefined,
  options?: { secret?: string; maxSkewMs?: number; nonceMap?: Map<string, number> },
): { ok: true } | { ok: false; error: string } {
  const secret = options?.secret ?? AGENT_HMAC_SECRET;
  const maxSkewMs = options?.maxSkewMs ?? 60_000;
  const cache = options?.nonceMap ?? agentNonceCache;

  if (!providedSig || !timestamp || !nonce) {
    return { ok: false, error: 'Missing required HMAC signature headers.' };
  }
  if (nonce.length < 12 || nonce.length > 128) {
    return { ok: false, error: 'Invalid nonce format.' };
  }
  const tsMs = Date.parse(timestamp);
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > maxSkewMs) {
    return { ok: false, error: 'Timestamp outside allowed replay window.' };
  }

  const expected = signAgentPayload(rawBody, secret);
  const a = Buffer.from(providedSig.trim().toLowerCase(), 'utf8');
  const b = Buffer.from(expected.toLowerCase(), 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, error: 'Invalid HMAC-SHA256 signature.' };
  }

  const now = Date.now();
  if (cache.size > 2048) {
    for (const [k, exp] of cache) {
      if (now > exp) cache.delete(k);
    }
  }
  const existingExp = cache.get(nonce);
  if (existingExp && now <= existingExp) {
    return { ok: false, error: 'Replay detected: nonce already consumed.' };
  }
  cache.set(nonce, now + maxSkewMs * 2);
  return { ok: true };
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export const GENESIS_HASH = '0'.repeat(64);

export function computeAuditRowHash(entry: Omit<AuditLogEntry, 'rowHash'>): string {
  const canonical = [
    entry.prevHash,
    String(entry.seq),
    entry.orgId,
    entry.actorEmail,
    entry.actorRole,
    entry.action,
    entry.target,
    entry.detail,
    entry.ip,
    entry.signaturePrefix,
    entry.timestamp,
  ].join('|');
  return sha256Hex(canonical);
}

export function verifyAuditChain(entries: AuditLogEntry[]): AuditVerificationResult {
  const sorted = [...entries].sort((a, b) => a.seq - b.seq);
  let expectedPrev = GENESIS_HASH;
  let verifiedCount = 0;

  for (const entry of sorted) {
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: sorted.length,
        verifiedEntries: verifiedCount,
        brokenAtSeq: entry.seq,
        headHash: sorted[sorted.length - 1]?.rowHash ?? GENESIS_HASH,
        checkedAt: new Date().toISOString(),
      };
    }
    const { rowHash, ...rest } = entry;
    const recomputed = computeAuditRowHash(rest);
    if (recomputed !== rowHash) {
      return {
        valid: false,
        totalEntries: sorted.length,
        verifiedEntries: verifiedCount,
        brokenAtSeq: entry.seq,
        headHash: sorted[sorted.length - 1]?.rowHash ?? GENESIS_HASH,
        checkedAt: new Date().toISOString(),
      };
    }
    expectedPrev = rowHash;
    verifiedCount += 1;
  }

  return {
    valid: true,
    totalEntries: sorted.length,
    verifiedEntries: verifiedCount,
    brokenAtSeq: null,
    headHash: expectedPrev,
    checkedAt: new Date().toISOString(),
  };
}

// Strict domain sanitizer to prevent hosts-file / shell injection
const DOMAIN_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

export function sanitizeDomain(rawInput: string): string | null {
  const trimmed = rawInput.trim().toLowerCase();
  if (!trimmed || trimmed.length > 253) return null;
  if (/[\s;|&$`\\'"<>(){}[\]]/.test(trimmed)) return null;

  let candidate = trimmed;
  if (candidate.includes('://')) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      candidate = parsed.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    candidate = candidate.split('/')[0]?.split('?')[0]?.split('#')[0] ?? '';
  }

  candidate = candidate.replace(/^\*\./, '').replace(/^www\./, '');
  if (!DOMAIN_REGEX.test(candidate)) return null;
  if (candidate === 'localhost' || candidate.endsWith('.local')) return null;
  return candidate;
}

// ---------- RFC 6238 TOTP (HMAC-SHA1, Base32) ----------
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Buffer {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function computeTotpCode(secretBase32: string, timestampMs = Date.now(), stepSec = 30): string {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;
  const code =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

export function verifyTotpCode(secretBase32: string, code: string, windowSteps = 1, nowMs = Date.now()): boolean {
  const normalized = code.trim();
  if (!/^\d{6}$/.test(normalized)) return false;
  const providedBuf = Buffer.from(normalized, 'utf8');
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = computeTotpCode(secretBase32, nowMs + delta * 30_000);
    const candidateBuf = Buffer.from(candidate, 'utf8');
    if (candidateBuf.length === providedBuf.length && crypto.timingSafeEqual(candidateBuf, providedBuf)) {
      return true;
    }
  }
  return false;
}

export function buildOtpAuthUri(email: string, secretBase32: string, issuer = 'OctaGuard'): string {
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${encodeURIComponent(secretBase32)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function generateRecoveryCodes(count = 6): string[] {
  return Array.from({ length: count }, () => {
    const partA = crypto.randomBytes(2).toString('hex').toUpperCase();
    const partB = crypto.randomBytes(2).toString('hex').toUpperCase();
    return `${partA}-${partB}`;
  });
}

// ---------- Outbound URL / Webhook Safety Validator ----------
function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b! >= 16 && b! <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b! >= 64 && b! <= 127) return true;
  return false;
}

export function validateOutboundUrl(rawUrl: string): { valid: boolean; parsed?: URL; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: 'Invalid URL syntax.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: 'Only http:// and https:// URLs are permitted.' };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '::1' ||
    host === '[::1]' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    return { valid: false, reason: 'Loopback and internal metadata hosts are blocked.' };
  }
  if (net.isIPv4(host) && isPrivateOrReservedIpv4(host)) {
    return { valid: false, reason: 'Private, loopback, and link-local IP ranges are blocked.' };
  }
  if (net.isIPv6(host.replace(/^\[|\]$/g, ''))) {
    const clean = host.replace(/^\[|\]$/g, '');
    if (clean === '::1' || clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) {
      return { valid: false, reason: 'Private and loopback IPv6 addresses are blocked.' };
    }
  }
  return { valid: true, parsed };
}

export function maskUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const segments = u.pathname.split('/').filter(Boolean);
    const maskedPath = segments.length
      ? `/${segments[0]}/••••${segments[segments.length - 1]?.slice(-4) ?? ''}`
      : '';
    return `${u.origin}${maskedPath}`;
  } catch {
    return '••••';
  }
}

// ---------- Safe SIEM / Syslog / CEF Formatter (blocks CRLF log injection) ----------
export function sanitizeLogField(value: string): string {
  return value.replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ').replace(/\|/g, '\\|').trim();
}

export function formatCefEntry(entry: AuditLogEntry): string {
  const sev = entry.action.includes('ISOLATED') || entry.action.includes('CRITICAL') || entry.action.includes('BLACKLIST')
    ? 8
    : entry.action.includes('WARNING') || entry.action.includes('REMOVED')
      ? 6
      : 3;
  return [
    `CEF:0|Octesy|OctaGuard|2.0.0|${sanitizeLogField(entry.action)}|${sanitizeLogField(entry.action)}|${sev}|`,
    `seq=${entry.seq}`,
    `org=${sanitizeLogField(entry.orgId)}`,
    `suser=${sanitizeLogField(entry.actorEmail)}`,
    `role=${sanitizeLogField(entry.actorRole)}`,
    `src=${sanitizeLogField(entry.ip)}`,
    `cs1=${sanitizeLogField(entry.target)}`,
    `cs2=${entry.rowHash}`,
    `msg=${sanitizeLogField(entry.detail)}`,
    `rt=${entry.timestamp}`,
  ].join(' ');
}

export function formatRfc5424Syslog(entry: AuditLogEntry): string {
  const severity = entry.action.includes('ISOLATED') || entry.action.includes('BLACKLIST') ? 3 : 5;
  const pri = 16 * 8 + severity; // local0 facility
  return `<${pri}>1 ${entry.timestamp} octaguard-control-plane OctaGuard ${process.pid} ${sanitizeLogField(entry.action)} [octaguard@59999 seq="${entry.seq}" org="${sanitizeLogField(entry.orgId)}" actor="${sanitizeLogField(entry.actorEmail)}" hash="${entry.rowHash.slice(0, 16)}"] ${sanitizeLogField(entry.target)} - ${sanitizeLogField(entry.detail)}`;
}

// Sliding-window login rate limiter
const loginAttempts = new Map<string, number[]>();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_ATTEMPTS = 12;

export function checkLoginRateLimit(clientKey: string): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const timestamps = (loginAttempts.get(clientKey) ?? []).filter(
    (ts) => now - ts < RATE_LIMIT_WINDOW_MS,
  );
  if (timestamps.length >= RATE_LIMIT_MAX_ATTEMPTS) {
    const oldest = timestamps[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((RATE_LIMIT_WINDOW_MS - (now - oldest)) / 1000));
    loginAttempts.set(clientKey, timestamps);
    return { allowed: false, retryAfterSec };
  }
  timestamps.push(now);
  loginAttempts.set(clientKey, timestamps);
  return { allowed: true, retryAfterSec: 0 };
}

export function generateEnrollmentToken(): { plaintext: string; hash: string; prefix: string } {
  const secret = crypto.randomBytes(18).toString('base64url').replace(/[^a-zA-Z0-9]/g, '').slice(0, 24);
  const plaintext = `ogt_${secret}`;
  return {
    plaintext,
    hash: sha256Hex(plaintext),
    prefix: `ogt_${secret.slice(0, 6)}...`,
  };
}
