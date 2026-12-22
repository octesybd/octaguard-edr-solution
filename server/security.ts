import crypto from 'node:crypto';
import type { AuditLogEntry, AuditVerificationResult, AuthUser, SignedCommandPayload } from '../src/types.ts';

// Runtime-only signing secrets (prefer env vars, fall back to CSPRNG in memory)
const SESSION_SECRET = process.env['SESSION_SECRET'] || crypto.randomBytes(32).toString('hex');
const AGENT_HMAC_SECRET = process.env['AGENT_HMAC_SECRET'] || crypto.randomBytes(32).toString('hex');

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

interface SessionTokenBody {
  user: AuthUser;
  iat: number;
  exp: number;
  nonce: string;
}

export function issueSessionToken(user: AuthUser, ttlSeconds = 60 * 60 * 8): string {
  const now = Math.floor(Date.now() / 1000);
  const body: SessionTokenBody = {
    user,
    iat: now,
    exp: now + ttlSeconds,
    nonce: crypto.randomBytes(8).toString('hex'),
  };
  const payload = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySessionToken(token: string): AuthUser | null {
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
    return parsed.user;
  } catch {
    return null;
  }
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
