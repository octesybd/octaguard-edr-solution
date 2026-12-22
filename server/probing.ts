import { execFile } from 'node:child_process';
import net from 'node:net';
import { validateOutboundUrl } from './security.ts';
import type { WebhookProvider } from '../src/types.ts';

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

export function isStrictIpv4(ip: string): boolean {
  return IPV4_REGEX.test(ip.trim()) && net.isIPv4(ip.trim());
}

export async function runTcpProbe(ip: string, port: number, timeoutMs = 1200): Promise<{ reachable: boolean; latencyMs: number | null; detail: string }> {
  if (!isStrictIpv4(ip)) {
    return { reachable: false, latencyMs: null, detail: 'Invalid IPv4 target for TCP probe.' };
  }
  const safePort = Math.max(1, Math.min(65535, Math.floor(port)));
  const start = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (reachable: boolean, detail: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ reachable, latencyMs: reachable ? Math.max(1, Date.now() - start) : null, detail });
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true, `TCP handshake succeeded on ${ip}:${safePort}`));
    socket.once('timeout', () => finish(false, `TCP probe timed out on ${ip}:${safePort} (${timeoutMs}ms)`));
    socket.once('error', (err) => finish(false, `TCP ${ip}:${safePort} unreachable (${err.message})`));
    socket.connect(safePort, ip);
  });
}

export async function runIcmpProbe(ip: string, timeoutSec = 1): Promise<{ reachable: boolean; latencyMs: number | null; detail: string }> {
  if (!isStrictIpv4(ip)) {
    return { reachable: false, latencyMs: null, detail: 'Invalid IPv4 target for ICMP probe.' };
  }
  const isWin = process.platform === 'win32';
  const args = isWin
    ? ['-n', '1', '-w', String(timeoutSec * 1000), ip]
    : ['-c', '1', '-W', String(timeoutSec), ip];
  const start = Date.now();

  return new Promise((resolve) => {
    execFile('ping', args, { timeout: (timeoutSec + 2) * 1000 }, (err, stdout) => {
      if (err) {
        resolve({ reachable: false, latencyMs: null, detail: `ICMP echo unavailable or timed out for ${ip} (typical in cloud sandboxes).` });
        return;
      }
      const match = /time[=<]\s*([\d.]+)\s*ms/i.exec(stdout);
      const rtt = match ? Math.max(1, Math.round(Number(match[1]))) : Math.max(1, Date.now() - start);
      resolve({ reachable: true, latencyMs: rtt, detail: `ICMP echo reply from ${ip} (${rtt}ms)` });
    });
  });
}

export function buildWebhookPayload(
  provider: WebhookProvider,
  event: { title: string; severity: 'critical' | 'high' | 'warning'; message: string; orgName: string; timestamp: string },
): Record<string, unknown> {
  if (provider === 'slack') {
    return {
      text: `[OctaGuard ${event.severity.toUpperCase()}] ${event.title} — ${event.orgName}`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `OctaGuard ${event.severity.toUpperCase()}: ${event.title}`.slice(0, 150) },
        },
        {
          type: 'section',
          text: { type: 'mrkdwn', text: `*Org:* ${event.orgName}\n*Details:* ${event.message}\n*Time:* ${event.timestamp}` },
        },
      ],
    };
  }
  if (provider === 'teams') {
    return {
      '@type': 'MessageCard',
      '@context': 'http://schema.org/extensions',
      themeColor: event.severity === 'critical' ? 'F97316' : 'F59E0B',
      summary: event.title,
      sections: [
        {
          activityTitle: `OctaGuard ${event.severity.toUpperCase()} — ${event.title}`,
          activitySubtitle: `${event.orgName} · ${event.timestamp}`,
          text: event.message,
        },
      ],
    };
  }
  if (provider === 'pagerduty') {
    return {
      routing_key: 'configured-via-webhook-url',
      event_action: 'trigger',
      payload: {
        summary: `[OctaGuard] ${event.title}: ${event.message}`.slice(0, 1024),
        source: event.orgName,
        severity: event.severity === 'critical' ? 'critical' : 'warning',
        timestamp: event.timestamp,
      },
    };
  }
  return {
    source: 'octaguard-control-plane',
    version: '2.0.0',
    ...event,
  };
}

export async function dispatchWebhookSafely(
  targetUrl: string,
  provider: WebhookProvider,
  event: { title: string; severity: 'critical' | 'high' | 'warning'; message: string; orgName: string; timestamp: string },
): Promise<{ ok: boolean; statusCode: number; detail: string }> {
  const check = validateOutboundUrl(targetUrl);
  if (!check.valid || !check.parsed) {
    return { ok: false, statusCode: 0, detail: check.reason ?? 'Blocked webhook URL.' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(check.parsed.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'OctaGuard-SOC/2.0.0' },
      body: JSON.stringify(buildWebhookPayload(provider, event)),
      signal: controller.signal,
    });
    return { ok: res.ok, statusCode: res.status, detail: `HTTP ${res.status} from ${provider}` };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Network error';
    return { ok: false, statusCode: 0, detail: `Delivery unreachable in sandbox/network: ${msg}` };
  } finally {
    clearTimeout(timer);
  }
}
