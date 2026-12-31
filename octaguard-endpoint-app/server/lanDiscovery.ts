import { execFile } from 'node:child_process';
import dns from 'node:dns/promises';
import net from 'node:net';
import os from 'node:os';
import { classifyAssetCategory, normalizeMac } from '../src/lib/categorizer.ts';
import type { NetworkDevice } from '../src/types.ts';

export interface LanInterfaceInfo {
  name: string;
  address: string;
  netmask: string;
  suggestedCidr: string;
}

export interface DiscoveredLanHost {
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  category: NetworkDevice['category'];
  assetClass: string;
  openPorts: number[];
  riskLevel: NetworkDevice['riskLevel'];
  rogue: boolean;
  osGuess: string;
  reason: string;
}

const SCAN_PORTS = [22, 80, 135, 139, 161, 443, 445, 515, 554, 631, 3306, 3389, 5432, 8000, 8080, 9100];

function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0);
}

function intToIp(num: number): string {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

function isPrivateRfc1918(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4) return false;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b! >= 16 && b! <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function validateAndExpandLanCidr(cidr: string): {
  ok: boolean;
  error?: string;
  normalizedCidr?: string;
  hosts: string[];
} {
  const raw = cidr.trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(raw);
  if (!match) {
    return { ok: false, error: 'Use a valid IPv4 CIDR subnet such as 192.168.1.0/24 or 10.42.10.0/24.', hosts: [] };
  }
  const baseIp = match[1]!;
  const prefix = Number(match[2]);
  const baseInt = ipToInt(baseIp);
  if (baseInt === null || !Number.isInteger(prefix) || prefix < 24 || prefix > 30) {
    return {
      ok: false,
      error: 'For safety and speed, subnet prefix must be between /24 (max 254 hosts) and /30.',
      hosts: [],
    };
  }
  if (!isPrivateRfc1918(baseIp)) {
    return {
      ok: false,
      error: 'LAN Auto-Discovery only allows private RFC1918 subnets (10.x.x.x, 172.16–31.x.x, or 192.168.x.x).',
      hosts: [],
    };
  }

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (baseInt & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  if (!isPrivateRfc1918(intToIp(network))) {
    return { ok: false, error: 'Calculated subnet falls outside private LAN space.', hosts: [] };
  }

  const hosts: string[] = [];
  for (let addr = network + 1; addr < broadcast; addr += 1) {
    hosts.push(intToIp(addr));
  }
  return { ok: true, normalizedCidr: `${intToIp(network)}/${prefix}`, hosts };
}

export function getLocalLanInterfaces(): LanInterfaceInfo[] {
  const ifaces = os.networkInterfaces();
  const out: LanInterfaceInfo[] = [];
  for (const [name, list] of Object.entries(ifaces)) {
    if (!list) continue;
    for (const entry of list) {
      if (entry.family !== 'IPv4' || entry.internal) continue;
      if (!isPrivateRfc1918(entry.address)) continue;
      const parts = entry.address.split('.');
      out.push({
        name,
        address: entry.address,
        netmask: entry.netmask,
        suggestedCidr: `${parts[0]}.${parts[1]}.${parts[2]}.0/24`,
      });
    }
  }
  return out;
}

function tcpConnectQuick(ip: string, port: number, timeoutMs = 320): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, ip);
  });
}

async function readLocalArpTable(): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  const args = process.platform === 'win32' ? ['-a'] : ['-n'];
  await new Promise<void>((resolve) => {
    execFile('arp', args, { timeout: 2000 }, (err, stdout) => {
      if (!err && stdout) {
        const lineRe = /(\d{1,3}(?:\.\d{1,3}){3})[^\n\r]*?((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})/g;
        let m: RegExpExecArray | null;
        while ((m = lineRe.exec(stdout)) !== null) {
          const ip = m[1];
          const mac = normalizeMac(m[2]);
          if (ip && mac && mac !== 'FF:FF:FF:FF:FF:FF' && mac !== '00:00:00:00:00:00') {
            map.set(ip, mac);
          }
        }
      }
      resolve();
    });
  });
  return map;
}

async function probeHost(ip: string, arpMap: Map<string, string>): Promise<DiscoveredLanHost | null> {
  const openPorts: number[] = [];
  // Fast check in parallel across curated service/fingerprint ports
  const results = await Promise.all(SCAN_PORTS.map((port) => tcpConnectQuick(ip, port, 300)));
  results.forEach((open, idx) => {
    if (open) openPorts.push(SCAN_PORTS[idx]!);
  });

  const mac = arpMap.get(ip) ?? '';
  if (openPorts.length === 0 && !mac) {
    return null;
  }

  let hostname = '';
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 350)),
    ]);
    hostname = (names[0] ?? '').split('.')[0]?.toUpperCase() ?? '';
  } catch {
    hostname = '';
  }
  if (!hostname) {
    hostname = `HOST-${ip.split('.').slice(2).join('-')}`;
  }

  const cls = classifyAssetCategory({
    hostname,
    ip,
    mac,
    openPorts,
  });

  return {
    ip,
    mac: mac || `02:00:${ip.split('.').map((o) => Number(o).toString(16).padStart(2, '0')).join(':').toUpperCase()}`,
    hostname,
    vendor: cls.vendor,
    category: cls.networkCategory,
    assetClass: cls.assetCategory,
    openPorts,
    riskLevel: cls.riskLevel,
    rogue: cls.rogue,
    osGuess: cls.osGuess,
    reason: cls.reason,
  };
}

export async function discoverLanSubnet(cidr: string): Promise<{
  ok: boolean;
  error?: string;
  subnet: string;
  scannedHosts: number;
  discovered: DiscoveredLanHost[];
  durationMs: number;
}> {
  const started = Date.now();
  const expanded = validateAndExpandLanCidr(cidr);
  if (!expanded.ok || !expanded.normalizedCidr) {
    return {
      ok: false,
      error: expanded.error ?? 'Invalid subnet CIDR.',
      subnet: cidr,
      scannedHosts: 0,
      discovered: [],
      durationMs: Date.now() - started,
    };
  }

  const arpMap = await readLocalArpTable();
  const discovered: DiscoveredLanHost[] = [];
  const concurrency = 24;
  let cursor = 0;

  const workers = Array.from({ length: Math.min(concurrency, expanded.hosts.length) }, async () => {
    while (cursor < expanded.hosts.length) {
      const idx = cursor;
      cursor += 1;
      const ip = expanded.hosts[idx];
      if (!ip) continue;
      const host = await probeHost(ip, arpMap);
      if (host) discovered.push(host);
    }
  });
  await Promise.all(workers);

  discovered.sort((a, b) => (ipToInt(a.ip) ?? 0) - (ipToInt(b.ip) ?? 0));

  return {
    ok: true,
    subnet: expanded.normalizedCidr,
    scannedHosts: expanded.hosts.length,
    discovered,
    durationMs: Date.now() - started,
  };
}
