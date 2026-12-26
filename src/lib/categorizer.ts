import type { DeviceCategory, OsPlatform, Severity } from '../types.ts';

export type AssetClassification =
  | 'server'
  | 'workstation'
  | 'printer'
  | 'network_gear'
  | 'mobile'
  | 'camera'
  | 'rogue'
  | 'unknown';

export type CanonicalImportField =
  | 'hostname'
  | 'ip'
  | 'mac'
  | 'os'
  | 'osVersion'
  | 'loggedInUser'
  | 'department'
  | 'connectionMode'
  | 'vendor'
  | 'openPorts'
  | 'notes';

export const HEADER_ALIASES: Record<CanonicalImportField, string[]> = {
  hostname: [
    'hostname', 'host', 'host_name', 'computername', 'computer_name', 'computer',
    'device', 'devicename', 'device_name', 'asset', 'assetname', 'asset_name',
    'name', 'fqdn', 'machine', 'machinename', 'node', 'system', 'systemname',
  ],
  ip: [
    'ip', 'ipaddress', 'ip_address', 'ipv4', 'ipv4address', 'ipv4_address',
    'addr', 'address', 'staticip', 'static_ip', 'localip', 'local_ip', 'lanip',
  ],
  mac: [
    'mac', 'macaddress', 'mac_address', 'hwaddr', 'hw_addr', 'hardwareaddress',
    'physicaladdress', 'physical_address', 'ethernet', 'bssid', 'nicmac',
  ],
  os: [
    'os', 'platform', 'operatingsystem', 'operating_system', 'systemtype',
    'system_type', 'ostype', 'os_type', 'family', 'osfamily',
  ],
  osVersion: [
    'osversion', 'os_version', 'version', 'build', 'osbuild', 'os_build',
    'release', 'edition', 'kernel', 'distro', 'productversion',
  ],
  loggedInUser: [
    'loggedinuser', 'logged_in_user', 'user', 'username', 'owner', 'assignedto',
    'assigned_to', 'employee', 'custodian', 'assignee', 'account', 'email',
  ],
  department: [
    'department', 'dept', 'team', 'group', 'ou', 'location', 'branch', 'site',
    'division', 'unit', 'floor', 'office', 'segment',
  ],
  connectionMode: [
    'connectionmode', 'connection_mode', 'mode', 'agent', 'agentmode',
    'connection', 'onboarding', 'enrolment', 'enrollment', 'probe',
  ],
  vendor: [
    'vendor', 'manufacturer', 'make', 'brand', 'oui', 'oem', 'hardwarevendor',
  ],
  openPorts: [
    'openports', 'open_ports', 'ports', 'port', 'services', 'listeningports',
  ],
  notes: [
    'notes', 'note', 'comment', 'comments', 'description', 'desc', 'remarks',
    'role', 'purpose', 'tags', 'tag',
  ],
};

// Compact offline OUI prefix database (uppercase XX:XX:XX) for zero-cloud auto-detection
const MAC_OUI_DB: Record<string, { vendor: string; hint?: AssetClassification }> = {
  '00:0C:29': { vendor: 'VMware', hint: 'server' },
  '00:50:56': { vendor: 'VMware ESXi', hint: 'server' },
  '00:15:5D': { vendor: 'Microsoft Hyper-V', hint: 'server' },
  '08:00:27': { vendor: 'Oracle VirtualBox', hint: 'server' },
  '52:54:00': { vendor: 'QEMU/KVM', hint: 'server' },
  '00:1A:2B': { vendor: 'Cisco Systems', hint: 'network_gear' },
  '00:1B:54': { vendor: 'Cisco Systems', hint: 'network_gear' },
  'F4:CF:E2': { vendor: 'Cisco Systems', hint: 'network_gear' },
  '4C:5E:0C': { vendor: 'MikroTik', hint: 'network_gear' },
  '6C:3B:6B': { vendor: 'MikroTik', hint: 'network_gear' },
  'D4:CA:6D': { vendor: 'MikroTik', hint: 'network_gear' },
  'B8:69:F4': { vendor: 'MikroTik', hint: 'network_gear' },
  '24:5A:4C': { vendor: 'Ubiquiti UniFi', hint: 'network_gear' },
  '78:8A:20': { vendor: 'Ubiquiti UniFi', hint: 'network_gear' },
  'F0:9F:C2': { vendor: 'Ubiquiti UniFi', hint: 'network_gear' },
  '00:09:0F': { vendor: 'Fortinet FortiGate', hint: 'network_gear' },
  '70:4C:A5': { vendor: 'Fortinet FortiGate', hint: 'network_gear' },
  '50:C7:BF': { vendor: 'TP-Link', hint: 'network_gear' },
  'C0:25:E9': { vendor: 'TP-Link', hint: 'network_gear' },
  'D8:0D:17': { vendor: 'TP-Link', hint: 'network_gear' },
  'A0:40:A0': { vendor: 'Netgear', hint: 'network_gear' },
  '00:14:22': { vendor: 'Dell Inc.', hint: 'workstation' },
  '18:03:73': { vendor: 'Dell Inc.', hint: 'workstation' },
  'D4:BE:D9': { vendor: 'Dell Inc.', hint: 'workstation' },
  '3C:D9:2B': { vendor: 'HP Inc.', hint: 'printer' },
  '9C:B6:54': { vendor: 'HP Inc.', hint: 'workstation' },
  '00:1E:0B': { vendor: 'HPE ProLiant', hint: 'server' },
  '00:17:C8': { vendor: 'Kyocera', hint: 'printer' },
  '00:1E:8F': { vendor: 'Canon', hint: 'printer' },
  '00:26:AB': { vendor: 'Epson', hint: 'printer' },
  '00:1B:A9': { vendor: 'Brother', hint: 'printer' },
  '30:05:5C': { vendor: 'Brother', hint: 'printer' },
  '00:40:8C': { vendor: 'Axis Communications', hint: 'camera' },
  'AC:CC:8E': { vendor: 'Axis Communications', hint: 'camera' },
  '44:19:B6': { vendor: 'Hikvision', hint: 'camera' },
  'C0:56:E3': { vendor: 'Hikvision', hint: 'camera' },
  'E0:50:8B': { vendor: 'Dahua', hint: 'camera' },
  '3C:EF:8C': { vendor: 'Dahua', hint: 'camera' },
  '00:1C:B3': { vendor: 'Apple', hint: 'workstation' },
  '3C:07:54': { vendor: 'Apple', hint: 'workstation' },
  'A4:83:E7': { vendor: 'Apple', hint: 'workstation' },
  'F0:18:98': { vendor: 'Apple', hint: 'mobile' },
  'B8:27:EB': { vendor: 'Raspberry Pi', hint: 'server' },
  'DC:A6:32': { vendor: 'Raspberry Pi', hint: 'server' },
  '00:11:32': { vendor: 'Synology NAS', hint: 'server' },
  '24:5E:BE': { vendor: 'QNAP NAS', hint: 'server' },
  '50:2E:5C': { vendor: 'Samsung', hint: 'mobile' },
  '84:25:DB': { vendor: 'Samsung', hint: 'mobile' },
  '64:CC:2E': { vendor: 'Xiaomi', hint: 'mobile' },
  '28:6C:07': { vendor: 'Xiaomi', hint: 'mobile' },
  'E8:6A:64': { vendor: 'Lenovo', hint: 'workstation' },
  '54:EE:75': { vendor: 'Lenovo', hint: 'workstation' },
  'F4:8E:38': { vendor: 'Dell / Intel', hint: 'workstation' },
};

export function normalizeHeaderKey(header: string): string {
  return header.toLowerCase().replace(/[^a-z0-9_]/g, '').replace(/_+/g, '_').trim();
}

export function normalizeMac(raw: string | undefined): string {
  const clean = (raw ?? '').trim().replace(/-/g, ':').replace(/\./g, ':').toUpperCase();
  if (!clean) return '';
  if (/^[0-9A-F]{12}$/.test(clean)) {
    return clean.match(/.{1,2}/g)!.join(':');
  }
  return clean;
}

export function isRandomizedMac(mac: string): boolean {
  const norm = normalizeMac(mac);
  const firstHex = norm.split(':')[0];
  if (!firstHex || firstHex.length !== 2) return false;
  const val = Number.parseInt(firstHex, 16);
  return Number.isFinite(val) && (val & 0x02) !== 0;
}

export function lookupMacVendor(mac: string): { vendor: string; hint?: AssetClassification; randomized: boolean } {
  const norm = normalizeMac(mac);
  if (!norm || norm.length < 8) return { vendor: 'Unknown Vendor', randomized: false };
  const oui = norm.slice(0, 8);
  const match = MAC_OUI_DB[oui];
  if (match) return { vendor: match.vendor, hint: match.hint, randomized: false };
  const randomized = isRandomizedMac(norm);
  return {
    vendor: randomized ? 'Locally Administered / Randomized MAC' : 'Unregistered Vendor',
    randomized,
  };
}

export function parseOpenPorts(raw: unknown): number[] {
  if (Array.isArray(raw)) {
    return Array.from(
      new Set(
        raw
          .map((n) => Number(String(n).trim()))
          .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535),
      ),
    ).sort((a, b) => a - b);
  }
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= 65535) {
    return [raw];
  }
  if (typeof raw === 'string' && raw.trim()) {
    return Array.from(
      new Set(
        raw
          .split(/[\s,;|/]+/)
          .map((t) => Number(t.replace(/[^0-9]/g, '')))
          .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535),
      ),
    ).sort((a, b) => a - b);
  }
  return [];
}

export function inferOsPlatform(rawOs: string, hostname = '', openPorts: number[] = []): OsPlatform {
  const os = rawOs.toLowerCase();
  const host = hostname.toLowerCase();
  if (/(win|microsoft|windows|ws2019|ws2022|win10|win11)/.test(os)) return 'windows';
  if (/(mac|darwin|osx|macos|apple|mbp|imac|iphone|ipad)/.test(os)) return 'darwin';
  if (/(linux|ubuntu|debian|centos|rhel|rocky|alma|fedora|suse|arch|alpine|unix|bsd|android)/.test(os)) return 'linux';
  if (/(^|[-_])(mbp|mac|imac|macbook|macmini)/.test(host)) return 'darwin';
  if (openPorts.includes(3389) || openPorts.includes(445) || openPorts.includes(135)) return 'windows';
  if (/(^|[-_])(pc|laptop|win|dc|ad|sql|mssql|exch)/.test(host)) return 'windows';
  return 'linux';
}

export function detectHeaderMapping(headers: string[]): Record<string, CanonicalImportField | null> {
  const map: Record<string, CanonicalImportField | null> = {};
  const used = new Set<CanonicalImportField>();

  for (const h of headers) {
    const key = normalizeHeaderKey(h);
    const compact = key.replace(/_/g, '');
    let matched: CanonicalImportField | null = null;

    for (const [canonical, aliases] of Object.entries(HEADER_ALIASES) as Array<[CanonicalImportField, string[]]>) {
      if (used.has(canonical)) continue;
      if (aliases.some((a) => a === key || a.replace(/_/g, '') === compact)) {
        matched = canonical;
        used.add(canonical);
        break;
      }
    }
    if (!matched) {
      // Soft substring pass for messy exported sheets (e.g. "Asset IPv4 (Primary)")
      for (const [canonical, aliases] of Object.entries(HEADER_ALIASES) as Array<[CanonicalImportField, string[]]>) {
        if (used.has(canonical)) continue;
        if (aliases.some((a) => a.length >= 4 && compact.includes(a.replace(/_/g, '')))) {
          matched = canonical;
          used.add(canonical);
          break;
        }
      }
    }
    map[h] = matched;
  }
  return map;
}

export interface AssetClassificationResult {
  assetCategory: AssetClassification;
  networkCategory: DeviceCategory;
  vendor: string;
  riskLevel: Severity | 'safe';
  rogue: boolean;
  osGuess: string;
  reason: string;
}

export function classifyAssetCategory(input: {
  hostname?: string;
  ip?: string;
  mac?: string;
  os?: string;
  osVersion?: string;
  vendor?: string;
  openPorts?: number[];
  department?: string;
  notes?: string;
  isTrusted?: boolean;
}): AssetClassificationResult {
  const host = (input.hostname ?? '').trim().toUpperCase();
  const osText = `${input.os ?? ''} ${input.osVersion ?? ''}`.toLowerCase();
  const notesText = `${input.department ?? ''} ${input.notes ?? ''}`.toLowerCase();
  const ports = input.openPorts ?? [];
  const macInfo = lookupMacVendor(input.mac ?? '');
  const vendor = (input.vendor?.trim() || macInfo.vendor);

  const hasPort = (...list: number[]) => list.some((p) => ports.includes(p));
  const matches = (re: RegExp) => re.test(host) || re.test(notesText);

  let assetCategory: AssetClassification = 'unknown';
  let networkCategory: DeviceCategory = 'unknown';
  let reason = 'Default host profile';

  // 1. Printers / MFPs
  if (
    hasPort(9100, 631, 515) ||
    matches(/(^|[-_\s])(PRT|PRN|PRINTER|MFP|COPIER|LASERJET|EPSON|CANON|BROTHER|KYOCERA)(?=$|[-_\s\d])/i) ||
    macInfo.hint === 'printer'
  ) {
    assetCategory = 'printer';
    networkCategory = 'printer';
    reason = hasPort(9100, 631, 515) ? 'Print spooler port detected (9100/631/515)' : 'Matched printer naming/vendor';
  }
  // 2. IP Cameras / NVR / CCTV
  else if (
    hasPort(554, 8554, 8000, 37777) ||
    matches(/(^|[-_\s])(CAM|CCTV|NVR|DVR|HIKVISION|DAHUA|AXIS|CAMERA)(?=$|[-_\s\d])/i) ||
    macInfo.hint === 'camera'
  ) {
    assetCategory = 'camera';
    networkCategory = 'camera';
    reason = hasPort(554, 8554) ? 'RTSP video stream port detected' : 'Matched camera/NVR naming or vendor';
  }
  // 3. Network Infrastructure (routers, firewalls, switches, APs)
  else if (
    matches(/(^|[-_\s])(FW|FIREWALL|FORTIGATE|PFSENSE|OPNSENSE|PALOALTO)(?=$|[-_\s\d])/i) ||
    /fortinet/i.test(vendor)
  ) {
    assetCategory = 'network_gear';
    networkCategory = 'firewall';
    reason = 'Firewall naming or vendor signature';
  } else if (
    matches(/(^|[-_\s])(RTR|ROUTER|GW|GATEWAY|SW|SWITCH|AP|WIFI|UBNT|UNIFI|MIKROTIK|CISCO|CORE)(?=$|[-_\s\d])/i) ||
    macInfo.hint === 'network_gear' ||
    (hasPort(161, 162, 8291, 23) && !hasPort(445, 3389))
  ) {
    assetCategory = 'network_gear';
    networkCategory = 'router';
    reason = hasPort(161, 8291) ? 'SNMP / network management port detected' : 'Network infrastructure vendor/hostname';
  }
  // 4. Mobile devices (phones / tablets)
  else if (
    matches(/(IPHONE|IPAD|ANDROID|GALAXY|PIXEL|PHONE|MOBILE|TABLET|REDMI|ONEPLUS|XIAOMI)/i) ||
    /android|ios|ipados/i.test(osText) ||
    macInfo.hint === 'mobile'
  ) {
    assetCategory = 'mobile';
    networkCategory = 'workstation';
    reason = 'Mobile OS, naming, or manufacturer signature';
  }
  // 5. Servers / VMs / NAS / Databases
  else if (
    matches(/(^|[-_\s])(SRV|SERVER|DC|AD|DNS|DHCP|SQL|DB|ERP|CRM|WEB|API|APP|MAIL|EXCH|NAS|SAN|ESXI|PVE|PROXMOX|K8S|DOCKER|LINUX-SRV|NODE)(?=$|[-_\s\d])/i) ||
    /server|esxi|proxmox|ubuntu server|red hat|centos|rocky|debian.*srv/i.test(osText) ||
    macInfo.hint === 'server' ||
    hasPort(1433, 1521, 3306, 5432, 6379, 27017, 9200, 2049, 8080, 8443)
  ) {
    assetCategory = 'server';
    networkCategory = 'server';
    reason = hasPort(1433, 3306, 5432, 6379, 27017)
      ? 'Database/service port signature'
      : 'Server naming, hypervisor vendor, or OS signature';
  }
  // 6. Rogue detection (untrusted randomized MAC with risky exposed ports or unknown name)
  else if (
    !input.isTrusted &&
    ((macInfo.randomized && (hasPort(22, 23, 445, 3389) || /^UNKNOWN|^HOST-|^DEV-/i.test(host))) ||
      matches(/\b(ROGUE|UNKNOWN|UNAUTHORIZED|UNTRUSTED)\b/i))
  ) {
    assetCategory = 'rogue';
    networkCategory = 'rogue';
    reason = macInfo.randomized
      ? 'Randomized/unregistered MAC with exposed admin ports'
      : 'Explicitly flagged or unrecognized host';
  }
  // 7. Standard Workstations / Laptops
  else if (
    matches(/(PC|LAPTOP|WKST|WS|DESKTOP|NOTEBOOK|THINKPAD|LATITUDE|MBP|MACBOOK|IMAC|MACMINI|USER|HR|FIN|DEV|QA|SALES)/i) ||
    /windows 10|windows 11|macos|darwin|workstation|desktop/i.test(osText) ||
    macInfo.hint === 'workstation' ||
    hasPort(135, 139, 445, 3389)
  ) {
    assetCategory = 'workstation';
    networkCategory = 'workstation';
    reason = 'Endpoint workstation naming, OS, or SMB/RDP signature';
  } else if (ports.length > 0 || input.hostname) {
    assetCategory = macInfo.randomized && !input.isTrusted ? 'rogue' : 'workstation';
    networkCategory = macInfo.randomized && !input.isTrusted ? 'rogue' : 'unknown';
    reason = macInfo.randomized && !input.isTrusted
      ? 'Unknown host using randomized MAC address'
      : 'Auto-classified as managed endpoint';
  }

  // Determine risk level from exposed dangerous ports & rogue state
  const rogue = assetCategory === 'rogue' && !input.isTrusted;
  let riskLevel: Severity | 'safe' = 'safe';
  if (rogue) riskLevel = 'critical';
  else if (hasPort(23)) riskLevel = 'critical'; // Telnet exposed
  else if (hasPort(445, 3389) && assetCategory !== 'server' && assetCategory !== 'workstation') riskLevel = 'high';
  else if (hasPort(445, 3389, 22, 1433, 3306, 5432, 6379, 27017)) riskLevel = 'medium';
  else if (hasPort(80, 161, 554, 9100)) riskLevel = 'low';

  // Friendly OS guess
  let osGuess = input.osVersion?.trim() || '';
  if (!osGuess) {
    if (assetCategory === 'printer') osGuess = `${vendor !== 'Unknown Vendor' ? vendor : 'Embedded'} Print Firmware`;
    else if (assetCategory === 'camera') osGuess = 'Embedded Linux (RTSP/IPCam)';
    else if (assetCategory === 'network_gear') osGuess = `${vendor !== 'Unknown Vendor' ? vendor : 'Network'} OS`;
    else if (hasPort(3389) || (hasPort(445) && hasPort(135))) osGuess = 'Windows (SMB/RDP detected)';
    else if (hasPort(22)) osGuess = 'Linux / Unix (SSH open)';
    else if (hasPort(548) || /apple/i.test(vendor)) osGuess = 'macOS / Apple OS';
    else osGuess = 'Managed OS';
  }

  return { assetCategory, networkCategory, vendor, riskLevel, rogue, osGuess, reason };
}

export interface NormalizedImportRow {
  hostname: string;
  ip: string;
  mac: string;
  os: OsPlatform;
  osVersion: string;
  loggedInUser: string;
  department?: string;
  connectionMode: 'agent' | 'static' | 'browser';
  notes?: string;
  vendor: string;
  openPorts: number[];
  classification: AssetClassificationResult;
  mappedFields: string[];
}

export function normalizeImportedRow(
  raw: Record<string, unknown>,
  headerMap?: Record<string, CanonicalImportField | null>,
): NormalizedImportRow {
  const effectiveMap = headerMap ?? detectHeaderMapping(Object.keys(raw));
  const picked: Partial<Record<CanonicalImportField, unknown>> = {};
  const mappedFields: string[] = [];

  for (const [origKey, value] of Object.entries(raw)) {
    const canonical = effectiveMap[origKey];
    if (canonical && picked[canonical] === undefined && value !== undefined && value !== null && String(value).trim() !== '') {
      picked[canonical] = value;
      mappedFields.push(`${origKey}→${canonical}`);
    }
  }

  const rawIp = String(picked.ip ?? '').trim();
  const rawHost = String(picked.hostname ?? '').trim();
  const hostname = rawHost || (rawIp ? `HOST-${rawIp.replace(/\./g, '-')}` : '');
  const mac = normalizeMac(String(picked.mac ?? ''));
  const openPorts = parseOpenPorts(picked.openPorts);
  const rawOs = String(picked.os ?? '').trim();
  const os = inferOsPlatform(rawOs, hostname, openPorts);
  const department = picked.department ? String(picked.department).trim() : undefined;
  const notes = picked.notes ? String(picked.notes).trim() : undefined;
  const rawVendor = picked.vendor ? String(picked.vendor).trim() : undefined;
  const rawVersion = picked.osVersion ? String(picked.osVersion).trim() : '';

  const classification = classifyAssetCategory({
    hostname,
    ip: rawIp,
    mac,
    os,
    osVersion: rawVersion,
    vendor: rawVendor,
    openPorts,
    department,
    notes,
  });

  const rawMode = String(picked.connectionMode ?? '').trim().toLowerCase();
  const connectionMode: 'agent' | 'static' | 'browser' =
    rawMode.includes('agent') ? 'agent' : rawMode.includes('browser') || rawMode.includes('web') ? 'browser' : 'static';

  return {
    hostname,
    ip: rawIp,
    mac,
    os,
    osVersion: rawVersion || classification.osGuess,
    loggedInUser: String(picked.loggedInUser ?? 'it-admin').trim() || 'it-admin',
    department,
    connectionMode,
    notes,
    vendor: classification.vendor,
    openPorts,
    classification,
    mappedFields,
  };
}
