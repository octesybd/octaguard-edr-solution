import type { Role } from '../types.ts';

export type Permission =
  | 'manage_users'
  | 'manage_orgs'
  | 'manage_endpoints'
  | 'approve_usb'
  | 'isolate_hosts'
  | 'remediate_vulns'
  | 'manage_web_rules'
  | 'send_warnings'
  | 'export_reports'
  | 'verify_audit'
  | 'manage_policies'
  | 'manage_automation'
  | 'manage_siem'
  | 'run_network_scan'
  | 'enroll_agents';

export const ROLE_LABELS: Record<Role, string> = {
  super_admin: 'Super Admin',
  tenant_admin: 'Admin (Tenant)',
  soc_analyst: 'SOC Analyst',
  auditor: 'Read-Only Auditor',
  home_user: 'Home / Pro User',
};

export const ROLE_DESCRIPTIONS: Record<Role, string> = {
  super_admin: 'Unrestricted access across all tenant organizations, RBAC, policies, and integrations.',
  tenant_admin: 'Full organization control including user invites, policies, endpoints, reports, and webhooks.',
  soc_analyst: 'Active incident response: approve USB holds, isolate hosts, remediate CVEs, block domains, and export reports.',
  auditor: 'Read-only compliance access: inspect dashboards, verify SHA-256 audit chain, and export PDF/XLSX/PPTX reports.',
  home_user: 'Personal network view with self-service endpoint monitoring and home device controls.',
};

const PERMISSION_MATRIX: Record<Role, ReadonlyArray<Permission>> = {
  super_admin: [
    'manage_users',
    'manage_orgs',
    'manage_endpoints',
    'approve_usb',
    'isolate_hosts',
    'remediate_vulns',
    'manage_web_rules',
    'send_warnings',
    'export_reports',
    'verify_audit',
    'manage_policies',
    'manage_automation',
    'manage_siem',
    'run_network_scan',
    'enroll_agents',
  ],
  tenant_admin: [
    'manage_users',
    'manage_endpoints',
    'approve_usb',
    'isolate_hosts',
    'remediate_vulns',
    'manage_web_rules',
    'send_warnings',
    'export_reports',
    'verify_audit',
    'manage_policies',
    'manage_automation',
    'manage_siem',
    'run_network_scan',
    'enroll_agents',
  ],
  soc_analyst: [
    'approve_usb',
    'isolate_hosts',
    'remediate_vulns',
    'manage_web_rules',
    'send_warnings',
    'export_reports',
    'verify_audit',
    'run_network_scan',
  ],
  auditor: [
    'export_reports',
    'verify_audit',
  ],
  home_user: [
    'approve_usb',
    'manage_web_rules',
    'export_reports',
    'verify_audit',
    'run_network_scan',
  ],
};

export function getRolePermissions(role: Role): ReadonlyArray<Permission> {
  return PERMISSION_MATRIX[role] ?? [];
}

export function hasPermission(role: Role, permission: Permission): boolean {
  return getRolePermissions(role).includes(permission);
}

export const PERMISSION_CATALOG: Array<{ key: Permission; label: string; group: string }> = [
  { key: 'approve_usb', label: 'Approve / Eject USB Devices', group: 'Response' },
  { key: 'isolate_hosts', label: 'Isolate Hosts & Remote Control', group: 'Response' },
  { key: 'remediate_vulns', label: '1-Click CVE Remediation', group: 'Response' },
  { key: 'manage_web_rules', label: 'Block / Unblock Web Domains', group: 'Protect' },
  { key: 'send_warnings', label: 'Send Live Warning Broadcasts', group: 'Respond' },
  { key: 'run_network_scan', label: 'Run LAN Scans & Audits', group: 'Observe' },
  { key: 'export_reports', label: 'Export PDF / XLSX / PPTX Reports', group: 'Govern' },
  { key: 'verify_audit', label: 'Verify SHA-256 Audit Chain', group: 'Govern' },
  { key: 'manage_endpoints', label: 'Add / Edit / Bulk Import Endpoints', group: 'Fleet' },
  { key: 'enroll_agents', label: 'Generate Agent & /enroll Tokens', group: 'Fleet' },
  { key: 'manage_policies', label: 'Edit Org Policy & White-Label', group: 'Admin' },
  { key: 'manage_automation', label: 'Report Schedules & Webhooks', group: 'Admin' },
  { key: 'manage_siem', label: 'SIEM / Syslog & STIX/TAXII Feeds', group: 'Admin' },
  { key: 'manage_users', label: 'Invite Users & Change Roles', group: 'Admin' },
];

export type MenuKey =
  | 'overview'
  | 'network'
  | 'analytics'
  | 'mitre'
  | 'endpoints'
  | 'usb'
  | 'web'
  | 'email'
  | 'threat-defense'
  | 'ioc'
  | 'fim'
  | 'remote'
  | 'config'
  | 'audit'
  | 'users';

export const MENU_CATALOG: Array<{
  key: MenuKey;
  label: string;
  domain: 'Observe' | 'Protect' | 'Respond' | 'Govern';
}> = [
  { key: 'overview', label: 'Dashboard', domain: 'Observe' },
  { key: 'network', label: 'Network Map', domain: 'Observe' },
  { key: 'analytics', label: 'Analytics & SLA', domain: 'Observe' },
  { key: 'mitre', label: 'MITRE ATT&CK', domain: 'Observe' },
  { key: 'endpoints', label: 'Endpoints & CVEs', domain: 'Protect' },
  { key: 'usb', label: 'USB Control', domain: 'Protect' },
  { key: 'web', label: 'Web Blocker', domain: 'Protect' },
  { key: 'email', label: 'Email Shield', domain: 'Protect' },
  { key: 'threat-defense', label: 'Malware & Brute Force', domain: 'Respond' },
  { key: 'ioc', label: 'Malicious IOC Intel', domain: 'Respond' },
  { key: 'fim', label: 'File Integrity Mon.', domain: 'Respond' },
  { key: 'remote', label: 'Remote Control', domain: 'Respond' },
  { key: 'config', label: 'Conf. Assessment', domain: 'Govern' },
  { key: 'audit', label: 'Reports & Audit Chain', domain: 'Govern' },
  { key: 'users', label: 'Users & Settings', domain: 'Govern' },
];

export const ALL_MENU_KEYS: MenuKey[] = MENU_CATALOG.map((m) => m.key);

export const DEFAULT_ROLE_MENUS: Record<Role, MenuKey[]> = {
  super_admin: [...ALL_MENU_KEYS],
  tenant_admin: [...ALL_MENU_KEYS],
  soc_analyst: [
    'overview',
    'network',
    'analytics',
    'mitre',
    'endpoints',
    'usb',
    'web',
    'email',
    'threat-defense',
    'ioc',
    'fim',
    'remote',
    'audit',
  ],
  auditor: ['overview', 'analytics', 'config', 'audit'],
  home_user: ['overview', 'network', 'endpoints', 'usb', 'web'],
};

export function sanitizeMenuList(menus: ReadonlyArray<string> | undefined, fallbackRole: Role): MenuKey[] {
  if (!Array.isArray(menus)) return [...DEFAULT_ROLE_MENUS[fallbackRole]];
  const valid = new Set<string>(ALL_MENU_KEYS);
  return Array.from(new Set(menus.filter((m): m is MenuKey => valid.has(m))));
}

export function canAccessMenu(
  role: Role,
  allowedMenus: ReadonlyArray<string> | undefined,
  menu: string,
): boolean {
  if (role === 'super_admin') return true;
  if (Array.isArray(allowedMenus)) return allowedMenus.includes(menu);
  return (DEFAULT_ROLE_MENUS[role] ?? []).includes(menu as MenuKey);
}

export const USER_ID_REGEX = /^[a-zA-Z0-9._-]{3,40}$/;

export interface PasswordStrengthCheck {
  minLength: boolean;
  hasUpper: boolean;
  hasLower: boolean;
  hasDigit: boolean;
  hasSpecial: boolean;
  valid: boolean;
  score: number; // 0..5
  missing: string[];
}

export function checkPasswordStrength(password: string): PasswordStrengthCheck {
  const minLength = password.length >= 12;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSpecial = /[^A-Za-z0-9\s]/.test(password);
  const missing: string[] = [];
  if (!minLength) missing.push('12+ characters');
  if (!hasUpper) missing.push('an uppercase letter');
  if (!hasLower) missing.push('a lowercase letter');
  if (!hasDigit) missing.push('a number');
  if (!hasSpecial) missing.push('a special symbol (!@#$%^&*...)');
  const score = [minLength, hasUpper, hasLower, hasDigit, hasSpecial].filter(Boolean).length;
  return {
    minLength,
    hasUpper,
    hasLower,
    hasDigit,
    hasSpecial,
    valid: missing.length === 0,
    score,
    missing,
  };
}

export function generateStrictPassword(length = 18): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const special = '!@#$%^&*()-_=+[]{}';
  const all = upper + lower + digits + special;
  const targetLen = Math.max(14, Math.min(32, Math.floor(length)));
  const randomBytes = new Uint32Array(targetLen);
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(randomBytes);
  } else {
    for (let i = 0; i < targetLen; i += 1) {
      randomBytes[i] = Math.floor(Math.random() * 0xffffffff);
    }
  }
  const pick = (pool: string, idx: number) => pool[randomBytes[idx]! % pool.length]!;
  const chars = [
    pick(upper, 0),
    pick(lower, 1),
    pick(digits, 2),
    pick(special, 3),
  ];
  for (let i = 4; i < targetLen; i += 1) {
    chars.push(pick(all, i));
  }
  // Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomBytes[i]! % (i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }
  return chars.join('');
}
