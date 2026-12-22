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
