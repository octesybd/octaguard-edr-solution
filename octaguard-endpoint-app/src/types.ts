export type Role = 'super_admin' | 'tenant_admin' | 'soc_analyst' | 'auditor' | 'home_user';
export type OsPlatform = 'windows' | 'darwin' | 'linux';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type UsbStatus = 'pending' | 'approved_rw' | 'approved_ro' | 'declined_ejected' | 'blacklisted';
export type DeviceCategory = 'router' | 'firewall' | 'server' | 'workstation' | 'printer' | 'camera' | 'rogue' | 'unknown';
export type ThreatCategory = 'phishing' | 'crypto_mining' | 'social_media' | 'adult_gambling' | 'file_sharing' | 'custom';

export interface AuthUser {
  id: string;
  username?: string;
  email: string;
  name: string;
  role: Role;
  orgId: string | null; // null for super_admin (all orgs)
  orgName: string;
  twoFactorEnabled: boolean;
  authProvider: 'credentials' | 'google';
  allowedMenus?: string[];
  active?: boolean;
}

export interface OrgPolicy {
  usbDefaultPolicy: 'block_all' | 'audit_only';
  alertSoundEnabled: boolean;
  autoIsolateCritical: boolean;
  whiteLabelName: string;
  accentColor: 'emerald' | 'cyan' | 'sky';
  heartbeatBatchSeconds: number;
}

export interface Organization {
  id: string;
  name: string;
  segment: 'enterprise' | 'smb' | 'home';
  subnet: string;
  securityScore: number;
  policy: OrgPolicy;
  createdAt: string;
}

export interface RunningProcess {
  pid: number;
  name: string;
  user: string;
  cpu: number;
  memoryMb: number;
  suspicious?: boolean;
}

export interface Endpoint {
  id: string;
  orgId: string;
  hostname: string;
  os: OsPlatform;
  osVersion: string;
  ip: string;
  mac: string;
  status: 'online' | 'offline' | 'isolated';
  cpu: number;
  ram: number;
  disk: number;
  patchStatus: 'up_to_date' | 'updates_pending' | 'critical_missing';
  firewallEnabled: boolean;
  diskEncrypted: boolean;
  encryptionType: 'BitLocker' | 'FileVault' | 'LUKS' | 'None';
  antivirusStatus: 'active' | 'outdated' | 'disabled';
  loggedInUser: string;
  agentVersion: string;
  privilegeSplitActive: boolean;
  lastHeartbeatAt: string;
  persistedAt: string;
  processes: RunningProcess[];
  isStaticManual?: boolean;
  connectionMode?: 'agent' | 'static' | 'browser';
  lastProbeLatencyMs?: number | null;
  department?: string;
  notes?: string;
  assetCategory?: 'server' | 'workstation' | 'printer' | 'network_gear' | 'mobile' | 'camera' | 'rogue' | 'unknown';
  vendor?: string;
  pendingPowerAction?: {
    type: 'shutdown' | 'restart';
    countdownSec: number;
    message: string;
    issuedAt: string;
  } | null;
}

export interface NetworkDevice {
  id: string;
  orgId: string;
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  category: DeviceCategory;
  openPorts: number[];
  riskLevel: Severity | 'safe';
  trusted: boolean;
  rogue: boolean;
  osGuess: string;
  lastSeenAt: string;
  lastAuditSummary?: string | null;
}

export interface Vulnerability {
  id: string;
  orgId: string;
  endpointId: string;
  endpointHostname: string;
  cveId: string;
  title: string;
  severity: Severity;
  component: string;
  exposedPort?: number;
  remediationTip: string;
  remediationCmd: string;
  resolved: boolean;
  detectedAt: string;
}

export interface UsbEvent {
  id: string;
  orgId: string;
  endpointId: string;
  endpointHostname: string;
  user: string;
  deviceName: string;
  vendorId: string;
  productId: string;
  serialNumber: string;
  deviceClass: string;
  status: UsbStatus;
  signatureNonce?: string;
  timestamp: string;
  decidedBy?: string;
  decidedAt?: string;
}

export interface UsbSerialRule {
  id: string;
  orgId: string;
  serialNumber: string;
  deviceName: string;
  action: 'allow' | 'blacklist';
  createdBy: string;
  createdAt: string;
}

export interface WebRule {
  id: string;
  orgId: string;
  domain: string;
  category: ThreatCategory;
  enabled: boolean;
  hitCount: number;
  addedBy: string;
  createdAt: string;
  note?: string;
}

export interface ThreatFeed {
  id: string;
  orgId: string;
  key: 'phishing' | 'crypto_mining' | 'social_media' | 'adult_gambling' | 'file_sharing';
  label: string;
  description: string;
  domainCount: number;
  enabled: boolean;
  blockedHits: number;
}

export interface TelemetryEvent {
  id: string;
  orgId: string;
  tag: 'USB INSERTED' | 'USB APPROVED' | 'USB BLOCKED' | 'WEB BLOCKED' | 'CVE ALERT' | 'ROGUE DEVICE' | 'REMOTE ACTION' | 'AGENT SYNC' | 'NETWORK SCAN' | 'ADMIN WARNING' | 'ENDPOINT ADDED' | 'RBAC UPDATE' | 'AUTOMATION' | 'SIEM / STIX' | 'SECURITY AUTH' | 'SIGMA ALERT' | 'OSQUERY DRIFT' | 'SURICATA NIDS' | 'FALCO EBPF' | 'YARAX MATCH' | 'CLAMAV HIT' | 'VQL TRIAGE' | 'ENGINE ALERT';
  severity: Severity | 'info';
  message: string;
  endpointHostname?: string;
  timestamp: string;
}

export interface AdminWarningMessage {
  id: string;
  orgId: string;
  targetScope: 'all_org' | 'endpoint';
  targetEndpointId?: string;
  targetHostname?: string;
  targetUser?: string;
  title: string;
  message: string;
  severity: 'info' | 'warning' | 'critical';
  sentBy: string;
  sentAt: string;
  deliveryStatus: 'delivered' | 'acknowledged';
}

export interface AuditLogEntry {
  id: string;
  seq: number;
  orgId: string;
  actorEmail: string;
  actorRole: Role;
  action: string;
  target: string;
  detail: string;
  ip: string;
  signaturePrefix: string;
  timestamp: string;
  prevHash: string;
  rowHash: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  verifiedEntries: number;
  brokenAtSeq: number | null;
  headHash: string;
  checkedAt: string;
}

export interface UrlScanResult {
  url: string;
  normalizedHost: string;
  scheme: 'https' | 'http' | 'unknown';
  sslValid: boolean;
  riskScore: number;
  verdict: 'Safe' | 'Suspicious' | 'High Risk' | 'Malicious';
  redirectHops: string[];
  findings: Array<{ label: string; severity: Severity | 'info'; detail: string }>;
  scannedAt: string;
}

export interface EnrollmentTokenInfo {
  id: string;
  orgId: string;
  token?: string;
  tokenPrefix: string;
  expiresAt: string;
  createdBy: string;
  commands: {
    windows: string;
    macos: string;
    linux: string;
  };
}

export interface WorkspaceSnapshot {
  organizations: Organization[];
  endpoints: Endpoint[];
  networkDevices: NetworkDevice[];
  vulnerabilities: Vulnerability[];
  usbEvents: UsbEvent[];
  usbSerialRules: UsbSerialRule[];
  webRules: WebRule[];
  threatFeeds: ThreatFeed[];
  telemetryEvents: TelemetryEvent[];
  adminMessages: AdminWarningMessage[];
  auditLogs: AuditLogEntry[];
  heartbeatMetrics: {
    bufferedTicks: number;
    lastFlushAt: string;
    batchIntervalSec: number;
  };
}

export interface SignedCommandPayload {
  commandId: string;
  action: string;
  endpointId: string;
  params: Record<string, unknown>;
  timestamp: string;
  nonce: string;
  signature: string;
  algorithm: 'HMAC-SHA256';
}

export interface ManagedUser {
  id: string;
  username?: string;
  email: string;
  name: string;
  role: Role;
  orgId: string | null;
  orgName: string;
  twoFactorEnabled: boolean;
  active: boolean;
  status: 'active' | 'inactive' | 'invited';
  allowedMenus: string[];
  createdAt: string;
  lastLoginAt?: string;
}

export interface UserInvite {
  id: string;
  email: string;
  name: string;
  role: Role;
  orgId: string;
  orgName: string;
  tokenPrefix: string;
  invitedBy: string;
  allowedMenus?: string[];
  createdAt: string;
  expiresAt: string;
  status: 'pending' | 'accepted' | 'revoked';
}

export interface ReportSchedule {
  id: string;
  orgId: string;
  name: string;
  reportType: 'executive' | 'incidents' | 'vulnerabilities' | 'endpoints' | 'usb' | 'network' | 'audit';
  format: 'pdf' | 'xlsx' | 'pptx';
  frequency: 'weekly' | 'monthly';
  dayOfSchedule: string; // e.g., 'Monday' or '1st'
  timeUtc: string; // e.g., '08:00'
  recipients: string[];
  enabled: boolean;
  lastRunAt?: string;
  lastStatus?: 'delivered' | 'queued' | 'failed';
  createdBy: string;
  createdAt: string;
}

export type WebhookProvider = 'slack' | 'teams' | 'pagerduty' | 'generic';

export interface AlertWebhook {
  id: string;
  orgId: string;
  name: string;
  provider: WebhookProvider;
  urlMasked: string;
  minSeverity: 'critical' | 'high' | 'warning';
  events: string[];
  enabled: boolean;
  lastTriggeredAt?: string;
  lastStatusCode?: number;
  lastStatusOk?: boolean;
  createdBy: string;
  createdAt: string;
}

export interface SiemTarget {
  id: string;
  orgId: string;
  name: string;
  protocol: 'syslog_tls' | 'syslog_udp' | 'https_hec';
  host: string;
  port: number;
  format: 'cef' | 'rfc5424' | 'ndjson';
  enabled: boolean;
  lastExportAt?: string;
  exportedCount: number;
  createdAt: string;
}

export interface StixFeed {
  id: string;
  orgId: string;
  name: string;
  collectionUrl: string;
  pollIntervalMin: number;
  enabled: boolean;
  indicatorCount: number;
  lastSyncedAt?: string;
  lastSyncStatus?: string;
  createdAt: string;
}

export interface IocIndicator {
  id: string;
  orgId: string;
  type: 'sha256' | 'ipv4' | 'domain' | 'url';
  value: string;
  family: string;
  source: string;
  severity: Severity;
  status: 'blocked' | 'quarantined' | 'monitoring';
  createdAt: string;
}

export interface ActiveSessionInfo {
  jti: string;
  userId: string;
  email: string;
  name: string;
  role: Role;
  ip: string;
  userAgent: string;
  createdAt: string;
  lastActiveAt: string;
  expiresAt: string;
  revoked: boolean;
  isCurrent?: boolean;
}

export interface ProbeResult {
  ok: boolean;
  reachable: boolean;
  latencyMs: number | null;
  probeMethod: 'tcp' | 'icmp' | 'simulated';
  port?: number;
  detail: string;
  status: Endpoint['status'];
  checkedAt: string;
  endpoint?: Endpoint | null;
}

export interface BulkImportRowResult {
  index: number;
  hostname: string;
  ip: string;
  status: 'imported' | 'duplicate' | 'invalid';
  reason?: string;
  assetCategory?: string;
  vendor?: string;
  routedTo?: 'endpoint' | 'network';
}

