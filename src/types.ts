export type Role = "super_admin" | "tenant_admin" | "home_user";
export type OsPlatform = "windows" | "darwin" | "linux";
export type Severity = "critical" | "high" | "medium" | "low";
export type UsbStatus =
  | "pending"
  | "approved_rw"
  | "approved_ro"
  | "declined_ejected"
  | "blacklisted";
export type DeviceCategory =
  | "router"
  | "firewall"
  | "server"
  | "workstation"
  | "printer"
  | "camera"
  | "rogue"
  | "unknown";
export type ThreatCategory =
  | "phishing"
  | "crypto_mining"
  | "social_media"
  | "adult_gambling"
  | "file_sharing"
  | "custom";

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: Role;
  orgId: string | null; // null for super_admin (all orgs)
  orgName: string;
  twoFactorEnabled: boolean;
  authProvider: "credentials" | "google";
}

export interface OrgPolicy {
  usbDefaultPolicy: "block_all" | "audit_only";
  alertSoundEnabled: boolean;
  autoIsolateCritical: boolean;
  whiteLabelName: string;
  accentColor: "emerald" | "cyan" | "sky";
  heartbeatBatchSeconds: number;
}

export interface Organization {
  id: string;
  name: string;
  segment: "enterprise" | "smb" | "home";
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
  status: "online" | "offline" | "isolated";
  cpu: number;
  ram: number;
  disk: number;
  patchStatus: "up_to_date" | "updates_pending" | "critical_missing";
  firewallEnabled: boolean;
  diskEncrypted: boolean;
  encryptionType: "BitLocker" | "FileVault" | "LUKS" | "None";
  antivirusStatus: "active" | "outdated" | "disabled";
  loggedInUser: string;
  agentVersion: string;
  privilegeSplitActive: boolean;
  lastHeartbeatAt: string;
  persistedAt: string;
  processes: RunningProcess[];
  isStaticManual?: boolean;
  connectionMode?: "agent" | "static" | "browser";
  lastProbeLatencyMs?: number | null;
  department?: string;
  notes?: string;
  pendingPowerAction?: {
    type: "shutdown" | "restart";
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
  riskLevel: Severity | "safe";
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
  action: "allow" | "blacklist";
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
  key:
    | "phishing"
    | "crypto_mining"
    | "social_media"
    | "adult_gambling"
    | "file_sharing";
  label: string;
  description: string;
  domainCount: number;
  enabled: boolean;
  blockedHits: number;
}

export interface TelemetryEvent {
  id: string;
  orgId: string;
  tag:
    | "USB INSERTED"
    | "USB APPROVED"
    | "USB BLOCKED"
    | "WEB BLOCKED"
    | "CVE ALERT"
    | "ROGUE DEVICE"
    | "REMOTE ACTION"
    | "AGENT SYNC"
    | "NETWORK SCAN"
    | "ADMIN WARNING"
    | "ENDPOINT ADDED";
  severity: Severity | "info";
  message: string;
  endpointHostname?: string;
  timestamp: string;
}

export interface AdminWarningMessage {
  id: string;
  orgId: string;
  targetScope: "all_org" | "endpoint";
  targetEndpointId?: string;
  targetHostname?: string;
  targetUser?: string;
  title: string;
  message: string;
  severity: "info" | "warning" | "critical";
  sentBy: string;
  sentAt: string;
  deliveryStatus: "delivered" | "acknowledged";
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
  scheme: "https" | "http" | "unknown";
  sslValid: boolean;
  riskScore: number;
  verdict: "Safe" | "Suspicious" | "High Risk" | "Malicious";
  redirectHops: string[];
  findings: Array<{
    label: string;
    severity: Severity | "info";
    detail: string;
  }>;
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
  algorithm: "HMAC-SHA256";
}
