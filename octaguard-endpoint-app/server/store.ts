import crypto from 'node:crypto';
import type {
  ActiveSessionInfo,
  AdminWarningMessage,
  AlertWebhook,
  AuditLogEntry,
  AuthUser,
  Endpoint,
  IocIndicator,
  ManagedUser,
  NetworkDevice,
  Organization,
  OrgPolicy,
  ReportSchedule,
  Role,
  SiemTarget,
  StixFeed,
  TelemetryEvent,
  ThreatFeed,
  UsbEvent,
  UsbSerialRule,
  UserInvite,
  Vulnerability,
  WebRule,
  WorkspaceSnapshot,
} from '../src/types.ts';
import {
  GENESIS_HASH,
  computeAuditRowHash,
  hashPassword,
  maskUrl,
  sha256Hex,
  verifyPassword,
} from './security.ts';

import { DEFAULT_ROLE_MENUS, USER_ID_REGEX, sanitizeMenuList } from '../src/lib/rbac.ts';
import type { PersistedStateBlob, PersistenceDriver } from './persistence.ts';

interface StoredUser {
  id: string;
  username: string;
  email: string;
  name: string;
  role: Role;
  orgId: string | null;
  orgName: string;
  passwordHash: string;
  allowedMenus: string[];
  active: boolean;
  twoFactorEnabled: boolean;
  totpSecret?: string;
  pendingTotpSecret?: string;
  recoveryCodeHashes: string[];
  createdAt: string;
  lastLoginAt?: string;
}

interface StoredWebhook extends AlertWebhook {
  url: string;
}

interface StoredInvite extends UserInvite {
  tokenHash: string;
}

interface StoredEnrollmentToken {
  id: string;
  orgId: string;
  tokenHash: string;
  tokenPrefix: string;
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  usedCount: number;
}

interface BufferedHeartbeat {
  endpointId: string;
  cpu: number;
  ram: number;
  disk: number;
  receivedAt: string;
}

const isoAgo = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

export class OctaGuardStore {
  public organizations: Organization[] = [];
  public endpoints: Endpoint[] = [];
  public networkDevices: NetworkDevice[] = [];
  public vulnerabilities: Vulnerability[] = [];
  public usbEvents: UsbEvent[] = [];
  public usbSerialRules: UsbSerialRule[] = [];
  public webRules: WebRule[] = [];
  public threatFeeds: ThreatFeed[] = [];
  public telemetryEvents: TelemetryEvent[] = [];
  public adminMessages: AdminWarningMessage[] = [];
  // Strictly append-only ledger — no UPDATE or DELETE methods exist
  private readonly auditLogs: AuditLogEntry[] = [];
  private enrollmentTokens: StoredEnrollmentToken[] = [];
  private users: StoredUser[] = [];
  public invites: StoredInvite[] = [];
  public reportSchedules: ReportSchedule[] = [];
  private webhooks: StoredWebhook[] = [];
  public siemTargets: SiemTarget[] = [];
  public stixFeeds: StixFeed[] = [];
  public iocs: IocIndicator[] = [];
  private activeSessions = new Map<string, ActiveSessionInfo>();

  // Coalesced in-place heartbeat buffer (flushes every 20s to avoid write storms)
  private heartbeatBuffer = new Map<string, BufferedHeartbeat>();
  private lastHeartbeatFlushAt = new Date().toISOString();
  public readonly heartbeatBatchIntervalSec = 20;

  // Clean-mode & persistence state
  public readonly cleanMode: boolean;
  public setupCompleted = false;
  public persistenceDriver: PersistenceDriver = 'memory';
  public persistenceLabel = 'In-Memory (ephemeral)';
  private saveCallback: ((blob: PersistedStateBlob) => Promise<void>) | null = null;
  private saveTimer: ReturnType<typeof setTimeout> | null = null;

  constructor() {
    const cleanFlag = (process.env['CLEAN_MODE'] ?? '').trim().toLowerCase() === 'true';
    const seedEnv = (process.env['SEED_DEMO_DATA'] ?? '').trim().toLowerCase();
    this.cleanMode = cleanFlag || seedEnv === 'false';
    if (!this.cleanMode) {
      this.seedInitialState();
      this.setupCompleted = true;
    }
  }

  public attachPersistence(
    driver: PersistenceDriver,
    label: string,
    saveFn: (blob: PersistedStateBlob) => Promise<void>,
  ): void {
    this.persistenceDriver = driver;
    this.persistenceLabel = label;
    this.saveCallback = saveFn;
  }

  public needsFirstRunSetup(): boolean {
    return this.organizations.length === 0 || !this.users.some((u) => u.role === 'super_admin' && u.active);
  }

  public toPersistedBlob(): PersistedStateBlob {
    return {
      version: 3,
      savedAt: new Date().toISOString(),
      cleanMode: this.cleanMode,
      setupCompleted: this.setupCompleted,
      organizations: this.organizations,
      endpoints: this.endpoints,
      networkDevices: this.networkDevices,
      vulnerabilities: this.vulnerabilities,
      usbEvents: this.usbEvents,
      usbSerialRules: this.usbSerialRules,
      webRules: this.webRules,
      threatFeeds: this.threatFeeds,
      telemetryEvents: this.telemetryEvents,
      adminMessages: this.adminMessages,
      auditLogs: [...this.auditLogs],
      enrollmentTokens: this.enrollmentTokens,
      users: this.users,
      invites: this.invites,
      reportSchedules: this.reportSchedules,
      webhooks: this.webhooks,
      siemTargets: this.siemTargets,
      stixFeeds: this.stixFeeds,
      iocs: this.iocs,
    };
  }

  public hydrateFromBlob(blob: PersistedStateBlob): void {
    this.setupCompleted = Boolean(blob.setupCompleted);
    this.organizations = Array.isArray(blob.organizations) ? (blob.organizations as Organization[]) : [];
    this.endpoints = Array.isArray(blob.endpoints) ? (blob.endpoints as Endpoint[]) : [];
    this.networkDevices = Array.isArray(blob.networkDevices) ? (blob.networkDevices as NetworkDevice[]) : [];
    this.vulnerabilities = Array.isArray(blob.vulnerabilities) ? (blob.vulnerabilities as Vulnerability[]) : [];
    this.usbEvents = Array.isArray(blob.usbEvents) ? (blob.usbEvents as UsbEvent[]) : [];
    this.usbSerialRules = Array.isArray(blob.usbSerialRules) ? (blob.usbSerialRules as UsbSerialRule[]) : [];
    this.webRules = Array.isArray(blob.webRules) ? (blob.webRules as WebRule[]) : [];
    this.threatFeeds = Array.isArray(blob.threatFeeds) ? (blob.threatFeeds as ThreatFeed[]) : [];
    this.telemetryEvents = Array.isArray(blob.telemetryEvents) ? (blob.telemetryEvents as TelemetryEvent[]) : [];
    this.adminMessages = Array.isArray(blob.adminMessages) ? (blob.adminMessages as AdminWarningMessage[]) : [];
    this.auditLogs.length = 0;
    if (Array.isArray(blob.auditLogs)) {
      this.auditLogs.push(...blob.auditLogs);
    }
    this.enrollmentTokens = Array.isArray(blob.enrollmentTokens) ? (blob.enrollmentTokens as StoredEnrollmentToken[]) : [];
    this.users = Array.isArray(blob.users) ? (blob.users as StoredUser[]) : [];
    this.invites = Array.isArray(blob.invites) ? (blob.invites as StoredInvite[]) : [];
    this.reportSchedules = Array.isArray(blob.reportSchedules) ? (blob.reportSchedules as ReportSchedule[]) : [];
    this.webhooks = Array.isArray(blob.webhooks) ? (blob.webhooks as StoredWebhook[]) : [];
    this.siemTargets = Array.isArray(blob.siemTargets) ? (blob.siemTargets as SiemTarget[]) : [];
    this.stixFeeds = Array.isArray(blob.stixFeeds) ? (blob.stixFeeds as StixFeed[]) : [];
    this.iocs = Array.isArray(blob.iocs) ? (blob.iocs as IocIndicator[]) : [];
  }

  public schedulePersist(): void {
    if (!this.saveCallback || this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      void this.persistNow();
    }, 150);
  }

  public async persistNow(): Promise<void> {
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
    }
    if (!this.saveCallback) return;
    try {
      await this.saveCallback(this.toPersistedBlob());
    } catch (err) {
      console.error('OctaGuard persistence write failed:', err instanceof Error ? err.message : err);
    }
  }

  public createDefaultThreatFeeds(orgId: string): void {
    const defaults: Array<Omit<ThreatFeed, 'id' | 'orgId'>> = [
      { key: 'phishing', label: 'Phishing & Credential Theft', description: 'Known spoofed login portals and typosquat domains.', domainCount: 14820, enabled: true, blockedHits: 0 },
      { key: 'crypto_mining', label: 'Crypto-Mining Pools', description: 'Browser and host stratum mining endpoints.', domainCount: 6340, enabled: true, blockedHits: 0 },
      { key: 'social_media', label: 'Social Media', description: 'Optional workplace productivity policy feed.', domainCount: 1920, enabled: false, blockedHits: 0 },
      { key: 'adult_gambling', label: 'Adult & Gambling', description: 'Compliance web-filtering feed.', domainCount: 9410, enabled: false, blockedHits: 0 },
      { key: 'file_sharing', label: 'File Sharing / Torrents', description: 'Anonymous dropboxes, torrent trackers, and P2P relays.', domainCount: 4180, enabled: false, blockedHits: 0 },
    ];
    for (const f of defaults) {
      if (!this.threatFeeds.some((x) => x.orgId === orgId && x.key === f.key)) {
        this.threatFeeds.push({ id: `tf_${orgId}_${f.key}`, orgId, ...f });
      }
    }
  }

  public bootstrapCleanInstance(input: {
    orgName: string;
    segment: 'enterprise' | 'smb' | 'home';
    subnet: string;
    whiteLabelName?: string;
    accentColor?: 'emerald' | 'cyan' | 'sky';
    adminName: string;
    adminUsername: string;
    adminEmail: string;
    adminPassword: string;
    ip?: string;
  }): { org?: Organization; user?: AuthUser; error?: string } {
    if (!this.needsFirstRunSetup()) {
      return { error: 'Initial setup has already been completed. Sign in with your administrator credentials.' };
    }
    const slug = input.orgName
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 28) || 'primary';
    const orgId = `org-${slug}`;
    const org: Organization = {
      id: orgId,
      name: input.orgName.trim(),
      segment: input.segment,
      subnet: input.subnet.trim(),
      securityScore: 100,
      policy: {
        usbDefaultPolicy: 'block_all',
        alertSoundEnabled: true,
        autoIsolateCritical: true,
        whiteLabelName: input.whiteLabelName?.trim() || `${input.orgName.trim()} SOC`,
        accentColor: input.accentColor ?? 'emerald',
        heartbeatBatchSeconds: 20,
      },
      createdAt: new Date().toISOString(),
    };
    this.organizations = [org];
    this.createDefaultThreatFeeds(org.id);

    const created = this.createUser({
      id: 'usr-super-admin',
      username: input.adminUsername.trim().toLowerCase(),
      email: input.adminEmail.trim().toLowerCase(),
      name: input.adminName.trim(),
      password: input.adminPassword,
      role: 'super_admin',
      orgId: null,
      orgName: 'All Organizations',
      allowedMenus: [...DEFAULT_ROLE_MENUS.super_admin],
      active: true,
    });
    if (created.error || !created.user) {
      this.organizations = [];
      this.threatFeeds = [];
      return { error: created.error ?? 'Failed to create initial Super Admin account.' };
    }

    this.setupCompleted = true;
    this.appendAuditLog({
      orgId: org.id,
      actorEmail: created.user.email,
      actorRole: 'super_admin',
      action: 'INITIAL_SETUP_COMPLETED',
      target: org.name,
      detail: `Clean zero-data tenant bootstrapped (${org.subnet}) with first Super Admin ${created.user.username}.`,
      ip: input.ip ?? '127.0.0.1',
      signaturePrefix: crypto.randomBytes(6).toString('hex'),
    });
    this.schedulePersist();

    const stored = this.users.find((u) => u.id === created.user!.id)!;
    return { org, user: this.toAuthUser(stored, 'credentials') };
  }

  public addOrganization(input: {
    name: string;
    segment: 'enterprise' | 'smb' | 'home';
    subnet: string;
    whiteLabelName?: string;
  }): Organization {
    const slug = input.name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'tenant';
    const id = `org-${slug}-${crypto.randomBytes(2).toString('hex')}`;
    const org: Organization = {
      id,
      name: input.name.trim(),
      segment: input.segment,
      subnet: input.subnet.trim(),
      securityScore: 100,
      policy: {
        usbDefaultPolicy: 'block_all',
        alertSoundEnabled: true,
        autoIsolateCritical: true,
        whiteLabelName: input.whiteLabelName?.trim() || `${input.name.trim()} SOC`,
        accentColor: 'emerald',
        heartbeatBatchSeconds: 20,
      },
      createdAt: new Date().toISOString(),
    };
    this.organizations.push(org);
    this.createDefaultThreatFeeds(org.id);
    this.schedulePersist();
    return org;
  }

  private seedInitialState(): void {
    this.organizations = [
      {
        id: 'org-dhaka-fintech',
        name: 'Dhaka FinTech Ltd.',
        segment: 'enterprise',
        subnet: '10.42.10.0/24',
        securityScore: 84,
        policy: {
          usbDefaultPolicy: 'block_all',
          alertSoundEnabled: true,
          autoIsolateCritical: true,
          whiteLabelName: 'OctaGuard SOC',
          accentColor: 'emerald',
          heartbeatBatchSeconds: 20,
        },
        createdAt: isoAgo(60 * 24 * 90),
      },
      {
        id: 'org-apex-garments',
        name: 'Apex Garments Buying House',
        segment: 'smb',
        subnet: '192.168.40.0/24',
        securityScore: 76,
        policy: {
          usbDefaultPolicy: 'block_all',
          alertSoundEnabled: true,
          autoIsolateCritical: false,
          whiteLabelName: 'Apex Shield',
          accentColor: 'cyan',
          heartbeatBatchSeconds: 20,
        },
        createdAt: isoAgo(60 * 24 * 45),
      },
      {
        id: 'org-personal-home',
        name: 'Personal Home Network',
        segment: 'home',
        subnet: '192.168.1.0/24',
        securityScore: 93,
        policy: {
          usbDefaultPolicy: 'block_all',
          alertSoundEnabled: true,
          autoIsolateCritical: false,
          whiteLabelName: 'Home OctaGuard',
          accentColor: 'emerald',
          heartbeatBatchSeconds: 30,
        },
        createdAt: isoAgo(60 * 24 * 120),
      },
    ];

    this.users = [
      {
        id: 'usr-super-admin',
        username: 'admin',
        email: 'admin@octesy.com',
        name: 'Octesy SOC Lead',
        role: 'super_admin',
        orgId: null,
        orgName: 'All Organizations',
        passwordHash: hashPassword('OctaGuard@2026'),
        allowedMenus: [...DEFAULT_ROLE_MENUS.super_admin],
        active: true,
        twoFactorEnabled: false,
        recoveryCodeHashes: [],
        createdAt: isoAgo(60 * 24 * 120),
      },
      {
        id: 'usr-it-dhaka',
        username: 'it.dhaka',
        email: 'it@dhakafintech.com',
        name: 'Rafiqul Islam',
        role: 'tenant_admin',
        orgId: 'org-dhaka-fintech',
        orgName: 'Dhaka FinTech Ltd.',
        passwordHash: hashPassword('ClientPass@123'),
        allowedMenus: [...DEFAULT_ROLE_MENUS.tenant_admin],
        active: true,
        twoFactorEnabled: false,
        recoveryCodeHashes: [],
        createdAt: isoAgo(60 * 24 * 90),
      },
      {
        id: 'usr-soc-analyst',
        username: 'soc.analyst',
        email: 'analyst@octesy.com',
        name: 'Nadia Karim',
        role: 'soc_analyst',
        orgId: 'org-dhaka-fintech',
        orgName: 'Dhaka FinTech Ltd.',
        passwordHash: hashPassword('Analyst@2026'),
        allowedMenus: [...DEFAULT_ROLE_MENUS.soc_analyst],
        active: true,
        twoFactorEnabled: false,
        recoveryCodeHashes: [],
        createdAt: isoAgo(60 * 24 * 60),
      },
      {
        id: 'usr-auditor-dhaka',
        username: 'auditor.dhaka',
        email: 'auditor@dhakafintech.com',
        name: 'Sajid Hossain',
        role: 'auditor',
        orgId: 'org-dhaka-fintech',
        orgName: 'Dhaka FinTech Ltd.',
        passwordHash: hashPassword('Auditor@2026'),
        allowedMenus: [...DEFAULT_ROLE_MENUS.auditor],
        active: true,
        twoFactorEnabled: false,
        recoveryCodeHashes: [],
        createdAt: isoAgo(60 * 24 * 45),
      },
      {
        id: 'usr-home-pro',
        username: 'home.pro',
        email: 'home@octaguard.io',
        name: 'Tanvir Rahman',
        role: 'home_user',
        orgId: 'org-personal-home',
        orgName: 'Personal Home Network',
        passwordHash: hashPassword('HomeSafe@123'),
        allowedMenus: [...DEFAULT_ROLE_MENUS.home_user],
        active: true,
        twoFactorEnabled: false,
        recoveryCodeHashes: [],
        createdAt: isoAgo(60 * 24 * 110),
      },
    ];

    this.reportSchedules = [
      {
        id: 'sch-exec-weekly',
        orgId: 'org-dhaka-fintech',
        name: 'Weekly Executive Posture Digest',
        reportType: 'executive',
        format: 'pdf',
        frequency: 'weekly',
        dayOfSchedule: 'Monday',
        timeUtc: '08:00',
        recipients: ['ciso@dhakafintech.com', 'soc@octesy.com'],
        enabled: true,
        lastRunAt: isoAgo(60 * 24 * 3),
        lastStatus: 'delivered',
        createdBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 24 * 30),
      },
      {
        id: 'sch-audit-monthly',
        orgId: 'org-dhaka-fintech',
        name: 'Monthly Compliance Audit Workbook',
        reportType: 'audit',
        format: 'xlsx',
        frequency: 'monthly',
        dayOfSchedule: '1st',
        timeUtc: '06:00',
        recipients: ['auditor@dhakafintech.com'],
        enabled: true,
        lastRunAt: isoAgo(60 * 24 * 12),
        lastStatus: 'delivered',
        createdBy: 'it@dhakafintech.com',
        createdAt: isoAgo(60 * 24 * 60),
      },
    ];

    this.webhooks = [
      {
        id: 'wh-slack-soc',
        orgId: 'org-dhaka-fintech',
        name: 'SOC War Room (Slack)',
        provider: 'slack',
        url: 'https://hooks.slack.com/services/T00000000/B00000000/octaguard-demo',
        urlMasked: 'https://hooks.slack.com/services/••••demo',
        minSeverity: 'critical',
        events: ['usb:quarantine', 'host:isolated', 'rogue:detected', 'cve:critical'],
        enabled: true,
        lastTriggeredAt: isoAgo(42),
        lastStatusCode: 200,
        lastStatusOk: true,
        createdBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 24 * 25),
      },
      {
        id: 'wh-pd-oncall',
        orgId: 'org-dhaka-fintech',
        name: 'On-Call Escalation (PagerDuty)',
        provider: 'pagerduty',
        url: 'https://events.pagerduty.com/v2/enqueue',
        urlMasked: 'https://events.pagerduty.com/v2/••••eue',
        minSeverity: 'critical',
        events: ['rogue:detected', 'cve:critical', 'host:isolated'],
        enabled: true,
        createdBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 24 * 18),
      },
    ];

    this.siemTargets = [
      {
        id: 'siem-splunk-hec',
        orgId: 'org-dhaka-fintech',
        name: 'Corporate Splunk HEC',
        protocol: 'https_hec',
        host: 'siem.dhakafintech.internal',
        port: 8088,
        format: 'cef',
        enabled: true,
        lastExportAt: isoAgo(12),
        exportedCount: 14820,
        createdAt: isoAgo(60 * 24 * 40),
      },
      {
        id: 'siem-wazuh-syslog',
        orgId: 'org-dhaka-fintech',
        name: 'SOC Syslog Archive (TLS)',
        protocol: 'syslog_tls',
        host: 'logs.octesy.security',
        port: 6514,
        format: 'rfc5424',
        enabled: true,
        lastExportAt: isoAgo(4),
        exportedCount: 41290,
        createdAt: isoAgo(60 * 24 * 22),
      },
    ];

    this.stixFeeds = [
      {
        id: 'stix-cisa-kev',
        orgId: 'org-dhaka-fintech',
        name: 'CISA Known Exploited IOC Feed',
        collectionUrl: 'https://cti-taxii.mitre.org/stix/collections/95ecc380-afe9-11e4-9b6c-751b66dd541f',
        pollIntervalMin: 60,
        enabled: true,
        indicatorCount: 148,
        lastSyncedAt: isoAgo(35),
        lastSyncStatus: 'ok (148 indicators active)',
        createdAt: isoAgo(60 * 24 * 50),
      },
      {
        id: 'stix-abuse-ch',
        orgId: 'org-dhaka-fintech',
        name: 'URLhaus / ThreatFox TAXII 2.1',
        collectionUrl: 'https://threatfox-api.abuse.ch/api/v1/',
        pollIntervalMin: 30,
        enabled: true,
        indicatorCount: 92,
        lastSyncedAt: isoAgo(18),
        lastSyncStatus: 'ok (92 indicators active)',
        createdAt: isoAgo(60 * 24 * 20),
      },
    ];

    this.iocs = [
      {
        id: 'ioc-seed-1',
        orgId: 'org-dhaka-fintech',
        type: 'sha256',
        value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        family: 'AsyncRAT Dropper',
        source: 'CISA Known Exploited IOC Feed',
        severity: 'critical',
        status: 'quarantined',
        createdAt: isoAgo(60 * 4),
      },
      {
        id: 'ioc-seed-2',
        orgId: 'org-dhaka-fintech',
        type: 'ipv4',
        value: '185.220.101.48',
        family: 'Brute Force Botnet C2',
        source: 'URLhaus / ThreatFox TAXII 2.1',
        severity: 'high',
        status: 'blocked',
        createdAt: isoAgo(60 * 8),
      },
      {
        id: 'ioc-seed-3',
        orgId: 'org-dhaka-fintech',
        type: 'domain',
        value: 'paypa1-secure-verify.xyz',
        family: 'Credential Phishing Lure',
        source: 'Manual SOC Block',
        severity: 'high',
        status: 'blocked',
        createdAt: isoAgo(60 * 14),
      },
    ];

    this.endpoints = [
      {
        id: 'ep-fin-04',
        orgId: 'org-dhaka-fintech',
        hostname: 'FIN-LAPTOP-04',
        os: 'windows',
        osVersion: 'Windows 11 Pro 24H2',
        ip: '10.42.10.24',
        mac: 'A4:5E:60:C1:44:08',
        status: 'online',
        cpu: 34,
        ram: 62,
        disk: 48,
        patchStatus: 'up_to_date',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'BitLocker',
        antivirusStatus: 'active',
        loggedInUser: 'farhana.k@dhakafintech',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(1),
        persistedAt: isoAgo(1),
        processes: [
          { pid: 4120, name: 'chrome.exe', user: 'farhana.k', cpu: 12.4, memoryMb: 840 },
          { pid: 1844, name: 'octaguard-worker.exe', user: 'OG_WORKER', cpu: 0.8, memoryMb: 42 },
          { pid: 902, name: 'octaguard-parent.exe', user: 'SYSTEM', cpu: 0.2, memoryMb: 18 },
          { pid: 6320, name: 'teams.exe', user: 'farhana.k', cpu: 5.1, memoryMb: 492 },
          { pid: 7742, name: 'ps_dropper.tmp.exe', user: 'farhana.k', cpu: 14.8, memoryMb: 168, suspicious: true },
        ],
        pendingPowerAction: null,
      },
      {
        id: 'ep-srv-02',
        orgId: 'org-dhaka-fintech',
        hostname: 'SRV-LINUX-02',
        os: 'linux',
        osVersion: 'Ubuntu 24.04.1 LTS',
        ip: '10.42.10.12',
        mac: '00:1A:2B:9F:33:12',
        status: 'online',
        cpu: 41,
        ram: 58,
        disk: 64,
        patchStatus: 'critical_missing',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'LUKS',
        antivirusStatus: 'active',
        loggedInUser: 'svc_ledger',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(1),
        persistedAt: isoAgo(1),
        processes: [
          { pid: 1204, name: 'nginx', user: 'www-data', cpu: 6.2, memoryMb: 128 },
          { pid: 1490, name: 'node', user: 'svc_ledger', cpu: 22.1, memoryMb: 612 },
          { pid: 604, name: 'octaguard-parent', user: 'root', cpu: 0.1, memoryMb: 14 },
          { pid: 612, name: 'octaguard-worker', user: 'octaguard', cpu: 0.6, memoryMb: 36 },
          { pid: 2219, name: 'sshd', user: 'root', cpu: 0.3, memoryMb: 22 },
        ],
        pendingPowerAction: null,
      },
      {
        id: 'ep-exec-mac',
        orgId: 'org-dhaka-fintech',
        hostname: 'EXEC-MBP-01',
        os: 'darwin',
        osVersion: 'macOS Sequoia 15.2',
        ip: '10.42.10.31',
        mac: 'BC:D0:74:12:88:1A',
        status: 'online',
        cpu: 18,
        ram: 49,
        disk: 37,
        patchStatus: 'up_to_date',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'FileVault',
        antivirusStatus: 'active',
        loggedInUser: 'ciso@dhakafintech',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(2),
        persistedAt: isoAgo(2),
        processes: [
          { pid: 814, name: 'WindowServer', user: '_windowserver', cpu: 9.0, memoryMb: 512 },
          { pid: 2331, name: 'Safari', user: 'ciso', cpu: 4.5, memoryMb: 640 },
          { pid: 410, name: 'octaguard-parent', user: 'root', cpu: 0.1, memoryMb: 16 },
          { pid: 418, name: 'octaguard-worker', user: '_octaguard', cpu: 0.4, memoryMb: 31 },
        ],
        pendingPowerAction: null,
      },
      {
        id: 'ep-win-srv',
        orgId: 'org-dhaka-fintech',
        hostname: 'DC-WIN-01',
        os: 'windows',
        osVersion: 'Windows Server 2022',
        ip: '10.42.10.5',
        mac: '00:50:56:AA:10:05',
        status: 'offline',
        cpu: 0,
        ram: 0,
        disk: 71,
        patchStatus: 'updates_pending',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'BitLocker',
        antivirusStatus: 'outdated',
        loggedInUser: 'administrator',
        agentVersion: '2.4.0-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(47),
        persistedAt: isoAgo(47),
        processes: [],
        pendingPowerAction: null,
      },
      {
        id: 'ep-apex-01',
        orgId: 'org-apex-garments',
        hostname: 'MERCH-PC-11',
        os: 'windows',
        osVersion: 'Windows 11 Pro 23H2',
        ip: '192.168.40.18',
        mac: 'D8:BB:C1:42:11:90',
        status: 'online',
        cpu: 28,
        ram: 54,
        disk: 52,
        patchStatus: 'updates_pending',
        firewallEnabled: true,
        diskEncrypted: false,
        encryptionType: 'None',
        antivirusStatus: 'active',
        loggedInUser: 'nusrat.j@apex',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(1),
        persistedAt: isoAgo(1),
        processes: [
          { pid: 3112, name: 'EXCEL.EXE', user: 'nusrat.j', cpu: 6.4, memoryMb: 420 },
          { pid: 4820, name: 'outlook.exe', user: 'nusrat.j', cpu: 3.1, memoryMb: 380 },
          { pid: 1020, name: 'octaguard-worker.exe', user: 'OG_WORKER', cpu: 0.7, memoryMb: 38 },
        ],
        pendingPowerAction: null,
      },
      {
        id: 'ep-apex-02',
        orgId: 'org-apex-garments',
        hostname: 'DESIGN-MAC-02',
        os: 'darwin',
        osVersion: 'macOS Sonoma 14.7',
        ip: '192.168.40.29',
        mac: 'F0:18:98:2C:71:44',
        status: 'online',
        cpu: 52,
        ram: 71,
        disk: 66,
        patchStatus: 'up_to_date',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'FileVault',
        antivirusStatus: 'active',
        loggedInUser: 'sadman.s@apex',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(1),
        persistedAt: isoAgo(1),
        processes: [
          { pid: 1821, name: 'Illustrator', user: 'sadman.s', cpu: 36.2, memoryMb: 2140 },
          { pid: 551, name: 'octaguard-worker', user: '_octaguard', cpu: 0.5, memoryMb: 34 },
        ],
        pendingPowerAction: null,
      },
      {
        id: 'ep-home-01',
        orgId: 'org-personal-home',
        hostname: 'TANVIR-MBP-M3',
        os: 'darwin',
        osVersion: 'macOS Sequoia 15.2',
        ip: '192.168.1.14',
        mac: 'A8:20:66:45:9D:12',
        status: 'online',
        cpu: 15,
        ram: 44,
        disk: 39,
        patchStatus: 'up_to_date',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'FileVault',
        antivirusStatus: 'active',
        loggedInUser: 'tanvir',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(1),
        persistedAt: isoAgo(1),
        processes: [
          { pid: 901, name: 'Arc', user: 'tanvir', cpu: 8.2, memoryMb: 920 },
          { pid: 342, name: 'octaguard-worker', user: '_octaguard', cpu: 0.3, memoryMb: 29 },
        ],
        pendingPowerAction: null,
      },
      {
        id: 'ep-home-02',
        orgId: 'org-personal-home',
        hostname: 'HOME-LAB-UBUNTU',
        os: 'linux',
        osVersion: 'Ubuntu 24.04 LTS',
        ip: '192.168.1.40',
        mac: 'DC:A6:32:7E:41:09',
        status: 'online',
        cpu: 21,
        ram: 38,
        disk: 27,
        patchStatus: 'up_to_date',
        firewallEnabled: true,
        diskEncrypted: true,
        encryptionType: 'LUKS',
        antivirusStatus: 'active',
        loggedInUser: 'tanvir',
        agentVersion: '2.4.1-split',
        privilegeSplitActive: true,
        lastHeartbeatAt: isoAgo(1),
        persistedAt: isoAgo(1),
        processes: [
          { pid: 720, name: 'dockerd', user: 'root', cpu: 7.5, memoryMb: 410 },
          { pid: 418, name: 'octaguard-worker', user: 'octaguard', cpu: 0.4, memoryMb: 26 },
        ],
        pendingPowerAction: null,
      },
    ];

    this.networkDevices = [
      {
        id: 'nd-fin-fw',
        orgId: 'org-dhaka-fintech',
        ip: '10.42.10.1',
        mac: '00:09:0F:09:00:1A',
        hostname: 'FORTIGATE-100F',
        vendor: 'Fortinet Inc.',
        category: 'firewall',
        openPorts: [443, 22],
        riskLevel: 'safe',
        trusted: true,
        rogue: false,
        osGuess: 'FortiOS 7.4',
        lastSeenAt: isoAgo(2),
      },
      {
        id: 'nd-fin-srv',
        orgId: 'org-dhaka-fintech',
        ip: '10.42.10.12',
        mac: '00:1A:2B:9F:33:12',
        hostname: 'SRV-LINUX-02',
        vendor: 'Dell Technologies',
        category: 'server',
        openPorts: [22, 80, 443, 5432],
        riskLevel: 'high',
        trusted: true,
        rogue: false,
        osGuess: 'Linux 6.8',
        lastSeenAt: isoAgo(1),
      },
      {
        id: 'nd-fin-cam',
        orgId: 'org-dhaka-fintech',
        ip: '10.42.10.88',
        mac: '4C:BD:8F:21:44:72',
        hostname: 'LOBBY-CCTV-03',
        vendor: 'Hikvision Digital',
        category: 'camera',
        openPorts: [80, 554, 8000],
        riskLevel: 'medium',
        trusted: true,
        rogue: false,
        osGuess: 'Embedded Linux',
        lastSeenAt: isoAgo(3),
      },
      {
        id: 'nd-fin-rogue',
        orgId: 'org-dhaka-fintech',
        ip: '10.42.10.194',
        mac: '02:7F:4E:99:B1:0C',
        hostname: 'UNKNOWN-DEV-194',
        vendor: 'Randomized MAC (Unregistered)',
        category: 'rogue',
        openPorts: [22, 445, 3389, 8080],
        riskLevel: 'critical',
        trusted: false,
        rogue: true,
        osGuess: 'Windows / Unknown',
        lastSeenAt: isoAgo(1),
      },
      {
        id: 'nd-apex-rtr',
        orgId: 'org-apex-garments',
        ip: '192.168.40.1',
        mac: 'CC:2D:E0:14:22:01',
        hostname: 'MIKROTIK-CORE',
        vendor: 'MikroTik',
        category: 'router',
        openPorts: [80, 443, 8291],
        riskLevel: 'medium',
        trusted: true,
        rogue: false,
        osGuess: 'RouterOS 7.15',
        lastSeenAt: isoAgo(4),
      },
      {
        id: 'nd-apex-prn',
        orgId: 'org-apex-garments',
        ip: '192.168.40.62',
        mac: '3C:D9:2B:88:1F:40',
        hostname: 'HP-LASERJET-FL2',
        vendor: 'HP Inc.',
        category: 'printer',
        openPorts: [80, 9100],
        riskLevel: 'low',
        trusted: true,
        rogue: false,
        osGuess: 'JetDirect Firmware',
        lastSeenAt: isoAgo(5),
      },
      {
        id: 'nd-home-rtr',
        orgId: 'org-personal-home',
        ip: '192.168.1.1',
        mac: '74:DA:88:11:02:FF',
        hostname: 'ASUS-AX86U-MESH',
        vendor: 'ASUSTek Computer',
        category: 'router',
        openPorts: [443],
        riskLevel: 'safe',
        trusted: true,
        rogue: false,
        osGuess: 'AsusWrt Linux',
        lastSeenAt: isoAgo(1),
      },
    ];

    this.vulnerabilities = [
      {
        id: 'vuln-01',
        orgId: 'org-dhaka-fintech',
        endpointId: 'ep-srv-02',
        endpointHostname: 'SRV-LINUX-02',
        cveId: 'CVE-2024-5535',
        title: 'Outdated OpenSSL 3.0.12 buffer overread exposure',
        severity: 'critical',
        component: 'openssl / libssl3',
        exposedPort: 443,
        remediationTip: 'Upgrade OpenSSL to 3.0.15+ and restart TLS-terminating services.',
        remediationCmd: 'sudo apt update && sudo apt install --only-upgrade openssl libssl3 && sudo systemctl reload nginx',
        resolved: false,
        detectedAt: isoAgo(18),
      },
      {
        id: 'vuln-02',
        orgId: 'org-dhaka-fintech',
        endpointId: 'ep-fin-04',
        endpointHostname: 'FIN-LAPTOP-04',
        cveId: 'CFG-SMB-001',
        title: 'SMBv1 legacy protocol enabled on local adapter',
        severity: 'high',
        component: 'Windows SMB1Protocol',
        exposedPort: 445,
        remediationTip: 'Disable SMBv1 to block lateral ransomware propagation across LAN.',
        remediationCmd: 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart',
        resolved: false,
        detectedAt: isoAgo(42),
      },
      {
        id: 'vuln-03',
        orgId: 'org-dhaka-fintech',
        endpointId: 'ep-win-srv',
        endpointHostname: 'DC-WIN-01',
        cveId: 'CFG-RDP-3389',
        title: 'RDP exposed without Network Level Authentication',
        severity: 'high',
        component: 'TermService / Port 3389',
        exposedPort: 3389,
        remediationTip: 'Enforce NLA and restrict RDP access strictly to VPN management subnet.',
        remediationCmd: 'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "UserAuthentication" -Value 1',
        resolved: false,
        detectedAt: isoAgo(95),
      },
      {
        id: 'vuln-04',
        orgId: 'org-apex-garments',
        endpointId: 'ep-apex-01',
        endpointHostname: 'MERCH-PC-11',
        cveId: 'CFG-ENC-004',
        title: 'Full-disk encryption (BitLocker) is disabled',
        severity: 'medium',
        component: 'OS Storage Volume C:',
        remediationTip: 'Enable BitLocker TPM-backed encryption and escrow recovery key securely.',
        remediationCmd: 'Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -UsedSpaceOnly',
        resolved: false,
        detectedAt: isoAgo(120),
      },
      {
        id: 'vuln-05',
        orgId: 'org-personal-home',
        endpointId: 'ep-home-02',
        endpointHostname: 'HOME-LAB-UBUNTU',
        cveId: 'CFG-SSH-019',
        title: 'SSH password authentication permitted on LAN',
        severity: 'low',
        component: 'openssh-server',
        exposedPort: 22,
        remediationTip: 'Switch sshd_config to key-only auth (PasswordAuthentication no).',
        remediationCmd: 'sudo sed -i "s/^#*PasswordAuthentication.*/PasswordAuthentication no/" /etc/ssh/sshd_config && sudo systemctl reload ssh',
        resolved: false,
        detectedAt: isoAgo(240),
      },
    ];

    this.usbEvents = [
      {
        id: 'usb-pending-01',
        orgId: 'org-dhaka-fintech',
        endpointId: 'ep-fin-04',
        endpointHostname: 'FIN-LAPTOP-04',
        user: 'farhana.k@dhakafintech',
        deviceName: 'SanDisk Ultra USB 3.0 (32GB)',
        vendorId: '0781',
        productId: '5581',
        serialNumber: '4C530001180521104832',
        deviceClass: 'Mass Storage',
        status: 'pending',
        timestamp: isoAgo(1),
      },
      {
        id: 'usb-pending-02',
        orgId: 'org-apex-garments',
        endpointId: 'ep-apex-01',
        endpointHostname: 'MERCH-PC-11',
        user: 'nusrat.j@apex',
        deviceName: 'Kingston DataTraveler Exodia (64GB)',
        vendorId: '0951',
        productId: '1666',
        serialNumber: 'E0D55EA57482E4C01944',
        deviceClass: 'Mass Storage',
        status: 'pending',
        timestamp: isoAgo(3),
      },
      {
        id: 'usb-hist-01',
        orgId: 'org-dhaka-fintech',
        endpointId: 'ep-exec-mac',
        endpointHostname: 'EXEC-MBP-01',
        user: 'ciso@dhakafintech',
        deviceName: 'YubiKey 5C NFC Security Key',
        vendorId: '1050',
        productId: '0407',
        serialNumber: 'YK5C-22940118',
        deviceClass: 'FIDO / Smartcard',
        status: 'approved_rw',
        signatureNonce: 'a19c4b0e8211',
        timestamp: isoAgo(180),
        decidedBy: 'admin@octesy.com',
        decidedAt: isoAgo(179),
      },
      {
        id: 'usb-hist-02',
        orgId: 'org-personal-home',
        endpointId: 'ep-home-01',
        endpointHostname: 'TANVIR-MBP-M3',
        user: 'tanvir',
        deviceName: 'Samsung T7 Shield SSD (1TB)',
        vendorId: '04E8',
        productId: '61F5',
        serialNumber: 'S6S1NS0T811402K',
        deviceClass: 'External SSD',
        status: 'approved_ro',
        signatureNonce: '7f11dc4099ab',
        timestamp: isoAgo(320),
        decidedBy: 'home@octaguard.io',
        decidedAt: isoAgo(319),
      },
    ];

    this.usbSerialRules = [
      {
        id: 'usbr-01',
        orgId: 'org-dhaka-fintech',
        serialNumber: 'YK5C-22940118',
        deviceName: 'YubiKey 5C NFC Security Key',
        action: 'allow',
        createdBy: 'admin@octesy.com',
        createdAt: isoAgo(179),
      },
      {
        id: 'usbr-02',
        orgId: 'org-dhaka-fintech',
        serialNumber: 'BADUSB-UNKNOWN-9981',
        deviceName: 'Unverified HID Injector',
        action: 'blacklist',
        createdBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 24 * 6),
      },
    ];

    this.webRules = [
      {
        id: 'wr-01',
        orgId: 'org-dhaka-fintech',
        domain: 'malicious-login-portal.xyz',
        category: 'phishing',
        enabled: true,
        hitCount: 42,
        addedBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 14),
        note: 'Credential phishing lure reported by SOC triage',
      },
      {
        id: 'wr-02',
        orgId: 'org-dhaka-fintech',
        domain: 'mega.nz',
        category: 'file_sharing',
        enabled: true,
        hitCount: 19,
        addedBy: 'it@dhakafintech.com',
        createdAt: isoAgo(60 * 24 * 5),
        note: 'DLP policy — prevent unauthorized uploads',
      },
      {
        id: 'wr-03',
        orgId: 'org-dhaka-fintech',
        domain: 'coinhive-cdn.top',
        category: 'crypto_mining',
        enabled: true,
        hitCount: 11,
        addedBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 24 * 12),
      },
      {
        id: 'wr-04',
        orgId: 'org-apex-garments',
        domain: 'facebook.com',
        category: 'social_media',
        enabled: true,
        hitCount: 184,
        addedBy: 'admin@octesy.com',
        createdAt: isoAgo(60 * 24 * 10),
        note: 'Work-hours focus policy',
      },
      {
        id: 'wr-05',
        orgId: 'org-personal-home',
        domain: 'free-crypto-bonus.click',
        category: 'phishing',
        enabled: true,
        hitCount: 7,
        addedBy: 'home@octaguard.io',
        createdAt: isoAgo(60 * 24 * 3),
      },
    ];

    this.threatFeeds = this.organizations.flatMap((org) => [
      {
        id: `tf-${org.id}-phishing`,
        orgId: org.id,
        key: 'phishing' as const,
        label: 'Phishing & Malware',
        description: 'Zero-day credential lures, ransomware C2 nodes, and dropper domains.',
        domainCount: 48210,
        enabled: true,
        blockedHits: org.id === 'org-dhaka-fintech' ? 68 : org.id === 'org-apex-garments' ? 31 : 14,
      },
      {
        id: `tf-${org.id}-mining`,
        orgId: org.id,
        key: 'crypto_mining' as const,
        label: 'Crypto-Mining',
        description: 'Browser cryptojacking scripts and Stratum mining pool relays.',
        domainCount: 6420,
        enabled: true,
        blockedHits: org.id === 'org-dhaka-fintech' ? 12 : 4,
      },
      {
        id: `tf-${org.id}-social`,
        orgId: org.id,
        key: 'social_media' as const,
        label: 'Social Media',
        description: 'Major social networking and short-form video platforms.',
        domainCount: 312,
        enabled: org.id === 'org-apex-garments',
        blockedHits: org.id === 'org-apex-garments' ? 215 : 0,
      },
      {
        id: `tf-${org.id}-adult`,
        orgId: org.id,
        key: 'adult_gambling' as const,
        label: 'Adult / Gambling',
        description: 'Explicit content hosts and unlicensed betting portals.',
        domainCount: 19450,
        enabled: org.id !== 'org-apex-garments',
        blockedHits: org.id === 'org-personal-home' ? 9 : 2,
      },
      {
        id: `tf-${org.id}-files`,
        orgId: org.id,
        key: 'file_sharing' as const,
        label: 'File Sharing / Torrents',
        description: 'Anonymous dropboxes, torrent trackers, and P2P relays.',
        domainCount: 4180,
        enabled: org.id === 'org-dhaka-fintech',
        blockedHits: org.id === 'org-dhaka-fintech' ? 27 : 0,
      },
    ]);

    this.telemetryEvents = [
      {
        id: 'tel-01',
        orgId: 'org-dhaka-fintech',
        tag: 'USB INSERTED',
        severity: 'high',
        message: 'SanDisk Ultra USB 3.0 (32GB) held in Zero-Trust quarantine on FIN-LAPTOP-04',
        endpointHostname: 'FIN-LAPTOP-04',
        timestamp: isoAgo(1),
      },
      {
        id: 'tel-02',
        orgId: 'org-dhaka-fintech',
        tag: 'ROGUE DEVICE',
        severity: 'critical',
        message: 'Unregistered randomized MAC 02:7F:4E:99:B1:0C detected with ports 445/3389 open',
        timestamp: isoAgo(2),
      },
      {
        id: 'tel-03',
        orgId: 'org-dhaka-fintech',
        tag: 'WEB BLOCKED',
        severity: 'medium',
        message: 'Blocked request to malicious-login-portal.xyz via hosts + WFP rule sync',
        endpointHostname: 'FIN-LAPTOP-04',
        timestamp: isoAgo(6),
      },
      {
        id: 'tel-04',
        orgId: 'org-dhaka-fintech',
        tag: 'CVE ALERT',
        severity: 'critical',
        message: 'CVE-2024-5535 (OpenSSL 3.0.12) flagged on SRV-LINUX-02',
        endpointHostname: 'SRV-LINUX-02',
        timestamp: isoAgo(18),
      },
      {
        id: 'tel-05',
        orgId: 'org-apex-garments',
        tag: 'USB INSERTED',
        severity: 'high',
        message: 'Kingston DataTraveler Exodia (64GB) pending admin decision on MERCH-PC-11',
        endpointHostname: 'MERCH-PC-11',
        timestamp: isoAgo(3),
      },
      {
        id: 'tel-06',
        orgId: 'org-personal-home',
        tag: 'WEB BLOCKED',
        severity: 'medium',
        message: 'Blocked free-crypto-bonus.click on TANVIR-MBP-M3',
        endpointHostname: 'TANVIR-MBP-M3',
        timestamp: isoAgo(14),
      },
    ];

    this.adminMessages = [
      {
        id: 'msg-01',
        orgId: 'org-dhaka-fintech',
        targetScope: 'endpoint',
        targetEndpointId: 'ep-fin-04',
        targetHostname: 'FIN-LAPTOP-04',
        targetUser: 'farhana.k@dhakafintech',
        title: 'Unusual Process Detected',
        message: 'OctaGuard SOC flagged ps_dropper.tmp.exe on your workstation. Please pause external transfers while our analyst reviews.',
        severity: 'critical',
        sentBy: 'admin@octesy.com',
        sentAt: isoAgo(8),
        deliveryStatus: 'delivered',
      },
      {
        id: 'msg-02',
        orgId: 'org-dhaka-fintech',
        targetScope: 'all_org',
        title: 'USB Zero-Trust Reminder',
        message: 'All personal flash drives remain quarantined until approved by IT Security via OctaGuard Console.',
        severity: 'info',
        sentBy: 'it@dhakafintech.com',
        sentAt: isoAgo(195),
        deliveryStatus: 'acknowledged',
      },
    ];

    // Seed initial hash-chained immutable audit records
    this.appendAuditLog({
      orgId: 'org-dhaka-fintech',
      actorEmail: 'admin@octesy.com',
      actorRole: 'super_admin',
      action: 'POLICY_INITIALIZED',
      target: 'Dhaka FinTech Ltd.',
      detail: 'Enforced Zero-Trust USB default policy (block_all) and privilege-split agents.',
      ip: '10.42.10.2',
      signaturePrefix: 'init-genesis-01',
    });
    this.appendAuditLog({
      orgId: 'org-dhaka-fintech',
      actorEmail: 'admin@octesy.com',
      actorRole: 'super_admin',
      action: 'USB_APPROVED_RW',
      target: 'EXEC-MBP-01 / YK5C-22940118',
      detail: 'Approved YubiKey 5C NFC security key for read/write access and added to serial allowlist.',
      ip: '10.42.10.2',
      signaturePrefix: 'a19c4b0e8211',
    });
    this.appendAuditLog({
      orgId: 'org-dhaka-fintech',
      actorEmail: 'it@dhakafintech.com',
      actorRole: 'tenant_admin',
      action: 'WEB_DOMAIN_BLOCKED',
      target: 'mega.nz',
      detail: 'Added mega.nz to DLP blocklist and synced hosts/firewall rules to 4 endpoints.',
      ip: '10.42.10.14',
      signaturePrefix: 'c91f2a33e401',
    });
    this.appendAuditLog({
      orgId: 'org-personal-home',
      actorEmail: 'home@octaguard.io',
      actorRole: 'home_user',
      action: 'USB_APPROVED_RO',
      target: 'TANVIR-MBP-M3 / S6S1NS0T811402K',
      detail: 'Mounted Samsung T7 Shield SSD in read-only safe mode.',
      ip: '192.168.1.14',
      signaturePrefix: '7f11dc4099ab',
    });
  }

  private toManagedUser(record: StoredUser): ManagedUser {
    return {
      id: record.id,
      username: record.username,
      email: record.email,
      name: record.name,
      role: record.role,
      orgId: record.orgId,
      orgName: record.orgName,
      twoFactorEnabled: record.twoFactorEnabled,
      active: record.active,
      status: record.active ? 'active' : 'inactive',
      allowedMenus: record.role === 'super_admin'
        ? [...DEFAULT_ROLE_MENUS.super_admin]
        : sanitizeMenuList(record.allowedMenus, record.role),
      createdAt: record.createdAt,
      lastLoginAt: record.lastLoginAt,
    };
  }

  public toAuthUser(record: StoredUser, provider: 'credentials' | 'google' = 'credentials'): AuthUser {
    return {
      id: record.id,
      username: record.username,
      email: record.email,
      name: record.name,
      role: record.role,
      orgId: record.orgId,
      orgName: record.orgName,
      twoFactorEnabled: record.twoFactorEnabled,
      authProvider: provider,
      active: record.active,
      allowedMenus: record.role === 'super_admin'
        ? [...DEFAULT_ROLE_MENUS.super_admin]
        : sanitizeMenuList(record.allowedMenus, record.role),
    };
  }

  public authenticateUserDetailed(
    identifier: string,
    password: string,
  ): { user?: AuthUser; inactive?: boolean; error?: string } {
    const normalized = identifier.trim().toLowerCase();
    const record = this.users.find(
      (u) => u.email.toLowerCase() === normalized || u.username.toLowerCase() === normalized,
    );
    if (!record) return { error: 'Invalid credentials. Verify username/email and password.' };
    if (!verifyPassword(password, record.passwordHash)) {
      return { error: 'Invalid credentials. Verify username/email and password.' };
    }
    if (!record.active) {
      return { inactive: true, error: 'Your account is inactive. Contact an administrator to reactivate access.' };
    }
    record.lastLoginAt = new Date().toISOString();
    return { user: this.toAuthUser(record, 'credentials') };
  }

  public authenticateUser(identifier: string, password: string): AuthUser | null {
    return this.authenticateUserDetailed(identifier, password).user ?? null;
  }

  public createUser(input: {
    id?: string;
    username: string;
    email: string;
    name: string;
    password: string;
    role: Role;
    orgId: string | null;
    orgName: string;
    allowedMenus?: string[];
    active?: boolean;
  }): { user?: ManagedUser; error?: string } {
    const normEmail = input.email.trim().toLowerCase();
    const normUser = input.username.trim().toLowerCase();
    const requestedId = input.id?.trim() || `usr_${crypto.randomBytes(5).toString('hex')}`;
    if (!USER_ID_REGEX.test(requestedId)) {
      return { error: 'User ID must be 3-40 characters (letters, numbers, ., _, -).' };
    }
    if (this.users.some((u) => u.id.toLowerCase() === requestedId.toLowerCase())) {
      return { error: `User ID "${requestedId}" is already assigned to another operator.` };
    }
    if (this.users.some((u) => u.email.toLowerCase() === normEmail)) {
      return { error: 'An operator with this email already exists.' };
    }
    if (this.users.some((u) => u.username.toLowerCase() === normUser)) {
      return { error: 'This username is already taken.' };
    }
    const record: StoredUser = {
      id: requestedId,
      username: normUser,
      email: normEmail,
      name: input.name.trim(),
      role: input.role,
      orgId: input.role === 'super_admin' ? null : input.orgId,
      orgName: input.role === 'super_admin' ? 'All Organizations' : input.orgName,
      passwordHash: hashPassword(input.password),
      allowedMenus: input.role === 'super_admin'
        ? [...DEFAULT_ROLE_MENUS.super_admin]
        : sanitizeMenuList(input.allowedMenus, input.role),
      active: input.active !== false,
      twoFactorEnabled: false,
      recoveryCodeHashes: [],
      createdAt: new Date().toISOString(),
    };
    this.users.push(record);
    return { user: this.toManagedUser(record) };
  }

  public updateUserAccess(
    userId: string,
    input: {
      newId?: string;
      active?: boolean;
      role?: Role;
      allowedMenus?: string[];
      password?: string;
      orgId?: string | null;
      orgName?: string;
    },
  ): ManagedUser | null {
    const res = this.updateUserAccessDetailed(userId, input);
    return res.user ?? null;
  }

  public updateUserAccessDetailed(
    userId: string,
    input: {
      newId?: string;
      active?: boolean;
      role?: Role;
      allowedMenus?: string[];
      password?: string;
      orgId?: string | null;
      orgName?: string;
    },
  ): { user?: ManagedUser; error?: string; conflict?: boolean; oldId?: string; idChanged?: boolean } {
    const record = this.users.find((u) => u.id === userId);
    if (!record) return { error: 'User not found.' };
    const oldId = record.id;
    let idChanged = false;

    if (input.newId && input.newId.trim() !== record.id) {
      const candidateId = input.newId.trim();
      if (!USER_ID_REGEX.test(candidateId)) {
        return { error: 'User ID must be 3-40 characters (letters, numbers, ., _, -).' };
      }
      if (this.users.some((u) => u !== record && u.id.toLowerCase() === candidateId.toLowerCase())) {
        return { conflict: true, error: `User ID "${candidateId}" is already in use.` };
      }
      record.id = candidateId;
      idChanged = true;
      for (const ses of this.activeSessions.values()) {
        if (ses.userId === oldId) {
          ses.userId = candidateId;
        }
      }
    }

    if (typeof input.active === 'boolean') {
      record.active = input.active;
    }

    if (input.role) {
      record.role = input.role;
      if (input.role === 'super_admin') {
        record.orgId = null;
        record.orgName = 'All Organizations';
        record.allowedMenus = [...DEFAULT_ROLE_MENUS.super_admin];
      } else if (!record.orgId) {
        record.orgId = input.orgId ?? 'org-dhaka-fintech';
        record.orgName = input.orgName ?? 'Dhaka FinTech Ltd.';
      }
    }
    if (input.orgId && input.orgName && record.role !== 'super_admin') {
      record.orgId = input.orgId;
      record.orgName = input.orgName;
    }
    if (input.allowedMenus && record.role !== 'super_admin') {
      record.allowedMenus = sanitizeMenuList(input.allowedMenus, record.role);
    } else if (input.role && record.role !== 'super_admin' && !input.allowedMenus) {
      record.allowedMenus = sanitizeMenuList(record.allowedMenus, record.role);
    }
    if (input.password && input.password.length >= 12) {
      record.passwordHash = hashPassword(input.password);
    }
    return { user: this.toManagedUser(record), oldId, idChanged };
  }

  public setUserActive(userId: string, active: boolean): ManagedUser | null {
    const record = this.users.find((u) => u.id === userId);
    if (!record) return null;
    record.active = active;
    return this.toManagedUser(record);
  }

  public getUserRecordById(id: string): StoredUser | undefined {
    return this.users.find((u) => u.id === id);
  }

  public getUserRecordByEmail(email: string): StoredUser | undefined {
    const normalized = email.trim().toLowerCase();
    return this.users.find((u) => u.email.toLowerCase() === normalized);
  }

  public listManagedUsers(allowedOrgIds: string[] | null): ManagedUser[] {
    return this.users
      .filter((u) => !allowedOrgIds || (u.orgId !== null && allowedOrgIds.includes(u.orgId)))
      .map((u) => this.toManagedUser(u));
  }

  public updateUserRole(userId: string, newRole: Role, allowedMenus?: string[]): ManagedUser | null {
    return this.updateUserAccess(userId, { role: newRole, allowedMenus });
  }

  public removeUser(userId: string): ManagedUser | null {
    const idx = this.users.findIndex((u) => u.id === userId);
    if (idx < 0) return null;
    const [removed] = this.users.splice(idx, 1);
    if (!removed) return null;
    return this.toManagedUser(removed);
  }

  public createInvite(input: {
    email: string;
    name: string;
    role: Role;
    orgId: string;
    orgName: string;
    invitedBy: string;
    tokenHash: string;
    tokenPrefix: string;
  }): UserInvite {
    const inv: StoredInvite = {
      id: `inv_${crypto.randomBytes(4).toString('hex')}`,
      email: input.email.trim().toLowerCase(),
      name: input.name.trim(),
      role: input.role,
      orgId: input.orgId,
      orgName: input.orgName,
      tokenHash: input.tokenHash,
      tokenPrefix: input.tokenPrefix,
      invitedBy: input.invitedBy,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 72 * 60 * 60_000).toISOString(),
      status: 'pending',
    };
    this.invites.unshift(inv);
    const { tokenHash: _omit, ...pub } = inv;
    return pub;
  }

  public listInvites(allowedOrgIds: string[] | null): UserInvite[] {
    return this.invites
      .filter((i) => !allowedOrgIds || allowedOrgIds.includes(i.orgId))
      .map(({ tokenHash: _omit, ...pub }) => pub);
  }

  public revokeInvite(inviteId: string): boolean {
    const inv = this.invites.find((i) => i.id === inviteId);
    if (!inv) return false;
    inv.status = 'revoked';
    return true;
  }

  // ---------- 2FA Helpers ----------
  public setPendingTotp(userId: string, secret: string, recoveryCodes: string[]): boolean {
    const user = this.users.find((u) => u.id === userId);
    if (!user) return false;
    user.pendingTotpSecret = secret;
    user.recoveryCodeHashes = recoveryCodes.map((c) => sha256Hex(c.trim().toUpperCase()));
    return true;
  }

  public activatePendingTotp(userId: string): boolean {
    const user = this.users.find((u) => u.id === userId);
    if (!user || !user.pendingTotpSecret) return false;
    user.totpSecret = user.pendingTotpSecret;
    user.pendingTotpSecret = undefined;
    user.twoFactorEnabled = true;
    return true;
  }

  public disableTotp(userId: string): boolean {
    const user = this.users.find((u) => u.id === userId);
    if (!user) return false;
    user.totpSecret = undefined;
    user.pendingTotpSecret = undefined;
    user.recoveryCodeHashes = [];
    user.twoFactorEnabled = false;
    return true;
  }

  public consumeRecoveryCode(userId: string, code: string): boolean {
    const user = this.users.find((u) => u.id === userId);
    if (!user) return false;
    const hash = sha256Hex(code.trim().toUpperCase());
    const idx = user.recoveryCodeHashes.indexOf(hash);
    if (idx < 0) return false;
    user.recoveryCodeHashes.splice(idx, 1);
    return true;
  }

  // ---------- Session Management & Revocation ----------
  public registerSession(info: ActiveSessionInfo): void {
    this.activeSessions.set(info.jti, info);
  }

  public isSessionActive(jti: string): boolean {
    const ses = this.activeSessions.get(jti);
    if (!ses) return false;
    if (ses.revoked) return false;
    if (new Date(ses.expiresAt).getTime() < Date.now()) return false;
    ses.lastActiveAt = new Date().toISOString();
    return true;
  }

  public revokeSession(jti: string): boolean {
    const ses = this.activeSessions.get(jti);
    if (!ses) return false;
    ses.revoked = true;
    return true;
  }

  public revokeOtherSessions(userId: string, keepJti: string): number {
    let count = 0;
    for (const ses of this.activeSessions.values()) {
      if (ses.userId === userId && ses.jti !== keepJti && !ses.revoked) {
        ses.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  public revokeAllSessionsForUser(userId: string): string[] {
    const revokedJtis: string[] = [];
    for (const ses of this.activeSessions.values()) {
      if (ses.userId === userId && !ses.revoked) {
        ses.revoked = true;
        revokedJtis.push(ses.jti);
      }
    }
    return revokedJtis;
  }

  public listSessionsForUser(user: AuthUser, currentJti: string): ActiveSessionInfo[] {
    const out: ActiveSessionInfo[] = [];
    for (const ses of this.activeSessions.values()) {
      if (user.role === 'super_admin' || ses.userId === user.id) {
        if (new Date(ses.expiresAt).getTime() < Date.now()) continue;
        out.push({ ...ses, isCurrent: ses.jti === currentJti });
      }
    }
    return out.sort((a, b) => (b.lastActiveAt > a.lastActiveAt ? 1 : -1));
  }

  // ---------- Webhook Helpers ----------
  public addWebhook(input: Omit<AlertWebhook, 'id' | 'urlMasked' | 'createdAt'> & { url: string }): AlertWebhook {
    const record: StoredWebhook = {
      id: `wh_${crypto.randomBytes(4).toString('hex')}`,
      urlMasked: maskUrl(input.url),
      createdAt: new Date().toISOString(),
      ...input,
    };
    this.webhooks.unshift(record);
    const { url: _omit, ...pub } = record;
    return pub;
  }

  public listWebhooks(allowedOrgIds: string[] | null): AlertWebhook[] {
    return this.webhooks
      .filter((w) => !allowedOrgIds || allowedOrgIds.includes(w.orgId))
      .map(({ url: _omit, ...pub }) => pub);
  }

  public getRawWebhookById(id: string): StoredWebhook | undefined {
    return this.webhooks.find((w) => w.id === id);
  }

  public getActiveRawWebhooksForOrg(orgId: string): StoredWebhook[] {
    return this.webhooks.filter((w) => w.orgId === orgId && w.enabled);
  }

  public toggleWebhook(id: string, enabled?: boolean): AlertWebhook | null {
    const record = this.webhooks.find((w) => w.id === id);
    if (!record) return null;
    record.enabled = typeof enabled === 'boolean' ? enabled : !record.enabled;
    const { url: _omit, ...pub } = record;
    return pub;
  }

  public deleteWebhook(id: string): boolean {
    const idx = this.webhooks.findIndex((w) => w.id === id);
    if (idx < 0) return false;
    this.webhooks.splice(idx, 1);
    return true;
  }

  public resolveGoogleUser(email: string, displayName: string, uid: string): AuthUser {
    const normalized = email.trim().toLowerCase();
    const existing = this.users.find((u) => u.email.toLowerCase() === normalized);
    if (existing) {
      existing.lastLoginAt = new Date().toISOString();
      return {
        ...this.toAuthUser(existing, 'google'),
        name: existing.name || displayName || normalized.split('@')[0] || 'Operator',
      };
    }
    const isOctesyAdmin = normalized === 'octesybd@gmail.com' || normalized.endsWith('@octesy.com');
    const role: Role = isOctesyAdmin ? 'super_admin' : 'tenant_admin';
    return {
      id: `google_${uid.slice(0, 24)}`,
      username: normalized.split('@')[0] || 'operator',
      email: normalized,
      name: displayName || normalized.split('@')[0] || 'Operator',
      role,
      orgId: isOctesyAdmin ? null : 'org-dhaka-fintech',
      orgName: isOctesyAdmin ? 'All Organizations' : 'Dhaka FinTech Ltd.',
      twoFactorEnabled: false,
      authProvider: 'google',
      allowedMenus: [...DEFAULT_ROLE_MENUS[role]],
    };
  }

  // Coalesced in-place heartbeat buffering: updates memory instantly, flushes every 20s
  public queueHeartbeat(endpointId: string, cpu: number, ram: number, disk: number): Endpoint | null {
    const ep = this.endpoints.find((e) => e.id === endpointId);
    if (!ep) return null;
    const now = new Date().toISOString();
    ep.cpu = Math.max(0, Math.min(100, Math.round(cpu)));
    ep.ram = Math.max(0, Math.min(100, Math.round(ram)));
    ep.disk = Math.max(0, Math.min(100, Math.round(disk)));
    ep.lastHeartbeatAt = now;
    this.heartbeatBuffer.set(endpointId, {
      endpointId,
      cpu: ep.cpu,
      ram: ep.ram,
      disk: ep.disk,
      receivedAt: now,
    });
    return ep;
  }

  public flushHeartbeatsInPlace(): number {
    const count = this.heartbeatBuffer.size;
    if (count === 0) return 0;
    const now = new Date().toISOString();
    for (const [endpointId, hb] of this.heartbeatBuffer.entries()) {
      const ep = this.endpoints.find((e) => e.id === endpointId);
      if (ep) {
        ep.cpu = hb.cpu;
        ep.ram = hb.ram;
        ep.disk = hb.disk;
        ep.persistedAt = now;
      }
    }
    this.heartbeatBuffer.clear();
    this.lastHeartbeatFlushAt = now;
    return count;
  }

  // Append discrete security events ONLY (never raw heartbeat ticks)
  public addTelemetryEvent(input: Omit<TelemetryEvent, 'id' | 'timestamp'>): TelemetryEvent {
    const ev: TelemetryEvent = {
      id: `tel_${crypto.randomBytes(5).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...input,
    };
    this.telemetryEvents.unshift(ev);
    if (this.telemetryEvents.length > 200) {
      this.telemetryEvents.length = 200;
    }
    return ev;
  }

  public addAdminWarning(input: Omit<AdminWarningMessage, 'id' | 'sentAt' | 'deliveryStatus'>): AdminWarningMessage {
    const msg: AdminWarningMessage = {
      id: `msg_${crypto.randomBytes(5).toString('hex')}`,
      sentAt: new Date().toISOString(),
      deliveryStatus: 'delivered',
      ...input,
    };
    this.adminMessages.unshift(msg);
    if (this.adminMessages.length > 100) {
      this.adminMessages.length = 100;
    }
    return msg;
  }

  public addEndpoint(ep: Endpoint): Endpoint {
    this.endpoints.unshift(ep);
    this.schedulePersist();
    return ep;
  }

  public updateEndpoint(endpointId: string, patch: Partial<Endpoint>): Endpoint | null {
    const idx = this.endpoints.findIndex((e) => e.id === endpointId);
    if (idx < 0) return null;
    const updated: Endpoint = { ...this.endpoints[idx]!, ...patch };
    this.endpoints[idx] = updated;
    this.schedulePersist();
    return updated;
  }

  public removeEndpoint(endpointId: string): Endpoint | null {
    const idx = this.endpoints.findIndex((e) => e.id === endpointId);
    if (idx < 0) return null;
    const [removed] = this.endpoints.splice(idx, 1);
    this.schedulePersist();
    return removed ?? null;
  }

  // Strictly append-only SHA-256 hash-chained audit ledger
  public appendAuditLog(input: {
    orgId: string;
    actorEmail: string;
    actorRole: Role;
    action: string;
    target: string;
    detail: string;
    ip: string;
    signaturePrefix: string;
  }): AuditLogEntry {
    const prev = this.auditLogs[this.auditLogs.length - 1];
    const seq = (prev?.seq ?? 0) + 1;
    const prevHash = prev?.rowHash ?? GENESIS_HASH;
    const base: Omit<AuditLogEntry, 'rowHash'> = {
      id: `aud_${seq.toString().padStart(5, '0')}_${crypto.randomBytes(3).toString('hex')}`,
      seq,
      orgId: input.orgId,
      actorEmail: input.actorEmail,
      actorRole: input.actorRole,
      action: input.action,
      target: input.target,
      detail: input.detail,
      ip: input.ip,
      signaturePrefix: input.signaturePrefix,
      timestamp: new Date().toISOString(),
      prevHash,
    };
    const rowHash = computeAuditRowHash(base);
    const full: AuditLogEntry = { ...base, rowHash };
    this.auditLogs.push(full);
    this.schedulePersist();
    return full;
  }

  public getAuditLogsReadOnly(orgIds: string[] | null): AuditLogEntry[] {
    const list = orgIds
      ? this.auditLogs.filter((entry) => orgIds.includes(entry.orgId))
      : [...this.auditLogs];
    return list.sort((a, b) => b.seq - a.seq);
  }

  public listActivityLogs(
    orgIds: string[] | null,
    filters: { actor?: string; category?: string; q?: string } = {},
  ): AuditLogEntry[] {
    const actor = filters.actor?.trim().toLowerCase() ?? '';
    const category = filters.category?.trim().toLowerCase() ?? 'all';
    const q = filters.q?.trim().toLowerCase() ?? '';

    const matchCategory = (action: string): boolean => {
      const a = action.toUpperCase();
      if (!category || category === 'all') return true;
      if (category === 'login') return a.includes('LOGIN') || a.includes('MFA') || a.includes('SESSION');
      if (category === 'report') return a.includes('REPORT') || a.includes('EXPORT');
      if (category === 'settings') return a.includes('POLICY') || a.includes('SETTING') || a.includes('SCHEDULE') || a.includes('WEBHOOK') || a.includes('SIEM') || a.includes('STIX');
      if (category === 'rbac') return a.includes('RBAC');
      if (category === 'response') return a.includes('USB') || a.includes('ENDPOINT') || a.includes('PROCESS') || a.includes('VULN') || a.includes('WEB') || a.includes('LAN') || a.includes('NETWORK') || a.includes('WARNING');
      return true;
    };

    return this.getAuditLogsReadOnly(orgIds).filter((entry) => {
      if (actor && actor !== 'all' && entry.actorEmail.toLowerCase() !== actor) return false;
      if (!matchCategory(entry.action)) return false;
      if (q) {
        const hay = `${entry.actorEmail} ${entry.action} ${entry.target} ${entry.detail} ${entry.ip}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  public getAllAuditLogsForVerification(): AuditLogEntry[] {
    return [...this.auditLogs];
  }

  public storeEnrollmentToken(orgId: string, tokenHash: string, tokenPrefix: string, createdBy: string): StoredEnrollmentToken {
    const record: StoredEnrollmentToken = {
      id: `tok_${crypto.randomBytes(4).toString('hex')}`,
      orgId,
      tokenHash,
      tokenPrefix,
      createdBy,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 24 * 60 * 60_000).toISOString(),
      usedCount: 0,
    };
    this.enrollmentTokens.unshift(record);
    return record;
  }

  public validateEnrollmentToken(plaintext: string): StoredEnrollmentToken | null {
    const hash = sha256Hex(plaintext);
    const match = this.enrollmentTokens.find(
      (t) => t.tokenHash === hash && new Date(t.expiresAt).getTime() > Date.now(),
    );
    if (!match) return null;
    match.usedCount += 1;
    return match;
  }

  public recalculateOrgScore(orgId: string): number {
    const org = this.organizations.find((o) => o.id === orgId);
    if (!org) return 0;
    let score = 100;
    const openVulns = this.vulnerabilities.filter((v) => v.orgId === orgId && !v.resolved);
    for (const v of openVulns) {
      if (v.severity === 'critical') score -= 12;
      else if (v.severity === 'high') score -= 7;
      else if (v.severity === 'medium') score -= 4;
      else score -= 1;
    }
    const rogueCount = this.networkDevices.filter((d) => d.orgId === orgId && d.rogue).length;
    score -= rogueCount * 8;
    const pendingUsb = this.usbEvents.filter((u) => u.orgId === orgId && u.status === 'pending').length;
    score -= pendingUsb * 3;
    org.securityScore = Math.max(18, Math.min(100, score));
    return org.securityScore;
  }

  public updateOrgPolicy(orgId: string, patch: Partial<OrgPolicy>): Organization | null {
    const org = this.organizations.find((o) => o.id === orgId);
    if (!org) return null;
    org.policy = { ...org.policy, ...patch };
    return org;
  }

  public getSnapshotForUser(user: AuthUser): WorkspaceSnapshot {
    const allowedOrgIds = user.role === 'super_admin' ? null : user.orgId ? [user.orgId] : [];
    const filterByOrg = <T extends { orgId: string }>(items: T[]) =>
      allowedOrgIds ? items.filter((i) => allowedOrgIds.includes(i.orgId)) : items;

    const orgs = allowedOrgIds
      ? this.organizations.filter((o) => allowedOrgIds.includes(o.id))
      : this.organizations;

    for (const org of orgs) {
      this.recalculateOrgScore(org.id);
    }

    return {
      organizations: orgs,
      endpoints: filterByOrg(this.endpoints),
      networkDevices: filterByOrg(this.networkDevices),
      vulnerabilities: filterByOrg(this.vulnerabilities),
      usbEvents: filterByOrg(this.usbEvents),
      usbSerialRules: filterByOrg(this.usbSerialRules),
      webRules: filterByOrg(this.webRules),
      threatFeeds: filterByOrg(this.threatFeeds),
      telemetryEvents: filterByOrg(this.telemetryEvents).slice(0, 80),
      adminMessages: filterByOrg(this.adminMessages).slice(0, 50),
      auditLogs: this.getAuditLogsReadOnly(allowedOrgIds),
      heartbeatMetrics: {
        bufferedTicks: this.heartbeatBuffer.size,
        lastFlushAt: this.lastHeartbeatFlushAt,
        batchIntervalSec: this.heartbeatBatchIntervalSec,
      },
    };
  }
}

export const store = new OctaGuardStore();
