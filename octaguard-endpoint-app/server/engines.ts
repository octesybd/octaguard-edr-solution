import { z } from 'zod';
import { sha256Hex, signAgentPayload } from './security.ts';
import type { Severity, TelemetryEvent } from '../src/types.ts';

export const engineNameSchema = z.enum([
  'sigma',
  'osquery',
  'yarax',
  'vql',
  'clamav',
  'suricata',
  'falco',
]);

export const engineStateSchema = z.enum([
  'starting',
  'running',
  'degraded',
  'unavailable',
  'stopped',
]);

export const engineStatusSchema = z.object({
  name: engineNameSchema,
  state: engineStateSchema,
  detail: z.string().max(240).optional(),
  alertsEmitted: z.number().int().min(0).default(0),
  restarts: z.number().int().min(0).default(0),
  lastError: z.string().max(400).optional(),
  updatedAt: z.string().max(64).optional(),
});

export const agentAlertSchema = z.object({
  id: z.string().min(1).max(80),
  engine: engineNameSchema,
  ruleId: z.string().min(1).max(80),
  ruleTitle: z.string().min(1).max(160),
  description: z.string().max(400).optional(),
  mitre: z.array(z.string().max(32)).max(16).optional(),
  severity: z.enum(['info', 'low', 'medium', 'high', 'critical']),
  hostname: z.string().min(1).max(120),
  targetModule: z.string().min(1).max(32).optional(),
  evidence: z.record(z.string(), z.unknown()).optional(),
  timestamp: z.string().min(1).max(64),
});

export const agentAlertBatchSchema = z.object({
  orgId: z.string().min(1).max(64),
  endpointId: z.string().max(64).optional(),
  hostname: z.string().min(1).max(120),
  alerts: z.array(agentAlertSchema).max(200),
  engines: z.array(engineStatusSchema).max(16).optional(),
  timestamp: z.string().min(1).max(64),
  nonce: z.string().min(12).max(128),
});

export type EngineName = z.infer<typeof engineNameSchema>;
export type AgentEngineStatus = z.infer<typeof engineStatusSchema>;
export type AgentEngineAlert = z.infer<typeof agentAlertSchema>;
export type AgentAlertBatch = z.infer<typeof agentAlertBatchSchema>;

export interface StoredEngineAlert extends AgentEngineAlert {
  orgId: string;
  endpointId?: string;
  receivedAt: string;
}

export interface HostEngineHealth {
  orgId: string;
  endpointId?: string;
  hostname: string;
  engines: AgentEngineStatus[];
  lastSeenAt: string;
}

export function mapEngineAlertToTelemetryTag(engine: EngineName): TelemetryEvent['tag'] {
  if (engine === 'sigma') return 'SIGMA ALERT';
  if (engine === 'osquery') return 'OSQUERY DRIFT';
  if (engine === 'suricata') return 'SURICATA NIDS';
  if (engine === 'falco') return 'FALCO EBPF';
  if (engine === 'yarax') return 'YARAX MATCH';
  if (engine === 'clamav') return 'CLAMAV HIT';
  if (engine === 'vql') return 'VQL TRIAGE';
  return 'ENGINE ALERT';
}

export function mapEngineSeverity(sev: AgentEngineAlert['severity']): Severity | 'info' {
  if (sev === 'info') return 'info';
  return sev;
}

export function formatEngineTelemetryMessage(alert: AgentEngineAlert): string {
  const mitreSuffix = alert.mitre && alert.mitre.length > 0 ? ` [${alert.mitre.join(', ')}]` : '';
  return `${alert.engine.toUpperCase()} (${alert.ruleId}): ${alert.ruleTitle}${mitreSuffix} on ${alert.hostname}`;
}

// In-memory ring buffers for live Phase 1 engine health and alert history
// (org-scoped cleanly on read so tenants remain isolated).
export class EngineTelemetryRegistry {
  private alerts: StoredEngineAlert[] = [];
  private hosts = new Map<string, HostEngineHealth>();
  private readonly maxAlerts = 300;

  public recordBatch(batch: AgentAlertBatch): StoredEngineAlert[] {
    const now = new Date().toISOString();
    const stored: StoredEngineAlert[] = batch.alerts.map((a) => ({
      ...a,
      orgId: batch.orgId,
      endpointId: batch.endpointId,
      receivedAt: now,
    }));

    if (stored.length > 0) {
      this.alerts.unshift(...stored);
      if (this.alerts.length > this.maxAlerts) {
        this.alerts.length = this.maxAlerts;
      }
    }

    if (batch.engines && batch.engines.length > 0) {
      const hostKey = `${batch.orgId}::${batch.hostname.toLowerCase()}`;
      this.hosts.set(hostKey, {
        orgId: batch.orgId,
        endpointId: batch.endpointId,
        hostname: batch.hostname,
        engines: batch.engines,
        lastSeenAt: now,
      });
    }

    return stored;
  }

  public getStatusForOrgs(orgIds: Set<string> | null): {
    hosts: HostEngineHealth[];
    recentAlerts: StoredEngineAlert[];
    summary: {
      totalHosts: number;
      sigmaActiveHosts: number;
      osqueryActiveHosts: number;
      suricataActiveHosts: number;
      falcoActiveHosts: number;
      yaraxActiveHosts: number;
      clamavActiveHosts: number;
      vqlActiveHosts: number;
      totalAlerts: number;
      criticalAlerts: number;
    };
  } {
    const hosts = [...this.hosts.values()].filter((h) => orgIds === null || orgIds.has(h.orgId));
    const recentAlerts = this.alerts.filter((a) => orgIds === null || orgIds.has(a.orgId)).slice(0, 100);
    const countActive = (name: EngineName) =>
      hosts.filter((h) => h.engines.some((e) => e.name === name && e.state === 'running')).length;
    const criticalAlerts = recentAlerts.filter((a) => a.severity === 'critical').length;

    return {
      hosts,
      recentAlerts,
      summary: {
        totalHosts: hosts.length,
        sigmaActiveHosts: countActive('sigma'),
        osqueryActiveHosts: countActive('osquery'),
        suricataActiveHosts: countActive('suricata'),
        falcoActiveHosts: countActive('falco'),
        yaraxActiveHosts: countActive('yarax'),
        clamavActiveHosts: countActive('clamav'),
        vqlActiveHosts: countActive('vql'),
        totalAlerts: recentAlerts.length,
        criticalAlerts,
      },
    };
  }

  public reset(): void {
    this.alerts = [];
    this.hosts.clear();
  }
}

export const DEFAULT_PHASE1_SIGMA_BUNDLE = [
  {
    id: 'SIGMA-T1059-001',
    title: 'Encoded PowerShell Download or Execution',
    level: 'critical',
    mitre: ['T1059.001'],
  },
  {
    id: 'SIGMA-T1003-001',
    title: 'Credential Dumping or Shadow Copy Deletion',
    level: 'critical',
    mitre: ['T1003', 'T1490'],
  },
  {
    id: 'SIGMA-T1059-004',
    title: 'Suspicious Reverse Shell Command',
    level: 'critical',
    mitre: ['T1059.004'],
  },
  {
    id: 'SIGMA-T1548-001',
    title: 'Critical Privilege or SSH Configuration Modification',
    level: 'high',
    mitre: ['T1548', 'T1021.004'],
  },
  {
    id: 'SIGMA-T1110-001',
    title: 'Brute Force Authentication Failure Burst',
    level: 'high',
    mitre: ['T1110.001'],
  },
  {
    id: 'SIGMA-T1218-001',
    title: 'Living-off-the-Land Binary Abuse (LOLBin)',
    level: 'high',
    mitre: ['T1218'],
  },
];

export const DEFAULT_PHASE1_OSQUERY_PACKS = [
  {
    name: 'listening_ports',
    ruleId: 'OSQ-PORT-DRIFT',
    mitre: ['T1049'],
    sql: 'SELECT pid, port, protocol, address FROM listening_ports WHERE port > 0 LIMIT 200;',
  },
  {
    name: 'startup_items',
    ruleId: 'OSQ-PERSIST-DRIFT',
    mitre: ['T1547'],
    sql: 'SELECT name, path, type, status FROM startup_items LIMIT 200;',
  },
  {
    name: 'local_users',
    ruleId: 'OSQ-USER-DRIFT',
    mitre: ['T1136'],
    sql: "SELECT uid, username, shell, directory FROM users WHERE uid >= 500 OR username = 'root' LIMIT 200;",
  },
];

export function buildSignedPhase1Bundle(version = '3.0.0-phase1', secret?: string) {
  const payload = {
    version,
    generatedAt: new Date().toISOString(),
    sigmaRules: DEFAULT_PHASE1_SIGMA_BUNDLE,
    osqueryPacks: DEFAULT_PHASE1_OSQUERY_PACKS,
  };
  const canonical = JSON.stringify(payload);
  return {
    ...payload,
    sha256: sha256Hex(canonical),
    signature: signAgentPayload(canonical, secret),
    algorithm: 'HMAC-SHA256' as const,
  };
}

export const DEFAULT_PHASE2_SENSORS = {
  suricata: {
    evePaths: {
      linux: '/var/log/suricata/eve.json',
      darwin: '/opt/homebrew/var/log/suricata/eve.json',
      windows: 'C:\\Program Files\\Suricata\\log\\eve.json',
    },
    eventTypes: ['alert'],
    includeAnomaly: false,
    pollIntervalSec: 2,
  },
  falco: {
    platform: 'linux' as const,
    logPaths: ['/var/log/falco/falco.json', '/var/log/falco.json', '/run/falco/alerts.json'],
    requiredFlags: ['json_output: true', 'json_include_output_property: true'],
    pollIntervalSec: 2,
  },
};

export function buildSignedPhase2Bundle(version = '3.1.0-phase2', secret?: string) {
  const payload = {
    version,
    generatedAt: new Date().toISOString(),
    sigmaRules: DEFAULT_PHASE1_SIGMA_BUNDLE,
    osqueryPacks: DEFAULT_PHASE1_OSQUERY_PACKS,
    sensors: DEFAULT_PHASE2_SENSORS,
  };
  const canonical = JSON.stringify(payload);
  return {
    ...payload,
    sha256: sha256Hex(canonical),
    signature: signAgentPayload(canonical, secret),
    algorithm: 'HMAC-SHA256' as const,
  };
}

export const DEFAULT_PHASE3_SCANNERS = {
  yarax: {
    buildTag: 'yarax',
    library: 'libyara_x_capi',
    rulesDirs: ['/etc/octaguard/yarax', '/var/lib/octaguard/yarax', 'C:\\ProgramData\\OctaGuard\\yarax'],
    maxFileBytes: 25 * 1024 * 1024,
    scanIntervalSec: 300,
    targetModule: 'malware' as const,
  },
  clamav: {
    protocol: 'clamd-instream' as const,
    sockets: ['/var/run/clamav/clamd.ctl', '/run/clamd.scan/clamd.sock', '/tmp/clamd.sock'],
    tcpFallback: '127.0.0.1:3310',
    maxFileBytes: 25 * 1024 * 1024,
    scanIntervalSec: 600,
    targetModule: 'malware' as const,
  },
};

export const DEFAULT_PHASE4_ARTIFACTS = [
  {
    id: 'Generic.Client.Info',
    title: 'Endpoint Forensic Host Summary',
    platforms: ['windows', 'linux', 'darwin'],
    mitre: ['T1082'],
  },
  {
    id: 'Windows.System.Services',
    title: 'Windows Services Persistence Triage',
    platforms: ['windows'],
    mitre: ['T1543.003'],
  },
  {
    id: 'Windows.Registry.RunKeys',
    title: 'Windows Registry Run Keys Triage',
    platforms: ['windows'],
    mitre: ['T1547.001'],
  },
  {
    id: 'Linux.Sys.Crontab',
    title: 'Linux Crontab Persistence Triage',
    platforms: ['linux'],
    mitre: ['T1053.003'],
  },
  {
    id: 'Linux.Network.NetstatEnriched',
    title: 'Linux Enriched Socket Snapshot',
    platforms: ['linux'],
    mitre: ['T1049'],
  },
  {
    id: 'MacOS.Launchd.Items',
    title: 'macOS LaunchAgents & LaunchDaemons Triage',
    platforms: ['darwin'],
    mitre: ['T1543.001', 'T1543.004'],
  },
] as const;

export const ALLOWED_VQL_ARTIFACT_IDS = new Set<string>(
  DEFAULT_PHASE4_ARTIFACTS.map((a) => a.id),
);

export function buildSignedPhase3Bundle(version = '3.2.0-phase3', secret?: string) {
  const payload = {
    version,
    generatedAt: new Date().toISOString(),
    scanners: DEFAULT_PHASE3_SCANNERS,
  };
  const canonical = JSON.stringify(payload);
  return {
    ...payload,
    sha256: sha256Hex(canonical),
    signature: signAgentPayload(canonical, secret),
    algorithm: 'HMAC-SHA256' as const,
  };
}

export function buildSignedPhase4Bundle(version = '3.2.0-phase4', secret?: string) {
  const payload = {
    version,
    generatedAt: new Date().toISOString(),
    forensics: {
      engine: 'velociraptor' as const,
      targetModule: 'fim' as const,
      jobTimeoutSec: 45,
      artifacts: DEFAULT_PHASE4_ARTIFACTS,
    },
  };
  const canonical = JSON.stringify(payload);
  return {
    ...payload,
    sha256: sha256Hex(canonical),
    signature: signAgentPayload(canonical, secret),
    algorithm: 'HMAC-SHA256' as const,
  };
}

export function buildSignedUnifiedBundle(version = '3.2.0-unified', secret?: string) {
  const payload = {
    version,
    generatedAt: new Date().toISOString(),
    phases: ['phase1', 'phase2', 'phase3', 'phase4'] as const,
    sigmaRules: DEFAULT_PHASE1_SIGMA_BUNDLE,
    osqueryPacks: DEFAULT_PHASE1_OSQUERY_PACKS,
    sensors: DEFAULT_PHASE2_SENSORS,
    scanners: DEFAULT_PHASE3_SCANNERS,
    forensics: {
      engine: 'velociraptor' as const,
      targetModule: 'fim' as const,
      jobTimeoutSec: 45,
      artifacts: DEFAULT_PHASE4_ARTIFACTS,
    },
  };
  const canonical = JSON.stringify(payload);
  return {
    ...payload,
    sha256: sha256Hex(canonical),
    signature: signAgentPayload(canonical, secret),
    algorithm: 'HMAC-SHA256' as const,
  };
}

