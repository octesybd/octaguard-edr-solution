import { describe, expect, it } from 'vitest';
import { sha256Hex, signAgentPayload } from '../../server/security.ts';
import {
  EngineTelemetryRegistry,
  agentAlertBatchSchema,
  buildSignedPhase2Bundle,
  formatEngineTelemetryMessage,
  mapEngineAlertToTelemetryTag,
} from '../../server/engines.ts';

describe('Phase 2 Suricata & Falco control-plane integration', () => {
  it('routes suricata and falco alerts and tracks active sensor counters', () => {
    const registry = new EngineTelemetryRegistry();
    const parsed = agentAlertBatchSchema.parse({
      orgId: 'org-soc',
      endpointId: 'ep-edge-1',
      hostname: 'LIN-EDGE-01',
      timestamp: new Date().toISOString(),
      nonce: 'phase2_nonce_0001_xyz',
      engines: [
        { name: 'sigma', state: 'running', detail: '6 rules loaded', alertsEmitted: 0, restarts: 0 },
        { name: 'osquery', state: 'running', detail: 'cli (/usr/bin/osqueryi)', alertsEmitted: 0, restarts: 0 },
        { name: 'suricata', state: 'running', detail: 'tailing eve.json', alertsEmitted: 1, restarts: 0 },
        { name: 'falco', state: 'running', detail: 'tailing falco.json (eBPF)', alertsEmitted: 1, restarts: 0 },
      ],
      alerts: [
        {
          id: 'eng_sur_1',
          engine: 'suricata',
          ruleId: 'SUR-2027865',
          ruleTitle: 'ET EXPLOIT Possible EternalBlue SMB T1210',
          mitre: ['T1210'],
          severity: 'critical',
          hostname: 'LIN-EDGE-01',
          targetModule: 'network',
          evidence: { srcIp: '198.51.100.22', dstPort: 445, proto: 'TCP' },
          timestamp: new Date().toISOString(),
        },
        {
          id: 'eng_fal_1',
          engine: 'falco',
          ruleId: 'FALCO-A1B2C3D4',
          ruleTitle: 'Terminal shell in container',
          mitre: ['T1059'],
          severity: 'critical',
          hostname: 'LIN-EDGE-01',
          targetModule: 'mitre',
          evidence: { container: 'web-api', process: 'sh', pid: 4812 },
          timestamp: new Date().toISOString(),
        },
      ],
    });

    registry.recordBatch(parsed);

    expect(mapEngineAlertToTelemetryTag('suricata')).toBe('SURICATA NIDS');
    expect(mapEngineAlertToTelemetryTag('falco')).toBe('FALCO EBPF');
    expect(formatEngineTelemetryMessage(parsed.alerts[0]!)).toContain('SUR-2027865');
    expect(formatEngineTelemetryMessage(parsed.alerts[1]!)).toContain('T1059');

    const view = registry.getStatusForOrgs(new Set(['org-soc']));
    expect(view.summary.totalHosts).toBe(1);
    expect(view.summary.suricataActiveHosts).toBe(1);
    expect(view.summary.falcoActiveHosts).toBe(1);
    expect(view.summary.criticalAlerts).toBe(2);
    expect(view.summary.totalAlerts).toBe(2);

    const otherOrg = registry.getStatusForOrgs(new Set(['org-other']));
    expect(otherOrg.summary.suricataActiveHosts).toBe(0);
    expect(otherOrg.summary.falcoActiveHosts).toBe(0);
    expect(otherOrg.summary.totalAlerts).toBe(0);
  });

  it('builds a SHA-256 + HMAC-SHA256 signed Phase 2 bundle including sensor configs', () => {
    const secret = 'phase2-bundle-signing-secret';
    const bundle = buildSignedPhase2Bundle('3.1.0-phase2', secret);
    const { sha256, signature, algorithm, ...payload } = bundle;

    expect(algorithm).toBe('HMAC-SHA256');
    expect(payload.sensors.suricata.eventTypes).toContain('alert');
    expect(payload.sensors.falco.platform).toBe('linux');
    expect(sha256Hex(JSON.stringify(payload))).toBe(sha256);
    expect(signAgentPayload(JSON.stringify(payload), secret)).toBe(signature);
  });
});
