import { describe, expect, it } from 'vitest';
import {
  ALLOWED_VQL_ARTIFACT_IDS,
  EngineTelemetryRegistry,
  agentAlertBatchSchema,
  buildSignedPhase3Bundle,
  buildSignedPhase4Bundle,
  buildSignedUnifiedBundle,
  mapEngineAlertToTelemetryTag,
} from '../../server/engines.ts';
import { sha256Hex, verifyAgentRequest } from '../../server/security.ts';

describe('Phase 3 & 4 Unified Engines (YARA-X, ClamAV, Velociraptor VQL)', () => {
  it('routes YARA-X, ClamAV, and VQL alerts to dedicated telemetry tags', () => {
    expect(mapEngineAlertToTelemetryTag('yarax')).toBe('YARAX MATCH');
    expect(mapEngineAlertToTelemetryTag('clamav')).toBe('CLAMAV HIT');
    expect(mapEngineAlertToTelemetryTag('vql')).toBe('VQL TRIAGE');
  });

  it('validates unified Phase 1–4 alert batches and tracks all 7 engine active counters', () => {
    const registry = new EngineTelemetryRegistry();
    const now = new Date().toISOString();

    const batch = agentAlertBatchSchema.parse({
      orgId: 'org-alpha',
      endpointId: 'ep-01',
      hostname: 'soc-host-01',
      timestamp: now,
      nonce: 'nonce-1234567890ab',
      alerts: [
        {
          id: 'eng_yara1',
          engine: 'yarax',
          ruleId: 'MAL_Dropper_01',
          ruleTitle: 'Packed PE Dropper',
          severity: 'critical',
          hostname: 'soc-host-01',
          targetModule: 'malware',
          mitre: ['T1027'],
          evidence: { path: '/tmp/dropper.bin', sha256: 'deadbeef' },
          timestamp: now,
        },
        {
          id: 'eng_clam1',
          engine: 'clamav',
          ruleId: 'CLAMAV-Eicar-Test-Signature',
          ruleTitle: 'ClamAV Malware Detected: Eicar-Test-Signature',
          severity: 'critical',
          hostname: 'soc-host-01',
          targetModule: 'malware',
          mitre: ['T1204'],
          evidence: { path: '/tmp/eicar.txt', signature: 'Eicar-Test-Signature' },
          timestamp: now,
        },
        {
          id: 'eng_vql1',
          engine: 'vql',
          ruleId: 'VQL-Linux.Sys.Crontab',
          ruleTitle: 'Linux Crontab Persistence Triage',
          severity: 'medium',
          hostname: 'soc-host-01',
          targetModule: 'fim',
          mitre: ['T1053.003'],
          evidence: { artifactId: 'Linux.Sys.Crontab', recordCount: 2 },
          timestamp: now,
        },
      ],
      engines: [
        { name: 'sigma', state: 'running', alertsEmitted: 1, restarts: 0 },
        { name: 'osquery', state: 'running', alertsEmitted: 2, restarts: 0 },
        { name: 'suricata', state: 'running', alertsEmitted: 3, restarts: 0 },
        { name: 'falco', state: 'running', alertsEmitted: 1, restarts: 0 },
        { name: 'yarax', state: 'running', alertsEmitted: 1, restarts: 0 },
        { name: 'clamav', state: 'running', alertsEmitted: 1, restarts: 0 },
        { name: 'vql', state: 'running', alertsEmitted: 1, restarts: 0 },
      ],
    });

    registry.recordBatch(batch);

    const alpha = registry.getStatusForOrgs(new Set(['org-alpha']));
    expect(alpha.summary.totalHosts).toBe(1);
    expect(alpha.summary.sigmaActiveHosts).toBe(1);
    expect(alpha.summary.osqueryActiveHosts).toBe(1);
    expect(alpha.summary.suricataActiveHosts).toBe(1);
    expect(alpha.summary.falcoActiveHosts).toBe(1);
    expect(alpha.summary.yaraxActiveHosts).toBe(1);
    expect(alpha.summary.clamavActiveHosts).toBe(1);
    expect(alpha.summary.vqlActiveHosts).toBe(1);
    expect(alpha.summary.totalAlerts).toBe(3);
    expect(alpha.summary.criticalAlerts).toBe(2);

    // Confirm strict multi-tenant isolation
    const beta = registry.getStatusForOrgs(new Set(['org-beta']));
    expect(beta.summary.totalHosts).toBe(0);
    expect(beta.summary.totalAlerts).toBe(0);
  });

  it('maintains a strict Velociraptor VQL artifact allowlist', () => {
    expect(ALLOWED_VQL_ARTIFACT_IDS.has('Generic.Client.Info')).toBe(true);
    expect(ALLOWED_VQL_ARTIFACT_IDS.has('Linux.Sys.Crontab')).toBe(true);
    expect(ALLOWED_VQL_ARTIFACT_IDS.has('Windows.Registry.RunKeys')).toBe(true);
    expect(ALLOWED_VQL_ARTIFACT_IDS.has('Custom.Shell.Exec; rm -rf /')).toBe(false);
  });

  it('produces validly hashed and HMAC-SHA256 signed Phase 3, Phase 4, and Unified bundles', () => {
    const secret = 'test-hmac-secret-for-unit-tests-0123456789';

    const p3 = buildSignedPhase3Bundle('3.2.0-phase3', secret);
    const p3Canonical = JSON.stringify({
      version: p3.version,
      generatedAt: p3.generatedAt,
      scanners: p3.scanners,
    });
    expect(p3.sha256).toBe(sha256Hex(p3Canonical));
    expect(p3.algorithm).toBe('HMAC-SHA256');
    expect(p3.scanners.clamav.protocol).toBe('clamd-instream');

    const p4 = buildSignedPhase4Bundle('3.2.0-phase4', secret);
    const p4Canonical = JSON.stringify({
      version: p4.version,
      generatedAt: p4.generatedAt,
      forensics: p4.forensics,
    });
    expect(p4.sha256).toBe(sha256Hex(p4Canonical));
    expect(p4.forensics.artifacts.length).toBeGreaterThanOrEqual(6);

    const unified = buildSignedUnifiedBundle('3.2.0-unified', secret);
    expect(unified.phases).toEqual(['phase1', 'phase2', 'phase3', 'phase4']);
    const unifiedCanonical = JSON.stringify({
      version: unified.version,
      generatedAt: unified.generatedAt,
      phases: unified.phases,
      sigmaRules: unified.sigmaRules,
      osqueryPacks: unified.osqueryPacks,
      sensors: unified.sensors,
      scanners: unified.scanners,
      forensics: unified.forensics,
    });
    expect(unified.sha256).toBe(sha256Hex(unifiedCanonical));
    expect(unified.signature).toMatch(/^[0-9a-f]{64}$/);

    // Verify signed alert request check continues to reject tampered payloads
    const bodyBuf = Buffer.from(unifiedCanonical, 'utf8');
    const tampered = verifyAgentRequest(bodyBuf, '0'.repeat(64), new Date().toISOString(), 'bad-nonce-123456', { secret });
    expect(tampered.ok).toBe(false);
  });
});
