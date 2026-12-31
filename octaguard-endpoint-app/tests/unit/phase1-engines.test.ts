import { describe, expect, it } from 'vitest';
import { sha256Hex, signAgentPayload, verifyAgentRequest } from '../../server/security.ts';
import {
  EngineTelemetryRegistry,
  agentAlertBatchSchema,
  buildSignedPhase1Bundle,
  formatEngineTelemetryMessage,
  mapEngineAlertToTelemetryTag,
} from '../../server/engines.ts';

describe('Phase 1 agent HMAC signing & replay protection', () => {
  const secret = 'test-agent-hmac-secret-phase1-2026';

  it('accepts a validly signed request within replay window', () => {
    const body = JSON.stringify({ orgId: 'org-1', hostname: 'WIN-01', alerts: [] });
    const ts = new Date().toISOString();
    const nonce = 'nonce_valid_0001_abcd';
    const sig = signAgentPayload(body, secret);
    const cache = new Map<string, number>();

    expect(verifyAgentRequest(body, sig, ts, nonce, { secret, nonceMap: cache })).toEqual({ ok: true });
    // Replay of identical nonce must be rejected immediately.
    const replay = verifyAgentRequest(body, sig, ts, nonce, { secret, nonceMap: cache });
    expect(replay.ok).toBe(false);
  });

  it('rejects tampered payloads and stale timestamps', () => {
    const body = JSON.stringify({ orgId: 'org-1', hostname: 'WIN-01', alerts: [] });
    const ts = new Date().toISOString();
    const sig = signAgentPayload(body, secret);

    const tampered = verifyAgentRequest(body + ' ', sig, ts, 'nonce_tampered_0001', {
      secret,
      nonceMap: new Map(),
    });
    expect(tampered.ok).toBe(false);

    const staleTs = new Date(Date.now() - 5 * 60_000).toISOString();
    const stale = verifyAgentRequest(body, sig, staleTs, 'nonce_stale_0001_ab', {
      secret,
      nonceMap: new Map(),
    });
    expect(stale.ok).toBe(false);
  });
});

describe('Phase 1 EngineTelemetryRegistry & schemas', () => {
  it('validates Sigma & osquery alert batches and isolates org reads', () => {
    const registry = new EngineTelemetryRegistry();
    const rawBatch = {
      orgId: 'org-alpha',
      endpointId: 'ep-101',
      hostname: 'FIN-LAPTOP-04',
      timestamp: new Date().toISOString(),
      nonce: 'batch_nonce_00001_ok',
      engines: [
        { name: 'sigma', state: 'running', detail: '6 rules loaded', alertsEmitted: 1, restarts: 0 },
        { name: 'osquery', state: 'running', detail: 'cli (/usr/bin/osqueryi)', alertsEmitted: 1, restarts: 0 },
      ],
      alerts: [
        {
          id: 'eng_sigma_1',
          engine: 'sigma',
          ruleId: 'SIGMA-T1059-001',
          ruleTitle: 'Encoded PowerShell Download or Execution',
          mitre: ['T1059.001'],
          severity: 'critical',
          hostname: 'FIN-LAPTOP-04',
          timestamp: new Date().toISOString(),
        },
        {
          id: 'eng_osq_1',
          engine: 'osquery',
          ruleId: 'OSQ-PORT-DRIFT',
          ruleTitle: 'New Listening Network Port Detected',
          mitre: ['T1049'],
          severity: 'medium',
          hostname: 'FIN-LAPTOP-04',
          evidence: { port: '4444' },
          timestamp: new Date().toISOString(),
        },
      ],
    };

    const parsed = agentAlertBatchSchema.parse(rawBatch);
    registry.recordBatch(parsed);

    expect(mapEngineAlertToTelemetryTag('sigma')).toBe('SIGMA ALERT');
    expect(mapEngineAlertToTelemetryTag('osquery')).toBe('OSQUERY DRIFT');
    expect(formatEngineTelemetryMessage(parsed.alerts[0]!)).toContain('T1059.001');

    const alphaView = registry.getStatusForOrgs(new Set(['org-alpha']));
    expect(alphaView.summary.totalHosts).toBe(1);
    expect(alphaView.summary.sigmaActiveHosts).toBe(1);
    expect(alphaView.summary.osqueryActiveHosts).toBe(1);
    expect(alphaView.summary.totalAlerts).toBe(2);
    expect(alphaView.summary.criticalAlerts).toBe(1);

    const betaView = registry.getStatusForOrgs(new Set(['org-beta']));
    expect(betaView.summary.totalHosts).toBe(0);
    expect(betaView.summary.totalAlerts).toBe(0);
  });

  it('builds a SHA-256 + HMAC-SHA256 signed Phase 1 bundle', () => {
    const secret = 'bundle-signing-secret-12345';
    const bundle = buildSignedPhase1Bundle('3.0.0-phase1', secret);
    const { sha256, signature, algorithm, ...payload } = bundle;
    expect(algorithm).toBe('HMAC-SHA256');
    expect(payload.sigmaRules.length).toBeGreaterThanOrEqual(6);
    expect(payload.osqueryPacks.length).toBeGreaterThanOrEqual(3);
    expect(sha256Hex(JSON.stringify(payload))).toBe(sha256);
    expect(signAgentPayload(JSON.stringify(payload), secret)).toBe(signature);
  });
});
