import { describe, expect, it } from 'vitest';
import {
  classifyAssetCategory,
  detectHeaderMapping,
  normalizeImportedRow,
} from '../../src/lib/categorizer.ts';
import { validateAndExpandLanCidr } from '../../server/lanDiscovery.ts';
import { OctaGuardStore } from '../../server/store.ts';

describe('Smart Import Header Auto-Mapper & Auto-Categorizer', () => {
  it('auto-maps messy CSV/Excel headers to canonical endpoint fields', () => {
    const map = detectHeaderMapping([
      'Computer Name',
      'IPv4 Address',
      'HW Addr',
      'Platform',
      'Owner',
      'Dept',
      'Open Ports',
    ]);
    expect(map['Computer Name']).toBe('hostname');
    expect(map['IPv4 Address']).toBe('ip');
    expect(map['HW Addr']).toBe('mac');
    expect(map['Platform']).toBe('os');
    expect(map['Owner']).toBe('loggedInUser');
    expect(map['Dept']).toBe('department');
    expect(map['Open Ports']).toBe('openPorts');
  });

  it('classifies server, workstation, printer, network_gear, mobile, camera, and rogue accurately', () => {
    expect(
      classifyAssetCategory({ hostname: 'APP-SRV-01', openPorts: [22, 5432] }).assetCategory,
    ).toBe('server');
    expect(
      classifyAssetCategory({ hostname: 'HP-FLOOR2', mac: '3C:D9:2B:11:22:33', openPorts: [9100] }).assetCategory,
    ).toBe('printer');
    expect(
      classifyAssetCategory({ hostname: 'CORE-RTR-01', mac: '4C:5E:0C:01:02:03', openPorts: [22, 161] }).assetCategory,
    ).toBe('network_gear');
    expect(
      classifyAssetCategory({ hostname: 'LOBBY-CAM-02', mac: '44:19:B6:01:02:03', openPorts: [554] }).assetCategory,
    ).toBe('camera');
    expect(
      classifyAssetCategory({ hostname: 'SALES-IPHONE', os: 'iOS 18' }).assetCategory,
    ).toBe('mobile');
    expect(
      classifyAssetCategory({ hostname: 'FIN-PC-12', os: 'Windows 11 Pro', openPorts: [445, 3389] }).assetCategory,
    ).toBe('workstation');
    expect(
      classifyAssetCategory({ hostname: 'UNKNOWN-DEV-99', mac: '02:7F:4E:99:B1:0C', openPorts: [22, 445, 3389] }).assetCategory,
    ).toBe('rogue');
  });

  it('normalizes messy row fields into clean endpoint record with detected vendor', () => {
    const row = normalizeImportedRow({
      'Computer Name': 'ERP-DB-01',
      'IPv4 Address': '10.42.10.20',
      'MAC Address': '00-50-56-AA-BB-CC',
      Platform: 'Ubuntu 24.04 Server',
      'Open Ports': '22, 5432',
    });
    expect(row.hostname).toBe('ERP-DB-01');
    expect(row.ip).toBe('10.42.10.20');
    expect(row.mac).toBe('00:50:56:AA:BB:CC');
    expect(row.os).toBe('linux');
    expect(row.vendor).toBe('VMware ESXi');
    expect(row.classification.assetCategory).toBe('server');
  });
});

describe('Safe RFC1918 LAN Subnet Auto-Discovery Validator', () => {
  it('accepts valid private /24 and /30 subnets', () => {
    const r24 = validateAndExpandLanCidr('192.168.1.0/24');
    expect(r24.ok).toBe(true);
    expect(r24.hosts.length).toBe(254);

    const r30 = validateAndExpandLanCidr('10.0.0.4/30');
    expect(r30.ok).toBe(true);
    expect(r30.hosts).toEqual(['10.0.0.5', '10.0.0.6']);
  });

  it('blocks public IPs, loopback, link-local, and oversized ranges', () => {
    expect(validateAndExpandLanCidr('8.8.8.0/24').ok).toBe(false);
    expect(validateAndExpandLanCidr('127.0.0.0/24').ok).toBe(false);
    expect(validateAndExpandLanCidr('169.254.0.0/24').ok).toBe(false);
    expect(validateAndExpandLanCidr('192.168.0.0/16').ok).toBe(false);
  });
});

describe('Clean Zero-Data Mode & One-Time Bootstrap Lock', () => {
  it('starts empty in CLEAN_MODE=true and locks setup after first bootstrap', () => {
    const prevClean = process.env['CLEAN_MODE'];
    const prevSeed = process.env['SEED_DEMO_DATA'];
    try {
      process.env['CLEAN_MODE'] = 'true';
      process.env['SEED_DEMO_DATA'] = 'false';

      const cleanStore = new OctaGuardStore();
      expect(cleanStore.cleanMode).toBe(true);
      expect(cleanStore.needsFirstRunSetup()).toBe(true);
      expect(cleanStore.organizations.length).toBe(0);
      expect(cleanStore.endpoints.length).toBe(0);
      expect(cleanStore.networkDevices.length).toBe(0);

      const first = cleanStore.bootstrapCleanInstance({
        orgName: 'Acme Corp',
        segment: 'enterprise',
        subnet: '192.168.50.0/24',
        adminName: 'Acme Lead',
        adminUsername: 'acme.admin',
        adminEmail: 'admin@acme.com',
        adminPassword: 'Strong#Password!2026',
      });
      expect(first.error).toBeUndefined();
      expect(first.org?.name).toBe('Acme Corp');
      expect(first.user?.role).toBe('super_admin');
      expect(cleanStore.needsFirstRunSetup()).toBe(false);
      expect(cleanStore.endpoints.length).toBe(0);

      // Second bootstrap must be rejected atomically
      const second = cleanStore.bootstrapCleanInstance({
        orgName: 'Evil Corp',
        segment: 'enterprise',
        subnet: '10.0.0.0/24',
        adminName: 'Attacker',
        adminUsername: 'attacker',
        adminEmail: 'evil@example.com',
        adminPassword: 'Strong#Password!2026',
      });
      expect(second.error).toBeDefined();
      expect(cleanStore.organizations.length).toBe(1);
    } finally {
      if (prevClean === undefined) delete process.env['CLEAN_MODE'];
      else process.env['CLEAN_MODE'] = prevClean;
      if (prevSeed === undefined) delete process.env['SEED_DEMO_DATA'];
      else process.env['SEED_DEMO_DATA'] = prevSeed;
    }
  });
});
