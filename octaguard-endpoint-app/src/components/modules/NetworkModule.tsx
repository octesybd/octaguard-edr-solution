import React, { useEffect, useState } from 'react';
import {
  AlertOctagon,
  Camera,
  CheckCircle2,
  Laptop,
  Network,
  Printer,
  Radar,
  Router,
  Search,
  Server,
  Shield,
} from 'lucide-react';
import type { NetworkDevice, Organization } from '../../types';
import { apiFetch } from '../../lib/api';
import { OctaLoader } from '../OctaGuardLogo';

interface Props {
  devices: NetworkDevice[];
  activeOrg: Organization | null;
  onRefresh: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

const getCategoryIcon = (cat: NetworkDevice['category']) => {
  switch (cat) {
    case 'router':
      return Router;
    case 'firewall':
      return Shield;
    case 'server':
      return Server;
    case 'printer':
      return Printer;
    case 'camera':
      return Camera;
    case 'rogue':
    case 'unknown':
      return AlertOctagon;
    default:
      return Laptop;
  }
};

export function NetworkModule({ devices, activeOrg, onRefresh, onToast }: Props) {
  const [scanning, setScanning] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [cidrInput, setCidrInput] = useState(activeOrg?.subnet ?? '192.168.1.0/24');
  const [registerEndpoints, setRegisterEndpoints] = useState(true);
  const [localInterfaces, setLocalInterfaces] = useState<Array<{ name: string; address: string; suggestedCidr: string }>>([]);
  const [lastDiscovery, setLastDiscovery] = useState<{
    subnet: string;
    scannedHosts: number;
    discoveredCount: number;
    addedDevices: number;
    addedEndpoints: number;
    durationMs: number;
    categoryCounts: Record<string, number>;
  } | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'rogue' | 'trusted'>('all');
  const [auditingId, setAuditingId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiFetch<{ interfaces: Array<{ name: string; address: string; suggestedCidr: string }> }>('/api/network/interfaces')
      .then((res) => {
        if (!active) return;
        setLocalInterfaces(res.interfaces ?? []);
        if (!activeOrg?.subnet && res.interfaces?.[0]?.suggestedCidr) {
          setCidrInput(res.interfaces[0].suggestedCidr);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [activeOrg?.subnet]);

  const handleDiscoverLan = async () => {
    setDiscovering(true);
    setLastDiscovery(null);
    try {
      const res = await apiFetch<{
        subnet: string;
        scannedHosts: number;
        discoveredCount: number;
        addedDevices: number;
        addedEndpoints: number;
        durationMs: number;
        categoryCounts: Record<string, number>;
      }>('/api/network/discover', {
        method: 'POST',
        body: JSON.stringify({
          orgId: activeOrg?.id ?? 'all',
          cidr: cidrInput.trim(),
          registerEndpoints,
        }),
      });
      setLastDiscovery(res);
      onRefresh();
      onToast(
        `Discovered ${res.discoveredCount} live host(s) on ${res.subnet} (${res.addedDevices} new, ${res.addedEndpoints} endpoints added)`,
        res.discoveredCount > 0 ? 'success' : 'warning',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'LAN auto-discovery failed.', 'danger');
    } finally {
      setDiscovering(false);
    }
  };

  const filtered = devices.filter((d) => {
    if (filter === 'rogue' && !d.rogue) return false;
    if (filter === 'trusted' && !d.trusted) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      d.ip.includes(q) ||
      d.mac.toLowerCase().includes(q) ||
      d.hostname.toLowerCase().includes(q) ||
      d.vendor.toLowerCase().includes(q)
    );
  });

  const handleScanNow = async () => {
    setScanning(true);
    try {
      const res = await apiFetch<{ subnet: string; scannedCount: number }>('/api/network/scan', {
        method: 'POST',
        body: JSON.stringify({ orgId: activeOrg?.id ?? 'all' }),
      });
      window.setTimeout(() => {
        setScanning(false);
        onRefresh();
        onToast(`Subnet sweep complete: ${res.scannedCount} hosts checked on ${res.subnet}`, 'success');
      }, 900);
    } catch (err) {
      setScanning(false);
      onToast(err instanceof Error ? err.message : 'Scan failed.', 'danger');
    }
  };

  const handleDeviceAction = async (device: NetworkDevice, action: 'trust' | 'flag_rogue') => {
    setBusyId(device.id);
    try {
      await apiFetch(`/api/network/devices/${device.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ action }),
      });
      onRefresh();
      onToast(
        action === 'trust' ? `${device.hostname} marked Trusted` : `${device.hostname} flagged as Rogue`,
        action === 'trust' ? 'success' : 'warning',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Update failed.', 'danger');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeepAudit = async (device: NetworkDevice) => {
    setAuditingId(device.id);
    try {
      const res = await apiFetch<{ device: NetworkDevice }>(`/api/network/devices/${device.id}/audit`, {
        method: 'POST',
      });
      onRefresh();
      onToast(res.device.lastAuditSummary ?? 'Deep port audit completed.', 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Deep audit failed.', 'danger');
    } finally {
      setAuditingId(null);
    }
  };

  const centerX = 320;
  const centerY = 128;
  const radiusX = 220;
  const radiusY = 92;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Network Infrastructure Scanner
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            ARP / ICMP / TCP probing · OS fingerprinting · Subnet{' '}
            <span className="font-mono">{activeOrg?.subnet ?? 'All monitored subnets'}</span>
          </p>
        </div>

        <button
          type="button"
          onClick={handleScanNow}
          disabled={scanning || discovering}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-[#8B5CF6] to-[#6366F1] text-white text-xs font-semibold hover:opacity-95 disabled:opacity-60 cursor-pointer whitespace-nowrap shadow-[0_0_16px_rgba(139,92,246,0.3)]"
        >
          <Radar className="w-4 h-4" />
          <span>{scanning ? 'Scanning Subnet...' : 'Refresh Known Hosts'}</span>
        </button>
      </div>

      {/* Real Safe RFC1918 LAN Auto-Discovery Bar */}
      <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white/95 dark:bg-[#12101C]/85 backdrop-blur-md p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Network className="w-4 h-4 text-[#6366F1]" />
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                Real LAN Subnet Auto-Discovery
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                Probes private company subnets (RFC1918 /24–/30) via ARP + TCP ports and classifies servers, workstations, printers, routers, cameras &amp; rogue hosts automatically.
              </p>
            </div>
          </div>
          {localInterfaces.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] font-mono text-slate-500 dark:text-[#948FA8]">
              <span>Server LAN:</span>
              {localInterfaces.map((iface) => (
                <button
                  key={`${iface.name}-${iface.address}`}
                  type="button"
                  onClick={() => setCidrInput(iface.suggestedCidr)}
                  className="px-2 py-0.5 rounded-md border border-[#6366F1]/35 bg-[#6366F1]/10 text-[#4F46E5] dark:text-[#818CF8] hover:bg-[#6366F1]/20 cursor-pointer"
                >
                  {iface.address} → {iface.suggestedCidr}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <input
            type="text"
            value={cidrInput}
            onChange={(e) => setCidrInput(e.target.value)}
            placeholder="192.168.1.0/24"
            aria-label="LAN subnet CIDR"
            className="w-52 rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 font-mono text-xs text-slate-900 dark:text-[#F3F2F8]"
          />
          <label className="inline-flex items-center gap-2 text-[11.5px] text-slate-600 dark:text-[#948FA8] cursor-pointer">
            <input
              type="checkbox"
              checked={registerEndpoints}
              onChange={(e) => setRegisterEndpoints(e.target.checked)}
              className="accent-[#8B5CF6]"
            />
            <span>Also add discovered servers &amp; workstations to Endpoints</span>
          </label>
          <button
            type="button"
            disabled={discovering || !cidrInput.trim()}
            onClick={() => void handleDiscoverLan()}
            className="ml-auto inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-[#6366F1]/55 bg-[#6366F1]/15 hover:bg-[#6366F1]/25 text-[#4F46E5] dark:text-[#818CF8] font-semibold disabled:opacity-50 cursor-pointer whitespace-nowrap"
          >
            <Radar className={`w-3.5 h-3.5 ${discovering ? 'animate-spin' : ''}`} />
            <span>{discovering ? 'Probing Subnet...' : 'Discover & Classify LAN'}</span>
          </button>
        </div>

        {lastDiscovery && (
          <div className="rounded-lg border border-[#8B5CF6]/35 bg-[#8B5CF6]/10 px-3.5 py-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-slate-700 dark:text-[#F3F2F8]">
            <span className="text-[#7C3AED] dark:text-[#A78BFA] font-semibold">
              {lastDiscovery.discoveredCount} live / {lastDiscovery.scannedHosts} scanned ({lastDiscovery.durationMs}ms)
            </span>
            <span>+{lastDiscovery.addedDevices} net device(s)</span>
            <span>+{lastDiscovery.addedEndpoints} endpoint(s)</span>
            {Object.entries(lastDiscovery.categoryCounts).map(([cat, count]) => (
              <span key={cat} className="text-slate-500 dark:text-[#948FA8]">
                {cat}: <strong className="text-slate-800 dark:text-[#F3F2F8]">{count}</strong>
              </span>
            ))}
          </div>
        )}
      </section>

      {/* Visual Topology Map */}
      <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
            Live LAN Topology Graph
          </h2>
          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {devices.length} hosts · {devices.filter((d) => d.rogue).length} rogue
          </div>
        </div>

        {scanning ? (
          <div className="py-8 flex justify-center">
            <OctaLoader label="Running ARP sweep & TCP port fingerprinting..." size={108} />
          </div>
        ) : (
          <div className="w-full overflow-x-auto">
            <svg viewBox="0 0 640 256" className="w-full max-w-4xl mx-auto h-60">
              {/* Subnet concentric rings */}
              <ellipse cx={centerX} cy={centerY} rx={radiusX} ry={radiusY} fill="none" stroke="currentColor" className="text-slate-200 dark:text-[#262238]" strokeDasharray="4 5" />
              <ellipse cx={centerX} cy={centerY} rx={radiusX * 0.55} ry={radiusY * 0.55} fill="none" stroke="currentColor" className="text-slate-200 dark:text-[#262238]" />

              {/* Connection spokes */}
              {devices.slice(0, 8).map((dev, idx, arr) => {
                const angle = (idx / Math.max(1, arr.length)) * Math.PI * 2 - Math.PI / 2;
                const nx = centerX + Math.cos(angle) * radiusX;
                const ny = centerY + Math.sin(angle) * radiusY;
                return (
                  <g key={dev.id}>
                    <line
                      x1={centerX}
                      y1={centerY}
                      x2={nx}
                      y2={ny}
                      stroke={dev.rogue ? '#EF4444' : '#8B5CF6'}
                      strokeOpacity={dev.rogue ? 0.85 : 0.42}
                      strokeWidth={dev.rogue ? 1.8 : 1.2}
                      strokeDasharray={dev.rogue ? '5 4' : undefined}
                    />
                    <circle
                      cx={nx}
                      cy={ny}
                      r={14}
                      fill={dev.rogue ? '#450A0A' : dev.trusted ? '#022C22' : '#451A03'}
                      stroke={dev.rogue ? '#EF4444' : dev.trusted ? '#10B981' : '#F59E0B'}
                      strokeWidth={1.8}
                    />
                    <text
                      x={nx}
                      y={ny + 3.5}
                      textAnchor="middle"
                      fontSize="9"
                      className="font-mono fill-white font-semibold"
                    >
                      {dev.category.slice(0, 3).toUpperCase()}
                    </text>
                    <text
                      x={nx}
                      y={ny + 28}
                      textAnchor="middle"
                      fontSize="10"
                      className="font-mono fill-slate-600 dark:fill-slate-300"
                    >
                      {dev.ip}
                    </text>
                  </g>
                );
              })}

              {/* Central gateway probe hub */}
              <polygon
                points={`${centerX - 16},${centerY - 26} ${centerX + 16},${centerY - 26} ${centerX + 26},${centerY - 12} ${centerX + 26},${centerY + 12} ${centerX + 16},${centerY + 26} ${centerX - 16},${centerY + 26} ${centerX - 26},${centerY + 12} ${centerX - 26},${centerY - 12}`}
                fill="#12101C"
                stroke="#8B5CF6"
                strokeWidth="2"
              />
              <text x={centerX} y={centerY - 2} textAnchor="middle" fontSize="9.5" className="font-mono fill-[#A78BFA] font-semibold">
                OCTA
              </text>
              <text x={centerX} y={centerY + 10} textAnchor="middle" fontSize="8.5" className="font-mono fill-slate-300">
                PROBE
              </text>
            </svg>
          </div>
        )}
      </section>

      {/* Filter Toolbar + Inventory Table */}
      <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-[#262238] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#09080F] w-fit">
            {(
              [
                { id: 'all', label: 'All Hosts' },
                { id: 'rogue', label: 'Rogue / Alert' },
                { id: 'trusted', label: 'Trusted' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                  filter === tab.id
                    ? 'bg-white dark:bg-[#12101C] text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search IP, MAC, vendor..."
              className="w-full rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] pl-8 pr-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/30"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-[#262238] text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-5 py-3 font-medium">Device</th>
                <th className="px-5 py-3 font-medium">IP / MAC</th>
                <th className="px-5 py-3 font-medium">Vendor / OS</th>
                <th className="px-5 py-3 font-medium">Open Ports</th>
                <th className="px-5 py-3 font-medium">Risk</th>
                <th className="px-5 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-[#262238]">
              {filtered.map((dev) => {
                const Icon = getCategoryIcon(dev.category);
                return (
                  <React.Fragment key={dev.id}>
                    <tr className="hover:bg-slate-50 dark:hover:bg-slate-800/35">
                      <td className="px-5 py-3">
                        <div className="flex items-center gap-2.5">
                          <Icon
                            className={`w-4 h-4 shrink-0 ${
                              dev.rogue ? 'text-[#FCA5A5]' : 'text-slate-500 dark:text-slate-400'
                            }`}
                          />
                          <div>
                            <div className="font-semibold text-slate-900 dark:text-slate-100">
                              {dev.hostname}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 capitalize">
                              {dev.category} · {dev.trusted ? 'Trusted' : dev.rogue ? 'Rogue' : 'Unverified'}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-5 py-3 font-mono">
                        <div className="text-slate-900 dark:text-slate-100 tabular-nums">{dev.ip}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">{dev.mac}</div>
                      </td>
                      <td className="px-5 py-3">
                        <div className="text-slate-800 dark:text-slate-200">{dev.vendor}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">{dev.osGuess}</div>
                      </td>
                      <td className="px-5 py-3 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                        {dev.openPorts.join(', ') || 'None'}
                      </td>
                      <td className="px-5 py-3 font-medium capitalize">
                        <span
                          className={
                            dev.riskLevel === 'critical'
                              ? 'text-[#DC2626] dark:text-[#FCA5A5]'
                              : dev.riskLevel === 'high'
                                ? 'text-[#F59E0B] dark:text-[#F59E0B]'
                                : dev.riskLevel === 'medium'
                                  ? 'text-[#10B981] dark:text-[#34D399]'
                                  : 'text-[#10B981] dark:text-[#34D399]'
                          }
                        >
                          {dev.riskLevel}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {!dev.trusted && (
                            <button
                              type="button"
                              disabled={busyId === dev.id}
                              onClick={() => handleDeviceAction(dev, 'trust')}
                              className="px-2.5 py-1.5 rounded-md border border-[#10B981]/40 text-[#10B981] dark:text-[#34D399] hover:bg-[#8B5CF6]/10 text-[11px] font-medium cursor-pointer whitespace-nowrap"
                            >
                              Mark Trusted
                            </button>
                          )}
                          {!dev.rogue && (
                            <button
                              type="button"
                              disabled={busyId === dev.id}
                              onClick={() => handleDeviceAction(dev, 'flag_rogue')}
                              className="px-2.5 py-1.5 rounded-md border border-[#EF4444]/30 text-[#DC2626] dark:text-[#FCA5A5] hover:bg-[#FEE2E2] dark:hover:bg-[#450A0A]/90 text-[11px] font-medium cursor-pointer whitespace-nowrap"
                            >
                              Flag Rogue
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={auditingId === dev.id}
                            onClick={() => handleDeepAudit(dev)}
                            className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-[#262238] text-slate-700 dark:text-slate-200 hover:border-[#8B5CF6]/50 text-[11px] font-medium cursor-pointer whitespace-nowrap"
                          >
                            {auditingId === dev.id ? 'Auditing...' : 'Deep Audit'}
                          </button>
                        </div>
                      </td>
                    </tr>
                    {dev.lastAuditSummary && (
                      <tr className="bg-slate-50/70 dark:bg-[#09080F]/60">
                        <td colSpan={6} className="px-5 py-2.5 text-[11px] text-slate-600 dark:text-slate-300 font-mono">
                          <CheckCircle2 className="w-3.5 h-3.5 inline mr-1.5 text-[#10B981]" />
                          {dev.lastAuditSummary}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-slate-500 dark:text-slate-400">
                    No network devices match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
