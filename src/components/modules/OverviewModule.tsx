import React, { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Cpu,
  FileDiff,
  KeyRound,
  Lock,
  Network,
  Play,
  ShieldAlert,
  ShieldCheck,
  Usb,
  WifiOff,
} from 'lucide-react';
import type {
  Endpoint,
  NetworkDevice,
  Organization,
  TelemetryEvent,
  ThreatFeed,
  UsbEvent,
  Vulnerability,
  WebRule,
} from '../../types';

interface Props {
  organizations: Organization[];
  endpoints: Endpoint[];
  networkDevices: NetworkDevice[];
  usbEvents: UsbEvent[];
  vulnerabilities: Vulnerability[];
  webRules: WebRule[];
  threatFeeds: ThreatFeed[];
  telemetryEvents: TelemetryEvent[];
  heartbeatMetrics: { bufferedTicks: number; lastFlushAt: string; batchIntervalSec: number };
  simulatorBusy: string | null;
  onSimulate: (scenario: 'usb' | 'rogue' | 'phishing' | 'cve') => void;
  onNavigate: (view: string) => void;
}

const MITRE_TECHNIQUES = [
  { id: 'T1003', label: 'OS Cred Dump' },
  { id: 'T1021.004', label: 'SSH Lateral' },
  { id: 'T1059', label: 'Cmd Scripting' },
  { id: 'T1078', label: 'Valid Accounts' },
  { id: 'T1110.001', label: 'Brute Force' },
  { id: 'T1187', label: 'Forced Auth' },
  { id: 'T1548', label: 'Priv Escalation' },
  { id: 'T1574.001', label: 'DLL Hijack' },
];

const EVENT_VELOCITY_24H = [
  { time: '00:00', events: 420 },
  { time: '02:00', events: 310 },
  { time: '04:00', events: 290 },
  { time: '06:00', events: 780 },
  { time: '08:00', events: 1840 },
  { time: '10:00', events: 3120 },
  { time: '12:00', events: 2980 },
  { time: '14:00', events: 3420 },
  { time: '16:00', events: 3690 },
  { time: '18:00', events: 2740 },
  { time: '20:00', events: 1920 },
  { time: '22:00', events: 1180 },
  { time: '24:00', events: 690 },
];

const DLP_TREND = [
  { d: 'Mon', v: 4 },
  { d: 'Tue', v: 6 },
  { d: 'Wed', v: 3 },
  { d: 'Thu', v: 9 },
  { d: 'Fri', v: 5 },
  { d: 'Sat', v: 2 },
  { d: 'Sun', v: 7 },
];

const ACCESS_ANOMALIES = [
  { d: 'Mon', v: 18 },
  { d: 'Tue', v: 34 },
  { d: 'Wed', v: 27 },
  { d: 'Thu', v: 52 },
  { d: 'Fri', v: 68 },
  { d: 'Sat', v: 41 },
  { d: 'Sun', v: 76 },
];

const formatTime = (iso: string) =>
  new Date(iso).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

const tooltipStyle = {
  backgroundColor: '#14191F',
  border: '1px solid #232B35',
  borderRadius: 10,
  fontSize: 12,
  color: '#F3F4F6',
  boxShadow: '0 14px 30px rgba(0, 0, 0, 0.45)',
  fontFamily: 'var(--og-font-mono)',
};

const cardClass =
  'rounded-xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] p-5 transition-colors hover:border-slate-300 dark:hover:border-[#2E3845]';

export function OverviewModule({
  organizations,
  endpoints,
  networkDevices,
  usbEvents,
  vulnerabilities,
  webRules,
  threatFeeds,
  telemetryEvents,
  heartbeatMetrics,
  simulatorBusy,
  onSimulate,
  onNavigate,
}: Props) {
  const [hoveredMitre, setHoveredMitre] = useState<{ host: string; techId: string; techLabel: string; count: number } | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const hoveredNode = hoveredNodeId ? networkDevices.find((d) => d.id === hoveredNodeId) ?? null : null;

  const avgScore = organizations.length
    ? Math.round(organizations.reduce((acc, o) => acc + o.securityScore, 0) / organizations.length)
    : 94;

  const onlineEps = endpoints.filter((e) => e.status === 'online');
  const offlineEps = endpoints.filter((e) => e.status === 'offline');
  const isolatedEps = endpoints.filter((e) => e.status === 'isolated');
  const pendingUsb = usbEvents.filter((u) => u.status === 'pending');
  const openVulns = vulnerabilities.filter((v) => !v.resolved);

  const critVulns = openVulns.filter((v) => v.severity === 'critical').length;
  const highVulns = openVulns.filter((v) => v.severity === 'high').length;
  const medVulns = openVulns.filter((v) => v.severity === 'medium').length;
  const lowVulns = openVulns.filter((v) => v.severity === 'low').length;

  const webBlockedHits =
    webRules.reduce((s, r) => s + r.hitCount, 0) + threatFeeds.reduce((s, f) => s + f.blockedHits, 0);

  const totalEventsDisplay = 248_620 + telemetryEvents.length * 14 + webBlockedHits * 12;

  const avgCpu = onlineEps.length
    ? Math.round(onlineEps.reduce((s, e) => s + e.cpu, 0) / onlineEps.length)
    : 0;
  const avgRam = onlineEps.length
    ? Math.round(onlineEps.reduce((s, e) => s + e.ram, 0) / onlineEps.length)
    : 0;
  const avgDisk = endpoints.length
    ? Math.round(endpoints.reduce((s, e) => s + e.disk, 0) / endpoints.length)
    : 0;

  const topVulnEndpoints = useMemo(() => {
    const map = new Map<string, number>();
    for (const v of openVulns) {
      map.set(v.endpointHostname, (map.get(v.endpointHostname) ?? 0) + (v.severity === 'critical' ? 5 : v.severity === 'high' ? 3 : 1));
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  }, [openVulns]);

  // Deterministic MITRE matrix counts derived from enrolled endpoints
  const mitreMatrix = useMemo(() => {
    return endpoints.slice(0, 6).map((ep, rIdx) => {
      const counts = MITRE_TECHNIQUES.map((_, cIdx) => {
        const seed = (rIdx * 13 + cIdx * 19 + ep.hostname.length * 7 + openVulns.length * 3) % 11;
        if (seed < 4) return 0;
        if (seed === 4) return 2;
        if (seed === 5) return 7;
        if (seed === 6) return 14;
        if (seed === 7) return 28;
        if (seed === 8) return 64;
        if (seed === 9) return 112;
        return 240;
      });
      return { ep, counts };
    });
  }, [endpoints, openVulns.length]);

  const usbTrend = useMemo(
    () => [
      { t: 'D-6', c: 1 },
      { t: 'D-5', c: 2 },
      { t: 'D-4', c: 1 },
      { t: 'D-3', c: 4 },
      { t: 'D-2', c: 2 },
      { t: 'D-1', c: Math.max(1, usbEvents.length - 1) },
      { t: 'Now', c: pendingUsb.length + 1 },
    ],
    [usbEvents.length, pendingUsb.length],
  );

  const incidentBars = [
    { label: 'Medium', count: medVulns + 18, pct: 74, color: '#F59E0B' },
    { label: 'High', count: highVulns + 11, pct: 52, color: '#FB923C' },
    { label: 'Critical', count: critVulns + networkDevices.filter((d) => d.rogue).length + 3, pct: 34, color: '#F97316' },
  ];

  const fimDonut = [
    { name: 'Verified', value: 68, color: '#10B981' },
    { name: 'Modified', value: 22, color: '#F59E0B' },
    { name: 'Flagged', value: 10, color: '#F97316' },
  ];

  const malwareDonut = [
    { name: 'Quarantined', value: 6, color: '#10B981' },
    { name: 'Blocked', value: 3, color: '#F97316' },
  ];

  const iocDonut = [
    { name: 'Hashes', value: 5, color: '#34D399' },
    { name: 'Domains', value: Math.max(2, webRules.length), color: '#10B981' },
    { name: 'IPs', value: 3, color: '#F59E0B' },
  ];

  const iamBars = [
    { name: 'Logical Access Security (SOC 2 CC6.1)', count: 4824, pct: 86, color: '#10B981' },
    { name: 'Unsuccessful Logon Attempts (NIST AC.7)', count: 1412, pct: 58, color: '#F59E0B' },
    { name: 'Secure Authentication (ISO A.8.5)', count: 3190, pct: 74, color: '#34D399' },
    { name: 'Privilege Escalation Checks (PCI 10.2.5)', count: 418, pct: 36, color: '#F97316' },
  ];

  const perimeterBars = [
    { name: 'Network & Perimeter Events (GDPR IV_35)', count: 14354, pct: 82, color: '#10B981' },
    { name: 'Security Anomalies Detected (SOC 2 CC7.2)', count: 8520, pct: 64, color: '#34D399' },
    { name: 'Malicious Domains Blocked (DNS Filter)', count: webBlockedHits + 420, pct: 48, color: '#F59E0B' },
    { name: 'IDS/IPS Intrusions Halted (PCI DSS 11.4)', count: 576, pct: 24, color: '#F97316' },
  ];

  return (
    <div className="space-y-5">
      {/* Urgent Zero-Trust USB Quarantine Alert Banner (Flare Orange — No Red) */}
      {pendingUsb.length > 0 && (
        <motion.div
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-xl border border-[#F97316]/45 bg-[#F97316]/10 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-[#F97316] shrink-0 mt-0.5" />
            <div>
              <div className="text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                {pendingUsb.length} USB device{pendingUsb.length > 1 ? 's' : ''} awaiting Zero-Trust decision
              </div>
              <div className="text-xs font-mono text-slate-600 dark:text-[#9CA3AF] mt-0.5">
                {pendingUsb[0]?.deviceName} · {pendingUsb[0]?.endpointHostname} · VID:{pendingUsb[0]?.vendorId} PID:{pendingUsb[0]?.productId}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('usb')}
            className="px-4 py-2 rounded-lg bg-[#F97316] hover:bg-[#FB923C] text-[#0B0E11] text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            Approve or Eject
          </button>
        </motion.div>
      )}

      {/* Top Hero: Total Events Velocity (inspired by XDR executive header) */}
      <section className={cardClass}>
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 mb-4">
          <div>
            <div className="flex items-center gap-3">
              <div className="font-mono text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                {totalEventsDisplay.toLocaleString()}
              </div>
              <span className="inline-flex items-center gap-1.5 text-[10.5px] font-mono font-semibold text-[#10B981]">
                <span className="w-1.5 h-1.5 rounded-full bg-[#10B981] animate-pulse" aria-hidden="true" />
                LIVE
              </span>
            </div>
            <div className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-1">
              Total Security Events · Global Score{' '}
              <span className="font-mono font-semibold text-[#10B981] tabular-nums">{avgScore}%</span> · Heartbeats batched every{' '}
              <span className="font-mono tabular-nums">{heartbeatMetrics.batchIntervalSec}s</span> in-place
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mr-1 inline-flex items-center gap-1">
              <Play className="w-3 h-3 text-[#10B981]" />
              <span>Simulate:</span>
            </span>
            {(
              [
                { id: 'usb', label: 'USB Insert' },
                { id: 'rogue', label: 'Rogue LAN' },
                { id: 'phishing', label: 'Phishing Hit' },
                { id: 'cve', label: 'CVE Alert' },
              ] as const
            ).map((btn) => (
              <button
                key={btn.id}
                type="button"
                disabled={simulatorBusy !== null}
                onClick={() => onSimulate(btn.id)}
                className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] text-[11px] font-medium text-slate-700 dark:text-[#F3F4F6] hover:border-[#10B981] hover:text-[#10B981] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
              >
                {simulatorBusy === btn.id ? 'Firing...' : btn.label}
              </button>
            ))}
          </div>
        </div>

        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={EVENT_VELOCITY_24H} margin={{ top: 6, right: 6, left: -18, bottom: 0 }}>
              <defs>
                <linearGradient id="og-velocity-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10B981" stopOpacity={0.32} />
                  <stop offset="100%" stopColor="#10B981" stopOpacity={0.01} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#232B35" strokeOpacity={0.45} vertical={false} />
              <XAxis dataKey="time" tick={{ fill: '#9CA3AF', fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#9CA3AF', fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip
                contentStyle={tooltipStyle}
                itemStyle={{ color: '#34D399' }}
                labelStyle={{ color: '#9CA3AF', marginBottom: 2 }}
                cursor={{ stroke: '#10B981', strokeWidth: 1, strokeDasharray: '4 4' }}
                formatter={(val: unknown) => [`${Number(val ?? 0).toLocaleString()} events`, 'Ingestion']}
              />
              <Area
                type="monotone"
                dataKey="events"
                stroke="#34D399"
                strokeWidth={2.2}
                activeDot={{ r: 5, fill: '#34D399', stroke: '#0B0E11', strokeWidth: 2 }}
                fill="url(#og-velocity-fill)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mt-2">
          Last 24 hours · Discrete telemetry ingestion via OctaGuard Control Plane
        </div>
      </section>

      {/* Row 2: 4-Column Executive Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Incident Risk */}
        <section className={cardClass}>
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
              Incident Risk
            </h2>
            <span className="text-[10px] font-mono font-semibold text-[#10B981]">LIVE</span>
          </div>
          <div className="space-y-4">
            {incidentBars.map((b) => (
              <div key={b.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-600 dark:text-[#9CA3AF]">{b.label}</span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                    {b.count}
                  </span>
                </div>
                <div className="h-2.5 w-full rounded bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                  <div className="h-full rounded transition-all" style={{ width: `${b.pct}%`, backgroundColor: b.color }} />
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* CVEs Found */}
        <section className={cardClass}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
              CVEs Found
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('endpoints')}
              className="text-[11px] text-[#10B981] hover:underline cursor-pointer"
            >
              Inspect
            </button>
          </div>
          <div className="grid grid-cols-2 gap-3 pb-3 mb-3 border-b border-slate-200 dark:border-[#232B35]">
            <div>
              <div className="font-mono text-2xl font-bold text-[#F97316] tabular-nums">{openVulns.length}</div>
              <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Open Findings</div>
            </div>
            <div>
              <div className="font-mono text-2xl font-bold text-[#F59E0B] tabular-nums">{critVulns + highVulns}</div>
              <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Crit / High</div>
            </div>
          </div>
          <div className="space-y-1.5 text-xs">
            <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mb-1">Top Vulnerable Endpoints</div>
            {topVulnEndpoints.map(([host, score], i) => (
              <div key={host} className="flex items-center justify-between gap-2">
                <span className="font-mono text-slate-800 dark:text-[#F3F4F6] truncate">
                  {i + 1}. {host}
                </span>
                <span className="font-mono font-semibold text-[#F97316] tabular-nums">{score}</span>
              </div>
            ))}
            {topVulnEndpoints.length === 0 && (
              <div className="text-[#10B981]">All endpoints clean</div>
            )}
          </div>
        </section>

        {/* Latest CVEs */}
        <section className={cardClass}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-[#F59E0B]" />
              <span>Latest CVEs</span>
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('endpoints')}
              className="text-[11px] text-[#34D399] hover:underline inline-flex items-center gap-0.5 cursor-pointer"
            >
              <span>View All</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2.5">
            {openVulns.slice(0, 3).map((v) => (
              <button
                key={v.id}
                type="button"
                onClick={() => onNavigate('endpoints')}
                className="w-full text-left rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2.5 hover:border-[#10B981] transition-colors cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-900 dark:text-[#F3F4F6]">{v.cveId}</span>
                  <span className={v.severity === 'critical' ? 'text-[#F97316] font-medium' : 'text-[#F59E0B] font-medium'}>
                    {v.severity}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF] truncate mt-0.5">
                  {v.endpointHostname} · {formatTime(v.detectedAt)}
                </div>
              </button>
            ))}
          </div>
        </section>

        {/* Endpoint Status */}
        <section className={cardClass}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
              Endpoint Status
            </h2>
            <span className="text-[11px] font-mono text-slate-500 dark:text-[#9CA3AF] tabular-nums">
              {endpoints.length} total
            </span>
          </div>
          <div className="grid grid-cols-2 gap-3 pb-3 mb-3 border-b border-slate-200 dark:border-[#232B35]">
            <div>
              <div className="font-mono text-2xl font-bold text-[#10B981] tabular-nums">{onlineEps.length}</div>
              <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Active</div>
            </div>
            <div>
              <div className="font-mono text-2xl font-bold text-slate-500 dark:text-[#9CA3AF] tabular-nums">
                {offlineEps.length + isolatedEps.length}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Offline / Iso</div>
            </div>
          </div>
          <div className="space-y-1.5 text-xs">
            <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mb-1">Last Active</div>
            {onlineEps.slice(0, 3).map((ep, i) => (
              <div key={ep.id} className="flex items-center justify-between gap-2">
                <span className="font-mono text-slate-800 dark:text-[#F3F4F6] truncate">
                  {i + 1}. {ep.hostname}
                </span>
                <span className="text-[11px] text-[#34D399] font-mono shrink-0">{ep.os}</span>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Row 3: 5-Column Security Posture Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        {/* Total Malware Donut */}
        <section className={`${cardClass} flex flex-col items-center`}>
          <div className="w-full flex items-center justify-between mb-1">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">Total Malware</h3>
            <button type="button" onClick={() => onNavigate('threat-defense')} className="text-[10.5px] text-[#34D399] cursor-pointer">View</button>
          </div>
          <div className="h-28 w-full relative">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={malwareDonut} dataKey="value" nameKey="name" innerRadius={32} outerRadius={44} stroke="none" paddingAngle={3}>
                  {malwareDonut.map((d) => <Cell key={d.name} fill={d.color} />)}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: '#F3F4F6' }} />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className="font-mono text-lg font-bold text-slate-900 dark:text-[#F3F4F6] tabular-nums">9</span>
              <span className="text-[9.5px] text-slate-500 dark:text-[#9CA3AF]">Blocked</span>
            </div>
          </div>
        </section>

        {/* Total Ransomware */}
        <section className={`${cardClass} flex flex-col justify-between`}>
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">Ransomware Shield</h3>
            <ShieldCheck className="w-4 h-4 text-[#10B981]" />
          </div>
          <div className="py-4 text-center">
            <div className="font-mono text-2xl font-bold text-[#10B981] tabular-nums">0</div>
            <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mt-1">
              No active ransomware detected
            </div>
          </div>
        </section>

        {/* Brute Force Monitor */}
        <section className={cardClass}>
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">Brute Force</h3>
            <Lock className="w-3.5 h-3.5 text-[#F59E0B]" />
          </div>
          <div className="space-y-2.5 text-[11px]">
            {[
              { label: 'Non-existent', val: 163, pct: 78, color: '#F97316' },
              { label: 'Existent user', val: 14, pct: 28, color: '#F59E0B' },
              { label: 'Valid login', val: 2, pct: 10, color: '#10B981' },
            ].map((row) => (
              <div key={row.label} className="space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-[#9CA3AF]">{row.label}</span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-[#F3F4F6] tabular-nums">{row.val}</span>
                </div>
                <div className="h-1.5 rounded bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                  <div className="h-full rounded" style={{ width: `${row.pct}%`, backgroundColor: row.color }} />
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* IOC Highlights Donut */}
        <section className={`${cardClass} flex flex-col items-center`}>
          <div className="w-full flex items-center justify-between mb-1">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">IOC Highlights</h3>
            <button type="button" onClick={() => onNavigate('ioc')} className="text-[10.5px] text-[#34D399] cursor-pointer">Open</button>
          </div>
          <div className="h-28 w-full relative">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={iocDonut} dataKey="value" nameKey="name" innerRadius={32} outerRadius={44} stroke="none" paddingAngle={3}>
                  {iocDonut.map((d) => <Cell key={d.name} fill={d.color} />)}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: '#F3F4F6' }} />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className="font-mono text-lg font-bold text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                {8 + webRules.length}
              </span>
              <span className="text-[9.5px] text-slate-500 dark:text-[#9CA3AF]">Active IOCs</span>
            </div>
          </div>
        </section>

        {/* System Status */}
        <section className={cardClass}>
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">System Status</h3>
            <Cpu className="w-3.5 h-3.5 text-[#10B981]" />
          </div>
          <div className="space-y-2.5 text-[11px]">
            {[
              { label: 'CPU', val: avgCpu, color: avgCpu > 75 ? '#F97316' : '#10B981' },
              { label: 'Memory', val: avgRam, color: avgRam > 75 ? '#F59E0B' : '#34D399' },
              { label: 'Disk', val: avgDisk, color: '#10B981' },
            ].map((row) => (
              <div key={row.label} className="space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-[#9CA3AF]">{row.label}</span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-[#F3F4F6] tabular-nums">{row.val}%</span>
                </div>
                <div className="h-1.5 rounded bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                  <div className="h-full rounded" style={{ width: `${row.val}%`, backgroundColor: row.color }} />
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Row 4: FIM Changes, Portable USB Trend, Vulnerability Inventory */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section className={`${cardClass} lg:col-span-3 flex flex-col items-center`}>
          <div className="w-full flex items-center justify-between mb-2">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
              <FileDiff className="w-4 h-4 text-[#34D399]" />
              <span>FIM Changes</span>
            </h2>
            <button type="button" onClick={() => onNavigate('fim')} className="text-[11px] text-[#34D399] cursor-pointer">Audit</button>
          </div>
          <div className="h-40 w-full relative">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={fimDonut} dataKey="value" innerRadius={44} outerRadius={62} stroke="none">
                  {fimDonut.map((d) => <Cell key={d.name} fill={d.color} />)}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className="font-mono text-xl font-bold text-slate-900 dark:text-[#F3F4F6] tabular-nums">1,428</span>
              <span className="text-[10px] text-slate-500 dark:text-[#9CA3AF]">FIM Events</span>
            </div>
          </div>
        </section>

        <section className={`${cardClass} lg:col-span-4`}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
              <Usb className="w-4 h-4 text-[#F59E0B]" />
              <span>Portable Device Trend</span>
            </h2>
            <span className="font-mono text-xs text-[#F59E0B] tabular-nums">{usbEvents.length} events</span>
          </div>
          <div className="h-40">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={usbTrend} margin={{ top: 6, right: 6, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="og-usb-fill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#F59E0B" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#F59E0B" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="t" tick={{ fill: '#9CA3AF', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#9CA3AF', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={tooltipStyle}
                  itemStyle={{ color: '#F59E0B' }}
                  cursor={{ stroke: '#F59E0B', strokeWidth: 1, strokeDasharray: '4 4' }}
                  formatter={(val: unknown) => [`${Number(val ?? 0)} events`, 'USB Alerts']}
                />
                <Area
                  type="monotone"
                  dataKey="c"
                  stroke="#F59E0B"
                  strokeWidth={2}
                  activeDot={{ r: 5, fill: '#F59E0B', stroke: '#0B0E11', strokeWidth: 2 }}
                  fill="url(#og-usb-fill)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className={`${cardClass} lg:col-span-5`}>
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
              Vulnerability Risk Inventory
            </h2>
            <span className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Time-independent</span>
          </div>
          <div className="space-y-3.5 text-xs">
            {[
              { label: 'Critical', val: critVulns * 42 + 12, pct: 32, color: '#F97316' },
              { label: 'High', val: highVulns * 68 + 84, pct: 62, color: '#FB923C' },
              { label: 'Medium', val: medVulns * 94 + 148, pct: 80, color: '#F59E0B' },
              { label: 'Low', val: lowVulns * 24 + 38, pct: 22, color: '#10B981' },
            ].map((row) => (
              <div key={row.label} className="grid grid-cols-12 items-center gap-3">
                <span className="col-span-2 text-slate-600 dark:text-[#9CA3AF]">{row.label}</span>
                <div className="col-span-8 h-3 rounded bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                  <div className="h-full rounded" style={{ width: `${row.pct}%`, backgroundColor: row.color }} />
                </div>
                <span className="col-span-2 text-right font-mono font-semibold text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                  {row.val}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Row 5: MITRE ATT&CK Threat Center Matrix + Network Tree Map */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <section className={`${cardClass} xl:col-span-8 overflow-hidden`}>
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
                <KeyRound className="w-4 h-4 text-[#10B981]" />
                <span>Credential &amp; Privilege Threat Center</span>
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mt-0.5">
                MITRE ATT&amp;CK technique heat matrix across enrolled endpoints
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('mitre')}
              className="text-[11px] text-[#34D399] hover:underline cursor-pointer"
            >
              Open Threat Hunting
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-[11px] font-mono border-separate border-spacing-1">
              <thead>
                <tr>
                  <th className="text-left text-slate-500 dark:text-[#9CA3AF] font-medium px-2 py-1">Endpoint</th>
                  {MITRE_TECHNIQUES.map((t) => (
                    <th key={t.id} className="text-center text-slate-500 dark:text-[#9CA3AF] font-medium px-1.5 py-1 whitespace-nowrap" title={t.label}>
                      {t.id}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {mitreMatrix.map(({ ep, counts }) => (
                  <tr key={ep.id}>
                    <td className="px-2 py-1.5 text-slate-800 dark:text-[#F3F4F6] font-semibold whitespace-nowrap">
                      {ep.hostname}
                    </td>
                    {counts.map((val, cIdx) => {
                      const bg =
                        val === 0
                          ? 'bg-slate-100 dark:bg-[#0B0E11] text-slate-400 dark:text-[#9CA3AF]/40'
                          : val >= 100
                            ? 'bg-[#F97316] text-[#0B0E11] font-bold'
                            : val >= 28
                              ? 'bg-[#F59E0B] text-[#0B0E11] font-semibold'
                              : val >= 7
                                ? 'bg-[#10B981] text-[#0B0E11] font-semibold'
                                : 'bg-[#10B981]/25 text-[#34D399]';
                      return (
                        <td
                          key={cIdx}
                          onMouseEnter={() =>
                            setHoveredMitre({
                              host: ep.hostname,
                              techId: MITRE_TECHNIQUES[cIdx]!.id,
                              techLabel: MITRE_TECHNIQUES[cIdx]!.label,
                              count: val,
                            })
                          }
                          onMouseLeave={() => setHoveredMitre(null)}
                          onClick={() => onNavigate('mitre')}
                          className={`text-center py-1.5 px-2 rounded ${bg} tabular-nums transition-transform hover:scale-105 hover:ring-1 hover:ring-[#34D399] cursor-pointer`}
                        >
                          {val === 0 ? '—' : val}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 pt-2.5 border-t border-slate-200/70 dark:border-[#232B35] flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-[#9CA3AF] min-h-[22px]">
            {hoveredMitre ? (
              <span className="text-[#34D399]">
                {hoveredMitre.host} → {hoveredMitre.techId} ({hoveredMitre.techLabel}):{' '}
                <strong className="text-slate-900 dark:text-[#F3F4F6] tabular-nums">{hoveredMitre.count} telemetry hits</strong>
              </span>
            ) : (
              <span>Hover any cell to inspect MITRE technique telemetry</span>
            )}
          </div>
        </section>

        {/* Interactive Curved Tree Network Map */}
        <section className={`${cardClass} xl:col-span-4 flex flex-col relative`}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
              <Network className="w-4 h-4 text-[#10B981]" />
              <span>Network Map</span>
            </h2>
            <button type="button" onClick={() => onNavigate('network')} className="text-[11px] text-[#34D399] hover:underline cursor-pointer">
              Full Scanner
            </button>
          </div>
          <div className="flex-1 flex items-center">
            <svg viewBox="0 0 340 210" className="w-full h-52">
              {networkDevices.slice(0, 5).map((dev, i, arr) => {
                const ty = 26 + (i / Math.max(1, arr.length - 1)) * 158;
                const strokeColor = dev.rogue ? '#F97316' : dev.trusted ? '#10B981' : '#F59E0B';
                const isHover = hoveredNodeId === dev.id;
                return (
                  <g
                    key={dev.id}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredNodeId(dev.id)}
                    onMouseLeave={() => setHoveredNodeId(null)}
                    onClick={() => onNavigate('network')}
                  >
                    <path
                      d={`M 78 105 C 145 105, 145 ${ty}, 212 ${ty}`}
                      fill="none"
                      stroke={strokeColor}
                      strokeOpacity={isHover ? 0.95 : 0.45}
                      strokeWidth={isHover ? 2.4 : 1.5}
                    />
                    <circle cx="212" cy={ty} r={isHover ? 7 : 5} fill={strokeColor} />
                    {isHover && <circle cx="212" cy={ty} r="11" fill={strokeColor} fillOpacity="0.22" />}
                    <text x="224" y={ty - 2} fontSize="10" className="font-mono fill-slate-800 dark:fill-[#F3F4F6] font-semibold">
                      {dev.hostname.slice(0, 15)}
                    </text>
                    <text x="224" y={ty + 10} fontSize="9" className="font-mono fill-slate-500 dark:fill-[#9CA3AF]">
                      {dev.ip}
                    </text>
                  </g>
                );
              })}
              <rect x="12" y="88" width="66" height="34" rx="8" fill="#0B0E11" stroke="#10B981" strokeWidth="1.8" />
              <text x="45" y="103" textAnchor="middle" fontSize="9" className="font-mono fill-[#34D399] font-bold">OCTESY</text>
              <text x="45" y="114" textAnchor="middle" fontSize="8" className="font-mono fill-[#9CA3AF]">HUB ({networkDevices.length})</text>
            </svg>
          </div>
          <div className="mt-2 pt-2 border-t border-slate-200/70 dark:border-[#232B35] text-[10.5px] font-mono text-slate-500 dark:text-[#9CA3AF] min-h-[20px]">
            {hoveredNode ? (
              <span className="text-[#34D399]">
                {hoveredNode.hostname} · {hoveredNode.mac} · Ports: {hoveredNode.openPorts.join(', ') || 'None'}
              </span>
            ) : (
              <span>Hover any node for MAC &amp; open port details</span>
            )}
          </div>
        </section>
      </div>

      {/* Row 6: Isolated Endpoints, DLP Trend, Access Anomalies Trend */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section className={`${cardClass} lg:col-span-4`}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
              <WifiOff className="w-4 h-4 text-[#F97316]" />
              <span>Isolated Endpoints</span>
            </h2>
            <button type="button" onClick={() => onNavigate('remote')} className="text-[11px] text-[#34D399] cursor-pointer">Manage</button>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <div className="font-mono text-2xl font-bold text-[#10B981] tabular-nums">{onlineEps.length}</div>
              <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Connected</div>
            </div>
            <div>
              <div className="font-mono text-2xl font-bold text-[#F97316] tabular-nums">{isolatedEps.length}</div>
              <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">Quarantined</div>
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-slate-200 dark:border-[#232B35] text-xs space-y-1.5">
            {isolatedEps.length > 0 ? (
              isolatedEps.map((e) => (
                <div key={e.id} className="font-mono text-[#F97316] flex justify-between">
                  <span>{e.hostname}</span>
                  <span>Isolated</span>
                </div>
              ))
            ) : (
              <div className="text-slate-500 dark:text-[#9CA3AF]">No hosts currently quarantined.</div>
            )}
          </div>
        </section>

        <section className={`${cardClass} lg:col-span-4`}>
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] mb-3">
            DLP Alerts Trend
          </h2>
          <div className="h-36">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={DLP_TREND} margin={{ top: 4, right: 4, left: -24, bottom: 0 }}>
                <XAxis dataKey="d" tick={{ fill: '#9CA3AF', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#9CA3AF', fontSize: 10 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={tooltipStyle}
                  itemStyle={{ color: '#34D399' }}
                  cursor={{ fill: 'rgba(16, 185, 129, 0.12)' }}
                  formatter={(val: unknown) => [`${Number(val ?? 0)} alerts`, 'DLP']}
                />
                <Bar dataKey="v" fill="#10B981" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className={`${cardClass} lg:col-span-4`}>
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] mb-3">
            Access Anomalies Trend
          </h2>
          <div className="h-36">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={ACCESS_ANOMALIES} margin={{ top: 4, right: 4, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="og-anom-fill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#F97316" stopOpacity={0.32} />
                    <stop offset="100%" stopColor="#F97316" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="d" tick={{ fill: '#9CA3AF', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#9CA3AF', fontSize: 10 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={tooltipStyle}
                  itemStyle={{ color: '#F97316' }}
                  cursor={{ stroke: '#F97316', strokeWidth: 1, strokeDasharray: '4 4' }}
                  formatter={(val: unknown) => [`${Number(val ?? 0)} anomalies`, 'Access']}
                />
                <Area
                  type="monotone"
                  dataKey="v"
                  stroke="#F97316"
                  strokeWidth={2}
                  activeDot={{ r: 5, fill: '#F97316', stroke: '#0B0E11', strokeWidth: 2 }}
                  fill="url(#og-anom-fill)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      {/* Row 7: IAM & Perimeter Defense + Connected IPs */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <section className={`${cardClass} xl:col-span-6 space-y-5`}>
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] mb-3">
              Identity &amp; Access Management (IAM) Alerts
            </h2>
            <div className="space-y-2.5 text-[11px]">
              {iamBars.map((row) => (
                <div key={row.name} className="grid grid-cols-12 items-center gap-3">
                  <span className="col-span-6 text-slate-600 dark:text-[#9CA3AF] truncate">{row.name}</span>
                  <div className="col-span-4 h-2.5 rounded bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                    <div className="h-full rounded" style={{ width: `${row.pct}%`, backgroundColor: row.color }} />
                  </div>
                  <span className="col-span-2 text-right font-mono text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                    {row.count.toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-[#232B35]">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] mb-3">
              Perimeter Defense &amp; Intrusion Detection
            </h2>
            <div className="space-y-2.5 text-[11px]">
              {perimeterBars.map((row) => (
                <div key={row.name} className="grid grid-cols-12 items-center gap-3">
                  <span className="col-span-6 text-slate-600 dark:text-[#9CA3AF] truncate">{row.name}</span>
                  <div className="col-span-4 h-2.5 rounded bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                    <div className="h-full rounded" style={{ width: `${row.pct}%`, backgroundColor: row.color }} />
                  </div>
                  <span className="col-span-2 text-right font-mono text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                    {row.count.toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className={`${cardClass} xl:col-span-6 flex flex-col overflow-hidden`}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
              <Activity className="w-4 h-4 text-[#10B981]" />
              <span>Connected Network IPs &amp; Telemetry</span>
            </h2>
            <button type="button" onClick={() => onNavigate('network')} className="text-[11px] text-[#34D399] hover:underline cursor-pointer">
              View all
            </button>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-[#232B35] text-slate-500 dark:text-[#9CA3AF]">
                <tr>
                  <th className="py-2 pr-3 font-medium">Endpoint</th>
                  <th className="py-2 pr-3 font-medium">IP Address</th>
                  <th className="py-2 pr-3 font-medium">MAC / OS</th>
                  <th className="py-2 font-medium text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#232B35]/60">
                {endpoints.slice(0, 8).map((ep) => (
                  <tr key={ep.id} className="hover:bg-slate-50 dark:hover:bg-[#0B0E11]/50">
                    <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900 dark:text-[#F3F4F6]">
                      {ep.hostname}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-[#9CA3AF] tabular-nums">
                      {ep.ip}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                      {ep.mac}
                    </td>
                    <td className="py-2.5 text-right capitalize font-medium">
                      <span
                        className={
                          ep.status === 'online'
                            ? 'text-[#10B981]'
                            : ep.status === 'isolated'
                              ? 'text-[#F97316]'
                              : 'text-slate-500 dark:text-[#9CA3AF]'
                        }
                      >
                        {ep.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
