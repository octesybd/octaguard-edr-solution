import React, { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
} from 'recharts';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Eye,
  EyeOff,
  GripVertical,
  KeyRound,
  LayoutGrid,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Wrench,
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
import { apiFetch } from '../../lib/api';
import { TopographicMeshMap, type TerrainZoneNode } from '../TopographicMeshMap';

interface Props {
  userId?: string;
  userName?: string;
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
  canRemediate?: boolean;
  onRefresh?: () => void;
  onToast?: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
  onSimulate: (scenario: 'usb' | 'rogue' | 'phishing' | 'cve') => void;
  onNavigate: (view: string) => void;
}

type WidgetId =
  | 'kpis_strip'
  | 'posture_gauges'
  | 'topology_map'
  | 'remediation_queue'
  | 'defense_coverage'
  | 'ingestion_bar'
  | 'severity_wave'
  | 'recent_activity'
  | 'posture_matrix'
  | 'operations_strip'
  | 'mitre_deepdive';

type WidgetSpan = 3 | 4 | 6 | 8 | 12;

interface DashboardWidgetConfig {
  id: WidgetId;
  title: string;
  span: WidgetSpan;
  visible: boolean;
}

const SPAN_ORDER: WidgetSpan[] = [3, 4, 6, 8, 12];
const SPAN_LABELS: Record<WidgetSpan, string> = {
  3: '1/4',
  4: '1/3',
  6: '1/2',
  8: '2/3',
  12: 'Full',
};
const SPAN_CLASS: Record<WidgetSpan, string> = {
  3: 'xl:col-span-3',
  4: 'xl:col-span-4',
  6: 'xl:col-span-6',
  8: 'xl:col-span-8',
  12: 'xl:col-span-12',
};

const DEFAULT_DASHBOARD_LAYOUT: DashboardWidgetConfig[] = [
  { id: 'kpis_strip', title: 'Top KPI Strip', span: 12, visible: true },
  { id: 'posture_gauges', title: 'Security & Posture Gauges', span: 3, visible: true },
  { id: 'topology_map', title: 'Environment Topology Map', span: 6, visible: true },
  { id: 'remediation_queue', title: 'Automated Fixes Queue', span: 3, visible: true },
  { id: 'defense_coverage', title: 'Defense Coverage Bars', span: 3, visible: true },
  { id: 'ingestion_bar', title: 'Telemetry Ingestion Bars', span: 3, visible: true },
  { id: 'severity_wave', title: 'Threat Severity Index', span: 3, visible: true },
  { id: 'recent_activity', title: 'Recent Activity Feed', span: 3, visible: true },
  { id: 'posture_matrix', title: 'Posture Matrix by Layer', span: 4, visible: true },
  { id: 'operations_strip', title: 'Operations Overview', span: 8, visible: true },
  { id: 'mitre_deepdive', title: 'MITRE ATT&CK / Connected IPs', span: 12, visible: true },
];

const LAYOUT_PRESETS: Record<'soc' | 'compact' | 'executive', { label: string; config: DashboardWidgetConfig[] }> = {
  soc: {
    label: 'SOC Default',
    config: DEFAULT_DASHBOARD_LAYOUT,
  },
  compact: {
    label: 'Compact Grid',
    config: [
      { id: 'kpis_strip', title: 'Top KPI Strip', span: 12, visible: true },
      { id: 'remediation_queue', title: 'Automated Fixes Queue', span: 4, visible: true },
      { id: 'recent_activity', title: 'Recent Activity Feed', span: 4, visible: true },
      { id: 'defense_coverage', title: 'Defense Coverage Bars', span: 4, visible: true },
      { id: 'severity_wave', title: 'Threat Severity Index', span: 6, visible: true },
      { id: 'ingestion_bar', title: 'Telemetry Ingestion Bars', span: 6, visible: true },
      { id: 'posture_gauges', title: 'Security & Posture Gauges', span: 4, visible: true },
      { id: 'operations_strip', title: 'Operations Overview', span: 8, visible: true },
      { id: 'topology_map', title: 'Environment Topology Map', span: 12, visible: true },
      { id: 'posture_matrix', title: 'Posture Matrix by Layer', span: 6, visible: true },
      { id: 'mitre_deepdive', title: 'MITRE ATT&CK / Connected IPs', span: 6, visible: true },
    ],
  },
  executive: {
    label: 'Executive',
    config: [
      { id: 'kpis_strip', title: 'Top KPI Strip', span: 12, visible: true },
      { id: 'posture_gauges', title: 'Security & Posture Gauges', span: 4, visible: true },
      { id: 'topology_map', title: 'Environment Topology Map', span: 8, visible: true },
      { id: 'defense_coverage', title: 'Defense Coverage Bars', span: 6, visible: true },
      { id: 'operations_strip', title: 'Operations Overview', span: 6, visible: true },
      { id: 'remediation_queue', title: 'Automated Fixes Queue', span: 6, visible: true },
      { id: 'recent_activity', title: 'Recent Activity Feed', span: 6, visible: true },
      { id: 'ingestion_bar', title: 'Telemetry Ingestion Bars', span: 3, visible: false },
      { id: 'severity_wave', title: 'Threat Severity Index', span: 3, visible: false },
      { id: 'posture_matrix', title: 'Posture Matrix by Layer', span: 4, visible: false },
      { id: 'mitre_deepdive', title: 'MITRE ATT&CK / Connected IPs', span: 12, visible: false },
    ],
  },
};

function loadSavedLayout(storageKey: string): DashboardWidgetConfig[] {
  if (typeof window === 'undefined') return DEFAULT_DASHBOARD_LAYOUT.map((w) => ({ ...w }));
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return DEFAULT_DASHBOARD_LAYOUT.map((w) => ({ ...w }));
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return DEFAULT_DASHBOARD_LAYOUT.map((w) => ({ ...w }));
    const validIds = new Set<string>(DEFAULT_DASHBOARD_LAYOUT.map((d) => d.id));
    const defaultsMap = new Map(DEFAULT_DASHBOARD_LAYOUT.map((d) => [d.id, d]));
    const validSpans = new Set<number>(SPAN_ORDER);
    const seen = new Set<string>();
    const hydrated: DashboardWidgetConfig[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Partial<DashboardWidgetConfig>;
      if (!rec.id || !validIds.has(rec.id) || seen.has(rec.id)) continue;
      seen.add(rec.id);
      const def = defaultsMap.get(rec.id)!;
      hydrated.push({
        id: def.id,
        title: def.title,
        span: rec.span && validSpans.has(rec.span) ? rec.span : def.span,
        visible: typeof rec.visible === 'boolean' ? rec.visible : def.visible,
      });
    }
    for (const def of DEFAULT_DASHBOARD_LAYOUT) {
      if (!seen.has(def.id)) hydrated.push({ ...def });
    }
    return hydrated;
  } catch {
    return DEFAULT_DASHBOARD_LAYOUT.map((w) => ({ ...w }));
  }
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

const INGESTION_BARS = [
  { slot: '00:00', val: 42 },
  { slot: '01:20', val: 58 },
  { slot: '02:40', val: 64 },
  { slot: '04:00', val: 72 },
  { slot: '05:20', val: 68 },
  { slot: '06:40', val: 54 },
  { slot: '08:00', val: 46 },
  { slot: '09:20', val: 38 },
  { slot: '10:40', val: 44 },
  { slot: '12:00', val: 36 },
  { slot: '13:20', val: 48 },
  { slot: '14:40', val: 62 },
  { slot: '16:00', val: 70 },
  { slot: '17:20', val: 78 },
  { slot: '18:40', val: 84 },
  { slot: '20:00', val: 76 },
  { slot: '21:20', val: 66 },
  { slot: '22:40', val: 88 },
];

const SEVERITY_WAVE = [
  { x: 0, t: 'T-29m', s: 12 }, { x: 1, t: 'T-28m', s: 58 }, { x: 2, t: 'T-27m', s: 16 },
  { x: 3, t: 'T-26m', s: 44 }, { x: 4, t: 'T-25m', s: 14 }, { x: 5, t: 'T-24m', s: 68 },
  { x: 6, t: 'T-23m', s: 18 }, { x: 7, t: 'T-22m', s: 38 }, { x: 8, t: 'T-21m', s: 12 },
  { x: 9, t: 'T-20m', s: 72 }, { x: 10, t: 'T-19m', s: 20 }, { x: 11, t: 'T-18m', s: 46 },
  { x: 12, t: 'T-17m', s: 15 }, { x: 13, t: 'T-16m', s: 82 }, { x: 14, t: 'T-15m', s: 14 },
  { x: 15, t: 'T-14m', s: 40 }, { x: 16, t: 'T-13m', s: 12 }, { x: 17, t: 'T-12m', s: 62 },
  { x: 18, t: 'T-11m', s: 18 }, { x: 19, t: 'T-10m', s: 94 }, { x: 20, t: 'T-9m', s: 16 },
  { x: 21, t: 'T-8m', s: 52 }, { x: 22, t: 'T-7m', s: 14 }, { x: 23, t: 'T-6m', s: 64 },
  { x: 24, t: 'T-5m', s: 18 }, { x: 25, t: 'T-4m', s: 36 }, { x: 26, t: 'T-3m', s: 12 },
  { x: 27, t: 'T-2m', s: 74 }, { x: 28, t: 'T-1m', s: 20 }, { x: 29, t: 'Now', s: 48 },
];

const SPARK_EVENTS = [
  { t: 'T-9h', v: 36 }, { t: 'T-8h', v: 52 }, { t: 'T-7h', v: 44 }, { t: 'T-6h', v: 64 }, { t: 'T-5h', v: 48 },
  { t: 'T-4h', v: 70 }, { t: 'T-3h', v: 58 }, { t: 'T-2h', v: 76 }, { t: 'T-1h', v: 62 }, { t: 'Now', v: 84 },
];

const SPARK_HOSTS = [
  { t: 'T-9h', v: 62 }, { t: 'T-8h', v: 68 }, { t: 'T-7h', v: 54 }, { t: 'T-6h', v: 74 }, { t: 'T-5h', v: 66 },
  { t: 'T-4h', v: 72 }, { t: 'T-3h', v: 64 }, { t: 'T-2h', v: 78 }, { t: 'T-1h', v: 80 }, { t: 'Now', v: 74 },
];

const SPARK_FINDINGS = [
  { t: 'T-9h', v: 52 }, { t: 'T-8h', v: 48 }, { t: 'T-7h', v: 66 }, { t: 'T-6h', v: 42 }, { t: 'T-5h', v: 58 },
  { t: 'T-4h', v: 38 }, { t: 'T-3h', v: 54 }, { t: 'T-2h', v: 44 }, { t: 'T-1h', v: 60 }, { t: 'Now', v: 46 },
];

const SPARK_CRITICAL = [
  { t: 'T-9h', v: 22 }, { t: 'T-8h', v: 44 }, { t: 'T-7h', v: 28 }, { t: 'T-6h', v: 62 }, { t: 'T-5h', v: 38 },
  { t: 'T-4h', v: 56 }, { t: 'T-3h', v: 48 }, { t: 'T-2h', v: 74 }, { t: 'T-1h', v: 42 }, { t: 'Now', v: 50 },
];

const severityTier = (val: number) => {
  if (val >= 70) return { label: 'Critical', color: '#EF4444' };
  if (val >= 40) return { label: 'Elevated', color: '#F59E0B' };
  return { label: 'Nominal', color: '#34D399' };
};

const tooltipStyle = {
  backgroundColor: '#12101C',
  border: '1px solid #262238',
  borderRadius: 10,
  fontSize: 11.5,
  color: '#F3F2F8',
  boxShadow: '0 14px 30px rgba(0, 0, 0, 0.45)',
  fontFamily: 'var(--og-font-mono)',
};

const panelClass =
  'rounded-2xl border border-slate-200/90 dark:border-[#262238] bg-white/92 dark:bg-[#12101C]/86 backdrop-blur-md shadow-sm shadow-slate-900/5 dark:shadow-[0_12px_34px_rgba(0,0,0,0.42)] hover:dark:border-[#8B5CF6]/45 p-5 transition-colors';

const formatShortAgo = (iso: string) => {
  const diffMin = Math.max(1, Math.round((Date.now() - new Date(iso).getTime()) / 60_000));
  if (diffMin < 60) return `${diffMin}m ago`;
  const hrs = Math.round(diffMin / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
};

function RadialGauge({
  value,
  max,
  label,
  detail,
  color,
  trackColor,
  onClick,
}: {
  value: number;
  max: number;
  label: string;
  detail?: string;
  color: string;
  trackColor: string;
  onClick?: () => void;
}) {
  const [hovered, setHovered] = useState(false);
  const safeMax = Math.max(1, max);
  const ratio = Math.min(1, Math.max(0, value / safeMax));
  const pct = Math.round(ratio * 100);
  const r = 42;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ * (1 - ratio);

  return (
    <button
      type="button"
      onClick={onClick}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onFocus={() => setHovered(true)}
      onBlur={() => setHovered(false)}
      className="group flex flex-col items-center gap-2 rounded-xl py-1.5 px-1 transition-colors hover:bg-slate-50 dark:hover:bg-[#09080F]/60 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA]"
      aria-label={`${label}: ${value} of ${safeMax} (${pct}%)${detail ? ` — ${detail}` : ''}`}
    >
      <div
        className={`relative w-28 h-28 flex items-center justify-center transition-transform duration-200 ${
          hovered ? 'scale-105' : 'scale-100'
        }`}
      >
        <svg
          viewBox="0 0 100 100"
          className="w-full h-full -rotate-90 overflow-visible"
          style={{ filter: hovered ? `drop-shadow(0 0 9px ${color}80)` : 'none', transition: 'filter 200ms ease' }}
        >
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={trackColor}
            strokeWidth={hovered ? 8 : 7}
            className="transition-all duration-200"
          />
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={color}
            strokeWidth={hovered ? 8.8 : 7}
            strokeLinecap="round"
            strokeDasharray={circ}
            strokeDashoffset={dashOffset}
            className="transition-all duration-300"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="font-mono text-2xl font-bold tabular-nums leading-none transition-colors duration-200"
            style={{ color: hovered ? color : undefined }}
          >
            {hovered ? `${pct}%` : value}
          </span>
          <span className="font-mono text-[10px] text-slate-500 dark:text-[#948FA8] mt-1 tabular-nums transition-opacity duration-200">
            {hovered ? `${value}/${safeMax}` : `/ ${safeMax}`}
          </span>
        </div>
      </div>
      <div className="flex flex-col items-center min-h-[28px]">
        <span
          className={`text-[11px] font-medium text-center transition-colors ${
            hovered ? 'text-slate-900 dark:text-[#F3F2F8]' : 'text-slate-600 dark:text-[#948FA8]'
          }`}
        >
          {label}
        </span>
        {detail && (
          <span
            className={`font-mono text-[9.5px] transition-opacity duration-200 truncate max-w-[116px] ${
              hovered ? 'opacity-100' : 'opacity-0'
            }`}
            style={{ color }}
          >
            {detail}
          </span>
        )}
      </div>
    </button>
  );
}

export function OverviewModule({
  userId,
  userName,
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
  canRemediate = false,
  onRefresh,
  onToast,
  onSimulate,
  onNavigate,
}: Props) {
  const storageKey = `octaguard_dash_layout_${userId || 'default'}`;
  const [layout, setLayout] = useState<DashboardWidgetConfig[]>(() => loadSavedLayout(storageKey));
  const [customizing, setCustomizing] = useState(false);
  const [draggingId, setDraggingId] = useState<WidgetId | null>(null);
  const [dragOverId, setDragOverId] = useState<WidgetId | null>(null);
  const [savedFlash, setSavedFlash] = useState(false);
  const savedTimerRef = React.useRef<number | null>(null);

  const persistLayout = (next: DashboardWidgetConfig[]) => {
    setLayout(next);
    try {
      window.localStorage.setItem(storageKey, JSON.stringify(next));
      setSavedFlash(true);
      if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
      savedTimerRef.current = window.setTimeout(() => setSavedFlash(false), 1800);
    } catch {
      // ignore storage quota failures
    }
  };

  React.useEffect(() => {
    return () => {
      if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
    };
  }, []);

  React.useEffect(() => {
    setLayout(loadSavedLayout(storageKey));
  }, [storageKey]);

  const moveWidgetById = (fromId: WidgetId, toId: WidgetId) => {
    if (fromId === toId) return;
    const fromIdx = layout.findIndex((w) => w.id === fromId);
    const toIdx = layout.findIndex((w) => w.id === toId);
    if (fromIdx < 0 || toIdx < 0) return;
    const next = [...layout];
    const [moved] = next.splice(fromIdx, 1);
    if (!moved) return;
    next.splice(toIdx, 0, moved);
    persistLayout(next);
  };

  const nudgeWidget = (id: WidgetId, delta: -1 | 1) => {
    const visibleIds = layout.filter((w) => w.visible).map((w) => w.id);
    const vIdx = visibleIds.indexOf(id);
    const targetVIdx = vIdx + delta;
    if (vIdx < 0 || targetVIdx < 0 || targetVIdx >= visibleIds.length) return;
    const targetId = visibleIds[targetVIdx];
    if (!targetId) return;
    moveWidgetById(id, targetId);
  };

  const cycleWidgetSpan = (id: WidgetId) => {
    persistLayout(
      layout.map((w) => {
        if (w.id !== id) return w;
        const idx = SPAN_ORDER.indexOf(w.span);
        const nextSpan = SPAN_ORDER[(idx + 1) % SPAN_ORDER.length] ?? 6;
        return { ...w, span: nextSpan };
      }),
    );
  };

  const toggleWidgetVisibility = (id: WidgetId, visible: boolean) => {
    persistLayout(layout.map((w) => (w.id === id ? { ...w, visible } : w)));
  };

  const resetLayout = () => {
    const fresh = DEFAULT_DASHBOARD_LAYOUT.map((w) => ({ ...w }));
    persistLayout(fresh);
    onToast?.('Dashboard layout reset to default.', 'success');
  };

  const applyPreset = (presetKey: 'soc' | 'compact' | 'executive') => {
    const preset = LAYOUT_PRESETS[presetKey];
    persistLayout(preset.config.map((w) => ({ ...w })));
    onToast?.(`Applied "${preset.label}" layout for ${userName || 'your account'}.`, 'success');
  };

  const [rightTab, setRightTab] = useState<'queue' | 'policies' | 'reports'>('queue');
  const [matrixOsFilter, setMatrixOsFilter] = useState<'all' | 'windows' | 'darwin' | 'linux'>('all');
  const [deepDiveTab, setDeepDiveTab] = useState<'mitre' | 'ips'>('mitre');
  const [hoveredMitre, setHoveredMitre] = useState<{ host: string; techId: string; techLabel: string; count: number } | null>(null);
  const [hoveredDotInfo, setHoveredDotInfo] = useState<string | null>(null);
  const [hoveredDefense, setHoveredDefense] = useState<string | null>(null);
  const [hoveredBarIdx, setHoveredBarIdx] = useState<number | null>(null);
  const [hoveredSeverity, setHoveredSeverity] = useState<{ t: string; s: number } | null>(null);
  const [hoveredSparkIdx, setHoveredSparkIdx] = useState<number | null>(null);
  const [hoveredSparkPoint, setHoveredSparkPoint] = useState<{ cardIdx: number; t: string; v: number } | null>(null);
  const [fixingId, setFixingId] = useState<string | null>(null);
  const [fixingAll, setFixingAll] = useState(false);

  const avgScore = organizations.length
    ? Math.round(organizations.reduce((acc, o) => acc + o.securityScore, 0) / organizations.length)
    : 94;

  const onlineEps = endpoints.filter((e) => e.status === 'online');
  const isolatedEps = endpoints.filter((e) => e.status === 'isolated');
  const pendingUsb = usbEvents.filter((u) => u.status === 'pending');
  const rogueDevices = networkDevices.filter((d) => d.rogue);
  const openVulns = vulnerabilities.filter((v) => !v.resolved);
  const critVulns = openVulns.filter((v) => v.severity === 'critical');
  const highVulns = openVulns.filter((v) => v.severity === 'high');

  const webBlockedHits =
    webRules.reduce((s, r) => s + r.hitCount, 0) + threatFeeds.reduce((s, f) => s + f.blockedHits, 0);
  const totalEventsCount = 248_620 + telemetryEvents.length * 14 + webBlockedHits * 12;

  const encryptedPct = endpoints.length
    ? Math.round((endpoints.filter((e) => e.diskEncrypted).length / endpoints.length) * 100)
    : 100;
  const firewallPct = endpoints.length
    ? Math.round((endpoints.filter((e) => e.firewallEnabled).length / endpoints.length) * 100)
    : 100;
  const patchPct = vulnerabilities.length
    ? Math.round((vulnerabilities.filter((v) => v.resolved).length / vulnerabilities.length) * 100)
    : 100;
  const usbZeroTrustPct = usbEvents.length
    ? Math.round(((usbEvents.length - pendingUsb.length) / usbEvents.length) * 100)
    : 100;

  const totalPendingActions = pendingUsb.length + critVulns.length + rogueDevices.length;

  // Dynamic zone nodes for the interactive 3D topographic terrain map
  const terrainNodes = useMemo<TerrainZoneNode[]>(() => {
    const epStatus: TerrainZoneNode['status'] =
      isolatedEps.length > 0 || critVulns.length > 0 ? 'critical' : openVulns.length > 0 ? 'drift' : 'synced';
    const lanStatus: TerrainZoneNode['status'] = rogueDevices.length > 0 ? 'critical' : 'synced';
    const usbStatus: TerrainZoneNode['status'] = pendingUsb.length > 0 ? 'critical' : 'synced';
    const webStatus: TerrainZoneNode['status'] = webRules.length > 0 ? 'synced' : 'drift';

    return [
      {
        id: 'auth',
        label: 'Auth Core',
        sublabel: 'RBAC & 2FA active',
        status: 'synced',
        metricText: `${organizations.length} org${organizations.length === 1 ? '' : 's'}`,
        xPct: 16,
        yPct: 38,
        stemDropPct: 42,
        targetView: 'audit',
        iconKey: 'auth',
      },
      {
        id: 'lan',
        label: 'LAN Edge',
        sublabel: rogueDevices.length ? `${rogueDevices.length} rogue node` : 'All MACs trusted',
        status: lanStatus,
        metricText: `${networkDevices.length} nodes`,
        xPct: 33,
        yPct: 50,
        stemDropPct: 28,
        targetView: 'network',
        iconKey: 'network',
      },
      {
        id: 'endpoints',
        label: 'Endpoints',
        sublabel: `${openVulns.length} open CVEs`,
        status: epStatus,
        metricText: `${onlineEps.length}/${endpoints.length} online`,
        xPct: 54,
        yPct: 30,
        stemDropPct: 56,
        targetView: 'endpoints',
        iconKey: 'endpoints',
      },
      {
        id: 'usb',
        label: 'USB Shield',
        sublabel: pendingUsb.length ? `${pendingUsb.length} held in quarantine` : 'Zero-Trust clear',
        status: usbStatus,
        metricText: `${usbEvents.length} events`,
        xPct: 72,
        yPct: 56,
        stemDropPct: 26,
        targetView: 'usb',
        iconKey: 'usb',
      },
      {
        id: 'web',
        label: 'Web DNS',
        sublabel: `${webBlockedHits.toLocaleString()} hits blocked`,
        status: webStatus,
        metricText: `${webRules.length} rules`,
        xPct: 86,
        yPct: 36,
        stemDropPct: 46,
        targetView: 'web',
        iconKey: 'web',
      },
    ];
  }, [
    critVulns.length,
    endpoints.length,
    isolatedEps.length,
    networkDevices.length,
    onlineEps.length,
    openVulns.length,
    organizations.length,
    pendingUsb.length,
    rogueDevices.length,
    usbEvents.length,
    webBlockedHits,
    webRules.length,
  ]);

  // Matrix rows for the bottom-left Dot Status Grid
  const matrixRows = useMemo(() => {
    const filteredEps =
      matrixOsFilter === 'all' ? endpoints : endpoints.filter((e) => e.os === matrixOsFilter);
    return [
      {
        name: 'Workstations',
        dots: filteredEps.slice(0, 14).map((ep) => ({
          id: ep.id,
          label: `${ep.hostname} (${ep.status})`,
          tone: ep.status === 'isolated' ? 'critical' : ep.status === 'offline' ? 'drift' : 'synced',
        })),
        target: 'endpoints',
      },
      {
        name: 'LAN Nodes',
        dots: networkDevices.slice(0, 14).map((d) => ({
          id: d.id,
          label: `${d.hostname} · ${d.ip}`,
          tone: d.rogue ? 'critical' : d.trusted ? 'synced' : 'drift',
        })),
        target: 'network',
      },
      {
        name: 'CVE Checks',
        dots: vulnerabilities.slice(0, 14).map((v) => ({
          id: v.id,
          label: `${v.cveId} (${v.resolved ? 'patched' : v.severity})`,
          tone: v.resolved ? 'synced' : v.severity === 'critical' ? 'critical' : 'drift',
        })),
        target: 'endpoints',
      },
      {
        name: 'USB Queue',
        dots: usbEvents.slice(0, 14).map((u) => ({
          id: u.id,
          label: `${u.deviceName} (${u.status})`,
          tone:
            u.status === 'pending' || u.status === 'blacklisted'
              ? 'critical'
              : u.status === 'declined_ejected'
                ? 'drift'
                : 'synced',
        })),
        target: 'usb',
      },
    ];
  }, [endpoints, matrixOsFilter, networkDevices, usbEvents, vulnerabilities]);

  // Combined Automated Remediation Queue
  const queueItems = useMemo(() => {
    const items: Array<{
      id: string;
      kind: 'cve' | 'usb' | 'rogue';
      title: string;
      subtitle: string;
      severity: 'critical' | 'warning';
      autoFixable: boolean;
      vulnId?: string;
      targetView: string;
    }> = [];

    pendingUsb.slice(0, 2).forEach((u) => {
      items.push({
        id: `q-usb-${u.id}`,
        kind: 'usb',
        title: `${u.deviceName} held`,
        subtitle: `${u.endpointHostname} · awaiting decision`,
        severity: 'critical',
        autoFixable: false,
        targetView: 'usb',
      });
    });

    rogueDevices.slice(0, 1).forEach((d) => {
      items.push({
        id: `q-rogue-${d.id}`,
        kind: 'rogue',
        title: `Rogue host ${d.hostname}`,
        subtitle: `${d.ip} · open ports ${d.openPorts.slice(0, 3).join(', ')}`,
        severity: 'critical',
        autoFixable: false,
        targetView: 'network',
      });
    });

    openVulns.slice(0, 4).forEach((v) => {
      items.push({
        id: `q-cve-${v.id}`,
        kind: 'cve',
        title: `${v.cveId} on ${v.endpointHostname}`,
        subtitle: v.title,
        severity: v.severity === 'critical' ? 'critical' : 'warning',
        autoFixable: true,
        vulnId: v.id,
        targetView: 'endpoints',
      });
    });

    return items.slice(0, 5);
  }, [openVulns, pendingUsb, rogueDevices]);

  const handleRemediateOne = async (vulnId: string, label: string) => {
    if (!canRemediate) {
      onToast?.('Your role does not allow vulnerability remediation.', 'warning');
      return;
    }
    setFixingId(vulnId);
    try {
      await apiFetch(`/api/vulnerabilities/${vulnId}/remediate`, { method: 'POST' });
      onToast?.(`Remediated ${label}`, 'success');
      onRefresh?.();
    } catch (err) {
      onToast?.(err instanceof Error ? err.message : 'Remediation failed.', 'danger');
    } finally {
      setFixingId(null);
    }
  };

  const handleRemediateAll = async () => {
    const fixable = openVulns.slice(0, 4);
    if (fixable.length === 0) {
      onNavigate('endpoints');
      return;
    }
    if (!canRemediate) {
      onToast?.('Admin or SOC Analyst role required to apply remediations.', 'warning');
      return;
    }
    setFixingAll(true);
    try {
      for (const v of fixable) {
        await apiFetch(`/api/vulnerabilities/${v.id}/remediate`, { method: 'POST' });
      }
      onToast?.(`Applied automated remediation to ${fixable.length} findings`, 'success');
      onRefresh?.();
    } catch (err) {
      onToast?.(err instanceof Error ? err.message : 'Batch remediation failed.', 'danger');
    } finally {
      setFixingAll(false);
    }
  };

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

  const resolvedVulnCount = vulnerabilities.filter((v) => v.resolved).length;
  const encryptedCount = endpoints.filter((e) => e.diskEncrypted).length;
  const firewallCount = endpoints.filter((e) => e.firewallEnabled).length;
  const clearedUsbCount = usbEvents.length - pendingUsb.length;
  const peakIngestionBar = Math.max(...INGESTION_BARS.map((b) => b.val));

  const defenseBars = [
    {
      label: 'Patch Compliance',
      value: patchPct,
      auto: Math.max(40, patchPct - 8),
      detail: `${resolvedVulnCount}/${vulnerabilities.length} CVEs`,
      color: '#10B981',
      target: 'endpoints',
    },
    {
      label: 'Disk Encryption',
      value: encryptedPct,
      auto: Math.max(45, encryptedPct - 5),
      detail: `${encryptedCount}/${endpoints.length} hosts`,
      color: '#6366F1',
      target: 'endpoints',
    },
    {
      label: 'Firewall Coverage',
      value: firewallPct,
      auto: Math.max(38, firewallPct - 6),
      detail: `${firewallCount}/${endpoints.length} hosts`,
      color: '#F59E0B',
      target: 'endpoints',
    },
    {
      label: 'USB Zero-Trust',
      value: usbZeroTrustPct,
      auto: Math.max(42, usbZeroTrustPct - 4),
      detail: `${clearedUsbCount}/${usbEvents.length} clear`,
      color: '#A78BFA',
      target: 'usb',
    },
  ];

  const visibleWidgets = layout.filter((w) => w.visible);
  const hiddenWidgets = layout.filter((w) => !w.visible);

  const widgetContentMap: Record<WidgetId, React.ReactNode> = {
    posture_gauges: (
          <section className={`${panelClass} h-full`}>
            <h1 className="font-display text-2xl font-extrabold tracking-tight leading-tight text-slate-900 dark:text-[#F3F2F8] text-balance">
              Security &amp; Endpoint Posture
            </h1>
            <p className="text-xs text-slate-500 dark:text-[#948FA8] mt-1.5">
              Monitoring {endpoints.length} endpoints · {networkDevices.length} LAN nodes
            </p>

            <div className="grid grid-cols-2 gap-3 mt-5 pt-2">
              <RadialGauge
                value={totalPendingActions}
                max={Math.max(12, totalPendingActions + 8)}
                label="Pending Alerts"
                detail={`${pendingUsb.length} USB · ${critVulns.length} CVE`}
                color="#F59E0B"
                trackColor="rgba(148, 163, 184, 0.16)"
                onClick={() => onNavigate(pendingUsb.length > 0 ? 'usb' : rogueDevices.length > 0 ? 'network' : 'endpoints')}
              />
              <RadialGauge
                value={onlineEps.length}
                max={Math.max(1, endpoints.length)}
                label="Hosts Synced"
                detail={`${endpoints.length - onlineEps.length} offline/isol.`}
                color="#10B981"
                trackColor="rgba(148, 163, 184, 0.16)"
                onClick={() => onNavigate('endpoints')}
              />
            </div>
          </section>
    ),
    defense_coverage: (
          <section className={`${panelClass} h-full`}>
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                Defense Coverage
              </h2>
              <span className="font-mono text-[10.5px] text-[#7C3AED] dark:text-[#A78BFA] tabular-nums">
                {avgScore}% avg
              </span>
            </div>
            <div className="space-y-2">
              {defenseBars.map((bar) => {
                const isHover = hoveredDefense === bar.label;
                return (
                  <button
                    key={bar.label}
                    type="button"
                    onMouseEnter={() => setHoveredDefense(bar.label)}
                    onMouseLeave={() => setHoveredDefense(null)}
                    onFocus={() => setHoveredDefense(bar.label)}
                    onBlur={() => setHoveredDefense(null)}
                    onClick={() => onNavigate(bar.target)}
                    className={`w-full text-left rounded-lg px-2 py-1.5 -mx-2 space-y-1.5 transition-all duration-150 cursor-pointer ${
                      isHover ? 'bg-slate-50 dark:bg-[#09080F]/70' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span
                        className={`font-medium truncate transition-colors ${
                          isHover ? 'text-slate-900 dark:text-[#F3F2F8]' : 'text-slate-700 dark:text-[#F3F2F8]/90'
                        }`}
                      >
                        {bar.label}
                      </span>
                      <span className="font-mono text-slate-500 dark:text-[#948FA8] tabular-nums shrink-0">
                        <span
                          className="font-semibold transition-colors"
                          style={{ color: isHover ? bar.color : undefined }}
                        >
                          {bar.value}%
                        </span>{' '}
                        · {isHover ? bar.detail : `${bar.auto}% auto`}
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-[#09080F] overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-200 origin-left ${
                          isHover ? 'brightness-110 scale-y-125' : ''
                        }`}
                        style={{
                          width: `${bar.value}%`,
                          backgroundColor: bar.color,
                          boxShadow: isHover ? `0 0 10px ${bar.color}88` : 'none',
                        }}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
            <div className="flex items-center gap-4 mt-4 pt-3 border-t border-slate-100 dark:border-[#262238] text-[10.5px] text-slate-500 dark:text-[#948FA8]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-sm bg-[#10B981]" />
                Automated
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-sm bg-[#F59E0B]" />
                Attention
              </span>
            </div>
          </section>
    ),
    posture_matrix: (
          <section className={`${panelClass} h-full flex flex-col`}>
            <div className="flex items-center justify-between gap-2 mb-3">
              <select
                value={matrixOsFilter}
                onChange={(e) => setMatrixOsFilter(e.target.value as 'all' | 'windows' | 'darwin' | 'linux')}
                aria-label="Filter posture matrix by OS"
                className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-2.5 py-1 text-[11px] font-medium text-slate-800 dark:text-[#F3F2F8] cursor-pointer"
              >
                <option value="all">All OS</option>
                <option value="windows">Windows</option>
                <option value="darwin">macOS</option>
                <option value="linux">Linux</option>
              </select>
              <button
                type="button"
                onClick={() => onRefresh?.()}
                title="Refresh posture matrix"
                className="p-1.5 rounded-lg border border-slate-200 dark:border-[#262238] text-slate-500 dark:text-[#948FA8] hover:border-[#8B5CF6] hover:text-[#8B5CF6] cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>

            <h2 className="font-display text-xs font-semibold text-slate-900 dark:text-[#F3F2F8] mb-3">
              Posture Matrix by Layer
            </h2>

            <div className="space-y-2.5 flex-1">
              {matrixRows.map((row) => (
                <div key={row.name} className="flex items-center justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => onNavigate(row.target)}
                    className="text-[11px] text-slate-600 dark:text-[#948FA8] hover:text-[#A78BFA] truncate w-20 text-left cursor-pointer shrink-0"
                  >
                    {row.name}
                  </button>
                  <div className="flex items-center gap-1.5 flex-wrap justify-end">
                    {Array.from({ length: 12 }).map((_, idx) => {
                      const dot = row.dots[idx];
                      if (!dot) {
                        return (
                          <span
                            key={idx}
                            className="w-2 h-2 rounded-full bg-slate-200/70 dark:bg-[#262238]"
                            aria-hidden="true"
                          />
                        );
                      }
                      const colorCls =
                        dot.tone === 'critical'
                          ? 'bg-[#EF4444]'
                          : dot.tone === 'drift'
                            ? 'bg-[#F59E0B]'
                            : 'bg-[#10B981]';
                      return (
                        <button
                          key={dot.id}
                          type="button"
                          title={dot.label}
                          onMouseEnter={() => setHoveredDotInfo(dot.label)}
                          onMouseLeave={() => setHoveredDotInfo(null)}
                          onClick={() => onNavigate(row.target)}
                          className={`w-2.5 h-2.5 rounded-full ${colorCls} hover:scale-125 hover:ring-2 hover:ring-[#34D399]/75 dark:hover:ring-[#F3F2F8]/60 hover:ring-offset-1 hover:ring-offset-white dark:hover:ring-offset-[#12101C] transition-all duration-150 cursor-pointer`}
                          aria-label={dot.label}
                        />
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-3 pt-2.5 border-t border-slate-100 dark:border-[#262238] flex items-center justify-between text-[10.5px] min-h-[20px]">
              {hoveredDotInfo ? (
                <span className="font-mono text-[#7C3AED] dark:text-[#A78BFA] truncate">{hoveredDotInfo}</span>
              ) : (
                <div className="flex items-center gap-3 text-slate-500 dark:text-[#948FA8]">
                  <span className="inline-flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#10B981]" />Synced
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#F59E0B]" />Drift
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#EF4444]" />Critical
                  </span>
                </div>
              )}
            </div>
          </section>
    ),
    kpis_strip: (
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 h-full">
            <button
              type="button"
              onClick={() => onNavigate('web')}
              className={`${panelClass} text-left cursor-pointer hover:border-[#8B5CF6]/55 hover:-translate-y-0.5 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA]`}
            >
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#948FA8]">
                <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0" />
                <span>Threats Neutralized</span>
              </div>
              <div className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F2F8] mt-2 tabular-nums">
                {(webBlockedHits + resolvedVulnCount + 42).toLocaleString()}
              </div>
              <div className="text-[11px] text-[#10B981] dark:text-[#34D399] mt-1 font-medium">
                +23% vs last period
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('analytics')}
              className={`${panelClass} text-left cursor-pointer hover:border-[#A78BFA]/55 hover:-translate-y-0.5 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA]`}
            >
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#948FA8]">
                <Clock className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA] shrink-0" />
                <span>Avg. Containment</span>
              </div>
              <div className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F2F8] mt-2 tabular-nums">
                1.8m <span className="text-xs font-sans font-normal text-slate-500 dark:text-[#948FA8]">MTTR</span>
              </div>
              <div className="text-[11px] text-[#7C3AED] dark:text-[#A78BFA] mt-1 font-medium">
                Heartbeat every {heartbeatMetrics.batchIntervalSec}s
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className={`${panelClass} text-left cursor-pointer hover:border-[#F59E0B]/55 hover:-translate-y-0.5 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F59E0B]`}
            >
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#948FA8]">
                <CheckCircle2 className="w-4 h-4 text-[#F59E0B] shrink-0" />
                <span>Compliance Score</span>
              </div>
              <div className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F2F8] mt-2 tabular-nums">
                {avgScore}.4%
              </div>
              <div className="text-[11px] text-[#10B981] dark:text-[#34D399] mt-1 font-medium">
                +1.2% improvement
              </div>
            </button>
          </div>
    ),
    topology_map: (
          <section className={`${panelClass} h-full flex flex-col gap-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                  Environment Security Topology
                </h2>
                <p className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                  Live defense posture across control plane zones · click any node to inspect
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'usb', label: 'Sim USB' },
                    { id: 'rogue', label: 'Sim Rogue' },
                    { id: 'phishing', label: 'Sim Phish' },
                    { id: 'cve', label: 'Sim CVE' },
                  ] as const
                ).map((btn) => (
                  <button
                    key={btn.id}
                    type="button"
                    disabled={simulatorBusy !== null}
                    onClick={() => onSimulate(btn.id)}
                    className="px-2.5 py-1 rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] text-[10.5px] font-medium text-slate-700 dark:text-[#F3F2F8] hover:border-[#8B5CF6] hover:text-[#8B5CF6] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                  >
                    {simulatorBusy === btn.id ? '...' : btn.label}
                  </button>
                ))}
              </div>
            </div>

            <TopographicMeshMap nodes={terrainNodes} onSelectNode={onNavigate} />

            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-[#948FA8]">
              <div className="flex items-center gap-4">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-[#10B981]" />
                  Synced
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-[#F59E0B]" />
                  Drift
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-[#EF4444]" />
                  Critical
                </span>
              </div>
              <span className="font-mono text-[10.5px] tabular-nums">
                {totalEventsCount.toLocaleString()} total events ingested
              </span>
            </div>
          </section>
    ),
    ingestion_bar: (
            <section className={`${panelClass} h-full hover:border-[#8B5CF6]/45 transition-all duration-150`}>
              <div className="flex items-center justify-between gap-2 mb-3">
                <h3 className="font-display text-xs font-semibold text-slate-900 dark:text-[#F3F2F8]">
                  Telemetry Ingestion Activity
                </h3>
                <span className="font-mono text-[10.5px] text-[#A78BFA] tabular-nums whitespace-nowrap">
                  {hoveredBarIdx !== null && INGESTION_BARS[hoveredBarIdx]
                    ? `${INGESTION_BARS[hoveredBarIdx]!.slot} · ${(INGESTION_BARS[hoveredBarIdx]!.val * 140).toLocaleString()} ev`
                    : '24h'}
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={INGESTION_BARS}
                    margin={{ top: 6, right: 2, left: 2, bottom: 0 }}
                    onMouseMove={(state) => {
                      const idx = typeof state?.activeTooltipIndex === 'number' ? state.activeTooltipIndex : null;
                      setHoveredBarIdx(idx);
                    }}
                    onMouseLeave={() => setHoveredBarIdx(null)}
                  >
                    <XAxis dataKey="slot" hide />
                    <Tooltip
                      contentStyle={tooltipStyle}
                      labelStyle={{ color: '#948FA8', fontSize: 10.5, marginBottom: 2 }}
                      itemStyle={{ color: '#A78BFA' }}
                      cursor={{ fill: 'rgba(139, 92, 246, 0.14)', radius: 4 }}
                      formatter={(val: unknown) => {
                        const n = Number(val ?? 0);
                        return [
                          `${(n * 140).toLocaleString()} events (${Math.round((n / peakIngestionBar) * 100)}% peak)`,
                          'Volume',
                        ];
                      }}
                    />
                    <Bar
                      dataKey="val"
                      radius={[3, 3, 1, 1]}
                      isAnimationActive
                      animationDuration={450}
                      animationEasing="ease-out"
                    >
                      {INGESTION_BARS.map((b, i) => {
                        const isActive = hoveredBarIdx === i;
                        const hasHover = hoveredBarIdx !== null;
                        return (
                          <Cell
                            key={b.slot}
                            fill={isActive || i % 4 === 3 ? '#A78BFA' : i % 3 === 0 ? '#6366F1' : '#8B5CF6'}
                            fillOpacity={
                              isActive ? 1 : hasHover ? 0.28 : 0.48 + (b.val / 100) * 0.52
                            }
                            stroke={isActive ? '#C4B5FD' : 'none'}
                            strokeWidth={isActive ? 1 : 0}
                            style={{
                              transition: 'fill-opacity 150ms ease, fill 150ms ease',
                              filter: isActive ? 'drop-shadow(0 0 8px rgba(167,139,250,0.6))' : 'none',
                            }}
                          />
                        );
                      })}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-between font-mono text-[10px] text-slate-400 dark:text-[#948FA8] mt-1 tabular-nums">
                <span>00:00</span>
                <span className="text-[9.5px] opacity-75">
                  {hoveredBarIdx !== null ? 'Hover active' : 'Hover bars to inspect'}
                </span>
                <span>24:00</span>
              </div>
            </section>
    ),
    severity_wave: (
            <section className={`${panelClass} h-full hover:border-[#F59E0B]/45 transition-all duration-150`}>
              <div className="flex items-center justify-between gap-2 mb-3">
                <h3 className="font-display text-xs font-semibold text-slate-900 dark:text-[#F3F2F8]">
                  Threat Severity Index
                </h3>
                <span
                  className="font-mono text-[10.5px] tabular-nums whitespace-nowrap transition-colors"
                  style={{
                    color: hoveredSeverity ? severityTier(hoveredSeverity.s).color : '#F59E0B',
                  }}
                >
                  {hoveredSeverity
                    ? `${hoveredSeverity.t} · ${hoveredSeverity.s}/100`
                    : 'Live'}
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={SEVERITY_WAVE}
                    margin={{ top: 6, right: 4, left: 4, bottom: 0 }}
                    onMouseMove={(state) => {
                      const idx = typeof state?.activeTooltipIndex === 'number' ? state.activeTooltipIndex : null;
                      const pt = idx !== null ? SEVERITY_WAVE[idx] : undefined;
                      setHoveredSeverity(pt ? { t: pt.t, s: pt.s } : null);
                    }}
                    onMouseLeave={() => setHoveredSeverity(null)}
                  >
                    <defs>
                      <linearGradient id="og-wave-grad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#8B5CF6" stopOpacity={hoveredSeverity ? 0.62 : 0.48} />
                        <stop offset="100%" stopColor="#6366F1" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="t" hide />
                    <Tooltip
                      contentStyle={tooltipStyle}
                      labelStyle={{ color: '#948FA8', fontSize: 10.5, marginBottom: 2 }}
                      cursor={{ stroke: '#A78BFA', strokeWidth: 1, strokeDasharray: '4 4' }}
                      formatter={(val: unknown) => {
                        const n = Number(val ?? 0);
                        const tier = severityTier(n);
                        return [
                          <span key="val" style={{ color: tier.color }}>
                            {n}/100 · {tier.label}
                          </span>,
                          'Severity',
                        ];
                      }}
                    />
                    <Area
                      type="linear"
                      dataKey="s"
                      stroke="#A78BFA"
                      strokeWidth={hoveredSeverity ? 2.2 : 1.8}
                      fill="url(#og-wave-grad)"
                      isAnimationActive
                      animationDuration={500}
                      animationEasing="ease-out"
                      activeDot={{
                        r: 5,
                        fill: hoveredSeverity ? severityTier(hoveredSeverity.s).color : '#A78BFA',
                        stroke: '#09080F',
                        strokeWidth: 2,
                      }}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-between font-mono text-[10px] text-slate-400 dark:text-[#948FA8] mt-1 tabular-nums">
                <span>0</span>
                <span className="text-[9.5px] opacity-75">
                  {hoveredSeverity ? severityTier(hoveredSeverity.s).label : 'Hover wave to scrub'}
                </span>
                <span>100</span>
              </div>
            </section>
    ),
    remediation_queue: (
          <section className={`${panelClass} h-full`}>
            {/* Functional Segmented Tab Control */}
            <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#09080F] mb-4">
              {(
                [
                  { id: 'queue', label: 'Queue' },
                  { id: 'policies', label: 'Policies' },
                  { id: 'reports', label: 'Reports' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRightTab(tab.id)}
                  className={`py-1.5 rounded-md text-[11px] font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                    rightTab === tab.id
                      ? 'bg-white dark:bg-[#12101C] text-slate-900 dark:text-[#F3F2F8] shadow-sm'
                      : 'text-slate-500 dark:text-[#948FA8] hover:text-slate-900 dark:hover:text-[#F3F2F8]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {rightTab === 'queue' && (
              <>
                <div className="flex items-center justify-between gap-2 mb-3">
                  <div>
                    <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8] inline-flex items-center gap-1.5">
                      <Wrench className="w-3.5 h-3.5 text-[#A78BFA]" />
                      <span>Automated Fixes</span>
                    </h2>
                    <p className="text-[10.5px] text-slate-500 dark:text-[#948FA8]">
                      One-click CVE &amp; triage queue
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={fixingAll || !canRemediate || openVulns.length === 0}
                    onClick={() => void handleRemediateAll()}
                    className="px-2.5 py-1.5 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/12 hover:bg-[#8B5CF6] hover:text-white text-[10.5px] font-semibold text-[#7C3AED] dark:text-[#A78BFA] transition-colors cursor-pointer disabled:opacity-45 whitespace-nowrap"
                  >
                    {fixingAll ? 'Fixing...' : 'Fix All'}
                  </button>
                </div>

                <div className="space-y-2">
                  {queueItems.map((item) => {
                    const isCrit = item.severity === 'critical';
                    return (
                      <div
                        key={item.id}
                        className={`rounded-xl border px-3 py-2.5 transition-colors ${
                          isCrit
                            ? 'border-[#EF4444]/35 bg-[#EF4444]/[0.06]'
                            : 'border-[#F59E0B]/30 bg-[#F59E0B]/[0.05]'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-[11.5px] font-semibold text-slate-900 dark:text-[#F3F2F8] truncate">
                              {item.title}
                            </div>
                            <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8] truncate mt-0.5">
                              {item.subtitle}
                            </div>
                          </div>
                          {item.autoFixable && item.vulnId ? (
                            <button
                              type="button"
                              disabled={fixingId === item.vulnId}
                              onClick={() => void handleRemediateOne(item.vulnId!, item.title)}
                              className={`text-[10.5px] font-semibold px-2 py-0.5 rounded cursor-pointer shrink-0 ${
                                isCrit
                                  ? 'text-[#FCA5A5] hover:bg-[#450A0A]/90'
                                  : 'text-[#F59E0B] hover:bg-[#F59E0B]/15'
                              }`}
                            >
                              {fixingId === item.vulnId ? '...' : 'Fix'}
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => onNavigate(item.targetView)}
                              className="text-[10.5px] font-semibold text-[#FCA5A5] hover:underline cursor-pointer shrink-0"
                            >
                              Open
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}

                  {queueItems.length === 0 && (
                    <div className="rounded-xl border border-[#10B981]/30 bg-[#10B981]/10 p-4 text-center text-xs text-[#34D399]">
                      <CheckCircle2 className="w-5 h-5 mx-auto mb-1" />
                      All automated remediation items are clear.
                    </div>
                  )}
                </div>

                <div className="mt-3 pt-2.5 border-t border-slate-100 dark:border-[#262238] flex items-center justify-between text-[10.5px] font-mono">
                  <span className="text-slate-500 dark:text-[#948FA8] tabular-nums">
                    {openVulns.length + pendingUsb.length + rogueDevices.length} issues detected
                  </span>
                  <span className="text-[#10B981] dark:text-[#34D399] tabular-nums">
                    {openVulns.length} auto-fixable
                  </span>
                </div>
              </>
            )}

            {rightTab === 'policies' && (
              <div className="space-y-3 text-xs">
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                  Active Control Policies
                </h2>
                {organizations.slice(0, 3).map((org) => (
                  <div
                    key={org.id}
                    className="rounded-xl border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3 space-y-1"
                  >
                    <div className="font-semibold text-slate-900 dark:text-[#F3F2F8]">{org.name}</div>
                    <div className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                      USB: {org.policy.usbDefaultPolicy === 'block_all' ? 'Zero-Trust Hold' : 'Audit Only'}
                    </div>
                    <div className="text-[11px] text-[#34D399]">
                      Auto-Isolate: {org.policy.autoIsolateCritical ? 'Enabled' : 'Disabled'}
                    </div>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => onNavigate('audit')}
                  className="w-full py-2 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white font-semibold cursor-pointer"
                >
                  Configure Policies &amp; RBAC
                </button>
              </div>
            )}

            {rightTab === 'reports' && (
              <div className="space-y-2.5 text-xs">
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                  Export &amp; Compliance
                </h2>
                {[
                  { label: 'Executive Posture (PDF / PPTX)', view: 'audit' },
                  { label: 'SIEM / Syslog (CEF & RFC 5424)', view: 'audit' },
                  { label: 'CVE & Fleet Inventory (.xlsx)', view: 'endpoints' },
                  { label: 'STIX 2.1 Threat Bundle', view: 'audit' },
                ].map((link) => (
                  <button
                    key={link.label}
                    type="button"
                    onClick={() => onNavigate(link.view)}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] text-slate-800 dark:text-[#F3F2F8] hover:border-[#8B5CF6] transition-colors cursor-pointer"
                  >
                    <span className="truncate">{link.label}</span>
                    <ArrowUpRight className="w-3.5 h-3.5 text-[#8B5CF6] dark:text-[#A78BFA] shrink-0" />
                  </button>
                ))}
              </div>
            )}
          </section>
    ),
    recent_activity: (
          <section className={`${panelClass} h-full flex flex-col`}>
            <div className="flex items-center justify-between mb-3">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                Recent Activity
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="text-[10.5px] text-[#7C3AED] dark:text-[#A78BFA] hover:underline cursor-pointer"
              >
                Ledger
              </button>
            </div>
            <div className="space-y-3 flex-1 overflow-y-auto max-h-[260px] pr-1">
              {telemetryEvents.slice(0, 7).map((ev) => {
                const isCrit = ev.severity === 'critical';
                const isHigh = ev.severity === 'high';
                const dotColor = isCrit ? 'bg-[#EF4444]' : isHigh ? 'bg-[#F59E0B]' : 'bg-[#10B981]';
                const textColor = isCrit ? 'text-[#DC2626] dark:text-[#FCA5A5]' : isHigh ? 'text-[#D97706] dark:text-[#F59E0B]' : 'text-[#059669] dark:text-[#10B981]';
                return (
                  <div key={ev.id} className="flex items-start gap-2.5 text-[11px]">
                    <span className={`w-1.5 h-1.5 rounded-full mt-1.5 shrink-0 ${dotColor}`} />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 font-mono text-[10px]">
                        <span className="text-slate-400 dark:text-[#948FA8] tabular-nums">
                          {formatShortAgo(ev.timestamp)}
                        </span>
                        <span className={textColor}>{ev.tag.toLowerCase()}</span>
                      </div>
                      <div className="text-slate-700 dark:text-[#F3F2F8]/90 leading-snug line-clamp-2 mt-0.5">
                        {ev.message}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
    ),
    operations_strip: (
      <section className={`${panelClass} h-full`}>
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
              Operations Overview
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-500 dark:text-[#948FA8]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#10B981]" />Healthy
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#EF4444]" />Critical
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#F59E0B]" />Warning
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#8B5CF6]" />Synced
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 lg:gap-0 divide-y sm:divide-y-0 lg:divide-x divide-slate-200 dark:divide-[#262238]">
          {[
            {
              label: 'Events Processed',
              value: `${Math.round(totalEventsCount / 1000)}k`,
              suffix: '/ 24h',
              unitLabel: 'k ev',
              color: '#8B5CF6',
              data: SPARK_EVENTS,
              footLeft: 'Stream active',
              footRight: `${avgScore}% health`,
              target: 'analytics',
              formatVal: (v: number) => `${v * 3}k events`,
            },
            {
              label: 'Protected Endpoints',
              value: `${onlineEps.length}`,
              suffix: `/ ${endpoints.length} online`,
              unitLabel: '% sync',
              color: '#10B981',
              data: SPARK_HOSTS,
              footLeft: `${encryptedPct}% encrypted`,
              footRight: `${firewallPct}% firewall`,
              target: 'endpoints',
              formatVal: (v: number) => `${v}% online`,
            },
            {
              label: 'Open Findings',
              value: `${openVulns.length}`,
              suffix: '/ detected',
              unitLabel: 'index',
              color: '#F59E0B',
              data: SPARK_FINDINGS,
              footLeft: `${highVulns.length} high`,
              footRight: `${patchPct}% patched`,
              target: 'endpoints',
              formatVal: (v: number) => `${v} score`,
            },
            {
              label: 'Critical Queue',
              value: `${totalPendingActions}`,
              suffix: '/ urgent',
              unitLabel: 'load',
              color: '#EF4444',
              data: SPARK_CRITICAL,
              footLeft: `${pendingUsb.length} USB held`,
              footRight: `${rogueDevices.length} rogue LAN`,
              target: 'usb',
              formatVal: (v: number) => `${v} alerts`,
            },
          ].map((kpi, idx) => {
            const isHovered = hoveredSparkIdx === idx;
            const activePt = hoveredSparkPoint?.cardIdx === idx ? hoveredSparkPoint : null;
            return (
              <div
                key={kpi.label}
                role="button"
                tabIndex={0}
                onClick={() => onNavigate(kpi.target)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onNavigate(kpi.target);
                  }
                }}
                onMouseEnter={() => setHoveredSparkIdx(idx)}
                onMouseLeave={() => {
                  setHoveredSparkIdx(null);
                  setHoveredSparkPoint((prev) => (prev?.cardIdx === idx ? null : prev));
                }}
                className={`group flex flex-col rounded-xl px-3 py-2.5 transition-all duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA] ${
                  idx > 0 ? 'pt-4 sm:pt-2.5 lg:px-5' : 'lg:pr-5'
                } ${
                  isHovered ? 'bg-slate-50/90 dark:bg-[#12101C]/80' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-slate-500 dark:text-[#948FA8] group-hover:text-slate-900 dark:group-hover:text-[#F3F2F8] transition-colors">
                    {kpi.label}
                  </span>
                  <span
                    className={`font-mono text-[10px] tabular-nums transition-opacity duration-150 ${
                      activePt ? 'opacity-100' : 'opacity-0'
                    }`}
                    style={{ color: kpi.color }}
                  >
                    {activePt ? `${activePt.t}: ${activePt.v}` : ''}
                  </span>
                </div>
                <div className="flex items-baseline gap-2 mt-1">
                  <span
                    className={`font-mono text-3xl sm:text-4xl font-bold tabular-nums leading-none transition-transform duration-150 origin-left ${
                      isHovered ? 'scale-[1.03]' : ''
                    }`}
                    style={{
                      color: kpi.color,
                      filter: isHovered ? `drop-shadow(0 0 8px ${kpi.color}40)` : 'none',
                    }}
                  >
                    {kpi.value}
                  </span>
                  <span className="font-mono text-xs text-slate-500 dark:text-[#948FA8] tabular-nums">
                    {kpi.suffix}
                  </span>
                </div>
                <div className="h-16 mt-2" onClick={(e) => e.stopPropagation()}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={kpi.data}
                      margin={{ top: 5, right: 4, left: 4, bottom: 2 }}
                      onMouseMove={(state) => {
                        const pIdx = typeof state?.activeTooltipIndex === 'number' ? state.activeTooltipIndex : null;
                        const pt = pIdx !== null ? kpi.data[pIdx] : undefined;
                        setHoveredSparkPoint(pt ? { cardIdx: idx, t: pt.t, v: pt.v } : null);
                      }}
                      onMouseLeave={() =>
                        setHoveredSparkPoint((prev) => (prev?.cardIdx === idx ? null : prev))
                      }
                    >
                      <defs>
                        <linearGradient id={`og-spark-${idx}`} x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor={kpi.color} stopOpacity={isHovered ? 0.44 : 0.28} />
                          <stop offset="100%" stopColor={kpi.color} stopOpacity={0.01} />
                        </linearGradient>
                      </defs>
                      <XAxis dataKey="t" hide />
                      <Tooltip
                        contentStyle={tooltipStyle}
                        labelStyle={{ color: '#948FA8', fontSize: 10, marginBottom: 1 }}
                        itemStyle={{ color: kpi.color }}
                        cursor={{ stroke: kpi.color, strokeWidth: 1, strokeDasharray: '3 3' }}
                        formatter={(val: unknown) => [kpi.formatVal(Number(val ?? 0)), kpi.label]}
                      />
                      <Area
                        type="linear"
                        dataKey="v"
                        stroke={kpi.color}
                        strokeWidth={isHovered ? 2.3 : 1.7}
                        fill={`url(#og-spark-${idx})`}
                        isAnimationActive
                        animationDuration={450}
                        animationEasing="ease-out"
                        activeDot={{
                          r: 4.5,
                          fill: kpi.color,
                          stroke: '#09080F',
                          strokeWidth: 2,
                        }}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
                <div className="flex items-center justify-between text-[10.5px] font-mono text-slate-500 dark:text-[#948FA8] mt-1 tabular-nums">
                  <span>{kpi.footLeft}</span>
                  <span style={{ color: kpi.color }}>{kpi.footRight}</span>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    ),
    mitre_deepdive: (
      <section className={`${panelClass} h-full`}>
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2">
            {deepDiveTab === 'mitre' ? (
              <KeyRound className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
            ) : (
              <Activity className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
            )}
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
              {deepDiveTab === 'mitre'
                ? 'MITRE ATT&CK Technique Heat Matrix'
                : 'Connected Network IPs & Telemetry'}
            </h2>
          </div>

          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#09080F]">
            <button
              type="button"
              onClick={() => setDeepDiveTab('mitre')}
              className={`px-3 py-1 rounded-md text-[11px] font-medium cursor-pointer transition-colors ${
                deepDiveTab === 'mitre'
                  ? 'bg-white dark:bg-[#12101C] text-slate-900 dark:text-[#F3F2F8] shadow-sm'
                  : 'text-slate-500 dark:text-[#948FA8]'
              }`}
            >
              MITRE Matrix
            </button>
            <button
              type="button"
              onClick={() => setDeepDiveTab('ips')}
              className={`px-3 py-1 rounded-md text-[11px] font-medium cursor-pointer transition-colors ${
                deepDiveTab === 'ips'
                  ? 'bg-white dark:bg-[#12101C] text-slate-900 dark:text-[#F3F2F8] shadow-sm'
                  : 'text-slate-500 dark:text-[#948FA8]'
              }`}
            >
              Connected IPs
            </button>
          </div>
        </div>

        {deepDiveTab === 'mitre' ? (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-[11px] font-mono border-separate border-spacing-1">
                <thead>
                  <tr>
                    <th className="text-left text-slate-500 dark:text-[#948FA8] font-medium px-2 py-1">Endpoint</th>
                    {MITRE_TECHNIQUES.map((t) => (
                      <th
                        key={t.id}
                        className="text-center text-slate-500 dark:text-[#948FA8] font-medium px-1.5 py-1 whitespace-nowrap"
                        title={t.label}
                      >
                        {t.id}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {mitreMatrix.map(({ ep, counts }) => (
                    <tr key={ep.id}>
                      <td className="px-2 py-1.5 text-slate-800 dark:text-[#F3F2F8] font-semibold whitespace-nowrap">
                        {ep.hostname}
                      </td>
                      {counts.map((val, cIdx) => {
                        const bg =
                          val === 0
                            ? 'bg-slate-100 dark:bg-[#09080F] text-slate-400 dark:text-[#948FA8]/40'
                            : val >= 100
                              ? 'bg-[#EF4444] text-white font-bold'
                              : val >= 28
                                ? 'bg-[#F59E0B] text-[#09080F] font-semibold'
                                : val >= 7
                                  ? 'bg-[#8B5CF6] text-white font-semibold'
                                  : 'bg-[#10B981]/20 text-[#059669] dark:bg-[#022C22] dark:text-[#10B981]';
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
                            className={`text-center py-1.5 px-2 rounded ${bg} tabular-nums transition-all duration-150 hover:scale-105 hover:ring-1 hover:ring-slate-900/25 dark:hover:ring-white/60 cursor-pointer`}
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
            <div className="mt-2.5 pt-2.5 border-t border-slate-100 dark:border-[#262238] flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-[#948FA8] min-h-[20px]">
              {hoveredMitre ? (
                <span className="text-[#7C3AED] dark:text-[#A78BFA]">
                  {hoveredMitre.host} → {hoveredMitre.techId} ({hoveredMitre.techLabel}):{' '}
                  <strong className="text-slate-900 dark:text-[#F3F2F8] tabular-nums">{hoveredMitre.count} hits</strong>
                </span>
              ) : (
                <span>Hover any cell to inspect technique telemetry</span>
              )}
              <button
                type="button"
                onClick={() => onNavigate('mitre')}
                className="text-[#7C3AED] dark:text-[#A78BFA] hover:underline cursor-pointer"
              >
                Open Hunting →
              </button>
            </div>
          </>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-[#262238] text-slate-500 dark:text-[#948FA8]">
                <tr>
                  <th className="py-2 pr-3 font-medium">Endpoint</th>
                  <th className="py-2 pr-3 font-medium">IP Address</th>
                  <th className="py-2 pr-3 font-medium">MAC ID</th>
                  <th className="py-2 pr-3 font-medium">OS</th>
                  <th className="py-2 font-medium text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#262238]/60">
                {endpoints.slice(0, 8).map((ep) => (
                  <tr key={ep.id} className="hover:bg-slate-50 dark:hover:bg-[#09080F]/60">
                    <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900 dark:text-[#F3F2F8]">
                      {ep.hostname}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-[#948FA8] tabular-nums">
                      {ep.ip}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-500 dark:text-[#948FA8]">
                      {ep.mac}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600 dark:text-[#948FA8]">{ep.osVersion}</td>
                    <td className="py-2.5 text-right capitalize font-medium">
                      <span
                        className={
                          ep.status === 'online'
                            ? 'text-[#10B981]'
                            : ep.status === 'isolated'
                              ? 'text-[#D97706] dark:text-[#F59E0B]'
                              : 'text-slate-500 dark:text-[#948FA8]'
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
        )}
      </section>
    ),
  };

  return (
    <div className="space-y-4">
      {/* Live Urgent Quarantine Alert Banner (only shown when USB items await action) */}
      {pendingUsb.length > 0 && (
        <motion.div
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-xl border border-[#EF4444]/50 bg-[#FEF2F2] dark:bg-[#450A0A]/80 px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3 min-w-0">
            <AlertTriangle className="w-4.5 h-4.5 text-[#DC2626] dark:text-[#FCA5A5] shrink-0" />
            <div className="text-xs sm:text-[13px] truncate">
              <strong className="text-[#7F1D1D] dark:text-[#FCA5A5]">
                {pendingUsb.length} USB device{pendingUsb.length > 1 ? 's' : ''} held in Zero-Trust quarantine
              </strong>
              <span className="text-[#991B1B]/80 dark:text-[#FCA5A5]/75 font-mono ml-2 hidden md:inline">
                {pendingUsb[0]?.deviceName} · {pendingUsb[0]?.endpointHostname}
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('usb')}
            className="px-4 py-1.5 rounded-lg bg-[#EF4444] hover:bg-[#DC2626] text-white text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            Review Quarantine
          </button>
        </motion.div>
      )}

      {/* Draggable Dashboard Customization Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-[#948FA8]">
          {customizing ? (
            <span className="inline-flex items-center gap-1.5 font-mono text-[#7C3AED] dark:text-[#A78BFA]">
              <GripVertical className="w-3.5 h-3.5" />
              Drag any widget to reorder · resize width or hide panels · saved per user ({userName || 'account'})
            </span>
          ) : (
            <span className="inline-flex items-center gap-2 font-mono text-[10.5px]">
              <span>Showing {visibleWidgets.length}/{layout.length} panels</span>
              <span aria-hidden="true">·</span>
              <span className={savedFlash ? 'text-[#7C3AED] dark:text-[#A78BFA] font-semibold' : ''}>
                {savedFlash ? 'Saved' : `Profile: ${userName || 'Default'}`}
              </span>
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {customizing && (
            <>
              {(['soc', 'compact', 'executive'] as const).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => applyPreset(key)}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] text-[11px] font-medium text-slate-700 dark:text-[#F3F2F8] hover:border-[#6366F1] hover:text-[#4F46E5] dark:hover:text-[#818CF8] cursor-pointer transition-colors"
                >
                  {LAYOUT_PRESETS[key].label}
                </button>
              ))}
              <button
                type="button"
                onClick={resetLayout}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] text-[11px] font-medium text-slate-700 dark:text-[#F3F2F8] hover:border-[#F59E0B] hover:text-[#F59E0B] cursor-pointer transition-colors"
              >
                <RotateCcw className="w-3 h-3" />
                Reset
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => setCustomizing((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-[11px] font-semibold cursor-pointer transition-colors ${
              customizing
                ? 'border-[#8B5CF6] bg-[#8B5CF6] text-white'
                : 'border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] text-slate-700 dark:text-[#F3F2F8] hover:border-[#8B5CF6] hover:text-[#A78BFA]'
            }`}
          >
            <LayoutGrid className="w-3.5 h-3.5" />
            {customizing ? 'Done Customizing' : 'Customize Layout'}
          </button>
        </div>
      </div>

      {/* Restore chips for hidden widgets */}
      {hiddenWidgets.length > 0 && (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-[#262238] bg-slate-50/70 dark:bg-[#12101C]/60 px-3.5 py-2 flex flex-wrap items-center gap-2 text-[11px]">
          <span className="font-mono text-slate-500 dark:text-[#948FA8]">Hidden panels:</span>
          {hiddenWidgets.map((hw) => (
            <button
              key={hw.id}
              type="button"
              onClick={() => toggleWidgetVisibility(hw.id, true)}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[#8B5CF6]/45 bg-[#8B5CF6]/12 text-[#7C3AED] dark:text-[#A78BFA] font-medium cursor-pointer hover:bg-[#8B5CF6]/22"
            >
              <Eye className="w-3 h-3" />
              Show {hw.title}
            </button>
          ))}
        </div>
      )}

      {/* ==================== DRAGGABLE 12-COLUMN CUSTOMIZABLE GRID ==================== */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {visibleWidgets.map((widget, vIdx) => {
          const isDragging = draggingId === widget.id;
          const isOver = dragOverId === widget.id && draggingId !== widget.id;
          return (
            <div
              key={widget.id}
              draggable={customizing}
              onDragStart={(e) => {
                if (!customizing) return;
                setDraggingId(widget.id);
                e.dataTransfer.effectAllowed = 'move';
                e.dataTransfer.setData('text/plain', widget.id);
              }}
              onDragOver={(e) => {
                if (!customizing) return;
                e.preventDefault();
                e.dataTransfer.dropEffect = 'move';
                if (dragOverId !== widget.id) setDragOverId(widget.id);
              }}
              onDragLeave={() => {
                if (dragOverId === widget.id) setDragOverId(null);
              }}
              onDrop={(e) => {
                if (!customizing) return;
                e.preventDefault();
                const droppedId = (e.dataTransfer.getData('text/plain') || draggingId) as WidgetId | null;
                if (droppedId) moveWidgetById(droppedId, widget.id);
                setDraggingId(null);
                setDragOverId(null);
              }}
              onDragEnd={() => {
                setDraggingId(null);
                setDragOverId(null);
              }}
              className={`${SPAN_CLASS[widget.span]} relative flex flex-col transition-all duration-150 ${
                customizing ? 'rounded-2xl cursor-grab active:cursor-grabbing' : ''
              } ${isDragging ? 'opacity-45 scale-[0.98]' : ''} ${
                isOver ? 'ring-2 ring-dashed ring-[#8B5CF6] ring-offset-2 ring-offset-[#F5F4FA] dark:ring-offset-[#09080F] rounded-2xl' : ''
              }`}
            >
              {customizing && (
                <div className="mb-1.5 px-2.5 py-1.5 rounded-lg border border-[#8B5CF6]/40 bg-[#8B5CF6]/12 flex flex-wrap items-center justify-between gap-2 text-[10.5px]">
                  <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-[#7C3AED] dark:text-[#A78BFA] truncate">
                    <GripVertical className="w-3.5 h-3.5 shrink-0" />
                    {widget.title}
                  </span>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      disabled={vIdx === 0}
                      onClick={() => nudgeWidget(widget.id, -1)}
                      title="Move earlier"
                      className="p-1 rounded border border-slate-300/70 dark:border-[#262238] bg-white/80 dark:bg-[#09080F] text-slate-700 dark:text-[#F3F2F8] hover:border-[#8B5CF6] cursor-pointer disabled:opacity-35"
                    >
                      <ArrowUp className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      disabled={vIdx === visibleWidgets.length - 1}
                      onClick={() => nudgeWidget(widget.id, 1)}
                      title="Move later"
                      className="p-1 rounded border border-slate-300/70 dark:border-[#262238] bg-white/80 dark:bg-[#09080F] text-slate-700 dark:text-[#F3F2F8] hover:border-[#8B5CF6] cursor-pointer disabled:opacity-35"
                    >
                      <ArrowDown className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      onClick={() => cycleWidgetSpan(widget.id)}
                      title="Cycle panel width"
                      className="px-2 py-0.5 rounded border border-slate-300/70 dark:border-[#262238] bg-white/80 dark:bg-[#09080F] font-mono text-[10px] font-semibold text-[#A78BFA] hover:border-[#8B5CF6] cursor-pointer"
                    >
                      Width: {SPAN_LABELS[widget.span]}
                    </button>
                    <button
                      type="button"
                      onClick={() => toggleWidgetVisibility(widget.id, false)}
                      title="Hide panel"
                      className="p-1 rounded border border-[#F59E0B]/40 bg-white/80 dark:bg-[#09080F] text-[#D97706] dark:text-[#F59E0B] hover:bg-[#F59E0B]/15 cursor-pointer"
                    >
                      <EyeOff className="w-3 h-3" />
                    </button>
                  </div>
                </div>
              )}
              <div className="flex-1">{widgetContentMap[widget.id]}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
