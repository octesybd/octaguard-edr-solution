import React, { useMemo, useState } from "react";
import { motion } from "framer-motion";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
} from "recharts";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import type {
  Endpoint,
  NetworkDevice,
  Organization,
  TelemetryEvent,
  ThreatFeed,
  UsbEvent,
  Vulnerability,
  WebRule,
} from "../../types";
import { apiFetch } from "../../lib/api";
import {
  TopographicMeshMap,
  type TerrainZoneNode,
} from "../TopographicMeshMap";

interface Props {
  organizations: Organization[];
  endpoints: Endpoint[];
  networkDevices: NetworkDevice[];
  usbEvents: UsbEvent[];
  vulnerabilities: Vulnerability[];
  webRules: WebRule[];
  threatFeeds: ThreatFeed[];
  telemetryEvents: TelemetryEvent[];
  heartbeatMetrics: {
    bufferedTicks: number;
    lastFlushAt: string;
    batchIntervalSec: number;
  };
  simulatorBusy: string | null;
  canRemediate?: boolean;
  onRefresh?: () => void;
  onToast?: (msg: string, tone?: "success" | "warning" | "danger") => void;
  onSimulate: (scenario: "usb" | "rogue" | "phishing" | "cve") => void;
  onNavigate: (view: string) => void;
}

const MITRE_TECHNIQUES = [
  { id: "T1003", label: "OS Cred Dump" },
  { id: "T1021.004", label: "SSH Lateral" },
  { id: "T1059", label: "Cmd Scripting" },
  { id: "T1078", label: "Valid Accounts" },
  { id: "T1110.001", label: "Brute Force" },
  { id: "T1187", label: "Forced Auth" },
  { id: "T1548", label: "Priv Escalation" },
  { id: "T1574.001", label: "DLL Hijack" },
];

const INGESTION_BARS = [
  { slot: "00", val: 42 },
  { slot: "01", val: 58 },
  { slot: "02", val: 64 },
  { slot: "03", val: 72 },
  { slot: "04", val: 68 },
  { slot: "05", val: 54 },
  { slot: "06", val: 46 },
  { slot: "07", val: 38 },
  { slot: "08", val: 44 },
  { slot: "09", val: 36 },
  { slot: "10", val: 48 },
  { slot: "11", val: 62 },
  { slot: "12", val: 70 },
  { slot: "13", val: 78 },
  { slot: "14", val: 84 },
  { slot: "15", val: 76 },
  { slot: "16", val: 66 },
  { slot: "17", val: 88 },
];

const SEVERITY_WAVE = [
  { x: 0, s: 12 },
  { x: 1, s: 58 },
  { x: 2, s: 16 },
  { x: 3, s: 44 },
  { x: 4, s: 14 },
  { x: 5, s: 68 },
  { x: 6, s: 18 },
  { x: 7, s: 38 },
  { x: 8, s: 12 },
  { x: 9, s: 72 },
  { x: 10, s: 20 },
  { x: 11, s: 46 },
  { x: 12, s: 15 },
  { x: 13, s: 82 },
  { x: 14, s: 14 },
  { x: 15, s: 40 },
  { x: 16, s: 12 },
  { x: 17, s: 62 },
  { x: 18, s: 18 },
  { x: 19, s: 94 },
  { x: 20, s: 16 },
  { x: 21, s: 52 },
  { x: 22, s: 14 },
  { x: 23, s: 64 },
  { x: 24, s: 18 },
  { x: 25, s: 36 },
  { x: 26, s: 12 },
  { x: 27, s: 74 },
  { x: 28, s: 20 },
  { x: 29, s: 48 },
];

const SPARK_EVENTS = [
  { i: 0, v: 36 },
  { i: 1, v: 52 },
  { i: 2, v: 44 },
  { i: 3, v: 64 },
  { i: 4, v: 48 },
  { i: 5, v: 70 },
  { i: 6, v: 58 },
  { i: 7, v: 76 },
  { i: 8, v: 62 },
  { i: 9, v: 84 },
];

const SPARK_HOSTS = [
  { i: 0, v: 62 },
  { i: 1, v: 68 },
  { i: 2, v: 54 },
  { i: 3, v: 74 },
  { i: 4, v: 66 },
  { i: 5, v: 72 },
  { i: 6, v: 64 },
  { i: 7, v: 78 },
  { i: 8, v: 80 },
  { i: 9, v: 74 },
];

const SPARK_FINDINGS = [
  { i: 0, v: 52 },
  { i: 1, v: 48 },
  { i: 2, v: 66 },
  { i: 3, v: 42 },
  { i: 4, v: 58 },
  { i: 5, v: 38 },
  { i: 6, v: 54 },
  { i: 7, v: 44 },
  { i: 8, v: 60 },
  { i: 9, v: 46 },
];

const SPARK_CRITICAL = [
  { i: 0, v: 22 },
  { i: 1, v: 44 },
  { i: 2, v: 28 },
  { i: 3, v: 62 },
  { i: 4, v: 38 },
  { i: 5, v: 56 },
  { i: 6, v: 48 },
  { i: 7, v: 74 },
  { i: 8, v: 42 },
  { i: 9, v: 50 },
];

const tooltipStyle = {
  backgroundColor: "#14191F",
  border: "1px solid #232B35",
  borderRadius: 10,
  fontSize: 11.5,
  color: "#F3F4F6",
  boxShadow: "0 14px 30px rgba(0, 0, 0, 0.45)",
  fontFamily: "var(--og-font-mono)",
};

const panelClass =
  "rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#11161C] p-5 transition-colors";

const formatShortAgo = (iso: string) => {
  const diffMin = Math.max(
    1,
    Math.round((Date.now() - new Date(iso).getTime()) / 60_000),
  );
  if (diffMin < 60) return `${diffMin}m ago`;
  const hrs = Math.round(diffMin / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
};

function RadialGauge({
  value,
  max,
  label,
  color,
  trackColor,
}: {
  value: number;
  max: number;
  label: string;
  color: string;
  trackColor: string;
}) {
  const safeMax = Math.max(1, max);
  const ratio = Math.min(1, Math.max(0, value / safeMax));
  const r = 42;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ * (1 - ratio);

  return (
    <div className="flex flex-col items-center gap-2">
      <div className="relative w-28 h-28 flex items-center justify-center">
        <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={trackColor}
            strokeWidth="7"
          />
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={color}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circ}
            strokeDashoffset={dashOffset}
            className="transition-all duration-500"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F4F6] tabular-nums leading-none">
            {value}
          </span>
          <span className="font-mono text-[10px] text-slate-500 dark:text-[#9CA3AF] mt-1 tabular-nums">
            / {safeMax}
          </span>
        </div>
      </div>
      <span className="text-[11px] font-medium text-slate-600 dark:text-[#9CA3AF] text-center">
        {label}
      </span>
    </div>
  );
}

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
  canRemediate = false,
  onRefresh,
  onToast,
  onSimulate,
  onNavigate,
}: Props) {
  const [rightTab, setRightTab] = useState<"queue" | "policies" | "reports">(
    "queue",
  );
  const [matrixOsFilter, setMatrixOsFilter] = useState<
    "all" | "windows" | "darwin" | "linux"
  >("all");
  const [deepDiveTab, setDeepDiveTab] = useState<"mitre" | "ips">("mitre");
  const [hoveredMitre, setHoveredMitre] = useState<{
    host: string;
    techId: string;
    techLabel: string;
    count: number;
  } | null>(null);
  const [hoveredDotInfo, setHoveredDotInfo] = useState<string | null>(null);
  const [fixingId, setFixingId] = useState<string | null>(null);
  const [fixingAll, setFixingAll] = useState(false);

  const avgScore = organizations.length
    ? Math.round(
        organizations.reduce((acc, o) => acc + o.securityScore, 0) /
          organizations.length,
      )
    : 94;

  const onlineEps = endpoints.filter((e) => e.status === "online");
  const isolatedEps = endpoints.filter((e) => e.status === "isolated");
  const pendingUsb = usbEvents.filter((u) => u.status === "pending");
  const rogueDevices = networkDevices.filter((d) => d.rogue);
  const openVulns = vulnerabilities.filter((v) => !v.resolved);
  const critVulns = openVulns.filter((v) => v.severity === "critical");
  const highVulns = openVulns.filter((v) => v.severity === "high");

  const webBlockedHits =
    webRules.reduce((s, r) => s + r.hitCount, 0) +
    threatFeeds.reduce((s, f) => s + f.blockedHits, 0);
  const totalEventsCount =
    248_620 + telemetryEvents.length * 14 + webBlockedHits * 12;

  const encryptedPct = endpoints.length
    ? Math.round(
        (endpoints.filter((e) => e.diskEncrypted).length / endpoints.length) *
          100,
      )
    : 100;
  const firewallPct = endpoints.length
    ? Math.round(
        (endpoints.filter((e) => e.firewallEnabled).length / endpoints.length) *
          100,
      )
    : 100;
  const patchPct = vulnerabilities.length
    ? Math.round(
        (vulnerabilities.filter((v) => v.resolved).length /
          vulnerabilities.length) *
          100,
      )
    : 100;
  const usbZeroTrustPct = usbEvents.length
    ? Math.round(
        ((usbEvents.length - pendingUsb.length) / usbEvents.length) * 100,
      )
    : 100;

  const totalPendingActions =
    pendingUsb.length + critVulns.length + rogueDevices.length;

  // Dynamic zone nodes for the interactive 3D topographic terrain map
  const terrainNodes = useMemo<TerrainZoneNode[]>(() => {
    const epStatus: TerrainZoneNode["status"] =
      isolatedEps.length > 0 || critVulns.length > 0
        ? "critical"
        : openVulns.length > 0
          ? "drift"
          : "synced";
    const lanStatus: TerrainZoneNode["status"] =
      rogueDevices.length > 0 ? "critical" : "synced";
    const usbStatus: TerrainZoneNode["status"] =
      pendingUsb.length > 0 ? "critical" : "synced";
    const webStatus: TerrainZoneNode["status"] =
      webRules.length > 0 ? "synced" : "drift";

    return [
      {
        id: "auth",
        label: "Auth Core",
        sublabel: "RBAC & 2FA active",
        status: "synced",
        metricText: `${organizations.length} org${organizations.length === 1 ? "" : "s"}`,
        xPct: 16,
        yPct: 38,
        stemDropPct: 42,
        targetView: "audit",
        iconKey: "auth",
      },
      {
        id: "lan",
        label: "LAN Edge",
        sublabel: rogueDevices.length
          ? `${rogueDevices.length} rogue node`
          : "All MACs trusted",
        status: lanStatus,
        metricText: `${networkDevices.length} nodes`,
        xPct: 33,
        yPct: 50,
        stemDropPct: 28,
        targetView: "network",
        iconKey: "network",
      },
      {
        id: "endpoints",
        label: "Endpoints",
        sublabel: `${openVulns.length} open CVEs`,
        status: epStatus,
        metricText: `${onlineEps.length}/${endpoints.length} online`,
        xPct: 54,
        yPct: 30,
        stemDropPct: 56,
        targetView: "endpoints",
        iconKey: "endpoints",
      },
      {
        id: "usb",
        label: "USB Shield",
        sublabel: pendingUsb.length
          ? `${pendingUsb.length} held in quarantine`
          : "Zero-Trust clear",
        status: usbStatus,
        metricText: `${usbEvents.length} events`,
        xPct: 72,
        yPct: 56,
        stemDropPct: 26,
        targetView: "usb",
        iconKey: "usb",
      },
      {
        id: "web",
        label: "Web DNS",
        sublabel: `${webBlockedHits.toLocaleString()} hits blocked`,
        status: webStatus,
        metricText: `${webRules.length} rules`,
        xPct: 86,
        yPct: 36,
        stemDropPct: 46,
        targetView: "web",
        iconKey: "web",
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
      matrixOsFilter === "all"
        ? endpoints
        : endpoints.filter((e) => e.os === matrixOsFilter);
    return [
      {
        name: "Workstations",
        dots: filteredEps.slice(0, 14).map((ep) => ({
          id: ep.id,
          label: `${ep.hostname} (${ep.status})`,
          tone:
            ep.status === "isolated"
              ? "critical"
              : ep.status === "offline"
                ? "drift"
                : "synced",
        })),
        target: "endpoints",
      },
      {
        name: "LAN Nodes",
        dots: networkDevices.slice(0, 14).map((d) => ({
          id: d.id,
          label: `${d.hostname} · ${d.ip}`,
          tone: d.rogue ? "critical" : d.trusted ? "synced" : "drift",
        })),
        target: "network",
      },
      {
        name: "CVE Checks",
        dots: vulnerabilities.slice(0, 14).map((v) => ({
          id: v.id,
          label: `${v.cveId} (${v.resolved ? "patched" : v.severity})`,
          tone: v.resolved
            ? "synced"
            : v.severity === "critical"
              ? "critical"
              : "drift",
        })),
        target: "endpoints",
      },
      {
        name: "USB Queue",
        dots: usbEvents.slice(0, 14).map((u) => ({
          id: u.id,
          label: `${u.deviceName} (${u.status})`,
          tone:
            u.status === "pending" || u.status === "blacklisted"
              ? "critical"
              : u.status === "declined_ejected"
                ? "drift"
                : "synced",
        })),
        target: "usb",
      },
    ];
  }, [endpoints, matrixOsFilter, networkDevices, usbEvents, vulnerabilities]);

  // Combined Automated Remediation Queue
  const queueItems = useMemo(() => {
    const items: Array<{
      id: string;
      kind: "cve" | "usb" | "rogue";
      title: string;
      subtitle: string;
      severity: "critical" | "warning";
      autoFixable: boolean;
      vulnId?: string;
      targetView: string;
    }> = [];

    pendingUsb.slice(0, 2).forEach((u) => {
      items.push({
        id: `q-usb-${u.id}`,
        kind: "usb",
        title: `${u.deviceName} held`,
        subtitle: `${u.endpointHostname} · awaiting decision`,
        severity: "critical",
        autoFixable: false,
        targetView: "usb",
      });
    });

    rogueDevices.slice(0, 1).forEach((d) => {
      items.push({
        id: `q-rogue-${d.id}`,
        kind: "rogue",
        title: `Rogue host ${d.hostname}`,
        subtitle: `${d.ip} · open ports ${d.openPorts.slice(0, 3).join(", ")}`,
        severity: "critical",
        autoFixable: false,
        targetView: "network",
      });
    });

    openVulns.slice(0, 4).forEach((v) => {
      items.push({
        id: `q-cve-${v.id}`,
        kind: "cve",
        title: `${v.cveId} on ${v.endpointHostname}`,
        subtitle: v.title,
        severity: v.severity === "critical" ? "critical" : "warning",
        autoFixable: true,
        vulnId: v.id,
        targetView: "endpoints",
      });
    });

    return items.slice(0, 5);
  }, [openVulns, pendingUsb, rogueDevices]);

  const handleRemediateOne = async (vulnId: string, label: string) => {
    if (!canRemediate) {
      onToast?.(
        "Your role does not allow vulnerability remediation.",
        "warning",
      );
      return;
    }
    setFixingId(vulnId);
    try {
      await apiFetch(`/api/vulnerabilities/${vulnId}/remediate`, {
        method: "POST",
      });
      onToast?.(`Remediated ${label}`, "success");
      onRefresh?.();
    } catch (err) {
      onToast?.(
        err instanceof Error ? err.message : "Remediation failed.",
        "danger",
      );
    } finally {
      setFixingId(null);
    }
  };

  const handleRemediateAll = async () => {
    const fixable = openVulns.slice(0, 4);
    if (fixable.length === 0) {
      onNavigate("endpoints");
      return;
    }
    if (!canRemediate) {
      onToast?.(
        "Admin or SOC Analyst role required to apply remediations.",
        "warning",
      );
      return;
    }
    setFixingAll(true);
    try {
      for (const v of fixable) {
        await apiFetch(`/api/vulnerabilities/${v.id}/remediate`, {
          method: "POST",
        });
      }
      onToast?.(
        `Applied automated remediation to ${fixable.length} findings`,
        "success",
      );
      onRefresh?.();
    } catch (err) {
      onToast?.(
        err instanceof Error ? err.message : "Batch remediation failed.",
        "danger",
      );
    } finally {
      setFixingAll(false);
    }
  };

  const mitreMatrix = useMemo(() => {
    return endpoints.slice(0, 6).map((ep, rIdx) => {
      const counts = MITRE_TECHNIQUES.map((_, cIdx) => {
        const seed =
          (rIdx * 13 +
            cIdx * 19 +
            ep.hostname.length * 7 +
            openVulns.length * 3) %
          11;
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

  const defenseBars = [
    {
      label: "Patch Compliance",
      value: patchPct,
      auto: Math.max(40, patchPct - 8),
      color: "#10B981",
    },
    {
      label: "Disk Encryption",
      value: encryptedPct,
      auto: Math.max(45, encryptedPct - 5),
      color: "#34D399",
    },
    {
      label: "Firewall Coverage",
      value: firewallPct,
      auto: Math.max(38, firewallPct - 6),
      color: "#F59E0B",
    },
    {
      label: "USB Zero-Trust",
      value: usbZeroTrustPct,
      auto: Math.max(42, usbZeroTrustPct - 4),
      color: "#10B981",
    },
  ];

  return (
    <div className="space-y-4">
      {/* Live Urgent Quarantine Alert Banner (only shown when USB items await action) */}
      {pendingUsb.length > 0 && (
        <motion.div
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-xl border border-[#F97316]/50 bg-[#F97316]/10 px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3 min-w-0">
            <AlertTriangle className="w-4.5 h-4.5 text-[#F97316] shrink-0" />
            <div className="text-xs sm:text-[13px] truncate">
              <strong className="text-slate-900 dark:text-[#F3F4F6]">
                {pendingUsb.length} USB device{pendingUsb.length > 1 ? "s" : ""}{" "}
                held in Zero-Trust quarantine
              </strong>
              <span className="text-slate-600 dark:text-[#9CA3AF] font-mono ml-2 hidden md:inline">
                {pendingUsb[0]?.deviceName} · {pendingUsb[0]?.endpointHostname}
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("usb")}
            className="px-4 py-1.5 rounded-lg bg-[#F97316] hover:bg-[#FB923C] text-[#0B0E11] text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            Review Quarantine
          </button>
        </motion.div>
      )}

      {/* ==================== MAIN 3-COLUMN TACTICAL COMMAND GRID ==================== */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* LEFT COLUMN (3 cols): Title + Dual Radial Gauges + Effort Bars + Status Dot Matrix */}
        <div className="xl:col-span-3 flex flex-col gap-4">
          {/* Header + Dual Gauges */}
          <section className={panelClass}>
            <h1 className="font-display text-2xl font-extrabold tracking-tight leading-tight text-slate-900 dark:text-[#F3F4F6] text-balance">
              Security &amp; Endpoint Posture
            </h1>
            <p className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-1.5">
              Monitoring {endpoints.length} endpoints · {networkDevices.length}{" "}
              LAN nodes
            </p>

            <div className="grid grid-cols-2 gap-3 mt-5 pt-2">
              <RadialGauge
                value={totalPendingActions}
                max={Math.max(12, totalPendingActions + 8)}
                label="Pending Alerts"
                color="#F59E0B"
                trackColor="rgba(148, 163, 184, 0.16)"
              />
              <RadialGauge
                value={onlineEps.length}
                max={Math.max(1, endpoints.length)}
                label="Hosts Synced"
                color="#10B981"
                trackColor="rgba(148, 163, 184, 0.16)"
              />
            </div>
          </section>

          {/* Defense Coverage Bars */}
          <section className={panelClass}>
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                Defense Coverage
              </h2>
              <span className="font-mono text-[10.5px] text-[#34D399] tabular-nums">
                {avgScore}% avg
              </span>
            </div>
            <div className="space-y-3.5">
              {defenseBars.map((bar) => (
                <div key={bar.label} className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="text-slate-700 dark:text-[#F3F4F6] font-medium truncate">
                      {bar.label}
                    </span>
                    <span className="font-mono text-slate-500 dark:text-[#9CA3AF] tabular-nums shrink-0">
                      <span className="text-slate-900 dark:text-[#F3F4F6] font-semibold">
                        {bar.value}%
                      </span>{" "}
                      · {bar.auto}% auto
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-[#0B0E11] overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${bar.value}%`,
                        backgroundColor: bar.color,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
            <div className="flex items-center gap-4 mt-4 pt-3 border-t border-slate-100 dark:border-[#232B35] text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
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

          {/* Dot Status Matrix by Environment */}
          <section className={`${panelClass} flex-1 flex flex-col`}>
            <div className="flex items-center justify-between gap-2 mb-3">
              <select
                value={matrixOsFilter}
                onChange={(e) =>
                  setMatrixOsFilter(
                    e.target.value as "all" | "windows" | "darwin" | "linux",
                  )
                }
                aria-label="Filter posture matrix by OS"
                className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-1 text-[11px] font-medium text-slate-800 dark:text-[#F3F4F6] cursor-pointer"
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
                className="p-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] text-slate-500 dark:text-[#9CA3AF] hover:border-[#10B981] hover:text-[#10B981] cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>

            <h2 className="font-display text-xs font-semibold text-slate-900 dark:text-[#F3F4F6] mb-3">
              Posture Matrix by Layer
            </h2>

            <div className="space-y-2.5 flex-1">
              {matrixRows.map((row) => (
                <div
                  key={row.name}
                  className="flex items-center justify-between gap-3"
                >
                  <button
                    type="button"
                    onClick={() => onNavigate(row.target)}
                    className="text-[11px] text-slate-600 dark:text-[#9CA3AF] hover:text-[#34D399] truncate w-20 text-left cursor-pointer shrink-0"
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
                            className="w-2 h-2 rounded-full bg-slate-200/70 dark:bg-[#232B35]"
                            aria-hidden="true"
                          />
                        );
                      }
                      const colorCls =
                        dot.tone === "critical"
                          ? "bg-[#F97316]"
                          : dot.tone === "drift"
                            ? "bg-[#F59E0B]"
                            : "bg-[#10B981]";
                      return (
                        <button
                          key={dot.id}
                          type="button"
                          title={dot.label}
                          onMouseEnter={() => setHoveredDotInfo(dot.label)}
                          onMouseLeave={() => setHoveredDotInfo(null)}
                          onClick={() => onNavigate(row.target)}
                          className={`w-2.5 h-2.5 rounded-full ${colorCls} hover:scale-125 transition-transform cursor-pointer`}
                          aria-label={dot.label}
                        />
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-3 pt-2.5 border-t border-slate-100 dark:border-[#232B35] flex items-center justify-between text-[10.5px] min-h-[20px]">
              {hoveredDotInfo ? (
                <span className="font-mono text-[#34D399] truncate">
                  {hoveredDotInfo}
                </span>
              ) : (
                <div className="flex items-center gap-3 text-slate-500 dark:text-[#9CA3AF]">
                  <span className="inline-flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#10B981]" />
                    Synced
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#F59E0B]" />
                    Drift
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#F97316]" />
                    Critical
                  </span>
                </div>
              )}
            </div>
          </section>
        </div>

        {/* CENTER COLUMN (6 cols): 3 KPI Strip + 3D Topographic Mesh Map + Dual Micro-Charts */}
        <div className="xl:col-span-6 flex flex-col gap-4">
          {/* 3 Compact Top KPI Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <section className={panelClass}>
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#9CA3AF]">
                <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0" />
                <span>Threats Neutralized</span>
              </div>
              <div className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F4F6] mt-2 tabular-nums">
                {(
                  webBlockedHits +
                  vulnerabilities.filter((v) => v.resolved).length +
                  42
                ).toLocaleString()}
              </div>
              <div className="text-[11px] text-[#10B981] dark:text-[#34D399] mt-1 font-medium">
                +23% vs last period
              </div>
            </section>

            <section className={panelClass}>
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#9CA3AF]">
                <Clock className="w-4 h-4 text-[#34D399] shrink-0" />
                <span>Avg. Containment</span>
              </div>
              <div className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F4F6] mt-2 tabular-nums">
                1.8m{" "}
                <span className="text-xs font-sans font-normal text-slate-500 dark:text-[#9CA3AF]">
                  MTTR
                </span>
              </div>
              <div className="text-[11px] text-[#34D399] mt-1 font-medium">
                Heartbeat every {heartbeatMetrics.batchIntervalSec}s
              </div>
            </section>

            <section className={panelClass}>
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#9CA3AF]">
                <CheckCircle2 className="w-4 h-4 text-[#F59E0B] shrink-0" />
                <span>Compliance Score</span>
              </div>
              <div className="font-mono text-2xl font-bold text-slate-900 dark:text-[#F3F4F6] mt-2 tabular-nums">
                {avgScore}.4%
              </div>
              <div className="text-[11px] text-[#10B981] dark:text-[#34D399] mt-1 font-medium">
                +1.2% improvement
              </div>
            </section>
          </div>

          {/* HERO: Interactive 3D Topographic Security Mesh */}
          <section className={`${panelClass} flex-1 flex flex-col gap-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  Environment Security Topology
                </h2>
                <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                  Live defense posture across control plane zones · click any
                  node to inspect
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: "usb", label: "Sim USB" },
                    { id: "rogue", label: "Sim Rogue" },
                    { id: "phishing", label: "Sim Phish" },
                    { id: "cve", label: "Sim CVE" },
                  ] as const
                ).map((btn) => (
                  <button
                    key={btn.id}
                    type="button"
                    disabled={simulatorBusy !== null}
                    onClick={() => onSimulate(btn.id)}
                    className="px-2.5 py-1 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] text-[10.5px] font-medium text-slate-700 dark:text-[#F3F4F6] hover:border-[#10B981] hover:text-[#10B981] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                  >
                    {simulatorBusy === btn.id ? "..." : btn.label}
                  </button>
                ))}
              </div>
            </div>

            <TopographicMeshMap
              nodes={terrainNodes}
              onSelectNode={onNavigate}
            />

            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-[#9CA3AF]">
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
                  <span className="w-2 h-2 rounded-full bg-[#F97316]" />
                  Critical
                </span>
              </div>
              <span className="font-mono text-[10.5px] tabular-nums">
                {totalEventsCount.toLocaleString()} total events ingested
              </span>
            </div>
          </section>

          {/* Dual Bottom Micro-Charts (Segmented Activity Bars + Spiky Severity Wave) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <section className={panelClass}>
              <div className="flex items-center justify-between mb-3">
                <h3 className="font-display text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  Telemetry Ingestion Activity
                </h3>
                <span className="font-mono text-[10.5px] text-[#34D399] tabular-nums">
                  24h
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={INGESTION_BARS}
                    margin={{ top: 4, right: 2, left: 2, bottom: 0 }}
                  >
                    <XAxis dataKey="slot" hide />
                    <Tooltip
                      contentStyle={tooltipStyle}
                      itemStyle={{ color: "#34D399" }}
                      cursor={{ fill: "rgba(16, 185, 129, 0.10)" }}
                      formatter={(val: unknown) => [
                        `${Number(val ?? 0) * 140} events`,
                        "Volume",
                      ]}
                    />
                    <Bar dataKey="val" radius={[3, 3, 1, 1]}>
                      {INGESTION_BARS.map((b, i) => (
                        <Cell
                          key={b.slot}
                          fill={i % 4 === 3 ? "#34D399" : "#10B981"}
                          fillOpacity={0.45 + (b.val / 100) * 0.55}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-between font-mono text-[10px] text-slate-400 dark:text-[#9CA3AF] mt-1 tabular-nums">
                <span>00:00</span>
                <span>24:00</span>
              </div>
            </section>

            <section className={panelClass}>
              <div className="flex items-center justify-between mb-3">
                <h3 className="font-display text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  Threat Severity Index
                </h3>
                <span className="font-mono text-[10.5px] text-[#F59E0B] tabular-nums">
                  Live
                </span>
              </div>
              <div className="h-28">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={SEVERITY_WAVE}
                    margin={{ top: 4, right: 2, left: 2, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient
                        id="og-wave-grad"
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop
                          offset="0%"
                          stopColor="#10B981"
                          stopOpacity={0.45}
                        />
                        <stop
                          offset="100%"
                          stopColor="#10B981"
                          stopOpacity={0.02}
                        />
                      </linearGradient>
                    </defs>
                    <Tooltip
                      contentStyle={tooltipStyle}
                      itemStyle={{ color: "#34D399" }}
                      formatter={(val: unknown) => [
                        `${Number(val ?? 0)}`,
                        "Severity Index",
                      ]}
                    />
                    <Area
                      type="linear"
                      dataKey="s"
                      stroke="#34D399"
                      strokeWidth={1.6}
                      fill="url(#og-wave-grad)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-between font-mono text-[10px] text-slate-400 dark:text-[#9CA3AF] mt-1 tabular-nums">
                <span>0</span>
                <span>100</span>
              </div>
            </section>
          </div>
        </div>

        {/* RIGHT COLUMN (3 cols): Tabbed Automated Remediation + Recent Activity */}
        <div className="xl:col-span-3 flex flex-col gap-4">
          <section className={panelClass}>
            {/* Functional Segmented Tab Control */}
            <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#0B0E11] mb-4">
              {(
                [
                  { id: "queue", label: "Queue" },
                  { id: "policies", label: "Policies" },
                  { id: "reports", label: "Reports" },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRightTab(tab.id)}
                  className={`py-1.5 rounded-md text-[11px] font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                    rightTab === tab.id
                      ? "bg-white dark:bg-[#14191F] text-slate-900 dark:text-[#F3F4F6] shadow-sm"
                      : "text-slate-500 dark:text-[#9CA3AF] hover:text-slate-900 dark:hover:text-[#F3F4F6]"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {rightTab === "queue" && (
              <>
                <div className="flex items-center justify-between gap-2 mb-3">
                  <div>
                    <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-1.5">
                      <Wrench className="w-3.5 h-3.5 text-[#10B981]" />
                      <span>Automated Fixes</span>
                    </h2>
                    <p className="text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                      One-click CVE &amp; triage queue
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={
                      fixingAll || !canRemediate || openVulns.length === 0
                    }
                    onClick={() => void handleRemediateAll()}
                    className="px-2.5 py-1.5 rounded-lg border border-[#10B981]/40 bg-[#10B981]/10 hover:bg-[#10B981] hover:text-[#0B0E11] text-[10.5px] font-semibold text-[#10B981] dark:text-[#34D399] transition-colors cursor-pointer disabled:opacity-45 whitespace-nowrap"
                  >
                    {fixingAll ? "Fixing..." : "Fix All"}
                  </button>
                </div>

                <div className="space-y-2">
                  {queueItems.map((item) => {
                    const isCrit = item.severity === "critical";
                    return (
                      <div
                        key={item.id}
                        className={`rounded-xl border px-3 py-2.5 transition-colors ${
                          isCrit
                            ? "border-[#F97316]/35 bg-[#F97316]/[0.06]"
                            : "border-[#F59E0B]/30 bg-[#F59E0B]/[0.05]"
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-[11.5px] font-semibold text-slate-900 dark:text-[#F3F4F6] truncate">
                              {item.title}
                            </div>
                            <div className="text-[10.5px] text-slate-500 dark:text-[#9CA3AF] truncate mt-0.5">
                              {item.subtitle}
                            </div>
                          </div>
                          {item.autoFixable && item.vulnId ? (
                            <button
                              type="button"
                              disabled={fixingId === item.vulnId}
                              onClick={() =>
                                void handleRemediateOne(
                                  item.vulnId!,
                                  item.title,
                                )
                              }
                              className={`text-[10.5px] font-semibold px-2 py-0.5 rounded cursor-pointer shrink-0 ${
                                isCrit
                                  ? "text-[#F97316] hover:bg-[#F97316]/15"
                                  : "text-[#F59E0B] hover:bg-[#F59E0B]/15"
                              }`}
                            >
                              {fixingId === item.vulnId ? "..." : "Fix"}
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => onNavigate(item.targetView)}
                              className="text-[10.5px] font-semibold text-[#F97316] hover:underline cursor-pointer shrink-0"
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

                <div className="mt-3 pt-2.5 border-t border-slate-100 dark:border-[#232B35] flex items-center justify-between text-[10.5px] font-mono">
                  <span className="text-slate-500 dark:text-[#9CA3AF] tabular-nums">
                    {openVulns.length + pendingUsb.length + rogueDevices.length}{" "}
                    issues detected
                  </span>
                  <span className="text-[#10B981] dark:text-[#34D399] tabular-nums">
                    {openVulns.length} auto-fixable
                  </span>
                </div>
              </>
            )}

            {rightTab === "policies" && (
              <div className="space-y-3 text-xs">
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  Active Control Policies
                </h2>
                {organizations.slice(0, 3).map((org) => (
                  <div
                    key={org.id}
                    className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 space-y-1"
                  >
                    <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                      {org.name}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                      USB:{" "}
                      {org.policy.usbDefaultPolicy === "block_all"
                        ? "Zero-Trust Hold"
                        : "Audit Only"}
                    </div>
                    <div className="text-[11px] text-[#34D399]">
                      Auto-Isolate:{" "}
                      {org.policy.autoIsolateCritical ? "Enabled" : "Disabled"}
                    </div>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => onNavigate("audit")}
                  className="w-full py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer"
                >
                  Configure Policies &amp; RBAC
                </button>
              </div>
            )}

            {rightTab === "reports" && (
              <div className="space-y-2.5 text-xs">
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  Export &amp; Compliance
                </h2>
                {[
                  { label: "Executive Posture (PDF / PPTX)", view: "audit" },
                  { label: "SIEM / Syslog (CEF & RFC 5424)", view: "audit" },
                  { label: "CVE & Fleet Inventory (.xlsx)", view: "endpoints" },
                  { label: "STIX 2.1 Threat Bundle", view: "audit" },
                ].map((link) => (
                  <button
                    key={link.label}
                    type="button"
                    onClick={() => onNavigate(link.view)}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] text-slate-800 dark:text-[#F3F4F6] hover:border-[#10B981] transition-colors cursor-pointer"
                  >
                    <span className="truncate">{link.label}</span>
                    <ArrowUpRight className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Recent Activity Feed */}
          <section className={`${panelClass} flex-1 flex flex-col`}>
            <div className="flex items-center justify-between mb-3">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                Recent Activity
              </h2>
              <button
                type="button"
                onClick={() => onNavigate("audit")}
                className="text-[10.5px] text-[#34D399] hover:underline cursor-pointer"
              >
                Ledger
              </button>
            </div>
            <div className="space-y-3 flex-1 overflow-y-auto max-h-[260px] pr-1">
              {telemetryEvents.slice(0, 7).map((ev) => {
                const isCrit = ev.severity === "critical";
                const isHigh = ev.severity === "high";
                const dotColor = isCrit
                  ? "bg-[#F97316]"
                  : isHigh
                    ? "bg-[#F59E0B]"
                    : "bg-[#10B981]";
                const textColor = isCrit
                  ? "text-[#F97316]"
                  : isHigh
                    ? "text-[#F59E0B]"
                    : "text-[#34D399]";
                return (
                  <div
                    key={ev.id}
                    className="flex items-start gap-2.5 text-[11px]"
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full mt-1.5 shrink-0 ${dotColor}`}
                    />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 font-mono text-[10px]">
                        <span className="text-slate-400 dark:text-[#9CA3AF] tabular-nums">
                          {formatShortAgo(ev.timestamp)}
                        </span>
                        <span className={textColor}>
                          {ev.tag.toLowerCase()}
                        </span>
                      </div>
                      <div className="text-slate-700 dark:text-[#F3F4F6]/90 leading-snug line-clamp-2 mt-0.5">
                        {ev.message}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      </div>

      {/* ==================== BOTTOM FULL-WIDTH: OPERATIONS OVERVIEW STRIP ==================== */}
      <section className={panelClass}>
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-[#10B981]" />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
              Operations Overview
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-500 dark:text-[#9CA3AF]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#10B981]" />
              Healthy
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#F97316]" />
              Critical
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#F59E0B]" />
              Warning
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-[#34D399]" />
              Synced
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-[#232B35]">
          {[
            {
              label: "Events Processed",
              value: `${Math.round(totalEventsCount / 1000)}k`,
              suffix: "/ 24h",
              color: "#10B981",
              data: SPARK_EVENTS,
              footLeft: "Stream active",
              footRight: `${avgScore}% health`,
            },
            {
              label: "Protected Endpoints",
              value: `${onlineEps.length}`,
              suffix: `/ ${endpoints.length} online`,
              color: "#34D399",
              data: SPARK_HOSTS,
              footLeft: `${encryptedPct}% encrypted`,
              footRight: `${firewallPct}% firewall`,
            },
            {
              label: "Open Findings",
              value: `${openVulns.length}`,
              suffix: "/ detected",
              color: "#F59E0B",
              data: SPARK_FINDINGS,
              footLeft: `${highVulns.length} high`,
              footRight: `${patchPct}% patched`,
            },
            {
              label: "Critical Queue",
              value: `${totalPendingActions}`,
              suffix: "/ urgent",
              color: "#F97316",
              data: SPARK_CRITICAL,
              footLeft: `${pendingUsb.length} USB held`,
              footRight: `${rogueDevices.length} rogue LAN`,
            },
          ].map((kpi, idx) => (
            <div
              key={kpi.label}
              className={`${idx > 0 ? "pt-4 sm:pt-0 sm:pl-5" : ""} flex flex-col`}
            >
              <div className="text-[11px] font-medium text-slate-500 dark:text-[#9CA3AF]">
                {kpi.label}
              </div>
              <div className="flex items-baseline gap-2 mt-1">
                <span
                  className="font-mono text-3xl sm:text-4xl font-bold tabular-nums leading-none"
                  style={{ color: kpi.color }}
                >
                  {kpi.value}
                </span>
                <span className="font-mono text-xs text-slate-500 dark:text-[#9CA3AF] tabular-nums">
                  {kpi.suffix}
                </span>
              </div>
              <div className="h-14 mt-2">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={kpi.data}
                    margin={{ top: 2, right: 2, left: 2, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient
                        id={`og-spark-${idx}`}
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop
                          offset="0%"
                          stopColor={kpi.color}
                          stopOpacity={0.28}
                        />
                        <stop
                          offset="100%"
                          stopColor={kpi.color}
                          stopOpacity={0.01}
                        />
                      </linearGradient>
                    </defs>
                    <Area
                      type="linear"
                      dataKey="v"
                      stroke={kpi.color}
                      strokeWidth={1.7}
                      fill={`url(#og-spark-${idx})`}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
              <div className="flex items-center justify-between text-[10.5px] font-mono text-slate-500 dark:text-[#9CA3AF] mt-1 tabular-nums">
                <span>{kpi.footLeft}</span>
                <span style={{ color: kpi.color }}>{kpi.footRight}</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* ==================== TABBED DEEP-DIVE (MITRE MATRIX & CONNECTED IPS) ==================== */}
      <section className={panelClass}>
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2">
            {deepDiveTab === "mitre" ? (
              <KeyRound className="w-4 h-4 text-[#10B981]" />
            ) : (
              <Activity className="w-4 h-4 text-[#10B981]" />
            )}
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
              {deepDiveTab === "mitre"
                ? "MITRE ATT&CK Technique Heat Matrix"
                : "Connected Network IPs & Telemetry"}
            </h2>
          </div>

          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#0B0E11]">
            <button
              type="button"
              onClick={() => setDeepDiveTab("mitre")}
              className={`px-3 py-1 rounded-md text-[11px] font-medium cursor-pointer transition-colors ${
                deepDiveTab === "mitre"
                  ? "bg-white dark:bg-[#14191F] text-slate-900 dark:text-[#F3F4F6] shadow-sm"
                  : "text-slate-500 dark:text-[#9CA3AF]"
              }`}
            >
              MITRE Matrix
            </button>
            <button
              type="button"
              onClick={() => setDeepDiveTab("ips")}
              className={`px-3 py-1 rounded-md text-[11px] font-medium cursor-pointer transition-colors ${
                deepDiveTab === "ips"
                  ? "bg-white dark:bg-[#14191F] text-slate-900 dark:text-[#F3F4F6] shadow-sm"
                  : "text-slate-500 dark:text-[#9CA3AF]"
              }`}
            >
              Connected IPs
            </button>
          </div>
        </div>

        {deepDiveTab === "mitre" ? (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-[11px] font-mono border-separate border-spacing-1">
                <thead>
                  <tr>
                    <th className="text-left text-slate-500 dark:text-[#9CA3AF] font-medium px-2 py-1">
                      Endpoint
                    </th>
                    {MITRE_TECHNIQUES.map((t) => (
                      <th
                        key={t.id}
                        className="text-center text-slate-500 dark:text-[#9CA3AF] font-medium px-1.5 py-1 whitespace-nowrap"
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
                      <td className="px-2 py-1.5 text-slate-800 dark:text-[#F3F4F6] font-semibold whitespace-nowrap">
                        {ep.hostname}
                      </td>
                      {counts.map((val, cIdx) => {
                        const bg =
                          val === 0
                            ? "bg-slate-100 dark:bg-[#0B0E11] text-slate-400 dark:text-[#9CA3AF]/40"
                            : val >= 100
                              ? "bg-[#F97316] text-[#0B0E11] font-bold"
                              : val >= 28
                                ? "bg-[#F59E0B] text-[#0B0E11] font-semibold"
                                : val >= 7
                                  ? "bg-[#10B981] text-[#0B0E11] font-semibold"
                                  : "bg-[#10B981]/25 text-[#34D399]";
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
                            onClick={() => onNavigate("mitre")}
                            className={`text-center py-1.5 px-2 rounded ${bg} tabular-nums transition-transform hover:scale-105 cursor-pointer`}
                          >
                            {val === 0 ? "—" : val}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-2.5 pt-2.5 border-t border-slate-100 dark:border-[#232B35] flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-[#9CA3AF] min-h-[20px]">
              {hoveredMitre ? (
                <span className="text-[#34D399]">
                  {hoveredMitre.host} → {hoveredMitre.techId} (
                  {hoveredMitre.techLabel}):{" "}
                  <strong className="text-slate-900 dark:text-[#F3F4F6] tabular-nums">
                    {hoveredMitre.count} hits
                  </strong>
                </span>
              ) : (
                <span>Hover any cell to inspect technique telemetry</span>
              )}
              <button
                type="button"
                onClick={() => onNavigate("mitre")}
                className="text-[#10B981] hover:underline cursor-pointer"
              >
                Open Hunting →
              </button>
            </div>
          </>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-[#232B35] text-slate-500 dark:text-[#9CA3AF]">
                <tr>
                  <th className="py-2 pr-3 font-medium">Endpoint</th>
                  <th className="py-2 pr-3 font-medium">IP Address</th>
                  <th className="py-2 pr-3 font-medium">MAC ID</th>
                  <th className="py-2 pr-3 font-medium">OS</th>
                  <th className="py-2 font-medium text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#232B35]/60">
                {endpoints.slice(0, 8).map((ep) => (
                  <tr
                    key={ep.id}
                    className="hover:bg-slate-50 dark:hover:bg-[#0B0E11]/60"
                  >
                    <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900 dark:text-[#F3F4F6]">
                      {ep.hostname}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-[#9CA3AF] tabular-nums">
                      {ep.ip}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                      {ep.mac}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600 dark:text-[#9CA3AF]">
                      {ep.osVersion}
                    </td>
                    <td className="py-2.5 text-right capitalize font-medium">
                      <span
                        className={
                          ep.status === "online"
                            ? "text-[#10B981]"
                            : ep.status === "isolated"
                              ? "text-[#F97316]"
                              : "text-slate-500 dark:text-[#9CA3AF]"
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
    </div>
  );
}
