import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Cpu,
  FileSearch,
  Laptop,
  Lock,
  Power,
  RefreshCw,
  RotateCcw,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  WifiOff,
} from 'lucide-react';
import type { Endpoint, SignedCommandPayload } from '../../types';
import { apiFetch } from '../../lib/api';

interface EngineStatusSummary {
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
}

interface EngineStatusResponse {
  hosts: Array<{
    hostname: string;
    engines: Array<{ name: string; state: string; alertsEmitted: number; detail?: string }>;
  }>;
  recentAlerts: Array<{
    id: string;
    engine: string;
    severity: string;
    hostname: string;
  }>;
  summary: EngineStatusSummary;
}

const VQL_ARTIFACTS = [
  { id: 'Generic.Client.Info', label: 'Generic.Client.Info (Host Summary)' },
  { id: 'Windows.System.Services', label: 'Windows.System.Services (Persistence)' },
  { id: 'Windows.Registry.RunKeys', label: 'Windows.Registry.RunKeys (Autoruns)' },
  { id: 'Linux.Sys.Crontab', label: 'Linux.Sys.Crontab (Cron Jobs)' },
  { id: 'Linux.Network.NetstatEnriched', label: 'Linux.Network.NetstatEnriched (Sockets)' },
  { id: 'MacOS.Launchd.Items', label: 'MacOS.Launchd.Items (LaunchAgents)' },
] as const;

const UNIFIED_ENGINES = [
  { key: 'sigma', label: 'Sigma', phase: 'P1', summaryKey: 'sigmaActiveHosts', route: 'MITRE' },
  { key: 'osquery', label: 'osquery', phase: 'P1', summaryKey: 'osqueryActiveHosts', route: 'Endpoints' },
  { key: 'suricata', label: 'Suricata', phase: 'P2', summaryKey: 'suricataActiveHosts', route: 'Network' },
  { key: 'falco', label: 'Falco', phase: 'P2', summaryKey: 'falcoActiveHosts', route: 'MITRE' },
  { key: 'yarax', label: 'YARA-X', phase: 'P3', summaryKey: 'yaraxActiveHosts', route: 'Malware' },
  { key: 'clamav', label: 'ClamAV', phase: 'P3', summaryKey: 'clamavActiveHosts', route: 'Malware' },
  { key: 'vql', label: 'Velociraptor', phase: 'P4', summaryKey: 'vqlActiveHosts', route: 'FIM' },
] as const;

interface Props {
  endpoints: Endpoint[];
  initialEndpointId?: string | null;
  onRefresh: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

type ConfirmAction =
  | { kind: 'shutdown'; force: boolean }
  | { kind: 'restart'; force: boolean }
  | { kind: 'lock' }
  | { kind: 'isolate' }
  | { kind: 'unisolate' }
  | { kind: 'kill_process'; pid: number; procName: string }
  | { kind: 'yarax_scan'; scanPath: string }
  | { kind: 'clamav_scan'; scanPath: string }
  | { kind: 'vql_triage'; artifactId: string };

export function RemoteControlModule({ endpoints, initialEndpointId, onRefresh, onToast }: Props) {
  const [selectedId, setSelectedId] = useState<string>(initialEndpointId ?? endpoints[0]?.id ?? '');
  const [countdownSec, setCountdownSec] = useState(30);
  const [warningMsg, setWarningMsg] = useState('IT Security is performing an urgent endpoint action. Please save your work.');
  const [confirmAction, setConfirmAction] = useState<ConfirmAction | null>(null);
  const [executing, setExecuting] = useState(false);
  const [lastSigned, setLastSigned] = useState<SignedCommandPayload | null>(null);
  const [engineStatus, setEngineStatus] = useState<EngineStatusResponse | null>(null);
  const [loadingEngines, setLoadingEngines] = useState(false);
  const [scanPath, setScanPath] = useState('/tmp');
  const [artifactId, setArtifactId] = useState<string>(VQL_ARTIFACTS[0].id);

  const endpoint = endpoints.find((e) => e.id === selectedId) ?? endpoints[0] ?? null;

  const loadEngineStatus = useCallback(async () => {
    setLoadingEngines(true);
    try {
      const data = await apiFetch<EngineStatusResponse>('/api/engines/status');
      setEngineStatus(data);
    } catch {
      // Leave previous snapshot intact if telemetry endpoint is temporarily unreachable.
    } finally {
      setLoadingEngines(false);
    }
  }, []);

  useEffect(() => {
    void loadEngineStatus();
  }, [loadEngineStatus]);

  const executeAction = async () => {
    if (!endpoint || !confirmAction) return;
    setExecuting(true);
    try {
      const payload =
        confirmAction.kind === 'shutdown' || confirmAction.kind === 'restart'
          ? {
              action: confirmAction.kind,
              force: confirmAction.force,
              countdownSec,
              message: warningMsg,
            }
          : confirmAction.kind === 'kill_process'
            ? { action: 'kill_process', pid: confirmAction.pid }
            : confirmAction.kind === 'yarax_scan' || confirmAction.kind === 'clamav_scan'
              ? { action: confirmAction.kind, scanPath: confirmAction.scanPath }
              : confirmAction.kind === 'vql_triage'
                ? { action: 'vql_triage', artifactId: confirmAction.artifactId }
                : { action: confirmAction.kind };

      const res = await apiFetch<{ signedCommand: SignedCommandPayload }>(`/api/endpoints/${endpoint.id}/action`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setLastSigned(res.signedCommand);
      setConfirmAction(null);
      onRefresh();
      void loadEngineStatus();
      onToast(`Signed command (${confirmAction.kind}) dispatched to ${endpoint.hostname}`, 'warning');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Remote command failed.', 'danger');
    } finally {
      setExecuting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Remote PC Control &amp; Emergency Containment
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          Every remote action is signed with HMAC-SHA256 + timestamp nonce and recorded in the hash-chained audit ledger.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Endpoint selector rail */}
        <aside className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
          <div className="px-4 py-3.5 border-b border-slate-200 dark:border-[#262238] text-xs font-semibold text-slate-700 dark:text-slate-300">
            Select Target Endpoint
          </div>
          <div className="divide-y divide-slate-100 dark:divide-[#262238] max-h-[520px] overflow-y-auto">
            {endpoints.map((ep) => {
              const active = endpoint?.id === ep.id;
              return (
                <button
                  key={ep.id}
                  type="button"
                  onClick={() => setSelectedId(ep.id)}
                  className={`w-full text-left px-4 py-3.5 flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                    active ? 'bg-[#8B5CF6]/12' : 'hover:bg-slate-50 dark:hover:bg-slate-800/35'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Laptop className={`w-4 h-4 shrink-0 ${active ? 'text-[#8B5CF6] dark:text-[#A78BFA]' : 'text-slate-400'}`} />
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white truncate">
                        {ep.hostname}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {ep.ip} · {ep.os}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`text-[11px] font-medium capitalize shrink-0 ${
                      ep.status === 'isolated'
                        ? 'text-[#D97706] dark:text-[#F59E0B]'
                        : ep.status === 'online'
                          ? 'text-[#10B981]'
                          : 'text-slate-400'
                    }`}
                  >
                    {ep.status}
                  </span>
                </button>
              );
            })}
          </div>
        </aside>

        {/* Command Center */}
        <section className="lg:col-span-8 space-y-5">
          {endpoint ? (
            <>
              <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-5 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-[#262238]">
                  <div>
                    <h2 className="font-mono text-lg font-bold text-slate-900 dark:text-white">
                      {endpoint.hostname}
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {endpoint.osVersion} · Logged in: {endpoint.loggedInUser} · Status:{' '}
                      <span className="capitalize font-medium text-slate-900 dark:text-slate-200">
                        {endpoint.status}
                      </span>
                    </p>
                  </div>
                  {endpoint.status === 'isolated' && (
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#DC2626] dark:text-[#FCA5A5]">
                      <WifiOff className="w-4 h-4" />
                      <span>Network Isolated</span>
                    </span>
                  )}
                </div>

                {endpoint.pendingPowerAction && (
                  <div className="rounded-lg border border-[#F59E0B] dark:border-[#F59E0B]/40 bg-[#F59E0B]/10 dark:bg-[#F59E0B]/10 p-3.5 text-xs text-[#F59E0B] dark:text-[#F59E0B]">
                    Pending {endpoint.pendingPowerAction.type} scheduled ({endpoint.pendingPowerAction.countdownSec}s countdown): &ldquo;{endpoint.pendingPowerAction.message}&rdquo;
                  </div>
                )}

                {/* Power warning message & countdown */}
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <div className="sm:col-span-3">
                    <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                      User On-Screen Warning Message
                    </label>
                    <input
                      type="text"
                      value={warningMsg}
                      onChange={(e) => setWarningMsg(e.target.value)}
                      maxLength={180}
                      className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                      Countdown (sec)
                    </label>
                    <input
                      type="number"
                      min={5}
                      max={300}
                      value={countdownSec}
                      onChange={(e) => setCountdownSec(Number(e.target.value) || 30)}
                      className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100 tabular-nums"
                    />
                  </div>
                </div>

                {/* Action buttons */}
                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                  <button
                    type="button"
                    onClick={() => setConfirmAction({ kind: 'lock' })}
                    className="p-4 rounded-xl border border-slate-200 dark:border-[#262238] hover:border-[#8B5CF6]/50 text-left transition-colors cursor-pointer"
                  >
                    <Lock className="w-4 h-4 text-[#10B981] mb-2" />
                    <div className="text-xs font-semibold text-slate-900 dark:text-white">Instant Lock Screen</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">Locks active OS session immediately</div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setConfirmAction({ kind: 'restart', force: false })}
                    className="p-4 rounded-xl border border-slate-200 dark:border-[#262238] hover:border-[#F59E0B]/50 text-left transition-colors cursor-pointer"
                  >
                    <RotateCcw className="w-4 h-4 text-[#F59E0B] mb-2" />
                    <div className="text-xs font-semibold text-slate-900 dark:text-white">Remote Restart</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">Graceful reboot with countdown</div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setConfirmAction({ kind: 'shutdown', force: false })}
                    className="p-4 rounded-xl border border-[#EF4444]/30 hover:border-[#EF4444]/60 text-left transition-colors cursor-pointer"
                  >
                    <Power className="w-4 h-4 text-[#FCA5A5] mb-2" />
                    <div className="text-xs font-semibold text-slate-900 dark:text-white">Remote Shutdown</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">Graceful or forced power-off</div>
                  </button>

                  {endpoint.status === 'isolated' ? (
                    <button
                      type="button"
                      onClick={() => setConfirmAction({ kind: 'unisolate' })}
                      className="p-4 rounded-xl border border-[#10B981]/40 bg-[#10B981]/10 hover:bg-[#8B5CF6]/15 text-left transition-colors cursor-pointer sm:col-span-2 xl:col-span-3"
                    >
                      <ShieldCheck className="w-4 h-4 text-[#10B981] mb-1.5" />
                      <div className="text-xs font-semibold text-[#10B981] dark:text-[#34D399]">Release from Quarantine</div>
                      <div className="text-[11px] text-[#10B981]/80 dark:text-[#34D399]/80 mt-0.5">
                        Restore full LAN and Internet routing on {endpoint.hostname}
                      </div>
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmAction({ kind: 'isolate' })}
                      className="p-4 rounded-xl border border-[#EF4444]/40 bg-[#450A0A]/75 hover:bg-[#450A0A]/90 text-left transition-colors cursor-pointer sm:col-span-2 xl:col-span-3"
                    >
                      <ShieldAlert className="w-4 h-4 text-[#FCA5A5] mb-1.5" />
                      <div className="text-xs font-semibold text-[#DC2626] dark:text-[#FCA5A5]">Network Isolate / Quarantine</div>
                      <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">
                        Drops all LAN/Internet traffic except the OctaGuard WebSocket control channel to halt ransomware spread.
                      </div>
                    </button>
                  )}
                </div>

                {/* Live HMAC receipt */}
                {lastSigned && (
                  <div className="rounded-lg border border-[#10B981]/30 bg-[#09080F] p-3.5 text-[11px] font-mono text-slate-300 space-y-1">
                    <div className="text-[#34D399] font-semibold inline-flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5" />
                      <span>Last Dispatched Signed Command ({lastSigned.algorithm})</span>
                    </div>
                    <div className="break-all">ID: {lastSigned.commandId} · Nonce: {lastSigned.nonce}</div>
                    <div className="break-all text-slate-400">Sig: {lastSigned.signature}</div>
                  </div>
                )}
              </div>

              {/* Unified Detection Engines (Phases 1–4) & On-Demand Forensic Triage */}
              <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-[#262238]">
                  <div className="flex items-center gap-2.5">
                    <div className="w-8 h-8 rounded-lg bg-[#8B5CF6]/15 border border-[#8B5CF6]/30 flex items-center justify-center">
                      <Cpu className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
                    </div>
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                        Unified Detection Engines &amp; Forensic Triage
                      </h3>
                      <p className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                        Phases 1–4 agent stack · {engineStatus?.summary.totalHosts ?? 0} reporting host(s) ·{' '}
                        {engineStatus?.summary.totalAlerts ?? 0} alerts ({engineStatus?.summary.criticalAlerts ?? 0} critical)
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void loadEngineStatus()}
                    disabled={loadingEngines}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] text-[11px] font-medium text-slate-700 dark:text-[#F3F2F8] hover:border-[#8B5CF6]/50 disabled:opacity-60 cursor-pointer"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 text-[#8B5CF6] dark:text-[#A78BFA] ${loadingEngines ? 'animate-spin' : ''}`} />
                    <span>Refresh</span>
                  </button>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-2.5">
                  {UNIFIED_ENGINES.map((eng) => {
                    const activeCount = engineStatus?.summary[eng.summaryKey] ?? 0;
                    const criticalCount =
                      engineStatus?.recentAlerts.filter(
                        (a) => a.engine === eng.key && a.severity === 'critical',
                      ).length ?? 0;
                    const dotColor =
                      criticalCount > 0
                        ? 'bg-[#EF4444]'
                        : activeCount > 0
                          ? 'bg-[#10B981]'
                          : 'bg-[#F59E0B]';
                    const cardTone =
                      criticalCount > 0
                        ? 'border-[#EF4444]/40 bg-[#450A0A]/25'
                        : activeCount > 0
                          ? 'border-[#10B981]/30 bg-[#022C22]/20'
                          : 'border-slate-200 dark:border-[#262238] bg-slate-50/70 dark:bg-[#09080F]';

                    return (
                      <div
                        key={eng.key}
                        className={`rounded-lg border p-2.5 flex flex-col justify-between gap-2 ${cardTone}`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[10px] font-semibold text-[#6366F1] dark:text-[#A78BFA]">
                            {eng.phase}
                          </span>
                          <span className={`w-2 h-2 rounded-full ${dotColor}`} />
                        </div>
                        <div>
                          <div className="text-[11px] font-semibold text-slate-900 dark:text-[#F3F2F8] truncate">
                            {eng.label}
                          </div>
                          <div className="text-[10px] text-slate-500 dark:text-[#948FA8] truncate">
                            {activeCount > 0 ? `${activeCount} active` : 'Standby'} · {eng.route}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3.5 space-y-2.5">
                    <label className="block text-[11px] font-medium text-slate-600 dark:text-[#948FA8]">
                      Malware Scan Path (YARA-X / ClamAV INSTREAM)
                    </label>
                    <input
                      type="text"
                      value={scanPath}
                      onChange={(e) => setScanPath(e.target.value)}
                      placeholder="/tmp"
                      maxLength={240}
                      className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-white dark:bg-[#12101C] px-3 py-1.5 font-mono text-xs text-slate-900 dark:text-[#F3F2F8] focus:outline-none focus:ring-1 focus:ring-[#8B5CF6]"
                    />
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => setConfirmAction({ kind: 'yarax_scan', scanPath: scanPath.trim() || '/tmp' })}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white text-[11px] font-semibold transition-colors cursor-pointer"
                      >
                        <ScanLine className="w-3.5 h-3.5" />
                        <span>Run YARA-X Scan</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmAction({ kind: 'clamav_scan', scanPath: scanPath.trim() || '/tmp' })}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#6366F1]/40 bg-[#6366F1]/15 hover:bg-[#6366F1]/25 text-[#4F46E5] dark:text-[#A78BFA] text-[11px] font-semibold transition-colors cursor-pointer"
                      >
                        <FileSearch className="w-3.5 h-3.5" />
                        <span>Run ClamAV Scan</span>
                      </button>
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3.5 space-y-2.5">
                    <label className="block text-[11px] font-medium text-slate-600 dark:text-[#948FA8]">
                      Allowlisted Velociraptor VQL Artifact
                    </label>
                    <select
                      value={artifactId}
                      onChange={(e) => setArtifactId(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-white dark:bg-[#12101C] px-3 py-1.5 font-mono text-xs text-slate-900 dark:text-[#F3F2F8] focus:outline-none focus:ring-1 focus:ring-[#8B5CF6]"
                    >
                      {VQL_ARTIFACTS.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.label}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => setConfirmAction({ kind: 'vql_triage', artifactId })}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white text-[11px] font-semibold transition-colors cursor-pointer"
                    >
                      <Terminal className="w-3.5 h-3.5" />
                      <span>Collect VQL Triage</span>
                    </button>
                  </div>
                </div>
              </div>

              {/* Remote Process Termination */}
              <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-200 dark:border-[#262238]">
                  <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                    Live Processes on {endpoint.hostname}
                  </h3>
                </div>
                <div className="divide-y divide-slate-100 dark:divide-[#262238]">
                  {endpoint.processes.map((proc) => (
                    <div key={proc.pid} className="px-5 py-3 flex items-center justify-between gap-3 text-xs">
                      <div>
                        <div className="font-mono font-semibold text-slate-900 dark:text-white">
                          {proc.name}{' '}
                          {proc.suspicious && (
                            <span className="font-sans text-[11px] font-medium text-[#FCA5A5] ml-1">Suspicious</span>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          PID {proc.pid} · {proc.user} · CPU {proc.cpu}% · {proc.memoryMb} MB
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setConfirmAction({ kind: 'kill_process', pid: proc.pid, procName: proc.name })}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-[#EF4444]/30 text-[#DC2626] dark:text-[#FCA5A5] hover:bg-[#FEE2E2] dark:hover:bg-[#450A0A]/90 text-[11px] font-medium cursor-pointer"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>Terminate PID</span>
                      </button>
                    </div>
                  ))}
                  {endpoint.processes.length === 0 && (
                    <div className="px-5 py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                      Endpoint is currently offline.
                    </div>
                  )}
                </div>
              </div>
            </>
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-8 text-center text-sm text-slate-500">
              No endpoints available in this organization.
            </div>
          )}
        </section>
      </div>

      {/* Confirmation Safeguard Modal */}
      {confirmAction && endpoint && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-6 space-y-4 shadow-2xl">
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-[#F59E0B] shrink-0 mt-0.5" />
              <div>
                <h3 className="font-display text-base font-bold text-slate-900 dark:text-white">
                  Confirm Signed Remote Command
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  You are about to execute{' '}
                  <span className="font-mono font-semibold text-slate-900 dark:text-white">
                    {confirmAction.kind === 'kill_process'
                      ? `kill_process (${confirmAction.procName} · PID ${confirmAction.pid})`
                      : confirmAction.kind === 'vql_triage'
                        ? `vql_triage (${confirmAction.artifactId})`
                        : confirmAction.kind === 'yarax_scan' || confirmAction.kind === 'clamav_scan'
                          ? `${confirmAction.kind} (${confirmAction.scanPath})`
                          : confirmAction.kind}
                  </span>{' '}
                  on <span className="font-mono font-semibold">{endpoint.hostname}</span>. This action will be HMAC-SHA256 signed and permanently logged in the audit chain.
                </p>
              </div>
            </div>

            {(confirmAction.kind === 'shutdown' || confirmAction.kind === 'restart') && (
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={confirmAction.force}
                  onChange={(e) => setConfirmAction({ ...confirmAction, force: e.target.checked })}
                  className="accent-[#EF4444]"
                />
                <span>Force close unsaved applications</span>
              </label>
            )}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                className="px-4 py-2 rounded-lg border border-slate-200 dark:border-[#262238] text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={executing}
                onClick={executeAction}
                className="px-4 py-2 rounded-lg bg-[#EF4444] text-white text-xs font-semibold hover:bg-[#EF4444] disabled:opacity-60 cursor-pointer"
              >
                {executing ? 'Signing & Sending...' : 'Sign & Execute'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
