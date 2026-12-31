import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Activity,
  BellRing,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Globe,
  HardDrive,
  Laptop,
  Lock,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type { Endpoint, ProbeResult, Vulnerability } from '../../types';
import { apiFetch } from '../../lib/api';

interface Props {
  endpoints: Endpoint[];
  vulnerabilities: Vulnerability[];
  onRefresh: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
  onOpenRemote: (endpointId: string) => void;
  onAddEndpoint: () => void;
  onBulkImport: () => void;
  onEditEndpoint: (endpoint: Endpoint) => void;
  onWarnEndpoint: (endpointId: string) => void;
  canManage: boolean;
}

const osLabel = (os: Endpoint['os']) =>
  os === 'windows' ? 'Windows' : os === 'darwin' ? 'macOS' : 'Linux';

export function EndpointsModule({
  endpoints,
  vulnerabilities,
  onRefresh,
  onToast,
  onOpenRemote,
  onAddEndpoint,
  onBulkImport,
  onEditEndpoint,
  onWarnEndpoint,
  canManage,
}: Props) {
  const [osFilter, setOsFilter] = useState<'all' | 'windows' | 'darwin' | 'linux'>('all');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyVulnId, setBusyVulnId] = useState<string | null>(null);
  const [busyPid, setBusyPid] = useState<number | null>(null);
  const [busyDeleteId, setBusyDeleteId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyProbeId, setBusyProbeId] = useState<string | null>(null);
  const [probeMethod, setProbeMethod] = useState<'simulated' | 'tcp' | 'icmp'>('simulated');
  const [probePort, setProbePort] = useState<number>(443);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const selectedEp = endpoints.find((e) => e.id === selectedId) ?? null;
  const selectedVulns = selectedEp
    ? vulnerabilities.filter((v) => v.endpointId === selectedEp.id)
    : [];

  const filtered = endpoints.filter((e) => {
    if (osFilter !== 'all' && e.os !== osFilter) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      e.hostname.toLowerCase().includes(q) ||
      e.ip.includes(q) ||
      e.mac.toLowerCase().includes(q) ||
      e.loggedInUser.toLowerCase().includes(q) ||
      e.osVersion.toLowerCase().includes(q) ||
      (e.department ?? '').toLowerCase().includes(q)
    );
  });

  const handleRemediate = async (vuln: Vulnerability) => {
    setBusyVulnId(vuln.id);
    try {
      await apiFetch(`/api/vulnerabilities/${vuln.id}/remediate`, { method: 'POST' });
      onRefresh();
      onToast(`Remediated ${vuln.cveId} on ${vuln.endpointHostname}`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Remediation failed.', 'danger');
    } finally {
      setBusyVulnId(null);
    }
  };

  const handleKillProcess = async (ep: Endpoint, pid: number, name: string) => {
    setBusyPid(pid);
    try {
      await apiFetch(`/api/endpoints/${ep.id}/action`, {
        method: 'POST',
        body: JSON.stringify({ action: 'kill_process', pid }),
      });
      onRefresh();
      onToast(`Signed kill command sent for ${name} (PID ${pid})`, 'warning');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to terminate process.', 'danger');
    } finally {
      setBusyPid(null);
    }
  };

  const handleProbe = async (ep: Endpoint) => {
    setBusyProbeId(ep.id);
    try {
      const res = await apiFetch<ProbeResult>(
        `/api/endpoints/${ep.id}/probe`,
        {
          method: 'POST',
          body: JSON.stringify({
            method: probeMethod,
            port: probeMethod === 'tcp' ? probePort : undefined,
          }),
        },
      );
      onRefresh();
      const modeTag = res.probeMethod ? `[${res.probeMethod.toUpperCase()}] ` : '';
      const extra = res.detail ? ` — ${res.detail}` : '';
      if (res.reachable) {
        onToast(`${modeTag}${ep.hostname} responded (${res.latencyMs ?? 0}ms RTT)${extra}`, 'success');
      } else {
        onToast(`${modeTag}${ep.hostname} (${ep.ip}) unreachable${extra}`, 'warning');
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Health probe failed.', 'danger');
    } finally {
      setBusyProbeId(null);
    }
  };

  const handleDeleteEndpoint = async (ep: Endpoint) => {
    setBusyDeleteId(ep.id);
    try {
      await apiFetch(`/api/endpoints/${ep.id}`, { method: 'DELETE' });
      if (selectedId === ep.id) setSelectedId(null);
      setConfirmDeleteId(null);
      onRefresh();
      onToast(`Removed endpoint ${ep.hostname} from inventory`, 'warning');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to remove endpoint.', 'danger');
    } finally {
      setBusyDeleteId(null);
    }
  };

  const handleCopyCommand = (ep: Endpoint) => {
    const cmd =
      ep.connectionMode === 'browser'
        ? `POST ${window.location.origin}/api/endpoints/heartbeat  # {"endpointId":"${ep.id}","cpu":24,"ram":42,"disk":55}`
        : `octaguard-agent --server ${window.location.origin} --host ${ep.hostname} --ip ${ep.ip} --enroll`;
    void navigator.clipboard.writeText(cmd);
    setCopiedId(ep.id);
    onToast('Copied enrollment / heartbeat command', 'success');
    window.setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-[#F3F2F8]">
            Endpoint Fleet &amp; Vulnerability Scanner
          </h1>
          <p className="text-xs text-slate-500 dark:text-[#948FA8] mt-1">
            Windows, macOS &amp; Linux telemetry · LAN Static IPs, MAC IDs, Browser Probes &amp; privilege-split Go agents
          </p>
        </div>

        {canManage && (
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onBulkImport}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] hover:border-[#8B5CF6] text-slate-800 dark:text-[#F3F2F8] text-xs font-semibold transition-colors cursor-pointer shrink-0"
            >
              <Upload className="w-4 h-4 text-[#10B981]" />
              <span>Bulk Import</span>
            </button>
            <button
              type="button"
              onClick={onAddEndpoint}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white text-xs font-semibold transition-colors cursor-pointer shrink-0 shadow-sm"
            >
              <Plus className="w-4 h-4" />
              <span>Add Static Endpoint</span>
            </button>
          </div>
        )}
      </div>

      {/* Filter bar */}
      <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-[#262238] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#09080F] w-fit">
              {(['all', 'windows', 'darwin', 'linux'] as const).map((os) => (
                <button
                  key={os}
                  type="button"
                  onClick={() => setOsFilter(os)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                    osFilter === os
                      ? 'bg-white dark:bg-[#12101C] text-slate-900 dark:text-white shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {os === 'all' ? 'All OS' : osLabel(os)}
                </button>
              ))}
            </div>

            <div className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-2.5 py-1 text-[11px]">
              <Activity className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
              <span className="text-slate-500 dark:text-[#948FA8]">Probe:</span>
              <select
                value={probeMethod}
                onChange={(e) => setProbeMethod(e.target.value as 'simulated' | 'tcp' | 'icmp')}
                aria-label="LAN probe mode"
                className="bg-transparent font-mono font-semibold text-slate-800 dark:text-[#F3F2F8] focus:outline-none cursor-pointer"
              >
                <option value="simulated">Simulated</option>
                <option value="tcp">TCP Socket</option>
                <option value="icmp">ICMP Ping</option>
              </select>
              {probeMethod === 'tcp' && (
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={probePort}
                  onChange={(e) => setProbePort(Math.max(1, Math.min(65535, Number(e.target.value) || 443)))}
                  aria-label="TCP probe port"
                  className="w-16 rounded border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] px-1.5 py-0.5 font-mono text-[11px] text-slate-900 dark:text-[#F3F2F8] tabular-nums"
                />
              )}
            </div>
          </div>

          <div className="relative w-full lg:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search hostname, IP, user..."
              className="w-full rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] pl-8 pr-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/30"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-[#262238] text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-5 py-3 font-medium">Endpoint</th>
                <th className="px-5 py-3 font-medium">OS / Encryption</th>
                <th className="px-5 py-3 font-medium">Status</th>
                <th className="px-5 py-3 font-medium">CPU / RAM / Disk</th>
                <th className="px-5 py-3 font-medium">Open CVEs</th>
                <th className="px-5 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-[#262238]">
              {filtered.map((ep) => {
                const epVulns = vulnerabilities.filter((v) => v.endpointId === ep.id && !v.resolved);
                return (
                  <tr
                    key={ep.id}
                    onClick={() => setSelectedId(ep.id)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/35 cursor-pointer"
                  >
                    <td className="px-5 py-3">
                      <div className="flex items-center gap-2.5">
                        <Laptop className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
                        <div>
                          <div className="font-mono font-semibold text-slate-900 dark:text-[#F3F2F8] inline-flex items-center gap-1.5 flex-wrap">
                            <span>{ep.hostname}</span>
                            {ep.connectionMode === 'browser' ? (
                              <span className="font-sans text-[9.5px] font-semibold px-1.5 py-0.5 rounded bg-[#F59E0B]/15 text-[#F59E0B] inline-flex items-center gap-0.5">
                                <Globe className="w-2.5 h-2.5" />
                                Browser
                              </span>
                            ) : ep.isStaticManual ? (
                              <span className="font-sans text-[9.5px] font-semibold px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                                Static
                              </span>
                            ) : null}
                            {typeof ep.lastProbeLatencyMs === 'number' && ep.status !== 'offline' && (
                              <span className="font-mono text-[9.5px] text-slate-400 dark:text-[#948FA8] tabular-nums">
                                {ep.lastProbeLatencyMs}ms
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] font-mono text-slate-500 dark:text-[#948FA8] tabular-nums">
                            {ep.ip} · {ep.mac}
                          </div>
                          <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8]">
                            {ep.loggedInUser}{ep.department ? ` · ${ep.department}` : ''}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-5 py-3">
                      <div className="text-slate-900 dark:text-slate-100">{ep.osVersion}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {ep.diskEncrypted ? ep.encryptionType : 'Unencrypted'} · FW {ep.firewallEnabled ? 'On' : 'Off'}
                      </div>
                    </td>
                    <td className="px-5 py-3 font-medium capitalize">
                      <span
                        className={
                          ep.status === 'online'
                            ? 'text-[#10B981] dark:text-[#34D399]'
                            : ep.status === 'isolated'
                              ? 'text-[#DC2626] dark:text-[#FCA5A5]'
                              : 'text-slate-500 dark:text-slate-400'
                        }
                      >
                        {ep.status}
                      </span>
                    </td>
                    <td className="px-5 py-3 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                      {ep.status === 'offline' ? '—' : `${ep.cpu}% · ${ep.ram}% · ${ep.disk}%`}
                    </td>
                    <td className="px-5 py-3 font-mono tabular-nums">
                      <span className={epVulns.length > 0 ? 'text-[#DC2626] dark:text-[#FCA5A5] font-semibold' : 'text-[#10B981] dark:text-[#34D399]'}>
                        {epVulns.length}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={busyProbeId === ep.id}
                          onClick={() => void handleProbe(ep)}
                          title="Run connectivity / heartbeat probe"
                          className="p-1.5 rounded-md border border-slate-200 dark:border-[#262238] text-slate-600 dark:text-[#948FA8] hover:border-[#8B5CF6] hover:text-[#8B5CF6] cursor-pointer disabled:opacity-50"
                        >
                          <Activity className="w-3.5 h-3.5" />
                        </button>
                        {canManage && (
                          <button
                            type="button"
                            onClick={() => onEditEndpoint(ep)}
                            title="Edit endpoint IP, hostname, MAC & posture"
                            className="p-1.5 rounded-md border border-slate-200 dark:border-[#262238] text-slate-600 dark:text-[#948FA8] hover:border-[#A78BFA] hover:text-[#A78BFA] cursor-pointer"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {canManage && (
                          <button
                            type="button"
                            onClick={() => onWarnEndpoint(ep.id)}
                            title="Send live warning message to user"
                            className="inline-flex items-center gap-1 px-2 py-1.5 rounded-md border border-[#F59E0B]/35 text-[#F59E0B] hover:bg-[#F59E0B]/10 text-[11px] font-medium cursor-pointer"
                          >
                            <BellRing className="w-3 h-3" />
                            <span className="hidden xl:inline">Warn</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setSelectedId(ep.id)}
                          className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-[#262238] text-slate-700 dark:text-slate-200 hover:border-[#8B5CF6]/40 text-[11px] font-medium cursor-pointer"
                        >
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenRemote(ep.id)}
                          className="px-2.5 py-1.5 rounded-md border border-[#10B981]/30 text-[#10B981] hover:bg-[#8B5CF6]/10 text-[11px] font-medium cursor-pointer"
                        >
                          Control
                        </button>
                        {canManage && (ep.isStaticManual || ep.connectionMode === 'browser') && (
                          confirmDeleteId === ep.id ? (
                            <button
                              type="button"
                              disabled={busyDeleteId === ep.id}
                              onClick={() => void handleDeleteEndpoint(ep)}
                              className="px-2 py-1.5 rounded-md bg-[#EF4444] text-white font-semibold text-[10.5px] cursor-pointer disabled:opacity-50"
                            >
                              {busyDeleteId === ep.id ? '...' : 'Confirm'}
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(ep.id)}
                              title="Remove endpoint"
                              className="p-1.5 rounded-md border border-[#EF4444]/30 text-[#FCA5A5] hover:bg-[#450A0A]/90 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Open Vulnerabilities Fleet Table */}
      <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-[#262238] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[#FCA5A5]" />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Real-Time Vulnerability Scanner Findings
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            {vulnerabilities.filter((v) => !v.resolved).length} open
          </span>
        </div>
        <div className="divide-y divide-slate-100 dark:divide-[#262238]">
          {vulnerabilities.map((v) => (
            <div key={v.id} className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span
                    className={`font-semibold uppercase tracking-wide text-[10.5px] ${
                      v.resolved
                        ? 'text-[#10B981] dark:text-[#34D399]'
                        : v.severity === 'critical'
                          ? 'text-[#DC2626] dark:text-[#FCA5A5]'
                          : v.severity === 'high'
                            ? 'text-[#F59E0B] dark:text-[#F59E0B]'
                            : 'text-[#10B981] dark:text-[#34D399]'
                    }`}
                  >
                    {v.resolved ? 'Resolved' : v.severity}
                  </span>
                  <span className="text-slate-300 dark:text-slate-700">·</span>
                  <span className="font-mono text-slate-700 dark:text-slate-300">{v.cveId}</span>
                  <span className="text-slate-300 dark:text-slate-700">·</span>
                  <span className="font-mono text-slate-500 dark:text-slate-400">{v.endpointHostname}</span>
                </div>
                <div className="text-sm font-semibold text-slate-900 dark:text-white">{v.title}</div>
                <p className="text-xs text-slate-600 dark:text-slate-400">{v.remediationTip}</p>
                <div className="pt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  <Terminal className="w-3 h-3 inline mr-1.5 text-[#10B981]" />
                  {v.remediationCmd}
                </div>
              </div>

              <div className="shrink-0">
                {v.resolved ? (
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#10B981] dark:text-[#34D399]">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Patched</span>
                  </span>
                ) : (
                  <button
                    type="button"
                    disabled={busyVulnId === v.id}
                    onClick={() => handleRemediate(v)}
                    className="px-3.5 py-2 rounded-lg bg-gradient-to-r from-[#8B5CF6] to-[#6366F1] text-white text-xs font-semibold hover:opacity-95 disabled:opacity-60 cursor-pointer whitespace-nowrap shadow-[0_0_16px_rgba(139,92,246,0.3)]"
                  >
                    {busyVulnId === v.id ? 'Applying...' : '1-Click Remediate'}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Endpoint Detail Slide-Over Drawer */}
      <AnimatePresence>
        {selectedEp && (
          <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-[2px]">
            <motion.aside
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
              className="w-full max-w-xl h-full bg-white dark:bg-[#12101C] border-l border-slate-200 dark:border-[#262238] flex flex-col shadow-2xl"
            >
              <div className="px-6 py-4 border-b border-slate-200 dark:border-[#262238] flex items-center justify-between">
                <div>
                  <h2 className="font-mono text-base font-bold text-slate-900 dark:text-white">
                    {selectedEp.hostname}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {selectedEp.osVersion} · {selectedEp.ip} · Agent {selectedEp.agentVersion}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedId(null)}
                  className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  aria-label="Close drawer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-6 space-y-6">
                {/* Hardware Telemetry */}
                <div className="grid grid-cols-3 gap-3">
                  {[
                    { label: 'CPU Load', value: `${selectedEp.cpu}%`, icon: Cpu },
                    { label: 'Memory', value: `${selectedEp.ram}%`, icon: ShieldCheck },
                    { label: 'Disk Used', value: `${selectedEp.disk}%`, icon: HardDrive },
                  ].map((m) => (
                    <div
                      key={m.label}
                      className="rounded-lg border border-slate-200 dark:border-[#262238] p-3.5 bg-slate-50 dark:bg-[#09080F]"
                    >
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{m.label}</div>
                      <div className="font-mono text-lg font-semibold text-slate-900 dark:text-white mt-1 tabular-nums">
                        {selectedEp.status === 'offline' ? '—' : m.value}
                      </div>
                    </div>
                  ))}
                </div>

                {/* Posture Matrix */}
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] p-3 flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Encryption</span>
                    <span className="font-medium text-slate-900 dark:text-white inline-flex items-center gap-1">
                      <Lock className="w-3 h-3 text-[#10B981]" />
                      {selectedEp.encryptionType}
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] p-3 flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Privilege Split</span>
                    <span className="font-medium text-[#10B981] dark:text-[#34D399]">
                      {selectedEp.privilegeSplitActive ? 'Active (Parent/Worker)' : 'Disabled'}
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] p-3 flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Firewall</span>
                    <span className="font-medium text-slate-900 dark:text-white">
                      {selectedEp.firewallEnabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] p-3 flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Defender / AV</span>
                    <span className="font-medium text-slate-900 dark:text-white capitalize">
                      {selectedEp.antivirusStatus}
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] p-3 flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">MAC ID</span>
                    <span className="font-mono text-[11px] text-slate-900 dark:text-white tabular-nums">
                      {selectedEp.mac}
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] p-3 flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Mode / Latency</span>
                    <span className="font-mono text-[11px] text-[#34D399] capitalize tabular-nums">
                      {selectedEp.connectionMode ?? (selectedEp.isStaticManual ? 'static' : 'agent')}
                      {typeof selectedEp.lastProbeLatencyMs === 'number' ? ` · ${selectedEp.lastProbeLatencyMs}ms` : ''}
                    </span>
                  </div>
                </div>

                {/* Notes & Quick Actions Strip */}
                <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3.5 space-y-2.5 text-xs">
                  {selectedEp.notes && (
                    <div className="text-slate-600 dark:text-[#948FA8]">
                      <span className="font-semibold text-slate-800 dark:text-[#F3F2F8]">Notes: </span>
                      {selectedEp.notes}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={busyProbeId === selectedEp.id}
                      onClick={() => void handleProbe(selectedEp)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#10B981]/35 text-[#10B981] hover:bg-[#8B5CF6]/10 font-medium cursor-pointer disabled:opacity-50"
                    >
                      <Activity className="w-3.5 h-3.5" />
                      <span>{busyProbeId === selectedEp.id ? 'Probing...' : 'Test Probe'}</span>
                    </button>
                    {canManage && (
                      <button
                        type="button"
                        onClick={() => onEditEndpoint(selectedEp)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] text-slate-700 dark:text-[#F3F2F8] hover:border-[#A78BFA] font-medium cursor-pointer"
                      >
                        <Pencil className="w-3.5 h-3.5" />
                        <span>Edit Endpoint</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => handleCopyCommand(selectedEp)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] text-slate-700 dark:text-[#F3F2F8] hover:border-[#8B5CF6] font-medium cursor-pointer"
                    >
                      {copiedId === selectedEp.id ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{selectedEp.connectionMode === 'browser' ? 'Copy Heartbeat API' : 'Copy Enroll Cmd'}</span>
                    </button>
                  </div>
                  <div className="font-mono text-[10px] text-slate-500 dark:text-[#948FA8]">
                    Last heartbeat: {new Date(selectedEp.lastHeartbeatAt).toLocaleString()}
                  </div>
                </div>

                {/* Live Processes */}
                <div>
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                      Running Processes
                    </h3>
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {selectedEp.processes.length} active
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] divide-y divide-slate-100 dark:divide-[#262238]">
                    {selectedEp.processes.map((proc) => (
                      <div key={proc.pid} className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
                        <div className="min-w-0">
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {proc.name}{' '}
                            {proc.suspicious && (
                              <span className="text-[#FCA5A5] text-[10.5px] font-sans ml-1">Suspicious</span>
                            )}
                          </div>
                          <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                            PID {proc.pid} · {proc.user} · {proc.cpu}% CPU · {proc.memoryMb} MB
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={busyPid === proc.pid}
                          onClick={() => handleKillProcess(selectedEp, proc.pid, proc.name)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#EF4444]/30 text-[#DC2626] dark:text-[#FCA5A5] hover:bg-[#FEE2E2] dark:hover:bg-[#450A0A]/90 text-[11px] font-medium cursor-pointer shrink-0"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>{busyPid === proc.pid ? 'Killing' : 'Kill'}</span>
                        </button>
                      </div>
                    ))}
                    {selectedEp.processes.length === 0 && (
                      <div className="px-4 py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                        Endpoint is offline — process snapshot unavailable.
                      </div>
                    )}
                  </div>
                </div>

                {/* Endpoint Vulnerabilities */}
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white mb-3">
                    Device Findings ({selectedVulns.filter((v) => !v.resolved).length} open)
                  </h3>
                  <div className="space-y-2.5">
                    {selectedVulns.map((v) => (
                      <div
                        key={v.id}
                        className="rounded-lg border border-slate-200 dark:border-[#262238] p-3.5 text-xs space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-slate-900 dark:text-white">{v.cveId}</span>
                          <span className={v.resolved ? 'text-[#10B981] dark:text-[#34D399]' : 'text-[#DC2626] dark:text-[#FCA5A5] capitalize'}>
                            {v.resolved ? 'Resolved' : v.severity}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-300">{v.title}</p>
                        {!v.resolved && (
                          <button
                            type="button"
                            disabled={busyVulnId === v.id}
                            onClick={() => handleRemediate(v)}
                            className="px-3 py-1.5 rounded-md bg-[#10B981]/15 text-[#10B981] dark:text-[#34D399] font-medium hover:bg-[#8B5CF6]/25 cursor-pointer"
                          >
                            Apply Remediation
                          </button>
                        )}
                      </div>
                    ))}
                    {selectedVulns.length === 0 && (
                      <div className="text-xs text-slate-500 dark:text-slate-400">No findings on this endpoint.</div>
                    )}
                  </div>
                </div>
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
