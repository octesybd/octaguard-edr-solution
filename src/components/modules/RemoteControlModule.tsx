import React, { useState } from 'react';
import {
  AlertTriangle,
  Laptop,
  Lock,
  Power,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  WifiOff,
} from 'lucide-react';
import type { Endpoint, SignedCommandPayload } from '../../types';
import { apiFetch } from '../../lib/api';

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
  | { kind: 'kill_process'; pid: number; procName: string };

export function RemoteControlModule({ endpoints, initialEndpointId, onRefresh, onToast }: Props) {
  const [selectedId, setSelectedId] = useState<string>(initialEndpointId ?? endpoints[0]?.id ?? '');
  const [countdownSec, setCountdownSec] = useState(30);
  const [warningMsg, setWarningMsg] = useState('IT Security is performing an urgent endpoint action. Please save your work.');
  const [confirmAction, setConfirmAction] = useState<ConfirmAction | null>(null);
  const [executing, setExecuting] = useState(false);
  const [lastSigned, setLastSigned] = useState<SignedCommandPayload | null>(null);

  const endpoint = endpoints.find((e) => e.id === selectedId) ?? endpoints[0] ?? null;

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
            : { action: confirmAction.kind };

      const res = await apiFetch<{ signedCommand: SignedCommandPayload }>(`/api/endpoints/${endpoint.id}/action`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setLastSigned(res.signedCommand);
      setConfirmAction(null);
      onRefresh();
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
