import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Ban, CheckCircle2, Eye, ShieldCheck, Trash2, Usb, XCircle } from 'lucide-react';
import type { UsbEvent, UsbSerialRule } from '../../types';
import { apiFetch } from '../../lib/api';

interface Props {
  usbEvents: UsbEvent[];
  serialRules: UsbSerialRule[];
  onRefresh: () => void;
  onSimulateUsb: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

type UsbDecision = 'approved_rw' | 'approved_ro' | 'declined_ejected' | 'always_trust' | 'blacklist';

export function UsbControlModule({
  usbEvents,
  serialRules,
  onRefresh,
  onSimulateUsb,
  onToast,
}: Props) {
  const [busyId, setBusyId] = useState<string | null>(null);

  const pending = usbEvents.filter((u) => u.status === 'pending');
  const history = usbEvents.filter((u) => u.status !== 'pending');

  const handleDecision = async (ev: UsbEvent, decision: UsbDecision) => {
    setBusyId(ev.id);
    try {
      await apiFetch(`/api/usb/${ev.id}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision }),
      });
      onRefresh();
      const label =
        decision === 'approved_rw'
          ? 'Approved Read/Write'
          : decision === 'approved_ro'
            ? 'Approved Read-Only'
            : decision === 'always_trust'
              ? 'Whitelisted Serial & Approved'
              : decision === 'blacklist'
                ? 'Blacklisted & Ejected'
                : 'Declined & Ejected';
      onToast(`${ev.deviceName}: ${label} (HMAC-SHA256 signed)`, decision.includes('approved') || decision === 'always_trust' ? 'success' : 'warning');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Decision failed.', 'danger');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteRule = async (rule: UsbSerialRule) => {
    try {
      await apiFetch(`/api/usb/rules/${rule.id}`, { method: 'DELETE' });
      onRefresh();
      onToast(`Removed serial policy for ${rule.serialNumber}`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to remove rule.', 'danger');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Zero-Trust USB Device Access Control
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Hardware blocked by default · Instant HMAC-signed unlock/eject via WMI, IOKit &amp; udev adapters
          </p>
        </div>

        <button
          type="button"
          onClick={onSimulateUsb}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-[#8B5CF6]/50 cursor-pointer whitespace-nowrap"
        >
          <Usb className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
          <span>Simulate USB Insert</span>
        </button>
      </div>

      {/* Urgent Pending Requests */}
      <section className="space-y-4">
        <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
          Pending Hardware Decisions ({pending.length})
        </h2>

        {pending.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 dark:border-[#262238] bg-white dark:bg-[#12101C] p-8 text-center">
            <ShieldCheck className="w-8 h-8 text-[#10B981] mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
              All USB ports are secured and clear
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Plug a drive into an enrolled PC or click Simulate USB Insert to test real-time approval.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {pending.map((ev) => (
              <motion.div
                key={ev.id}
                initial={{ opacity: 0, scale: 0.98 }}
                animate={{ opacity: 1, scale: 1 }}
                className="rounded-xl border border-[#F59E0B] dark:border-[#F59E0B]/40 bg-white dark:bg-[#12101C] p-5 space-y-4"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <div className="p-2.5 rounded-lg bg-[#F59E0B]/15 text-[#F59E0B] dark:text-[#F59E0B] shrink-0">
                      <Usb className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="text-[11px] font-semibold uppercase tracking-wide text-[#F59E0B] dark:text-[#F59E0B]">
                        Held by Zero-Trust Policy
                      </div>
                      <h3 className="text-base font-bold text-slate-900 dark:text-white mt-0.5">
                        {ev.deviceName}
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        {ev.endpointHostname} · User {ev.user} · {ev.deviceClass}
                      </p>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-3 rounded-lg bg-slate-50 dark:bg-[#09080F] border border-slate-200 dark:border-[#262238] p-3 text-xs font-mono">
                  <div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400">VID : PID</div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5 tabular-nums">
                      {ev.vendorId}:{ev.productId}
                    </div>
                  </div>
                  <div className="col-span-2">
                    <div className="text-[10px] text-slate-500 dark:text-slate-400">Serial Number</div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5 truncate">
                      {ev.serialNumber}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busyId === ev.id}
                    onClick={() => handleDecision(ev, 'approved_rw')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#8B5CF6] text-white text-xs font-semibold hover:bg-[#A78BFA] transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Approve Access</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === ev.id}
                    onClick={() => handleDecision(ev, 'approved_ro')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#10B981]/15 text-[#059669] dark:bg-[#022C22] dark:text-[#10B981] border border-[#10B981]/40 text-xs font-semibold hover:bg-[#10B981]/25 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    <span>Approve Read-Only</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === ev.id}
                    onClick={() => handleDecision(ev, 'declined_ejected')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#FEF2F2] dark:bg-[#450A0A]/80 text-[#DC2626] dark:text-[#FCA5A5] border border-[#EF4444]/30 text-xs font-semibold hover:bg-[#FEE2E2] dark:hover:bg-[#450A0A]/90 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Decline &amp; Eject</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === ev.id}
                    onClick={() => handleDecision(ev, 'always_trust')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-[#262238] text-slate-700 dark:text-slate-300 text-xs font-medium hover:border-[#8B5CF6]/40 cursor-pointer disabled:opacity-50"
                  >
                    <ShieldCheck className="w-3.5 h-3.5 text-[#10B981]" />
                    <span>Always Trust Serial ID</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === ev.id}
                    onClick={() => handleDecision(ev, 'blacklist')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-[#262238] text-[#DC2626] dark:text-[#FCA5A5] text-xs font-medium hover:border-[#EF4444]/40 cursor-pointer disabled:opacity-50"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    <span>Permanently Blacklist</span>
                  </button>
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </section>

      {/* Serial Rules & History Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-[#262238]">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Persistent Serial ID Rules
            </h2>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-[#262238]">
            {serialRules.map((r) => (
              <div key={r.id} className="px-5 py-3.5 flex items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {r.serialNumber}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                    {r.deviceName} ·{' '}
                    <span className={r.action === 'allow' ? 'text-[#10B981] dark:text-[#34D399]' : 'text-[#DC2626] dark:text-[#FCA5A5]'}>
                      {r.action === 'allow' ? 'Always Trust' : 'Blacklisted'}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleDeleteRule(r)}
                  className="p-1.5 rounded text-slate-400 hover:text-[#FCA5A5] hover:bg-[#450A0A]/90 cursor-pointer"
                  aria-label="Remove serial rule"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
            {serialRules.length === 0 && (
              <div className="px-5 py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                No persistent serial rules configured.
              </div>
            )}
          </div>
        </section>

        <section className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-[#262238]">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Recent USB Decisions
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-[#262238] text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3 font-medium">Device</th>
                  <th className="px-5 py-3 font-medium">Endpoint</th>
                  <th className="px-5 py-3 font-medium">Outcome</th>
                  <th className="px-5 py-3 font-medium text-right">Nonce</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#262238]">
                {history.map((ev) => (
                  <tr key={ev.id}>
                    <td className="px-5 py-3">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{ev.deviceName}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">{ev.serialNumber}</div>
                    </td>
                    <td className="px-5 py-3 font-mono text-slate-600 dark:text-slate-300">{ev.endpointHostname}</td>
                    <td className="px-5 py-3 font-medium capitalize">
                      <span
                        className={
                          ev.status.startsWith('approved')
                            ? 'text-[#10B981] dark:text-[#34D399]'
                            : 'text-[#DC2626] dark:text-[#FCA5A5]'
                        }
                      >
                        {ev.status.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="px-5 py-3 font-mono text-slate-400 text-right tabular-nums">
                      {ev.signatureNonce ?? '—'}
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
