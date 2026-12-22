import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { AlertTriangle, BellRing, Info, Send, ShieldAlert, X } from 'lucide-react';
import type { Endpoint, Organization } from '../types';
import { apiFetch } from '../lib/api';

interface SendWarningModalProps {
  open: boolean;
  onClose: () => void;
  endpoints: Endpoint[];
  organizations: Organization[];
  activeOrgId: string;
  initialEndpointId?: string | null;
  onSent: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

const QUICK_TEMPLATES = [
  {
    label: 'Suspicious Process',
    severity: 'critical' as const,
    title: 'Suspicious Activity Detected on Your Device',
    message: 'OctaGuard SOC flagged unusual process activity on your workstation. Please pause external file transfers and await IT Security confirmation.',
  },
  {
    label: 'USB Warning',
    severity: 'warning' as const,
    title: 'Unauthorized USB Device Blocked',
    message: 'An unapproved removable storage drive was inserted. It is quarantined under Zero-Trust policy. Contact IT if you need temporary access.',
  },
  {
    label: 'Phishing Alert',
    severity: 'critical' as const,
    title: 'Phishing Website Access Blocked',
    message: 'We blocked an attempt to reach a suspected credential-harvesting URL. If you entered your password, reset it immediately.',
  },
];

export function SendWarningModal({
  open,
  onClose,
  endpoints,
  organizations,
  activeOrgId,
  initialEndpointId = null,
  onSent,
  onToast,
}: SendWarningModalProps) {
  const [targetScope, setTargetScope] = useState<'endpoint' | 'all_org'>(initialEndpointId ? 'endpoint' : 'endpoint');
  const [targetEndpointId, setTargetEndpointId] = useState<string>(initialEndpointId ?? endpoints[0]?.id ?? '');
  const [selectedOrgId, setSelectedOrgId] = useState<string>(
    activeOrgId !== 'all' ? activeOrgId : (organizations[0]?.id ?? 'org-dhaka-fintech'),
  );
  const [severity, setSeverity] = useState<'info' | 'warning' | 'critical'>('warning');
  const [title, setTitle] = useState('Suspicious Activity Detected on Your Device');
  const [message, setMessage] = useState('');
  const [sending, setSending] = useState(false);

  React.useEffect(() => {
    if (open) {
      if (initialEndpointId) {
        setTargetScope('endpoint');
        setTargetEndpointId(initialEndpointId);
      } else if (!targetEndpointId && endpoints[0]) {
        setTargetEndpointId(endpoints[0].id);
      }
      if (activeOrgId !== 'all') setSelectedOrgId(activeOrgId);
    }
  }, [open, initialEndpointId, endpoints, targetEndpointId, activeOrgId]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !message.trim()) return;
    setSending(true);
    try {
      await apiFetch('/api/notifications/send', {
        method: 'POST',
        body: JSON.stringify({
          orgId: selectedOrgId,
          targetScope,
          targetEndpointId: targetScope === 'endpoint' ? targetEndpointId : undefined,
          title: title.trim(),
          message: message.trim(),
          severity,
        }),
      });
      onSent();
      setMessage('');
      onClose();
      onToast(
        targetScope === 'endpoint'
          ? 'Live warning alert pushed to endpoint user.'
          : 'Live broadcast warning sent to all organization users.',
        severity === 'critical' ? 'danger' : 'warning',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to send warning.', 'danger');
    } finally {
      setSending(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-sm p-4">
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 6 }}
            transition={{ duration: 0.18 }}
            className="w-full max-w-lg rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] shadow-2xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-[#232B35] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-[#F97316]/15 flex items-center justify-center text-[#F97316]">
                  <BellRing className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
                    Send Live Security Warning
                  </h2>
                  <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                    Push an immediate real-time alert directly to endpoint users
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-[#F3F4F6] cursor-pointer"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="p-6 space-y-4 text-xs">
              {/* Quick SOC Templates */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-slate-500 dark:text-[#9CA3AF]">Quick warning templates</div>
                <div className="flex flex-wrap gap-1.5">
                  {QUICK_TEMPLATES.map((tpl) => (
                    <button
                      key={tpl.label}
                      type="button"
                      onClick={() => {
                        setSeverity(tpl.severity);
                        setTitle(tpl.title);
                        setMessage(tpl.message);
                      }}
                      className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] text-[11px] text-slate-700 dark:text-[#F3F4F6] hover:border-[#F97316] hover:text-[#F97316] transition-colors cursor-pointer"
                    >
                      {tpl.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Target Scope */}
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setTargetScope('endpoint')}
                  className={`py-2 px-3 rounded-lg border font-medium cursor-pointer transition-colors ${
                    targetScope === 'endpoint'
                      ? 'border-[#10B981] bg-[#10B981]/12 text-[#10B981]'
                      : 'border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF]'
                  }`}
                >
                  Specific Endpoint User
                </button>
                <button
                  type="button"
                  onClick={() => setTargetScope('all_org')}
                  className={`py-2 px-3 rounded-lg border font-medium cursor-pointer transition-colors ${
                    targetScope === 'all_org'
                      ? 'border-[#10B981] bg-[#10B981]/12 text-[#10B981]'
                      : 'border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF]'
                  }`}
                >
                  Broadcast All Org Users
                </button>
              </div>

              {targetScope === 'endpoint' ? (
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Target Endpoint / User
                  </label>
                  <select
                    value={targetEndpointId}
                    onChange={(e) => setTargetEndpointId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-xs text-slate-900 dark:text-[#F3F4F6]"
                  >
                    {endpoints.map((ep) => (
                      <option key={ep.id} value={ep.id}>
                        {ep.hostname} ({ep.ip}) — {ep.loggedInUser}
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Target Organization
                  </label>
                  <select
                    value={selectedOrgId}
                    onChange={(e) => setSelectedOrgId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
                  >
                    {organizations.map((org) => (
                      <option key={org.id} value={org.id}>
                        {org.name} ({org.subnet})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {/* Severity */}
              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">Alert Severity</label>
                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      { id: 'info', label: 'Info', icon: Info, active: 'border-[#10B981] bg-[#10B981]/12 text-[#10B981]' },
                      { id: 'warning', label: 'Warning', icon: AlertTriangle, active: 'border-[#F59E0B] bg-[#F59E0B]/12 text-[#F59E0B]' },
                      { id: 'critical', label: 'Critical', icon: ShieldAlert, active: 'border-[#F97316] bg-[#F97316]/12 text-[#F97316]' },
                    ] as const
                  ).map((s) => {
                    const Icon = s.icon;
                    return (
                      <button
                        key={s.id}
                        type="button"
                        onClick={() => setSeverity(s.id)}
                        className={`py-2 px-2.5 rounded-lg border inline-flex items-center justify-center gap-1.5 font-medium cursor-pointer transition-colors ${
                          severity === s.id ? s.active : 'border-slate-200 dark:border-[#232B35] text-slate-500 dark:text-[#9CA3AF]'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5" />
                        <span>{s.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">Warning Title</label>
                <input
                  type="text"
                  required
                  maxLength={100}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Suspicious Activity Alert"
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/30"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">Message to User</label>
                <textarea
                  required
                  rows={3}
                  maxLength={500}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="Explain the suspicious behavior and immediate steps the user should take..."
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/30"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 rounded-lg border border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] hover:text-slate-900 dark:hover:text-[#F3F4F6] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={sending}
                  className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-[#0B0E11] font-semibold cursor-pointer disabled:opacity-60 transition-colors ${
                    severity === 'critical'
                      ? 'bg-[#F97316] hover:bg-[#FB923C]'
                      : severity === 'warning'
                        ? 'bg-[#F59E0B] hover:bg-[#FBBF24]'
                        : 'bg-[#10B981] hover:bg-[#34D399]'
                  }`}
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>{sending ? 'Broadcasting...' : 'Push Live Warning'}</span>
                </button>
              </div>
            </form>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
