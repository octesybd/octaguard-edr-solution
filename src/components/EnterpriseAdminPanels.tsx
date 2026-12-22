import React, { useCallback, useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  CalendarClock,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Lock,
  LogOut,
  Play,
  Plus,
  RefreshCw,
  Send,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
  Webhook,
} from 'lucide-react';
import type {
  ActiveSessionInfo,
  AlertWebhook,
  AuthUser,
  IocIndicator,
  ManagedUser,
  Organization,
  ReportSchedule,
  Role,
  SiemTarget,
  StixFeed,
  UserInvite,
  WebhookProvider,
} from '../types';
import { apiFetch, getSessionToken } from '../lib/api';
import { PERMISSION_CATALOG, ROLE_LABELS, hasPermission } from '../lib/rbac';

const card = 'rounded-xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F]';

/* ==================== 1. RBAC USERS, INVITES & PERMISSION MATRIX ==================== */
export function RbacPanel({
  currentUser,
  organizations,
  activeOrgId,
  onToast,
}: {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}) {
  const canManageUsers = hasPermission(currentUser.role, 'manage_users');
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [invites, setInvites] = useState<UserInvite[]>([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteName, setInviteName] = useState('');
  const [inviteRole, setInviteRole] = useState<Role>('soc_analyst');
  const [inviteOrg, setInviteOrg] = useState(activeOrgId !== 'all' ? activeOrgId : (organizations[0]?.id ?? 'org-dhaka-fintech'));
  const [lastInviteLink, setLastInviteLink] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<{ users: ManagedUser[]; invites: UserInvite[] }>('/api/rbac/users');
      setUsers(res.users);
      setInvites(res.invites);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Unable to load users.', 'danger');
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiFetch<{ inviteLink: string }>('/api/rbac/invites', {
        method: 'POST',
        body: JSON.stringify({ email: inviteEmail, name: inviteName, role: inviteRole, orgId: inviteOrg }),
      });
      setLastInviteLink(res.inviteLink);
      setInviteEmail('');
      setInviteName('');
      onToast('Invitation issued with 72h signed token.', 'success');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Invite failed.', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleRoleChange = async (userId: string, role: Role) => {
    try {
      await apiFetch(`/api/rbac/users/${userId}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      onToast(`Role updated to ${ROLE_LABELS[role]}`, 'success');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to update role.', 'danger');
    }
  };

  const handleRemoveUser = async (userId: string) => {
    try {
      await apiFetch(`/api/rbac/users/${userId}`, { method: 'DELETE' });
      onToast('User removed from workspace.', 'warning');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to remove user.', 'danger');
    }
  };

  const rolesList: Role[] = ['super_admin', 'tenant_admin', 'soc_analyst', 'auditor', 'home_user'];

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className={`xl:col-span-7 ${card} overflow-hidden`}>
          <div className="px-5 py-4 border-b border-slate-200 dark:border-[#232B35] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4 text-[#10B981]" />
              <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
                Active Operators ({users.length})
              </h2>
            </div>
            <span className="font-mono text-[10.5px] text-[#34D399]">
              Your role: {ROLE_LABELS[currentUser.role]}
            </span>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-[#232B35] text-xs">
            {users.map((u) => (
              <div key={u.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-2">
                    <span>{u.name}</span>
                    {u.twoFactorEnabled && (
                      <span className="font-mono text-[9.5px] px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                        2FA ON
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                    {u.email} · {u.orgName}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    disabled={!canManageUsers || u.id === currentUser.id}
                    value={u.role}
                    onChange={(e) => void handleRoleChange(u.id, e.target.value as Role)}
                    className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-1.5 text-[11px] font-medium text-slate-800 dark:text-[#F3F4F6] disabled:opacity-60"
                  >
                    {rolesList.map((r) => (
                      <option key={r} value={r} disabled={r === 'super_admin' && currentUser.role !== 'super_admin'}>
                        {ROLE_LABELS[r]}
                      </option>
                    ))}
                  </select>
                  {canManageUsers && u.id !== currentUser.id && (
                    <button
                      type="button"
                      onClick={() => void handleRemoveUser(u.id)}
                      className="p-1.5 rounded-lg border border-[#F97316]/30 text-[#F97316] hover:bg-[#F97316]/10 cursor-pointer"
                      title="Remove operator"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className={`xl:col-span-5 ${card} p-5 space-y-4`}>
          <div className="flex items-center gap-2">
            <UserPlus className="w-4 h-4 text-[#10B981]" />
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              Invite Operator
            </h2>
          </div>
          {!canManageUsers ? (
            <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3.5 text-xs text-[#F59E0B]">
              Only Admins can invite new users or modify role permissions. Your current role ({ROLE_LABELS[currentUser.role]}) has view access.
            </div>
          ) : (
            <form onSubmit={handleInvite} className="space-y-3 text-xs">
              <input
                type="text"
                required
                value={inviteName}
                onChange={(e) => setInviteName(e.target.value)}
                placeholder="Full name (e.g., Ayesha Rahman)"
                className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
              />
              <input
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="work@company.com"
                className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
              />
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as Role)}
                  className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
                >
                  <option value="tenant_admin">Admin (Tenant)</option>
                  <option value="soc_analyst">SOC Analyst</option>
                  <option value="auditor">Read-Only Auditor</option>
                  <option value="home_user">Home / Pro User</option>
                </select>
                <select
                  value={inviteOrg}
                  onChange={(e) => setInviteOrg(e.target.value)}
                  className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
                >
                  {organizations.map((o) => (
                    <option key={o.id} value={o.id}>{o.name}</option>
                  ))}
                </select>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer disabled:opacity-50"
              >
                {busy ? 'Issuing Invite...' : 'Generate 72h Invite Link'}
              </button>
            </form>
          )}

          {lastInviteLink && (
            <div className="rounded-lg border border-[#10B981]/35 bg-[#10B981]/10 p-3 text-[11px] space-y-1.5">
              <div className="font-semibold text-[#34D399]">Invite Link Ready</div>
              <div className="font-mono break-all text-slate-700 dark:text-[#F3F4F6]">{lastInviteLink}</div>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(lastInviteLink);
                  onToast('Copied invite link to clipboard.', 'success');
                }}
                className="inline-flex items-center gap-1 text-[#10B981] font-semibold cursor-pointer"
              >
                <Copy className="w-3 h-3" /> Copy Link
              </button>
            </div>
          )}

          {invites.length > 0 && (
            <div className="pt-2 border-t border-slate-200 dark:border-[#232B35] space-y-1.5 text-[11px]">
              <div className="font-mono uppercase text-[10px] text-slate-400">Recent Invites ({invites.length})</div>
              {invites.slice(0, 4).map((inv) => (
                <div key={inv.id} className="flex items-center justify-between gap-2">
                  <span className="font-mono truncate">{inv.email} · {ROLE_LABELS[inv.role]}</span>
                  <span className={inv.status === 'pending' ? 'text-[#F59E0B]' : 'text-slate-400'}>{inv.status}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Live Permission Matrix */}
      <section className={`${card} overflow-hidden`}>
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-[#232B35]">
          <h3 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Granular Role Permission Matrix (Server-Enforced)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-[#232B35] text-slate-500 dark:text-[#9CA3AF]">
              <tr>
                <th className="px-4 py-2.5">Capability</th>
                {rolesList.map((r) => (
                  <th key={r} className="px-3 py-2.5 text-center whitespace-nowrap">{ROLE_LABELS[r]}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-[#232B35]">
              {PERMISSION_CATALOG.map((p) => (
                <tr key={p.key} className="hover:bg-slate-50 dark:hover:bg-[#0B0E11]/40">
                  <td className="px-4 py-2 text-slate-800 dark:text-[#F3F4F6]">
                    {p.label} <span className="text-[10px] font-mono text-slate-400 ml-1">{p.group}</span>
                  </td>
                  {rolesList.map((r) => (
                    <td key={r} className="px-3 py-2 text-center">
                      {hasPermission(r, p.key) ? (
                        <CheckCircle2 className="w-4 h-4 text-[#10B981] inline" />
                      ) : (
                        <Lock className="w-3.5 h-3.5 text-slate-400/50 inline" />
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

/* ==================== 2. REPORT SCHEDULING & ALERT WEBHOOKS ==================== */
export function AutomationPanel({
  currentUser,
  organizations,
  activeOrgId,
  onToast,
}: {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}) {
  const canEdit = hasPermission(currentUser.role, 'manage_automation');
  const [schedules, setSchedules] = useState<ReportSchedule[]>([]);
  const [webhooks, setWebhooks] = useState<AlertWebhook[]>([]);
  const [schName, setSchName] = useState('');
  const [schType, setSchType] = useState<ReportSchedule['reportType']>('executive');
  const [schFmt, setSchFmt] = useState<ReportSchedule['format']>('pdf');
  const [schFreq, setSchFreq] = useState<'weekly' | 'monthly'>('weekly');
  const [schDay, setSchDay] = useState('Monday');
  const [schTime, setSchTime] = useState('08:00');
  const [schEmail, setSchEmail] = useState('ciso@company.com');

  const [whName, setWhName] = useState('');
  const [whProvider, setWhProvider] = useState<WebhookProvider>('slack');
  const [whUrl, setWhUrl] = useState('');
  const [whSev, setWhSev] = useState<'critical' | 'high' | 'warning'>('critical');

  const targetOrg = activeOrgId !== 'all' ? activeOrgId : (organizations[0]?.id ?? 'org-dhaka-fintech');

  const load = useCallback(async () => {
    try {
      const [sRes, wRes] = await Promise.all([
        apiFetch<{ schedules: ReportSchedule[] }>('/api/automation/schedules'),
        apiFetch<{ webhooks: AlertWebhook[] }>('/api/automation/webhooks'),
      ]);
      setSchedules(sRes.schedules);
      setWebhooks(wRes.webhooks);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load automation settings.', 'danger');
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const addSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/automation/schedules', {
        method: 'POST',
        body: JSON.stringify({
          orgId: targetOrg,
          name: schName,
          reportType: schType,
          format: schFmt,
          frequency: schFreq,
          dayOfSchedule: schDay,
          timeUtc: schTime,
          recipients: schEmail.split(',').map((s) => s.trim()).filter(Boolean),
        }),
      });
      setSchName('');
      onToast('Automated report schedule created.', 'success');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to create schedule.', 'danger');
    }
  };

  const addWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/automation/webhooks', {
        method: 'POST',
        body: JSON.stringify({ orgId: targetOrg, name: whName, provider: whProvider, url: whUrl, minSeverity: whSev }),
      });
      setWhName('');
      setWhUrl('');
      onToast('Alert webhook registered with outbound URL validation.', 'success');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to register webhook.', 'danger');
    }
  };

  const testWebhook = async (id: string) => {
    try {
      const res = await apiFetch<{ delivery: { ok: boolean; detail: string } }>(`/api/automation/webhooks/${id}/test`, {
        method: 'POST',
      });
      onToast(res.delivery.detail, res.delivery.ok ? 'success' : 'warning');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Webhook test failed.', 'danger');
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
      {/* Report Schedules */}
      <section className={`${card} p-5 space-y-4`}>
        <div className="flex items-center gap-2">
          <CalendarClock className="w-4 h-4 text-[#10B981]" />
          <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Automated Report Schedules ({schedules.length})
          </h2>
        </div>

        <div className="space-y-2.5">
          {schedules.map((s) => (
            <div key={s.id} className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F3F4F6]">{s.name}</span>
                <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                  {s.frequency} · {s.format}
                </span>
              </div>
              <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                {s.dayOfSchedule} at {s.timeUtc} UTC → {s.recipients.join(', ')}
              </div>
              {canEdit && (
                <div className="flex items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={async () => {
                      await apiFetch(`/api/automation/schedules/${s.id}/run-now`, { method: 'POST' });
                      onToast(`Queued immediate delivery for "${s.name}"`, 'success');
                      await load();
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#10B981]/40 text-[#10B981] text-[10.5px] font-medium cursor-pointer"
                  >
                    <Play className="w-3 h-3" /> Run Now
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiFetch(`/api/automation/schedules/${s.id}`, { method: 'DELETE' });
                      onToast('Schedule deleted.', 'warning');
                      await load();
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#F97316]/30 text-[#F97316] text-[10.5px] cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" /> Remove
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        {canEdit && (
          <form onSubmit={addSchedule} className="pt-3 border-t border-slate-200 dark:border-[#232B35] space-y-2.5 text-xs">
            <div className="font-medium text-slate-700 dark:text-[#F3F4F6]">New Scheduled Delivery</div>
            <input
              type="text"
              required
              value={schName}
              onChange={(e) => setSchName(e.target.value)}
              placeholder="Schedule name (e.g., Board Security PDF)"
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
            />
            <div className="grid grid-cols-3 gap-2">
              <select value={schType} onChange={(e) => setSchType(e.target.value as ReportSchedule['reportType'])} className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5">
                <option value="executive">Executive</option>
                <option value="vulnerabilities">CVEs</option>
                <option value="endpoints">Endpoints</option>
                <option value="usb">USB Control</option>
                <option value="audit">Audit Chain</option>
              </select>
              <select value={schFmt} onChange={(e) => setSchFmt(e.target.value as ReportSchedule['format'])} className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5">
                <option value="pdf">PDF</option>
                <option value="xlsx">Excel (.xlsx)</option>
                <option value="pptx">PPTX</option>
              </select>
              <select value={schFreq} onChange={(e) => { setSchFreq(e.target.value as 'weekly' | 'monthly'); setSchDay(e.target.value === 'weekly' ? 'Monday' : '1st'); }} className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5">
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly</option>
              </select>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input value={schDay} onChange={(e) => setSchDay(e.target.value)} placeholder="Monday / 1st" className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5" />
              <input value={schTime} onChange={(e) => setSchTime(e.target.value)} placeholder="08:00" className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5 font-mono" />
              <input value={schEmail} onChange={(e) => setSchEmail(e.target.value)} placeholder="email@org.com" className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5 font-mono" />
            </div>
            <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer">
              <Plus className="w-3.5 h-3.5" /> Save Schedule
            </button>
          </form>
        )}
      </section>

      {/* Alert Webhooks */}
      <section className={`${card} p-5 space-y-4`}>
        <div className="flex items-center gap-2">
          <Webhook className="w-4 h-4 text-[#F97316]" />
          <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Alert Webhooks — Slack, Teams &amp; PagerDuty ({webhooks.length})
          </h2>
        </div>

        <div className="space-y-2.5">
          {webhooks.map((w) => (
            <div key={w.id} className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F3F4F6]">{w.name}</span>
                <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-[#F97316]/15 text-[#F97316]">
                  {w.provider} · ≥{w.minSeverity}
                </span>
              </div>
              <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF] truncate">{w.urlMasked}</div>
              {canEdit && (
                <div className="flex items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => void testWebhook(w.id)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#10B981]/40 text-[#10B981] text-[10.5px] font-medium cursor-pointer"
                  >
                    <Send className="w-3 h-3" /> Send Test Ping
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiFetch(`/api/automation/webhooks/${w.id}`, { method: 'DELETE' });
                      onToast('Webhook deleted.', 'warning');
                      await load();
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#F97316]/30 text-[#F97316] text-[10.5px] cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" /> Delete
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        {canEdit && (
          <form onSubmit={addWebhook} className="pt-3 border-t border-slate-200 dark:border-[#232B35] space-y-2.5 text-xs">
            <div className="font-medium text-slate-700 dark:text-[#F3F4F6]">Add Outbound Webhook</div>
            <input
              type="text"
              required
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
              placeholder="Channel name (e.g., Security Teams Alerts)"
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
            />
            <div className="grid grid-cols-2 gap-2">
              <select value={whProvider} onChange={(e) => setWhProvider(e.target.value as WebhookProvider)} className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5">
                <option value="slack">Slack Incoming Webhook</option>
                <option value="teams">Microsoft Teams</option>
                <option value="pagerduty">PagerDuty Events v2</option>
                <option value="generic">Generic JSON POST</option>
              </select>
              <select value={whSev} onChange={(e) => setWhSev(e.target.value as 'critical' | 'high' | 'warning')} className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5">
                <option value="critical">Critical Only</option>
                <option value="high">High &amp; Critical</option>
                <option value="warning">Warning+</option>
              </select>
            </div>
            <input
              type="url"
              required
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
            />
            <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#F97316] hover:bg-[#FB923C] text-[#0B0E11] font-semibold cursor-pointer">
              <Plus className="w-3.5 h-3.5" /> Add Webhook
            </button>
          </form>
        )}
      </section>
    </div>
  );
}

/* ==================== 3. SIEM / SYSLOG EXPORT & STIX/TAXII FEEDS ==================== */
export function SiemStixPanel({
  currentUser,
  organizations,
  activeOrgId,
  onRefresh,
  onToast,
}: {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  onRefresh: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}) {
  const canEdit = hasPermission(currentUser.role, 'manage_siem');
  const [targets, setTargets] = useState<SiemTarget[]>([]);
  const [previews, setPreviews] = useState<{ cef: string[]; rfc5424: string[] }>({ cef: [], rfc5424: [] });
  const [feeds, setFeeds] = useState<StixFeed[]>([]);
  const [iocs, setIocs] = useState<IocIndicator[]>([]);
  const [feedName, setFeedName] = useState('');
  const [feedUrl, setFeedUrl] = useState('');
  const [syncingId, setSyncingId] = useState<string | null>(null);

  const targetOrg = activeOrgId !== 'all' ? activeOrgId : (organizations[0]?.id ?? 'org-dhaka-fintech');

  const load = useCallback(async () => {
    try {
      const [siemRes, stixRes] = await Promise.all([
        apiFetch<{ targets: SiemTarget[]; previews: { cef: string[]; rfc5424: string[] } }>('/api/integrations/siem'),
        apiFetch<{ feeds: StixFeed[]; iocs: IocIndicator[] }>('/api/integrations/stix'),
      ]);
      setTargets(siemRes.targets);
      setPreviews(siemRes.previews);
      setFeeds(stixRes.feeds);
      setIocs(stixRes.iocs);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Unable to load SIEM/STIX integrations.', 'danger');
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const downloadProtected = async (url: string, filename: string) => {
    const token = getSessionToken();
    const res = await fetch(url, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (!res.ok) {
      onToast('Export failed.', 'danger');
      return;
    }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
    onToast(`Downloaded ${filename}`, 'success');
  };

  const handleSyncFeed = async (id: string) => {
    setSyncingId(id);
    try {
      const res = await apiFetch<{ addedDomain: string }>(`/api/integrations/stix/${id}/sync`, { method: 'POST' });
      onToast(`Synced feed & blocked new IOC: ${res.addedDomain}`, 'success');
      onRefresh();
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Feed sync failed.', 'danger');
    } finally {
      setSyncingId(null);
    }
  };

  const handleAddFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/integrations/stix', {
        method: 'POST',
        body: JSON.stringify({ orgId: targetOrg, name: feedName, collectionUrl: feedUrl }),
      });
      setFeedName('');
      setFeedUrl('');
      onToast('Added STIX/TAXII feed.', 'success');
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to add feed.', 'danger');
    }
  };

  return (
    <div className="space-y-5">
      {/* Export Bar */}
      <section className={`${card} p-5 space-y-4`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              SIEM / Syslog Ledger Export &amp; STIX 2.1 Bundle
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-0.5">
              Download sanitized, CRLF-safe streams of the SHA-256 audit ledger and active threat indicators
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={() => void downloadProtected('/api/integrations/siem/export?format=cef', 'octaguard-audit.cef')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#10B981] text-[#0B0E11] text-xs font-semibold cursor-pointer">
              <Download className="w-3.5 h-3.5" /> Export CEF
            </button>
            <button type="button" onClick={() => void downloadProtected('/api/integrations/siem/export?format=rfc5424', 'octaguard-audit.syslog')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#10B981]/45 text-[#10B981] text-xs font-semibold cursor-pointer">
              <Download className="w-3.5 h-3.5" /> RFC 5424 Syslog
            </button>
            <button type="button" onClick={() => void downloadProtected('/api/integrations/siem/export?format=ndjson', 'octaguard-audit.ndjson')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#232B35] text-slate-700 dark:text-[#F3F4F6] text-xs font-medium cursor-pointer">
              <Download className="w-3.5 h-3.5" /> NDJSON
            </button>
            <button type="button" onClick={() => void downloadProtected('/api/integrations/stix/bundle', 'octaguard-iocs.stix21.json')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#F59E0B]/45 text-[#F59E0B] text-xs font-semibold cursor-pointer">
              <Download className="w-3.5 h-3.5" /> STIX 2.1 Bundle
            </button>
          </div>
        </div>

        <pre className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-950 text-[#34D399] p-3.5 font-mono text-[10.5px] overflow-x-auto leading-relaxed">
          {previews.cef.slice(0, 3).join('\n') || 'No audit entries yet.'}
        </pre>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {targets.map((t) => (
            <div key={t.id} className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 flex items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">{t.name}</div>
                <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                  {t.protocol} · {t.host}:{t.port} · {t.format.toUpperCase()}
                </div>
              </div>
              <span className="font-mono text-[10.5px] text-[#10B981] tabular-nums">{t.exportedCount.toLocaleString()} sent</span>
            </div>
          ))}
        </div>
      </section>

      {/* STIX/TAXII Feeds */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className={`xl:col-span-7 ${card} p-5 space-y-3`}>
          <h3 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            STIX / TAXII Threat Intel Feeds ({feeds.length})
          </h3>
          {feeds.map((f) => (
            <div key={f.id} className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3.5 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F3F4F6]">{f.name}</span>
                <span className="font-mono text-[10.5px] text-[#34D399] tabular-nums">{f.indicatorCount} IOCs</span>
              </div>
              <div className="font-mono text-[10px] text-slate-500 dark:text-[#9CA3AF] truncate">{f.collectionUrl}</div>
              <div className="flex items-center justify-between pt-1">
                <span className="text-[10.5px] text-slate-400">{f.lastSyncStatus ?? 'Not yet synced'}</span>
                {canEdit && (
                  <button
                    type="button"
                    disabled={syncingId === f.id}
                    onClick={() => void handleSyncFeed(f.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[#10B981]/45 text-[#10B981] hover:bg-[#10B981]/10 font-medium cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3 h-3 ${syncingId === f.id ? 'animate-spin' : ''}`} />
                    <span>{syncingId === f.id ? 'Syncing...' : 'Sync Now'}</span>
                  </button>
                )}
              </div>
            </div>
          ))}

          {canEdit && (
            <form onSubmit={handleAddFeed} className="pt-2 border-t border-slate-200 dark:border-[#232B35] grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
              <input required value={feedName} onChange={(e) => setFeedName(e.target.value)} placeholder="Feed name" className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-1.5" />
              <input required type="url" value={feedUrl} onChange={(e) => setFeedUrl(e.target.value)} placeholder="https://taxii.example.org/..." className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-1.5 font-mono" />
              <button type="submit" className="rounded-lg bg-[#10B981] text-[#0B0E11] font-semibold py-1.5 cursor-pointer">Add TAXII Feed</button>
            </form>
          )}
        </section>

        <section className={`xl:col-span-5 ${card} p-5 space-y-2.5`}>
          <h3 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Active Synced IOCs ({iocs.length})
          </h3>
          <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-[#232B35] text-xs">
            {iocs.map((i) => (
              <div key={i.id} className="py-2.5 space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase text-[#F97316] font-semibold">{i.type} · {i.severity}</span>
                  <span className="font-mono text-[10px] text-[#10B981]">{i.status}</span>
                </div>
                <div className="font-mono text-[11px] break-all text-slate-800 dark:text-[#F3F4F6]">{i.value}</div>
                <div className="text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">{i.family} — {i.source}</div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

/* ==================== 4. TOTP / QR 2FA & SESSION REVOCATION ==================== */
export function AuthSecurityPanel({
  currentUser,
  onUserUpdated,
  onToast,
}: {
  currentUser: AuthUser;
  onUserUpdated: (patch: Partial<AuthUser>) => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}) {
  const [sessions, setSessions] = useState<ActiveSessionInfo[]>([]);
  const [setupData, setSetupData] = useState<{ secret: string; otpauthUri: string; recoveryCodes: string[]; qrDataUrl: string } | null>(null);
  const [verifyCode, setVerifyCode] = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [copiedSecret, setCopiedSecret] = useState(false);

  const loadSessions = useCallback(async () => {
    try {
      const res = await apiFetch<{ sessions: ActiveSessionInfo[] }>('/api/auth/sessions');
      setSessions(res.sessions);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const start2FA = async () => {
    try {
      const res = await apiFetch<{ secret: string; otpauthUri: string; recoveryCodes: string[] }>('/api/auth/2fa/setup', {
        method: 'POST',
      });
      const qrDataUrl = await QRCode.toDataURL(res.otpauthUri, { width: 180, margin: 1, color: { dark: '#0B0E11', light: '#F3F4F6' } });
      setSetupData({ ...res, qrDataUrl });
      setVerifyCode('');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Unable to start 2FA setup.', 'danger');
    }
  };

  const confirm2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/auth/2fa/enable', {
        method: 'POST',
        body: JSON.stringify({ code: verifyCode }),
      });
      onUserUpdated({ twoFactorEnabled: true });
      setSetupData(null);
      setVerifyCode('');
      onToast('TOTP 2FA enabled! Save your recovery codes safely.', 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Invalid verification code.', 'danger');
    }
  };

  const turnOff2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/auth/2fa/disable', {
        method: 'POST',
        body: JSON.stringify({ code: disableCode }),
      });
      onUserUpdated({ twoFactorEnabled: false });
      setDisableCode('');
      onToast('2FA disabled for this account.', 'warning');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Could not disable 2FA.', 'danger');
    }
  };

  const revokeSession = async (jti: string) => {
    try {
      await apiFetch(`/api/auth/sessions/${jti}`, { method: 'DELETE' });
      onToast('Session revoked immediately.', 'warning');
      await loadSessions();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Revocation failed.', 'danger');
    }
  };

  const revokeOthers = async () => {
    try {
      const res = await apiFetch<{ revokedCount: number }>('/api/auth/sessions/revoke-others', { method: 'POST' });
      onToast(`Signed out ${res.revokedCount} other session(s).`, 'success');
      await loadSessions();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to revoke sessions.', 'danger');
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
      {/* TOTP / QR 2FA */}
      <section className={`xl:col-span-5 ${card} p-5 space-y-4`}>
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#10B981]" />
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              TOTP / QR Two-Factor Auth
            </h2>
          </div>
          <span className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded ${currentUser.twoFactorEnabled ? 'bg-[#10B981]/15 text-[#10B981]' : 'bg-[#F59E0B]/15 text-[#F59E0B]'}`}>
            {currentUser.twoFactorEnabled ? 'ENABLED' : 'OFF'}
          </span>
        </div>

        <p className="text-xs text-slate-500 dark:text-[#9CA3AF]">
          Works with Google Authenticator, 1Password, Authy, and Microsoft Authenticator (RFC 6238 SHA-1, 6 digits / 30s).
        </p>

        {!currentUser.twoFactorEnabled && !setupData && (
          <button
            type="button"
            onClick={() => void start2FA()}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] text-xs font-semibold cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" /> Set Up Authenticator QR Code
          </button>
        )}

        {setupData && (
          <div className="space-y-3 text-xs">
            <div className="flex flex-col sm:flex-row items-center gap-4 rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-4">
              <img src={setupData.qrDataUrl} alt="TOTP QR Code" className="w-36 h-36 rounded-lg border border-[#232B35]" />
              <div className="space-y-2 min-w-0">
                <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">1. Scan with Authenticator App</div>
                <div className="font-mono text-[10.5px] break-all text-[#34D399]">{setupData.secret}</div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(setupData.secret);
                    setCopiedSecret(true);
                    window.setTimeout(() => setCopiedSecret(false), 1500);
                  }}
                  className="inline-flex items-center gap-1 text-[#10B981] font-medium cursor-pointer"
                >
                  {copiedSecret ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copiedSecret ? 'Copied Secret' : 'Copy Manual Key'}
                </button>
              </div>
            </div>

            <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3 space-y-1">
              <div className="font-semibold text-[#F59E0B]">Recovery Codes (save one-time backup codes)</div>
              <div className="grid grid-cols-3 gap-1.5 font-mono text-[10.5px] text-slate-800 dark:text-[#F3F4F6]">
                {setupData.recoveryCodes.map((c) => <span key={c}>{c}</span>)}
              </div>
            </div>

            <form onSubmit={confirm2FA} className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                required
                maxLength={6}
                value={verifyCode}
                onChange={(e) => setVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="Enter 6-digit code"
                className="flex-1 rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono tracking-widest text-sm"
              />
              <button type="submit" className="px-4 py-2 rounded-lg bg-[#10B981] text-[#0B0E11] font-semibold cursor-pointer">
                Verify &amp; Enable
              </button>
            </form>
          </div>
        )}

        {currentUser.twoFactorEnabled && (
          <form onSubmit={turnOff2FA} className="space-y-2.5 text-xs pt-2 border-t border-slate-200 dark:border-[#232B35]">
            <div className="text-[#34D399] font-medium">2FA is actively protecting your sign-ins.</div>
            <div className="flex gap-2">
              <input
                type="text"
                required
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                placeholder="6-digit code or recovery code"
                className="flex-1 rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono"
              />
              <button type="submit" className="px-3.5 py-2 rounded-lg border border-[#F97316]/45 text-[#F97316] font-semibold cursor-pointer">
                Disable
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Active Sessions */}
      <section className={`xl:col-span-7 ${card} p-5 space-y-4`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              Active Sessions &amp; Revocation ({sessions.filter((s) => !s.revoked).length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#9CA3AF]">
              Revoking a session immediately invalidates its Bearer token and disconnects its live WebSocket stream
            </p>
          </div>
          <button
            type="button"
            onClick={() => void revokeOthers()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#F97316]/45 text-[#F97316] hover:bg-[#F97316]/10 text-xs font-semibold cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out All Other Devices
          </button>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-[#232B35] text-xs">
          {sessions.map((s) => (
            <div key={s.jti} className="py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-2">
                  <span>{s.email}</span>
                  {s.isCurrent && (
                    <span className="font-mono text-[9.5px] px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                      CURRENT
                    </span>
                  )}
                  {s.revoked && (
                    <span className="font-mono text-[9.5px] px-1.5 py-0.5 rounded bg-[#F97316]/15 text-[#F97316]">
                      REVOKED
                    </span>
                  )}
                </div>
                <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF] truncate max-w-md">
                  {s.ip} · {s.userAgent}
                </div>
                <div className="text-[10px] text-slate-400">
                  Last active: {new Date(s.lastActiveAt).toLocaleString()}
                </div>
              </div>
              {!s.revoked && !s.isCurrent && (
                <button
                  type="button"
                  onClick={() => void revokeSession(s.jti)}
                  className="px-2.5 py-1 rounded-md border border-[#F97316]/40 text-[#F97316] hover:bg-[#F97316]/10 text-[11px] font-medium cursor-pointer"
                >
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
