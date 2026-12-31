import React, { useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileCheck2,
  FileSpreadsheet,
  FileText,
  KeyRound,
  Link2,
  Presentation,
  Printer,
  Radio,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Type,
  Users,
  Webhook,
} from 'lucide-react';
import type {
  AdminWarningMessage,
  AuditLogEntry,
  AuditVerificationResult,
  AuthUser,
  Endpoint,
  NetworkDevice,
  Organization,
  TelemetryEvent,
  UsbEvent,
  Vulnerability,
  WebRule,
} from '../../types';
import { apiFetch } from '../../lib/api';
import { hasPermission } from '../../lib/rbac';
import { recordAuditSnapshotCloud, saveOrgPolicyCloud } from '../../lib/firebase';
import {
  REPORT_CATALOG,
  type ReportDataBundle,
  type ReportTypeId,
  exportReportExcel,
  exportReportPdf,
  exportReportPptx,
} from '../../lib/reportGenerator';
import { OctaGuardLogo } from '../OctaGuardLogo';
import { AutomationPanel, AuthSecurityPanel, RbacPanel, SiemStixPanel } from '../EnterpriseAdminPanels';

export type FontVibe = 'enterprise' | 'tactical' | 'soc';
export type AuditSubTab = 'report' | 'audit' | 'rbac' | 'automation' | 'siem' | 'security' | 'settings';

interface Props {
  currentUser: AuthUser;
  activeOrgId: string;
  onUserUpdated: (patch: Partial<AuthUser>) => void;
  auditLogs: AuditLogEntry[];
  activeOrg: Organization | null;
  organizations: Organization[];
  endpoints: Endpoint[];
  networkDevices: NetworkDevice[];
  vulnerabilities: Vulnerability[];
  usbEvents: UsbEvent[];
  webRules: WebRule[];
  telemetryEvents: TelemetryEvent[];
  adminMessages: AdminWarningMessage[];
  fontVibe: FontVibe;
  onChangeFontVibe: (vibe: FontVibe) => void;
  initialSubTab?: AuditSubTab;
  onRefresh: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

const FONT_VIBES: Array<{ id: FontVibe; title: string; stack: string; desc: string }> = [
  {
    id: 'enterprise',
    title: 'Ultra-Clean Enterprise',
    stack: 'Plus Jakarta Sans + IBM Plex Mono',
    desc: 'Polished, executive-friendly hierarchy for high-level security posture dashboards.',
  },
  {
    id: 'tactical',
    title: 'Tactical / Terminal',
    stack: 'Geist Sans + Geist Mono',
    desc: 'Tight spacing and razor-sharp rendering crafted for infrastructure & dark SOC monitors.',
  },
  {
    id: 'soc',
    title: 'High-Density SOC',
    stack: 'IBM Plex Sans + Fira Code',
    desc: 'Built for massive data tables and multi-pane incident triage where every pixel counts.',
  },
];

export function AuditReportsModule({
  currentUser,
  activeOrgId,
  onUserUpdated,
  auditLogs,
  activeOrg,
  organizations,
  endpoints,
  networkDevices,
  vulnerabilities,
  usbEvents,
  webRules,
  telemetryEvents,
  adminMessages,
  fontVibe,
  onChangeFontVibe,
  initialSubTab = 'report',
  onRefresh,
  onToast,
}: Props) {
  const [subTab, setSubTab] = useState<AuditSubTab>(initialSubTab);
  const canEditPolicy = hasPermission(currentUser.role, 'manage_policies');
  const canExportReports = hasPermission(currentUser.role, 'export_reports');
  const [search, setSearch] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<AuditVerificationResult | null>(null);
  const [selectedReport, setSelectedReport] = useState<ReportTypeId>('executive');
  const [exportingKey, setExportingKey] = useState<string | null>(null);

  const policyOrg = activeOrg ?? organizations[0] ?? null;
  const [whiteLabel, setWhiteLabel] = useState(policyOrg?.policy.whiteLabelName ?? 'OctaGuard SOC');
  const [usbDefault, setUsbDefault] = useState<'block_all' | 'audit_only'>(policyOrg?.policy.usbDefaultPolicy ?? 'block_all');
  const [autoIsolate, setAutoIsolate] = useState(policyOrg?.policy.autoIsolateCritical ?? true);
  const [accent, setAccent] = useState<'emerald' | 'cyan' | 'sky'>(policyOrg?.policy.accentColor ?? 'emerald');
  const [savingPolicy, setSavingPolicy] = useState(false);

  const filteredLogs = auditLogs.filter((entry) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      entry.action.toLowerCase().includes(q) ||
      entry.actorEmail.toLowerCase().includes(q) ||
      entry.target.toLowerCase().includes(q) ||
      entry.rowHash.toLowerCase().includes(q)
    );
  });

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const res = await apiFetch<AuditVerificationResult>('/api/audit/verify');
      setVerification(res);
      if (res.valid) {
        onToast(`Hash chain verified: ${res.verifiedEntries}/${res.totalEntries} immutable rows intact`, 'success');
        void recordAuditSnapshotCloud({
          orgId: policyOrg?.id ?? 'all',
          chainHeadHash: res.headHash,
          entryCount: res.totalEntries,
          securityScore: policyOrg?.securityScore ?? 88,
        }).catch(() => {});
      } else {
        onToast(`Hash chain mismatch detected at sequence #${res.brokenAtSeq}`, 'danger');
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Verification failed.', 'danger');
    } finally {
      setVerifying(false);
    }
  };

  const buildBundle = (): ReportDataBundle => ({
    orgName: activeOrg?.name ?? 'All Managed Organizations (Octesy)',
    organizations: activeOrg ? [activeOrg] : organizations,
    endpoints,
    networkDevices,
    vulnerabilities,
    usbEvents,
    webRules,
    telemetryEvents,
    adminMessages,
    auditLogs,
    chainHeadHash: verification?.headHash ?? auditLogs[0]?.rowHash ?? 'Genesis',
  });

  const handleExport = async (type: ReportTypeId, format: 'xlsx' | 'pdf' | 'pptx') => {
    const key = `${type}_${format}`;
    setExportingKey(key);
    try {
      const bundle = buildBundle();
      let fileName = '';
      if (format === 'xlsx') {
        fileName = exportReportExcel(type, bundle);
      } else if (format === 'pdf') {
        fileName = exportReportPdf(type, bundle);
      } else {
        fileName = await exportReportPptx(type, bundle);
      }
      void apiFetch('/api/audit/report-download', {
        method: 'POST',
        body: JSON.stringify({
          reportType: type,
          format,
          fileName,
          orgId: activeOrgId !== 'all' ? activeOrgId : undefined,
        }),
      })
        .then(() => onRefresh())
        .catch(() => {});
      onToast(`Downloaded ${fileName}`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : `Failed to generate ${format.toUpperCase()} report.`, 'danger');
    } finally {
      setExportingKey(null);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyOrg) return;
    setSavingPolicy(true);
    try {
      await apiFetch(`/api/orgs/${policyOrg.id}/policy`, {
        method: 'PATCH',
        body: JSON.stringify({
          whiteLabelName: whiteLabel,
          usbDefaultPolicy: usbDefault,
          autoIsolateCritical: autoIsolate,
          accentColor: accent,
        }),
      });
      void saveOrgPolicyCloud({
        orgId: policyOrg.id,
        usbDefaultPolicy: usbDefault,
        whiteLabelName: whiteLabel,
        accentColor: accent,
        autoIsolateCritical: autoIsolate,
      }).catch(() => {});
      onRefresh();
      onToast(`Saved policy customization for ${policyOrg.name}`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to save policy.', 'danger');
    } finally {
      setSavingPolicy(false);
    }
  };

  const openVulns = vulnerabilities.filter((v) => !v.resolved);
  const avgScore = policyOrg?.securityScore ?? (organizations.length ? Math.round(organizations.reduce((s, o) => s + o.securityScore, 0) / organizations.length) : 100);
  const activeReportDef = REPORT_CATALOG.find((r) => r.id === selectedReport) ?? REPORT_CATALOG[0]!;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 no-print">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-[#F3F2F8]">
            Audit Chain, Multi-Format Reports &amp; Settings
          </h1>
          <p className="text-xs text-slate-500 dark:text-[#948FA8] mt-1">
            Export real Excel (.xlsx), PDF (.pdf) &amp; PowerPoint (.pptx) reports · SHA-256 tamper-evident ledger
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#12101C] border border-slate-200 dark:border-[#262238] w-fit max-w-full">
          {(
            [
              { id: 'report', label: 'Reports', icon: FileCheck2 },
              { id: 'audit', label: 'Audit Chain', icon: Link2 },
              { id: 'rbac', label: 'Team & RBAC', icon: Users },
              { id: 'automation', label: 'Schedules & Webhooks', icon: Webhook },
              { id: 'siem', label: 'SIEM & STIX', icon: Radio },
              { id: 'security', label: '2FA & Sessions', icon: KeyRound },
              { id: 'settings', label: 'Policy & Fonts', icon: Settings2 },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setSubTab(t.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap ${
                  subTab === t.id
                    ? 'bg-white dark:bg-[#09080F] text-slate-900 dark:text-[#F3F2F8] shadow-sm'
                    : 'text-slate-600 dark:text-[#948FA8] hover:text-slate-900 dark:hover:text-[#F3F2F8]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Multi-Format Report Studio */}
      {subTab === 'report' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 no-print">
            {/* Report Type Catalog */}
            <section className="lg:col-span-5 space-y-2">
              <div className="text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-[#948FA8] px-1">
                Select Report Type ({REPORT_CATALOG.length})
              </div>
              <div className="space-y-2">
                {REPORT_CATALOG.map((rep) => {
                  const active = selectedReport === rep.id;
                  return (
                    <button
                      key={rep.id}
                      type="button"
                      onClick={() => setSelectedReport(rep.id)}
                      className={`w-full text-left rounded-xl border p-3.5 transition-all cursor-pointer ${
                        active
                          ? 'border-[#8B5CF6] bg-[#8B5CF6]/12 shadow-[0_0_20px_rgba(139,92,246,0.12)]'
                          : 'border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] hover:border-[#A78BFA]/60'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">
                          {rep.title}
                        </span>
                        {active && <CheckCircle2 className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA] shrink-0" />}
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-[#948FA8] mt-1">
                        {rep.subtitle}
                      </p>
                    </button>
                  );
                })}
              </div>
            </section>

            {/* Export Controls & Live Preview Card */}
            <section className="lg:col-span-7 space-y-4">
              <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-6 space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-200 dark:border-[#262238]">
                  <div>
                    <div className="font-mono text-[10.5px] uppercase tracking-widest text-[#7C3AED] dark:text-[#A78BFA]">
                      Export Package Ready
                    </div>
                    <h2 className="font-display text-xl font-bold text-slate-900 dark:text-[#F3F2F8] mt-1">
                      {activeReportDef.title}
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-[#948FA8] mt-1 max-w-lg">
                      {activeReportDef.description}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] text-xs text-slate-600 dark:text-[#948FA8] hover:border-[#8B5CF6] hover:text-[#8B5CF6] cursor-pointer"
                  >
                    <Printer className="w-3.5 h-3.5" />
                    <span>Print View</span>
                  </button>
                </div>

                {/* 3 Format Download Buttons */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <button
                    type="button"
                    disabled={exportingKey !== null || !canExportReports}
                    onClick={() => void handleExport(selectedReport, 'xlsx')}
                    className="group rounded-xl border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 hover:bg-[#8B5CF6] p-4 text-left transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <div className="flex items-center justify-between">
                      <FileSpreadsheet className="w-6 h-6 text-[#8B5CF6] dark:text-[#A78BFA] group-hover:text-white transition-colors" />
                      <Download className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA] group-hover:text-white" />
                    </div>
                    <div className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F2F8] group-hover:text-white mt-3">
                      {exportingKey === `${selectedReport}_xlsx` ? 'Generating...' : 'Excel (.xlsx)'}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-[#948FA8] group-hover:text-white/80 mt-0.5">
                      Multi-sheet workbook with sanitized formulas
                    </div>
                  </button>

                  <button
                    type="button"
                    disabled={exportingKey !== null || !canExportReports}
                    onClick={() => void handleExport(selectedReport, 'pdf')}
                    className="group rounded-xl border border-[#6366F1]/40 bg-[#6366F1]/10 hover:bg-[#6366F1] p-4 text-left transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <div className="flex items-center justify-between">
                      <FileText className="w-6 h-6 text-[#4F46E5] dark:text-[#818CF8] group-hover:text-white transition-colors" />
                      <Download className="w-4 h-4 text-[#4F46E5] dark:text-[#818CF8] group-hover:text-white" />
                    </div>
                    <div className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F2F8] group-hover:text-white mt-3">
                      {exportingKey === `${selectedReport}_pdf` ? 'Generating...' : 'PDF (.pdf)'}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-[#948FA8] group-hover:text-white/80 mt-0.5">
                      Styled landscape executive report + KPI strip
                    </div>
                  </button>

                  <button
                    type="button"
                    disabled={exportingKey !== null || !canExportReports}
                    onClick={() => void handleExport(selectedReport, 'pptx')}
                    className="group rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 hover:bg-[#F59E0B] p-4 text-left transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <div className="flex items-center justify-between">
                      <Presentation className="w-6 h-6 text-[#F59E0B] group-hover:text-white transition-colors" />
                      <Download className="w-4 h-4 text-[#F59E0B] group-hover:text-white" />
                    </div>
                    <div className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F2F8] group-hover:text-white mt-3">
                      {exportingKey === `${selectedReport}_pptx` ? 'Generating...' : 'PowerPoint (.pptx)'}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-[#948FA8] group-hover:text-white/80 mt-0.5">
                      Branded dark boardroom slide deck (16:9)
                    </div>
                  </button>
                </div>
                {!canExportReports && (
                  <p className="text-[11px] text-[#F59E0B]">
                    Your role does not include report export permission. Contact an organization Admin for access.
                  </p>
                )}

                {/* Live Data Scope Metrics */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3">
                    <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8]">Endpoints</div>
                    <div className="font-mono text-lg font-bold text-slate-900 dark:text-[#F3F2F8] tabular-nums">{endpoints.length}</div>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3">
                    <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8]">Open CVEs</div>
                    <div className="font-mono text-lg font-bold text-[#FCA5A5] tabular-nums">{openVulns.length}</div>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3">
                    <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8]">Incidents</div>
                    <div className="font-mono text-lg font-bold text-[#F59E0B] tabular-nums">{telemetryEvents.length}</div>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3">
                    <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8]">Audit Rows</div>
                    <div className="font-mono text-lg font-bold text-[#10B981] tabular-nums">{auditLogs.length}</div>
                  </div>
                </div>
              </div>

              {/* Compact Printable Executive Seal */}
              <article className="print-surface rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-6 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-[#262238]">
                  <OctaGuardLogo subtitle="Powered by Octesy · Executive Summary" />
                  <div className="text-right text-xs">
                    <div className="font-semibold text-slate-900 dark:text-[#F3F2F8]">
                      {policyOrg?.name ?? 'All Managed Organizations'}
                    </div>
                    <div className="font-mono text-slate-500 dark:text-[#948FA8] mt-0.5 tabular-nums">
                      Score {avgScore}% · {new Date().toLocaleDateString()}
                    </div>
                  </div>
                </div>
                <div className="rounded-lg border border-[#10B981]/30 bg-[#10B981]/10 p-3.5 text-xs">
                  <div className="font-semibold text-[#047857] dark:text-[#34D399] inline-flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Tamper-Evident Audit Chain Integrity Seal</span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-700 dark:text-[#F3F2F8]/85 mt-1 break-all">
                    SHA-256 Head: {verification?.headHash ?? auditLogs[0]?.rowHash ?? 'Genesis'}
                  </div>
                </div>
              </article>
            </section>
          </div>
        </div>
      )}

      {/* Audit Trail Tab */}
      {subTab === 'audit' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {verification?.valid ? (
                <ShieldCheck className="w-5 h-5 text-[#10B981] shrink-0" />
              ) : verification && !verification.valid ? (
                <ShieldAlert className="w-5 h-5 text-[#FCA5A5] shrink-0" />
              ) : (
                <Link2 className="w-5 h-5 text-[#10B981] shrink-0" />
              )}
              <div className="text-xs">
                <div className="font-semibold text-slate-900 dark:text-[#F3F2F8]">
                  {verification
                    ? verification.valid
                      ? `Cryptographic chain valid (${verification.verifiedEntries}/${verification.totalEntries} rows verified)`
                      : `Integrity alert at sequence #${verification.brokenAtSeq}`
                    : 'Append-Only SHA-256 Hash Chain Protection'}
                </div>
                <div className="font-mono text-[11px] text-slate-500 dark:text-[#948FA8] mt-0.5 break-all">
                  Head: {verification?.headHash ?? auditLogs[0]?.rowHash ?? 'Genesis'}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={handleVerifyChain}
              disabled={verifying}
              className="px-4 py-2 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white text-xs font-semibold disabled:opacity-60 cursor-pointer whitespace-nowrap"
            >
              {verifying ? 'Verifying...' : 'Verify Hash Chain'}
            </button>
          </div>

          <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-[#262238] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <span className="text-xs font-medium text-slate-600 dark:text-[#948FA8]">
                Immutable action log ({filteredLogs.length} entries)
              </span>
              <div className="relative w-full sm:w-64">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter action, actor, hash..."
                  className="w-full rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] pl-8 pr-3 py-2 text-xs text-slate-900 dark:text-[#F3F2F8]"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 dark:border-[#262238] text-slate-500 dark:text-[#948FA8]">
                  <tr>
                    <th className="px-4 py-3 font-medium">Seq</th>
                    <th className="px-4 py-3 font-medium">Action / Target</th>
                    <th className="px-4 py-3 font-medium">Operator</th>
                    <th className="px-4 py-3 font-medium">SHA-256 Chain</th>
                    <th className="px-4 py-3 font-medium text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-[#262238]">
                  {filteredLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50 dark:hover:bg-[#09080F]/60">
                      <td className="px-4 py-3 font-mono text-slate-500 dark:text-[#948FA8] tabular-nums">
                        #{log.seq}
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono font-semibold text-slate-900 dark:text-[#F3F2F8]">{log.action}</div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-[#948FA8]">{log.target} · {log.detail}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="text-slate-800 dark:text-[#F3F2F8]">{log.actorEmail}</div>
                        <div className="text-[11px] font-mono text-slate-400">{log.ip} · sig {log.signaturePrefix}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[10.5px] text-slate-500 dark:text-[#948FA8]">
                        <div>row {log.rowHash.slice(0, 14)}…</div>
                        <div className="text-slate-400">prev {log.prevHash.slice(0, 14)}…</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-500 dark:text-[#948FA8] text-right tabular-nums whitespace-nowrap">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Policy, White-Labeling & Typography Vibe Tab */}
      {subTab === 'settings' && policyOrg && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <form
            onSubmit={handleSavePolicy}
            className="xl:col-span-7 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-6 space-y-5"
          >
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F2F8]">
                Organization Policy &amp; White-Labeling ({policyOrg.name})
              </h2>
              <p className="text-xs text-slate-500 dark:text-[#948FA8] mt-1">
                Changes persist to the backend and sync with cloud policy storage when signed in via Google SSO.
              </p>
            </div>

            <div className="space-y-4 text-xs">
              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                  White-Label Console Header
                </label>
                <input
                  type="text"
                  value={whiteLabel}
                  onChange={(e) => setWhiteLabel(e.target.value)}
                  maxLength={80}
                  className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8]"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                  Default USB Access Policy
                </label>
                <select
                  value={usbDefault}
                  onChange={(e) => setUsbDefault(e.target.value as 'block_all' | 'audit_only')}
                  className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8]"
                >
                  <option value="block_all">Block All by Default (Zero-Trust)</option>
                  <option value="audit_only">Audit Only (Alert Without Holding)</option>
                </select>
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                  Accent Palette
                </label>
                <div className="flex gap-2">
                  {(['emerald', 'cyan', 'sky'] as const).map((c) => (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setAccent(c)}
                      className={`px-3.5 py-2 rounded-lg border capitalize cursor-pointer ${
                        accent === c
                          ? 'border-[#8B5CF6] bg-[#8B5CF6]/15 text-[#7C3AED] dark:text-[#A78BFA] font-semibold'
                          : 'border-slate-200 dark:border-[#262238] text-slate-600 dark:text-[#948FA8]'
                      }`}
                    >
                      {c}
                    </button>
                  ))}
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-slate-700 dark:text-[#F3F2F8] cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={autoIsolate}
                  onChange={(e) => setAutoIsolate(e.target.checked)}
                  className="accent-[#8B5CF6]"
                />
                <span>Automatically isolate endpoints on critical ransomware alert</span>
              </label>
            </div>

            {canEditPolicy ? (
              <button
                type="submit"
                disabled={savingPolicy}
                className="px-5 py-2.5 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white text-xs font-semibold disabled:opacity-60 cursor-pointer"
              >
                {savingPolicy ? 'Saving...' : 'Save Organization Policy'}
              </button>
            ) : (
              <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-3.5 py-2 text-xs text-[#F59E0B]">
                Read-only view — Admin permissions are required to update organization policy.
              </div>
            )}
          </form>

          {/* Typography Vibe Selector */}
          <section className="xl:col-span-5 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Type className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F2F8]">
                Interface Typography Vibe
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-[#948FA8]">
              All font pairs are free &amp; open-source (OFL) with tabular numerals and strict disambiguated monospace logs (`0` vs `O`, `rn` vs `m`).
            </p>
            <div className="space-y-2.5">
              {FONT_VIBES.map((v) => {
                const active = fontVibe === v.id;
                return (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => onChangeFontVibe(v.id)}
                    className={`w-full text-left rounded-xl border p-3.5 transition-all cursor-pointer ${
                      active
                        ? 'border-[#8B5CF6] bg-[#8B5CF6]/12 shadow-[0_0_20px_rgba(139,92,246,0.12)]'
                        : 'border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] hover:border-[#A78BFA]/60'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F2F8]">{v.title}</span>
                      {active && <CheckCircle2 className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />}
                    </div>
                    <div className="font-mono text-[11px] text-[#7C3AED] dark:text-[#A78BFA] mt-0.5">{v.stack}</div>
                    <p className="text-[11px] text-slate-500 dark:text-[#948FA8] mt-1">{v.desc}</p>
                  </button>
                );
              })}
            </div>
          </section>
        </div>
      )}

      {/* Team & RBAC Tab */}
      {subTab === 'rbac' && (
        <RbacPanel
          currentUser={currentUser}
          organizations={organizations}
          activeOrgId={activeOrgId}
          onToast={onToast}
        />
      )}

      {/* Automated Report Scheduling & Alert Webhooks Tab */}
      {subTab === 'automation' && (
        <AutomationPanel
          currentUser={currentUser}
          organizations={organizations}
          activeOrgId={activeOrgId}
          onToast={onToast}
        />
      )}

      {/* SIEM / Syslog Export & STIX/TAXII Feeds Tab */}
      {subTab === 'siem' && (
        <SiemStixPanel
          currentUser={currentUser}
          organizations={organizations}
          activeOrgId={activeOrgId}
          onRefresh={onRefresh}
          onToast={onToast}
        />
      )}

      {/* TOTP / QR 2FA & Active Session Revocation Tab */}
      {subTab === 'security' && (
        <AuthSecurityPanel
          currentUser={currentUser}
          onUserUpdated={onUserUpdated}
          onToast={onToast}
        />
      )}
    </div>
  );
}
