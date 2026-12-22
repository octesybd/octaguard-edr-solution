import React, { useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { AlertTriangle, CheckCircle2, Download, FileSpreadsheet, Upload, X } from 'lucide-react';
import type { BulkImportRowResult, Organization } from '../types';
import { apiFetch } from '../lib/api';

interface Props {
  open: boolean;
  onClose: () => void;
  organizations: Organization[];
  activeOrgId: string;
  onImported: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

const SAMPLE_CSV = `hostname,ip,mac,os,osVersion,loggedInUser,department,connectionMode,notes
FIN-SRV-10,10.42.10.50,,linux,Ubuntu 24.04 LTS,svc_api,Finance,static,Core API node
HR-PC-22,10.42.10.51,02:AA:BB:CC:DD:22,windows,Windows 11 Pro 24H2,hr.manager@corp,HR,agent,Managed laptop
GATEWAY-WEB-01,10.42.10.52,,linux,Debian 12,netops,NOC,browser,Browser probe host`;

const SAMPLE_JSON = JSON.stringify(
  [
    { hostname: 'LAB-NODE-01', ip: '10.42.10.60', os: 'linux', osVersion: 'Ubuntu 24.04 LTS', loggedInUser: 'ops', department: 'R&D', connectionMode: 'static' },
    { hostname: 'QA-WIN-02', ip: '10.42.10.61', mac: '02:11:22:33:44:61', os: 'windows', osVersion: 'Windows 11 Pro', loggedInUser: 'qa.user', department: 'QA', connectionMode: 'agent' },
  ],
  null,
  2,
);

function parseCsvRows(text: string): Array<Record<string, string>> {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];
  const headers = lines[0]!.split(',').map((h) => h.trim());
  return lines.slice(1).map((line) => {
    const cols = line.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
    const obj: Record<string, string> = {};
    headers.forEach((h, i) => {
      if (h) obj[h] = cols[i] ?? '';
    });
    return obj;
  });
}

function downloadTemplate(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function BulkImportModal({ open, onClose, organizations, activeOrgId, onImported, onToast }: Props) {
  const [orgId, setOrgId] = useState(activeOrgId !== 'all' ? activeOrgId : (organizations[0]?.id ?? 'org-dhaka-fintech'));
  const [format, setFormat] = useState<'csv' | 'json'>('csv');
  const [rawText, setRawText] = useState(SAMPLE_CSV);
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<BulkImportRowResult[] | null>(null);

  const parsedItems = useMemo(() => {
    if (!rawText.trim()) return { items: [] as Array<Record<string, unknown>>, error: null as string | null };
    try {
      if (format === 'json') {
        const arr = JSON.parse(rawText);
        if (!Array.isArray(arr)) return { items: [], error: 'JSON root must be an array of endpoint objects.' };
        return { items: arr.filter((x) => x && typeof x === 'object') as Array<Record<string, unknown>>, error: null };
      }
      const rows = parseCsvRows(rawText);
      if (rows.length === 0) return { items: [], error: 'CSV requires a header row and at least one data row.' };
      return { items: rows, error: null };
    } catch {
      return { items: [], error: 'Invalid JSON syntax. Check brackets and quotes.' };
    }
  }, [rawText, format]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const isJson = file.name.toLowerCase().endsWith('.json');
    setFormat(isJson ? 'json' : 'csv');
    const reader = new FileReader();
    reader.onload = () => {
      setRawText(String(reader.result ?? ''));
      setResults(null);
    };
    reader.readAsText(file);
  };

  const handleSubmit = async () => {
    if (parsedItems.error || parsedItems.items.length === 0) return;
    setBusy(true);
    try {
      const res = await apiFetch<{
        importedCount: number;
        duplicateCount: number;
        invalidCount: number;
        results: BulkImportRowResult[];
      }>('/api/endpoints/import', {
        method: 'POST',
        body: JSON.stringify({ orgId, items: parsedItems.items }),
      });
      setResults(res.results);
      onImported();
      onToast(
        `Imported ${res.importedCount} asset(s) · ${res.duplicateCount} duplicate · ${res.invalidCount} invalid`,
        res.importedCount > 0 ? 'success' : 'warning',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Bulk import failed.', 'danger');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-sm p-4">
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 8 }}
            className="w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] shadow-2xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-[#232B35] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <FileSpreadsheet className="w-5 h-5 text-[#10B981]" />
                <div>
                  <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F4F6]">
                    Bulk Import Static Endpoints (CSV / JSON)
                  </h2>
                  <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                    Validate IPv4, hostname, optional MAC ID &amp; deduplicate automatically before onboarding (max 200 rows)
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

            <div className="flex-1 overflow-y-auto p-6 space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <select
                    value={orgId}
                    onChange={(e) => setOrgId(e.target.value)}
                    className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-1.5 text-xs text-slate-900 dark:text-[#F3F4F6]"
                  >
                    {organizations.map((o) => (
                      <option key={o.id} value={o.id}>{o.name}</option>
                    ))}
                  </select>
                  <div className="flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#0B0E11] border border-slate-200 dark:border-[#232B35]">
                    {(['csv', 'json'] as const).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => {
                          setFormat(f);
                          setRawText(f === 'csv' ? SAMPLE_CSV : SAMPLE_JSON);
                          setResults(null);
                        }}
                        className={`px-3 py-1 rounded-md font-mono uppercase font-semibold cursor-pointer ${
                          format === f ? 'bg-[#10B981] text-[#0B0E11]' : 'text-slate-500 dark:text-[#9CA3AF]'
                        }`}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => downloadTemplate('octaguard-endpoints-template.csv', SAMPLE_CSV, 'text/csv')}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] hover:border-[#10B981] cursor-pointer"
                  >
                    <Download className="w-3 h-3" /> CSV Template
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadTemplate('octaguard-endpoints-template.json', SAMPLE_JSON, 'application/json')}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] hover:border-[#10B981] cursor-pointer"
                  >
                    <Download className="w-3 h-3" /> JSON Template
                  </button>
                  <label className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[#10B981]/45 text-[#10B981] hover:bg-[#10B981]/10 font-medium cursor-pointer">
                    <Upload className="w-3 h-3" /> Upload File
                    <input type="file" accept=".csv,.json,.txt" onChange={handleFileUpload} className="hidden" />
                  </label>
                </div>
              </div>

              <textarea
                value={rawText}
                onChange={(e) => {
                  setRawText(e.target.value);
                  setResults(null);
                }}
                rows={7}
                spellCheck={false}
                className="w-full rounded-xl border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 font-mono text-[11.5px] text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/30"
              />

              {parsedItems.error ? (
                <div className="rounded-lg border border-[#F97316]/40 bg-[#F97316]/10 px-3 py-2 text-[#F97316] inline-flex items-center gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>{parsedItems.error}</span>
                </div>
              ) : (
                <div className="text-[11px] font-mono text-[#34D399]">
                  Ready to validate &amp; import {parsedItems.items.length} endpoint record(s).
                </div>
              )}

              {results && (
                <div className="rounded-xl border border-slate-200 dark:border-[#232B35] overflow-hidden">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-slate-50 dark:bg-[#0B0E11] text-slate-500 dark:text-[#9CA3AF]">
                      <tr>
                        <th className="px-3 py-2">#</th>
                        <th className="px-3 py-2">Hostname</th>
                        <th className="px-3 py-2">IP</th>
                        <th className="px-3 py-2">Result</th>
                        <th className="px-3 py-2">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-[#232B35]">
                      {results.map((r) => (
                        <tr key={r.index}>
                          <td className="px-3 py-2 font-mono">{r.index}</td>
                          <td className="px-3 py-2 font-mono font-semibold">{r.hostname || '—'}</td>
                          <td className="px-3 py-2 font-mono">{r.ip || '—'}</td>
                          <td className="px-3 py-2 font-semibold capitalize">
                            <span
                              className={
                                r.status === 'imported'
                                  ? 'text-[#10B981]'
                                  : r.status === 'duplicate'
                                    ? 'text-[#F59E0B]'
                                    : 'text-[#F97316]'
                              }
                            >
                              {r.status}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-slate-500 dark:text-[#9CA3AF]">{r.reason ?? 'Added successfully'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="px-6 py-3.5 border-t border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11]/60 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-lg border border-slate-200 dark:border-[#232B35] text-xs font-medium text-slate-700 dark:text-[#9CA3AF] cursor-pointer"
              >
                Close
              </button>
              <button
                type="button"
                disabled={busy || Boolean(parsedItems.error) || parsedItems.items.length === 0}
                onClick={() => void handleSubmit()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] text-xs font-semibold disabled:opacity-50 cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{busy ? 'Importing...' : `Import ${parsedItems.items.length} Endpoint(s)`}</span>
              </button>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
