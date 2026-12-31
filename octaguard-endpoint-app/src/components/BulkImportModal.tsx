import React, { useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import * as XLSX from 'xlsx';
import type { BulkImportRowResult, Organization } from '../types';
import { apiFetch } from '../lib/api';
import {
  detectHeaderMapping,
  normalizeImportedRow,
  type CanonicalImportField,
} from '../lib/categorizer';

interface Props {
  open: boolean;
  onClose: () => void;
  organizations: Organization[];
  activeOrgId: string;
  onImported: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

const CHUNK_SIZE = 200;

const SAMPLE_CSV = `Computer Name,IPv4 Address,HW Addr,Platform,Owner,Dept,Open Ports
FIN-PC-01,192.168.10.21,9C:B6:54:AA:BB:21,Windows 11 Pro,accounts@corp,Finance,"445,3389"
APP-SRV-01,192.168.10.10,00:50:56:11:22:10,Ubuntu 24.04 LTS Server,sysadmin,IT,"22,443,5432"
HP-FLOOR2-PRT,192.168.10.40,3C:D9:2B:00:11:40,Embedded,facilities,Admin,"9100,80"
CORE-RTR-01,192.168.10.1,4C:5E:0C:44:55:01,RouterOS,netops,NOC,"22,161,8291"
LOBBY-CAM-04,192.168.10.80,44:19:B6:77:88:04,IPCam,security,Facilities,"554,8000"`;

const SAMPLE_JSON = JSON.stringify(
  [
    { 'Computer Name': 'LAB-SRV-01', 'IPv4': '192.168.10.60', 'Platform': 'Ubuntu Server 24.04', 'Ports': '22,5432' },
    { 'Device Name': 'QA-WIN-02', 'IP Address': '192.168.10.61', 'MAC Address': 'E8:6A:64:22:33:61', 'OS': 'Windows 11' },
  ],
  null,
  2,
);

function parseCsvRows(text: string): Array<Record<string, string>> {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];
  const delim = lines[0]!.includes('\t') ? '\t' : ',';
  const splitLine = (line: string): string[] => {
    const out: string[] = [];
    let cur = '';
    let quoted = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i]!;
      if (ch === '"') {
        quoted = !quoted;
      } else if (ch === delim && !quoted) {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };
  const headers = splitLine(lines[0]!);
  return lines.slice(1).map((line) => {
    const cols = splitLine(line);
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

const CAT_COLORS: Record<string, string> = {
  server: 'text-[#6366F1]',
  workstation: 'text-[#10B981]',
  printer: 'text-[#F59E0B]',
  network_gear: 'text-[#34D399]',
  mobile: 'text-[#818CF8]',
  camera: 'text-[#A78BFA]',
  rogue: 'text-[#FCA5A5]',
  unknown: 'text-slate-400',
};

export function BulkImportModal({
  open,
  onClose,
  organizations,
  activeOrgId,
  onImported,
  onToast,
}: Props) {
  const defaultOrg = activeOrgId !== 'all' ? activeOrgId : (organizations[0]?.id ?? '');
  const [orgId, setOrgId] = useState(defaultOrg);
  const [format, setFormat] = useState<'csv' | 'json' | 'xlsx'>('csv');
  const [rawText, setRawText] = useState(SAMPLE_CSV);
  const [xlsxRows, setXlsxRows] = useState<Array<Record<string, unknown>> | null>(null);
  const [uploadedName, setUploadedName] = useState<string | null>(null);
  const [routeInfra, setRouteInfra] = useState(true);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ batch: number; totalBatches: number; processed: number; total: number } | null>(null);
  const [results, setResults] = useState<BulkImportRowResult[] | null>(null);

  const effectiveOrgId = orgId || defaultOrg;

  const parsed = useMemo(() => {
    let items: Array<Record<string, unknown>> = [];
    let error: string | null = null;

    if (format === 'xlsx') {
      items = xlsxRows ?? [];
      if (items.length === 0) error = 'Upload an Excel (.xlsx / .xls) file to preview and import.';
    } else if (!rawText.trim()) {
      return { items: [], error: null, headerMap: {} as Record<string, CanonicalImportField | null>, preview: [], counts: {} as Record<string, number> };
    } else if (format === 'json') {
      try {
        const arr = JSON.parse(rawText);
        if (!Array.isArray(arr)) error = 'JSON root must be an array of device objects.';
        else items = arr.filter((x) => x && typeof x === 'object') as Array<Record<string, unknown>>;
      } catch {
        error = 'Invalid JSON syntax. Check brackets and quotes.';
      }
    } else {
      items = parseCsvRows(rawText);
      if (items.length === 0) error = 'CSV/TSV requires a header row and at least one data row.';
    }

    const headerKeys = items[0] ? Object.keys(items[0]) : [];
    const headerMap = detectHeaderMapping(headerKeys);
    const preview = items.slice(0, 600).map((row) => normalizeImportedRow(row, headerMap));
    const counts: Record<string, number> = {};
    for (const p of preview) {
      counts[p.classification.assetCategory] = (counts[p.classification.assetCategory] ?? 0) + 1;
    }

    return { items, error, headerMap, preview, counts };
  }, [rawText, format, xlsxRows]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const lower = file.name.toLowerCase();
    setUploadedName(file.name);
    setResults(null);

    if (lower.endsWith('.xlsx') || lower.endsWith('.xls')) {
      setFormat('xlsx');
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const data = new Uint8Array(reader.result as ArrayBuffer);
          const wb = XLSX.read(data, { type: 'array' });
          const sheetName = wb.SheetNames[0];
          const sheet = sheetName ? wb.Sheets[sheetName] : undefined;
          const rows = sheet ? (XLSX.utils.sheet_to_json(sheet, { defval: '' }) as Array<Record<string, unknown>>) : [];
          setXlsxRows(rows);
        } catch {
          setXlsxRows([]);
          onToast('Unable to read Excel workbook. Verify file format.', 'danger');
        }
      };
      reader.readAsArrayBuffer(file);
      return;
    }

    setXlsxRows(null);
    const isJson = lower.endsWith('.json');
    setFormat(isJson ? 'json' : 'csv');
    const reader = new FileReader();
    reader.onload = () => {
      setRawText(String(reader.result ?? ''));
    };
    reader.readAsText(file);
  };

  const handleSubmit = async () => {
    if (parsed.error || parsed.items.length === 0) return;
    setBusy(true);
    setResults(null);

    const total = parsed.items.length;
    const totalBatches = Math.ceil(total / CHUNK_SIZE);
    const allResults: BulkImportRowResult[] = [];
    let totalEndpoints = 0;
    let totalNetwork = 0;
    let totalDup = 0;
    let totalInvalid = 0;

    try {
      for (let b = 0; b < totalBatches; b += 1) {
        const start = b * CHUNK_SIZE;
        const slice = parsed.items.slice(start, start + CHUNK_SIZE);
        setProgress({ batch: b + 1, totalBatches, processed: start, total });

        const res = await apiFetch<{
          importedCount: number;
          endpointCount?: number;
          networkCount?: number;
          duplicateCount: number;
          invalidCount: number;
          results: BulkImportRowResult[];
        }>('/api/endpoints/import', {
          method: 'POST',
          body: JSON.stringify({
            orgId: effectiveOrgId,
            routeInfrastructure: routeInfra,
            items: slice,
          }),
        });

        totalEndpoints += res.endpointCount ?? res.importedCount;
        totalNetwork += res.networkCount ?? 0;
        totalDup += res.duplicateCount;
        totalInvalid += res.invalidCount;
        allResults.push(
          ...res.results.map((r) => ({ ...r, index: start + r.index })),
        );
      }

      setProgress({ batch: totalBatches, totalBatches, processed: total, total });
      setResults(allResults);
      onImported();
      onToast(
        `Smart Import complete: ${totalEndpoints} endpoints, ${totalNetwork} network devices · ${totalDup} duplicate · ${totalInvalid} invalid`,
        totalEndpoints + totalNetwork > 0 ? 'success' : 'warning',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Smart import failed.', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const mappedEntries = Object.entries(parsed.headerMap).filter(([, v]) => Boolean(v));
  const totalBatches = Math.max(1, Math.ceil(parsed.items.length / CHUNK_SIZE));

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 8 }}
            className="w-full max-w-4xl max-h-[90vh] flex flex-col rounded-2xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] shadow-2xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-[#262238] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <FileSpreadsheet className="w-5 h-5 text-[#8B5CF6] dark:text-[#A78BFA]" />
                <div>
                  <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F2F8]">
                    Smart Auto-Import &amp; Asset Categorizer
                  </h2>
                  <p className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                    Drop messy CSV, TSV, Excel (.xlsx/.xls), or JSON · auto-maps headers · auto-chunks batches of 200 · classifies servers, workstations, printers, routers, cameras &amp; rogue devices
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-[#F3F2F8] cursor-pointer"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={effectiveOrgId}
                    onChange={(e) => setOrgId(e.target.value)}
                    className="rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-1.5 text-xs text-slate-900 dark:text-[#F3F2F8]"
                  >
                    {organizations.map((o) => (
                      <option key={o.id} value={o.id}>{o.name}</option>
                    ))}
                  </select>
                  <div className="flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#09080F] border border-slate-200 dark:border-[#262238]">
                    {(['csv', 'json', 'xlsx'] as const).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => {
                          setFormat(f);
                          if (f === 'csv') setRawText(SAMPLE_CSV);
                          if (f === 'json') setRawText(SAMPLE_JSON);
                          setResults(null);
                        }}
                        className={`px-3 py-1 rounded-md font-mono uppercase font-semibold cursor-pointer ${
                          format === f ? 'bg-[#8B5CF6] text-white' : 'text-slate-500 dark:text-[#948FA8]'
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
                    onClick={() => downloadTemplate('octaguard-smart-template.csv', SAMPLE_CSV, 'text/csv')}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] text-slate-600 dark:text-[#948FA8] hover:border-[#8B5CF6] cursor-pointer"
                  >
                    <Download className="w-3 h-3" /> CSV Sample
                  </button>
                  <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#8B5CF6]/50 bg-[#8B5CF6]/12 text-[#7C3AED] dark:text-[#A78BFA] hover:bg-[#8B5CF6]/20 font-semibold cursor-pointer">
                    <Upload className="w-3.5 h-3.5" /> Upload CSV / Excel / JSON
                    <input type="file" accept=".csv,.tsv,.json,.xlsx,.xls,.txt" onChange={handleFileUpload} className="hidden" />
                  </label>
                </div>
              </div>

              {format === 'xlsx' ? (
                <div className="rounded-xl border border-dashed border-slate-300 dark:border-[#262238] bg-slate-50/70 dark:bg-[#09080F]/70 p-6 text-center space-y-1.5">
                  <FileSpreadsheet className="w-8 h-8 text-[#8B5CF6] dark:text-[#A78BFA] mx-auto" />
                  <div className="font-semibold text-slate-800 dark:text-[#F3F2F8]">
                    {uploadedName ? `Loaded: ${uploadedName} (${parsed.items.length} rows)` : 'Click "Upload CSV / Excel / JSON" to select an .xlsx or .xls file'}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                    First sheet is read locally in your browser before uploading in safe 200-row batches.
                  </div>
                </div>
              ) : (
                <textarea
                  value={rawText}
                  onChange={(e) => {
                    setRawText(e.target.value);
                    setResults(null);
                  }}
                  rows={6}
                  spellCheck={false}
                  className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-3 font-mono text-[11.5px] text-slate-900 dark:text-[#F3F2F8] focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/30"
                />
              )}

              {/* Auto-mapped headers & category preview */}
              {!parsed.error && parsed.items.length > 0 && (
                <div className="rounded-xl border border-slate-200 dark:border-[#262238] bg-slate-50/80 dark:bg-[#09080F]/70 p-3.5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-[#7C3AED] dark:text-[#A78BFA]">
                      <Sparkles className="w-3.5 h-3.5" />
                      Auto-mapped {mappedEntries.length} column(s) · {parsed.items.length} row(s)
                      {totalBatches > 1 ? ` · ${totalBatches} auto-chunks` : ''}
                    </span>
                    <label className="inline-flex items-center gap-2 text-[11px] text-slate-600 dark:text-[#948FA8] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={routeInfra}
                        onChange={(e) => setRouteInfra(e.target.checked)}
                        className="accent-[#8B5CF6]"
                      />
                      <span>Route printers, routers, cameras &amp; rogue hosts to Network Scanner</span>
                    </label>
                  </div>

                  {mappedEntries.length > 0 && (
                    <div className="text-[11px] font-mono text-slate-600 dark:text-[#948FA8]">
                      {mappedEntries.map(([src, dst]) => `${src} → ${dst}`).join('  ·  ')}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono">
                    {Object.entries(parsed.counts).map(([cat, count]) => (
                      <span key={cat} className={CAT_COLORS[cat] ?? 'text-slate-400'}>
                        {cat}: <strong>{count}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {parsed.error && (
                <div className="rounded-lg border border-[#EF4444]/40 bg-[#FEF2F2] dark:bg-[#450A0A]/80 px-3 py-2 text-[#DC2626] dark:text-[#FCA5A5] inline-flex items-center gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>{parsed.error}</span>
                </div>
              )}

              {progress && busy && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] font-mono text-[#7C3AED] dark:text-[#A78BFA]">
                    <span>Importing batch {progress.batch} of {progress.totalBatches}</span>
                    <span>{progress.processed} / {progress.total}</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-200 dark:bg-[#262238] overflow-hidden">
                    <div
                      className="h-full bg-[#8B5CF6] transition-all duration-200"
                      style={{ width: `${Math.round((progress.batch / progress.totalBatches) * 100)}%` }}
                    />
                  </div>
                </div>
              )}

              {results && (
                <div className="rounded-xl border border-slate-200 dark:border-[#262238] overflow-x-auto">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-slate-50 dark:bg-[#09080F] text-slate-500 dark:text-[#948FA8]">
                      <tr>
                        <th className="px-3 py-2">#</th>
                        <th className="px-3 py-2">Hostname</th>
                        <th className="px-3 py-2">IP</th>
                        <th className="px-3 py-2">Category</th>
                        <th className="px-3 py-2">Target</th>
                        <th className="px-3 py-2">Status</th>
                        <th className="px-3 py-2">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-[#262238]">
                      {results.slice(0, 150).map((r) => (
                        <tr key={r.index}>
                          <td className="px-3 py-2 font-mono">{r.index}</td>
                          <td className="px-3 py-2 font-mono font-semibold">{r.hostname || '—'}</td>
                          <td className="px-3 py-2 font-mono">{r.ip || '—'}</td>
                          <td className={`px-3 py-2 font-mono font-semibold ${CAT_COLORS[r.assetCategory ?? 'unknown'] ?? 'text-slate-400'}`}>
                            {r.assetCategory ?? '—'}
                          </td>
                          <td className="px-3 py-2 font-mono text-slate-500">{r.routedTo ?? '—'}</td>
                          <td className="px-3 py-2 font-semibold capitalize">
                            <span
                              className={
                                r.status === 'imported'
                                  ? 'text-[#10B981]'
                                  : r.status === 'duplicate'
                                    ? 'text-[#F59E0B]'
                                    : 'text-[#FCA5A5]'
                              }
                            >
                              {r.status}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-slate-500 dark:text-[#948FA8]">{r.reason ?? 'Added'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="px-6 py-3.5 border-t border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F]/70 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-lg border border-slate-200 dark:border-[#262238] text-xs font-medium text-slate-700 dark:text-[#948FA8] cursor-pointer"
              >
                Close
              </button>
              <button
                type="button"
                disabled={busy || Boolean(parsed.error) || parsed.items.length === 0}
                onClick={() => void handleSubmit()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white text-xs font-semibold disabled:opacity-50 cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>
                  {busy
                    ? 'Importing...'
                    : `Smart Import ${parsed.items.length} Asset(s)${totalBatches > 1 ? ` (${totalBatches} batches)` : ''}`}
                </span>
              </button>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
