import React, { useState } from 'react';
import { Globe2, Plus, Search, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import type { Organization, ThreatCategory, ThreatFeed, UrlScanResult, WebRule } from '../../types';
import { apiFetch } from '../../lib/api';

interface Props {
  webRules: WebRule[];
  threatFeeds: ThreatFeed[];
  activeOrg: Organization | null;
  onRefresh: () => void;
  onToast: (msg: string, tone?: 'success' | 'warning' | 'danger') => void;
}

export function WebBlockerModule({ webRules, threatFeeds, activeOrg, onRefresh, onToast }: Props) {
  const [domainInput, setDomainInput] = useState('');
  const [category, setCategory] = useState<ThreatCategory>('custom');
  const [note, setNote] = useState('');
  const [adding, setAdding] = useState(false);

  const [scanUrl, setScanUrl] = useState('https://secure-login-bank-verify.xyz/?redirect=https://evil.top');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<UrlScanResult | null>(null);

  const uniqueFeeds = threatFeeds.reduce<ThreatFeed[]>((acc, f) => {
    if (activeOrg) return threatFeeds.filter((x) => x.orgId === activeOrg.id);
    if (!acc.some((x) => x.key === f.key)) acc.push(f);
    return acc;
  }, []);

  const handleAddDomains = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setAdding(true);
    try {
      const res = await apiFetch<{ added: WebRule[]; rejected: string[] }>('/api/web/rules', {
        method: 'POST',
        body: JSON.stringify({
          orgId: activeOrg?.id ?? 'all',
          domains: domainInput,
          category,
          note: note.trim() || undefined,
        }),
      });
      setDomainInput('');
      setNote('');
      onRefresh();
      onToast(
        `Synced ${res.added.length} blocked domain(s) to OS hosts & firewall rules${res.rejected.length ? ` (${res.rejected.length} invalid skipped)` : ''}`,
        'success',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to block domain.', 'danger');
    } finally {
      setAdding(false);
    }
  };

  const handleToggleRule = async (rule: WebRule) => {
    try {
      await apiFetch(`/api/web/rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      onRefresh();
      onToast(`${rule.domain} ${!rule.enabled ? 'blocked' : 'unblocked'} across fleet`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Toggle failed.', 'danger');
    }
  };

  const handleDeleteRule = async (rule: WebRule) => {
    try {
      await apiFetch(`/api/web/rules/${rule.id}`, { method: 'DELETE' });
      onRefresh();
      onToast(`Removed ${rule.domain} and flushed DNS cache`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Delete failed.', 'danger');
    }
  };

  const handleToggleFeed = async (feed: ThreatFeed) => {
    try {
      await apiFetch(`/api/web/feeds/${feed.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !feed.enabled }),
      });
      onRefresh();
      onToast(`${feed.label} feed ${!feed.enabled ? 'enabled' : 'paused'}`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Feed toggle failed.', 'danger');
    }
  };

  const handleScanUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scanUrl.trim()) return;
    setScanning(true);
    try {
      const res = await apiFetch<UrlScanResult>('/api/web/scan-url', {
        method: 'POST',
        body: JSON.stringify({ url: scanUrl }),
      });
      setScanResult(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'URL scan failed.', 'danger');
    } finally {
      setScanning(false);
    }
  };

  const handleQuickBlockScanned = async () => {
    if (!scanResult || scanResult.normalizedHost === 'invalid') return;
    try {
      await apiFetch('/api/web/rules', {
        method: 'POST',
        body: JSON.stringify({
          orgId: activeOrg?.id ?? 'all',
          domains: scanResult.normalizedHost,
          category: 'phishing',
          note: `Blocked from URL scanner (Risk ${scanResult.riskScore}/100)`,
        }),
      });
      onRefresh();
      onToast(`Blocked ${scanResult.normalizedHost} immediately across endpoints`, 'warning');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Block failed.', 'danger');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Real-Time Web Scanning &amp; Webpage Blocker
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          Instant OS sync via Windows WFP/hosts, macOS pf/hosts &amp; Linux nftables/hosts · Strict domain sanitization
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Manual & Bulk Blocker */}
        <section className="xl:col-span-6 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Globe2 className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Add Domain or Bulk Blocklist
            </h2>
          </div>

          <form onSubmit={handleAddDomains} className="space-y-3">
            <textarea
              rows={3}
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder={'facebook.com\nmalicious-site.xyz\nmega.nz'}
              className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 font-mono text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/30"
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as ThreatCategory)}
                className="rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value="custom">Custom Policy</option>
                <option value="phishing">Phishing &amp; Malware</option>
                <option value="crypto_mining">Crypto-Mining</option>
                <option value="social_media">Social Media</option>
                <option value="adult_gambling">Adult / Gambling</option>
                <option value="file_sharing">File Sharing / Torrents</option>
              </select>
              <input
                type="text"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Optional policy note"
                maxLength={140}
                className="rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
              />
            </div>
            <button
              type="submit"
              disabled={adding}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-[#8B5CF6] to-[#6366F1] text-white text-xs font-semibold hover:opacity-95 disabled:opacity-60 cursor-pointer shadow-[0_0_16px_rgba(139,92,246,0.3)]"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{adding ? 'Syncing...' : 'Block & Sync Instantly'}</span>
            </button>
          </form>
        </section>

        {/* URL Reputation & Phishing Scanner */}
        <section className="xl:col-span-6 rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Search className="w-4 h-4 text-[#8B5CF6] dark:text-[#A78BFA]" />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              URL Reputation &amp; Phishing Scanner
            </h2>
          </div>

          <form onSubmit={handleScanUrl} className="flex gap-2">
            <input
              type="text"
              value={scanUrl}
              onChange={(e) => setScanUrl(e.target.value)}
              placeholder="Paste suspicious URL to inspect..."
              className="flex-1 rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/30"
            />
            <button
              type="submit"
              disabled={scanning}
              className="px-4 py-2 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#7C3AED] dark:text-[#A78BFA] text-xs font-semibold hover:bg-[#8B5CF6]/25 cursor-pointer whitespace-nowrap"
            >
              {scanning ? 'Scanning...' : 'Analyze URL'}
            </button>
          </form>

          {scanResult && (
            <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-4 space-y-3 text-xs">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  {scanResult.riskScore >= 50 ? (
                    <ShieldAlert className="w-4 h-4 text-[#FCA5A5]" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-[#10B981]" />
                  )}
                  <span className="font-semibold text-slate-900 dark:text-white">
                    Verdict: {scanResult.verdict}
                  </span>
                </div>
                <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                  Risk {scanResult.riskScore}/100 · {scanResult.sslValid ? 'HTTPS Valid' : 'TLS Risk'}
                </span>
              </div>

              <div className="space-y-1.5">
                {scanResult.findings.map((f, idx) => (
                  <div key={idx} className="text-[11px] leading-relaxed">
                    <span
                      className={`font-semibold mr-1.5 ${
                        f.severity === 'critical' || f.severity === 'high'
                          ? 'text-[#DC2626] dark:text-[#FCA5A5]'
                          : f.severity === 'medium'
                            ? 'text-[#F59E0B] dark:text-[#F59E0B]'
                            : 'text-[#10B981] dark:text-[#34D399]'
                      }`}
                    >
                      [{f.severity.toUpperCase()}]
                    </span>
                    <span className="font-medium text-slate-800 dark:text-slate-200">{f.label}:</span>{' '}
                    <span className="text-slate-600 dark:text-slate-400">{f.detail}</span>
                  </div>
                ))}
              </div>

              {scanResult.riskScore >= 25 && scanResult.normalizedHost !== 'invalid' && (
                <button
                  type="button"
                  onClick={handleQuickBlockScanned}
                  className="px-3 py-1.5 rounded-md bg-[#FEF2F2] dark:bg-[#450A0A]/80 text-[#DC2626] dark:text-[#FCA5A5] border border-[#EF4444]/30 text-[11px] font-semibold hover:bg-[#FEE2E2] dark:hover:bg-[#450A0A]/90 cursor-pointer"
                >
                  Block {scanResult.normalizedHost} Across Fleet
                </button>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Category Threat Feeds */}
      <section className="space-y-3">
        <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
          Category &amp; Threat Feed Presets
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
          {uniqueFeeds.map((feed) => (
            <div
              key={feed.id}
              className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] p-4 flex flex-col justify-between gap-3"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-white leading-snug">
                    {feed.label}
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={feed.enabled}
                    onClick={() => handleToggleFeed(feed)}
                    className={`w-9 h-5 rounded-full transition-colors relative shrink-0 cursor-pointer ${
                      feed.enabled ? 'bg-[#10B981]' : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-3.5 h-3.5 rounded-full bg-white transition-transform absolute top-0.5 ${
                        feed.enabled ? 'translate-x-5' : 'translate-x-0.5'
                      }`}
                    />
                  </button>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed">
                  {feed.description}
                </p>
              </div>
              <div className="pt-2 border-t border-slate-100 dark:border-[#262238] text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                {feed.domainCount.toLocaleString()} domains · {feed.blockedHits} hits
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Manual Rules Table */}
      <section className="rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-[#262238] flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
            Manual Domain Blocklist ({webRules.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-[#262238] text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-5 py-3 font-medium">Domain</th>
                <th className="px-5 py-3 font-medium">Category</th>
                <th className="px-5 py-3 font-medium">Blocked Hits</th>
                <th className="px-5 py-3 font-medium">Added By</th>
                <th className="px-5 py-3 font-medium text-right">Status / Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-[#262238]">
              {webRules.map((rule) => (
                <tr key={rule.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/35">
                  <td className="px-5 py-3">
                    <div className="font-mono font-semibold text-slate-900 dark:text-white">{rule.domain}</div>
                    {rule.note && <div className="text-[11px] text-slate-500 dark:text-slate-400">{rule.note}</div>}
                  </td>
                  <td className="px-5 py-3 capitalize text-slate-600 dark:text-slate-300">
                    {rule.category.replace('_', ' ')}
                  </td>
                  <td className="px-5 py-3 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                    {rule.hitCount}
                  </td>
                  <td className="px-5 py-3 text-slate-500 dark:text-slate-400">{rule.addedBy}</td>
                  <td className="px-5 py-3 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleToggleRule(rule)}
                        className={`px-2.5 py-1 rounded-md text-[11px] font-semibold cursor-pointer border ${
                          rule.enabled
                            ? 'border-[#EF4444]/30 bg-[#FEF2F2] dark:bg-[#450A0A]/80 text-[#DC2626] dark:text-[#FCA5A5]'
                            : 'border-slate-300 dark:border-[#262238] text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {rule.enabled ? 'Blocked' : 'Unblocked'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteRule(rule)}
                        className="p-1.5 rounded text-slate-400 hover:text-[#FCA5A5] hover:bg-[#450A0A]/90 cursor-pointer"
                        aria-label="Delete rule"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
