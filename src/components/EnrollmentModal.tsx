import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Check, Copy, Download, FileCode2, KeyRound, Terminal, X } from 'lucide-react';
import type { EnrollmentTokenInfo, Organization } from '../types';
import { apiFetch } from '../lib/api';

interface Props {
  open: boolean;
  onClose: () => void;
  organizations: Organization[];
  activeOrgId: string;
}

interface AgentFile {
  path: string;
  size: number;
  content: string;
}

export function EnrollmentModal({ open, onClose, organizations, activeOrgId }: Props) {
  const defaultOrg = activeOrgId === 'all' ? (organizations[0]?.id ?? 'org-dhaka-fintech') : activeOrgId;
  const [targetOrgId, setTargetOrgId] = useState(defaultOrg);
  const [tab, setTab] = useState<'installers' | 'source'>('installers');
  const [osTab, setOsTab] = useState<'windows' | 'macos' | 'linux'>('windows');
  const [tokenInfo, setTokenInfo] = useState<EnrollmentTokenInfo | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [agentFiles, setAgentFiles] = useState<AgentFile[]>([]);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);

  useEffect(() => {
    setTargetOrgId(defaultOrg);
  }, [defaultOrg, open]);

  useEffect(() => {
    if (open && tab === 'source' && agentFiles.length === 0) {
      apiFetch<{ files: AgentFile[] }>('/api/agents/files')
        .then((res) => {
          setAgentFiles(res.files);
          if (res.files[0]) setSelectedFile(res.files[0].path);
        })
        .catch(() => {
          setError('Unable to load Go agent source bundle.');
        });
    }
  }, [open, tab, agentFiles.length]);

  const handleGenerate = async () => {
    setLoading(true);
    setError(null);
    try {
      const info = await apiFetch<EnrollmentTokenInfo>('/api/enrollment/tokens', {
        method: 'POST',
        body: JSON.stringify({ orgId: targetOrgId }),
      });
      setTokenInfo(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate enrollment key.');
    } finally {
      setLoading(false);
    }
  };

  const copyText = (text: string, key: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  const downloadFile = (file: AgentFile) => {
    const blob = new Blob([file.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.path.split('/').pop() ?? 'agent.go';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const activeFile = agentFiles.find((f) => f.path === selectedFile);

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 8 }}
            transition={{ duration: 0.18 }}
            className="w-full max-w-3xl max-h-[88vh] flex flex-col rounded-xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] shadow-2xl overflow-hidden"
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-[#262238]">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-4.5 h-4.5 text-[#10B981]" />
                <div>
                  <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                    Generate Agent Installer &amp; Enrollment Key
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Privilege-split Go single-binary daemon for Windows, macOS &amp; Linux
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Tabs */}
            <div className="flex items-center gap-1 px-6 pt-3 pb-2 border-b border-slate-200 dark:border-[#262238]">
              <button
                type="button"
                onClick={() => setTab('installers')}
                className={`px-3 py-1.5 rounded-md text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                  tab === 'installers'
                    ? 'bg-[#10B981]/15 text-[#10B981] dark:text-[#34D399]'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>1-Line Installers</span>
              </button>
              <button
                type="button"
                onClick={() => setTab('source')}
                className={`px-3 py-1.5 rounded-md text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                  tab === 'source'
                    ? 'bg-[#10B981]/15 text-[#10B981] dark:text-[#34D399]'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <FileCode2 className="w-3.5 h-3.5" />
                <span>Go Agent Source Bundle</span>
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5">
              {error && (
                <div className="rounded-lg border border-[#EF4444] dark:border-[#EF4444]/40 bg-[#FEF2F2] dark:bg-[#450A0A]/80 px-4 py-2.5 text-xs text-[#DC2626] dark:text-[#FCA5A5]">
                  {error}
                </div>
              )}

              {tab === 'installers' ? (
                <>
                  <div className="flex flex-col sm:flex-row sm:items-end gap-3">
                    <div className="flex-1">
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Target Organization
                      </label>
                      <select
                        value={targetOrgId}
                        onChange={(e) => setTargetOrgId(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                      >
                        {organizations.map((org) => (
                          <option key={org.id} value={org.id}>
                            {org.name} ({org.subnet})
                          </option>
                        ))}
                      </select>
                    </div>
                    <button
                      type="button"
                      onClick={handleGenerate}
                      disabled={loading}
                      className="px-4 py-2 rounded-lg bg-gradient-to-r from-[#8B5CF6] to-[#6366F1] text-white text-xs font-semibold hover:opacity-95 disabled:opacity-60 cursor-pointer whitespace-nowrap shadow-[0_0_16px_rgba(139,92,246,0.3)]"
                    >
                      {loading ? 'Issuing key...' : tokenInfo ? 'Rotate Enrollment Key' : 'Generate Key'}
                    </button>
                  </div>

                  {tokenInfo ? (
                    <div className="space-y-4">
                      <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] p-4 flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            One-time pairing token · Expires in 24h
                          </div>
                          <div className="font-mono text-sm font-semibold text-[#10B981] dark:text-[#34D399] mt-0.5 break-all">
                            {tokenInfo.token}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => copyText(tokenInfo.token ?? '', 'token')}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-[#262238] text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          {copiedKey === 'token' ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                          <span>{copiedKey === 'token' ? 'Copied' : 'Copy Token'}</span>
                        </button>
                      </div>

                      <div>
                        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#09080F] w-fit mb-3">
                          {(['windows', 'macos', 'linux'] as const).map((os) => (
                            <button
                              key={os}
                              type="button"
                              onClick={() => setOsTab(os)}
                              className={`px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                                osTab === os
                                  ? 'bg-white dark:bg-[#12101C] text-slate-900 dark:text-white shadow-sm'
                                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                              }`}
                            >
                              {os === 'windows' ? 'Windows (PowerShell)' : os === 'macos' ? 'macOS (Bash)' : 'Linux (cURL/Systemd)'}
                            </button>
                          ))}
                        </div>

                        <div className="rounded-lg border border-slate-200 dark:border-[#262238] bg-[#09080F] p-4">
                          <div className="flex items-center justify-between gap-2 mb-2">
                            <span className="text-[11px] text-slate-400 font-mono">
                              {osTab === 'windows' ? 'Run as Administrator (Windows Service)' : osTab === 'macos' ? 'Run via sudo (launchd daemon)' : 'Run via sudo (systemd privilege-split)'}
                            </span>
                            <button
                              type="button"
                              onClick={() => copyText(tokenInfo.commands[osTab], osTab)}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-medium text-[#34D399] hover:bg-[#8B5CF6]/10 cursor-pointer"
                            >
                              {copiedKey === osTab ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                              <span>{copiedKey === osTab ? 'Copied' : 'Copy Command'}</span>
                            </button>
                          </div>
                          <pre className="font-mono text-xs text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
                            {tokenInfo.commands[osTab]}
                          </pre>
                        </div>

                        {/* Zero-install /enroll PWA Portal & Chrome/Edge MV3 Extension */}
                        <div className="mt-4 rounded-lg border border-[#10B981]/30 bg-[#10B981]/5 p-4 space-y-2.5 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-slate-900 dark:text-[#F3F2F8]">
                              Zero-Install Browser Enrollment &amp; MV3 Extension
                            </span>
                            <button
                              type="button"
                              onClick={() =>
                                copyText(
                                  `${window.location.origin}/enroll?token=${encodeURIComponent(tokenInfo.token ?? '')}`,
                                  'enroll-url',
                                )
                              }
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#10B981]/40 text-[11px] font-medium text-[#10B981] dark:text-[#34D399] hover:bg-[#8B5CF6]/10 cursor-pointer"
                            >
                              {copiedKey === 'enroll-url' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                              <span>{copiedKey === 'enroll-url' ? 'Link Copied' : 'Copy /enroll Link'}</span>
                            </button>
                          </div>
                          <div className="font-mono text-[11px] text-[#10B981] dark:text-[#34D399] break-all">
                            {window.location.origin}/enroll?token={encodeURIComponent(tokenInfo.token ?? '')}
                          </div>
                          <p className="text-[11px] text-slate-500 dark:text-[#948FA8]">
                            Share this link with remote or Chromebook users to pair without installing a native binary, install the OctaGuard PWA, and download the Chrome/Edge Manifest V3 phishing blocker.
                          </p>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-lg border border-dashed border-slate-300 dark:border-[#262238] p-8 text-center">
                      <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
                        Issue a scoped 24-hour enrollment key
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto">
                        Tokens are stored as SHA-256 hashes on the control plane and automatically configure privilege separation on the endpoint agent.
                      </p>
                    </div>
                  )}
                </>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-12 gap-4 min-h-[340px]">
                  <div className="md:col-span-5 space-y-1 max-h-[380px] overflow-y-auto pr-1">
                    {agentFiles.map((file) => (
                      <button
                        key={file.path}
                        type="button"
                        onClick={() => setSelectedFile(file.path)}
                        className={`w-full text-left px-3 py-2 rounded-lg text-xs font-mono transition-colors truncate cursor-pointer ${
                          selectedFile === file.path
                            ? 'bg-[#10B981]/15 text-[#10B981] dark:text-[#34D399]'
                            : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                        }`}
                        title={file.path}
                      >
                        {file.path.replace('agents/octaguard-agent/', '')}
                      </button>
                    ))}
                  </div>
                  <div className="md:col-span-7 flex flex-col rounded-lg border border-slate-200 dark:border-[#262238] bg-[#09080F] overflow-hidden">
                    {activeFile ? (
                      <>
                        <div className="flex items-center justify-between px-3 py-2 border-b border-[#262238] text-[11px] font-mono text-slate-400">
                          <span className="truncate">{activeFile.path}</span>
                          <button
                            type="button"
                            onClick={() => downloadFile(activeFile)}
                            className="inline-flex items-center gap-1 text-[#34D399] hover:underline shrink-0 ml-2 cursor-pointer"
                          >
                            <Download className="w-3 h-3" />
                            <span>Download</span>
                          </button>
                        </div>
                        <pre className="flex-1 p-3 text-[11px] leading-relaxed font-mono text-slate-200 overflow-auto max-h-[340px]">
                          {activeFile.content}
                        </pre>
                      </>
                    ) : (
                      <div className="flex-1 flex items-center justify-center text-xs text-slate-400">
                        Loading Go agent files...
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
