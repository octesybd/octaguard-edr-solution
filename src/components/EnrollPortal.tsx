import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  Check,
  CheckCircle2,
  Chrome,
  Copy,
  Download,
  Globe,
  Laptop,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { OctaGuardLogo } from './OctaGuardLogo';
import { PWAInstallButton } from './PWAInstallButton';

interface ExtensionFile {
  name: string;
  size: number;
  url: string;
}

interface EnrolledEndpoint {
  id: string;
  hostname: string;
  ip: string;
  os: string;
  osVersion: string;
  orgId: string;
}

function detectPlatform(): { os: 'windows' | 'darwin' | 'linux'; osVersion: string } {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  if (/Windows/i.test(ua)) return { os: 'windows', osVersion: 'Windows (Browser-Managed)' };
  if (/Mac OS X|Macintosh/i.test(ua)) return { os: 'darwin', osVersion: 'macOS (Browser-Managed)' };
  if (/Android/i.test(ua)) return { os: 'linux', osVersion: 'Android (Browser-Managed)' };
  if (/iPhone|iPad|iPod/i.test(ua)) return { os: 'darwin', osVersion: 'iOS (Browser-Managed)' };
  return { os: 'linux', osVersion: 'Linux (Browser-Managed)' };
}

export function EnrollPortal() {
  const initialToken = useMemo(() => {
    try {
      return new URLSearchParams(window.location.search).get('token') ?? '';
    } catch {
      return '';
    }
  }, []);

  const detected = useMemo(() => detectPlatform(), []);
  const [token, setToken] = useState(initialToken);
  const [hostname, setHostname] = useState(() => `WEB-${detected.os.toUpperCase()}-${Math.floor(100 + Math.random() * 899)}`);
  const [loggedInUser, setLoggedInUser] = useState('');
  const [department, setDepartment] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [enrolled, setEnrolled] = useState<EnrolledEndpoint | null>(null);
  const [extFiles, setExtFiles] = useState<ExtensionFile[]>([]);
  const [copiedHeartbeat, setCopiedHeartbeat] = useState(false);

  useEffect(() => {
    fetch('/api/extension/files')
      .then((r) => (r.ok ? r.json() : null))
      .then((data: { files?: ExtensionFile[] } | null) => {
        if (data?.files) setExtFiles(data.files);
      })
      .catch(() => {});
  }, []);

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const resp = await fetch('/api/enrollment/browser-enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: token.trim(),
          hostname: hostname.trim(),
          os: detected.os,
          osVersion: detected.osVersion,
          loggedInUser: loggedInUser.trim() || undefined,
          department: department.trim() || undefined,
        }),
      });
      const body = (await resp.json().catch(() => ({}))) as { error?: string; endpoint?: EnrolledEndpoint };
      if (!resp.ok || !body.endpoint) {
        throw new Error(body.error ?? 'Enrollment failed. Check your pairing token.');
      }
      setEnrolled(body.endpoint);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to enroll device.');
    } finally {
      setBusy(false);
    }
  };

  const heartbeatSample = enrolled
    ? `curl -X POST ${window.location.origin}/api/endpoints/heartbeat -H "Content-Type: application/json" -d '{"endpointId":"${enrolled.id}","cpu":18,"ram":44,"disk":52}'`
    : '';

  const copyHeartbeat = () => {
    if (!heartbeatSample) return;
    void navigator.clipboard.writeText(heartbeatSample);
    setCopiedHeartbeat(true);
    window.setTimeout(() => setCopiedHeartbeat(false), 1800);
  };

  return (
    <div className="min-h-screen w-full bg-[#0B0E11] text-[#F3F4F6] flex flex-col">
      <header className="px-6 py-4 border-b border-[#232B35] bg-[#14191F]/80 backdrop-blur-xl flex flex-wrap items-center justify-between gap-3">
        <OctaGuardLogo subtitle="ZERO-INSTALL DEVICE ENROLLMENT PORTAL" />
        <div className="flex items-center gap-2.5">
          <PWAInstallButton compact />
          <a
            href="/"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#232B35] text-xs font-medium text-[#9CA3AF] hover:text-[#F3F4F6] hover:border-[#10B981] transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Console</span>
          </a>
        </div>
      </header>

      <main className="flex-1 w-full max-w-5xl mx-auto px-5 py-10 space-y-8">
        <div className="space-y-2">
          <div className="font-mono text-[11px] uppercase tracking-[0.2em] text-[#10B981]">
            Browser-Managed Endpoint Onboarding · PWA
          </div>
          <h1 className="font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-[#F3F4F6]">
            Enroll your device in under 30 seconds.
          </h1>
          <p className="text-sm text-[#9CA3AF] max-w-2xl leading-relaxed">
            Pair laptops, Chromebooks, kiosks, or remote workstations without installing a native daemon.
            Enter a one-time token issued by your OctaGuard administrator, install the PWA shortcut, and optionally add the Chrome/Edge phishing shield extension.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Enrollment Form */}
          <section className="lg:col-span-7 rounded-2xl border border-[#232B35] bg-[#14191F] p-6 space-y-5">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-[#232B35]">
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-[#10B981]" />
                <h2 className="font-display text-base font-bold">Zero-Install Enrollment</h2>
              </div>
              <span className="font-mono text-[11px] text-[#34D399] inline-flex items-center gap-1">
                <Laptop className="w-3.5 h-3.5" />
                {detected.osVersion}
              </span>
            </div>

            {enrolled ? (
              <div className="space-y-4">
                <div className="rounded-xl border border-[#10B981]/45 bg-[#10B981]/10 p-4 space-y-1.5">
                  <div className="flex items-center gap-2 text-[#34D399] font-semibold text-sm">
                    <CheckCircle2 className="w-4.5 h-4.5" />
                    <span>Endpoint Paired Successfully</span>
                  </div>
                  <p className="text-xs text-[#F3F4F6]/90">
                    <strong className="font-mono">{enrolled.hostname}</strong> is now registered in OctaGuard with ID{' '}
                    <code className="font-mono text-[#34D399]">{enrolled.id}</code>.
                  </p>
                </div>

                <div className="rounded-xl border border-[#232B35] bg-[#0B0E11] p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono text-[#9CA3AF]">Optional Heartbeat Telemetry Test</span>
                    <button
                      type="button"
                      onClick={copyHeartbeat}
                      className="inline-flex items-center gap-1 text-[#34D399] hover:underline cursor-pointer"
                    >
                      {copiedHeartbeat ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedHeartbeat ? 'Copied' : 'Copy cURL'}</span>
                    </button>
                  </div>
                  <pre className="font-mono text-[11px] text-[#F3F4F6]/85 whitespace-pre-wrap break-all leading-relaxed">
                    {heartbeatSample}
                  </pre>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <PWAInstallButton />
                  <button
                    type="button"
                    onClick={() => setEnrolled(null)}
                    className="px-4 py-2 rounded-lg border border-[#232B35] text-xs font-medium text-[#9CA3AF] hover:text-[#F3F4F6] cursor-pointer"
                  >
                    Enroll Another Device
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleEnroll} className="space-y-4 text-xs">
                {error && (
                  <div className="rounded-lg border border-[#F97316]/50 bg-[#F97316]/10 px-3.5 py-2.5 text-[#F97316]">
                    {error}
                  </div>
                )}

                <div>
                  <label htmlFor="enroll-token" className="block font-medium text-[#F3F4F6] mb-1.5">
                    One-Time Enrollment Token
                  </label>
                  <input
                    id="enroll-token"
                    type="text"
                    required
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    placeholder="octg_..."
                    className="w-full rounded-lg border border-[#232B35] bg-[#0B0E11] px-3.5 py-2.5 font-mono text-sm text-[#34D399] placeholder:text-[#9CA3AF]/50 focus:outline-none focus:ring-2 focus:ring-[#10B981]/35"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="enroll-host" className="block font-medium text-[#F3F4F6] mb-1.5">
                      Device Hostname
                    </label>
                    <input
                      id="enroll-host"
                      type="text"
                      required
                      maxLength={64}
                      value={hostname}
                      onChange={(e) => setHostname(e.target.value)}
                      className="w-full rounded-lg border border-[#232B35] bg-[#0B0E11] px-3.5 py-2.5 font-mono text-sm text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/35"
                    />
                  </div>
                  <div>
                    <label htmlFor="enroll-user" className="block font-medium text-[#F3F4F6] mb-1.5">
                      Assigned User / Email
                    </label>
                    <input
                      id="enroll-user"
                      type="text"
                      maxLength={80}
                      value={loggedInUser}
                      onChange={(e) => setLoggedInUser(e.target.value)}
                      placeholder="user@company.com"
                      className="w-full rounded-lg border border-[#232B35] bg-[#0B0E11] px-3.5 py-2.5 text-sm text-[#F3F4F6] placeholder:text-[#9CA3AF]/50 focus:outline-none focus:ring-2 focus:ring-[#10B981]/35"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="enroll-dept" className="block font-medium text-[#F3F4F6] mb-1.5">
                    Department / Location (optional)
                  </label>
                  <input
                    id="enroll-dept"
                    type="text"
                    maxLength={60}
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    placeholder="Finance · Remote · Floor 4"
                    className="w-full rounded-lg border border-[#232B35] bg-[#0B0E11] px-3.5 py-2.5 text-sm text-[#F3F4F6] placeholder:text-[#9CA3AF]/50 focus:outline-none focus:ring-2 focus:ring-[#10B981]/35"
                  />
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] py-2.5 text-sm font-semibold text-[#0B0E11] transition-colors disabled:opacity-60 cursor-pointer"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>{busy ? 'Pairing Device...' : 'Pair Browser-Managed Endpoint'}</span>
                </button>
              </form>
            )}
          </section>

          {/* PWA + Chrome/Edge MV3 Extension */}
          <aside className="lg:col-span-5 space-y-5">
            <div className="rounded-2xl border border-[#232B35] bg-[#14191F] p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Smartphone className="w-4 h-4 text-[#34D399]" />
                <h2 className="font-display text-sm font-bold">Install Companion PWA</h2>
              </div>
              <p className="text-xs text-[#9CA3AF] leading-relaxed">
                Add OctaGuard to your desktop dock or mobile home screen for standalone offline-ready access.
              </p>
              <PWAInstallButton />
            </div>

            <div className="rounded-2xl border border-[#232B35] bg-[#14191F] p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Chrome className="w-4 h-4 text-[#F59E0B]" />
                <h2 className="font-display text-sm font-bold">Chrome / Edge Web Shield (MV3)</h2>
              </div>
              <p className="text-xs text-[#9CA3AF] leading-relaxed">
                Manifest V3 browser extension for real-time phishing, crypto-miner, and malicious domain blocking using declarativeNetRequest rules.
              </p>
              <ol className="text-[11px] text-[#9CA3AF] list-decimal pl-4 space-y-1">
                <li>Download the extension files below into a single folder (or copy <code className="font-mono text-[#F3F4F6]">public/extension/</code>).</li>
                <li>Open <code className="font-mono text-[#34D399]">chrome://extensions</code> or <code className="font-mono text-[#34D399]">edge://extensions</code>.</li>
                <li>Enable <strong className="text-[#F3F4F6]">Developer mode</strong> and click <strong className="text-[#F3F4F6]">Load unpacked</strong>.</li>
              </ol>

              <div className="rounded-xl border border-[#232B35] bg-[#0B0E11] divide-y divide-[#232B35] max-h-56 overflow-y-auto">
                {extFiles.length > 0 ? (
                  extFiles.map((f) => (
                    <a
                      key={f.name}
                      href={f.url}
                      download={f.name}
                      className="flex items-center justify-between px-3 py-2 text-[11px] hover:bg-[#14191F] transition-colors"
                    >
                      <span className="font-mono text-[#F3F4F6]">{f.name}</span>
                      <span className="inline-flex items-center gap-1 text-[#34D399] font-mono tabular-nums">
                        {f.size}B <Download className="w-3 h-3" />
                      </span>
                    </a>
                  ))
                ) : (
                  <div className="px-3 py-4 text-center text-[11px] text-[#9CA3AF]">
                    Loading MV3 extension bundle...
                  </div>
                )}
              </div>
            </div>
          </aside>
        </div>
      </main>
    </div>
  );
}
