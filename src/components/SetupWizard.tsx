import React, { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  Database,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import type { AuthUser, Organization } from '../types';
import { apiFetch, setSessionToken } from '../lib/api';
import { checkPasswordStrength, generateStrictPassword } from '../lib/rbac';
import { CyberCanvasBg } from './CyberCanvasBg';
import { OctaGuardLogo } from './OctaGuardLogo';

interface SetupWizardProps {
  theme: 'dark' | 'light';
  persistenceLabel: string;
  onCompleted: (user: AuthUser, org: Organization) => void;
}

export function SetupWizard({ theme, persistenceLabel, onCompleted }: SetupWizardProps) {
  const [step, setStep] = useState<1 | 2>(1);
  const [orgName, setOrgName] = useState('');
  const [segment, setSegment] = useState<'enterprise' | 'smb' | 'home'>('enterprise');
  const [subnet, setSubnet] = useState('192.168.1.0/24');
  const [whiteLabelName, setWhiteLabelName] = useState('');

  const [adminName, setAdminName] = useState('');
  const [adminUsername, setAdminUsername] = useState('admin');
  const [adminEmail, setAdminEmail] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const pwChecks = useMemo(() => checkPasswordStrength(adminPassword), [adminPassword]);

  const handleNext = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (orgName.trim().length < 2) {
      setError('Enter your company or organization name.');
      return;
    }
    if (!/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(subnet.trim())) {
      setError('Enter a valid IPv4 CIDR subnet (for example 192.168.1.0/24).');
      return;
    }
    setStep(2);
  };

  const handleGenerate = () => {
    setAdminPassword(generateStrictPassword(18));
    setShowPassword(true);
    setError(null);
  };

  const handleFinish = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!pwChecks.valid) {
      setError('Create a strict password meeting all security rules (or click Generate).');
      return;
    }
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; user: AuthUser; organization: Organization }>(
        '/api/setup/bootstrap',
        {
          method: 'POST',
          body: JSON.stringify({
            orgName: orgName.trim(),
            segment,
            subnet: subnet.trim(),
            whiteLabelName: whiteLabelName.trim() || undefined,
            adminName: adminName.trim(),
            adminUsername: adminUsername.trim().toLowerCase(),
            adminEmail: adminEmail.trim().toLowerCase(),
            adminPassword,
          }),
        },
      );
      setSessionToken(res.token);
      onCompleted(res.user, res.organization);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to finish initial setup.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen w-full bg-[#F5F4FA] text-slate-900 dark:bg-[#09080F] dark:text-[#F3F2F8] flex flex-col relative overflow-hidden">
      <CyberCanvasBg theme={theme} className="fixed inset-0 w-full h-full z-0" />

      <header className="relative z-10 flex items-center justify-between gap-4 px-6 lg:px-10 py-4 border-b border-slate-200/70 dark:border-[#262238]/80 bg-white/70 dark:bg-[#09080F]/75 backdrop-blur-xl">
        <OctaGuardLogo subtitle="CLEAN INSTANCE SETUP" />
        <div className="inline-flex items-center gap-2 text-xs font-mono text-slate-600 dark:text-[#948FA8]">
          <Database className="w-3.5 h-3.5 text-[#A78BFA]" />
          <span>{persistenceLabel}</span>
        </div>
      </header>

      <main className="relative z-10 flex-1 flex items-center justify-center p-4 sm:p-8">
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          className="w-full max-w-xl rounded-2xl border border-slate-200/90 dark:border-[#262238] bg-white/92 dark:bg-[#12101C]/90 backdrop-blur-xl shadow-2xl p-6 sm:p-8 space-y-6"
        >
          <div className="space-y-1.5">
            <div className="text-xs font-mono text-[#7C3AED] dark:text-[#A78BFA]">
              Zero-Data Deployment · Step {step} of 2
            </div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-[#F3F2F8]">
              {step === 1 ? 'Create Your First Organization' : 'Create Super Admin Account'}
            </h1>
            <p className="text-xs text-slate-500 dark:text-[#948FA8] leading-relaxed">
              This instance started completely clean with zero sample endpoints, alerts, or demo logins. Configure your primary tenant and administrator account to lock setup permanently.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className={`h-1.5 flex-1 rounded-full transition-colors ${step >= 1 ? 'bg-[#8B5CF6] shadow-[0_0_12px_rgba(139,92,246,0.45)]' : 'bg-slate-200 dark:bg-[#262238]'}`} />
            <div className={`h-1.5 flex-1 rounded-full transition-colors ${step >= 2 ? 'bg-[#8B5CF6] shadow-[0_0_12px_rgba(139,92,246,0.45)]' : 'bg-slate-200 dark:bg-[#262238]'}`} />
          </div>

          {step === 1 ? (
            <form onSubmit={handleNext} className="space-y-4 text-xs">
              <div>
                <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                  Company / Organization Name
                </label>
                <input
                  type="text"
                  required
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Industries Ltd."
                  className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8] focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/35"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                    Primary LAN Subnet (CIDR)
                  </label>
                  <input
                    type="text"
                    required
                    value={subnet}
                    onChange={(e) => setSubnet(e.target.value)}
                    placeholder="192.168.1.0/24"
                    className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm font-mono text-slate-900 dark:text-[#F3F2F8] focus:outline-none focus:ring-2 focus:ring-[#8B5CF6]/35"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                    Environment Segment
                  </label>
                  <select
                    value={segment}
                    onChange={(e) => setSegment(e.target.value as 'enterprise' | 'smb' | 'home')}
                    className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8]"
                  >
                    <option value="enterprise">Enterprise</option>
                    <option value="smb">SMB / Branch Office</option>
                    <option value="home">Home / Lab</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                  Console Label (Optional)
                </label>
                <input
                  type="text"
                  value={whiteLabelName}
                  onChange={(e) => setWhiteLabelName(e.target.value)}
                  placeholder="Acme Security Operations Center"
                  className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8]"
                />
              </div>

              {error && (
                <div className="rounded-xl border border-[#EF4444]/45 bg-[#FEF2F2] dark:bg-[#450A0A]/80 px-3.5 py-2.5 text-[#DC2626] dark:text-[#FCA5A5]">
                  {error}
                </div>
              )}

              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-[#8B5CF6] hover:bg-[#7C3AED] text-white font-semibold text-sm py-2.5 transition-colors cursor-pointer"
              >
                <Building2 className="w-4 h-4" />
                <span>Continue to Administrator Setup</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          ) : (
            <form onSubmit={(e) => void handleFinish(e)} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                    Full Name
                  </label>
                  <input
                    type="text"
                    required
                    value={adminName}
                    onChange={(e) => setAdminName(e.target.value)}
                    placeholder="IT Security Lead"
                    className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8]"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                    Username
                  </label>
                  <input
                    type="text"
                    required
                    value={adminUsername}
                    onChange={(e) => setAdminUsername(e.target.value)}
                    placeholder="admin"
                    className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm font-mono text-slate-900 dark:text-[#F3F2F8]"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 dark:text-[#F3F2F8] mb-1.5">
                  Administrator Email
                </label>
                <input
                  type="email"
                  required
                  value={adminEmail}
                  onChange={(e) => setAdminEmail(e.target.value)}
                  placeholder="admin@company.com"
                  className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F2F8]"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="font-semibold text-slate-700 dark:text-[#F3F2F8]">
                    Strict Master Password
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowPassword((s) => !s)}
                      className="text-[11px] text-slate-500 hover:text-[#8B5CF6] cursor-pointer"
                    >
                      {showPassword ? 'Hide' : 'Show'}
                    </button>
                    <button
                      type="button"
                      onClick={handleGenerate}
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#8B5CF6] hover:text-[#A78BFA] cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3" /> Generate
                    </button>
                  </div>
                </div>
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={adminPassword}
                  onChange={(e) => setAdminPassword(e.target.value)}
                  placeholder="Min 12 chars (A-Z, a-z, 0-9, symbol)"
                  className="w-full rounded-xl border border-slate-300 dark:border-[#262238] bg-slate-50 dark:bg-[#09080F] px-3.5 py-2.5 text-sm font-mono text-slate-900 dark:text-[#F3F2F8]"
                />
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5 mt-2 text-[10.5px] font-mono">
                  {[
                    { key: 'len', label: '12+ chars', passed: pwChecks.minLength },
                    { key: 'upper', label: 'Uppercase A-Z', passed: pwChecks.hasUpper },
                    { key: 'lower', label: 'Lowercase a-z', passed: pwChecks.hasLower },
                    { key: 'digit', label: 'Number 0-9', passed: pwChecks.hasDigit },
                    { key: 'special', label: 'Symbol !@#$', passed: pwChecks.hasSpecial },
                  ].map((rule) => (
                    <div
                      key={rule.key}
                      className={`inline-flex items-center gap-1 ${rule.passed ? 'text-[#10B981]' : 'text-slate-400 dark:text-[#948FA8]'}`}
                    >
                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                      <span>{rule.label}</span>
                    </div>
                  ))}
                </div>
              </div>

              {error && (
                <div className="rounded-xl border border-[#EF4444]/45 bg-[#FEF2F2] dark:bg-[#450A0A]/80 px-3.5 py-2.5 text-[#DC2626] dark:text-[#FCA5A5]">
                  {error}
                </div>
              )}

              <div className="flex items-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="px-4 py-2.5 rounded-xl border border-slate-300 dark:border-[#262238] text-slate-700 dark:text-[#948FA8] font-medium cursor-pointer"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex-1 inline-flex items-center justify-center gap-2 rounded-xl bg-[#8B5CF6] hover:bg-[#7C3AED] text-white font-semibold text-sm py-2.5 disabled:opacity-60 cursor-pointer"
                >
                  {busy ? (
                    <KeyRound className="w-4 h-4 animate-spin" />
                  ) : (
                    <UserPlus className="w-4 h-4" />
                  )}
                  <span>{busy ? 'Initializing Workspace...' : 'Launch Clean Workspace'}</span>
                </button>
              </div>
            </form>
          )}

          <div className="flex items-center gap-2 pt-3 border-t border-slate-200 dark:border-[#262238] text-[11px] text-slate-500 dark:text-[#948FA8]">
            <ShieldCheck className="w-4 h-4 text-[#A78BFA] shrink-0" />
            <span>
              Setup locks automatically once saved. All future logins require administrator credentials or RBAC accounts.
            </span>
          </div>
        </motion.div>
      </main>
    </div>
  );
}
