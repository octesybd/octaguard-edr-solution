import React, { useState } from "react";
import { motion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  KeyRound,
  Lock,
  Moon,
  ShieldCheck,
  Sun,
  Usb,
} from "lucide-react";
import type { AuthUser } from "../types";
import { apiFetch, setSessionToken } from "../lib/api";
import { signInWithGooglePopup } from "../lib/firebase";
import { CyberCanvasBg } from "./CyberCanvasBg";
import { OctaGuardIcon, OctaGuardLogo } from "./OctaGuardLogo";

interface LoginScreenProps {
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onAuthenticated: (user: AuthUser) => void;
}

const DEMO_ACCOUNTS = [
  {
    label: "Super Admin",
    roleTag: "SOC Lead",
    org: "All Organizations",
    email: "admin@octesy.com",
    pass: "OctaGuard@2026",
  },
  {
    label: "IT Manager",
    roleTag: "Tenant",
    org: "Dhaka FinTech Ltd.",
    email: "it@dhakafintech.com",
    pass: "ClientPass@123",
  },
  {
    label: "Home / Pro",
    roleTag: "Personal",
    org: "Home Network",
    email: "home@octaguard.io",
    pass: "HomeSafe@123",
  },
];

export function LoginScreen({
  theme,
  onToggleTheme,
  onAuthenticated,
}: LoginScreenProps) {
  const [email, setEmail] = useState("admin@octesy.com");
  const [password, setPassword] = useState("OctaGuard@2026");
  const [enable2FA, setEnable2FA] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [googleLoading, setGoogleLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const result = await apiFetch<{ token: string; user: AuthUser }>(
        "/api/auth/login",
        {
          method: "POST",
          body: JSON.stringify({
            email,
            password,
            totpCode:
              enable2FA && totpCode.trim() ? totpCode.trim() : undefined,
          }),
        },
      );
      setSessionToken(result.token);
      onAuthenticated(result.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to sign in.");
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError(null);
    setGoogleLoading(true);
    try {
      const cred = await signInWithGooglePopup();
      const idToken = await cred.user.getIdToken();
      const result = await apiFetch<{ token: string; user: AuthUser }>(
        "/api/auth/google-session",
        {
          method: "POST",
          body: JSON.stringify({ idToken }),
        },
      );
      setSessionToken(result.token);
      onAuthenticated(result.user);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Google sign-in failed.";
      if (!msg.includes("popup-closed-by-user")) {
        setError(msg);
      }
    } finally {
      setGoogleLoading(false);
    }
  };

  const applyDemo = (acct: (typeof DEMO_ACCOUNTS)[number]) => {
    setEmail(acct.email);
    setPassword(acct.pass);
    setError(null);
  };

  return (
    <div className="min-h-screen w-full bg-[#F4F6F8] text-slate-900 dark:bg-[#0B0E11] dark:text-[#F3F4F6] flex flex-col relative overflow-hidden">
      {/* Unique living cybersecurity constellation & radar sweep canvas (zero square grid boxes) */}
      <CyberCanvasBg
        theme={theme}
        className="fixed inset-0 w-full h-full z-0"
      />

      {/* Clean single-row top bar */}
      <header className="relative z-10 flex items-center justify-between gap-6 px-6 lg:px-10 py-4 border-b border-slate-200/70 dark:border-[#232B35]/80 bg-white/65 dark:bg-[#0B0E11]/70 backdrop-blur-xl">
        <OctaGuardLogo subtitle="BY OCTESY SECURITY" />
        <button
          type="button"
          onClick={onToggleTheme}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-[#232B35] bg-white/80 dark:bg-[#14191F]/80 text-slate-700 dark:text-[#F3F4F6] hover:border-[#10B981] transition-colors whitespace-nowrap shrink-0 cursor-pointer backdrop-blur"
          aria-label="Toggle color mode"
        >
          {theme === "dark" ? (
            <Sun className="w-3.5 h-3.5 text-[#34D399]" />
          ) : (
            <Moon className="w-3.5 h-3.5 text-[#10B981]" />
          )}
          <span>{theme === "dark" ? "Light Mode" : "Dark Mode"}</span>
        </button>
      </header>

      {/* Main split architectural login */}
      <main className="relative z-10 flex-1 flex items-center justify-center px-5 py-10 lg:py-12">
        <div className="w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-14 items-center">
          {/* Left Octesy Brand Showcase */}
          <motion.section
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
            className="lg:col-span-7 space-y-8"
          >
            <div className="space-y-5">
              <div className="inline-flex items-center gap-3.5">
                <OctaGuardIcon size={58} />
                <div>
                  <div className="font-mono text-[15px] font-semibold tracking-[0.2em] text-[#10B981]">
                    <h1>
                      <b>OCTESY UNIFIED XDR &amp; DEVICE CONTROL</b>
                    </h1>
                  </div>
                  <div className="text-xs text-slate-600 dark:text-[#9CA3AF] mt-0.5">
                    <b>
                      Enterprise Endpoint Security · Windows · macOS · Linux
                    </b>
                  </div>
                  <div className="text-xs text-slate-600 dark:text-[#9CA3AF] mt-0.5">
                    <b>Browser Based Solution Upcoming AS Well</b>
                  </div>
                </div>
              </div>

              <h1 className="font-display text-4xl sm:text-[48px] font-extrabold tracking-[-0.03em] leading-[1.07] text-slate-900 dark:text-[#F3F4F6] text-balance">
                Defend every endpoint before threats move laterally.
              </h1>

              <p className="text-[15px] leading-relaxed text-slate-600 dark:text-[#9CA3AF] max-w-xl">
                Command console for MITRE ATT&amp;CK hunting, CVE triage, File
                Integrity Monitoring, Zero-Trust USB enforcement, live admin
                warnings, multi-format reports, and audited containment.
              </p>
            </div>

            {/* Clean capability highlights */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-5 pt-6 border-t border-slate-200/80 dark:border-[#232B35]/80">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-[#10B981]">
                  <Usb className="w-4 h-4" />
                  <span className="font-mono text-sm font-semibold tabular-nums">
                    &lt; 1s Hold
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-[#9CA3AF] leading-relaxed">
                  Zero-Trust USB quarantine with signed approve, read-only, or
                  eject controls.
                </p>
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-[#34D399]">
                  <Activity className="w-4 h-4" />
                  <span className="font-mono text-sm font-semibold tabular-nums">
                    14 Modules
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-[#9CA3AF] leading-relaxed">
                  FIM, IOC intel, live user alerts, Excel/PDF/PPTX reports &amp;
                  network map.
                </p>
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-[#F59E0B]">
                  <ShieldCheck className="w-4 h-4" />
                  <span className="font-mono text-sm font-semibold tabular-nums">
                    SHA-256
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-[#9CA3AF] leading-relaxed">
                  Append-only hash-chained audit ledger with mathematical proof
                  of integrity.
                </p>
              </div>
            </div>

            {/* Mini preview metrics bar */}
            <div className="hidden sm:grid grid-cols-3 gap-4 rounded-2xl border border-slate-200/80 dark:border-[#232B35]/85 bg-white/70 dark:bg-[#14191F]/70 backdrop-blur-xl px-6 py-4 shadow-lg shadow-black/5 dark:shadow-black/30">
              <div>
                <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                  Telemetry Engine
                </div>
                <div className="font-mono text-lg font-bold text-slate-900 dark:text-[#F3F4F6] mt-0.5 tabular-nums">
                  9.7M+{" "}
                  <span className="text-[11px] font-medium text-[#10B981]">
                    events
                  </span>
                </div>
              </div>
              <div className="border-x border-slate-200/80 dark:border-[#232B35] px-4">
                <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                  Agent Architecture
                </div>
                <div className="font-mono text-lg font-bold text-slate-900 dark:text-[#F3F4F6] mt-0.5">
                  Split-Priv{" "}
                  <span className="text-[11px] font-medium text-[#34D399]">
                    Go
                  </span>
                </div>
              </div>
              <div className="pl-2">
                <div className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                  Command Signing
                </div>
                <div className="font-mono text-lg font-bold text-slate-900 dark:text-[#F3F4F6] mt-0.5">
                  HMAC-256
                </div>
              </div>
            </div>
          </motion.section>

          {/* Right glassmorphic sign-in console card */}
          <motion.section
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{
              duration: 0.45,
              delay: 0.08,
              ease: [0.16, 1, 0.3, 1],
            }}
            className="lg:col-span-5 rounded-2xl border border-slate-200/90 dark:border-[#232B35] bg-white/88 dark:bg-[#14191F]/88 backdrop-blur-2xl p-7 sm:p-8 shadow-2xl shadow-black/10 dark:shadow-black/55"
          >
            <div className="mb-6">
              <h2 className="font-display text-2xl font-bold text-slate-900 dark:text-[#F3F4F6] tracking-tight">
                Operator Sign In
              </h2>
              <p className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-1">
                Authenticate to enter the OctaGuard SOC Command Console.
              </p>
            </div>

            {error && (
              <div className="mb-4 rounded-lg border border-[#F97316]/40 bg-[#F97316]/10 px-3.5 py-2.5 text-xs text-[#F97316]">
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="og-email"
                  className="block text-xs font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5"
                >
                  Work Email
                </label>
                <input
                  id="og-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@octesy.com"
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50/90 dark:bg-[#0B0E11]/90 px-3.5 py-2.5 font-mono text-[13px] text-slate-900 dark:text-[#F3F4F6] placeholder:text-slate-400 dark:placeholder:text-[#9CA3AF]/60 focus:outline-none focus:ring-2 focus:ring-[#10B981]/35 focus:border-[#10B981]"
                />
              </div>

              <div>
                <label
                  htmlFor="og-password"
                  className="block text-xs font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5"
                >
                  Password
                </label>
                <div className="relative">
                  <input
                    id="og-password"
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter password"
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50/90 dark:bg-[#0B0E11]/90 px-3.5 py-2.5 pr-10 text-sm text-slate-900 dark:text-[#F3F4F6] placeholder:text-slate-400 dark:placeholder:text-[#9CA3AF]/60 focus:outline-none focus:ring-2 focus:ring-[#10B981]/35 focus:border-[#10B981]"
                  />
                  <Lock className="w-4 h-4 text-slate-400 dark:text-[#9CA3AF] absolute right-3 top-3" />
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-[#9CA3AF] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={enable2FA}
                  onChange={(e) => setEnable2FA(e.target.checked)}
                  className="rounded border-slate-300 dark:border-[#232B35] accent-[#10B981]"
                />
                <span>Require 6-digit 2FA verification code</span>
              </label>

              {enable2FA && (
                <div>
                  <label
                    htmlFor="og-totp"
                    className="block text-xs font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5"
                  >
                    Authenticator Code
                  </label>
                  <div className="relative">
                    <input
                      id="og-totp"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={totpCode}
                      onChange={(e) =>
                        setTotpCode(
                          e.target.value.replace(/\D/g, "").slice(0, 6),
                        )
                      }
                      placeholder="000000"
                      className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50/90 dark:bg-[#0B0E11]/90 px-3.5 py-2.5 font-mono tracking-widest text-sm text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/35 focus:border-[#10B981] tabular-nums"
                    />
                    <KeyRound className="w-4 h-4 text-slate-400 dark:text-[#9CA3AF] absolute right-3 top-3" />
                  </div>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] px-4 py-2.5 text-sm font-semibold text-[#0B0E11] transition-colors disabled:opacity-60 cursor-pointer shadow-lg shadow-[#10B981]/20"
              >
                <span>
                  {loading ? "Authenticating..." : "Enter Command Console"}
                </span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>

            <div className="relative my-5">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-slate-200 dark:border-[#232B35]" />
              </div>
              <div className="relative flex justify-center text-[11px]">
                <span className="bg-white dark:bg-[#14191F] px-2.5 text-slate-400 dark:text-[#9CA3AF] rounded-full">
                  or
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={handleGoogleSignIn}
              disabled={googleLoading}
              className="w-full inline-flex items-center justify-center gap-2.5 rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50/90 dark:bg-[#0B0E11]/85 px-4 py-2.5 text-xs font-medium text-slate-800 dark:text-[#F3F4F6] hover:border-[#10B981] transition-colors cursor-pointer disabled:opacity-60"
            >
              <ShieldCheck className="w-4 h-4 text-[#10B981]" />
              <span>
                {googleLoading
                  ? "Connecting Google SSO..."
                  : "Continue with Google SSO"}
              </span>
            </button>

            {/* Quick 1-click Demo Personas */}
            <div className="mt-6 pt-5 border-t border-slate-200 dark:border-[#232B35]">
              <div className="text-[11px] font-medium text-slate-500 dark:text-[#9CA3AF] mb-2.5">
                Instant demo access (click to autofill)
              </div>
              <div className="grid grid-cols-3 gap-2">
                {DEMO_ACCOUNTS.map((acct) => {
                  const selected = email === acct.email;
                  return (
                    <button
                      key={acct.email}
                      type="button"
                      onClick={() => applyDemo(acct)}
                      className={`text-left px-2.5 py-2.5 rounded-lg border text-[11px] transition-colors cursor-pointer ${
                        selected
                          ? "border-[#10B981] bg-[#10B981]/12"
                          : "border-slate-200 dark:border-[#232B35] bg-slate-50/80 dark:bg-[#0B0E11]/70 hover:border-[#34D399]/60"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-semibold text-slate-900 dark:text-[#F3F4F6] truncate">
                          {acct.label}
                        </span>
                        {selected && (
                          <CheckCircle2 className="w-3 h-3 text-[#10B981] shrink-0" />
                        )}
                      </div>
                      <div className="text-[10px] text-slate-500 dark:text-[#9CA3AF] truncate mt-0.5">
                        {acct.org}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </motion.section>
        </div>
      </main>

      <footer className="relative z-10 px-6 lg:px-10 py-3.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-[#9CA3AF] border-t border-slate-200/70 dark:border-[#232B35]/80 bg-white/50 dark:bg-[#0B0E11]/60 backdrop-blur">
        <span>
          © {new Date().getFullYear()} OctaGuard Enterprise Security - Powered
          by Octesy
        </span>
        <span className="font-mono text-[11px]">
          Zero-Trust Endpoint Control Plane
        </span>
      </footer>
    </div>
  );
}
