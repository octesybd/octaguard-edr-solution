import React, { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  BookOpen,
  Download,
  FileSpreadsheet,
  Info,
  Keyboard,
  Lock,
  Play,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { OctaGuardIcon } from "./OctaGuardLogo";

interface AboutModalProps {
  open: boolean;
  onClose: () => void;
  endpointCount: number;
  criticalSocCount: number;
}

export const APP_VERSION =
  typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "2.0.0";

export function AboutModal({
  open,
  onClose,
  endpointCount,
  criticalSocCount,
}: AboutModalProps) {
  const [dlBusy, setDlBusy] = useState<"pdf" | "mp4" | null>(null);
  const [dlMsg, setDlMsg] = useState<string | null>(null);

  const handleDownload = async (
    kind: "pdf" | "mp4",
    url: string,
    filename: string,
  ) => {
    setDlBusy(kind);
    setDlMsg(null);
    try {
      const res = await fetch(url, {
        cache: "no-store",
        credentials: "same-origin",
      });
      if (!res.ok) throw new Error(`File unavailable (HTTP ${res.status})`);
      const ct = (res.headers.get("content-type") ?? "").toLowerCase();
      if (ct.includes("text/html")) {
        throw new Error(
          "Stale cache intercepted download. Press Ctrl+Shift+R and retry.",
        );
      }
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
      setDlMsg(
        `Downloaded ${filename} (${(blob.size / (1024 * 1024)).toFixed(1)} MB)`,
      );
    } catch (err) {
      setDlMsg(err instanceof Error ? err.message : "Download failed.");
    } finally {
      setDlBusy(null);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-sm p-4"
          onClick={onClose}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 10 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 8 }}
            transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-lg rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] shadow-2xl overflow-hidden"
          >
            {/* Header */}
            <div className="px-6 py-5 border-b border-slate-200 dark:border-[#232B35] flex items-center justify-between gap-4 bg-slate-50/70 dark:bg-[#0B0E11]/60">
              <div className="flex items-center gap-3.5">
                <OctaGuardIcon size={44} animated />
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="font-display text-lg font-extrabold tracking-tight text-slate-900 dark:text-[#F3F4F6]">
                      Octa<span className="text-[#10B981]">Guard</span>
                    </h2>
                    <span className="font-mono text-[10.5px] font-bold px-2 py-0.5 rounded-full bg-[#10B981]/15 border border-[#10B981]/35 text-[#10B981] dark:text-[#34D399] tabular-nums">
                      v{APP_VERSION}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-slate-500 dark:text-[#9CA3AF]">
                    Powered by Octesy · Multi-Tenant XDR &amp; Device Control
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close about dialog"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-[#F3F4F6] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Body */}
            <div className="p-6 space-y-5 text-xs">
              <p className="text-slate-600 dark:text-[#9CA3AF] leading-relaxed">
                OctaGuard unifies endpoint detection, network topology scanning,
                Zero-Trust USB hold/allowlisting, DNS/web phishing defense,
                signed remote containment, and compliance reporting inside a
                zero-sidebar command console.
              </p>

              {/* Live Platform Snapshot */}
              <div className="grid grid-cols-3 gap-2.5">
                <div className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3">
                  <div className="font-mono text-[10px] uppercase text-slate-400">
                    Version
                  </div>
                  <div className="font-mono text-sm font-bold text-[#10B981] dark:text-[#34D399] mt-0.5 tabular-nums">
                    {APP_VERSION}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3">
                  <div className="font-mono text-[10px] uppercase text-slate-400">
                    Endpoints
                  </div>
                  <div className="font-mono text-sm font-bold text-slate-900 dark:text-[#F3F4F6] mt-0.5 tabular-nums">
                    {endpointCount}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3">
                  <div className="font-mono text-[10px] uppercase text-slate-400">
                    Critical SOC
                  </div>
                  <div
                    className={`font-mono text-sm font-bold mt-0.5 tabular-nums ${
                      criticalSocCount > 0 ? "text-[#F97316]" : "text-[#10B981]"
                    }`}
                  >
                    {criticalSocCount}
                  </div>
                </div>
              </div>

              {/* Architecture Pillars */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {[
                  {
                    icon: ShieldCheck,
                    label: "15 Security Modules",
                    sub: "Observe · Protect · Respond · Govern",
                  },
                  {
                    icon: Lock,
                    label: "SHA-256 Audit Chain",
                    sub: "Append-only tamper-evident ledger",
                  },
                  {
                    icon: Terminal,
                    label: "Privilege-Split Go Agent",
                    sub: "HMAC-SHA256 + nonce command signing",
                  },
                  {
                    icon: FileSpreadsheet,
                    label: "Multi-Format Reports",
                    sub: "7 report types · XLSX, PDF & PPTX",
                  },
                ].map((item) => {
                  const Icon = item.icon;
                  return (
                    <div
                      key={item.label}
                      className="flex items-start gap-2.5 rounded-xl border border-slate-200 dark:border-[#232B35] p-3"
                    >
                      <Icon className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
                      <div>
                        <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                          {item.label}
                        </div>
                        <div className="text-[10.5px] text-slate-500 dark:text-[#9CA3AF] mt-0.5">
                          {item.sub}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Keyboard Shortcuts */}
              <div className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50/70 dark:bg-[#0B0E11]/70 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-[#F3F4F6]">
                  <Keyboard className="w-3.5 h-3.5 text-[#34D399]" />
                  Shortcuts
                </span>
                <span className="font-mono text-[10.5px]">
                  Ctrl/⌘+S Search · Ctrl/⌘+G Apps · Esc Close
                </span>
              </div>

              {/* Official v3.0.0 Guidebook, PDF & Video Downloads */}
              <div className="space-y-1.5">
                <div className="grid grid-cols-3 gap-2">
                  <a
                    href="/guidebook"
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-2 text-[11px] font-semibold text-slate-800 dark:text-[#F3F4F6] hover:border-[#10B981] hover:text-[#10B981] transition-colors whitespace-nowrap"
                  >
                    <BookOpen className="w-3.5 h-3.5 text-[#10B981]" />
                    <span>Guidebook</span>
                  </a>
                  <button
                    type="button"
                    disabled={dlBusy !== null}
                    onClick={() =>
                      void handleDownload(
                        "pdf",
                        "/octaguard-v3-guidebook.pdf?download=1",
                        "OctaGuard-v3.0.0-Guidebook.pdf",
                      )
                    }
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-2 text-[11px] font-semibold text-slate-800 dark:text-[#F3F4F6] hover:border-[#10B981] hover:text-[#10B981] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
                  >
                    <Download className="w-3.5 h-3.5 text-[#06B6D4]" />
                    <span>{dlBusy === "pdf" ? "Saving..." : "PDF Guide"}</span>
                  </button>
                  <button
                    type="button"
                    disabled={dlBusy !== null}
                    onClick={() =>
                      void handleDownload(
                        "mp4",
                        "/octaguard-v3-walkthrough.mp4?download=1",
                        "OctaGuard-v3.0.0-Walkthrough.mp4",
                      )
                    }
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-2 text-[11px] font-semibold text-slate-800 dark:text-[#F3F4F6] hover:border-[#10B981] hover:text-[#10B981] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
                  >
                    <Play className="w-3.5 h-3.5 text-[#F59E0B]" />
                    <span>{dlBusy === "mp4" ? "Saving..." : "Video MP4"}</span>
                  </button>
                </div>
                {dlMsg && (
                  <p className="text-[10.5px] font-mono text-[#10B981] dark:text-[#34D399]">
                    {dlMsg}
                  </p>
                )}
              </div>

              {/* Version Source Note */}
              <div className="flex items-start gap-2 text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                <Info className="w-3.5 h-3.5 text-[#F59E0B] shrink-0 mt-0.5" />
                <span>
                  Version is loaded automatically from{" "}
                  <code className="font-mono text-[#34D399]">package.json</code>{" "}
                  (<code className="font-mono">&quot;version&quot;</code>).
                  Update it there and rebuild to bump the console version
                  everywhere.
                </span>
              </div>
            </div>

            {/* Footer */}
            <div className="px-6 py-3.5 border-t border-slate-200 dark:border-[#232B35] flex items-center justify-between text-[11px] text-slate-500 dark:text-[#9CA3AF]">
              <span>© {new Date().getFullYear()} Octesy</span>
              <button
                type="button"
                onClick={onClose}
                className="px-3.5 py-1.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer"
              >
                Done
              </button>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
