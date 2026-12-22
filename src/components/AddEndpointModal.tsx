import React, { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { Globe, Laptop, Plus, Save, Server, Sparkles, X } from "lucide-react";
import type { Endpoint, Organization, OsPlatform } from "../types";
import { apiFetch } from "../lib/api";

interface AddEndpointModalProps {
  open: boolean;
  onClose: () => void;
  organizations: Organization[];
  activeOrgId: string;
  editingEndpoint?: Endpoint | null;
  onCreated: () => void;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}

const OS_DEFAULTS: Record<
  OsPlatform,
  { version: string; enc: "BitLocker" | "FileVault" | "LUKS" }
> = {
  windows: { version: "Windows 11 Pro 24H2", enc: "BitLocker" },
  darwin: { version: "macOS Sequoia 15.2", enc: "FileVault" },
  linux: { version: "Ubuntu 24.04.1 LTS", enc: "LUKS" },
};

function formatMacInput(raw: string): string {
  const clean = raw
    .replace(/[^0-9A-Fa-f]/g, "")
    .slice(0, 12)
    .toUpperCase();
  const groups = clean.match(/.{1,2}/g) ?? [];
  return groups.join(":");
}

function generateLocalMac(): string {
  const arr = new Uint8Array(5);
  crypto.getRandomValues(arr);
  return [
    "02",
    ...Array.from(arr, (b) => b.toString(16).padStart(2, "0").toUpperCase()),
  ].join(":");
}

export function AddEndpointModal({
  open,
  onClose,
  organizations,
  activeOrgId,
  editingEndpoint,
  onCreated,
  onToast,
}: AddEndpointModalProps) {
  const isEditing = Boolean(editingEndpoint);

  const [orgId, setOrgId] = useState(
    activeOrgId !== "all"
      ? activeOrgId
      : (organizations[0]?.id ?? "org-dhaka-fintech"),
  );
  const [hostname, setHostname] = useState("");
  const [ip, setIp] = useState("");
  const [mac, setMac] = useState("");
  const [os, setOs] = useState<OsPlatform>("windows");
  const [osVersion, setOsVersion] = useState(OS_DEFAULTS.windows.version);
  const [connectionMode, setConnectionMode] = useState<
    "static" | "agent" | "browser"
  >("static");
  const [loggedInUser, setLoggedInUser] = useState("");
  const [department, setDepartment] = useState("");
  const [diskEncrypted, setDiskEncrypted] = useState(true);
  const [firewallEnabled, setFirewallEnabled] = useState(true);
  const [antivirusStatus, setAntivirusStatus] = useState<
    "active" | "outdated" | "disabled"
  >("active");
  const [notes, setNotes] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  React.useEffect(() => {
    if (!open) return;
    setError(null);
    if (editingEndpoint) {
      setOrgId(editingEndpoint.orgId);
      setHostname(editingEndpoint.hostname);
      setIp(editingEndpoint.ip);
      setMac(editingEndpoint.mac);
      setOs(editingEndpoint.os);
      setOsVersion(editingEndpoint.osVersion);
      setConnectionMode(
        editingEndpoint.connectionMode ??
          (editingEndpoint.isStaticManual ? "static" : "agent"),
      );
      setLoggedInUser(editingEndpoint.loggedInUser);
      setDepartment(editingEndpoint.department ?? "");
      setDiskEncrypted(editingEndpoint.diskEncrypted);
      setFirewallEnabled(editingEndpoint.firewallEnabled);
      setAntivirusStatus(editingEndpoint.antivirusStatus);
      setNotes(editingEndpoint.notes ?? "");
    } else {
      setOrgId(
        activeOrgId !== "all"
          ? activeOrgId
          : (organizations[0]?.id ?? "org-dhaka-fintech"),
      );
      setHostname("");
      setIp("");
      setMac("");
      setOs("windows");
      setOsVersion(OS_DEFAULTS.windows.version);
      setConnectionMode("static");
      setLoggedInUser("");
      setDepartment("");
      setDiskEncrypted(true);
      setFirewallEnabled(true);
      setAntivirusStatus("active");
      setNotes("");
    }
  }, [open, editingEndpoint, activeOrgId, organizations]);

  const handleOsChange = (nextOs: OsPlatform) => {
    setOs(nextOs);
    if (!isEditing) {
      setOsVersion(OS_DEFAULTS[nextOs].version);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      const payload = {
        hostname: hostname.trim(),
        ip: ip.trim(),
        mac: mac.trim(),
        os,
        osVersion: osVersion.trim(),
        connectionMode,
        loggedInUser: loggedInUser.trim(),
        department: department.trim() || undefined,
        diskEncrypted,
        encryptionType: diskEncrypted ? OS_DEFAULTS[os].enc : "None",
        firewallEnabled,
        antivirusStatus,
        notes: notes.trim() || undefined,
      };

      if (editingEndpoint) {
        await apiFetch(`/api/endpoints/${editingEndpoint.id}`, {
          method: "PATCH",
          body: JSON.stringify({
            ...payload,
            mac: payload.mac || editingEndpoint.mac,
            department: department.trim(),
            notes: notes.trim(),
          }),
        });
        onToast(
          `Updated endpoint ${hostname.trim().toUpperCase()} (${ip.trim()})`,
          "success",
        );
      } else {
        await apiFetch("/api/endpoints", {
          method: "POST",
          body: JSON.stringify({ orgId, ...payload }),
        });
        onToast(
          `Registered ${connectionMode.toUpperCase()} endpoint ${hostname.trim().toUpperCase()} (${ip.trim()})`,
          "success",
        );
      }
      onCreated();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save endpoint.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-sm p-4">
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 6 }}
            transition={{ duration: 0.18 }}
            className="w-full max-w-xl rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] shadow-2xl overflow-hidden max-h-[90vh] flex flex-col"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-[#232B35] flex items-center justify-between shrink-0">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-[#10B981]/15 flex items-center justify-center text-[#10B981]">
                  <Laptop className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
                    {isEditing
                      ? `Edit Endpoint — ${editingEndpoint?.hostname}`
                      : "Register LAN / Static Endpoint"}
                  </h2>
                  <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                    {isEditing
                      ? "Update Static IP, Hostname, MAC ID, connection mode & security posture"
                      : "Add a device by LAN Static IP & Hostname (MAC optional) or Browser Probe mode"}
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

            <form
              onSubmit={handleSubmit}
              className="p-6 space-y-4 text-xs overflow-y-auto"
            >
              {error && (
                <div className="rounded-lg border border-[#F97316]/40 bg-[#F97316]/10 px-3.5 py-2.5 text-[#F97316]">
                  {error}
                </div>
              )}

              {/* Connection Mode Selector */}
              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5">
                  Enrollment / Connection Mode
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    {
                      id: "static" as const,
                      label: "LAN Static",
                      desc: "IP / Hostname",
                      icon: Server,
                    },
                    {
                      id: "agent" as const,
                      label: "Go Agent",
                      desc: "Privilege-Split",
                      icon: Laptop,
                    },
                    {
                      id: "browser" as const,
                      label: "Browser Probe",
                      desc: "Clientless Web",
                      icon: Globe,
                    },
                  ].map((m) => {
                    const Icon = m.icon;
                    const active = connectionMode === m.id;
                    return (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => setConnectionMode(m.id)}
                        className={`rounded-xl border px-3 py-2 text-left transition-colors cursor-pointer ${
                          active
                            ? "border-[#10B981] bg-[#10B981]/12 text-[#10B981]"
                            : "border-slate-200 dark:border-[#232B35] bg-slate-50/70 dark:bg-[#0B0E11] text-slate-600 dark:text-[#9CA3AF]"
                        }`}
                      >
                        <div className="flex items-center gap-1.5 font-semibold text-[11.5px]">
                          <Icon className="w-3.5 h-3.5 shrink-0" />
                          <span>{m.label}</span>
                        </div>
                        <div className="text-[10px] opacity-80 mt-0.5">
                          {m.desc}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Organization
                  </label>
                  <select
                    value={orgId}
                    disabled={isEditing}
                    onChange={(e) => setOrgId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6] disabled:opacity-65"
                  >
                    {organizations.map((o) => (
                      <option key={o.id} value={o.id}>
                        {o.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Hostname / FQDN *
                  </label>
                  <input
                    type="text"
                    required
                    value={hostname}
                    onChange={(e) =>
                      setHostname(e.target.value.replace(/\s+/g, "-"))
                    }
                    placeholder="FIN-WORKSTATION-09"
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-xs uppercase text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/30"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    LAN Static IPv4 Address *
                  </label>
                  <input
                    type="text"
                    required
                    value={ip}
                    onChange={(e) => setIp(e.target.value)}
                    placeholder="192.168.1.45"
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-xs text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/30 tabular-nums"
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="font-medium text-slate-700 dark:text-[#F3F4F6]">
                      MAC ID{" "}
                      <span className="text-slate-400 font-normal">
                        (optional)
                      </span>
                    </label>
                    <button
                      type="button"
                      onClick={() => setMac(generateLocalMac())}
                      className="inline-flex items-center gap-1 text-[10.5px] font-mono text-[#10B981] hover:text-[#34D399] cursor-pointer"
                    >
                      <Sparkles className="w-3 h-3" />
                      <span>Auto</span>
                    </button>
                  </div>
                  <input
                    type="text"
                    value={mac}
                    onChange={(e) => setMac(formatMacInput(e.target.value))}
                    placeholder="Leave blank to auto-assign"
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-xs text-slate-900 dark:text-[#F3F4F6] focus:outline-none focus:ring-2 focus:ring-[#10B981]/30 tabular-nums"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Operating System
                  </label>
                  <div className="grid grid-cols-3 gap-1.5">
                    {(["windows", "darwin", "linux"] as const).map((p) => (
                      <button
                        key={p}
                        type="button"
                        onClick={() => handleOsChange(p)}
                        className={`py-2 rounded-lg border font-medium cursor-pointer transition-colors ${
                          os === p
                            ? "border-[#10B981] bg-[#10B981]/12 text-[#10B981]"
                            : "border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF]"
                        }`}
                      >
                        {p === "windows"
                          ? "Windows"
                          : p === "darwin"
                            ? "macOS"
                            : "Linux"}
                      </button>
                    ))}
                  </div>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    OS Version *
                  </label>
                  <input
                    type="text"
                    required
                    value={osVersion}
                    onChange={(e) => setOsVersion(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Assigned User *
                  </label>
                  <input
                    type="text"
                    required
                    value={loggedInUser}
                    onChange={(e) => setLoggedInUser(e.target.value)}
                    placeholder="analyst@company.com"
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-xs text-slate-900 dark:text-[#F3F4F6]"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                    Department / VLAN
                  </label>
                  <input
                    type="text"
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    placeholder="Finance / VLAN 20"
                    className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                <label className="flex items-center gap-2 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={diskEncrypted}
                    onChange={(e) => setDiskEncrypted(e.target.checked)}
                    className="accent-[#10B981]"
                  />
                  <span className="text-slate-700 dark:text-[#F3F4F6]">
                    {OS_DEFAULTS[os].enc}
                  </span>
                </label>
                <label className="flex items-center gap-2 rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={firewallEnabled}
                    onChange={(e) => setFirewallEnabled(e.target.checked)}
                    className="accent-[#10B981]"
                  />
                  <span className="text-slate-700 dark:text-[#F3F4F6]">
                    Firewall On
                  </span>
                </label>
                <select
                  value={antivirusStatus}
                  onChange={(e) =>
                    setAntivirusStatus(
                      e.target.value as "active" | "outdated" | "disabled",
                    )
                  }
                  className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
                >
                  <option value="active">AV: Active</option>
                  <option value="outdated">AV: Outdated</option>
                  <option value="disabled">AV: Disabled</option>
                </select>
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1">
                  Notes (Optional)
                </label>
                <input
                  type="text"
                  maxLength={240}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Asset tag, rack slot, floor, or browser probe URL..."
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 rounded-lg border border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer disabled:opacity-60"
                >
                  {isEditing ? (
                    <Save className="w-3.5 h-3.5" />
                  ) : (
                    <Plus className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {saving
                      ? "Saving..."
                      : isEditing
                        ? "Save Changes"
                        : "Add Endpoint"}
                  </span>
                </button>
              </div>
            </form>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
