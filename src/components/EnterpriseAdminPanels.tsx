import React, { useCallback, useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  Activity,
  CalendarClock,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogOut,
  Pencil,
  Play,
  Plus,
  Power,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
  Webhook,
} from "lucide-react";
import type {
  ActiveSessionInfo,
  AlertWebhook,
  AuditLogEntry,
  AuthUser,
  IocIndicator,
  ManagedUser,
  Organization,
  ReportSchedule,
  Role,
  SiemTarget,
  StixFeed,
  UserInvite,
  WebhookProvider,
} from "../types";
import { apiFetch, getSessionToken } from "../lib/api";
import {
  ALL_MENU_KEYS,
  DEFAULT_ROLE_MENUS,
  MENU_CATALOG,
  PERMISSION_CATALOG,
  ROLE_LABELS,
  checkPasswordStrength,
  hasPermission,
  type MenuKey,
} from "../lib/rbac";

const card =
  "rounded-xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F]";

function MenuPermissionGrid({
  selected,
  role,
  onChange,
  disabled = false,
}: {
  selected: string[];
  role: Role;
  onChange: (menus: string[]) => void;
  disabled?: boolean;
}) {
  const isSuper = role === "super_admin";
  const toggle = (key: MenuKey) => {
    if (disabled || isSuper) return;
    if (selected.includes(key)) {
      onChange(selected.filter((k) => k !== key));
    } else {
      onChange([...selected, key]);
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-[10.5px]">
        <span className="font-semibold text-slate-700 dark:text-[#F3F4F6]">
          Menu Permissions ({isSuper ? ALL_MENU_KEYS.length : selected.length}/
          {ALL_MENU_KEYS.length})
        </span>
        {!disabled && !isSuper && (
          <div className="flex items-center gap-2 font-mono text-[10px]">
            <button
              type="button"
              onClick={() => onChange([...ALL_MENU_KEYS])}
              className="text-[#10B981] hover:underline cursor-pointer"
            >
              All
            </button>
            <button
              type="button"
              onClick={() => onChange([...DEFAULT_ROLE_MENUS[role]])}
              className="text-[#34D399] hover:underline cursor-pointer"
            >
              Role Default
            </button>
            <button
              type="button"
              onClick={() => onChange([])}
              className="text-slate-500 dark:text-[#9CA3AF] hover:underline cursor-pointer"
            >
              Clear
            </button>
          </div>
        )}
      </div>
      {isSuper ? (
        <div className="rounded-lg border border-[#10B981]/30 bg-[#10B981]/10 px-3 py-2 text-[11px] text-[#34D399]">
          Super Admin automatically receives unrestricted access to all{" "}
          {ALL_MENU_KEYS.length} modules.
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-1.5 max-h-44 overflow-y-auto pr-1">
          {MENU_CATALOG.map((item) => {
            const checked = selected.includes(item.key);
            return (
              <label
                key={item.key}
                className={`flex items-center gap-2 rounded-lg border px-2 py-1.5 text-[10.5px] transition-colors ${
                  checked
                    ? "border-[#10B981]/50 bg-[#10B981]/10 text-slate-900 dark:text-[#F3F4F6]"
                    : "border-slate-200 dark:border-[#232B35] bg-slate-50/70 dark:bg-[#0B0E11]/60 text-slate-500 dark:text-[#9CA3AF]"
                } ${disabled ? "opacity-60" : "cursor-pointer hover:border-[#34D399]/60"}`}
              >
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={disabled}
                  onChange={() => toggle(item.key)}
                  className="accent-[#10B981] rounded shrink-0"
                />
                <span className="truncate">{item.label}</span>
              </label>
            );
          })}
        </div>
      )}
    </div>
  );
}

function generateAutoUserId(): string {
  const buf = new Uint8Array(4);
  crypto.getRandomValues(buf);
  const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  return `usr-${hex}`;
}

function generateStrongPassword(length = 16): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnpqrstuvwxyz";
  const digits = "23456789";
  const specials = "!@#$%^&*()-_=+[]{}?";
  const all = upper + lower + digits + specials;
  const pick = (pool: string, byte: number) => pool[byte % pool.length]!;
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  const chars = [
    pick(upper, buf[0]!),
    pick(lower, buf[1]!),
    pick(digits, buf[2]!),
    pick(specials, buf[3]!),
  ];
  for (let i = 4; i < length; i += 1) {
    chars.push(pick(all, buf[i]!));
  }
  const shuffleBuf = new Uint8Array(length);
  crypto.getRandomValues(shuffleBuf);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = shuffleBuf[i]! % (i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }
  return chars.join("");
}

function PasswordStrengthChecklist({ password }: { password: string }) {
  const check = checkPasswordStrength(password);
  const barColor =
    check.score >= 5
      ? "bg-[#10B981]"
      : check.score >= 3
        ? "bg-[#F59E0B]"
        : "bg-[#F97316]";
  const rules = [
    { ok: check.minLength, label: "12+ chars" },
    { ok: check.hasUpper, label: "Uppercase (A-Z)" },
    { ok: check.hasLower, label: "Lowercase (a-z)" },
    { ok: check.hasDigit, label: "Number (0-9)" },
    { ok: check.hasSpecial, label: "Symbol (!@#$%...)" },
  ];
  return (
    <div className="space-y-1.5 pt-0.5">
      <div className="flex items-center gap-1.5">
        <div className="flex-1 h-1 rounded-full bg-slate-200 dark:bg-[#232B35] overflow-hidden">
          <div
            className={`h-full transition-all duration-200 ${barColor}`}
            style={{ width: `${(check.score / 5) * 100}%` }}
          />
        </div>
        <span className="font-mono text-[9.5px] tabular-nums text-slate-500 dark:text-[#9CA3AF]">
          {check.score}/5
        </span>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {rules.map((r) => (
          <span
            key={r.label}
            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[9.5px] border ${
              r.ok
                ? "border-[#10B981]/40 bg-[#10B981]/10 text-[#059669] dark:text-[#34D399]"
                : "border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] text-slate-500 dark:text-[#9CA3AF]"
            }`}
          >
            {r.ok ? (
              <Check className="w-2.5 h-2.5" />
            ) : (
              <span className="w-1 h-1 rounded-full bg-current opacity-60" />
            )}
            {r.label}
          </span>
        ))}
      </div>
    </div>
  );
}

/* ==================== 1. RBAC USERS, INVITES & PERMISSION MATRIX ==================== */
export function RbacPanel({
  currentUser,
  organizations,
  activeOrgId,
  onToast,
}: {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}) {
  const canManageUsers = hasPermission(currentUser.role, "manage_users");
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [invites, setInvites] = useState<UserInvite[]>([]);
  const [provisionTab, setProvisionTab] = useState<"create" | "invite">(
    "create",
  );

  // Direct account creation (editable auto User ID, username, strict password, role, org, menu permissions)
  const [newUserId, setNewUserId] = useState<string>(() =>
    generateAutoUserId(),
  );
  const [newName, setNewName] = useState("");
  const [newUsername, setNewUsername] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [showNewPass, setShowNewPass] = useState(false);
  const [newRole, setNewRole] = useState<Role>("soc_analyst");
  const [newOrg, setNewOrg] = useState(
    activeOrgId !== "all"
      ? activeOrgId
      : (organizations[0]?.id ?? "org-dhaka-fintech"),
  );
  const [newMenus, setNewMenus] = useState<string[]>([
    ...DEFAULT_ROLE_MENUS.soc_analyst,
  ]);
  const [newActive, setNewActive] = useState(true);

  // Inline Edit Access panel for existing operators
  const [editingUserId, setEditingUserId] = useState<string | null>(null);
  const [editUserIdValue, setEditUserIdValue] = useState("");
  const [editActive, setEditActive] = useState(true);
  const [editRole, setEditRole] = useState<Role>("soc_analyst");
  const [editMenus, setEditMenus] = useState<string[]>([]);
  const [editPassword, setEditPassword] = useState("");
  const [showEditPass, setShowEditPass] = useState(false);
  const [editSaving, setEditSaving] = useState(false);

  // Invite link mode
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [inviteRole, setInviteRole] = useState<Role>("soc_analyst");
  const [inviteOrg, setInviteOrg] = useState(
    activeOrgId !== "all"
      ? activeOrgId
      : (organizations[0]?.id ?? "org-dhaka-fintech"),
  );
  const [lastInviteLink, setLastInviteLink] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<{
        users: ManagedUser[];
        invites: UserInvite[];
      }>("/api/rbac/users");
      setUsers(res.users);
      setInvites(res.invites);
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Unable to load users.",
        "danger",
      );
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const copyText = (text: string, label: string) => {
    if (!text) return;
    void navigator.clipboard
      ?.writeText(text)
      .then(() => {
        onToast(`Copied ${label} to clipboard.`, "success");
      })
      .catch(() => {
        onToast("Clipboard unavailable in this browser.", "warning");
      });
  };

  const generateNewPass = () => {
    const pwd = generateStrongPassword(16);
    setNewPassword(pwd);
    setShowNewPass(true);
  };

  const generateEditPass = () => {
    const pwd = generateStrongPassword(16);
    setEditPassword(pwd);
    setShowEditPass(true);
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    const strength = checkPasswordStrength(newPassword);
    if (!strength.valid) {
      onToast(
        `Strict password missing: ${strength.missing.join(", ")}.`,
        "warning",
      );
      return;
    }
    setBusy(true);
    try {
      const created = await apiFetch<{ user: ManagedUser }>("/api/rbac/users", {
        method: "POST",
        body: JSON.stringify({
          id: newUserId.trim() || undefined,
          name: newName,
          username: newUsername,
          email: newEmail,
          password: newPassword,
          role: newRole,
          orgId: newRole === "super_admin" ? undefined : newOrg,
          active: newActive,
          allowedMenus: newRole === "super_admin" ? ALL_MENU_KEYS : newMenus,
        }),
      });
      onToast(
        `Created @${created.user.username} (ID: ${created.user.id})`,
        "success",
      );
      setNewUserId(generateAutoUserId());
      setNewName("");
      setNewUsername("");
      setNewEmail("");
      setNewPassword("");
      setNewActive(true);
      setNewMenus([...DEFAULT_ROLE_MENUS[newRole]]);
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Could not create operator.",
        "danger",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiFetch<{ inviteLink: string }>("/api/rbac/invites", {
        method: "POST",
        body: JSON.stringify({
          email: inviteEmail,
          name: inviteName,
          role: inviteRole,
          orgId: inviteOrg,
        }),
      });
      setLastInviteLink(res.inviteLink);
      setInviteEmail("");
      setInviteName("");
      onToast("Invitation issued with 72h signed token.", "success");
      await load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Invite failed.", "danger");
    } finally {
      setBusy(false);
    }
  };

  const openEditAccess = (u: ManagedUser) => {
    if (editingUserId === u.id) {
      setEditingUserId(null);
      return;
    }
    setEditingUserId(u.id);
    setEditUserIdValue(u.id);
    setEditActive(u.active !== false);
    setEditRole(u.role);
    setEditMenus(u.allowedMenus ?? [...DEFAULT_ROLE_MENUS[u.role]]);
    setEditPassword("");
    setShowEditPass(false);
  };

  const handleSaveAccess = async (userId: string) => {
    if (editPassword.trim()) {
      const strength = checkPasswordStrength(editPassword.trim());
      if (!strength.valid) {
        onToast(
          `Reset password missing: ${strength.missing.join(", ")}.`,
          "warning",
        );
        return;
      }
    }
    setEditSaving(true);
    try {
      const res = await apiFetch<{ revokedSessions?: number }>(
        `/api/rbac/users/${userId}/access`,
        {
          method: "PATCH",
          body: JSON.stringify({
            newId:
              editUserIdValue.trim() && editUserIdValue.trim() !== userId
                ? editUserIdValue.trim()
                : undefined,
            active: editActive,
            role: editRole,
            allowedMenus:
              editRole === "super_admin" ? ALL_MENU_KEYS : editMenus,
            password: editPassword.trim() ? editPassword.trim() : undefined,
          }),
        },
      );
      const extra = res.revokedSessions
        ? ` · revoked ${res.revokedSessions} session(s)`
        : "";
      onToast(
        `Saved operator access${editPassword.trim() ? " & reset password" : ""}${extra}.`,
        "success",
      );
      setEditingUserId(null);
      setEditPassword("");
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to update access.",
        "danger",
      );
    } finally {
      setEditSaving(false);
    }
  };

  const handleToggleActive = async (u: ManagedUser) => {
    const next = !(u.active !== false);
    try {
      const res = await apiFetch<{ revokedSessions?: number }>(
        `/api/rbac/users/${u.id}/status`,
        {
          method: "PATCH",
          body: JSON.stringify({ active: next }),
        },
      );
      const extra =
        !next && res.revokedSessions
          ? ` (${res.revokedSessions} active session revoked)`
          : "";
      onToast(
        `${u.name} is now ${next ? "Active" : "Inactive"}${extra}.`,
        next ? "success" : "warning",
      );
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to update status.",
        "danger",
      );
    }
  };

  const handleRoleChange = async (userId: string, role: Role) => {
    try {
      await apiFetch(`/api/rbac/users/${userId}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role, allowedMenus: DEFAULT_ROLE_MENUS[role] }),
      });
      onToast(`Role updated to ${ROLE_LABELS[role]}`, "success");
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to update role.",
        "danger",
      );
    }
  };

  const handleRemoveUser = async (userId: string) => {
    try {
      await apiFetch(`/api/rbac/users/${userId}`, { method: "DELETE" });
      onToast("User removed from workspace.", "warning");
      if (editingUserId === userId) setEditingUserId(null);
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to remove user.",
        "danger",
      );
    }
  };

  const rolesList: Role[] = [
    "super_admin",
    "tenant_admin",
    "soc_analyst",
    "auditor",
    "home_user",
  ];
  const activeCount = users.filter((u) => u.active !== false).length;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className={`xl:col-span-7 ${card} overflow-hidden`}>
          <div className="px-5 py-4 border-b border-slate-200 dark:border-[#232B35] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4 text-[#10B981]" />
              <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
                Operators ({activeCount} active / {users.length} total)
              </h2>
            </div>
            <span className="font-mono text-[10.5px] text-[#34D399]">
              Your role: {ROLE_LABELS[currentUser.role]}
            </span>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-[#232B35] text-xs">
            {users.map((u) => {
              const isEditing = editingUserId === u.id;
              const isActive = u.active !== false;
              const menuCount =
                u.role === "super_admin"
                  ? ALL_MENU_KEYS.length
                  : (u.allowedMenus?.length ?? 0);
              const lockSuper =
                u.role === "super_admin" && currentUser.role !== "super_admin";
              const isSelf = u.id === currentUser.id;
              return (
                <div
                  key={u.id}
                  className={`px-5 py-3.5 space-y-3 ${!isActive ? "bg-[#F59E0B]/[0.03]" : ""}`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex flex-wrap items-center gap-1.5">
                        <span
                          className={!isActive ? "opacity-65 line-through" : ""}
                        >
                          {u.name}
                        </span>
                        {u.username && (
                          <span className="font-mono text-[10.5px] text-[#34D399]">
                            @{u.username}
                          </span>
                        )}
                        <span
                          className={`inline-flex items-center gap-1 font-mono text-[9.5px] px-1.5 py-0.5 rounded border ${
                            isActive
                              ? "border-[#10B981]/35 bg-[#10B981]/10 text-[#059669] dark:text-[#34D399]"
                              : "border-[#F59E0B]/40 bg-[#F59E0B]/12 text-[#D97706] dark:text-[#F59E0B]"
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${isActive ? "bg-[#10B981]" : "bg-[#F59E0B]"}`}
                          />
                          {isActive ? "Active" : "Inactive"}
                        </span>
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-[#0B0E11] text-slate-600 dark:text-[#9CA3AF]">
                          {menuCount}/{ALL_MENU_KEYS.length} menus
                        </span>
                        {u.twoFactorEnabled && (
                          <span className="font-mono text-[9.5px] px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                            2FA
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                        ID:{" "}
                        <span className="text-slate-700 dark:text-[#F3F4F6]">
                          {u.id}
                        </span>{" "}
                        · {u.email} · {u.orgName}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <select
                        disabled={!canManageUsers || isSelf || lockSuper}
                        value={u.role}
                        onChange={(e) =>
                          void handleRoleChange(u.id, e.target.value as Role)
                        }
                        className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5 text-[11px] font-medium text-slate-800 dark:text-[#F3F4F6] disabled:opacity-60"
                      >
                        {rolesList.map((r) => (
                          <option
                            key={r}
                            value={r}
                            disabled={
                              r === "super_admin" &&
                              currentUser.role !== "super_admin"
                            }
                          >
                            {ROLE_LABELS[r]}
                          </option>
                        ))}
                      </select>
                      {canManageUsers && !isSelf && !lockSuper && (
                        <button
                          type="button"
                          onClick={() => void handleToggleActive(u)}
                          className={`inline-flex items-center gap-1 px-2 py-1.5 rounded-lg border text-[10.5px] font-medium cursor-pointer transition-colors ${
                            isActive
                              ? "border-[#F59E0B]/40 text-[#D97706] dark:text-[#F59E0B] hover:bg-[#F59E0B]/10"
                              : "border-[#10B981]/45 text-[#059669] dark:text-[#34D399] hover:bg-[#10B981]/10"
                          }`}
                          title={
                            isActive
                              ? "Deactivate user & revoke sessions"
                              : "Reactivate user"
                          }
                        >
                          <Power className="w-3 h-3" />
                          <span className="hidden sm:inline">
                            {isActive ? "Deactivate" : "Activate"}
                          </span>
                        </button>
                      )}
                      {canManageUsers && !lockSuper && (
                        <button
                          type="button"
                          onClick={() => openEditAccess(u)}
                          className={`inline-flex items-center gap-1 px-2 py-1.5 rounded-lg border text-[10.5px] font-medium cursor-pointer transition-colors ${
                            isEditing
                              ? "border-[#10B981] bg-[#10B981]/15 text-[#34D399]"
                              : "border-slate-200 dark:border-[#232B35] text-slate-700 dark:text-[#F3F4F6] hover:border-[#10B981]"
                          }`}
                          title="Edit User ID, status, menu permissions & reset password"
                        >
                          <Pencil className="w-3 h-3" />
                          <span className="hidden sm:inline">Edit</span>
                        </button>
                      )}
                      {canManageUsers && !isSelf && !lockSuper && (
                        <button
                          type="button"
                          onClick={() => void handleRemoveUser(u.id)}
                          className="p-1.5 rounded-lg border border-[#F97316]/30 text-[#F97316] hover:bg-[#F97316]/10 cursor-pointer"
                          title="Remove operator"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>

                  {isEditing && (
                    <div className="rounded-xl border border-[#10B981]/30 bg-slate-50/80 dark:bg-[#0B0E11]/70 p-3.5 space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                        <div>
                          <label className="block text-[10px] font-mono text-slate-500 dark:text-[#9CA3AF] mb-1">
                            User ID (editable)
                          </label>
                          <input
                            type="text"
                            value={editUserIdValue}
                            onChange={(e) =>
                              setEditUserIdValue(
                                e.target.value.replace(/[^a-zA-Z0-9._-]/g, ""),
                              )
                            }
                            className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-white dark:bg-[#14191F] px-2.5 py-1.5 font-mono text-[11px] text-slate-900 dark:text-[#F3F4F6]"
                          />
                        </div>
                        <div>
                          <label className="block text-[10px] font-mono text-slate-500 dark:text-[#9CA3AF] mb-1">
                            Role
                          </label>
                          <select
                            disabled={isSelf}
                            value={editRole}
                            onChange={(e) => {
                              const r = e.target.value as Role;
                              setEditRole(r);
                              setEditMenus([...DEFAULT_ROLE_MENUS[r]]);
                            }}
                            className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-white dark:bg-[#14191F] px-2.5 py-1.5 text-[11px] text-slate-900 dark:text-[#F3F4F6] disabled:opacity-60"
                          >
                            {rolesList.map((r) => (
                              <option
                                key={r}
                                value={r}
                                disabled={
                                  r === "super_admin" &&
                                  currentUser.role !== "super_admin"
                                }
                              >
                                {ROLE_LABELS[r]}
                              </option>
                            ))}
                          </select>
                        </div>
                        <div>
                          <label className="block text-[10px] font-mono text-slate-500 dark:text-[#9CA3AF] mb-1">
                            Account Status
                          </label>
                          <button
                            type="button"
                            disabled={isSelf}
                            onClick={() => setEditActive((v) => !v)}
                            className={`w-full rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold cursor-pointer disabled:opacity-50 ${
                              editActive
                                ? "border-[#10B981]/50 bg-[#10B981]/12 text-[#059669] dark:text-[#34D399]"
                                : "border-[#F59E0B]/50 bg-[#F59E0B]/12 text-[#D97706] dark:text-[#F59E0B]"
                            }`}
                          >
                            {editActive
                              ? "Active (Can Sign In)"
                              : "Inactive (Blocked)"}
                          </button>
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <label className="block text-[10px] font-mono text-slate-500 dark:text-[#9CA3AF]">
                          Reset Password (optional — strict 12+ chars, all
                          types; revokes active sessions)
                        </label>
                        <div className="flex items-center gap-1.5">
                          <div className="relative flex-1">
                            <input
                              type={showEditPass ? "text" : "password"}
                              value={editPassword}
                              onChange={(e) => setEditPassword(e.target.value)}
                              placeholder="Leave blank to keep current password"
                              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-white dark:bg-[#14191F] px-2.5 py-1.5 pr-8 font-mono text-[11px] text-slate-900 dark:text-[#F3F4F6]"
                            />
                            <button
                              type="button"
                              onClick={() => setShowEditPass((v) => !v)}
                              className="absolute right-2 top-1.5 text-slate-400 hover:text-[#10B981] cursor-pointer"
                              aria-label={
                                showEditPass ? "Hide password" : "Show password"
                              }
                            >
                              {showEditPass ? (
                                <EyeOff className="w-3.5 h-3.5" />
                              ) : (
                                <Eye className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                          <button
                            type="button"
                            onClick={generateEditPass}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-[#232B35] text-[10.5px] font-mono text-[#10B981] hover:border-[#10B981] cursor-pointer whitespace-nowrap"
                          >
                            Auto Generate
                          </button>
                          {editPassword && (
                            <button
                              type="button"
                              onClick={() =>
                                copyText(editPassword, "new password")
                              }
                              className="p-1.5 rounded-lg border border-slate-300 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] hover:border-[#10B981] hover:text-[#10B981] cursor-pointer"
                              title="Copy password"
                            >
                              <Copy className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                        {editPassword && (
                          <PasswordStrengthChecklist password={editPassword} />
                        )}
                      </div>

                      <MenuPermissionGrid
                        selected={editMenus}
                        role={editRole}
                        onChange={setEditMenus}
                      />

                      <div className="flex items-center justify-end gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => setEditingUserId(null)}
                          className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#232B35] text-[11px] text-slate-600 dark:text-[#9CA3AF] cursor-pointer"
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          disabled={editSaving}
                          onClick={() => void handleSaveAccess(u.id)}
                          className="px-3.5 py-1.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                        >
                          {editSaving ? "Saving..." : "Save Changes"}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        <section className={`xl:col-span-5 ${card} p-5 space-y-4`}>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <UserPlus className="w-4 h-4 text-[#10B981]" />
              <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
                Provision Operator
              </h2>
            </div>
            {canManageUsers && (
              <div className="inline-flex rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-100 dark:bg-[#0B0E11] p-0.5 text-[10.5px]">
                <button
                  type="button"
                  onClick={() => setProvisionTab("create")}
                  className={`px-2 py-1 rounded-md font-medium cursor-pointer ${
                    provisionTab === "create"
                      ? "bg-white dark:bg-[#14191F] text-slate-900 dark:text-[#F3F4F6] shadow-sm"
                      : "text-slate-500 dark:text-[#9CA3AF]"
                  }`}
                >
                  Create Account
                </button>
                <button
                  type="button"
                  onClick={() => setProvisionTab("invite")}
                  className={`px-2 py-1 rounded-md font-medium cursor-pointer ${
                    provisionTab === "invite"
                      ? "bg-white dark:bg-[#14191F] text-slate-900 dark:text-[#F3F4F6] shadow-sm"
                      : "text-slate-500 dark:text-[#9CA3AF]"
                  }`}
                >
                  Invite Link
                </button>
              </div>
            )}
          </div>

          {!canManageUsers ? (
            <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3.5 text-xs text-[#F59E0B]">
              Only Admins can create operator accounts, set passwords, or modify
              role &amp; menu permissions. Your current role (
              {ROLE_LABELS[currentUser.role]}) has view access.
            </div>
          ) : provisionTab === "create" ? (
            <form onSubmit={handleCreateUser} className="space-y-3 text-xs">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[10px] font-mono text-slate-500 dark:text-[#9CA3AF]">
                    User ID (auto-assigned, editable)
                  </label>
                  <button
                    type="button"
                    onClick={() => setNewUserId(generateAutoUserId())}
                    className="inline-flex items-center gap-1 text-[10px] font-mono text-[#10B981] hover:underline cursor-pointer"
                  >
                    <RefreshCw className="w-2.5 h-2.5" />
                    Regenerate ID
                  </button>
                </div>
                <input
                  type="text"
                  required
                  pattern="[a-zA-Z0-9._-]{3,40}"
                  value={newUserId}
                  onChange={(e) =>
                    setNewUserId(e.target.value.replace(/[^a-zA-Z0-9._-]/g, ""))
                  }
                  placeholder="usr-a1b2c3d4"
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <input
                  type="text"
                  required
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Full name"
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
                />
                <input
                  type="text"
                  required
                  pattern="[a-zA-Z0-9._-]{3,40}"
                  value={newUsername}
                  onChange={(e) =>
                    setNewUsername(
                      e.target.value.replace(/[^a-zA-Z0-9._-]/g, ""),
                    )
                  }
                  placeholder="username (e.g. ayesha.soc)"
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
                />
              </div>
              <input
                type="email"
                required
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="work@company.com"
                className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
              />

              <div className="space-y-1.5">
                <div className="flex items-center gap-1.5">
                  <div className="relative flex-1">
                    <input
                      type={showNewPass ? "text" : "password"}
                      required
                      minLength={12}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder="Strict password (12+ chars, all types)"
                      className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 pr-9 font-mono text-slate-900 dark:text-[#F3F4F6]"
                    />
                    <button
                      type="button"
                      onClick={() => setShowNewPass((v) => !v)}
                      className="absolute right-2.5 top-2 text-slate-400 hover:text-[#10B981] cursor-pointer"
                      aria-label={
                        showNewPass ? "Hide password" : "Show password"
                      }
                    >
                      {showNewPass ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={generateNewPass}
                    className="px-2.5 py-2 rounded-lg border border-slate-300 dark:border-[#232B35] text-[10.5px] font-mono text-[#10B981] hover:border-[#10B981] cursor-pointer whitespace-nowrap"
                  >
                    Auto Generate
                  </button>
                  {newPassword && (
                    <button
                      type="button"
                      onClick={() => copyText(newPassword, "password")}
                      className="p-2 rounded-lg border border-slate-300 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] hover:border-[#10B981] hover:text-[#10B981] cursor-pointer"
                      title="Copy generated password"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
                <PasswordStrengthChecklist password={newPassword} />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <select
                  value={newRole}
                  onChange={(e) => {
                    const r = e.target.value as Role;
                    setNewRole(r);
                    setNewMenus([...DEFAULT_ROLE_MENUS[r]]);
                  }}
                  className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
                >
                  {currentUser.role === "super_admin" && (
                    <option value="super_admin">Super Admin</option>
                  )}
                  <option value="tenant_admin">Admin (Tenant)</option>
                  <option value="soc_analyst">SOC Analyst</option>
                  <option value="auditor">Read-Only Auditor</option>
                  <option value="home_user">Home / Pro User</option>
                </select>
                <select
                  disabled={newRole === "super_admin"}
                  value={newOrg}
                  onChange={(e) => setNewOrg(e.target.value)}
                  className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6] disabled:opacity-60"
                >
                  {organizations.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}
                    </option>
                  ))}
                </select>
              </div>

              <label className="inline-flex items-center gap-2 text-[11px] text-slate-700 dark:text-[#F3F4F6] cursor-pointer">
                <input
                  type="checkbox"
                  checked={newActive}
                  onChange={(e) => setNewActive(e.target.checked)}
                  className="accent-[#10B981]"
                />
                <span>Account active immediately (can sign in right away)</span>
              </label>

              <MenuPermissionGrid
                selected={newMenus}
                role={newRole}
                onChange={setNewMenus}
              />

              <button
                type="submit"
                disabled={busy || !checkPasswordStrength(newPassword).valid}
                className="w-full py-2.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer disabled:opacity-50"
              >
                {busy ? "Creating Account..." : "Create Operator Account"}
              </button>
            </form>
          ) : (
            <form onSubmit={handleInvite} className="space-y-3 text-xs">
              <input
                type="text"
                required
                value={inviteName}
                onChange={(e) => setInviteName(e.target.value)}
                placeholder="Full name (e.g., Ayesha Rahman)"
                className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
              />
              <input
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="work@company.com"
                className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
              />
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as Role)}
                  className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
                >
                  <option value="tenant_admin">Admin (Tenant)</option>
                  <option value="soc_analyst">SOC Analyst</option>
                  <option value="auditor">Read-Only Auditor</option>
                  <option value="home_user">Home / Pro User</option>
                </select>
                <select
                  value={inviteOrg}
                  onChange={(e) => setInviteOrg(e.target.value)}
                  className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
                >
                  {organizations.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}
                    </option>
                  ))}
                </select>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer disabled:opacity-50"
              >
                {busy ? "Issuing Invite..." : "Generate 72h Invite Link"}
              </button>
            </form>
          )}

          {lastInviteLink && provisionTab === "invite" && (
            <div className="rounded-lg border border-[#10B981]/35 bg-[#10B981]/10 p-3 text-[11px] space-y-1.5">
              <div className="font-semibold text-[#34D399]">
                Invite Link Ready
              </div>
              <div className="font-mono break-all text-slate-700 dark:text-[#F3F4F6]">
                {lastInviteLink}
              </div>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(lastInviteLink);
                  onToast("Copied invite link to clipboard.", "success");
                }}
                className="inline-flex items-center gap-1 text-[#10B981] font-semibold cursor-pointer"
              >
                <Copy className="w-3 h-3" /> Copy Link
              </button>
            </div>
          )}

          {invites.length > 0 && provisionTab === "invite" && (
            <div className="pt-2 border-t border-slate-200 dark:border-[#232B35] space-y-1.5 text-[11px]">
              <div className="font-mono uppercase text-[10px] text-slate-400">
                Recent Invites ({invites.length})
              </div>
              {invites.slice(0, 4).map((inv) => (
                <div
                  key={inv.id}
                  className="flex items-center justify-between gap-2"
                >
                  <span className="font-mono truncate">
                    {inv.email} · {ROLE_LABELS[inv.role]}
                  </span>
                  <span
                    className={
                      inv.status === "pending"
                        ? "text-[#F59E0B]"
                        : "text-slate-400"
                    }
                  >
                    {inv.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Live Permission Matrix */}
      <section className={`${card} overflow-hidden`}>
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-[#232B35]">
          <h3 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Granular Role Permission Matrix (Server-Enforced)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-[#232B35] text-slate-500 dark:text-[#9CA3AF]">
              <tr>
                <th className="px-4 py-2.5">Capability</th>
                {rolesList.map((r) => (
                  <th
                    key={r}
                    className="px-3 py-2.5 text-center whitespace-nowrap"
                  >
                    {ROLE_LABELS[r]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-[#232B35]">
              {PERMISSION_CATALOG.map((p) => (
                <tr
                  key={p.key}
                  className="hover:bg-slate-50 dark:hover:bg-[#0B0E11]/40"
                >
                  <td className="px-4 py-2 text-slate-800 dark:text-[#F3F4F6]">
                    {p.label}{" "}
                    <span className="text-[10px] font-mono text-slate-400 ml-1">
                      {p.group}
                    </span>
                  </td>
                  {rolesList.map((r) => (
                    <td key={r} className="px-3 py-2 text-center">
                      {hasPermission(r, p.key) ? (
                        <CheckCircle2 className="w-4 h-4 text-[#10B981] inline" />
                      ) : (
                        <Lock className="w-3.5 h-3.5 text-slate-400/50 inline" />
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

/* ==================== 2. REPORT SCHEDULING & ALERT WEBHOOKS ==================== */
export function AutomationPanel({
  currentUser,
  organizations,
  activeOrgId,
  onToast,
}: {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}) {
  const canEdit = hasPermission(currentUser.role, "manage_automation");
  const [schedules, setSchedules] = useState<ReportSchedule[]>([]);
  const [webhooks, setWebhooks] = useState<AlertWebhook[]>([]);
  const [schName, setSchName] = useState("");
  const [schType, setSchType] =
    useState<ReportSchedule["reportType"]>("executive");
  const [schFmt, setSchFmt] = useState<ReportSchedule["format"]>("pdf");
  const [schFreq, setSchFreq] = useState<"weekly" | "monthly">("weekly");
  const [schDay, setSchDay] = useState("Monday");
  const [schTime, setSchTime] = useState("08:00");
  const [schEmail, setSchEmail] = useState("ciso@company.com");

  const [whName, setWhName] = useState("");
  const [whProvider, setWhProvider] = useState<WebhookProvider>("slack");
  const [whUrl, setWhUrl] = useState("");
  const [whSev, setWhSev] = useState<"critical" | "high" | "warning">(
    "critical",
  );

  const targetOrg =
    activeOrgId !== "all"
      ? activeOrgId
      : (organizations[0]?.id ?? "org-dhaka-fintech");

  const load = useCallback(async () => {
    try {
      const [sRes, wRes] = await Promise.all([
        apiFetch<{ schedules: ReportSchedule[] }>("/api/automation/schedules"),
        apiFetch<{ webhooks: AlertWebhook[] }>("/api/automation/webhooks"),
      ]);
      setSchedules(sRes.schedules);
      setWebhooks(wRes.webhooks);
    } catch (err) {
      onToast(
        err instanceof Error
          ? err.message
          : "Failed to load automation settings.",
        "danger",
      );
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const addSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/automation/schedules", {
        method: "POST",
        body: JSON.stringify({
          orgId: targetOrg,
          name: schName,
          reportType: schType,
          format: schFmt,
          frequency: schFreq,
          dayOfSchedule: schDay,
          timeUtc: schTime,
          recipients: schEmail
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      setSchName("");
      onToast("Automated report schedule created.", "success");
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to create schedule.",
        "danger",
      );
    }
  };

  const addWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/automation/webhooks", {
        method: "POST",
        body: JSON.stringify({
          orgId: targetOrg,
          name: whName,
          provider: whProvider,
          url: whUrl,
          minSeverity: whSev,
        }),
      });
      setWhName("");
      setWhUrl("");
      onToast(
        "Alert webhook registered with outbound URL validation.",
        "success",
      );
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to register webhook.",
        "danger",
      );
    }
  };

  const testWebhook = async (id: string) => {
    try {
      const res = await apiFetch<{ delivery: { ok: boolean; detail: string } }>(
        `/api/automation/webhooks/${id}/test`,
        {
          method: "POST",
        },
      );
      onToast(res.delivery.detail, res.delivery.ok ? "success" : "warning");
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Webhook test failed.",
        "danger",
      );
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
      {/* Report Schedules */}
      <section className={`${card} p-5 space-y-4`}>
        <div className="flex items-center gap-2">
          <CalendarClock className="w-4 h-4 text-[#10B981]" />
          <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Automated Report Schedules ({schedules.length})
          </h2>
        </div>

        <div className="space-y-2.5">
          {schedules.map((s) => (
            <div
              key={s.id}
              className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  {s.name}
                </span>
                <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                  {s.frequency} · {s.format}
                </span>
              </div>
              <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                {s.dayOfSchedule} at {s.timeUtc} UTC → {s.recipients.join(", ")}
              </div>
              {canEdit && (
                <div className="flex items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={async () => {
                      await apiFetch(
                        `/api/automation/schedules/${s.id}/run-now`,
                        { method: "POST" },
                      );
                      onToast(
                        `Queued immediate delivery for "${s.name}"`,
                        "success",
                      );
                      await load();
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#10B981]/40 text-[#10B981] text-[10.5px] font-medium cursor-pointer"
                  >
                    <Play className="w-3 h-3" /> Run Now
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiFetch(`/api/automation/schedules/${s.id}`, {
                        method: "DELETE",
                      });
                      onToast("Schedule deleted.", "warning");
                      await load();
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#F97316]/30 text-[#F97316] text-[10.5px] cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" /> Remove
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        {canEdit && (
          <form
            onSubmit={addSchedule}
            className="pt-3 border-t border-slate-200 dark:border-[#232B35] space-y-2.5 text-xs"
          >
            <div className="font-medium text-slate-700 dark:text-[#F3F4F6]">
              New Scheduled Delivery
            </div>
            <input
              type="text"
              required
              value={schName}
              onChange={(e) => setSchName(e.target.value)}
              placeholder="Schedule name (e.g., Board Security PDF)"
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
            />
            <div className="grid grid-cols-3 gap-2">
              <select
                value={schType}
                onChange={(e) =>
                  setSchType(e.target.value as ReportSchedule["reportType"])
                }
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5"
              >
                <option value="executive">Executive</option>
                <option value="vulnerabilities">CVEs</option>
                <option value="endpoints">Endpoints</option>
                <option value="usb">USB Control</option>
                <option value="audit">Audit Chain</option>
              </select>
              <select
                value={schFmt}
                onChange={(e) =>
                  setSchFmt(e.target.value as ReportSchedule["format"])
                }
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5"
              >
                <option value="pdf">PDF</option>
                <option value="xlsx">Excel (.xlsx)</option>
                <option value="pptx">PPTX</option>
              </select>
              <select
                value={schFreq}
                onChange={(e) => {
                  setSchFreq(e.target.value as "weekly" | "monthly");
                  setSchDay(e.target.value === "weekly" ? "Monday" : "1st");
                }}
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5"
              >
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly</option>
              </select>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input
                value={schDay}
                onChange={(e) => setSchDay(e.target.value)}
                placeholder="Monday / 1st"
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5"
              />
              <input
                value={schTime}
                onChange={(e) => setSchTime(e.target.value)}
                placeholder="08:00"
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5 font-mono"
              />
              <input
                value={schEmail}
                onChange={(e) => setSchEmail(e.target.value)}
                placeholder="email@org.com"
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5 font-mono"
              />
            </div>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> Save Schedule
            </button>
          </form>
        )}
      </section>

      {/* Alert Webhooks */}
      <section className={`${card} p-5 space-y-4`}>
        <div className="flex items-center gap-2">
          <Webhook className="w-4 h-4 text-[#F97316]" />
          <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Alert Webhooks — Slack, Teams &amp; PagerDuty ({webhooks.length})
          </h2>
        </div>

        <div className="space-y-2.5">
          {webhooks.map((w) => (
            <div
              key={w.id}
              className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  {w.name}
                </span>
                <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-[#F97316]/15 text-[#F97316]">
                  {w.provider} · ≥{w.minSeverity}
                </span>
              </div>
              <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF] truncate">
                {w.urlMasked}
              </div>
              {canEdit && (
                <div className="flex items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => void testWebhook(w.id)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#10B981]/40 text-[#10B981] text-[10.5px] font-medium cursor-pointer"
                  >
                    <Send className="w-3 h-3" /> Send Test Ping
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiFetch(`/api/automation/webhooks/${w.id}`, {
                        method: "DELETE",
                      });
                      onToast("Webhook deleted.", "warning");
                      await load();
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#F97316]/30 text-[#F97316] text-[10.5px] cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" /> Delete
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        {canEdit && (
          <form
            onSubmit={addWebhook}
            className="pt-3 border-t border-slate-200 dark:border-[#232B35] space-y-2.5 text-xs"
          >
            <div className="font-medium text-slate-700 dark:text-[#F3F4F6]">
              Add Outbound Webhook
            </div>
            <input
              type="text"
              required
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
              placeholder="Channel name (e.g., Security Teams Alerts)"
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-slate-900 dark:text-[#F3F4F6]"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={whProvider}
                onChange={(e) =>
                  setWhProvider(e.target.value as WebhookProvider)
                }
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5"
              >
                <option value="slack">Slack Incoming Webhook</option>
                <option value="teams">Microsoft Teams</option>
                <option value="pagerduty">PagerDuty Events v2</option>
                <option value="generic">Generic JSON POST</option>
              </select>
              <select
                value={whSev}
                onChange={(e) =>
                  setWhSev(e.target.value as "critical" | "high" | "warning")
                }
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2 py-1.5"
              >
                <option value="critical">Critical Only</option>
                <option value="high">High &amp; Critical</option>
                <option value="warning">Warning+</option>
              </select>
            </div>
            <input
              type="url"
              required
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono text-slate-900 dark:text-[#F3F4F6]"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#F97316] hover:bg-[#FB923C] text-[#0B0E11] font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> Add Webhook
            </button>
          </form>
        )}
      </section>
    </div>
  );
}

/* ==================== 3. SIEM / SYSLOG EXPORT & STIX/TAXII FEEDS ==================== */
export function SiemStixPanel({
  currentUser,
  organizations,
  activeOrgId,
  onRefresh,
  onToast,
}: {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  onRefresh: () => void;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}) {
  const canEdit = hasPermission(currentUser.role, "manage_siem");
  const [targets, setTargets] = useState<SiemTarget[]>([]);
  const [previews, setPreviews] = useState<{
    cef: string[];
    rfc5424: string[];
  }>({ cef: [], rfc5424: [] });
  const [feeds, setFeeds] = useState<StixFeed[]>([]);
  const [iocs, setIocs] = useState<IocIndicator[]>([]);
  const [feedName, setFeedName] = useState("");
  const [feedUrl, setFeedUrl] = useState("");
  const [syncingId, setSyncingId] = useState<string | null>(null);

  const targetOrg =
    activeOrgId !== "all"
      ? activeOrgId
      : (organizations[0]?.id ?? "org-dhaka-fintech");

  const load = useCallback(async () => {
    try {
      const [siemRes, stixRes] = await Promise.all([
        apiFetch<{
          targets: SiemTarget[];
          previews: { cef: string[]; rfc5424: string[] };
        }>("/api/integrations/siem"),
        apiFetch<{ feeds: StixFeed[]; iocs: IocIndicator[] }>(
          "/api/integrations/stix",
        ),
      ]);
      setTargets(siemRes.targets);
      setPreviews(siemRes.previews);
      setFeeds(stixRes.feeds);
      setIocs(stixRes.iocs);
    } catch (err) {
      onToast(
        err instanceof Error
          ? err.message
          : "Unable to load SIEM/STIX integrations.",
        "danger",
      );
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const downloadProtected = async (url: string, filename: string) => {
    const token = getSessionToken();
    const res = await fetch(url, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      onToast("Export failed.", "danger");
      return;
    }
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
    onToast(`Downloaded ${filename}`, "success");
  };

  const handleSyncFeed = async (id: string) => {
    setSyncingId(id);
    try {
      const res = await apiFetch<{ addedDomain: string }>(
        `/api/integrations/stix/${id}/sync`,
        { method: "POST" },
      );
      onToast(`Synced feed & blocked new IOC: ${res.addedDomain}`, "success");
      onRefresh();
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Feed sync failed.",
        "danger",
      );
    } finally {
      setSyncingId(null);
    }
  };

  const handleAddFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/integrations/stix", {
        method: "POST",
        body: JSON.stringify({
          orgId: targetOrg,
          name: feedName,
          collectionUrl: feedUrl,
        }),
      });
      setFeedName("");
      setFeedUrl("");
      onToast("Added STIX/TAXII feed.", "success");
      await load();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to add feed.",
        "danger",
      );
    }
  };

  return (
    <div className="space-y-5">
      {/* Export Bar */}
      <section className={`${card} p-5 space-y-4`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              SIEM / Syslog Ledger Export &amp; STIX 2.1 Bundle
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-0.5">
              Download sanitized, CRLF-safe streams of the SHA-256 audit ledger
              and active threat indicators
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() =>
                void downloadProtected(
                  "/api/integrations/siem/export?format=cef",
                  "octaguard-audit.cef",
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#10B981] text-[#0B0E11] text-xs font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> Export CEF
            </button>
            <button
              type="button"
              onClick={() =>
                void downloadProtected(
                  "/api/integrations/siem/export?format=rfc5424",
                  "octaguard-audit.syslog",
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#10B981]/45 text-[#10B981] text-xs font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> RFC 5424 Syslog
            </button>
            <button
              type="button"
              onClick={() =>
                void downloadProtected(
                  "/api/integrations/siem/export?format=ndjson",
                  "octaguard-audit.ndjson",
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#232B35] text-slate-700 dark:text-[#F3F4F6] text-xs font-medium cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> NDJSON
            </button>
            <button
              type="button"
              onClick={() =>
                void downloadProtected(
                  "/api/integrations/stix/bundle",
                  "octaguard-iocs.stix21.json",
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#F59E0B]/45 text-[#F59E0B] text-xs font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> STIX 2.1 Bundle
            </button>
          </div>
        </div>

        <pre className="rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-950 text-[#34D399] p-3.5 font-mono text-[10.5px] overflow-x-auto leading-relaxed">
          {previews.cef.slice(0, 3).join("\n") || "No audit entries yet."}
        </pre>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {targets.map((t) => (
            <div
              key={t.id}
              className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3 flex items-center justify-between gap-2"
            >
              <div>
                <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  {t.name}
                </div>
                <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                  {t.protocol} · {t.host}:{t.port} · {t.format.toUpperCase()}
                </div>
              </div>
              <span className="font-mono text-[10.5px] text-[#10B981] tabular-nums">
                {t.exportedCount.toLocaleString()} sent
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* STIX/TAXII Feeds */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className={`xl:col-span-7 ${card} p-5 space-y-3`}>
          <h3 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            STIX / TAXII Threat Intel Feeds ({feeds.length})
          </h3>
          {feeds.map((f) => (
            <div
              key={f.id}
              className="rounded-lg border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-3.5 text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  {f.name}
                </span>
                <span className="font-mono text-[10.5px] text-[#34D399] tabular-nums">
                  {f.indicatorCount} IOCs
                </span>
              </div>
              <div className="font-mono text-[10px] text-slate-500 dark:text-[#9CA3AF] truncate">
                {f.collectionUrl}
              </div>
              <div className="flex items-center justify-between pt-1">
                <span className="text-[10.5px] text-slate-400">
                  {f.lastSyncStatus ?? "Not yet synced"}
                </span>
                {canEdit && (
                  <button
                    type="button"
                    disabled={syncingId === f.id}
                    onClick={() => void handleSyncFeed(f.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[#10B981]/45 text-[#10B981] hover:bg-[#10B981]/10 font-medium cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${syncingId === f.id ? "animate-spin" : ""}`}
                    />
                    <span>
                      {syncingId === f.id ? "Syncing..." : "Sync Now"}
                    </span>
                  </button>
                )}
              </div>
            </div>
          ))}

          {canEdit && (
            <form
              onSubmit={handleAddFeed}
              className="pt-2 border-t border-slate-200 dark:border-[#232B35] grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs"
            >
              <input
                required
                value={feedName}
                onChange={(e) => setFeedName(e.target.value)}
                placeholder="Feed name"
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-1.5"
              />
              <input
                required
                type="url"
                value={feedUrl}
                onChange={(e) => setFeedUrl(e.target.value)}
                placeholder="https://taxii.example.org/..."
                className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-2.5 py-1.5 font-mono"
              />
              <button
                type="submit"
                className="rounded-lg bg-[#10B981] text-[#0B0E11] font-semibold py-1.5 cursor-pointer"
              >
                Add TAXII Feed
              </button>
            </form>
          )}
        </section>

        <section className={`xl:col-span-5 ${card} p-5 space-y-2.5`}>
          <h3 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
            Active Synced IOCs ({iocs.length})
          </h3>
          <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-[#232B35] text-xs">
            {iocs.map((i) => (
              <div key={i.id} className="py-2.5 space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase text-[#F97316] font-semibold">
                    {i.type} · {i.severity}
                  </span>
                  <span className="font-mono text-[10px] text-[#10B981]">
                    {i.status}
                  </span>
                </div>
                <div className="font-mono text-[11px] break-all text-slate-800 dark:text-[#F3F4F6]">
                  {i.value}
                </div>
                <div className="text-[10.5px] text-slate-500 dark:text-[#9CA3AF]">
                  {i.family} — {i.source}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

/* ==================== 4. TOTP / QR 2FA & SESSION REVOCATION ==================== */
export function AuthSecurityPanel({
  currentUser,
  onUserUpdated,
  onToast,
}: {
  currentUser: AuthUser;
  onUserUpdated: (patch: Partial<AuthUser>) => void;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}) {
  const [sessions, setSessions] = useState<ActiveSessionInfo[]>([]);
  const [setupData, setSetupData] = useState<{
    secret: string;
    otpauthUri: string;
    recoveryCodes: string[];
    qrDataUrl: string;
  } | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [copiedSecret, setCopiedSecret] = useState(false);

  const loadSessions = useCallback(async () => {
    try {
      const res = await apiFetch<{ sessions: ActiveSessionInfo[] }>(
        "/api/auth/sessions",
      );
      setSessions(res.sessions);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const start2FA = async () => {
    try {
      const res = await apiFetch<{
        secret: string;
        otpauthUri: string;
        recoveryCodes: string[];
      }>("/api/auth/2fa/setup", {
        method: "POST",
      });
      const qrDataUrl = await QRCode.toDataURL(res.otpauthUri, {
        width: 180,
        margin: 1,
        color: { dark: "#0B0E11", light: "#F3F4F6" },
      });
      setSetupData({ ...res, qrDataUrl });
      setVerifyCode("");
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Unable to start 2FA setup.",
        "danger",
      );
    }
  };

  const confirm2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/auth/2fa/enable", {
        method: "POST",
        body: JSON.stringify({ code: verifyCode }),
      });
      onUserUpdated({ twoFactorEnabled: true });
      setSetupData(null);
      setVerifyCode("");
      onToast("TOTP 2FA enabled! Save your recovery codes safely.", "success");
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Invalid verification code.",
        "danger",
      );
    }
  };

  const turnOff2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/auth/2fa/disable", {
        method: "POST",
        body: JSON.stringify({ code: disableCode }),
      });
      onUserUpdated({ twoFactorEnabled: false });
      setDisableCode("");
      onToast("2FA disabled for this account.", "warning");
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Could not disable 2FA.",
        "danger",
      );
    }
  };

  const revokeSession = async (jti: string) => {
    try {
      await apiFetch(`/api/auth/sessions/${jti}`, { method: "DELETE" });
      onToast("Session revoked immediately.", "warning");
      await loadSessions();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Revocation failed.",
        "danger",
      );
    }
  };

  const revokeOthers = async () => {
    try {
      const res = await apiFetch<{ revokedCount: number }>(
        "/api/auth/sessions/revoke-others",
        { method: "POST" },
      );
      onToast(`Signed out ${res.revokedCount} other session(s).`, "success");
      await loadSessions();
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Failed to revoke sessions.",
        "danger",
      );
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
      {/* TOTP / QR 2FA */}
      <section className={`xl:col-span-5 ${card} p-5 space-y-4`}>
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#10B981]" />
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              TOTP / QR Two-Factor Auth
            </h2>
          </div>
          <span
            className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded ${currentUser.twoFactorEnabled ? "bg-[#10B981]/15 text-[#10B981]" : "bg-[#F59E0B]/15 text-[#F59E0B]"}`}
          >
            {currentUser.twoFactorEnabled ? "ENABLED" : "OFF"}
          </span>
        </div>

        <p className="text-xs text-slate-500 dark:text-[#9CA3AF]">
          Works with Google Authenticator, 1Password, Authy, and Microsoft
          Authenticator (RFC 6238 SHA-1, 6 digits / 30s).
        </p>

        {!currentUser.twoFactorEnabled && !setupData && (
          <button
            type="button"
            onClick={() => void start2FA()}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] text-xs font-semibold cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" /> Set Up Authenticator QR Code
          </button>
        )}

        {setupData && (
          <div className="space-y-3 text-xs">
            <div className="flex flex-col sm:flex-row items-center gap-4 rounded-xl border border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] p-4">
              <img
                src={setupData.qrDataUrl}
                alt="TOTP QR Code"
                className="w-36 h-36 rounded-lg border border-[#232B35]"
              />
              <div className="space-y-2 min-w-0">
                <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  1. Scan with Authenticator App
                </div>
                <div className="font-mono text-[10.5px] break-all text-[#34D399]">
                  {setupData.secret}
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(setupData.secret);
                    setCopiedSecret(true);
                    window.setTimeout(() => setCopiedSecret(false), 1500);
                  }}
                  className="inline-flex items-center gap-1 text-[#10B981] font-medium cursor-pointer"
                >
                  {copiedSecret ? (
                    <Check className="w-3 h-3" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  {copiedSecret ? "Copied Secret" : "Copy Manual Key"}
                </button>
              </div>
            </div>

            <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3 space-y-1">
              <div className="font-semibold text-[#F59E0B]">
                Recovery Codes (save one-time backup codes)
              </div>
              <div className="grid grid-cols-3 gap-1.5 font-mono text-[10.5px] text-slate-800 dark:text-[#F3F4F6]">
                {setupData.recoveryCodes.map((c) => (
                  <span key={c}>{c}</span>
                ))}
              </div>
            </div>

            <form onSubmit={confirm2FA} className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                required
                maxLength={6}
                value={verifyCode}
                onChange={(e) =>
                  setVerifyCode(e.target.value.replace(/\D/g, "").slice(0, 6))
                }
                placeholder="Enter 6-digit code"
                className="flex-1 rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono tracking-widest text-sm"
              />
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-[#10B981] text-[#0B0E11] font-semibold cursor-pointer"
              >
                Verify &amp; Enable
              </button>
            </form>
          </div>
        )}

        {currentUser.twoFactorEnabled && (
          <form
            onSubmit={turnOff2FA}
            className="space-y-2.5 text-xs pt-2 border-t border-slate-200 dark:border-[#232B35]"
          >
            <div className="text-[#34D399] font-medium">
              2FA is actively protecting your sign-ins.
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                required
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                placeholder="6-digit code or recovery code"
                className="flex-1 rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 font-mono"
              />
              <button
                type="submit"
                className="px-3.5 py-2 rounded-lg border border-[#F97316]/45 text-[#F97316] font-semibold cursor-pointer"
              >
                Disable
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Active Sessions */}
      <section className={`xl:col-span-7 ${card} p-5 space-y-4`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
              Active Sessions &amp; Revocation (
              {sessions.filter((s) => !s.revoked).length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#9CA3AF]">
              Revoking a session immediately invalidates its Bearer token and
              disconnects its live WebSocket stream
            </p>
          </div>
          <button
            type="button"
            onClick={() => void revokeOthers()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#F97316]/45 text-[#F97316] hover:bg-[#F97316]/10 text-xs font-semibold cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out All Other Devices
          </button>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-[#232B35] text-xs">
          {sessions.map((s) => (
            <div
              key={s.jti}
              className="py-3 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="min-w-0">
                <div className="font-semibold text-slate-900 dark:text-[#F3F4F6] inline-flex items-center gap-2">
                  <span>{s.email}</span>
                  {s.isCurrent && (
                    <span className="font-mono text-[9.5px] px-1.5 py-0.5 rounded bg-[#10B981]/15 text-[#10B981]">
                      CURRENT
                    </span>
                  )}
                  {s.revoked && (
                    <span className="font-mono text-[9.5px] px-1.5 py-0.5 rounded bg-[#F97316]/15 text-[#F97316]">
                      REVOKED
                    </span>
                  )}
                </div>
                <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF] truncate max-w-md">
                  {s.ip} · {s.userAgent}
                </div>
                <div className="text-[10px] text-slate-400">
                  Last active: {new Date(s.lastActiveAt).toLocaleString()}
                </div>
              </div>
              {!s.revoked && !s.isCurrent && (
                <button
                  type="button"
                  onClick={() => void revokeSession(s.jti)}
                  className="px-2.5 py-1 rounded-md border border-[#F97316]/40 text-[#F97316] hover:bg-[#F97316]/10 text-[11px] font-medium cursor-pointer"
                >
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

/* ==================== 5. ADMIN USER ACTIVITY MONITOR ==================== */
type ActivityCategory =
  | "all"
  | "login"
  | "report"
  | "settings"
  | "rbac"
  | "response";

const ACTIVITY_CATEGORIES: Array<{ id: ActivityCategory; label: string }> = [
  { id: "all", label: "All Activity" },
  { id: "login", label: "Logins & 2FA" },
  { id: "report", label: "Report Downloads" },
  { id: "settings", label: "Settings & Policy" },
  { id: "rbac", label: "RBAC & Users" },
  { id: "response", label: "USB / Remote / Response" },
];

export function ActivityMonitorPanel({
  currentUser,
  onToast,
}: {
  currentUser: AuthUser;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}) {
  const canView = hasPermission(currentUser.role, "manage_users");
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [actors, setActors] = useState<
    Array<{
      id: string;
      username?: string;
      email: string;
      name: string;
      role: Role;
      active: boolean;
    }>
  >([]);
  const [selectedActor, setSelectedActor] = useState("all");
  const [category, setCategory] = useState<ActivityCategory>("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!canView) return;
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (selectedActor !== "all") params.set("actor", selectedActor);
      if (category !== "all") params.set("category", category);
      if (query.trim()) params.set("q", query.trim());
      const res = await apiFetch<{
        logs: AuditLogEntry[];
        users: Array<{
          id: string;
          username?: string;
          email: string;
          name: string;
          role: Role;
          active: boolean;
        }>;
      }>(`/api/rbac/activity?${params.toString()}`);
      setLogs(res.logs);
      setActors(res.users);
    } catch (err) {
      onToast(
        err instanceof Error ? err.message : "Unable to load activity logs.",
        "danger",
      );
    } finally {
      setLoading(false);
    }
  }, [canView, selectedActor, category, query, onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!canView) {
    return (
      <div className={`${card} p-6`}>
        <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-4 text-xs text-[#F59E0B]">
          Only Admins (Super Admin or Tenant Admin) can inspect
          organization-wide operator activity logs.
        </div>
      </div>
    );
  }

  const badgeTone = (action: string) => {
    const a = action.toUpperCase();
    if (
      a.includes("DEACTIVATED") ||
      a.includes("REMOVED") ||
      a.includes("ISOLATED") ||
      a.includes("BLACKLIST") ||
      a.includes("SHUTDOWN")
    ) {
      return "border-[#F97316]/45 bg-[#F97316]/12 text-[#EA580C] dark:text-[#F97316]";
    }
    if (
      a.includes("REPORT") ||
      a.includes("POLICY") ||
      a.includes("PASSWORD") ||
      a.includes("SETTINGS") ||
      a.includes("WARNING")
    ) {
      return "border-[#F59E0B]/45 bg-[#F59E0B]/12 text-[#D97706] dark:text-[#F59E0B]";
    }
    return "border-[#10B981]/35 bg-[#10B981]/10 text-[#059669] dark:text-[#34D399]";
  };

  return (
    <section className={`${card} overflow-hidden`}>
      <div className="p-5 border-b border-slate-200 dark:border-[#232B35] space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#10B981]" />
            <div>
              <h2 className="font-display text-sm font-bold text-slate-900 dark:text-[#F3F4F6]">
                Operator Activity Monitor ({logs.length} events)
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                Track logins, report downloads, settings changes, password
                resets, RBAC edits &amp; containment actions
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#232B35] text-xs font-medium text-slate-700 dark:text-[#F3F4F6] hover:border-[#10B981] cursor-pointer disabled:opacity-50"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-[#10B981] ${loading ? "animate-spin" : ""}`}
            />
            Refresh
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search user, action, target, IP or file name..."
              className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] pl-8 pr-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
            />
          </div>
          <select
            value={selectedActor}
            onChange={(e) => setSelectedActor(e.target.value)}
            aria-label="Filter by user"
            className="rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3 py-2 text-xs text-slate-900 dark:text-[#F3F4F6]"
          >
            <option value="all">All Operators</option>
            {actors.map((a) => (
              <option key={a.id} value={a.email}>
                {a.name} ({a.username ? `@${a.username}` : a.email})
                {!a.active ? " [Inactive]" : ""}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {ACTIVITY_CATEGORIES.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setCategory(c.id)}
              className={`px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer transition-colors ${
                category === c.id
                  ? "border-[#10B981] bg-[#10B981]/15 text-[#059669] dark:text-[#34D399]"
                  : "border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF] hover:border-[#34D399]/50"
              }`}
            >
              {c.label}
            </button>
          ))}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-[#0B0E11]/80 border-b border-slate-200 dark:border-[#232B35] text-[10.5px] font-mono uppercase tracking-wider text-slate-500 dark:text-[#9CA3AF]">
            <tr>
              <th className="px-4 py-2.5">Time</th>
              <th className="px-4 py-2.5">Operator</th>
              <th className="px-4 py-2.5">Action</th>
              <th className="px-4 py-2.5">Target</th>
              <th className="px-4 py-2.5">Detail</th>
              <th className="px-4 py-2.5">IP</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-[#232B35]">
            {logs.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  className="px-4 py-8 text-center text-slate-500 dark:text-[#9CA3AF]"
                >
                  No activity entries match your current filters.
                </td>
              </tr>
            ) : (
              logs.map((entry) => (
                <tr
                  key={entry.id}
                  className="hover:bg-slate-50/70 dark:hover:bg-[#0B0E11]/40 transition-colors"
                >
                  <td className="px-4 py-2.5 font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF] whitespace-nowrap tabular-nums">
                    {new Date(entry.timestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <div className="font-medium text-slate-900 dark:text-[#F3F4F6]">
                      {entry.actorEmail}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500 dark:text-[#9CA3AF]">
                      {ROLE_LABELS[entry.actorRole] ?? entry.actorRole}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <span
                      className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${badgeTone(entry.action)}`}
                    >
                      {entry.action}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 dark:text-[#F3F4F6] whitespace-nowrap">
                    {entry.target}
                  </td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-[#9CA3AF] max-w-md">
                    {entry.detail}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[10.5px] text-slate-500 dark:text-[#9CA3AF] whitespace-nowrap tabular-nums">
                    {entry.ip}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
