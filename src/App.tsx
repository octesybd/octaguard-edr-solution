import React, {
  Suspense,
  lazy,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Activity,
  ArrowRight,
  BellRing,
  CheckCircle2,
  Info,
  KeyRound,
  Settings2,
  Type,
  Users,
  X,
} from "lucide-react";
import type {
  AuthUser,
  Endpoint,
  Organization,
  WorkspaceSnapshot,
} from "./types";
import { apiFetch, getSessionToken, setSessionToken } from "./lib/api";
import {
  loadAudioPreferences,
  playAlertChime,
  playUiSound,
  saveAudioPreferences,
  setMasterVolume,
  startAmbientMusic,
  stopAmbientMusic,
} from "./lib/audio";
import { canAccessMenu, hasPermission } from "./lib/rbac";
import {
  saveOrgPolicyCloud,
  saveUserPreferenceCloud,
  signOutFirebase,
} from "./lib/firebase";
import { OctaGuardIcon, OctaLoader } from "./components/OctaGuardLogo";
import {
  ALL_MODULES,
  FloatingCommandDock,
  ModuleLauncherOverlay,
  SpotlightPalette,
  type NavView,
  type PaletteResult,
} from "./components/CommandNavigation";
import { FloatingUtilities } from "./components/FloatingUtilities";
import { LoginScreen } from "./components/LoginScreen";
import { EnrollPortal } from "./components/EnrollPortal";
import { EnrollmentModal } from "./components/EnrollmentModal";
import { AddEndpointModal } from "./components/AddEndpointModal";
import { BulkImportModal } from "./components/BulkImportModal";
import { SendWarningModal } from "./components/SendWarningModal";
import { AboutModal, APP_VERSION } from "./components/AboutModal";
import {
  OfflineIndicator,
  PWAInstallButton,
} from "./components/PWAInstallButton";
import { OverviewModule } from "./components/modules/OverviewModule";
import type { FontVibe } from "./components/modules/AuditReportsModule";

// Lazy-load secondary & heavy export modules (xlsx/jspdf/pptxgenjs) for instant initial paint
const NetworkModule = lazy(() =>
  import("./components/modules/NetworkModule").then((m) => ({
    default: m.NetworkModule,
  })),
);
const EndpointsModule = lazy(() =>
  import("./components/modules/EndpointsModule").then((m) => ({
    default: m.EndpointsModule,
  })),
);
const UsbControlModule = lazy(() =>
  import("./components/modules/UsbControlModule").then((m) => ({
    default: m.UsbControlModule,
  })),
);
const WebBlockerModule = lazy(() =>
  import("./components/modules/WebBlockerModule").then((m) => ({
    default: m.WebBlockerModule,
  })),
);
const RemoteControlModule = lazy(() =>
  import("./components/modules/RemoteControlModule").then((m) => ({
    default: m.RemoteControlModule,
  })),
);
const AuditReportsModule = lazy(() =>
  import("./components/modules/AuditReportsModule").then((m) => ({
    default: m.AuditReportsModule,
  })),
);
const RbacPanel = lazy(() =>
  import("./components/EnterpriseAdminPanels").then((m) => ({
    default: m.RbacPanel,
  })),
);
const ActivityMonitorPanel = lazy(() =>
  import("./components/EnterpriseAdminPanels").then((m) => ({
    default: m.ActivityMonitorPanel,
  })),
);
const AuthSecurityPanel = lazy(() =>
  import("./components/EnterpriseAdminPanels").then((m) => ({
    default: m.AuthSecurityPanel,
  })),
);

type UsersSettingsTab = "users" | "activity" | "security" | "settings";

const SETTINGS_FONT_VIBES: Array<{
  id: FontVibe;
  title: string;
  stack: string;
  desc: string;
}> = [
  {
    id: "enterprise",
    title: "Industrial Precision (Default)",
    stack: "Plus Jakarta Sans · IBM Plex Mono",
    desc: "High-tech SOC command deck with zero-vs-O disambiguation & crisp tabular numerals.",
  },
  {
    id: "tactical",
    title: "Clean Swiss Engineering",
    stack: "Geist · Geist Mono",
    desc: "Modern balanced enterprise SaaS aesthetic with crisp monospace telemetry.",
  },
  {
    id: "soc",
    title: "Geometric Minimalist",
    stack: "IBM Plex Sans · Fira Code",
    desc: "IBM enterprise security vibe tailored for long audit logs and incident triage.",
  },
];

interface UsersSettingsModuleProps {
  currentUser: AuthUser;
  organizations: Organization[];
  activeOrgId: string;
  initialTab?: UsersSettingsTab;
  fontVibe: FontVibe;
  onChangeFontVibe: (vibe: FontVibe) => void;
  onUserUpdated: (patch: Partial<AuthUser>) => void;
  onRefresh: () => void;
  onNavigate: (view: string) => void;
  onToast: (msg: string, tone?: "success" | "warning" | "danger") => void;
}

function UsersSettingsModule({
  currentUser,
  organizations,
  activeOrgId,
  initialTab = "users",
  fontVibe,
  onChangeFontVibe,
  onUserUpdated,
  onRefresh,
  onNavigate,
  onToast,
}: UsersSettingsModuleProps) {
  const canManageUsers = hasPermission(currentUser.role, "manage_users");
  const canEditPolicy = hasPermission(currentUser.role, "manage_policies");

  const [tab, setTab] = useState<UsersSettingsTab>(initialTab);
  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const policyOrg = useMemo(
    () => organizations.find((o) => o.id === activeOrgId) ?? organizations[0],
    [organizations, activeOrgId],
  );

  const [whiteLabel, setWhiteLabel] = useState(
    policyOrg?.policy.whiteLabelName ?? "OctaGuard SOC",
  );
  const [usbDefault, setUsbDefault] = useState<"block_all" | "audit_only">(
    policyOrg?.policy.usbDefaultPolicy ?? "block_all",
  );
  const [autoIsolate, setAutoIsolate] = useState(
    policyOrg?.policy.autoIsolateCritical ?? true,
  );
  const [accent, setAccent] = useState<"emerald" | "cyan" | "sky">(
    policyOrg?.policy.accentColor ?? "emerald",
  );
  const [savingPolicy, setSavingPolicy] = useState(false);

  useEffect(() => {
    if (!policyOrg) return;
    setWhiteLabel(policyOrg.policy.whiteLabelName);
    setUsbDefault(policyOrg.policy.usbDefaultPolicy);
    setAutoIsolate(policyOrg.policy.autoIsolateCritical);
    setAccent(policyOrg.policy.accentColor);
  }, [policyOrg]);

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyOrg) return;
    setSavingPolicy(true);
    try {
      await apiFetch(`/api/orgs/${policyOrg.id}/policy`, {
        method: "PATCH",
        body: JSON.stringify({
          whiteLabelName: whiteLabel,
          usbDefaultPolicy: usbDefault,
          autoIsolateCritical: autoIsolate,
          accentColor: accent,
        }),
      });
      void saveOrgPolicyCloud({
        orgId: policyOrg.id,
        usbDefaultPolicy: usbDefault,
        whiteLabelName: whiteLabel,
        accentColor: accent,
        autoIsolateCritical: autoIsolate,
      }).catch(() => {});
      onRefresh();
      onToast(`Saved workspace settings for ${policyOrg.name}`, "success");
    } catch (err) {
      onToast(
        err instanceof Error
          ? err.message
          : "Failed to save workspace settings.",
        "danger",
      );
    } finally {
      setSavingPolicy(false);
    }
  };

  const tabs: Array<{
    id: UsersSettingsTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    { id: "users", label: "Users & RBAC", icon: Users },
    { id: "activity", label: "Activity Monitor", icon: Activity },
    { id: "security", label: "2FA & Sessions", icon: KeyRound },
    { id: "settings", label: "Workspace Settings", icon: Settings2 },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-[#F3F4F6]">
            Users, Access Control &amp; Settings
          </h1>
          <p className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-1">
            Provision operators with custom IDs, strict passwords, menu
            permissions, active/inactive status &amp; full activity monitoring
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#14191F] border border-slate-200 dark:border-[#232B35] w-fit max-w-full">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                  active
                    ? "bg-white dark:bg-[#0B0E11] text-slate-900 dark:text-[#F3F4F6] shadow-sm"
                    : "text-slate-600 dark:text-[#9CA3AF] hover:text-slate-900 dark:hover:text-[#F3F4F6]"
                }`}
              >
                <Icon className="w-3.5 h-3.5 text-[#10B981]" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {tab === "users" && (
        <RbacPanel
          currentUser={currentUser}
          organizations={organizations}
          activeOrgId={activeOrgId}
          onToast={onToast}
        />
      )}

      {tab === "activity" && (
        <ActivityMonitorPanel currentUser={currentUser} onToast={onToast} />
      )}

      {tab === "security" && (
        <AuthSecurityPanel
          currentUser={currentUser}
          onUserUpdated={onUserUpdated}
          onToast={onToast}
        />
      )}

      {tab === "settings" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <form
            onSubmit={handleSavePolicy}
            className="xl:col-span-7 rounded-xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] p-6 space-y-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F4F6]">
                  Organization Policy &amp; Branding
                </h2>
                <p className="text-xs text-slate-500 dark:text-[#9CA3AF] mt-0.5">
                  Editing defaults for{" "}
                  <span className="font-semibold text-[#10B981]">
                    {policyOrg?.name ?? "Workspace"}
                  </span>
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate("audit")}
                className="inline-flex items-center gap-1 text-[11px] font-mono text-[#10B981] hover:underline cursor-pointer"
              >
                Reports &amp; Automation <ArrowRight className="w-3 h-3" />
              </button>
            </div>

            <div className="space-y-4 text-xs">
              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5">
                  White-Label Console Name
                </label>
                <input
                  type="text"
                  disabled={!canEditPolicy}
                  value={whiteLabel}
                  onChange={(e) => setWhiteLabel(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F4F6] disabled:opacity-60"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5">
                  Default USB Quarantine Policy
                </label>
                <select
                  disabled={!canEditPolicy}
                  value={usbDefault}
                  onChange={(e) =>
                    setUsbDefault(e.target.value as "block_all" | "audit_only")
                  }
                  className="w-full rounded-lg border border-slate-300 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] px-3.5 py-2.5 text-sm text-slate-900 dark:text-[#F3F4F6] disabled:opacity-60"
                >
                  <option value="block_all">
                    Block All by Default (Zero-Trust)
                  </option>
                  <option value="audit_only">
                    Audit Only (Alert Without Holding)
                  </option>
                </select>
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-[#F3F4F6] mb-1.5">
                  Accent Palette
                </label>
                <div className="flex gap-2">
                  {(["emerald", "cyan", "sky"] as const).map((c) => (
                    <button
                      key={c}
                      type="button"
                      disabled={!canEditPolicy}
                      onClick={() => setAccent(c)}
                      className={`px-3.5 py-2 rounded-lg border capitalize cursor-pointer disabled:opacity-60 ${
                        accent === c
                          ? "border-[#10B981] bg-[#10B981]/15 text-[#10B981] dark:text-[#34D399] font-semibold"
                          : "border-slate-200 dark:border-[#232B35] text-slate-600 dark:text-[#9CA3AF]"
                      }`}
                    >
                      {c}
                    </button>
                  ))}
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-slate-700 dark:text-[#F3F4F6] cursor-pointer pt-1">
                <input
                  type="checkbox"
                  disabled={!canEditPolicy}
                  checked={autoIsolate}
                  onChange={(e) => setAutoIsolate(e.target.checked)}
                  className="accent-[#10B981]"
                />
                <span>
                  Automatically isolate endpoints on critical ransomware alert
                </span>
              </label>
            </div>

            {canEditPolicy ? (
              <button
                type="submit"
                disabled={savingPolicy}
                className="px-5 py-2.5 rounded-lg bg-[#10B981] hover:bg-[#34D399] text-[#0B0E11] text-xs font-semibold disabled:opacity-60 cursor-pointer"
              >
                {savingPolicy ? "Saving..." : "Save Workspace Settings"}
              </button>
            ) : (
              <div className="rounded-lg border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-3.5 py-2 text-xs text-[#F59E0B]">
                Read-only view — Admin permissions are required to update
                organization policy.
              </div>
            )}

            {canManageUsers && (
              <div className="pt-3 border-t border-slate-200 dark:border-[#232B35] text-[11px] text-slate-500 dark:text-[#9CA3AF]">
                All settings updates, report downloads, operator logins,
                password resets, and RBAC changes are logged automatically in
                the{" "}
                <button
                  type="button"
                  onClick={() => setTab("activity")}
                  className="text-[#10B981] hover:underline font-medium cursor-pointer"
                >
                  Activity Monitor
                </button>
                .
              </div>
            )}
          </form>

          <section className="xl:col-span-5 rounded-xl border border-slate-200 dark:border-[#232B35] bg-white dark:bg-[#14191F] p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Type className="w-4 h-4 text-[#10B981]" />
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F4F6]">
                Interface Typography Vibe
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-[#9CA3AF]">
              Choose your preferred open-source font pair with crisp tabular
              numbers and readable audit logs.
            </p>
            <div className="space-y-2.5">
              {SETTINGS_FONT_VIBES.map((v) => {
                const active = fontVibe === v.id;
                return (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => onChangeFontVibe(v.id)}
                    className={`w-full text-left rounded-xl border p-3.5 transition-all cursor-pointer ${
                      active
                        ? "border-[#10B981] bg-[#10B981]/10"
                        : "border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11] hover:border-[#34D399]/60"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display text-sm font-semibold text-slate-900 dark:text-[#F3F4F6]">
                        {v.title}
                      </span>
                      {active && (
                        <CheckCircle2 className="w-4 h-4 text-[#10B981]" />
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-[#34D399] mt-0.5">
                      {v.stack}
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-[#9CA3AF] mt-1">
                      {v.desc}
                    </p>
                  </button>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
const AnalyticsView = lazy(() =>
  import("./components/modules/SecurityModules").then((m) => ({
    default: m.AnalyticsView,
  })),
);
const ConfigAssessmentView = lazy(() =>
  import("./components/modules/SecurityModules").then((m) => ({
    default: m.ConfigAssessmentView,
  })),
);
const EmailMonitoringView = lazy(() =>
  import("./components/modules/SecurityModules").then((m) => ({
    default: m.EmailMonitoringView,
  })),
);
const FimMonitorView = lazy(() =>
  import("./components/modules/SecurityModules").then((m) => ({
    default: m.FimMonitorView,
  })),
);
const MitreHuntingView = lazy(() =>
  import("./components/modules/SecurityModules").then((m) => ({
    default: m.MitreHuntingView,
  })),
);
const ThreatDefenseView = lazy(() =>
  import("./components/modules/SecurityModules").then((m) => ({
    default: m.ThreatDefenseView,
  })),
);

function ModuleSkeleton() {
  return (
    <div
      className="space-y-4 animate-pulse"
      aria-busy="true"
      aria-label="Loading module"
    >
      <div className="h-24 rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white/60 dark:bg-[#11161C]/70" />
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="h-40 rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white/60 dark:bg-[#11161C]/70" />
        <div className="h-40 rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white/60 dark:bg-[#11161C]/70" />
        <div className="h-40 rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white/60 dark:bg-[#11161C]/70" />
      </div>
    </div>
  );
}

interface ToastItem {
  id: string;
  title?: string;
  message: string;
  tone: "success" | "warning" | "danger";
}

export default function App() {
  const [booting, setBooting] = useState(true);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [fontVibe, setFontVibe] = useState<FontVibe>("enterprise");
  const [user, setUser] = useState<AuthUser | null>(null);
  const [snapshot, setSnapshot] = useState<WorkspaceSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeView, setActiveView] = useState<NavView>("overview");
  const [activeOrgId, setActiveOrgId] = useState<string>("all");
  const [launcherOpen, setLauncherOpen] = useState(false);
  const [spotlightOpen, setSpotlightOpen] = useState(false);
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [addEndpointOpen, setAddEndpointOpen] = useState(false);
  const [bulkImportOpen, setBulkImportOpen] = useState(false);
  const [editingEndpoint, setEditingEndpoint] = useState<Endpoint | null>(null);
  const [warningOpen, setWarningOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [warningTargetEpId, setWarningTargetEpId] = useState<string | null>(
    null,
  );
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifTab, setNotifTab] = useState<"alerts" | "messages">("alerts");
  const initialAudio = useMemo(() => loadAudioPreferences(), []);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(
    initialAudio.soundEnabled,
  );
  const [ambientEnabled, setAmbientEnabled] = useState<boolean>(
    initialAudio.ambientEnabled,
  );
  const [audioVolume, setAudioVolume] = useState<number>(initialAudio.volume);
  const [wsConnected, setWsConnected] = useState(false);
  const [simulatorBusy, setSimulatorBusy] = useState<string | null>(null);
  const [remoteTargetId, setRemoteTargetId] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [globalQuery, setGlobalQuery] = useState("");
  const [alertsSeenCount, setAlertsSeenCount] = useState(0);

  const seenEventIdsRef = useRef<Set<string>>(new Set());
  const soundEnabledRef = useRef(soundEnabled);
  soundEnabledRef.current = soundEnabled;

  // Clean up ambient synth on unmount
  useEffect(() => {
    return () => stopAmbientMusic();
  }, []);

  // Fast boot sequence loader BEFORE login screen on refresh
  useEffect(() => {
    const timer = window.setTimeout(() => setBooting(false), 950);
    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") root.classList.add("dark");
    else root.classList.remove("dark");
  }, [theme]);

  useEffect(() => {
    document.documentElement.setAttribute("data-font-vibe", fontVibe);
  }, [fontVibe]);

  // Global keyboard shortcuts: Ctrl/Cmd+S (Global Search), Ctrl/Cmd+G (Module Launcher), Escape
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        setSpotlightOpen((prev) => !prev);
        setLauncherOpen(false);
        setNotifOpen(false);
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "g") {
        e.preventDefault();
        setLauncherOpen((prev) => !prev);
        setSpotlightOpen(false);
        setNotifOpen(false);
      } else if (e.key === "Escape") {
        setSpotlightOpen(false);
        setLauncherOpen(false);
        setNotifOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Scroll smoothly to top when switching views
  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, [activeView]);

  const pushToast = useCallback(
    (message: string, tone: ToastItem["tone"] = "success", title?: string) => {
      const id = `${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [{ id, title, message, tone }, ...prev].slice(0, 4));
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 5200);
    },
    [],
  );

  const loadWorkspace = useCallback(async () => {
    if (!getSessionToken()) return;
    try {
      const data = await apiFetch<WorkspaceSnapshot>("/api/workspace");
      setSnapshot(data);
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Unable to load workspace.",
        "danger",
      );
    }
  }, [pushToast]);

  const handleAuthenticated = useCallback(
    async (authedUser: AuthUser) => {
      setUser(authedUser);
      setActiveOrgId(
        authedUser.role === "super_admin" ? "all" : (authedUser.orgId ?? "all"),
      );
      setLoading(true);
      await loadWorkspace();
      window.setTimeout(() => setLoading(false), 750);
      pushToast(`Signed in as ${authedUser.name}`, "success");
    },
    [loadWorkspace, pushToast],
  );

  // Real-time WebSocket control plane sync + live admin warnings
  useEffect(() => {
    if (!user) return;
    const token = getSessionToken();
    if (!token) return;

    let ws: WebSocket | null = null;
    let closedByUs = false;
    let reconnectTimer: number | null = null;

    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}&orgId=${encodeURIComponent(activeOrgId)}`;
      ws = new WebSocket(url);

      ws.onopen = () => setWsConnected(true);
      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data as string) as {
            type: string;
            eventId?: string;
            payload?: Record<string, unknown>;
          };
          if (msg.eventId) {
            if (seenEventIdsRef.current.has(msg.eventId)) return;
            seenEventIdsRef.current.add(msg.eventId);
          }

          if (msg.type === "usb:alert" && msg.payload) {
            const devName =
              typeof msg.payload["deviceName"] === "string"
                ? msg.payload["deviceName"]
                : "Unknown USB";
            const host =
              typeof msg.payload["endpointHostname"] === "string"
                ? msg.payload["endpointHostname"]
                : "";
            pushToast(`${devName} on ${host}`, "warning", "USB Quarantined");
            if (soundEnabledRef.current) playAlertChime("critical");
            void loadWorkspace();
          } else if (msg.type === "threat:alert" && msg.payload) {
            const title =
              typeof msg.payload["title"] === "string"
                ? msg.payload["title"]
                : "Security Alert";
            const detail =
              typeof msg.payload["detail"] === "string"
                ? msg.payload["detail"]
                : "";
            pushToast(detail, "danger", title);
            if (soundEnabledRef.current) playAlertChime("high");
            void loadWorkspace();
          } else if (msg.type === "admin:warning" && msg.payload) {
            const title =
              typeof msg.payload["title"] === "string"
                ? msg.payload["title"]
                : "Admin Warning";
            const text =
              typeof msg.payload["message"] === "string"
                ? msg.payload["message"]
                : "";
            const sev = msg.payload["severity"];
            const target =
              typeof msg.payload["targetHostname"] === "string"
                ? msg.payload["targetHostname"]
                : "All Org Users";
            pushToast(
              `${target}: ${text}`,
              sev === "critical"
                ? "danger"
                : sev === "warning"
                  ? "warning"
                  : "success",
              title,
            );
            if (soundEnabledRef.current)
              playAlertChime(sev === "critical" ? "critical" : "high");
            void loadWorkspace();
          } else if (
            msg.type === "workspace:sync" ||
            msg.type === "heartbeat:flushed" ||
            msg.type === "telemetry:new"
          ) {
            void loadWorkspace();
          }
        } catch {
          // ignore malformed frame
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!closedByUs) reconnectTimer = window.setTimeout(connect, 2500);
      };
    };

    connect();
    return () => {
      closedByUs = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [user, activeOrgId, loadWorkspace, pushToast]);

  const handleToggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    void saveUserPreferenceCloud({
      theme: next,
      soundEnabled,
      selectedOrgId: activeOrgId,
    }).catch(() => {});
  };

  const handleToggleSound = useCallback(() => {
    setSoundEnabled((prev) => {
      const next = !prev;
      saveAudioPreferences({
        soundEnabled: next,
        ambientEnabled,
        volume: audioVolume,
      });
      if (next) playUiSound("toggle");
      void saveUserPreferenceCloud({
        theme,
        soundEnabled: next,
        selectedOrgId: activeOrgId,
      }).catch(() => {});
      return next;
    });
  }, [activeOrgId, ambientEnabled, audioVolume, theme]);

  const handleToggleAmbient = useCallback(() => {
    setAmbientEnabled((prev) => {
      const next = !prev;
      saveAudioPreferences({
        soundEnabled,
        ambientEnabled: next,
        volume: audioVolume,
      });
      if (next) startAmbientMusic();
      else stopAmbientMusic();
      return next;
    });
  }, [audioVolume, soundEnabled]);

  const handleChangeVolume = useCallback(
    (vol: number) => {
      const clamped = Math.max(0, Math.min(1, vol));
      setAudioVolume(clamped);
      setMasterVolume(clamped);
      saveAudioPreferences({ soundEnabled, ambientEnabled, volume: clamped });
    },
    [ambientEnabled, soundEnabled],
  );

  const handleLogout = () => {
    const token = getSessionToken();
    if (token) {
      void apiFetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    }
    setSessionToken(null);
    setUser(null);
    setSnapshot(null);
    setWsConnected(false);
    setLauncherOpen(false);
    setSpotlightOpen(false);
    stopAmbientMusic();
    void signOutFirebase().catch(() => {});
  };

  const handleUserUpdated = useCallback((patch: Partial<AuthUser>) => {
    setUser((prev) => (prev ? { ...prev, ...patch } : prev));
  }, []);

  const handleSimulate = async (
    scenario: "usb" | "rogue" | "phishing" | "cve",
  ) => {
    setSimulatorBusy(scenario);
    try {
      await apiFetch("/api/simulator/trigger", {
        method: "POST",
        body: JSON.stringify({ scenario, orgId: activeOrgId }),
      });
      await loadWorkspace();
      if (scenario === "cve") {
        pushToast(
          "New simulated CVE vulnerability added to fleet.",
          "warning",
          "CVE Alert",
        );
      }
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Simulation failed.",
        "danger",
      );
    } finally {
      setSimulatorBusy(null);
    }
  };

  const runQuickAction = (
    action: "add-endpoint" | "send-warning" | "enroll" | "sim-usb",
  ) => {
    if (action === "add-endpoint") setAddEndpointOpen(true);
    else if (action === "send-warning") {
      setWarningTargetEpId(null);
      setWarningOpen(true);
    } else if (action === "enroll") setEnrollOpen(true);
    else if (action === "sim-usb") void handleSimulate("usb");
  };

  const organizations = snapshot?.organizations ?? [];
  const activeOrg =
    activeOrgId === "all"
      ? null
      : (organizations.find((o) => o.id === activeOrgId) ?? null);
  const filterByOrg = useCallback(
    <T extends { orgId: string }>(items: T[]) =>
      activeOrgId === "all"
        ? items
        : items.filter((item) => item.orgId === activeOrgId),
    [activeOrgId],
  );

  const visibleOrgs = activeOrg ? [activeOrg] : organizations;
  const visibleEndpoints = useMemo(
    () => filterByOrg(snapshot?.endpoints ?? []),
    [filterByOrg, snapshot?.endpoints],
  );
  const visibleNetwork = useMemo(
    () => filterByOrg(snapshot?.networkDevices ?? []),
    [filterByOrg, snapshot?.networkDevices],
  );
  const visibleVulns = useMemo(
    () => filterByOrg(snapshot?.vulnerabilities ?? []),
    [filterByOrg, snapshot?.vulnerabilities],
  );
  const visibleUsb = useMemo(
    () => filterByOrg(snapshot?.usbEvents ?? []),
    [filterByOrg, snapshot?.usbEvents],
  );
  const visibleUsbRules = useMemo(
    () => filterByOrg(snapshot?.usbSerialRules ?? []),
    [filterByOrg, snapshot?.usbSerialRules],
  );
  const visibleWebRules = useMemo(
    () => filterByOrg(snapshot?.webRules ?? []),
    [filterByOrg, snapshot?.webRules],
  );
  const visibleFeeds = useMemo(
    () => filterByOrg(snapshot?.threatFeeds ?? []),
    [filterByOrg, snapshot?.threatFeeds],
  );
  const visibleTelemetry = useMemo(
    () => filterByOrg(snapshot?.telemetryEvents ?? []),
    [filterByOrg, snapshot?.telemetryEvents],
  );
  const visibleMessages = useMemo(
    () => filterByOrg(snapshot?.adminMessages ?? []),
    [filterByOrg, snapshot?.adminMessages],
  );
  const visibleAudit = useMemo(
    () => filterByOrg(snapshot?.auditLogs ?? []),
    [filterByOrg, snapshot?.auditLogs],
  );

  const canAccessView = useCallback(
    (view: NavView) =>
      user ? canAccessMenu(user.role, user.allowedMenus, view) : false,
    [user],
  );

  // If the signed-in operator loses access to the current view, jump to their first allowed module
  useEffect(() => {
    if (!user) return;
    if (!canAccessMenu(user.role, user.allowedMenus, activeView)) {
      const firstAllowed = ALL_MODULES.find((m) =>
        canAccessMenu(user.role, user.allowedMenus, m.view),
      );
      if (firstAllowed) {
        setActiveView(firstAllowed.view);
      }
    }
  }, [activeView, user]);

  // Spotlight search results across modules, endpoints, CVEs, LAN, USB, web rules & actions
  const paletteResults = useMemo<PaletteResult[]>(() => {
    const q = globalQuery.trim().toLowerCase();
    const allowedModules = ALL_MODULES.filter((m) => canAccessView(m.view));
    if (!q) {
      return [
        {
          id: "act-ep",
          group: "Action",
          title: "Add Static Endpoint",
          subtitle: "Register IP, Hostname, MAC ID & OS",
          action: "add-endpoint",
          accent: "emerald",
        },
        {
          id: "act-warn",
          group: "Action",
          title: "Send Live Warning Message",
          subtitle: "Alert a user or broadcast to organization",
          action: "send-warning",
          accent: "amber",
        },
        {
          id: "act-enroll",
          group: "Action",
          title: "Enroll Cross-Platform Agent",
          subtitle: "Generate 24h pairing key & installer command",
          action: "enroll",
          accent: "emerald",
        },
        ...allowedModules.slice(0, 4).map((m) => ({
          id: `mod-${m.view}`,
          group: "Module",
          title: m.label,
          subtitle: m.description,
          view: m.view,
          accent: "emerald" as const,
        })),
      ];
    }

    const out: PaletteResult[] = [];

    if ("add endpoint static ip mac".includes(q)) {
      out.push({
        id: "act-ep",
        group: "Action",
        title: "Add Static Endpoint",
        subtitle: "Register IP, Hostname, MAC ID & OS",
        action: "add-endpoint",
        accent: "emerald",
      });
    }
    if ("warn alert message notify broadcast".includes(q)) {
      out.push({
        id: "act-warn",
        group: "Action",
        title: "Send Live Warning Message",
        subtitle: "Alert a user or broadcast to organization",
        action: "send-warning",
        accent: "amber",
      });
    }

    allowedModules.forEach((m) => {
      if (
        m.label.toLowerCase().includes(q) ||
        m.description.toLowerCase().includes(q) ||
        m.view.includes(q)
      ) {
        out.push({
          id: `m-${m.view}`,
          group: "Module",
          title: m.label,
          subtitle: m.description,
          view: m.view,
          accent: "emerald",
        });
      }
    });

    if (canAccessView("endpoints")) {
      visibleEndpoints.forEach((ep) => {
        if (
          ep.hostname.toLowerCase().includes(q) ||
          ep.ip.includes(q) ||
          ep.mac.toLowerCase().includes(q) ||
          ep.loggedInUser.toLowerCase().includes(q)
        ) {
          out.push({
            id: `ep-${ep.id}`,
            group: "Endpoint",
            title: ep.hostname,
            subtitle: `${ep.ip} · ${ep.mac} · ${ep.loggedInUser}`,
            view: "endpoints",
            accent: ep.status === "isolated" ? "orange" : "emerald",
          });
        }
      });

      visibleVulns.forEach((v) => {
        if (
          v.cveId.toLowerCase().includes(q) ||
          v.title.toLowerCase().includes(q) ||
          v.endpointHostname.toLowerCase().includes(q)
        ) {
          out.push({
            id: `cve-${v.id}`,
            group: "CVE",
            title: `${v.cveId} — ${v.endpointHostname}`,
            subtitle: v.title,
            view: "endpoints",
            accent: v.severity === "critical" ? "orange" : "amber",
          });
        }
      });
    }

    if (canAccessView("network")) {
      visibleNetwork.forEach((d) => {
        if (
          d.hostname.toLowerCase().includes(q) ||
          d.ip.includes(q) ||
          d.mac.toLowerCase().includes(q)
        ) {
          out.push({
            id: `nd-${d.id}`,
            group: "Network",
            title: `${d.hostname} (${d.ip})`,
            subtitle: `${d.mac} · ${d.vendor}`,
            view: "network",
            accent: d.rogue ? "orange" : "emerald",
          });
        }
      });
    }

    if (canAccessView("usb")) {
      visibleUsb.forEach((u) => {
        if (
          u.deviceName.toLowerCase().includes(q) ||
          u.serialNumber.toLowerCase().includes(q)
        ) {
          out.push({
            id: `usb-${u.id}`,
            group: "USB",
            title: u.deviceName,
            subtitle: `${u.endpointHostname} · SN ${u.serialNumber}`,
            view: "usb",
            accent: u.status === "pending" ? "orange" : "amber",
          });
        }
      });
    }

    return out.slice(0, 12);
  }, [
    canAccessView,
    globalQuery,
    visibleEndpoints,
    visibleVulns,
    visibleNetwork,
    visibleUsb,
  ]);

  // 0) Public zero-install /enroll PWA onboarding portal
  if (
    typeof window !== "undefined" &&
    window.location.pathname.replace(/\/+$/, "") === "/enroll"
  ) {
    return (
      <>
        <EnrollPortal />
        <OfflineIndicator />
      </>
    );
  }

  // 1) Initial boot loader BEFORE login page on refresh
  if (booting) {
    return (
      <OctaLoader
        fullScreen
        cycleMessages
        label="OctaGuard Command Console"
        size={156}
      />
    );
  }

  // 2) Login Screen (animated node constellation canvas, zero square boxes)
  if (!user) {
    return (
      <>
        <LoginScreen
          theme={theme}
          onToggleTheme={handleToggleTheme}
          onAuthenticated={handleAuthenticated}
        />
        <OfflineIndicator />
      </>
    );
  }

  // 3) Post-login transition loader
  if (loading || !snapshot) {
    return (
      <OctaLoader
        fullScreen
        label="Securing OctaGuard Workspace"
        sublabel="Syncing endpoints, MITRE telemetry & policies..."
        size={148}
      />
    );
  }

  const canManage = hasPermission(user.role, "manage_endpoints");
  const activeMeta =
    ALL_MODULES.find((m) => m.view === activeView) ?? ALL_MODULES[0]!;
  const pendingUsbCount = visibleUsb.filter(
    (u) => u.status === "pending",
  ).length;
  const criticalSocCount =
    pendingUsbCount +
    visibleVulns.filter((v) => !v.resolved && v.severity === "critical")
      .length +
    visibleNetwork.filter((d) => d.rogue).length +
    visibleMessages.filter((m) => m.severity === "critical").length;
  const rawOpenAlerts =
    pendingUsbCount +
    visibleVulns.filter(
      (v) =>
        !v.resolved && (v.severity === "critical" || v.severity === "high"),
    ).length +
    visibleMessages.filter((m) => m.severity === "critical").length;
  const unreadBadge = Math.max(0, rawOpenAlerts - alertsSeenCount);

  return (
    /* PURE FULL-VIEWPORT CANVAS — NO SIDEBAR, NO TOP BAR */
    <div className="min-h-screen w-full bg-[#F4F6F8] text-slate-900 dark:bg-[#0B0E11] dark:text-[#F3F4F6] relative">
      {/* Subtle floating corner context pills (NOT a full bar) */}
      <div className="fixed top-4 left-4 right-4 z-30 flex items-center justify-between gap-3 pointer-events-none no-print">
        <div className="pointer-events-auto inline-flex items-center gap-2 max-w-[78vw]">
          <div className="inline-flex items-center gap-2.5 pl-2 pr-3 py-1.5 rounded-full border border-slate-200/80 dark:border-[#232B35] bg-white/80 dark:bg-[#14191F]/80 backdrop-blur-xl shadow-lg shadow-black/5 dark:shadow-black/35 min-w-0">
            <button
              type="button"
              onClick={() => setLauncherOpen(true)}
              className="inline-flex items-center gap-2 hover:opacity-85 transition-opacity cursor-pointer shrink-0"
              title="Open Module Matrix (Ctrl/⌘+G)"
            >
              <OctaGuardIcon size={24} />
              <span className="font-display text-xs font-extrabold tracking-tight text-slate-900 dark:text-[#F3F4F6]">
                Octa<span className="text-[#10B981]">Guard</span>
              </span>
            </button>
            <span className="w-px h-3.5 bg-slate-200 dark:bg-[#232B35] shrink-0" />
            <span className="font-mono text-[11px] font-medium text-[#34D399] truncate">
              {activeMeta.label}
            </span>
            <select
              value={activeOrgId}
              onChange={(e) => setActiveOrgId(e.target.value)}
              disabled={user.role !== "super_admin"}
              aria-label="Organization Switcher"
              className="hidden sm:block ml-1 rounded-full border border-slate-200 dark:border-[#232B35] bg-slate-50/90 dark:bg-[#0B0E11]/90 px-2.5 py-0.5 text-[11px] font-medium text-slate-800 dark:text-[#F3F4F6] max-w-[160px] truncate disabled:opacity-75 cursor-pointer"
            >
              {user.role === "super_admin" && (
                <option value="all">All Orgs</option>
              )}
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name}
                </option>
              ))}
            </select>
          </div>

          {/* Live Pulsating Critical SOC Threat Counter Badge */}
          <button
            type="button"
            onClick={() => {
              setNotifOpen(true);
              setNotifTab("alerts");
              setAlertsSeenCount(rawOpenAlerts);
              setLauncherOpen(false);
            }}
            title={
              criticalSocCount > 0
                ? `${criticalSocCount} active critical SOC incident${criticalSocCount === 1 ? "" : "s"} — click to review`
                : "No active critical SOC incidents"
            }
            aria-label={`${criticalSocCount} active critical SOC incidents`}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full border backdrop-blur-xl shadow-lg shadow-black/5 dark:shadow-black/35 font-mono text-[10.5px] font-bold tabular-nums transition-transform hover:scale-105 cursor-pointer shrink-0 ${
              criticalSocCount > 0
                ? "border-[#F97316]/55 bg-[#F97316]/14 text-[#EA580C] dark:text-[#F97316]"
                : "border-[#10B981]/40 bg-[#10B981]/12 text-[#059669] dark:text-[#34D399]"
            }`}
          >
            <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
              {criticalSocCount > 0 && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#F97316] opacity-80" />
              )}
              <span
                className={`relative inline-flex rounded-full h-2 w-2 ${
                  criticalSocCount > 0 ? "bg-[#F97316]" : "bg-[#10B981]"
                }`}
              />
            </span>
            <span>{criticalSocCount}</span>
            <span className="hidden md:inline font-sans font-semibold text-[10.5px]">
              {criticalSocCount > 0 ? "Critical" : "Clear"}
            </span>
          </button>
        </div>

        <div className="pointer-events-auto inline-flex items-center gap-2 px-3 py-1.5 rounded-full border border-slate-200/80 dark:border-[#232B35] bg-white/80 dark:bg-[#14191F]/80 backdrop-blur-xl shadow-lg shadow-black/5 dark:shadow-black/35 shrink-0">
          <span
            className={`w-1.5 h-1.5 rounded-full ${wsConnected ? "bg-[#10B981] animate-pulse" : "bg-[#F59E0B]"}`}
            aria-hidden="true"
          />
          <span className="font-mono text-[10.5px] font-semibold text-slate-600 dark:text-[#9CA3AF]">
            {wsConnected ? "LIVE" : "SYNC"}
          </span>
          <span className="hidden md:inline w-px h-3 bg-slate-200 dark:bg-[#232B35]" />
          <span className="hidden md:inline text-[11px] font-medium text-slate-800 dark:text-[#F3F4F6] truncate max-w-[140px]">
            {user.name}
          </span>
          {(canAccessView("users") ||
            hasPermission(user.role, "manage_users")) && (
            <>
              <span className="w-px h-3 bg-slate-200 dark:bg-[#232B35]" />
              <button
                type="button"
                onClick={() => {
                  setActiveView("users");
                  setLauncherOpen(false);
                  setNotifOpen(false);
                }}
                title="Users, RBAC, Activity Monitor & Workspace Settings"
                aria-label="Open Users and Settings"
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10.5px] font-semibold transition-colors cursor-pointer ${
                  activeView === "users"
                    ? "bg-[#10B981]/20 text-[#059669] dark:text-[#34D399]"
                    : "text-slate-700 dark:text-[#F3F4F6] hover:bg-[#10B981]/15 hover:text-[#10B981] dark:hover:text-[#34D399]"
                }`}
              >
                <Users className="w-3 h-3 text-[#10B981]" />
                <span className="hidden lg:inline">Users &amp; Settings</span>
              </button>
            </>
          )}
          <PWAInstallButton compact />
          <span className="w-px h-3 bg-slate-200 dark:bg-[#232B35]" />
          <button
            type="button"
            onClick={() => setAboutOpen(true)}
            title={`About OctaGuard v${APP_VERSION}`}
            aria-label={`About OctaGuard v${APP_VERSION}`}
            className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-[#10B981] dark:text-[#34D399] hover:opacity-80 cursor-pointer tabular-nums"
          >
            <Info className="w-3 h-3" />
            <span className="hidden sm:inline">v{APP_VERSION}</span>
          </button>
        </div>
      </div>

      {/* Unobstructed Full-Canvas Content Viewport (padded cleanly for corner pill & bottom dock) */}
      <main className="w-full max-w-[1600px] mx-auto px-4 sm:px-6 pt-18 pb-28">
        <AnimatePresence mode="wait">
          <motion.div
            key={activeView}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -3 }}
            transition={{ duration: 0.13, ease: [0.16, 1, 0.3, 1] }}
          >
            {!canAccessView(activeView) ? (
              <div className="rounded-2xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-8 text-center space-y-2">
                <h2 className="font-display text-base font-bold text-slate-900 dark:text-[#F3F4F6]">
                  Module Access Restricted
                </h2>
                <p className="text-xs text-slate-600 dark:text-[#9CA3AF]">
                  Your administrator has not enabled this menu for your account.
                  Contact an Admin to update your RBAC menu permissions.
                </p>
              </div>
            ) : (
              <Suspense fallback={<ModuleSkeleton />}>
                {activeView === "overview" && (
                  <OverviewModule
                    userId={user.id}
                    userName={user.name}
                    organizations={visibleOrgs}
                    endpoints={visibleEndpoints}
                    networkDevices={visibleNetwork}
                    usbEvents={visibleUsb}
                    vulnerabilities={visibleVulns}
                    webRules={visibleWebRules}
                    threatFeeds={visibleFeeds}
                    telemetryEvents={visibleTelemetry}
                    heartbeatMetrics={snapshot.heartbeatMetrics}
                    simulatorBusy={simulatorBusy}
                    canRemediate={hasPermission(user.role, "remediate_vulns")}
                    onRefresh={() => void loadWorkspace()}
                    onToast={pushToast}
                    onSimulate={handleSimulate}
                    onNavigate={(v) => {
                      if (canAccessView(v as NavView)) {
                        setActiveView(v as NavView);
                      } else {
                        pushToast(
                          "This module is not enabled for your account.",
                          "warning",
                        );
                      }
                    }}
                  />
                )}
                {activeView === "network" && (
                  <NetworkModule
                    devices={visibleNetwork}
                    activeOrg={activeOrg}
                    onRefresh={() => void loadWorkspace()}
                    onToast={pushToast}
                  />
                )}
                {activeView === "config" && (
                  <ConfigAssessmentView onToast={pushToast} />
                )}
                {activeView === "mitre" && (
                  <MitreHuntingView
                    endpoints={visibleEndpoints}
                    telemetryEvents={visibleTelemetry}
                  />
                )}
                {activeView === "fim" && <FimMonitorView onToast={pushToast} />}
                {activeView === "endpoints" && (
                  <EndpointsModule
                    endpoints={visibleEndpoints}
                    vulnerabilities={visibleVulns}
                    onRefresh={() => void loadWorkspace()}
                    onToast={pushToast}
                    onOpenRemote={(id) => {
                      setRemoteTargetId(id);
                      setActiveView("remote");
                    }}
                    onAddEndpoint={() => {
                      setEditingEndpoint(null);
                      setAddEndpointOpen(true);
                    }}
                    onBulkImport={() => setBulkImportOpen(true)}
                    onEditEndpoint={(ep) => {
                      setEditingEndpoint(ep);
                      setAddEndpointOpen(true);
                    }}
                    onWarnEndpoint={(id) => {
                      setWarningTargetEpId(id);
                      setWarningOpen(true);
                    }}
                    canManage={canManage}
                  />
                )}
                {activeView === "threat-defense" && (
                  <ThreatDefenseView mode="defense" onToast={pushToast} />
                )}
                {activeView === "ioc" && (
                  <ThreatDefenseView mode="ioc" onToast={pushToast} />
                )}
                {activeView === "usb" && (
                  <UsbControlModule
                    usbEvents={visibleUsb}
                    serialRules={visibleUsbRules}
                    onRefresh={() => void loadWorkspace()}
                    onSimulateUsb={() => void handleSimulate("usb")}
                    onToast={pushToast}
                  />
                )}
                {activeView === "web" && (
                  <WebBlockerModule
                    webRules={visibleWebRules}
                    threatFeeds={visibleFeeds}
                    activeOrg={activeOrg}
                    onRefresh={() => void loadWorkspace()}
                    onToast={pushToast}
                  />
                )}
                {activeView === "remote" && (
                  <RemoteControlModule
                    endpoints={visibleEndpoints}
                    initialEndpointId={remoteTargetId}
                    onRefresh={() => void loadWorkspace()}
                    onToast={pushToast}
                  />
                )}
                {activeView === "email" && (
                  <EmailMonitoringView onToast={pushToast} />
                )}
                {activeView === "audit" && (
                  <AuditReportsModule
                    currentUser={user}
                    activeOrgId={activeOrgId}
                    onUserUpdated={handleUserUpdated}
                    auditLogs={visibleAudit}
                    activeOrg={activeOrg}
                    organizations={organizations}
                    endpoints={visibleEndpoints}
                    networkDevices={visibleNetwork}
                    vulnerabilities={visibleVulns}
                    usbEvents={visibleUsb}
                    webRules={visibleWebRules}
                    telemetryEvents={visibleTelemetry}
                    adminMessages={visibleMessages}
                    fontVibe={fontVibe}
                    onChangeFontVibe={setFontVibe}
                    onRefresh={() => void loadWorkspace()}
                    onToast={pushToast}
                  />
                )}
                {activeView === "analytics" && <AnalyticsView />}
                {activeView === "users" && (
                  <UsersSettingsModule
                    currentUser={user}
                    organizations={organizations}
                    activeOrgId={activeOrgId}
                    fontVibe={fontVibe}
                    onChangeFontVibe={setFontVibe}
                    onUserUpdated={handleUserUpdated}
                    onRefresh={() => void loadWorkspace()}
                    onNavigate={(v: string) => {
                      if (canAccessView(v as NavView)) {
                        setActiveView(v as NavView);
                      } else {
                        pushToast(
                          "This module is not enabled for your account.",
                          "warning",
                        );
                      }
                    }}
                    onToast={pushToast}
                  />
                )}
              </Suspense>
            )}
          </motion.div>
        </AnimatePresence>

        <footer className="mt-10 pt-4 border-t border-slate-200/70 dark:border-[#232B35]/70 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-[#9CA3AF] no-print">
          <button
            type="button"
            onClick={() => setAboutOpen(true)}
            className="hover:text-[#34D399] transition-colors cursor-pointer"
          >
            © {new Date().getFullYear()} Octesy · OctaGuard End Point Security ·{" "}
            <span className="font-mono">v{APP_VERSION}</span>
          </button>
          <span className="font-mono">
            Floating Dock Mode · Ctrl/⌘+G Apps · Ctrl/⌘+S Search
          </span>
        </footer>
      </main>

      {/* FLOATING TACTICAL COMMAND DOCK (Replaces Sidebar & Top Bar) */}
      <FloatingCommandDock
        activeView={activeView}
        pendingUsbCount={pendingUsbCount}
        notifBadge={unreadBadge}
        soundEnabled={soundEnabled}
        theme={theme}
        canManage={canManage}
        canAccessView={canAccessView}
        launcherOpen={launcherOpen}
        notifOpen={notifOpen}
        onSelectView={(v) => {
          setActiveView(v);
          setLauncherOpen(false);
          setNotifOpen(false);
        }}
        onQuickAction={runQuickAction}
        onToggleLauncher={() => {
          setLauncherOpen((o) => !o);
          setNotifOpen(false);
          setSpotlightOpen(false);
        }}
        onOpenSearch={() => {
          setSpotlightOpen(true);
          setLauncherOpen(false);
          setNotifOpen(false);
        }}
        onOpenWarning={() => {
          setWarningTargetEpId(null);
          setWarningOpen(true);
          setNotifOpen(false);
        }}
        onToggleNotif={() => {
          setNotifOpen((o) => !o);
          setAlertsSeenCount(rawOpenAlerts);
          setLauncherOpen(false);
        }}
        onOpenEnroll={() => setEnrollOpen(true)}
        onToggleSound={handleToggleSound}
        onToggleTheme={handleToggleTheme}
        onLogout={handleLogout}
        notifSlot={
          <motion.div
            initial={{ opacity: 0, y: 12, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8, scale: 0.96 }}
            className="mb-3 ml-auto w-96 max-w-[92vw] rounded-2xl border border-slate-200 dark:border-[#232B35] bg-white/95 dark:bg-[#14191F]/95 backdrop-blur-2xl shadow-2xl overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-[#232B35] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-[#10B981] animate-pulse" />
                <span className="text-xs font-semibold text-slate-900 dark:text-[#F3F4F6]">
                  Live Notification Center
                </span>
              </div>
              <button
                type="button"
                onClick={() => setNotifOpen(false)}
                className="text-[#9CA3AF] hover:text-[#F3F4F6] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-2 border-b border-slate-200 dark:border-[#232B35] text-xs">
              <button
                type="button"
                onClick={() => setNotifTab("alerts")}
                className={`py-2 font-medium cursor-pointer transition-colors ${
                  notifTab === "alerts"
                    ? "text-[#10B981] border-b-2 border-[#10B981] bg-[#10B981]/5"
                    : "text-slate-500 dark:text-[#9CA3AF]"
                }`}
              >
                SOC Alerts ({visibleTelemetry.length})
              </button>
              <button
                type="button"
                onClick={() => setNotifTab("messages")}
                className={`py-2 font-medium cursor-pointer transition-colors ${
                  notifTab === "messages"
                    ? "text-[#F59E0B] border-b-2 border-[#F59E0B] bg-[#F59E0B]/5"
                    : "text-slate-500 dark:text-[#9CA3AF]"
                }`}
              >
                Admin Warnings ({visibleMessages.length})
              </button>
            </div>

            <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-[#232B35]/70">
              {notifTab === "alerts"
                ? visibleTelemetry.slice(0, 10).map((ev) => (
                    <div key={ev.id} className="px-4 py-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`font-mono text-[10.5px] font-semibold ${ev.severity === "critical" ? "text-[#F97316]" : ev.severity === "high" ? "text-[#F59E0B]" : "text-[#10B981]"}`}
                        >
                          [{ev.tag}]
                        </span>
                        <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                          {new Date(ev.timestamp).toLocaleTimeString([], {
                            hour: "2-digit",
                            minute: "2-digit",
                          })}
                        </span>
                      </div>
                      <div className="text-slate-700 dark:text-[#F3F4F6] mt-0.5 leading-snug">
                        {ev.message}
                      </div>
                    </div>
                  ))
                : visibleMessages.map((m) => (
                    <div key={m.id} className="px-4 py-3 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`font-mono text-[10.5px] font-bold uppercase ${m.severity === "critical" ? "text-[#F97316]" : m.severity === "warning" ? "text-[#F59E0B]" : "text-[#10B981]"}`}
                        >
                          {m.severity} · {m.targetHostname ?? "All Org Users"}
                        </span>
                        <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                          {new Date(m.sentAt).toLocaleTimeString([], {
                            hour: "2-digit",
                            minute: "2-digit",
                          })}
                        </span>
                      </div>
                      <div className="font-semibold text-slate-900 dark:text-[#F3F4F6]">
                        {m.title}
                      </div>
                      <div className="text-slate-600 dark:text-[#9CA3AF] leading-snug">
                        {m.message}
                      </div>
                      <div className="font-mono text-[10px] text-slate-400">
                        From: {m.sentBy}
                      </div>
                    </div>
                  ))}
            </div>

            {canManage && (
              <div className="p-3 border-t border-slate-200 dark:border-[#232B35] bg-slate-50 dark:bg-[#0B0E11]/70">
                <button
                  type="button"
                  onClick={() => {
                    setNotifOpen(false);
                    setWarningTargetEpId(null);
                    setWarningOpen(true);
                  }}
                  className="w-full inline-flex items-center justify-center gap-1.5 py-2 rounded-lg bg-[#F97316] hover:bg-[#FB923C] text-[#0B0E11] text-xs font-semibold cursor-pointer"
                >
                  <BellRing className="w-3.5 h-3.5" />
                  <span>Send Warning Message to User</span>
                </button>
              </div>
            )}
          </motion.div>
        }
      />

      {/* Full-Viewport 4-Domain Bento Module Launcher Overlay (⌘G) */}
      <ModuleLauncherOverlay
        open={launcherOpen}
        activeView={activeView}
        pendingUsbCount={pendingUsbCount}
        canManage={canManage}
        canAccessView={canAccessView}
        onClose={() => setLauncherOpen(false)}
        onSelectView={(v) => setActiveView(v)}
        onAction={runQuickAction}
      />

      {/* Centered Spotlight Command Palette (⌘K) */}
      <SpotlightPalette
        open={spotlightOpen}
        query={globalQuery}
        results={paletteResults}
        onChangeQuery={setGlobalQuery}
        onClose={() => {
          setSpotlightOpen(false);
          setGlobalQuery("");
        }}
        onPick={(item) => {
          if (item.action) runQuickAction(item.action);
          else if (item.view) setActiveView(item.view);
        }}
      />

      {/* Modals */}
      <EnrollmentModal
        open={enrollOpen}
        onClose={() => setEnrollOpen(false)}
        organizations={organizations}
        activeOrgId={activeOrgId}
      />

      <AddEndpointModal
        open={addEndpointOpen}
        onClose={() => {
          setAddEndpointOpen(false);
          setEditingEndpoint(null);
        }}
        organizations={organizations}
        activeOrgId={activeOrgId}
        editingEndpoint={editingEndpoint}
        onCreated={() => void loadWorkspace()}
        onToast={pushToast}
      />

      <SendWarningModal
        open={warningOpen}
        onClose={() => setWarningOpen(false)}
        endpoints={visibleEndpoints}
        organizations={organizations}
        activeOrgId={activeOrgId}
        initialEndpointId={warningTargetEpId}
        onSent={() => void loadWorkspace()}
        onToast={pushToast}
      />

      <BulkImportModal
        open={bulkImportOpen}
        onClose={() => setBulkImportOpen(false)}
        organizations={organizations}
        activeOrgId={activeOrgId}
        onImported={() => void loadWorkspace()}
        onToast={pushToast}
      />

      <AboutModal
        open={aboutOpen}
        onClose={() => setAboutOpen(false)}
        endpointCount={visibleEndpoints.length}
        criticalSocCount={criticalSocCount}
      />

      <OfflineIndicator />

      {/* Fixed Far Bottom-Right Go-to-Top & Sound/Ambient Music Controls */}
      <FloatingUtilities
        soundEnabled={soundEnabled}
        ambientEnabled={ambientEnabled}
        volume={audioVolume}
        onToggleSound={handleToggleSound}
        onToggleAmbient={handleToggleAmbient}
        onChangeVolume={handleChangeVolume}
      />

      {/* Real-time Toast Alert Stack (Positioned neatly above bottom-right utilities) */}
      <div className="fixed bottom-32 right-4 z-50 flex flex-col gap-2 w-80 max-w-[calc(100vw-2rem)] no-print">
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              initial={{ opacity: 0, y: 12, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 8, scale: 0.96 }}
              className={`rounded-xl border px-4 py-3 text-xs shadow-2xl flex items-start justify-between gap-2 backdrop-blur-xl ${
                t.tone === "danger"
                  ? "border-[#F97316]/60 bg-white/95 dark:bg-[#14191F]/95 text-[#F97316]"
                  : t.tone === "warning"
                    ? "border-[#F59E0B]/60 bg-white/95 dark:bg-[#14191F]/95 text-[#F59E0B]"
                    : "border-[#10B981]/50 bg-white/95 dark:bg-[#14191F]/95 text-slate-900 dark:text-[#F3F4F6]"
              }`}
            >
              <div className="leading-relaxed min-w-0">
                {t.title && (
                  <div className="font-display font-bold text-[11.5px] mb-0.5">
                    {t.title}
                  </div>
                )}
                <div>{t.message}</div>
              </div>
              <button
                type="button"
                onClick={() =>
                  setToasts((prev) => prev.filter((x) => x.id !== t.id))
                }
                className="text-[#9CA3AF] hover:text-[#F3F4F6] cursor-pointer shrink-0"
                aria-label="Dismiss alert"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </div>
  );
}
