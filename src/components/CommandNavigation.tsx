import React, { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  BarChart3,
  Bell,
  BellRing,
  ChevronRight,
  Crosshair,
  FileDiff,
  FileText,
  Globe2,
  Grid2x2,
  KeyRound,
  Laptop,
  LayoutDashboard,
  LogOut,
  Mail,
  Moon,
  Network,
  Play,
  Plus,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Terminal,
  Usb,
  Users,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { OctaGuardIcon } from './OctaGuardLogo';
import { playUiSound } from '../lib/audio';

export type NavView =
  | 'overview'
  | 'network'
  | 'config'
  | 'mitre'
  | 'fim'
  | 'endpoints'
  | 'threat-defense'
  | 'usb'
  | 'web'
  | 'ioc'
  | 'remote'
  | 'email'
  | 'audit'
  | 'analytics'
  | 'users';

export type DockQuickAction = 'add-endpoint' | 'send-warning' | 'enroll' | 'sim-usb';

export interface ModuleItem {
  view: NavView;
  label: string;
  short: string;
  domain: 'Observe' | 'Protect' | 'Respond' | 'Govern';
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  pinned?: boolean;
  /** Distinct vibrant zero-red accent color for icon */
  iconColor: string;
  /** Subtle matching icon container tint */
  iconBg: string;
  /** GPU-composited micro-animation class */
  iconAnim: string;
}

export const ALL_MODULES: ModuleItem[] = [
  { view: 'overview', label: 'Dashboard', short: 'Home', domain: 'Observe', description: 'Live XDR posture, risk heatmaps & telemetry', icon: LayoutDashboard, pinned: true, iconColor: 'text-[#7C3AED] dark:text-[#A78BFA]', iconBg: 'bg-[#8B5CF6]/16', iconAnim: 'icon-anim-breathe' },
  { view: 'network', label: 'Network Map', short: 'Network', domain: 'Observe', description: 'ARP/TCP topology, rogue hosts & open ports', icon: Network, pinned: true, iconColor: 'text-[#4F46E5] dark:text-[#818CF8]', iconBg: 'bg-[#6366F1]/14', iconAnim: 'icon-anim-pulse' },
  { view: 'analytics', label: 'Analytics & SLA', short: 'Analytics', domain: 'Observe', description: 'MTTR trends, weekly block ratios & metrics', icon: BarChart3, iconColor: 'text-[#4F46E5] dark:text-[#818CF8]', iconBg: 'bg-[#6366F1]/14', iconAnim: 'icon-anim-float' },
  { view: 'mitre', label: 'MITRE ATT&CK', short: 'MITRE', domain: 'Observe', description: 'Technique hunting matrix & adversary mapping', icon: Crosshair, iconColor: 'text-[#DC2626] dark:text-[#FCA5A5]', iconBg: 'bg-[#EF4444]/14', iconAnim: 'icon-anim-spin' },

  { view: 'endpoints', label: 'Endpoints & CVEs', short: 'Endpoints', domain: 'Protect', description: 'Fleet telemetry, static IPs, MACs & patching', icon: Laptop, pinned: true, iconColor: 'text-[#0D9488] dark:text-[#2DD4BF]', iconBg: 'bg-[#14B8A6]/14', iconAnim: 'icon-anim-float' },
  { view: 'usb', label: 'USB Control', short: 'USB', domain: 'Protect', description: 'Zero-Trust hold, allowlist, read-only & eject', icon: Usb, pinned: true, iconColor: 'text-[#D97706] dark:text-[#FBBF24]', iconBg: 'bg-[#F59E0B]/14', iconAnim: 'icon-anim-wiggle' },
  { view: 'web', label: 'Web Blocker', short: 'Web', domain: 'Protect', description: 'DNS/hosts rules, feeds & URL phishing scan', icon: Globe2, pinned: true, iconColor: 'text-[#0284C7] dark:text-[#818CF8]', iconBg: 'bg-[#6366F1]/14', iconAnim: 'icon-anim-spin' },
  { view: 'email', label: 'Email Shield', short: 'Email', domain: 'Protect', description: 'SPF/DKIM/DMARC telemetry & quarantine', icon: Mail, iconColor: 'text-[#7C3AED] dark:text-[#A78BFA]', iconBg: 'bg-[#8B5CF6]/14', iconAnim: 'icon-anim-tilt' },

  { view: 'threat-defense', label: 'Malware & Brute Force', short: 'Defense', domain: 'Respond', description: 'Ransomware guard & login attack defense', icon: ShieldAlert, iconColor: 'text-[#DC2626] dark:text-[#FCA5A5]', iconBg: 'bg-[#FCA5A5]/14', iconAnim: 'icon-anim-pulse' },
  { view: 'ioc', label: 'Malicious IOC Intel', short: 'IOCs', domain: 'Respond', description: 'Manage hashes, IPs & indicator blocklists', icon: ShieldCheck, iconColor: 'text-[#059669] dark:text-[#34D399]', iconBg: 'bg-[#34D399]/14', iconAnim: 'icon-anim-breathe' },
  { view: 'fim', label: 'File Integrity Mon.', short: 'FIM', domain: 'Respond', description: 'SHA-256 baseline verification & drift alerts', icon: FileDiff, iconColor: 'text-[#6366F1] dark:text-[#67E8F9]', iconBg: 'bg-[#818CF8]/14', iconAnim: 'icon-anim-float' },
  { view: 'remote', label: 'Remote Control', short: 'Remote', domain: 'Respond', description: 'Quarantine, lock, restart & signed kill commands', icon: Terminal, iconColor: 'text-[#2563EB] dark:text-[#60A5FA]', iconBg: 'bg-[#3B82F6]/14', iconAnim: 'icon-anim-float' },

  { view: 'config', label: 'Conf. Assessment', short: 'CIS', domain: 'Govern', description: 'CIS hardening benchmarks & auto-harden', icon: ShieldCheck, iconColor: 'text-[#16A34A] dark:text-[#4ADE80]', iconBg: 'bg-[#22C55E]/14', iconAnim: 'icon-anim-breathe' },
  { view: 'audit', label: 'Reports & Audit Chain', short: 'Reports', domain: 'Govern', description: 'Excel, PDF, PPTX exports & SHA-256 ledger', icon: FileText, pinned: true, iconColor: 'text-[#CA8A04] dark:text-[#FACC15]', iconBg: 'bg-[#EAB308]/14', iconAnim: 'icon-anim-float' },
  { view: 'users', label: 'Users & Settings', short: 'Users', domain: 'Govern', description: 'Create users, IDs, strict passwords, roles & activity logs', icon: Users, pinned: true, iconColor: 'text-[#7C3AED] dark:text-[#C4B5FD]', iconBg: 'bg-[#A78BFA]/16', iconAnim: 'icon-anim-pulse' },
];

const MODULE_STYLE_MAP = new Map<NavView, { iconColor: string; iconBg: string; iconAnim: string }>(
  ALL_MODULES.map((m) => [m.view, { iconColor: m.iconColor, iconBg: m.iconBg, iconAnim: m.iconAnim }]),
);

export interface PaletteResult {
  id: string;
  group: string;
  title: string;
  subtitle: string;
  view?: NavView;
  action?: DockQuickAction;
  accent?: 'emerald' | 'amber' | 'orange';
}

interface DockSubItem {
  id: string;
  label: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  view?: NavView;
  action?: DockQuickAction | 'open-launcher';
  accent?: 'emerald' | 'amber' | 'orange';
  badge?: number;
  requiresManage?: boolean;
  dividerBefore?: boolean;
}

interface DockSubMenuConfig {
  eyebrow: string;
  title: string;
  align?: 'left' | 'center' | 'right';
  coveredViews?: NavView[];
  items: DockSubItem[];
}

function getPinnedSubMenu(view: NavView, pendingUsbCount: number): DockSubMenuConfig | null {
  switch (view) {
    case 'overview':
      return {
        eyebrow: 'Observe',
        title: 'Dashboard',
        align: 'left',
        coveredViews: ['overview', 'analytics', 'mitre', 'fim'],
        items: [
          { id: 'overview', label: 'Dashboard Overview', description: 'Live XDR posture & telemetry', icon: LayoutDashboard, view: 'overview' },
          { id: 'analytics', label: 'Analytics & SLA', description: 'MTTR trends & block ratios', icon: BarChart3, view: 'analytics' },
          { id: 'mitre', label: 'MITRE ATT&CK Matrix', description: 'Technique hunting map', icon: Crosshair, view: 'mitre' },
          { id: 'fim', label: 'File Integrity Mon.', description: 'SHA-256 drift detection', icon: FileDiff, view: 'fim' },
        ],
      };
    case 'network':
      return {
        eyebrow: 'Observe & Harden',
        title: 'Network Map',
        align: 'center',
        coveredViews: ['network', 'config'],
        items: [
          { id: 'network', label: 'Network Map & Scanner', description: 'ARP/TCP topology & rogue hosts', icon: Network, view: 'network' },
          { id: 'config', label: 'Conf. Assessment (CIS)', description: 'Benchmarks & auto-harden', icon: ShieldCheck, view: 'config' },
        ],
      };
    case 'endpoints':
      return {
        eyebrow: 'Fleet & Response',
        title: 'Endpoints & CVEs',
        align: 'center',
        coveredViews: ['endpoints', 'threat-defense', 'remote'],
        items: [
          { id: 'endpoints', label: 'Endpoints & CVEs', description: 'Hosts, static IPs, MACs & CVEs', icon: Laptop, view: 'endpoints' },
          { id: 'threat-defense', label: 'Malware & Brute Force', description: 'Ransomware & login guard', icon: ShieldAlert, view: 'threat-defense' },
          { id: 'remote', label: 'Remote PC Control', description: 'Isolate, lock & kill commands', icon: Terminal, view: 'remote' },
          {
            id: 'add-endpoint',
            label: 'Add Static Endpoint',
            description: 'Register IP, hostname & MAC',
            icon: Plus,
            action: 'add-endpoint',
            accent: 'emerald',
            requiresManage: true,
            dividerBefore: true,
          },
        ],
      };
    case 'usb':
      return {
        eyebrow: 'Zero-Trust Device',
        title: 'USB Control',
        align: 'center',
        coveredViews: ['usb'],
        items: [
          {
            id: 'usb',
            label: 'USB Device Queue',
            description: 'Approve, read-only or eject',
            icon: Usb,
            view: 'usb',
            badge: pendingUsbCount,
            accent: pendingUsbCount > 0 ? 'orange' : 'emerald',
          },
          {
            id: 'sim-usb',
            label: 'Simulate USB Insert',
            description: 'Trigger live Zero-Trust hold',
            icon: Play,
            action: 'sim-usb',
            accent: 'amber',
            dividerBefore: true,
          },
        ],
      };
    case 'web':
      return {
        eyebrow: 'Web & Threat Intel',
        title: 'Web Blocker',
        align: 'center',
        coveredViews: ['web', 'ioc', 'email'],
        items: [
          { id: 'web', label: 'Web Blocker & Scanner', description: 'DNS/hosts rules & URL scan', icon: Globe2, view: 'web' },
          { id: 'ioc', label: 'Malicious IOC Intel', description: 'Hashes, IPs & blocklists', icon: ShieldCheck, view: 'ioc' },
          { id: 'email', label: 'Email Shield', description: 'SPF/DKIM/DMARC & quarantine', icon: Mail, view: 'email' },
        ],
      };
    case 'audit':
      return {
        eyebrow: 'Govern & Compliance',
        title: 'Reports Studio',
        align: 'right',
        coveredViews: ['audit'],
        items: [
          { id: 'audit-reports', label: 'Reports Studio', description: 'Export Excel, PDF & PPTX', icon: FileText, view: 'audit' },
          { id: 'audit-chain', label: 'Audit Chain & Policy', description: 'SHA-256 tamper-proof ledger', icon: ShieldCheck, view: 'audit' },
        ],
      };
    case 'users':
      return {
        eyebrow: 'Access & Settings',
        title: 'Users & Settings',
        align: 'right',
        coveredViews: ['users'],
        items: [
          { id: 'users-rbac', label: 'Users & RBAC', description: 'Create accounts, IDs, passwords & menus', icon: Users, view: 'users' },
          { id: 'users-activity', label: 'Activity Monitor', description: 'Logins, downloads & settings logs', icon: Activity, view: 'users' },
          { id: 'users-security', label: '2FA & Sessions', description: 'TOTP setup & token revocation', icon: KeyRound, view: 'users' },
          { id: 'users-settings', label: 'Workspace Settings', description: 'Org policy, branding & fonts', icon: Settings2, view: 'users' },
        ],
      };
    default:
      return null;
  }
}

interface FloatingDockProps {
  activeView: NavView;
  pendingUsbCount: number;
  notifBadge: number;
  soundEnabled: boolean;
  theme: 'dark' | 'light';
  canManage: boolean;
  canAccessView?: (v: NavView) => boolean;
  launcherOpen: boolean;
  notifOpen: boolean;
  onSelectView: (v: NavView) => void;
  onQuickAction?: (action: DockQuickAction) => void;
  onToggleLauncher: () => void;
  onOpenSearch: () => void;
  onOpenWarning: () => void;
  onToggleNotif: () => void;
  onOpenEnroll: () => void;
  onToggleSound: () => void;
  onToggleTheme: () => void;
  onLogout: () => void;
  notifSlot?: React.ReactNode;
}

function useOsShortcuts(): { search: string; apps: string } {
  const [isMac, setIsMac] = useState(false);

  useEffect(() => {
    const nav = window.navigator as Navigator & { userAgentData?: { platform?: string } };
    const platform = (nav.userAgentData?.platform || nav.platform || nav.userAgent || '').toLowerCase();
    setIsMac(platform.includes('mac'));
  }, []);

  return isMac
    ? { search: '⌘S', apps: '⌘G' }
    : { search: 'Ctrl+S', apps: 'Ctrl+G' };
}

function DockTooltipPill({
  label,
  shortcut,
  tone = 'default',
  align = 'center',
}: {
  label: string;
  shortcut?: string;
  tone?: 'default' | 'emerald' | 'amber' | 'orange';
  align?: 'left' | 'center' | 'right';
}) {
  const alignClass =
    align === 'left'
      ? 'left-0'
      : align === 'right'
        ? 'right-0'
        : 'left-1/2 -translate-x-1/2';
  const textTone =
    tone === 'emerald'
      ? 'text-[#8B5CF6] dark:text-[#A78BFA]'
      : tone === 'amber'
        ? 'text-[#D97706] dark:text-[#F59E0B]'
        : tone === 'orange'
          ? 'text-[#DC2626] dark:text-[#FCA5A5]'
          : 'text-slate-900 dark:text-[#F3F2F8]';

  return (
    <motion.div
      initial={{ opacity: 0, y: 4, scale: 0.96 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, y: 2, scale: 0.97, transition: { duration: 0.08 } }}
      transition={{ duration: 0.11, ease: [0.16, 1, 0.3, 1] }}
      className={`pointer-events-none absolute bottom-full mb-3 ${alignClass} z-50 flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white/96 dark:bg-[#09080F]/96 border border-slate-200 dark:border-[#262238] shadow-xl backdrop-blur-xl whitespace-nowrap`}
    >
      <span className={`font-display text-[11px] font-semibold tracking-tight ${textTone}`}>{label}</span>
      {shortcut && (
        <kbd className="font-sans text-[9.5px] font-semibold px-1.5 py-0.5 rounded bg-slate-100 dark:bg-[#12101C] border border-slate-200 dark:border-[#262238] text-slate-600 dark:text-[#948FA8] leading-none">
          {shortcut}
        </kbd>
      )}
    </motion.div>
  );
}

function DockSubMenuPopover({
  config,
  activeView,
  canManage,
  canAccessView,
  onPickItem,
  onPointerEnter,
  onPointerLeave,
}: {
  config: DockSubMenuConfig;
  activeView: NavView;
  canManage: boolean;
  canAccessView?: (v: NavView) => boolean;
  onPickItem: (item: DockSubItem) => void;
  onPointerEnter: () => void;
  onPointerLeave: () => void;
}) {
  const alignClass =
    config.align === 'left'
      ? 'left-0'
      : config.align === 'right'
        ? 'right-0'
        : 'left-1/2 -translate-x-1/2';

  const visibleItems = config.items.filter(
    (item) => (!item.requiresManage || canManage) && (!item.view || !canAccessView || canAccessView(item.view)),
  );

  return (
    <motion.div
      initial={{ opacity: 0, y: 6, scale: 0.97 }}
      animate={{ opacity: 1, y: 0, scale: 1, pointerEvents: 'auto' }}
      exit={{ opacity: 0, y: 4, scale: 0.98, pointerEvents: 'none', transition: { duration: 0.08 } }}
      transition={{ duration: 0.13, ease: [0.16, 1, 0.3, 1] }}
      onPointerEnter={onPointerEnter}
      onPointerLeave={onPointerLeave}
      /* Invisible pb-3 bridges the gap upward so moving cursor from icon into popover never drops hover */
      className={`absolute bottom-full pb-3 ${alignClass} z-50 w-64 max-w-[calc(100vw-2rem)]`}
    >
      <div className="rounded-2xl border border-slate-200 dark:border-[#262238] bg-white/96 dark:bg-[#12101C]/96 backdrop-blur-2xl shadow-[0_20px_50px_rgba(0,0,0,0.28)] dark:shadow-[0_24px_60px_rgba(0,0,0,0.75)] overflow-hidden p-1.5">
        {/* Popover header */}
        <div className="px-2.5 pt-2 pb-1.5 flex items-center justify-between gap-2 border-b border-slate-100 dark:border-[#262238]/80 mb-1">
          <div className="min-w-0">
            <div className="font-mono text-[9.5px] font-bold uppercase tracking-[0.18em] text-[#A78BFA]">
              {config.eyebrow}
            </div>
            <div className="font-display text-xs font-bold text-slate-900 dark:text-[#F3F2F8] truncate">
              {config.title}
            </div>
          </div>
          <span className="font-mono text-[9.5px] text-slate-400 dark:text-[#948FA8] shrink-0">
            {visibleItems.length} {visibleItems.length === 1 ? 'item' : 'items'}
          </span>
        </div>

        {/* Sub-menu items */}
        <div className="flex flex-col gap-0.5">
          {visibleItems.map((item) => {
            const Icon = item.icon;
            const modStyle = item.view ? MODULE_STYLE_MAP.get(item.view) : undefined;
            const isActive =
              Boolean(item.view) &&
              item.view === activeView &&
              item.id !== 'audit-chain';
            const iconAccent =
              item.accent === 'orange'
                ? 'text-[#FCA5A5]'
                : item.accent === 'amber'
                  ? 'text-[#F59E0B]'
                  : item.accent === 'emerald'
                    ? 'text-[#A78BFA]'
                    : modStyle
                      ? modStyle.iconColor
                      : 'text-[#8B5CF6] dark:text-[#A78BFA]';
            const iconBgClass =
              item.accent === 'orange'
                ? 'bg-[#EF4444]/14'
                : item.accent === 'amber'
                  ? 'bg-[#F59E0B]/14'
                  : item.accent === 'emerald'
                    ? 'bg-[#8B5CF6]/14'
                    : modStyle
                      ? modStyle.iconBg
                      : 'bg-slate-100 dark:bg-[#09080F]';
            const iconAnimClass = modStyle?.iconAnim ?? 'icon-anim-float';

            return (
              <React.Fragment key={item.id}>
                {item.dividerBefore && (
                  <div className="h-px bg-slate-100 dark:bg-[#262238]/80 my-1 mx-1.5" />
                )}
                <button
                  type="button"
                  onClick={() => onPickItem(item)}
                  className={`group/sub w-full flex items-center gap-2.5 px-2.5 py-2 rounded-xl text-left transition-colors cursor-pointer ${
                    isActive
                      ? 'bg-[#8B5CF6]/14 text-slate-900 dark:text-[#F3F2F8]'
                      : 'hover:bg-slate-100 dark:hover:bg-[#09080F]/90 text-slate-700 dark:text-[#F3F2F8]'
                  }`}
                >
                  <span
                    className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 transition-transform duration-150 group-hover/sub:scale-110 ${iconBgClass}`}
                  >
                    <Icon className={`w-3.5 h-3.5 ${iconAccent} ${iconAnimClass}`} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1.5">
                      <span
                        className={`font-display text-[11.5px] font-semibold truncate ${
                          isActive
                            ? 'text-[#7C3AED] dark:text-[#A78BFA]'
                            : item.accent === 'orange'
                              ? 'text-[#DC2626] dark:text-[#FCA5A5]'
                              : item.accent === 'amber'
                                ? 'text-[#D97706] dark:text-[#F59E0B]'
                                : 'text-slate-900 dark:text-[#F3F2F8]'
                        }`}
                      >
                        {item.label}
                      </span>
                      {typeof item.badge === 'number' && item.badge > 0 && (
                        <span className="min-w-[17px] h-4 px-1 rounded-full bg-[#EF4444] text-white font-mono text-[9.5px] font-bold flex items-center justify-center tabular-nums shrink-0">
                          {item.badge}
                        </span>
                      )}
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-[#948FA8] truncate leading-tight mt-0.5">
                      {item.description}
                    </div>
                  </div>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-300 dark:text-[#262238] group-hover/sub:text-[#A78BFA] group-hover/sub:translate-x-0.5 transition-all shrink-0" />
                </button>
              </React.Fragment>
            );
          })}
        </div>
      </div>
    </motion.div>
  );
}

export function FloatingCommandDock({
  activeView,
  pendingUsbCount,
  notifBadge,
  soundEnabled,
  theme,
  canManage,
  canAccessView,
  launcherOpen,
  notifOpen,
  onSelectView,
  onQuickAction,
  onToggleLauncher,
  onOpenSearch,
  onOpenWarning,
  onToggleNotif,
  onOpenEnroll,
  onToggleSound,
  onToggleTheme,
  onLogout,
  notifSlot,
}: FloatingDockProps) {
  const allowView = canAccessView ?? (() => true);
  const pinned = ALL_MODULES.filter((m) => m.pinned && allowView(m.view));
  const shortcuts = useOsShortcuts();
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const closeTimerRef = useRef<number | null>(null);

  const cancelClose = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  };

  // Instant switch when hovering any dock item — zero delay, zero stuck menu
  const openHover = (id: string) => {
    cancelClose();
    setHoveredId((prev) => {
      if (prev !== id && soundEnabled) playUiSound('hover');
      return prev === id ? prev : id;
    });
  };

  // Gentle grace period ONLY when leaving the dock toward the popover above
  const scheduleClose = () => {
    cancelClose();
    closeTimerRef.current = window.setTimeout(() => {
      setHoveredId(null);
    }, 150);
  };

  const closeImmediately = () => {
    cancelClose();
    setHoveredId(null);
  };

  useEffect(() => {
    return () => cancelClose();
  }, []);

  useEffect(() => {
    if (notifOpen || launcherOpen) {
      setHoveredId(null);
    }
  }, [notifOpen, launcherOpen]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeImmediately();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const launcherSubMenu: DockSubMenuConfig = {
    eyebrow: `Command Matrix · ${shortcuts.apps}`,
    title: 'OctaGuard Apps',
    align: 'left',
    items: [
      {
        id: 'open-launcher',
        label: `Open All ${ALL_MODULES.length} Modules`,
        description: 'Full-screen security matrix',
        icon: Grid2x2,
        action: 'open-launcher',
        accent: 'emerald',
      },
      { id: 'quick-overview', label: 'Dashboard Overview', description: 'Live posture & XDR telemetry', icon: LayoutDashboard, view: 'overview', dividerBefore: true },
      { id: 'quick-endpoints', label: 'Endpoints & CVEs', description: 'Hosts, IPs & vulnerabilities', icon: Laptop, view: 'endpoints' },
      { id: 'quick-usb', label: 'USB Control', description: 'Zero-Trust device queue', icon: Usb, view: 'usb', badge: pendingUsbCount },
      { id: 'quick-audit', label: 'Reports Studio', description: 'Excel, PDF & PPTX exports', icon: FileText, view: 'audit' },
      { id: 'quick-users', label: 'Users & Settings', description: 'RBAC, IDs, passwords & activity', icon: Users, view: 'users' },
    ],
  };

  const handleSubItemClick = (item: DockSubItem) => {
    closeImmediately();
    if (soundEnabled) playUiSound('click');
    if (item.action === 'open-launcher') {
      onToggleLauncher();
    } else if (item.action && onQuickAction) {
      onQuickAction(item.action);
    } else if (item.action === 'enroll') {
      onOpenEnroll();
    } else if (item.action === 'send-warning') {
      onOpenWarning();
    } else if (item.view) {
      onSelectView(item.view);
    }
  };

  const showHoverUI = !notifOpen && !launcherOpen;

  return (
    <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-40 max-w-[calc(100vw-1rem)] no-print">
      {/* Floating Notification Drawer anchored neatly above the dock */}
      <AnimatePresence>{notifOpen && notifSlot}</AnimatePresence>

      {/* The Tactical Floating Dock — stationary hit-boxes ensure instant, accurate hover on EVERY button */}
      <motion.nav
        aria-label="Command Dock"
        initial={{ y: 24, opacity: 0 }}
        animate={{ y: 0, opacity: 1 }}
        transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
        onPointerLeave={scheduleClose}
        className="relative flex items-center gap-0.5 sm:gap-1.5 px-2 sm:px-3 py-2 rounded-2xl border border-slate-200/80 dark:border-[#262238] bg-white/90 dark:bg-[#12101C]/92 backdrop-blur-2xl shadow-[0_18px_50px_rgba(0,0,0,0.35)] dark:shadow-[0_18px_60px_rgba(0,0,0,0.72)] overflow-visible"
      >
        {/* Centerpiece App Launcher Button featuring the 8-Blade Emblem + Quick Sub-Menu */}
        <div
          className="relative shrink-0"
          onPointerEnter={() => openHover('launcher')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'launcher' && (
              <DockSubMenuPopover
                config={launcherSubMenu}
                activeView={activeView}
                canManage={canManage}
                canAccessView={allowView}
                onPickItem={handleSubItemClick}
                onPointerEnter={() => openHover('launcher')}
                onPointerLeave={scheduleClose}
              />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={() => {
              closeImmediately();
              if (soundEnabled) playUiSound('open');
              onToggleLauncher();
            }}
            aria-label="Open module launcher"
            aria-expanded={hoveredId === 'launcher' || launcherOpen}
            className={`group relative flex items-center justify-center w-9 h-9 sm:w-10 sm:h-10 rounded-xl shrink-0 cursor-pointer transition-all duration-150 ${
              launcherOpen || hoveredId === 'launcher'
                ? 'bg-[#8B5CF6]/22 ring-1 ring-[#8B5CF6]/80 shadow-[0_0_22px_rgba(139,92,246,0.40)]'
                : 'hover:bg-slate-100 dark:hover:bg-[#09080F]'
            }`}
          >
            {/* Continuously rotating emblem — pauses smoothly & zooms when hovered or clicked */}
            <span
              className={`pointer-events-none inline-flex transition-transform duration-200 ease-out ${
                launcherOpen || hoveredId === 'launcher' ? 'scale-125' : 'group-hover:scale-125'
              }`}
            >
              <OctaGuardIcon
                size={28}
                animated
                pauseOnHover
                paused={launcherOpen || hoveredId === 'launcher'}
              />
            </span>
          </button>
        </div>

        <span className="hidden sm:block w-px h-6 bg-slate-200 dark:bg-[#262238] mx-0.5 shrink-0" />

        {/* Pinned Core Views with Hover Sub-Menu Flyouts (stationary hit-box, inner visual lift) */}
        {pinned.map((mod) => {
          const Icon = mod.icon;
          const subMenu = getPinnedSubMenu(mod.view, pendingUsbCount);
          const isSubActive = Boolean(subMenu?.coveredViews?.includes(activeView));
          const active = activeView === mod.view || isSubActive;
          const isHovered = showHoverUI && hoveredId === mod.view;

          return (
            <div
              key={mod.view}
              className="relative shrink-0"
              onPointerEnter={() => openHover(mod.view)}
              onPointerLeave={scheduleClose}
            >
              <AnimatePresence>
                {isHovered && subMenu ? (
                  <DockSubMenuPopover
                    config={subMenu}
                    activeView={activeView}
                    canManage={canManage}
                    canAccessView={allowView}
                    onPickItem={handleSubItemClick}
                    onPointerEnter={() => openHover(mod.view)}
                    onPointerLeave={scheduleClose}
                  />
                ) : isHovered ? (
                  <DockTooltipPill label={mod.label} />
                ) : null}
              </AnimatePresence>

              <button
                type="button"
                onClick={() => {
                  closeImmediately();
                  if (soundEnabled) playUiSound('click');
                  onSelectView(mod.view);
                }}
                aria-label={mod.label}
                aria-expanded={isHovered && Boolean(subMenu)}
                className={`relative flex items-center justify-center w-9 h-9 sm:w-10 sm:h-10 rounded-xl shrink-0 cursor-pointer transition-all duration-150 ${
                  active
                    ? `${mod.iconBg} ring-1 ring-current/25 shadow-sm`
                    : isHovered
                      ? `${mod.iconBg} scale-105`
                      : 'hover:bg-slate-100 dark:hover:bg-[#09080F]/80'
                }`}
              >
                <span
                  className={`pointer-events-none inline-flex transition-transform duration-150 ${
                    isHovered ? '-translate-y-0.5 scale-115' : ''
                  }`}
                >
                  <Icon className={`w-[18px] h-[18px] ${mod.iconColor} ${isHovered ? '' : mod.iconAnim}`} />
                </span>
                {mod.view === 'usb' && pendingUsbCount > 0 && (
                  <span className="pointer-events-none absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-[#EF4444] text-white font-mono text-[9.5px] font-bold flex items-center justify-center tabular-nums shadow-sm">
                    {pendingUsbCount}
                  </span>
                )}
                {subMenu && subMenu.items.length > 1 && isHovered && (
                  <span className="pointer-events-none absolute top-1 left-1/2 -translate-x-1/2 w-3 h-0.5 rounded-full bg-[#A78BFA]" />
                )}
                {active && (
                  <motion.span
                    layoutId="dock-active-dot"
                    className="pointer-events-none absolute bottom-1 w-1 h-1 rounded-full bg-[#A78BFA]"
                  />
                )}
              </button>
            </div>
          );
        })}

        {/* Expandable Grid Shortcut */}
        <div
          className="relative hidden md:block shrink-0"
          onPointerEnter={() => openHover('all-modules')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'all-modules' && (
              <DockTooltipPill label={`All Modules (${ALL_MODULES.length})`} shortcut={shortcuts.apps} tone="emerald" />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={() => {
              closeImmediately();
              if (soundEnabled) playUiSound('open');
              onToggleLauncher();
            }}
            aria-label="All security modules"
            className={`relative flex items-center justify-center w-10 h-10 rounded-xl shrink-0 cursor-pointer transition-colors duration-150 ${
              launcherOpen
                ? 'bg-[#6366F1]/18 text-[#6366F1] dark:text-[#818CF8]'
                : hoveredId === 'all-modules'
                  ? 'text-[#6366F1] dark:text-[#818CF8] bg-[#6366F1]/12'
                  : 'text-[#6366F1] dark:text-[#818CF8]'
            }`}
          >
            <span
              className={`pointer-events-none inline-flex transition-transform duration-150 ${
                hoveredId === 'all-modules' ? '-translate-y-0.5 scale-110' : 'icon-anim-float'
              }`}
            >
              <Grid2x2 className="w-[18px] h-[18px]" />
            </span>
          </button>
        </div>

        <span className="w-px h-6 bg-slate-200 dark:bg-[#262238] mx-0.5 shrink-0" />

        {/* Spotlight Global Search Trigger (OS-aware Ctrl+S / ⌘S, stationary hit-box, zero overlap) */}
        <div
          className="relative shrink-0"
          onPointerEnter={() => openHover('search')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'search' && (
              <DockTooltipPill label="Global Search" shortcut={shortcuts.search} tone="emerald" />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={() => {
              closeImmediately();
              onOpenSearch();
            }}
            className={`inline-flex items-center gap-2 h-9 px-3 rounded-xl border text-xs transition-all duration-150 cursor-pointer shrink-0 whitespace-nowrap ${
              hoveredId === 'search'
                ? 'border-[#8B5CF6] bg-[#8B5CF6]/12 text-[#7C3AED] dark:text-[#A78BFA] shadow-[0_0_0_1px_rgba(139,92,246,0.28)]'
                : 'border-slate-200 dark:border-[#262238] bg-slate-50/90 dark:bg-[#09080F]/90 text-slate-500 dark:text-[#948FA8]'
            }`}
            aria-label={`Global Search (${shortcuts.search})`}
          >
            <Search className="w-3.5 h-3.5 shrink-0 pointer-events-none text-[#8B5CF6] dark:text-[#A78BFA] icon-anim-pulse" />
            <span className="hidden lg:inline font-sans font-medium text-[11.5px] pointer-events-none">
              Search
            </span>
            <kbd className="hidden sm:inline-flex items-center justify-center font-sans font-semibold text-[10px] leading-none px-1.5 py-1 rounded-md bg-white dark:bg-[#12101C] border border-slate-200 dark:border-[#262238] text-slate-600 dark:text-[#948FA8] shrink-0 pointer-events-none">
              {shortcuts.search}
            </kbd>
          </button>
        </div>

        {/* Quick Actions Cluster */}
        {canManage && (
          <div
            className="relative shrink-0"
            onPointerEnter={() => openHover('warn')}
            onPointerLeave={scheduleClose}
          >
            <AnimatePresence>
              {showHoverUI && hoveredId === 'warn' && (
                <DockTooltipPill label="Send Live Warning" tone="amber" />
              )}
            </AnimatePresence>
            <button
              type="button"
              onClick={() => {
                closeImmediately();
                onOpenWarning();
              }}
              aria-label="Send Warning"
              className={`relative flex items-center justify-center w-9 h-9 rounded-xl text-[#F59E0B] cursor-pointer shrink-0 transition-colors duration-150 ${
                hoveredId === 'warn' ? 'bg-[#F59E0B]/18' : ''
              }`}
            >
              <span
                className={`pointer-events-none inline-flex transition-transform duration-150 ${
                  hoveredId === 'warn' ? '-translate-y-0.5 scale-110' : ''
                }`}
              >
                <BellRing className="w-4 h-4 icon-anim-wiggle" />
              </span>
            </button>
          </div>
        )}

        <div
          className="relative shrink-0"
          onPointerEnter={() => openHover('alerts')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'alerts' && (
              <DockTooltipPill
                label={notifBadge > 0 ? `Live Alerts (${notifBadge})` : 'Live Alerts'}
                tone="orange"
              />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={() => {
              closeImmediately();
              onToggleNotif();
            }}
            aria-label="Live Notifications"
            className={`relative flex items-center justify-center w-9 h-9 rounded-xl cursor-pointer shrink-0 transition-colors duration-150 ${
              notifOpen || hoveredId === 'alerts' ? 'bg-[#450A0A]/75 text-[#FCA5A5]' : 'text-[#FCA5A5]'
            }`}
          >
            <span
              className={`pointer-events-none inline-flex transition-transform duration-150 ${
                hoveredId === 'alerts' ? '-translate-y-0.5 scale-110' : ''
              }`}
            >
              <Bell className={`w-4 h-4 ${notifBadge > 0 ? 'icon-anim-wiggle' : 'icon-anim-float'}`} />
            </span>
            {notifBadge > 0 && (
              <span className="pointer-events-none absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-[#EF4444] text-white font-mono text-[9px] font-bold flex items-center justify-center tabular-nums shadow-sm">
                {notifBadge}
              </span>
            )}
          </button>
        </div>

        <div
          className="relative shrink-0"
          onPointerEnter={() => openHover('enroll')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'enroll' && (
              <DockTooltipPill label="Enroll Go Agent" tone="emerald" />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={() => {
              closeImmediately();
              onOpenEnroll();
            }}
            aria-label="Enroll Agent"
            className={`relative flex items-center justify-center w-9 h-9 rounded-xl text-white cursor-pointer shrink-0 transition-colors duration-150 ${
              hoveredId === 'enroll' ? 'bg-[#A78BFA]' : 'bg-[#8B5CF6]'
            }`}
          >
            <span
              className={`pointer-events-none inline-flex transition-transform duration-150 ${
                hoveredId === 'enroll' ? '-translate-y-0.5 scale-110' : ''
              }`}
            >
              <KeyRound className="w-4 h-4 icon-anim-tilt" />
            </span>
          </button>
        </div>

        <div
          className="relative hidden sm:block shrink-0"
          onPointerEnter={() => openHover('sound')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'sound' && (
              <DockTooltipPill
                label={soundEnabled ? 'Alert Sound: On' : 'Alert Sound: Muted'}
                align="right"
              />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={onToggleSound}
            className={`flex items-center justify-center w-8 h-8 rounded-lg cursor-pointer shrink-0 transition-colors duration-150 ${
              hoveredId === 'sound'
                ? 'text-[#A78BFA] bg-slate-100 dark:bg-[#09080F]/90'
                : 'text-slate-500 dark:text-[#948FA8]'
            }`}
            aria-label="Toggle sound"
          >
            <span
              className={`pointer-events-none inline-flex transition-transform duration-150 ${
                hoveredId === 'sound' ? 'scale-110' : ''
              }`}
            >
              {soundEnabled ? <Volume2 className="w-3.5 h-3.5 text-[#A78BFA]" /> : <VolumeX className="w-3.5 h-3.5" />}
            </span>
          </button>
        </div>

        <div
          className="relative shrink-0"
          onPointerEnter={() => openHover('theme')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'theme' && (
              <DockTooltipPill
                label={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
                align="right"
              />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={onToggleTheme}
            className={`flex items-center justify-center w-8 h-8 rounded-lg cursor-pointer shrink-0 transition-colors duration-150 ${
              hoveredId === 'theme'
                ? 'text-[#A78BFA] bg-slate-100 dark:bg-[#09080F]/90'
                : 'text-slate-500 dark:text-[#948FA8]'
            }`}
            aria-label="Toggle theme"
          >
            <span
              className={`pointer-events-none inline-flex transition-transform duration-150 ${
                hoveredId === 'theme' ? 'scale-110' : ''
              }`}
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5 text-[#FACC15] icon-anim-spin" /> : <Moon className="w-3.5 h-3.5 text-[#6366F1] icon-anim-tilt" />}
            </span>
          </button>
        </div>

        <div
          className="relative shrink-0"
          onPointerEnter={() => openHover('logout')}
          onPointerLeave={scheduleClose}
        >
          <AnimatePresence>
            {showHoverUI && hoveredId === 'logout' && (
              <DockTooltipPill label="Sign Out" tone="orange" align="right" />
            )}
          </AnimatePresence>
          <button
            type="button"
            onClick={onLogout}
            className={`flex items-center justify-center w-8 h-8 rounded-lg cursor-pointer shrink-0 transition-colors duration-150 ${
              hoveredId === 'logout'
                ? 'text-[#FCA5A5] bg-[#450A0A]/75'
                : 'text-slate-500 dark:text-[#948FA8]'
            }`}
            aria-label="Sign out"
          >
            <span
              className={`pointer-events-none inline-flex transition-transform duration-150 ${
                hoveredId === 'logout' ? 'scale-110' : ''
              }`}
            >
              <LogOut className="w-3.5 h-3.5 text-[#FCA5A5]" />
            </span>
          </button>
        </div>
      </motion.nav>
    </div>
  );
}

interface LauncherProps {
  open: boolean;
  activeView: NavView;
  pendingUsbCount: number;
  canManage: boolean;
  canAccessView?: (v: NavView) => boolean;
  onClose: () => void;
  onSelectView: (v: NavView) => void;
  onAction: (action: 'add-endpoint' | 'send-warning' | 'enroll' | 'sim-usb') => void;
}

const DOMAINS: Array<{ id: ModuleItem['domain']; tagline: string; accent: string }> = [
  { id: 'Observe', tagline: 'Visibility & Hunting', accent: 'text-[#A78BFA]' },
  { id: 'Protect', tagline: 'Zero-Trust Defense', accent: 'text-[#818CF8]' },
  { id: 'Respond', tagline: 'Containment & Intel', accent: 'text-[#FCA5A5]' },
  { id: 'Govern', tagline: 'Compliance & Exports', accent: 'text-[#F59E0B]' },
];

export function ModuleLauncherOverlay({
  open,
  activeView,
  pendingUsbCount,
  canManage,
  canAccessView,
  onClose,
  onSelectView,
  onAction,
}: LauncherProps) {
  const allowView = canAccessView ?? (() => true);
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          onClick={onClose}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 dark:bg-[#09080F]/82 backdrop-blur-2xl p-4 sm:p-8 pb-24 overflow-y-auto no-print"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.94, y: 18 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 12 }}
            transition={{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-5xl rounded-3xl border border-slate-200 dark:border-[#262238] bg-white/95 dark:bg-[#12101C]/95 p-6 sm:p-8 shadow-2xl space-y-6"
          >
            {/* Header */}
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-[#262238]">
              <div className="flex items-center gap-3.5">
                <OctaGuardIcon size={40} animated />
                <div>
                  <h2 className="font-display text-lg font-extrabold tracking-tight text-slate-900 dark:text-[#F3F2F8]">
                    OctaGuard Command Matrix
                  </h2>
                  <p className="font-mono text-[11px] text-slate-500 dark:text-[#948FA8]">
                    {ALL_MODULES.length} Zero-Trust Security Modules · Press ⌘G / Ctrl+G to toggle anytime
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="p-2 rounded-xl border border-slate-200 dark:border-[#262238] text-slate-500 dark:text-[#948FA8] hover:border-[#EF4444] hover:text-[#FCA5A5] cursor-pointer"
                aria-label="Close launcher"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* 4-Domain Bento Module Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {DOMAINS.map((dom) => {
                const items = ALL_MODULES.filter((m) => m.domain === dom.id && allowView(m.view));
                if (items.length === 0) return null;
                return (
                  <div key={dom.id} className="space-y-2.5">
                    <div className="flex items-center justify-between px-1">
                      <span className={`font-mono text-[11px] font-bold uppercase tracking-[0.2em] ${dom.accent}`}>
                        {dom.id}
                      </span>
                      <span className="text-[11px] text-slate-500 dark:text-[#948FA8]">{dom.tagline}</span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      {items.map((mod) => {
                        const Icon = mod.icon;
                        const active = mod.view === activeView;
                        return (
                          <button
                            key={mod.view}
                            type="button"
                            onClick={() => {
                              onSelectView(mod.view);
                              onClose();
                            }}
                            className={`group text-left rounded-2xl border p-3.5 transition-all cursor-pointer ${
                              active
                                ? 'border-[#8B5CF6] bg-[#8B5CF6]/14'
                                : 'border-slate-200 dark:border-[#262238] bg-slate-50/70 dark:bg-[#09080F]/70 hover:border-[#A78BFA]/60 hover:-translate-y-0.5'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 transition-transform duration-150 group-hover:scale-110 ${mod.iconBg}`}>
                                <Icon className={`w-4 h-4 ${mod.iconColor} ${mod.iconAnim}`} />
                              </span>
                              {mod.view === 'usb' && pendingUsbCount > 0 && (
                                <span className="font-mono text-[10px] font-bold text-[#FCA5A5] tabular-nums">
                                  {pendingUsbCount} held
                                </span>
                              )}
                            </div>
                            <div className="font-display text-xs font-bold text-slate-900 dark:text-[#F3F2F8] mt-2">
                              {mod.label}
                            </div>
                            <div className="text-[10.5px] text-slate-500 dark:text-[#948FA8] mt-0.5 leading-snug">
                              {mod.description}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Instant Tactical Actions Strip */}
            <div className="pt-4 border-t border-slate-200 dark:border-[#262238] flex flex-wrap items-center gap-2">
              <span className="font-mono text-[10.5px] text-slate-500 dark:text-[#948FA8] uppercase tracking-wider mr-2">
                Quick Actions:
              </span>
              {canManage && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onAction('add-endpoint');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8B5CF6]/14 border border-[#8B5CF6]/40 text-[#A78BFA] text-xs font-medium hover:bg-[#8B5CF6] hover:text-white transition-colors cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Static Endpoint</span>
                </button>
              )}
              {canManage && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onAction('send-warning');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#F59E0B]/12 border border-[#F59E0B]/35 text-[#F59E0B] text-xs font-medium hover:bg-[#F59E0B] hover:text-[#09080F] transition-colors cursor-pointer"
                >
                  <BellRing className="w-3.5 h-3.5" />
                  <span>Send Live Warning</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onAction('enroll');
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#262238] text-slate-700 dark:text-[#F3F2F8] text-xs font-medium hover:border-[#A78BFA] cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5 text-[#A78BFA]" />
                <span>Enroll Go Agent</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onAction('sim-usb');
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#EF4444]/35 text-[#FCA5A5] text-xs font-medium hover:bg-[#450A0A]/90 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Simulate USB Event</span>
              </button>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

interface SpotlightProps {
  open: boolean;
  query: string;
  results: PaletteResult[];
  onChangeQuery: (q: string) => void;
  onClose: () => void;
  onPick: (item: PaletteResult) => void;
}

export function SpotlightPalette({
  open,
  query,
  results,
  onChangeQuery,
  onClose,
  onPick,
}: SpotlightProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      window.setTimeout(() => inputRef.current?.focus(), 40);
    }
  }, [open]);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={onClose}
          className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] bg-black/55 dark:bg-[#09080F]/75 backdrop-blur-md px-4 no-print"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: -8 }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-xl rounded-2xl border border-slate-200 dark:border-[#262238] bg-white dark:bg-[#12101C] shadow-2xl overflow-hidden"
          >
            <div className="flex items-center gap-3 px-4 py-3.5 border-b border-slate-200 dark:border-[#262238]">
              <Search className="w-4 h-4 text-[#A78BFA] shrink-0" />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => onChangeQuery(e.target.value)}
                placeholder="Jump to any module, endpoint, static IP, MAC, CVE, or action..."
                className="flex-1 bg-transparent text-sm text-slate-900 dark:text-[#F3F2F8] placeholder:text-slate-400 dark:placeholder:text-[#948FA8]/70 focus:outline-none font-sans"
              />
              <kbd className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-slate-200 dark:border-[#262238] text-slate-400">
                ESC
              </kbd>
            </div>

            <div className="max-h-80 overflow-y-auto divide-y divide-slate-100 dark:divide-[#262238]/60">
              {results.length > 0 ? (
                results.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      onPick(item);
                      onClose();
                    }}
                    className="w-full text-left px-4 py-3 hover:bg-slate-50 dark:hover:bg-[#09080F] flex items-center justify-between gap-3 cursor-pointer transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-semibold text-slate-900 dark:text-[#F3F2F8] truncate">
                        {item.title}
                      </div>
                      <div className="font-mono text-[10.5px] text-slate-500 dark:text-[#948FA8] truncate mt-0.5">
                        {item.subtitle}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span
                        className={`font-mono text-[10px] px-1.5 py-0.5 rounded ${
                          item.accent === 'orange'
                            ? 'bg-[#450A0A]/75 text-[#FCA5A5]'
                            : item.accent === 'amber'
                              ? 'bg-[#F59E0B]/12 text-[#F59E0B]'
                              : 'bg-[#8B5CF6]/14 text-[#A78BFA]'
                        }`}
                      >
                        {item.group}
                      </span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                    </div>
                  </button>
                ))
              ) : (
                <div className="px-4 py-8 text-center text-xs text-slate-500 dark:text-[#948FA8]">
                  No matching modules, endpoints, CVEs, or actions found.
                </div>
              )}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
