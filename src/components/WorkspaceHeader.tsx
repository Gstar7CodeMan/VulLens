import React from 'react';
import {
  BarChart3,
  Briefcase,
  Code2,
  FlaskConical,
  HelpCircle,
  Layers,
  LayoutDashboard,
  Moon,
  Radio,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  WifiOff,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import type { ActiveScreen } from '@/src/hooks/useVulnLensWorkspace';
import { formatCountdown } from '@/src/lib/document-service';
import type { SourceFetchStatus } from '@/src/lib/threat-radar';
import { cn } from '@/src/lib/utils';
import type {
  NetworkMode,
  RefreshIntervalMinutes,
  ThemeMode,
  UserRole,
} from '@/src/types/vulnlens';

interface WorkspaceHeaderProps {
  readonly activeScreen: ActiveScreen;
  readonly userRole: UserRole;
  readonly themeMode: ThemeMode;
  readonly networkMode: NetworkMode;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly countdownSeconds: number;
  readonly isRadarSyncing: boolean;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly findingsCount: number;
  readonly radarCount: number;
  readonly documentsCount: number;
  readonly blockedAuditCount: number;
  readonly onChangeScreen: (screen: ActiveScreen) => void;
  readonly onChangeRole: (role: UserRole) => void;
  readonly onToggleTheme: () => void;
  readonly onChangeNetworkMode: (mode: NetworkMode) => void;
  readonly onChangeRefreshInterval: (mins: RefreshIntervalMinutes) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onOpenHelp: (tab: 'guide' | 'selftest' | 'faq') => void;
}

const ROLE_OPTIONS: ReadonlyArray<{
  readonly id: UserRole;
  readonly label: string;
  readonly icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'dev', label: 'Developer', icon: Code2 },
  { id: 'architect', label: 'Architect', icon: Layers },
  { id: 'po', label: 'Product Owner', icon: Briefcase },
  { id: 'manager', label: 'Manager', icon: BarChart3 },
  { id: 'seceng', label: 'Security Eng', icon: ShieldCheck },
];

function VulnLensMark() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M12 2.25L4.25 5.4V11.3C4.25 16.25 7.55 20.6 12 21.75C16.45 20.6 19.75 16.25 19.75 11.3V5.4L12 2.25Z"
        className="stroke-blue-600 dark:stroke-blue-400 fill-blue-50 dark:fill-slate-900"
        strokeWidth="1.75"
      />
      <circle
        cx="12"
        cy="11.5"
        r="3.1"
        className="stroke-emerald-600 dark:stroke-emerald-400"
        strokeWidth="1.75"
      />
      <path
        d="M14.3 13.8L16.6 16.1"
        className="stroke-blue-600 dark:stroke-blue-400"
        strokeWidth="1.75"
        strokeLinecap="round"
      />
    </svg>
  );
}

export const WorkspaceHeader = React.memo(function WorkspaceHeader({
  activeScreen,
  userRole,
  themeMode,
  networkMode,
  refreshIntervalMinutes,
  countdownSeconds,
  isRadarSyncing,
  radarLastSyncedAt,
  radarStatuses,
  findingsCount,
  radarCount,
  documentsCount,
  blockedAuditCount,
  onChangeScreen,
  onChangeRole,
  onToggleTheme,
  onChangeNetworkMode,
  onChangeRefreshInterval,
  onRefreshRadarNow,
  onOpenHelp,
}: WorkspaceHeaderProps) {
  const navItems: ReadonlyArray<{
    readonly id: ActiveScreen;
    readonly label: string;
    readonly icon: React.ComponentType<{ className?: string }>;
    readonly count?: number;
  }> = [
    {
      id: 'overview',
      label: 'Overview',
      icon: LayoutDashboard,
      count: findingsCount > 0 ? findingsCount : radarCount,
    },
    { id: 'fixes', label: 'Code Fixes', icon: Code2 },
    {
      id: 'settings',
      label: 'Upload & Settings',
      icon: SlidersHorizontal,
      count:
        documentsCount > 0 ? documentsCount : blockedAuditCount > 0 ? blockedAuditCount : undefined,
    },
  ];

  const liveFeedCount = radarStatuses.filter((s) => s.state === 'live').length;

  return (
    <>
      {/* Single-Row Sticky Top Navigation Bar (keeps mobile sticky height compact) */}
      <header className="sticky top-0 z-40 border-b border-border bg-card/95 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          {/* Zone 1: Clean single-element Brand Wordmark */}
          <button
            type="button"
            onClick={() => onChangeScreen('overview')}
            className="flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-md"
          >
            <VulnLensMark />
            <span className="text-sm font-bold tracking-tight text-foreground">VulnLens</span>
          </button>

          {/* Zone 2: Clean single-line Primary Nav Links */}
          <nav
            aria-label="Primary workspace navigation"
            className="hidden md:flex items-center gap-6"
          >
            {navItems.map((item) => {
              const active = activeScreen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => onChangeScreen(item.id)}
                  className={cn(
                    'relative py-4 text-xs font-medium transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer border-b-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    active
                      ? 'border-blue-600 dark:border-blue-400 text-foreground'
                      : 'border-transparent text-muted-foreground hover:text-foreground'
                  )}
                >
                  <span>{item.label}</span>
                  {item.count !== undefined && item.count > 0 && (
                    <span className="ml-1.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Compact Mode Switch + Help + Theme */}
          <div className="flex items-center gap-2 shrink-0">
            <div
              role="group"
              aria-label="Network mode switch"
              className={cn(
                'inline-flex items-center rounded-md border p-0.5 transition-colors',
                networkMode === 'LIVE_OSV'
                  ? 'border-emerald-300 dark:border-emerald-500/50 bg-emerald-50/70 dark:bg-emerald-950/30'
                  : 'border-amber-300 dark:border-amber-500/50 bg-amber-50/70 dark:bg-amber-950/30'
              )}
            >
              <button
                type="button"
                aria-pressed={networkMode === 'LIVE_OSV'}
                onClick={() => onChangeNetworkMode('LIVE_OSV')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer',
                  networkMode === 'LIVE_OSV'
                    ? 'bg-emerald-600 text-white shadow-xs'
                    : 'text-muted-foreground hover:text-foreground'
                )}
              >
                <Radio className="h-3 w-3" />
                <span>Live</span>
              </button>
              <button
                type="button"
                aria-pressed={networkMode === 'AIR_GAPPED'}
                onClick={() => onChangeNetworkMode('AIR_GAPPED')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer',
                  networkMode === 'AIR_GAPPED'
                    ? 'bg-amber-600 text-white shadow-xs'
                    : 'text-muted-foreground hover:text-foreground'
                )}
              >
                <WifiOff className="h-3 w-3" />
                <span>Air-Gap</span>
              </button>
            </div>

            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-8 px-2.5 text-xs whitespace-nowrap shrink-0"
              onClick={() => onOpenHelp('guide')}
            >
              <HelpCircle className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
              <span className="hidden sm:inline">Help &amp; FAQ</span>
            </Button>

            <Button
              type="button"
              variant="outline"
              size="icon"
              onClick={onToggleTheme}
              title={themeMode === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
              aria-label={themeMode === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
            >
              {themeMode === 'light' ? (
                <Moon className="h-3.5 w-3.5 text-muted-foreground" />
              ) : (
                <Sun className="h-3.5 w-3.5 text-amber-400" />
              )}
            </Button>
          </div>
        </div>
      </header>

      {/* Non-Sticky Workspace Utility Bar: Mobile Nav + Role Persona + Live/Air-Gap Telemetry & Refresh Controls */}
      <div className="border-b border-border bg-muted/35">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-2 flex flex-wrap items-center justify-between gap-3">
          {/* Mobile Navigation Pills (only visible below md) */}
          <nav
            aria-label="Mobile workspace navigation"
            className="flex md:hidden items-center gap-1 w-full pb-1.5 border-b border-border/70 overflow-x-auto"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeScreen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => onChangeScreen(item.id)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer',
                    active
                      ? 'bg-card text-foreground border border-border'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Left: Role Persona Segmented Control */}
          <div className="flex items-center gap-2.5 min-w-0 max-w-full">
            <span className="text-[11px] font-medium text-muted-foreground hidden md:inline shrink-0">
              Profile:
            </span>
            <div
              role="group"
              aria-label="Workspace role profile"
              className="hidden md:inline-flex items-center rounded-md border border-border bg-card p-0.5 max-w-full overflow-x-auto"
            >
              {ROLE_OPTIONS.map((role) => {
                const Icon = role.icon;
                const active = userRole === role.id;
                return (
                  <button
                    key={role.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => onChangeRole(role.id)}
                    className={cn(
                      'inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer',
                      active
                        ? 'bg-muted text-foreground'
                        : 'text-muted-foreground hover:text-foreground'
                    )}
                  >
                    <Icon
                      className={cn(
                        'h-3.5 w-3.5',
                        active ? 'text-blue-600 dark:text-blue-400' : 'text-muted-foreground'
                      )}
                    />
                    <span>{role.label}</span>
                  </button>
                );
              })}
            </div>
            <div className="md:hidden w-40">
              <Select value={userRole} onValueChange={(v) => onChangeRole(v as UserRole)}>
                <SelectTrigger className="h-7 text-xs bg-card" aria-label="Select role profile">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ROLE_OPTIONS.map((r) => (
                    <SelectItem key={r.id} value={r.id}>
                      {r.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* Right: Live Feed Status + Refresh Frequency + Test Button */}
          <div className="flex flex-wrap items-center gap-2.5 text-xs min-w-0">
            <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
              {networkMode === 'LIVE_OSV' ? (
                <>
                  <span className="font-semibold text-emerald-700 dark:text-emerald-400">
                    Live Intel
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {radarStatuses.length > 0
                      ? radarStatuses
                          .map(
                            (st) =>
                              `${st.source}: ${
                                st.state === 'live'
                                  ? 'Live'
                                  : st.state === 'cached'
                                  ? 'Cached'
                                  : 'Snapshot'
                              }`
                          )
                          .join(' · ')
                      : 'Connecting feeds...'}
                  </span>
                  {radarLastSyncedAt && (
                    <span className="hidden xl:inline font-mono tabular-nums">
                      ({liveFeedCount > 0 ? 'Verified' : 'Synced'}{' '}
                      {new Date(radarLastSyncedAt).toLocaleTimeString()})
                    </span>
                  )}
                </>
              ) : (
                <>
                  <span className="font-semibold text-amber-700 dark:text-amber-400">
                    Air-Gap Active
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    Offline snapshots only ({blockedAuditCount} blocked)
                  </span>
                </>
              )}
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <div className="w-28">
                <Select
                  value={String(refreshIntervalMinutes)}
                  onValueChange={(v) =>
                    onChangeRefreshInterval(Number(v) as RefreshIntervalMinutes)
                  }
                  disabled={networkMode === 'AIR_GAPPED'}
                >
                  <SelectTrigger
                    className="h-7 text-[11px] bg-card px-2"
                    aria-label="Live feed refresh interval"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="0">Manual Only</SelectItem>
                    <SelectItem value="5">Every 5 mins</SelectItem>
                    <SelectItem value="15">Every 15 mins</SelectItem>
                    <SelectItem value="30">Every 30 mins</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {networkMode === 'LIVE_OSV' && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={isRadarSyncing}
                  onClick={onRefreshRadarNow}
                  className="h-7 px-2 text-[11px] bg-card font-mono tabular-nums whitespace-nowrap shrink-0"
                  title="Sync live feeds now"
                >
                  <RefreshCw className={cn('h-3 w-3', isRadarSyncing && 'animate-spin')} />
                  <span>
                    {refreshIntervalMinutes > 0
                      ? formatCountdown(countdownSeconds)
                      : 'Sync Now'}
                  </span>
                </Button>
              )}

              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 px-2 text-[11px] bg-card whitespace-nowrap shrink-0"
                onClick={() => onOpenHelp('selftest')}
              >
                <FlaskConical className="h-3 w-3 text-blue-600 dark:text-blue-400" />
                <span>Test Mode</span>
              </Button>
            </div>
          </div>
        </div>
      </div>
    </>
  );
});
