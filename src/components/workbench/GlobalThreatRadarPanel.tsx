import React, { useMemo, useState } from 'react';
import { ArrowUpDown, Plus, RefreshCw, Search, ShieldAlert, Trash2 } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/src/components/ui/dialog';
import { Input } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import { formatCountdown } from '@/src/lib/document-service';
import type { SourceFetchStatus } from '@/src/lib/threat-radar';
import { cn } from '@/src/lib/utils';
import type {
  IntelligenceSource,
  NetworkMode,
  RadarEcosystem,
  RadarVulnerability,
  RefreshIntervalMinutes,
  Severity,
  TechStackProfile,
} from '@/src/types/vulnlens';

export const ALL_ECOSYSTEMS: readonly RadarEcosystem[] = [
  'npm',
  'PyPI',
  'Maven',
  'Go',
  'crates.io',
  'NuGet',
  'Debian',
  'Alpine',
];

const SEVERITY_TEXT: Readonly<Record<Severity, string>> = {
  CRITICAL: 'text-rose-700 dark:text-rose-400',
  HIGH: 'text-amber-700 dark:text-amber-400',
  MEDIUM: 'text-blue-700 dark:text-blue-400',
  LOW: 'text-muted-foreground',
};

interface GlobalThreatRadarPanelProps {
  readonly filteredRadar: RadarVulnerability[];
  readonly repoCveSet: ReadonlySet<string>;
  readonly intelligenceSource: IntelligenceSource;
  readonly networkMode: NetworkMode;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly countdownSeconds: number;
  readonly profiles: TechStackProfile[];
  readonly activeProfileId: string;
  readonly isRadarSyncing: boolean;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly radarSearch: string;
  readonly radarEcosystem: string;
  readonly radarSeverity: string;
  readonly radarKevOnly: boolean;
  readonly onChangeRadarSearch: (v: string) => void;
  readonly onChangeRadarEcosystem: (v: string) => void;
  readonly onChangeRadarSeverity: (v: string) => void;
  readonly onToggleRadarKevOnly: () => void;
  readonly onChangeIntelligenceSource: (source: IntelligenceSource) => void;
  readonly onChangeRefreshInterval: (mins: RefreshIntervalMinutes) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onSelectProfile: (id: string) => void;
  readonly onCreateProfile: (profile: TechStackProfile) => void;
  readonly onDeleteProfile: (id: string) => void;
  readonly onSelectDetail: (item: RadarVulnerability) => void;
}

export const GlobalThreatRadarPanel = React.memo(function GlobalThreatRadarPanel({
  filteredRadar,
  repoCveSet,
  intelligenceSource,
  networkMode,
  refreshIntervalMinutes,
  countdownSeconds,
  profiles,
  activeProfileId,
  isRadarSyncing,
  radarLastSyncedAt,
  radarStatuses,
  radarSearch,
  radarEcosystem,
  radarSeverity,
  radarKevOnly,
  onChangeRadarSearch,
  onChangeRadarEcosystem,
  onChangeRadarSeverity,
  onToggleRadarKevOnly,
  onChangeIntelligenceSource,
  onChangeRefreshInterval,
  onRefreshRadarNow,
  onSelectProfile,
  onCreateProfile,
  onDeleteProfile,
  onSelectDetail,
}: GlobalThreatRadarPanelProps) {
  const [profileDialogOpen, setProfileDialogOpen] = useState(false);
  const [newProfileName, setNewProfileName] = useState('');
  const [newProfileDesc, setNewProfileDesc] = useState('');
  const [newProfileEcosystems, setNewProfileEcosystems] = useState<RadarEcosystem[]>([
    'npm',
    'Maven',
  ]);
  const [sortBy, setSortBy] = useState<'cvss' | 'epss' | 'modified'>('cvss');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const toggleSort = (field: 'cvss' | 'epss' | 'modified') => {
    if (sortBy === field) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(field);
      setSortDir('desc');
    }
  };

  const sortedRadar = useMemo(() => {
    const dir = sortDir === 'asc' ? 1 : -1;
    return [...filteredRadar].sort((a, b) => {
      if (sortBy === 'epss') return (a.epssScore - b.epssScore) * dir;
      if (sortBy === 'modified') return a.modifiedAt.localeCompare(b.modifiedAt) * dir;
      return (a.cvssScore - b.cvssScore) * dir;
    });
  }, [filteredRadar, sortBy, sortDir]);

  const handleSaveProfile = () => {
    const trimmed = newProfileName.trim();
    if (!trimmed || newProfileEcosystems.length === 0) return;
    const created: TechStackProfile = {
      id: `profile-custom-${Date.now()}`,
      name: trimmed,
      description: newProfileDesc.trim() || `Custom stack (${newProfileEcosystems.join(', ')})`,
      ecosystems: newProfileEcosystems,
      isBuiltIn: false,
    };
    onCreateProfile(created);
    onSelectProfile(created.id);
    setNewProfileName('');
    setNewProfileDesc('');
    setProfileDialogOpen(false);
  };

  return (
    <div className="space-y-4">
      {/* Feed Controller + Tech Stack Profile Bar */}
      <div className="rounded-lg border border-border bg-card p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-muted-foreground">Intel Source:</span>
            <div className="w-52">
              <Select
                value={intelligenceSource}
                onValueChange={(v) => onChangeIntelligenceSource(v as IntelligenceSource)}
              >
                <SelectTrigger className="h-8 text-xs" aria-label="Intelligence source">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="UNIFIED">Unified (OSV + NVD + KEV)</SelectItem>
                  <SelectItem value="OSV">OSV.dev Advisories</SelectItem>
                  <SelectItem value="NVD">NIST NVD 2.0</SelectItem>
                  <SelectItem value="CISA_KEV">CISA KEV Only</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="w-32">
              <Select
                value={String(refreshIntervalMinutes)}
                onValueChange={(v) =>
                  onChangeRefreshInterval(Number(v) as RefreshIntervalMinutes)
                }
                disabled={networkMode === 'AIR_GAPPED'}
              >
                <SelectTrigger className="h-8 text-xs" aria-label="Radar refresh interval">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">Manual Sync</SelectItem>
                  <SelectItem value="5">Every 5 mins</SelectItem>
                  <SelectItem value="15">Every 15 mins</SelectItem>
                  <SelectItem value="30">Every 30 mins</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onRefreshRadarNow}
              disabled={isRadarSyncing}
              className="h-8 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={cn('h-3.5 w-3.5', isRadarSyncing && 'animate-spin')} />
              <span className="font-mono tabular-nums">
                {networkMode === 'LIVE_OSV' && refreshIntervalMinutes > 0
                  ? `Refresh (${formatCountdown(countdownSeconds)})`
                  : 'Refresh Now'}
              </span>
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
            {radarStatuses.map((st) => (
              <span key={st.source} className="font-mono">
                {st.source}:{' '}
                <strong className="text-foreground">
                  {st.state === 'live'
                    ? 'Live'
                    : st.state === 'cached'
                    ? 'Cached'
                    : st.state === 'offline'
                    ? 'Offline'
                    : 'Snapshot'}
                </strong>
              </span>
            ))}
            {radarLastSyncedAt && (
              <span className="tabular-nums">
                Synced {new Date(radarLastSyncedAt).toLocaleTimeString()}
              </span>
            )}
          </div>
        </div>

        {/* Tech Stack Profiles */}
        <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-border">
          <span className="text-xs font-medium text-muted-foreground mr-1">Tech Stack:</span>
          {profiles.map((p) => {
            const isActive = p.id === activeProfileId;
            return (
              <div key={p.id} className="inline-flex items-center">
                <button
                  type="button"
                  aria-pressed={isActive}
                  onClick={() => onSelectProfile(p.id)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap',
                    isActive
                      ? 'border-blue-600 dark:border-blue-400 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300'
                      : 'border-border bg-background text-muted-foreground hover:text-foreground hover:bg-muted/50'
                  )}
                >
                  <span>{p.name}</span>
                </button>
                {!p.isBuiltIn && (
                  <button
                    type="button"
                    onClick={() => onDeleteProfile(p.id)}
                    title={`Delete ${p.name}`}
                    aria-label={`Delete ${p.name}`}
                    className="ml-0.5 p-1 text-muted-foreground hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                )}
              </div>
            );
          })}

          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 px-2 text-xs text-blue-700 dark:text-blue-400 whitespace-nowrap shrink-0"
            onClick={() => setProfileDialogOpen(true)}
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Save Custom Stack</span>
          </Button>
        </div>
      </div>

      {/* Radar Search & Filter Row */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            value={radarSearch}
            onChange={(e) => onChangeRadarSearch(e.target.value)}
            placeholder="Search global CVEs, packages, or OWASP categories..."
            aria-label="Search global threat radar"
            className="pl-8 bg-card"
          />
        </div>

        <div className="w-36">
          <Select value={radarEcosystem} onValueChange={onChangeRadarEcosystem}>
            <SelectTrigger className="bg-card" aria-label="Filter radar by ecosystem">
              <SelectValue placeholder="Ecosystem" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="ALL">All Ecosystems</SelectItem>
              {ALL_ECOSYSTEMS.map((eco) => (
                <SelectItem key={eco} value={eco}>
                  {eco}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="w-36">
          <Select value={radarSeverity} onValueChange={onChangeRadarSeverity}>
            <SelectTrigger className="bg-card" aria-label="Filter radar by severity">
              <SelectValue placeholder="Severity" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="ALL">All Severities</SelectItem>
              <SelectItem value="CRITICAL">Critical</SelectItem>
              <SelectItem value="HIGH">High</SelectItem>
              <SelectItem value="MEDIUM">Medium</SelectItem>
              <SelectItem value="LOW">Low</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <Button
          type="button"
          variant={radarKevOnly ? 'destructive' : 'outline'}
          size="sm"
          aria-pressed={radarKevOnly}
          onClick={onToggleRadarKevOnly}
          className="whitespace-nowrap shrink-0"
        >
          <ShieldAlert className="h-3.5 w-3.5" />
          <span>CISA KEV Only</span>
        </Button>
      </div>

      {/* Radar Table */}
      <div className="rounded-lg border border-border bg-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-muted/50 text-[11px] font-semibold tracking-wide text-muted-foreground">
                <th className="py-2.5 px-4">
                  <button
                    type="button"
                    onClick={() => toggleSort('cvss')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>Severity &amp; CVSS</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="py-2.5 px-4">CVE &amp; Package</th>
                <th className="py-2.5 px-4">Ecosystem</th>
                <th className="py-2.5 px-4">
                  <button
                    type="button"
                    onClick={() => toggleSort('epss')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>EPSS &amp; KEV</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="py-2.5 px-4">Fixed Version</th>
                <th className="py-2.5 px-4">
                  <button
                    type="button"
                    onClick={() => toggleSort('modified')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>Source &amp; Updated</span>
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-xs">
              {sortedRadar.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 px-4 text-center text-muted-foreground">
                    No global radar advisories match the selected Tech Stack Profile or filters.
                  </td>
                </tr>
              ) : (
                sortedRadar.map((item) => {
                  const inRepo = repoCveSet.has(item.cveId.toUpperCase());
                  return (
                    <tr
                      key={item.id}
                      tabIndex={0}
                      onClick={() => onSelectDetail(item)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onSelectDetail(item);
                        }
                      }}
                      aria-label={`Inspect radar advisory ${item.cveId} for ${item.packageName}`}
                      className="hover:bg-muted/40 focus-visible:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring transition-colors cursor-pointer"
                    >
                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                        <span className={cn('font-semibold', SEVERITY_TEXT[item.severity])}>
                          {item.severity}
                        </span>
                        <span className="text-muted-foreground mx-1.5" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-foreground">{item.cvssScore.toFixed(1)}</span>
                      </td>

                      <td className="py-3 px-4 align-top">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-foreground">
                            {item.cveId}
                          </span>
                          <span className="font-mono text-muted-foreground">
                            {item.packageName}
                          </span>
                          {inRepo && (
                            <span className="text-[11px] font-semibold text-rose-700 dark:text-rose-400">
                              · In Your Repo
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-[11px] text-muted-foreground line-clamp-1">
                          {item.title}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-foreground">
                        {item.ecosystem}
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                        <div className="text-amber-700 dark:text-amber-400 font-medium">
                          {(item.epssScore * 100).toFixed(1)}%
                        </div>
                        {item.kevEntry && (
                          <div className="text-[11px] font-semibold text-rose-700 dark:text-rose-400">
                            KEV · Due {item.kevEntry.dueDate}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-emerald-700 dark:text-emerald-400">
                        {item.fixedVersion || 'See advisory'}
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <div className="font-mono text-[11px] text-foreground">{item.source}</div>
                        <div className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          {item.modifiedAt.slice(0, 10)}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Save Custom Tech Stack Profile Dialog */}
      <Dialog open={profileDialogOpen} onOpenChange={setProfileDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Save Custom Tech Stack Profile</DialogTitle>
            <DialogDescription>
              Saved locally in your browser IndexedDB to filter Global Threat Radar feeds to your
              team&apos;s exact ecosystems.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-1">
              <label htmlFor="profile-name-input" className="text-xs font-medium text-foreground">
                Profile Name
              </label>
              <Input
                id="profile-name-input"
                value={newProfileName}
                onChange={(e) => setNewProfileName(e.target.value)}
                placeholder="e.g. Payments Java + React"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="profile-desc-input" className="text-xs font-medium text-foreground">
                Description (optional)
              </label>
              <Input
                id="profile-desc-input"
                value={newProfileDesc}
                onChange={(e) => setNewProfileDesc(e.target.value)}
                placeholder="e.g. Core checkout microservices and web storefront"
              />
            </div>
            <div className="space-y-2">
              <span className="text-xs font-medium text-foreground block">Ecosystems</span>
              <div className="flex flex-wrap gap-2">
                {ALL_ECOSYSTEMS.map((eco) => {
                  const selected = newProfileEcosystems.includes(eco);
                  return (
                    <button
                      key={eco}
                      type="button"
                      aria-pressed={selected}
                      onClick={() =>
                        setNewProfileEcosystems((prev) =>
                          prev.includes(eco) ? prev.filter((x) => x !== eco) : [...prev, eco]
                        )
                      }
                      className={cn(
                        'rounded-md border px-2.5 py-1 text-xs font-mono transition-colors cursor-pointer',
                        selected
                          ? 'border-blue-600 dark:border-blue-400 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 font-medium'
                          : 'border-border bg-background text-muted-foreground hover:text-foreground'
                      )}
                    >
                      {eco}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setProfileDialogOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              onClick={handleSaveProfile}
              disabled={!newProfileName.trim() || newProfileEcosystems.length === 0}
            >
              Save Profile
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
});
