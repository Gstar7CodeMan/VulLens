import React, { useMemo } from 'react';
import { BarChart3, Clock, Play, ShieldAlert, Upload, Users, Wrench } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { cn } from '@/src/lib/utils';
import type { CorrelatedFinding, TriageNote } from '@/src/types/vulnlens';

interface ManagerMetricsPanelProps {
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly selectedGroupFilter: string;
  readonly onSelectGroupFilter: (group: string) => void;
  readonly onLoadSampleSandbox: () => void;
  readonly onGoToUpload: () => void;
}

interface TeamBacklogRow {
  readonly group: string;
  readonly total: number;
  readonly critHigh: number;
  readonly kevCount: number;
  readonly overdueCount: number;
  readonly quickPatchCount: number;
  readonly avgAgeDays: number;
  readonly resolvedCount: number;
}

export const ManagerMetricsPanel = React.memo(function ManagerMetricsPanel({
  findings,
  triageNotes,
  selectedGroupFilter,
  onSelectGroupFilter,
  onLoadSampleSandbox,
  onGoToUpload,
}: ManagerMetricsPanelProps) {
  const analytics = useMemo(() => {
    const teamMap = new Map<
      string,
      {
        total: number;
        critHigh: number;
        kevCount: number;
        overdueCount: number;
        quickPatchCount: number;
        ageSum: number;
        resolvedCount: number;
      }
    >();

    const effortCounts = {
      'Quick Patch': 0,
      'CI Rebuild': 0,
      'Base Image Upgrade': 0,
      'Major Upgrade': 0,
      'Manual Review': 0,
    };

    const agingBuckets = {
      fresh: 0, // 0-7d
      recent: 0, // 8-30d
      aging: 0, // 31-90d
      stale: 0, // 90d+
    };

    const triageCounts = {
      OPEN: 0,
      IN_PROGRESS: 0,
      MITIGATED: 0,
      ACCEPTED_RISK: 0,
      FALSE_POSITIVE: 0,
    };

    for (const f of findings) {
      const note = triageNotes[f.id];
      const status = note?.status || 'OPEN';
      triageCounts[status] = (triageCounts[status] || 0) + 1;

      const group = note?.owner || f.vitRecord?.assignmentGroup || 'Unassigned / Pre-VIT';
      const entry = teamMap.get(group) || {
        total: 0,
        critHigh: 0,
        kevCount: 0,
        overdueCount: 0,
        quickPatchCount: 0,
        ageSum: 0,
        resolvedCount: 0,
      };
      entry.total += 1;
      if (f.severity === 'CRITICAL' || f.severity === 'HIGH') entry.critHigh += 1;
      if (f.kevEntry) entry.kevCount += 1;
      if (typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0) {
        entry.overdueCount += 1;
      }
      if (f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild') {
        entry.quickPatchCount += 1;
      }
      if (status === 'MITIGATED' || status === 'FALSE_POSITIVE') {
        entry.resolvedCount += 1;
      }
      entry.ageSum += f.agingDays ?? 0;
      teamMap.set(group, entry);

      effortCounts[f.fixEffort] = (effortCounts[f.fixEffort] || 0) + 1;

      const age = f.agingDays ?? 0;
      if (age <= 7) agingBuckets.fresh += 1;
      else if (age <= 30) agingBuckets.recent += 1;
      else if (age <= 90) agingBuckets.aging += 1;
      else agingBuckets.stale += 1;
    }

    const teams: TeamBacklogRow[] = Array.from(teamMap.entries())
      .map(([group, data]) => ({
        group,
        total: data.total,
        critHigh: data.critHigh,
        kevCount: data.kevCount,
        overdueCount: data.overdueCount,
        quickPatchCount: data.quickPatchCount,
        avgAgeDays: data.total > 0 ? Math.round(data.ageSum / data.total) : 0,
        resolvedCount: data.resolvedCount,
      }))
      .sort((a, b) => b.overdueCount - a.overdueCount || b.kevCount - a.kevCount || b.total - a.total);

    const total = findings.length;
    const totalEffortRows = [
      { label: 'Quick Patch (Version Bump)', count: effortCounts['Quick Patch'], barClass: 'bg-emerald-600 dark:bg-emerald-500' },
      { label: 'CI Rebuild (Build Drift)', count: effortCounts['CI Rebuild'], barClass: 'bg-violet-600 dark:bg-violet-500' },
      { label: 'Base Image Upgrade', count: effortCounts['Base Image Upgrade'], barClass: 'bg-blue-600 dark:bg-blue-500' },
      { label: 'Major Upgrade (Breaking Check)', count: effortCounts['Major Upgrade'], barClass: 'bg-amber-600 dark:bg-amber-500' },
      { label: 'Manual Security Review', count: effortCounts['Manual Review'], barClass: 'bg-slate-500 dark:bg-slate-400' },
    ];

    const agingRows = [
      { label: '0–7 days (New)', count: agingBuckets.fresh, tone: 'text-emerald-700 dark:text-emerald-400' },
      { label: '8–30 days (Active Sprint)', count: agingBuckets.recent, tone: 'text-blue-700 dark:text-blue-400' },
      { label: '31–90 days (SLA Watch)', count: agingBuckets.aging, tone: 'text-amber-700 dark:text-amber-400' },
      { label: '90+ days (Overdue Debt)', count: agingBuckets.stale, tone: 'text-rose-700 dark:text-rose-400' },
    ];

    return { teams, totalEffortRows, agingRows, triageCounts, total };
  }, [findings, triageNotes]);

  if (findings.length === 0) {
    return (
      <section className="rounded-lg border border-border bg-card p-6 text-center space-y-3">
        <div className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-muted/60 text-blue-600 dark:text-blue-400">
          <BarChart3 className="h-5 w-5" />
        </div>
        <div className="space-y-1 max-w-lg mx-auto">
          <h2 className="text-sm font-semibold text-foreground">
            Manager SLA &amp; Engineering Effort Metrics
          </h2>
          <p className="text-xs text-muted-foreground">
            Upload repository manifests or ServiceNow VIT exports to populate team SLA exposure,
            remediation effort estimates, and aging distribution.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
          <Button type="button" size="sm" onClick={onLoadSampleSandbox}>
            <Play className="h-3.5 w-3.5" />
            <span>Load Sample Enterprise Repo</span>
          </Button>
          <Button type="button" variant="outline" size="sm" onClick={onGoToUpload}>
            <Upload className="h-3.5 w-3.5" />
            <span>Upload Manifests &amp; VITs</span>
          </Button>
        </div>
      </section>
    );
  }

  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-4" aria-label="Engineering Manager Metrics">
      {/* Left: Team / Assignment Group Backlog & SLA Exposure */}
      <div className="lg:col-span-7 rounded-lg border border-border bg-card overflow-hidden">
        <div className="px-4 py-3 border-b border-border flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
            <div>
              <h2 className="text-xs font-semibold text-foreground">
                Team Ownership &amp; SLA Exposure
              </h2>
              <p className="text-[11px] text-muted-foreground">
                Click any assignment group to filter the remediation queue below.
              </p>
            </div>
          </div>
          {selectedGroupFilter !== 'ALL' && (
            <button
              type="button"
              onClick={() => onSelectGroupFilter('ALL')}
              className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer whitespace-nowrap"
            >
              Show all teams
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border bg-muted/40 text-left text-[11px] font-medium text-muted-foreground">
                <th className="px-4 py-2">Assignment Group / Team</th>
                <th className="px-3 py-2 text-right">Total</th>
                <th className="px-3 py-2 text-right">Crit / High</th>
                <th className="px-3 py-2 text-right">KEV</th>
                <th className="px-3 py-2 text-right">Overdue</th>
                <th className="px-3 py-2 text-right">Quick Fixes</th>
                <th className="px-4 py-2 text-right">Avg Age</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/70">
              {analytics.teams.map((team) => {
                const canFilter = team.group !== 'Unassigned / Pre-VIT';
                const active = selectedGroupFilter === team.group;
                return (
                  <tr
                    key={team.group}
                    onClick={() => {
                      if (canFilter) {
                        onSelectGroupFilter(active ? 'ALL' : team.group);
                      }
                    }}
                    className={cn(
                      'transition-colors',
                      canFilter && 'cursor-pointer hover:bg-muted/40',
                      active && 'bg-blue-50/70 dark:bg-blue-950/30'
                    )}
                  >
                    <td className="px-4 py-2.5 font-medium text-foreground">
                      <div className="flex items-center gap-2">
                        <span className="truncate max-w-[200px]">{team.group}</span>
                        {active && (
                          <span className="text-[10px] font-medium text-blue-700 dark:text-blue-400">
                            · Filtered
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground">
                      {team.total}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-foreground">
                      {team.critHigh}
                    </td>
                    <td
                      className={cn(
                        'px-3 py-2.5 text-right font-mono tabular-nums font-medium',
                        team.kevCount > 0
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-muted-foreground'
                      )}
                    >
                      {team.kevCount}
                    </td>
                    <td
                      className={cn(
                        'px-3 py-2.5 text-right font-mono tabular-nums font-medium',
                        team.overdueCount > 0
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-emerald-700 dark:text-emerald-400'
                      )}
                    >
                      {team.overdueCount}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                      {team.quickPatchCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                      {team.avgAgeDays}d
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right: Sprint Effort Mix + Aging Distribution */}
      <div className="lg:col-span-5 rounded-lg border border-border bg-card p-4 space-y-4">
        <div className="space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Wrench className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
              <h2 className="text-xs font-semibold text-foreground">
                Remediation Effort Mix
              </h2>
            </div>
            <span className="text-[11px] font-mono tabular-nums text-muted-foreground">
              {analytics.total} total
            </span>
          </div>

          <div className="space-y-2">
            {analytics.totalEffortRows.map((row) => {
              const pct =
                analytics.total > 0 ? Math.round((row.count / analytics.total) * 100) : 0;
              return (
                <div key={row.label} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-foreground">{row.label}</span>
                    <span className="font-mono tabular-nums text-muted-foreground">
                      {row.count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-muted overflow-hidden">
                    <div
                      className={cn('h-full rounded-full transition-all', row.barClass)}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="border-t border-border pt-3 space-y-2">
          <div className="flex items-center gap-2">
            <Clock className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
            <h3 className="text-xs font-semibold text-foreground">Backlog Aging Profile</h3>
          </div>
          <div className="grid grid-cols-2 gap-2">
            {analytics.agingRows.map((bucket) => (
              <div
                key={bucket.label}
                className="flex items-center justify-between rounded-md border border-border/80 bg-muted/30 px-2.5 py-1.5"
              >
                <span className="text-[11px] text-muted-foreground truncate">{bucket.label}</span>
                <span className={cn('font-mono text-xs font-semibold tabular-nums', bucket.tone)}>
                  {bucket.count}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="border-t border-border pt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 text-muted-foreground" />
            <span>Triage Status:</span>
          </span>
          <span className="font-mono tabular-nums text-foreground">
            Open {analytics.triageCounts.OPEN} · In Progress {analytics.triageCounts.IN_PROGRESS} · Mitigated{' '}
            {analytics.triageCounts.MITIGATED} · Accepted {analytics.triageCounts.ACCEPTED_RISK}
          </span>
        </div>
      </div>
    </section>
  );
});
