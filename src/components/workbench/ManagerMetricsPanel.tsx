import React, { useMemo, useState } from 'react';
import { BarChart3, Clock, FolderGit2, Layers, Play, ShieldAlert, Upload, Users, Wrench } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  getFindingRepoSource,
  getFindingVulnerabilityType,
} from '@/src/lib/executive-report';
import { cn } from '@/src/lib/utils';
import type { CorrelatedFinding, TriageNote } from '@/src/types/vulnlens';

export type ManagerPivotDimension = 'repo' | 'type' | 'team' | 'ecosystem';

export interface ManagerPivotFilter {
  readonly dimension: ManagerPivotDimension;
  readonly value: string;
}

interface ManagerMetricsPanelProps {
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly activePivotFilter: ManagerPivotFilter | null;
  readonly onSelectPivotFilter: (filter: ManagerPivotFilter | null) => void;
  readonly onLoadSampleSandbox: () => void;
  readonly onGoToUpload: () => void;
}

interface PivotTableRow {
  readonly key: string;
  readonly label: string;
  readonly total: number;
  readonly crit: number;
  readonly high: number;
  readonly medLow: number;
  readonly kevCount: number;
  readonly overdueCount: number;
  readonly quickPatchCount: number;
  readonly avgAgeDays: number;
}

const PIVOT_TABS: ReadonlyArray<{
  readonly id: ManagerPivotDimension;
  readonly label: string;
  readonly columnTitle: string;
  readonly icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'repo', label: 'By Repo / Manifest', columnTitle: 'Repository / Source Manifest', icon: FolderGit2 },
  { id: 'type', label: 'By Vuln Type', columnTitle: 'Vulnerability Classification', icon: ShieldAlert },
  { id: 'team', label: 'By Team / Group', columnTitle: 'Assignment Group / Team', icon: Users },
  { id: 'ecosystem', label: 'By Ecosystem', columnTitle: 'Ecosystem / Runtime Stack', icon: Layers },
];

export const ManagerMetricsPanel = React.memo(function ManagerMetricsPanel({
  findings,
  triageNotes,
  activePivotFilter,
  onSelectPivotFilter,
  onLoadSampleSandbox,
  onGoToUpload,
}: ManagerMetricsPanelProps) {
  const [pivotDim, setPivotDim] = useState<ManagerPivotDimension>('repo');

  const analytics = useMemo(() => {
    const buildRows = (getKey: (f: CorrelatedFinding) => string): PivotTableRow[] => {
      const map = new Map<
        string,
        {
          total: number;
          crit: number;
          high: number;
          medLow: number;
          kevCount: number;
          overdueCount: number;
          quickPatchCount: number;
          ageSum: number;
        }
      >();
      for (const f of findings) {
        const key = getKey(f);
        const entry = map.get(key) || {
          total: 0,
          crit: 0,
          high: 0,
          medLow: 0,
          kevCount: 0,
          overdueCount: 0,
          quickPatchCount: 0,
          ageSum: 0,
        };
        entry.total += 1;
        if (f.severity === 'CRITICAL') entry.crit += 1;
        else if (f.severity === 'HIGH') entry.high += 1;
        else entry.medLow += 1;
        if (f.kevEntry) entry.kevCount += 1;
        if (typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0) {
          entry.overdueCount += 1;
        }
        if (f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild') {
          entry.quickPatchCount += 1;
        }
        entry.ageSum += f.agingDays ?? 0;
        map.set(key, entry);
      }
      return Array.from(map.entries())
        .map(([key, data]) => ({
          key,
          label: key,
          total: data.total,
          crit: data.crit,
          high: data.high,
          medLow: data.medLow,
          kevCount: data.kevCount,
          overdueCount: data.overdueCount,
          quickPatchCount: data.quickPatchCount,
          avgAgeDays: data.total > 0 ? Math.round(data.ageSum / data.total) : 0,
        }))
        .sort(
          (a, b) =>
            b.crit - a.crit ||
            b.overdueCount - a.overdueCount ||
            b.kevCount - a.kevCount ||
            b.total - a.total
        );
    };

    const byRepo = buildRows((f) => getFindingRepoSource(f));
    const byType = buildRows((f) => getFindingVulnerabilityType(f));
    const byTeam = buildRows((f) => {
      const note = triageNotes[f.id];
      return note?.owner || f.vitRecord?.assignmentGroup || 'Unassigned / Pre-VIT';
    });
    const byEcosystem = buildRows((f) => f.ecosystem);

    const effortCounts = {
      'Quick Patch': 0,
      'CI Rebuild': 0,
      'Base Image Upgrade': 0,
      'Major Upgrade': 0,
      'Manual Review': 0,
    };

    const agingBuckets = { fresh: 0, recent: 0, aging: 0, stale: 0 };
    const triageCounts = {
      OPEN: 0,
      IN_PROGRESS: 0,
      MITIGATED: 0,
      ACCEPTED_RISK: 0,
      FALSE_POSITIVE: 0,
    };

    for (const f of findings) {
      const status = triageNotes[f.id]?.status || 'OPEN';
      triageCounts[status] = (triageCounts[status] || 0) + 1;
      effortCounts[f.fixEffort] = (effortCounts[f.fixEffort] || 0) + 1;
      const age = f.agingDays ?? 0;
      if (age <= 7) agingBuckets.fresh += 1;
      else if (age <= 30) agingBuckets.recent += 1;
      else if (age <= 90) agingBuckets.aging += 1;
      else agingBuckets.stale += 1;
    }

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

    return {
      pivots: { repo: byRepo, type: byType, team: byTeam, ecosystem: byEcosystem },
      totalEffortRows,
      agingRows,
      triageCounts,
      total,
    };
  }, [findings, triageNotes]);

  if (findings.length === 0) {
    return (
      <section className="rounded-lg border border-border bg-card p-6 text-center space-y-3">
        <div className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-muted/60 text-blue-600 dark:text-blue-400">
          <BarChart3 className="h-5 w-5" />
        </div>
        <div className="space-y-1 max-w-lg mx-auto">
          <h2 className="text-sm font-semibold text-foreground">
            Manager Classification Pivot &amp; SLA Metrics
          </h2>
          <p className="text-xs text-muted-foreground">
            Upload repository manifests or ServiceNow VIT exports to pivot vulnerabilities by
            repository, vulnerability type, team ownership, and remediation effort.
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

  const activeTabMeta = PIVOT_TABS.find((t) => t.id === pivotDim) || PIVOT_TABS[0];
  const activeRows = analytics.pivots[pivotDim];

  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-4" aria-label="Engineering Manager Metrics">
      {/* Left: Interactive Classification Pivot Table (Repo / Type / Team / Ecosystem) */}
      <div className="lg:col-span-7 rounded-lg border border-border bg-card overflow-hidden">
        <div className="px-4 py-3 border-b border-border space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-xs font-semibold text-foreground">
                Vulnerability Classification &amp; Pivot Matrix
              </h2>
              <p className="text-[11px] text-muted-foreground">
                Pivot CVEs &amp; severity by repo, vulnerability type, team, or ecosystem. Click any row to filter the queue below.
              </p>
            </div>
            {activePivotFilter && (
              <button
                type="button"
                onClick={() => onSelectPivotFilter(null)}
                className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer whitespace-nowrap"
              >
                Clear pivot filter
              </button>
            )}
          </div>

          <div
            role="tablist"
            aria-label="Manager pivot dimension"
            className="inline-flex flex-wrap items-center gap-1 rounded-md border border-border bg-muted/50 p-0.5"
          >
            {PIVOT_TABS.map((tab) => {
              const Icon = tab.icon;
              const selected = pivotDim === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setPivotDim(tab.id)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer',
                    selected
                      ? 'bg-card text-foreground shadow-xs'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  <Icon className="h-3 w-3" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
          <table className="w-full min-w-[540px] text-xs border-collapse">
            <thead className="sticky top-0 z-10 bg-muted/95 backdrop-blur-xs">
              <tr className="border-b border-border text-left text-[11px] font-medium text-muted-foreground">
                <th className="px-4 py-2 whitespace-nowrap">{activeTabMeta.columnTitle}</th>
                <th className="px-2.5 py-2 text-right whitespace-nowrap">Total</th>
                <th className="px-2.5 py-2 text-right whitespace-nowrap">Crit</th>
                <th className="px-2.5 py-2 text-right whitespace-nowrap">High</th>
                <th className="px-2.5 py-2 text-right whitespace-nowrap">Med/Low</th>
                <th className="px-2.5 py-2 text-right whitespace-nowrap">KEV</th>
                <th className="px-2.5 py-2 text-right whitespace-nowrap">Late</th>
                <th className="px-4 py-2 text-right whitespace-nowrap">Avg Age</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/70">
              {activeRows.map((row) => {
                const isSelected =
                  activePivotFilter?.dimension === pivotDim &&
                  activePivotFilter.value === row.key;
                const toggleRow = () =>
                  onSelectPivotFilter(
                    isSelected ? null : { dimension: pivotDim, value: row.key }
                  );
                return (
                  <tr
                    key={row.key}
                    tabIndex={0}
                    aria-selected={isSelected}
                    onClick={toggleRow}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        toggleRow();
                      }
                    }}
                    className={cn(
                      'cursor-pointer transition-colors hover:bg-muted/40 focus-visible:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring',
                      isSelected && 'bg-blue-50/70 dark:bg-blue-950/30'
                    )}
                  >
                    <td className="px-4 py-2.5 font-medium text-foreground">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate max-w-[215px]" title={row.label}>
                          {row.label}
                        </span>
                        {isSelected && (
                          <span className="text-[10px] font-medium text-blue-700 dark:text-blue-400 shrink-0">
                            · Active
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-2.5 py-2.5 text-right font-mono tabular-nums font-semibold text-foreground">
                      {row.total}
                    </td>
                    <td
                      className={cn(
                        'px-2.5 py-2.5 text-right font-mono tabular-nums font-semibold',
                        row.crit > 0
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-muted-foreground'
                      )}
                    >
                      {row.crit}
                    </td>
                    <td
                      className={cn(
                        'px-2.5 py-2.5 text-right font-mono tabular-nums',
                        row.high > 0
                          ? 'text-amber-700 dark:text-amber-400 font-medium'
                          : 'text-muted-foreground'
                      )}
                    >
                      {row.high}
                    </td>
                    <td className="px-2.5 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                      {row.medLow}
                    </td>
                    <td
                      className={cn(
                        'px-2.5 py-2.5 text-right font-mono tabular-nums font-medium',
                        row.kevCount > 0
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-muted-foreground'
                      )}
                    >
                      {row.kevCount}
                    </td>
                    <td
                      className={cn(
                        'px-2.5 py-2.5 text-right font-mono tabular-nums font-medium',
                        row.overdueCount > 0
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-emerald-700 dark:text-emerald-400'
                      )}
                    >
                      {row.overdueCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                      {row.avgAgeDays}d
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {analytics.agingRows.map((bucket) => (
              <div
                key={bucket.label}
                className="flex items-center justify-between gap-2 rounded-md border border-border/80 bg-muted/30 px-2.5 py-1.5 min-w-0"
              >
                <span className="text-[11px] text-muted-foreground truncate" title={bucket.label}>
                  {bucket.label}
                </span>
                <span
                  className={cn(
                    'font-mono text-xs font-semibold tabular-nums shrink-0',
                    bucket.tone
                  )}
                >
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
