import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Briefcase,
  Code2,
  Download,
  FileDown,
  FileJson,
  FileSpreadsheet,
  FileText,
  Layers,
  Loader2,
  Play,
  Radar,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { AlertSummaryBar } from '@/src/components/workbench/AlertSummaryBar';
import {
  ALL_ECOSYSTEMS,
  GlobalThreatRadarPanel,
} from '@/src/components/workbench/GlobalThreatRadarPanel';
import { RepoFindingsTable } from '@/src/components/workbench/RepoFindingsTable';
import {
  exportExecutiveReportJson,
  exportExecutiveReportPdf,
} from '@/src/lib/executive-report';
import {
  exportActionPlanToMarkdown,
  exportFindingsToCsv,
} from '@/src/lib/exporters';
import type { SourceFetchStatus } from '@/src/lib/threat-radar';
import { cn } from '@/src/lib/utils';
import type {
  CorrelatedFinding,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  RadarVulnerability,
  RefreshIntervalMinutes,
  ServiceNowVitRecord,
  TechStackProfile,
  TriageNote,
  UserRole,
} from '@/src/types/vulnlens';

interface RoleWorkbenchViewProps {
  readonly userRole: UserRole;
  readonly packages: ParsedPackage[];
  readonly vitRecords: ServiceNowVitRecord[];
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly isScanning: boolean;
  readonly scanStatusText: string;
  readonly radarItems: RadarVulnerability[];
  readonly intelligenceSource: IntelligenceSource;
  readonly networkMode: NetworkMode;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly countdownSeconds: number;
  readonly profiles: TechStackProfile[];
  readonly activeProfileId: string;
  readonly isRadarSyncing: boolean;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly preferredSubView?: 'repo' | 'radar';
  readonly alertCvssThreshold: number;
  readonly browserNotificationsEnabled: boolean;
  readonly onChangeAlertCvssThreshold: (threshold: number) => void;
  readonly onToggleBrowserNotifications: () => void;
  readonly onChangeIntelligenceSource: (source: IntelligenceSource) => void;
  readonly onChangeRefreshInterval: (mins: RefreshIntervalMinutes) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onSelectProfile: (id: string) => void;
  readonly onCreateProfile: (profile: TechStackProfile) => void;
  readonly onDeleteProfile: (id: string) => void;
  readonly onSelectDetail: (item: CorrelatedFinding | RadarVulnerability) => void;
  readonly onOpenComparatorRule: (ruleId: string) => void;
  readonly onLoadSampleSandbox: () => void;
  readonly onGoToUpload: () => void;
}

const ROLE_META: Readonly<
  Record<
    UserRole,
    {
      readonly label: string;
      readonly subtitle: string;
      readonly icon: React.ComponentType<{ className?: string }>;
    }
  >
> = {
  dev: {
    label: 'Developer Workbench',
    subtitle:
      'Focused on exact package upgrades, build-drift rebuilds, and copy-ready secure code patches.',
    icon: Code2,
  },
  architect: {
    label: 'Solutions Architect Workbench',
    subtitle:
      'Focused on container base images, OWASP Top 10 / ASVS 4.0 posture, build drift, and stack risk.',
    icon: Layers,
  },
  po: {
    label: 'Product Owner Workbench',
    subtitle:
      'Focused on release blockers (Critical & CISA KEV), ServiceNow SLA due dates, and team ownership.',
    icon: Briefcase,
  },
  seceng: {
    label: 'Security Engineer Workbench',
    subtitle:
      'Full SOC & AppSec posture with CVSS/EPSS exploitability, CISA KEV directives, ServiceNow VITs, and live feeds.',
    icon: ShieldCheck,
  },
};

export function RoleWorkbenchView({
  userRole,
  packages,
  vitRecords,
  findings,
  triageNotes,
  isScanning,
  scanStatusText,
  radarItems,
  intelligenceSource,
  networkMode,
  refreshIntervalMinutes,
  countdownSeconds,
  profiles,
  activeProfileId,
  isRadarSyncing,
  radarLastSyncedAt,
  radarStatuses,
  preferredSubView,
  alertCvssThreshold,
  browserNotificationsEnabled,
  onChangeAlertCvssThreshold,
  onToggleBrowserNotifications,
  onChangeIntelligenceSource,
  onChangeRefreshInterval,
  onRefreshRadarNow,
  onSelectProfile,
  onCreateProfile,
  onDeleteProfile,
  onSelectDetail,
  onOpenComparatorRule,
  onLoadSampleSandbox,
  onGoToUpload,
}: RoleWorkbenchViewProps) {
  const [subView, setSubView] = useState<'repo' | 'radar'>(
    preferredSubView || (findings.length > 0 ? 'repo' : 'radar')
  );

  useEffect(() => {
    if (preferredSubView) setSubView(preferredSubView);
  }, [preferredSubView]);

  // Repo filters
  const [repoSearch, setRepoSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [lifecycleFilter, setLifecycleFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [includeDevDeps, setIncludeDevDeps] = useState(userRole !== 'po');
  const [ciFilter, setCiFilter] = useState('ALL');
  const [groupFilter, setGroupFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [owaspFilter, setOwaspFilter] = useState('ALL');

  // Radar filters
  const [radarSearch, setRadarSearch] = useState('');
  const [radarSeverity, setRadarSeverity] = useState('ALL');
  const [radarEcosystem, setRadarEcosystem] = useState('ALL');
  const [radarKevOnly, setRadarKevOnly] = useState(false);

  useEffect(() => {
    setIncludeDevDeps(userRole !== 'po');
  }, [userRole]);

  const roleMeta = ROLE_META[userRole];
  const RoleIcon = roleMeta.icon;

  const uniqueCis = useMemo(
    () => Array.from(new Set(vitRecords.map((v) => v.configurationItem).filter(Boolean))).sort(),
    [vitRecords]
  );
  const uniqueGroups = useMemo(
    () => Array.from(new Set(vitRecords.map((v) => v.assignmentGroup).filter(Boolean))).sort(),
    [vitRecords]
  );
  const uniqueStates = useMemo(
    () => Array.from(new Set(vitRecords.map((v) => v.state).filter(Boolean))).sort(),
    [vitRecords]
  );
  const uniqueOwasp = useMemo(
    () => Array.from(new Set(findings.map((f) => f.owaspCategory).filter(Boolean))).sort(),
    [findings]
  );

  const filteredFindings = useMemo(() => {
    const q = repoSearch.trim().toLowerCase();
    return findings.filter((f) => {
      if (!includeDevDeps && f.scope === 'dev') return false;
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (lifecycleFilter !== 'ALL' && f.lifecycleState !== lifecycleFilter) return false;
      if (kevOnly && !f.kevEntry) return false;
      if (ciFilter !== 'ALL' && f.vitRecord?.configurationItem !== ciFilter) return false;
      if (groupFilter !== 'ALL' && f.vitRecord?.assignmentGroup !== groupFilter) return false;
      if (stateFilter !== 'ALL' && f.vitRecord?.state !== stateFilter) return false;
      if (owaspFilter !== 'ALL' && f.owaspCategory !== owaspFilter) return false;
      if (!q) return true;
      return [
        f.cveId,
        f.advisoryId,
        f.packageName,
        f.title,
        f.ecosystem,
        f.owaspCategory,
        f.vitRecord?.vitNumber || '',
        f.vitRecord?.configurationItem || '',
        f.vitRecord?.assignmentGroup || '',
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [
    findings,
    includeDevDeps,
    severityFilter,
    lifecycleFilter,
    kevOnly,
    ciFilter,
    groupFilter,
    stateFilter,
    owaspFilter,
    repoSearch,
  ]);

  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) || profiles[0],
    [profiles, activeProfileId]
  );

  const repoCveSet = useMemo(
    () => new Set(findings.map((f) => f.cveId.toUpperCase())),
    [findings]
  );

  const filteredRadar = useMemo(() => {
    const q = radarSearch.trim().toLowerCase();
    const allowedEco = new Set(activeProfile?.ecosystems || ALL_ECOSYSTEMS);
    return radarItems.filter((item) => {
      if (activeProfile && !allowedEco.has(item.ecosystem)) return false;
      if (radarEcosystem !== 'ALL' && item.ecosystem !== radarEcosystem) return false;
      if (radarSeverity !== 'ALL' && item.severity !== radarSeverity) return false;
      if (radarKevOnly && !item.kevEntry) return false;
      if (!q) return true;
      return [
        item.cveId,
        item.advisoryId,
        item.packageName,
        item.title,
        item.ecosystem,
        item.owaspCategory,
        item.source,
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [radarItems, activeProfile, radarEcosystem, radarSeverity, radarKevOnly, radarSearch]);

  const kpiStats = useMemo(() => {
    const runtimeFindings = findings.filter((f) => f.scope === 'runtime');
    const runtimePackages = packages.filter((p) => p.scope === 'runtime');
    const vulnerableRuntimeNames = new Set(runtimeFindings.map((f) => f.packageName));
    const cleanPosturePct =
      runtimePackages.length > 0
        ? Math.max(
            0,
            Math.round(
              ((runtimePackages.length - vulnerableRuntimeNames.size) / runtimePackages.length) *
                100
            )
          )
        : 100;
    const dueDates = findings
      .map((f) => f.kevEntry?.dueDate || f.vitRecord?.dueDate)
      .filter((d): d is string => Boolean(d))
      .sort();

    return {
      totalFindings: findings.length,
      kevCount: findings.filter((f) => Boolean(f.kevEntry)).length,
      earlyCount: findings.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length,
      driftCount: findings.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length,
      baseImageCount: findings.filter((f) => f.lifecycleState === 'BASE_IMAGE_RISK').length,
      activeVitCount: findings.filter((f) => f.lifecycleState === 'ACTIVE_VIT').length,
      codeGuideCount: findings.filter((f) => Boolean(f.matchedRuleId)).length,
      blockersCount: runtimeFindings.filter(
        (f) => f.severity === 'CRITICAL' || Boolean(f.kevEntry)
      ).length,
      cleanPosturePct,
      nearestDueDate: dueDates[0] || 'None',
      owaspCategoryCount: uniqueOwasp.length,
      radarTotal: filteredRadar.length,
      radarKevCount: radarItems.filter((r) => Boolean(r.kevEntry)).length,
    };
  }, [findings, packages, uniqueOwasp.length, radarItems, filteredRadar.length]);

  const roleCards = useMemo(() => {
    if (userRole === 'dev') {
      return [
        {
          label: 'Package Patches Needed',
          value: String(kpiStats.totalFindings),
          sub: 'Direct manifest & lockfile upgrades',
          tone: 'text-foreground',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('ALL');
            setSeverityFilter('ALL');
            setKevOnly(false);
          },
        },
        {
          label: 'Predicted Early (Pre-VIT)',
          value: String(kpiStats.earlyCount),
          sub: 'Fix before ServiceNow ticket opens',
          tone: 'text-amber-700 dark:text-amber-400',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('PREDICTED_EARLY');
          },
        },
        {
          label: 'Build Drift (Rebuild CI)',
          value: String(kpiStats.driftCount),
          sub: 'Patched in Git, stale in artifact',
          tone: 'text-violet-700 dark:text-violet-400',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('BUILD_DRIFT');
          },
        },
        {
          label: 'Secure Code Guides',
          value: String(kpiStats.codeGuideCount),
          sub: 'Linked OWASP before/after diffs',
          tone: 'text-blue-700 dark:text-blue-400',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('ALL');
          },
        },
      ];
    }
    if (userRole === 'architect') {
      return [
        {
          label: 'Container Base Image Risks',
          value: String(kpiStats.baseImageCount),
          sub: 'Dockerfile FROM & EOL runtime tags',
          tone: 'text-blue-700 dark:text-blue-400',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('BASE_IMAGE_RISK');
          },
        },
        {
          label: 'OWASP Top 10 Categories',
          value: String(kpiStats.owaspCategoryCount),
          sub: 'Distinct architecture risk classes',
          tone: 'text-foreground',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('ALL');
          },
        },
        {
          label: 'Build Drift Gaps',
          value: String(kpiStats.driftCount),
          sub: 'Git vs. deployed artifact mismatch',
          tone: 'text-violet-700 dark:text-violet-400',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('BUILD_DRIFT');
          },
        },
        {
          label: 'Stack-Matched Radar Alerts',
          value: String(kpiStats.radarTotal),
          sub: `Profile: ${activeProfile?.name || 'All'}`,
          tone: 'text-amber-700 dark:text-amber-400',
          onClick: () => setSubView('radar'),
        },
      ];
    }
    if (userRole === 'po') {
      return [
        {
          label: 'Release Blockers (Crit / KEV)',
          value: String(kpiStats.blockersCount),
          sub: 'Runtime items needing sprint priority',
          tone: 'text-rose-700 dark:text-rose-400',
          onClick: () => {
            setSubView('repo');
            setSeverityFilter('CRITICAL');
            setKevOnly(false);
          },
        },
        {
          label: 'Open ServiceNow Tickets',
          value: String(kpiStats.activeVitCount),
          sub: 'Tracked compliance & SLA items',
          tone: 'text-amber-700 dark:text-amber-400',
          onClick: () => {
            setSubView('repo');
            setLifecycleFilter('ACTIVE_VIT');
          },
        },
        {
          label: 'Nearest SLA / KEV Due',
          value: kpiStats.nearestDueDate,
          sub: 'Earliest remediation deadline',
          tone: 'text-foreground',
          onClick: () => {
            setSubView('repo');
            setKevOnly(true);
          },
        },
        {
          label: 'Runtime Clean Posture',
          value: `${kpiStats.cleanPosturePct}%`,
          sub: 'Runtime dependencies without alerts',
          tone: 'text-emerald-700 dark:text-emerald-400',
          onClick: () => {
            setSubView('repo');
            setSeverityFilter('ALL');
            setLifecycleFilter('ALL');
            setKevOnly(false);
          },
        },
      ];
    }
    return [
      {
        label: 'Live Radar Alerts',
        value: String(kpiStats.radarTotal),
        sub: `${kpiStats.radarKevCount} CISA KEV in global feed`,
        tone: 'text-blue-700 dark:text-blue-400',
        onClick: () => setSubView('radar'),
      },
      {
        label: 'Repo CISA KEV Exploits',
        value: String(kpiStats.kevCount),
        sub: 'Active exploitation in codebase',
        tone: 'text-rose-700 dark:text-rose-400',
        onClick: () => {
          setSubView('repo');
          setKevOnly(true);
        },
      },
      {
        label: 'Predicted Early (Pre-VIT)',
        value: String(kpiStats.earlyCount),
        sub: 'Zero-day & OSV pre-scanner hits',
        tone: 'text-amber-700 dark:text-amber-400',
        onClick: () => {
          setSubView('repo');
          setLifecycleFilter('PREDICTED_EARLY');
        },
      },
      {
        label: 'Active VITs & Build Drift',
        value: `${kpiStats.activeVitCount} / ${kpiStats.driftCount}`,
        sub: 'ServiceNow vs. artifact reconciliation',
        tone: 'text-violet-700 dark:text-violet-400',
        onClick: () => {
          setSubView('repo');
          setLifecycleFilter('ALL');
        },
      },
    ];
  }, [userRole, kpiStats, activeProfile?.name]);

  const resetRepoFilters = useCallback(() => {
    setRepoSearch('');
    setSeverityFilter('ALL');
    setLifecycleFilter('ALL');
    setKevOnly(false);
    setCiFilter('ALL');
    setGroupFilter('ALL');
    setStateFilter('ALL');
    setOwaspFilter('ALL');
  }, []);

  const [isExportingPdf, setIsExportingPdf] = useState(false);

  const buildExecutiveInput = useCallback(
    () => ({
      workspaceName: 'VulnLens Security Workbench',
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      findings: filteredFindings.length > 0 ? filteredFindings : findings,
      radarItems: filteredRadar,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
    }),
    [
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      filteredFindings,
      findings,
      filteredRadar,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
    ]
  );

  const handleExportExecutivePdf = useCallback(async () => {
    setIsExportingPdf(true);
    try {
      await exportExecutiveReportPdf(buildExecutiveInput());
    } finally {
      setIsExportingPdf(false);
    }
  }, [buildExecutiveInput]);

  const handleExportExecutiveJson = useCallback(() => {
    exportExecutiveReportJson(buildExecutiveInput());
  }, [buildExecutiveInput]);

  const [isExportingPdf, setIsExportingPdf] = useState(false);

  const buildExecutiveInput = useCallback(
    () => ({
      workspaceName: 'VulnLens Security Workbench',
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      findings: filteredFindings.length > 0 ? filteredFindings : findings,
      radarItems: filteredRadar,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
    }),
    [
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      filteredFindings,
      findings,
      filteredRadar,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
    ]
  );

  const handleExportExecutivePdf = useCallback(async () => {
    setIsExportingPdf(true);
    try {
      await exportExecutiveReportPdf(buildExecutiveInput());
    } finally {
      setIsExportingPdf(false);
    }
  }, [buildExecutiveInput]);

  const handleExportExecutiveJson = useCallback(() => {
    exportExecutiveReportJson(buildExecutiveInput());
  }, [buildExecutiveInput]);

  const hasActiveRepoFilters =
    repoSearch !== '' ||
    severityFilter !== 'ALL' ||
    lifecycleFilter !== 'ALL' ||
    kevOnly ||
    ciFilter !== 'ALL' ||
    groupFilter !== 'ALL' ||
    stateFilter !== 'ALL' ||
    owaspFilter !== 'ALL';

  return (
    <div className="space-y-5">
      {/* Role Header + Action Row */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <RoleIcon className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
            <h1 className="text-xl font-semibold tracking-tight text-foreground text-balance">
              {roleMeta.label}
            </h1>
          </div>
          <p className="text-xs text-muted-foreground">{roleMeta.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {findings.length === 0 && (
            <Button type="button" size="sm" onClick={onLoadSampleSandbox}>
              <Play className="h-3.5 w-3.5" />
              <span>Load Sample Enterprise Repo</span>
            </Button>
          )}
          <Button
            type="button"
            variant={findings.length > 0 ? 'default' : 'outline'}
            size="sm"
            disabled={isExportingPdf}
            onClick={() => void handleExportExecutivePdf()}
            title="Download comprehensive Executive Security Report (.pdf)"
          >
            {isExportingPdf ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <FileDown className="h-3.5 w-3.5" />
            )}
            <span>{isExportingPdf ? 'Generating PDF...' : 'Executive PDF'}</span>
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleExportExecutiveJson}
            title="Download structured Executive Vulnerability Intelligence Report (.json)"
          >
            <FileJson className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
            <span>Executive JSON</span>
          </Button>
          {findings.length > 0 && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => exportActionPlanToMarkdown(filteredFindings, triageNotes)}
              >
                <FileText className="h-3.5 w-3.5 text-muted-foreground" />
                <span>Action Plan .md</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => exportFindingsToCsv(filteredFindings, triageNotes)}
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                <span>CSV</span>
              </Button>
            </>
          )}
        </div>
      </div>

      {/* 4 Role-Tailored KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        {roleCards.map((card) => (
          <button
            key={card.label}
            type="button"
            onClick={card.onClick}
            className="text-left rounded-lg border border-border bg-card p-4 transition-colors hover:border-blue-400/60 dark:hover:border-blue-500/50 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <div className="text-xs font-medium text-muted-foreground">{card.label}</div>
            <div className={cn('mt-1.5 font-mono text-2xl font-semibold tabular-nums', card.tone)}>
              {card.value}
            </div>
            <div className="mt-1 text-[11px] text-muted-foreground truncate">{card.sub}</div>
          </button>
        ))}
      </div>

      {/* High-Severity Threshold Summary Bar */}
      <AlertSummaryBar
        findings={findings}
        triageNotes={triageNotes}
        alertCvssThreshold={alertCvssThreshold}
        browserNotificationsEnabled={browserNotificationsEnabled}
        isExportingPdf={isExportingPdf}
        onExportExecutivePdf={() => void handleExportExecutivePdf()}
        onChangeAlertCvssThreshold={onChangeAlertCvssThreshold}
        onToggleBrowserNotifications={onToggleBrowserNotifications}
      />

      {/* In-View Mode Switch: Repo & VIT Queue vs. Global Threat Radar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div
          role="tablist"
          aria-label="Workbench data view"
          className="inline-flex items-center rounded-lg border border-border bg-muted/60 p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={subView === 'repo'}
            onClick={() => setSubView('repo')}
            className={cn(
              'inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer',
              subView === 'repo'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground'
            )}
          >
            <Download className="h-3.5 w-3.5 rotate-180" />
            <span>Repo &amp; VIT Queue</span>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              ({findings.length})
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={subView === 'radar'}
            onClick={() => setSubView('radar')}
            className={cn(
              'inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer',
              subView === 'radar'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground'
            )}
          >
            <Radar className="h-3.5 w-3.5" />
            <span>Global Threat Radar</span>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              ({filteredRadar.length})
            </span>
          </button>
        </div>

        {isScanning && (
          <div
            role="status"
            aria-live="polite"
            className="inline-flex items-center gap-2 text-xs text-blue-700 dark:text-blue-400"
          >
            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            <span>{scanStatusText || 'Scanning locally...'}</span>
          </div>
        )}
      </div>

      {subView === 'repo' ? (
        <RepoFindingsTable
          userRole={userRole}
          findings={findings}
          filteredFindings={filteredFindings}
          triageNotes={triageNotes}
          isScanning={isScanning}
          repoSearch={repoSearch}
          severityFilter={severityFilter}
          lifecycleFilter={lifecycleFilter}
          kevOnly={kevOnly}
          includeDevDeps={includeDevDeps}
          ciFilter={ciFilter}
          groupFilter={groupFilter}
          stateFilter={stateFilter}
          owaspFilter={owaspFilter}
          uniqueCis={uniqueCis}
          uniqueGroups={uniqueGroups}
          uniqueStates={uniqueStates}
          uniqueOwasp={uniqueOwasp}
          hasActiveFilters={hasActiveRepoFilters}
          onChangeRepoSearch={setRepoSearch}
          onChangeSeverityFilter={setSeverityFilter}
          onChangeLifecycleFilter={setLifecycleFilter}
          onToggleKevOnly={() => setKevOnly((p) => !p)}
          onChangeIncludeDevDeps={setIncludeDevDeps}
          onChangeCiFilter={setCiFilter}
          onChangeGroupFilter={setGroupFilter}
          onChangeStateFilter={setStateFilter}
          onChangeOwaspFilter={setOwaspFilter}
          onResetFilters={resetRepoFilters}
          onSelectDetail={onSelectDetail}
          onOpenComparatorRule={onOpenComparatorRule}
          onLoadSampleSandbox={onLoadSampleSandbox}
          onGoToUpload={onGoToUpload}
        />
      ) : (
        <GlobalThreatRadarPanel
          filteredRadar={filteredRadar}
          repoCveSet={repoCveSet}
          intelligenceSource={intelligenceSource}
          networkMode={networkMode}
          refreshIntervalMinutes={refreshIntervalMinutes}
          countdownSeconds={countdownSeconds}
          profiles={profiles}
          activeProfileId={activeProfileId}
          isRadarSyncing={isRadarSyncing}
          radarLastSyncedAt={radarLastSyncedAt}
          radarStatuses={radarStatuses}
          radarSearch={radarSearch}
          radarEcosystem={radarEcosystem}
          radarSeverity={radarSeverity}
          radarKevOnly={radarKevOnly}
          onChangeRadarSearch={setRadarSearch}
          onChangeRadarEcosystem={setRadarEcosystem}
          onChangeRadarSeverity={setRadarSeverity}
          onToggleRadarKevOnly={() => setRadarKevOnly((p) => !p)}
          onChangeIntelligenceSource={onChangeIntelligenceSource}
          onChangeRefreshInterval={onChangeRefreshInterval}
          onRefreshRadarNow={onRefreshRadarNow}
          onSelectProfile={onSelectProfile}
          onCreateProfile={onCreateProfile}
          onDeleteProfile={onDeleteProfile}
          onSelectDetail={onSelectDetail}
        />
      )}
    </div>
  );
}
