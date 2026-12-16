import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3,
  Briefcase,
  ChevronDown,
  Code2,
  Download,
  FileCode2,
  FileDown,
  FileJson,
  FileSpreadsheet,
  FileText,
  Layers,
  Loader2,
  Package,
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
import {
  type AdvisorLookupRequest,
  LibraryVersionAdvisorPanel,
} from '@/src/components/workbench/LibraryVersionAdvisorPanel';
import {
  ManagerMetricsPanel,
  type ManagerPivotFilter,
} from '@/src/components/workbench/ManagerMetricsPanel';
import { RepoFindingsTable } from '@/src/components/workbench/RepoFindingsTable';
import type { SubViewRequest } from '@/src/hooks/useVulnLensWorkspace';
import {
  buildExecutiveSecurityReport,
  exportExecutiveReportJson,
  exportExecutiveReportPdf,
  getFindingRepoSource,
  getFindingVulnerabilityType,
} from '@/src/lib/executive-report';
import {
  exportActionPlanToMarkdown,
  exportCycloneDxSbomVex,
  exportFindingsToCsv,
  exportFindingsToSarif,
  exportRadarToCsv,
} from '@/src/lib/exporters';
import type { LiveGlobalSearchResult, SourceFetchStatus } from '@/src/lib/threat-radar';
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
  readonly liveSearchResult: LiveGlobalSearchResult | null;
  readonly isLiveSearching: boolean;
  readonly subViewRequest?: SubViewRequest;
  readonly advisorLookupRequest?: AdvisorLookupRequest | null;
  readonly alertCvssThreshold: number;
  readonly browserNotificationsEnabled: boolean;
  readonly onChangeAlertCvssThreshold: (threshold: number) => void;
  readonly onToggleBrowserNotifications: () => void;
  readonly onChangeIntelligenceSource: (source: IntelligenceSource) => void;
  readonly onChangeRefreshInterval: (mins: RefreshIntervalMinutes) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onRunLiveGlobalSearch: (
    query: string,
    ecosystem?: 'ALL' | RadarVulnerability['ecosystem']
  ) => void;
  readonly onClearLiveSearch: () => void;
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
  manager: {
    label: 'Engineering Manager Workbench',
    subtitle:
      'Executive metrics, team SLA exposure, remediation effort mix, backlog aging, and board-ready security reporting.',
    icon: BarChart3,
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
  liveSearchResult,
  isLiveSearching,
  subViewRequest,
  advisorLookupRequest,
  alertCvssThreshold,
  browserNotificationsEnabled,
  onChangeAlertCvssThreshold,
  onToggleBrowserNotifications,
  onChangeIntelligenceSource,
  onChangeRefreshInterval,
  onRefreshRadarNow,
  onRunLiveGlobalSearch,
  onClearLiveSearch,
  onSelectProfile,
  onCreateProfile,
  onDeleteProfile,
  onSelectDetail,
  onOpenComparatorRule,
  onLoadSampleSandbox,
  onGoToUpload,
}: RoleWorkbenchViewProps) {
  const [subView, setSubView] = useState<'repo' | 'radar' | 'advisor'>(
    subViewRequest?.view || (findings.length > 0 ? 'repo' : 'radar')
  );
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (subViewRequest) setSubView(subViewRequest.view);
  }, [subViewRequest]);

  useEffect(() => {
    if (!exportMenuOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportMenuOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [exportMenuOpen]);

  // Repo filters
  const [repoSearch, setRepoSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [lifecycleFilter, setLifecycleFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [quickFilter, setQuickFilter] = useState<
    'NONE' | 'CODE_GUIDES' | 'BLOCKERS' | 'HAS_DUE_DATE' | 'VIT_OR_DRIFT' | 'OVERDUE' | 'QUICK_WINS'
  >('NONE');
  const [includeDevDeps, setIncludeDevDeps] = useState(userRole !== 'po');
  const [ciFilter, setCiFilter] = useState('ALL');
  const [groupFilter, setGroupFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [owaspFilter, setOwaspFilter] = useState('ALL');
  const [pivotFilter, setPivotFilter] = useState<ManagerPivotFilter | null>(null);

  // Radar filters
  const [radarSearch, setRadarSearch] = useState('');
  const [radarSeverity, setRadarSeverity] = useState('ALL');
  const [radarEcosystem, setRadarEcosystem] = useState('ALL');
  const [radarKevOnly, setRadarKevOnly] = useState(false);

  const resetRepoFilters = useCallback(() => {
    setRepoSearch('');
    setSeverityFilter('ALL');
    setLifecycleFilter('ALL');
    setKevOnly(false);
    setQuickFilter('NONE');
    setCiFilter('ALL');
    setGroupFilter('ALL');
    setStateFilter('ALL');
    setOwaspFilter('ALL');
    setPivotFilter(null);
  }, []);

  // Reset stale filters whenever the user switches role profile
  useEffect(() => {
    setIncludeDevDeps(userRole !== 'po');
    resetRepoFilters();
  }, [userRole, resetRepoFilters]);

  // Reset ecosystem sub-filter when switching Tech Stack Profiles so it never conflicts
  useEffect(() => {
    setRadarEcosystem('ALL');
  }, [activeProfileId]);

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
      if (quickFilter === 'CODE_GUIDES' && !f.matchedRuleId) return false;
      if (quickFilter === 'BLOCKERS' && f.severity !== 'CRITICAL' && !f.kevEntry) return false;
      if (
        quickFilter === 'HAS_DUE_DATE' &&
        !f.kevEntry?.dueDate &&
        !f.vitRecord?.dueDate &&
        !f.slaDueDate
      ) {
        return false;
      }
      if (
        quickFilter === 'VIT_OR_DRIFT' &&
        f.lifecycleState !== 'ACTIVE_VIT' &&
        f.lifecycleState !== 'BUILD_DRIFT'
      ) {
        return false;
      }
      if (
        quickFilter === 'OVERDUE' &&
        !(typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0)
      ) {
        return false;
      }
      if (
        quickFilter === 'QUICK_WINS' &&
        f.fixEffort !== 'Quick Patch' &&
        f.fixEffort !== 'CI Rebuild'
      ) {
        return false;
      }
      if (ciFilter !== 'ALL' && f.vitRecord?.configurationItem !== ciFilter) return false;
      if (groupFilter !== 'ALL' && f.vitRecord?.assignmentGroup !== groupFilter) return false;
      if (stateFilter !== 'ALL' && f.vitRecord?.state !== stateFilter) return false;
      if (owaspFilter !== 'ALL' && f.owaspCategory !== owaspFilter) return false;
      if (pivotFilter) {
        if (pivotFilter.dimension === 'repo' && getFindingRepoSource(f) !== pivotFilter.value) {
          return false;
        }
        if (
          pivotFilter.dimension === 'type' &&
          getFindingVulnerabilityType(f) !== pivotFilter.value
        ) {
          return false;
        }
        if (pivotFilter.dimension === 'team') {
          const teamName =
            triageNotes[f.id]?.owner || f.vitRecord?.assignmentGroup || 'Unassigned / Pre-VIT';
          if (teamName !== pivotFilter.value) return false;
        }
        if (pivotFilter.dimension === 'ecosystem' && f.ecosystem !== pivotFilter.value) {
          return false;
        }
      }
      if (!q) return true;
      return [
        f.cveId,
        f.advisoryId,
        f.packageName,
        f.title,
        f.ecosystem,
        f.owaspCategory,
        getFindingRepoSource(f),
        getFindingVulnerabilityType(f),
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
    quickFilter,
    ciFilter,
    groupFilter,
    stateFilter,
    owaspFilter,
    pivotFilter,
    triageNotes,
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

  const repoPackageSet = useMemo(() => {
    const names = new Set<string>();
    for (const p of packages) {
      const lower = p.name.toLowerCase();
      names.add(lower);
      if (lower.includes(':')) {
        const artifact = lower.split(':')[1];
        if (artifact) names.add(artifact);
      }
    }
    return names;
  }, [packages]);

  const filteredRadar = useMemo(() => {
    const baseItems = liveSearchResult ? liveSearchResult.items : radarItems;
    const q = liveSearchResult ? '' : radarSearch.trim().toLowerCase();
    const allowedEco = new Set(activeProfile?.ecosystems || ALL_ECOSYSTEMS);
    return baseItems.filter((item) => {
      if (!liveSearchResult && activeProfile && !allowedEco.has(item.ecosystem)) return false;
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
  }, [
    liveSearchResult,
    radarItems,
    activeProfile,
    radarEcosystem,
    radarSeverity,
    radarKevOnly,
    radarSearch,
  ]);

  const kpiStats = useMemo(() => {
    const scopedFindings = includeDevDeps
      ? findings
      : findings.filter((f) => f.scope === 'runtime');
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
    const dueDates = scopedFindings
      .map((f) => f.kevEntry?.dueDate || f.vitRecord?.dueDate || f.slaDueDate)
      .filter((d): d is string => Boolean(d))
      .sort();

    const overdueCount = scopedFindings.filter(
      (f) => typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0
    ).length;
    const slaOnTrackPct =
      scopedFindings.length > 0
        ? Math.max(0, Math.round(((scopedFindings.length - overdueCount) / scopedFindings.length) * 100))
        : 100;
    const quickWinsCount = scopedFindings.filter(
      (f) => f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild'
    ).length;
    const majorUpgradeCount = scopedFindings.filter((f) => f.fixEffort === 'Major Upgrade').length;
    const avgAgingDays =
      scopedFindings.length > 0
        ? Math.round(
            scopedFindings.reduce((acc, f) => acc + (f.agingDays ?? 0), 0) / scopedFindings.length
          )
        : 0;
    const triagedCount = scopedFindings.filter((f) => {
      const st = triageNotes[f.id]?.status;
      return st && st !== 'OPEN';
    }).length;
    const triageProgressPct =
      scopedFindings.length > 0 ? Math.round((triagedCount / scopedFindings.length) * 100) : 100;

    const postureSummary = buildExecutiveSecurityReport({
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      findings: scopedFindings,
      radarItems: filteredRadar,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
    }).executiveSummary;

    return {
      totalFindings: scopedFindings.length,
      kevCount: scopedFindings.filter((f) => Boolean(f.kevEntry)).length,
      earlyCount: scopedFindings.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length,
      driftCount: scopedFindings.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length,
      baseImageCount: scopedFindings.filter((f) => f.lifecycleState === 'BASE_IMAGE_RISK').length,
      activeVitCount: scopedFindings.filter((f) => f.lifecycleState === 'ACTIVE_VIT').length,
      codeGuideCount: scopedFindings.filter((f) => Boolean(f.matchedRuleId)).length,
      blockersCount: scopedFindings.filter(
        (f) => f.severity === 'CRITICAL' || Boolean(f.kevEntry)
      ).length,
      cleanPosturePct,
      nearestDueDate: dueDates[0] || 'None',
      owaspCategoryCount: uniqueOwasp.length,
      radarTotal: filteredRadar.length,
      radarKevCount: radarItems.filter((r) => Boolean(r.kevEntry)).length,
      overdueCount,
      slaOnTrackPct,
      quickWinsCount,
      majorUpgradeCount,
      avgAgingDays,
      triagedCount,
      triageProgressPct,
      postureScore: postureSummary.postureScore,
      riskGrade: postureSummary.riskGrade,
      riskRating: postureSummary.riskRating,
    };
  }, [
    findings,
    includeDevDeps,
    packages,
    uniqueOwasp.length,
    radarItems,
    filteredRadar,
    triageNotes,
    userRole,
    networkMode,
    intelligenceSource,
    alertCvssThreshold,
    activeProfile,
    radarLastSyncedAt,
    radarStatuses,
  ]);

  const roleCards = useMemo(() => {
    if (userRole === 'dev') {
      return [
        {
          label: 'Package Patches Needed',
          value: String(kpiStats.totalFindings),
          sub: 'Direct manifest & lockfile upgrades',
          tone: 'text-foreground',
          active:
            subView === 'repo' &&
            lifecycleFilter === 'ALL' &&
            severityFilter === 'ALL' &&
            !kevOnly &&
            quickFilter === 'NONE',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
          },
        },
        {
          label: 'Predicted Early (Pre-VIT)',
          value: String(kpiStats.earlyCount),
          sub: 'Fix before ServiceNow ticket opens',
          tone: 'text-amber-700 dark:text-amber-400',
          active: subView === 'repo' && lifecycleFilter === 'PREDICTED_EARLY',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setLifecycleFilter('PREDICTED_EARLY');
          },
        },
        {
          label: 'Build Drift (Rebuild CI)',
          value: String(kpiStats.driftCount),
          sub: 'Patched in Git, stale in artifact',
          tone: 'text-violet-700 dark:text-violet-400',
          active: subView === 'repo' && lifecycleFilter === 'BUILD_DRIFT',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setLifecycleFilter('BUILD_DRIFT');
          },
        },
        {
          label: 'Secure Code Guides',
          value: String(kpiStats.codeGuideCount),
          sub: 'Linked OWASP before/after diffs',
          tone: 'text-blue-700 dark:text-blue-400',
          active: subView === 'repo' && quickFilter === 'CODE_GUIDES',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setQuickFilter('CODE_GUIDES');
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
          active: subView === 'repo' && lifecycleFilter === 'BASE_IMAGE_RISK',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setLifecycleFilter('BASE_IMAGE_RISK');
          },
        },
        {
          label: 'OWASP Top 10 Categories',
          value: String(kpiStats.owaspCategoryCount),
          sub: 'Distinct architecture risk classes',
          tone: 'text-foreground',
          active:
            subView === 'repo' &&
            lifecycleFilter === 'ALL' &&
            quickFilter === 'NONE' &&
            !kevOnly,
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
          },
        },
        {
          label: 'Build Drift Gaps',
          value: String(kpiStats.driftCount),
          sub: 'Git vs. deployed artifact mismatch',
          tone: 'text-violet-700 dark:text-violet-400',
          active: subView === 'repo' && lifecycleFilter === 'BUILD_DRIFT',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setLifecycleFilter('BUILD_DRIFT');
          },
        },
        {
          label: 'Stack-Matched Radar Alerts',
          value: String(kpiStats.radarTotal),
          sub: `Profile: ${activeProfile?.name || 'All'}`,
          tone: 'text-amber-700 dark:text-amber-400',
          active: subView === 'radar',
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
          active: subView === 'repo' && quickFilter === 'BLOCKERS',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setQuickFilter('BLOCKERS');
          },
        },
        {
          label: 'Open ServiceNow Tickets',
          value: String(kpiStats.activeVitCount),
          sub: 'Tracked compliance & SLA items',
          tone: 'text-amber-700 dark:text-amber-400',
          active: subView === 'repo' && lifecycleFilter === 'ACTIVE_VIT',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setLifecycleFilter('ACTIVE_VIT');
          },
        },
        {
          label: 'Nearest SLA / KEV Due',
          value: kpiStats.nearestDueDate,
          sub: 'Earliest remediation deadline',
          tone: 'text-foreground',
          active: subView === 'repo' && quickFilter === 'HAS_DUE_DATE',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setQuickFilter('HAS_DUE_DATE');
          },
        },
        {
          label: 'Runtime Clean Posture',
          value: `${kpiStats.cleanPosturePct}%`,
          sub: 'Runtime dependencies without alerts',
          tone: 'text-emerald-700 dark:text-emerald-400',
          active:
            subView === 'repo' &&
            lifecycleFilter === 'ALL' &&
            severityFilter === 'ALL' &&
            !kevOnly &&
            quickFilter === 'NONE',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
          },
        },
      ];
    }
    if (userRole === 'manager') {
      return [
        {
          label: 'Security Posture & Grade',
          value: `${kpiStats.postureScore}/100 · ${kpiStats.riskGrade}`,
          sub: `${kpiStats.riskRating} risk · ${kpiStats.cleanPosturePct}% clean runtime`,
          tone:
            kpiStats.postureScore >= 78
              ? 'text-emerald-700 dark:text-emerald-400'
              : kpiStats.postureScore >= 55
              ? 'text-amber-700 dark:text-amber-400'
              : 'text-rose-700 dark:text-rose-400',
          active:
            subView === 'repo' &&
            lifecycleFilter === 'ALL' &&
            severityFilter === 'ALL' &&
            !kevOnly &&
            quickFilter === 'NONE',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
          },
        },
        {
          label: 'SLA On-Track / Overdue',
          value: `${kpiStats.slaOnTrackPct}% · ${kpiStats.overdueCount} late`,
          sub: `Avg backlog age ${kpiStats.avgAgingDays}d`,
          tone:
            kpiStats.overdueCount > 0
              ? 'text-rose-700 dark:text-rose-400'
              : 'text-emerald-700 dark:text-emerald-400',
          active: subView === 'repo' && quickFilter === 'OVERDUE',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setQuickFilter('OVERDUE');
          },
        },
        {
          label: 'Quick-Win Fixes Ready',
          value: String(kpiStats.quickWinsCount),
          sub: `Low-effort patches/rebuilds (${kpiStats.majorUpgradeCount} major)`,
          tone: 'text-blue-700 dark:text-blue-400',
          active: subView === 'repo' && quickFilter === 'QUICK_WINS',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setQuickFilter('QUICK_WINS');
          },
        },
        {
          label: 'Triage & Governance Rate',
          value: `${kpiStats.triageProgressPct}%`,
          sub: `${kpiStats.triagedCount} of ${kpiStats.totalFindings} assigned or resolved`,
          tone: 'text-foreground',
          active: subView === 'repo' && quickFilter === 'BLOCKERS',
          onClick: () => {
            setSubView('repo');
            resetRepoFilters();
            setQuickFilter('BLOCKERS');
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
        active: subView === 'radar',
        onClick: () => setSubView('radar'),
      },
      {
        label: 'Repo CISA KEV Exploits',
        value: String(kpiStats.kevCount),
        sub: 'Active exploitation in codebase',
        tone: 'text-rose-700 dark:text-rose-400',
        active: subView === 'repo' && kevOnly,
        onClick: () => {
          setSubView('repo');
          resetRepoFilters();
          setKevOnly(true);
        },
      },
      {
        label: 'Predicted Early (Pre-VIT)',
        value: String(kpiStats.earlyCount),
        sub: 'Zero-day & OSV pre-scanner hits',
        tone: 'text-amber-700 dark:text-amber-400',
        active: subView === 'repo' && lifecycleFilter === 'PREDICTED_EARLY',
        onClick: () => {
          setSubView('repo');
          resetRepoFilters();
          setLifecycleFilter('PREDICTED_EARLY');
        },
      },
      {
        label: 'Active VITs & Build Drift',
        value: `${kpiStats.activeVitCount} / ${kpiStats.driftCount}`,
        sub: 'ServiceNow vs. artifact reconciliation',
        tone: 'text-violet-700 dark:text-violet-400',
        active: subView === 'repo' && quickFilter === 'VIT_OR_DRIFT',
        onClick: () => {
          setSubView('repo');
          resetRepoFilters();
          setQuickFilter('VIT_OR_DRIFT');
        },
      },
    ];
  }, [
    userRole,
    kpiStats,
    activeProfile?.name,
    subView,
    lifecycleFilter,
    severityFilter,
    kevOnly,
    quickFilter,
    resetRepoFilters,
  ]);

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
    quickFilter !== 'NONE' ||
    ciFilter !== 'ALL' ||
    groupFilter !== 'ALL' ||
    stateFilter !== 'ALL' ||
    owaspFilter !== 'ALL' ||
    pivotFilter !== null;

  const handleLoadSampleAndFocusRepo = useCallback(() => {
    setSubView('repo');
    onLoadSampleSandbox();
  }, [onLoadSampleSandbox]);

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
            <Button
              type="button"
              size="sm"
              disabled={isScanning}
              onClick={handleLoadSampleAndFocusRepo}
            >
              {isScanning ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              <span>{isScanning ? 'Loading Sample Repo...' : 'Load Sample Enterprise Repo'}</span>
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

          {/* Consolidated Export Center Menu */}
          <div className="relative" ref={exportMenuRef}>
            <Button
              type="button"
              variant="outline"
              size="sm"
              aria-haspopup="menu"
              aria-expanded={exportMenuOpen}
              onClick={() => setExportMenuOpen((prev) => !prev)}
            >
              <Download className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
              <span>Export Formats</span>
              <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
            </Button>

            {exportMenuOpen && (
              <div
                role="menu"
                aria-label="Export security reports and artifacts"
                className="absolute left-0 sm:left-auto sm:right-0 mt-1.5 w-72 max-w-[calc(100vw-2rem)] rounded-lg border border-border bg-card shadow-lg py-1.5 z-50"
              >
                <div className="px-3 py-1 text-[11px] font-medium text-muted-foreground">
                  Executive &amp; Leadership Reports
                </div>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setExportMenuOpen(false);
                    void handleExportExecutivePdf();
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer"
                >
                  <FileDown className="h-3.5 w-3.5 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">Executive Report (.pdf)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Posture grade, team SLA rollup, OWASP &amp; radar
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setExportMenuOpen(false);
                    handleExportExecutiveJson();
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer"
                >
                  <FileJson className="h-3.5 w-3.5 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">Executive Intelligence (.json)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Structured KPIs, team backlog &amp; audit proof
                    </div>
                  </div>
                </button>

                <div className="my-1 border-t border-border" />
                <div className="px-3 py-1 text-[11px] font-medium text-muted-foreground">
                  CI/CD, JFrog &amp; Compliance Standards
                </div>
                <button
                  type="button"
                  role="menuitem"
                  disabled={findings.length === 0}
                  onClick={() => {
                    setExportMenuOpen(false);
                    exportFindingsToSarif(filteredFindings, triageNotes);
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <FileCode2 className="h-3.5 w-3.5 mt-0.5 text-violet-600 dark:text-violet-400 shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">GitHub / ADO SARIF 2.1.0 (.sarif)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Direct upload to GitHub Code Scanning &amp; ADO
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  disabled={packages.length === 0 && findings.length === 0}
                  onClick={() => {
                    setExportMenuOpen(false);
                    exportCycloneDxSbomVex(packages, filteredFindings, triageNotes);
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <Package className="h-3.5 w-3.5 mt-0.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">CycloneDX 1.5 SBOM + VEX (.cdx.json)</div>
                    <div className="text-[11px] text-muted-foreground">
                      JFrog Xray &amp; OWASP Dependency-Track format
                    </div>
                  </div>
                </button>

                <div className="my-1 border-t border-border" />
                <div className="px-3 py-1 text-[11px] font-medium text-muted-foreground">
                  Engineering &amp; Spreadsheet Exports
                </div>
                <button
                  type="button"
                  role="menuitem"
                  disabled={findings.length === 0}
                  onClick={() => {
                    setExportMenuOpen(false);
                    exportActionPlanToMarkdown(filteredFindings, triageNotes);
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <FileText className="h-3.5 w-3.5 mt-0.5 text-muted-foreground shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">Remediation Action Plan (.md)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Copy-ready Jira / PR checklist with code diffs
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  disabled={findings.length === 0}
                  onClick={() => {
                    setExportMenuOpen(false);
                    exportFindingsToCsv(filteredFindings, triageNotes);
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 mt-0.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">Repo Findings Table (.csv)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Formula-safe spreadsheet ({filteredFindings.length} rows)
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  disabled={filteredRadar.length === 0}
                  onClick={() => {
                    setExportMenuOpen(false);
                    exportRadarToCsv(
                      filteredRadar,
                      repoCveSet,
                      repoPackageSet,
                      liveSearchResult ? `live-search-${liveSearchResult.query}` : 'global-radar'
                    );
                  }}
                  className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <Radar className="h-3.5 w-3.5 mt-0.5 text-amber-600 dark:text-amber-400 shrink-0" />
                  <div>
                    <div className="font-medium text-foreground">
                      {liveSearchResult
                        ? `Live Search "${liveSearchResult.query}" (.csv)`
                        : 'Global Threat Radar (.csv)'}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      Active live feed with repo-impact flags ({filteredRadar.length} rows)
                    </div>
                  </div>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 4 Role-Tailored KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        {roleCards.map((card) => (
          <button
            key={card.label}
            type="button"
            aria-pressed={card.active}
            onClick={card.onClick}
            className={cn(
              'min-w-0 text-left rounded-lg border bg-card p-4 transition-colors hover:border-blue-400/60 dark:hover:border-blue-500/50 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
              card.active
                ? 'border-blue-500/70 dark:border-blue-400/70 ring-1 ring-blue-500/15'
                : 'border-border'
            )}
          >
            <div className="text-xs font-medium text-muted-foreground truncate" title={card.label}>
              {card.label}
            </div>
            <div
              className={cn(
                'mt-1.5 font-mono text-xl xl:text-2xl leading-tight tracking-tight font-semibold tabular-nums truncate',
                card.tone
              )}
              title={card.value}
            >
              {card.value}
            </div>
            <div className="mt-1 text-[11px] text-muted-foreground truncate" title={card.sub}>
              {card.sub}
            </div>
          </button>
        ))}
      </div>

      {/* Engineering Manager Executive Pivot Matrix (Repo, Vuln Type, Team, Ecosystem) */}
      {userRole === 'manager' && (
        <ManagerMetricsPanel
          findings={findings}
          triageNotes={triageNotes}
          activePivotFilter={pivotFilter}
          onSelectPivotFilter={(next) => {
            setSubView('repo');
            setPivotFilter(next);
          }}
          onLoadSampleSandbox={handleLoadSampleAndFocusRepo}
          onGoToUpload={onGoToUpload}
        />
      )}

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

      {/* In-View Mode Switch: Repo & VIT Queue vs. Global Threat Radar vs. Library Advisor */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div
          role="tablist"
          aria-label="Workbench data view"
          className="inline-flex flex-nowrap items-center max-w-full overflow-x-auto rounded-lg border border-border bg-muted/60 p-1"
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

          <button
            type="button"
            role="tab"
            aria-selected={subView === 'advisor'}
            onClick={() => setSubView('advisor')}
            className={cn(
              'inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer',
              subView === 'advisor'
                ? 'bg-card text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground'
            )}
          >
            <Package className="h-3.5 w-3.5" />
            <span>Library Version Advisor</span>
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
        <div className="space-y-3">
          {pivotFilter && (
            <div className="rounded-lg border border-blue-200 dark:border-blue-500/35 bg-blue-50/70 dark:bg-blue-950/25 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="text-foreground">
                <span className="text-muted-foreground">Active Manager Pivot · </span>
                <span className="font-medium capitalize">
                  {pivotFilter.dimension === 'repo'
                    ? 'Repository / Source'
                    : pivotFilter.dimension === 'type'
                    ? 'Vulnerability Type'
                    : pivotFilter.dimension === 'team'
                    ? 'Team / Group'
                    : 'Ecosystem'}
                  :
                </span>{' '}
                <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                  {pivotFilter.value}
                </span>{' '}
                <span className="text-muted-foreground font-mono tabular-nums">
                  ({filteredFindings.length} finding{filteredFindings.length === 1 ? '' : 's'})
                </span>
              </div>
              <button
                type="button"
                onClick={() => setPivotFilter(null)}
                className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
              >
                Clear pivot
              </button>
            </div>
          )}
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
          onChangeSeverityFilter={(v) => {
            setQuickFilter('NONE');
            setSeverityFilter(v);
          }}
          onChangeLifecycleFilter={(v) => {
            setQuickFilter('NONE');
            setLifecycleFilter(v);
          }}
          onToggleKevOnly={() => {
            setQuickFilter('NONE');
            setKevOnly((p) => !p);
          }}
          onChangeIncludeDevDeps={setIncludeDevDeps}
          onChangeCiFilter={setCiFilter}
          onChangeGroupFilter={setGroupFilter}
          onChangeStateFilter={setStateFilter}
          onChangeOwaspFilter={setOwaspFilter}
          onResetFilters={resetRepoFilters}
          onSelectDetail={onSelectDetail}
          onOpenComparatorRule={onOpenComparatorRule}
          onLoadSampleSandbox={handleLoadSampleAndFocusRepo}
          onGoToUpload={onGoToUpload}
        />
        </div>
      ) : subView === 'radar' ? (
        <GlobalThreatRadarPanel
          filteredRadar={filteredRadar}
          repoCveSet={repoCveSet}
          repoPackageSet={repoPackageSet}
          intelligenceSource={intelligenceSource}
          networkMode={networkMode}
          refreshIntervalMinutes={refreshIntervalMinutes}
          countdownSeconds={countdownSeconds}
          profiles={profiles}
          activeProfileId={activeProfileId}
          isRadarSyncing={isRadarSyncing}
          radarLastSyncedAt={radarLastSyncedAt}
          radarStatuses={radarStatuses}
          liveSearchResult={liveSearchResult}
          isLiveSearching={isLiveSearching}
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
          onRunLiveGlobalSearch={onRunLiveGlobalSearch}
          onClearLiveSearch={onClearLiveSearch}
          onSelectProfile={onSelectProfile}
          onCreateProfile={onCreateProfile}
          onDeleteProfile={onDeleteProfile}
          onSelectDetail={onSelectDetail}
        />
      ) : (
        <LibraryVersionAdvisorPanel
          networkMode={networkMode}
          packages={packages}
          findings={findings}
          initialLookup={advisorLookupRequest}
          onSearchGlobalCves={(pkgQuery) => {
            setSubView('radar');
            setRadarSearch(pkgQuery);
            onRunLiveGlobalSearch(pkgQuery, 'ALL');
          }}
        />
      )}
    </div>
  );
}
