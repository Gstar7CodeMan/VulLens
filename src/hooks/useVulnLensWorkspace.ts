import { useCallback, useEffect, useMemo, useState } from 'react';
import { flushSync } from 'react-dom';
import {
  buildBundledRadarSnapshot,
  DEFAULT_TECH_STACK_PROFILES,
} from '@/src/data/radar-snapshot';
import { SAMPLE_ENTERPRISE_FILES } from '@/src/data/sample-sandbox';
import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { parseSingleDocument } from '@/src/lib/document-service';
import { exportWorkspaceSnapshot } from '@/src/lib/exporters';
import {
  loadWorkspaceFromDb,
  saveTriageNoteToDb,
  saveWorkspaceToDb,
  wipeAllLocalStorage,
} from '@/src/lib/indexeddb';
import {
  installFetchAirGapGuard,
  setNetworkModeGuard,
  subscribeNetworkAudit,
} from '@/src/lib/network-guard';
import { matchBundledAdvisories, packageKey, queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import { parseCisaKevJson } from '@/src/lib/parsers';
import { sanitizeImportedWorkspace } from '@/src/lib/sanitize';
import {
  type LiveGlobalSearchResult,
  searchGlobalThreatsLive,
  type SourceFetchStatus,
  syncGlobalThreatRadar,
} from '@/src/lib/threat-radar';
import { initRustWasmEngine } from '@/src/lib/wasm-bridge';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  CorrelatedFinding,
  IngestedDocument,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  RadarVulnerability,
  RefreshIntervalMinutes,
  ServiceNowVitRecord,
  SourceFileType,
  TechStackProfile,
  ThemeMode,
  TriageNote,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

export type ActiveScreen = 'home' | 'repo' | 'radar' | 'advisor' | 'fixes' | 'settings';
export type WorkbenchSubView = 'repo' | 'radar' | 'advisor';

export interface SubViewRequest {
  readonly view: WorkbenchSubView;
  readonly seq: number;
}

export interface BannerMessage {
  readonly tone: 'info' | 'warning' | 'success';
  readonly text: string;
}

export function useVulnLensWorkspace() {
  const [activeScreen, setActiveScreen] = useState<ActiveScreen>('home');
  const [subViewRequest, setSubViewRequest] = useState<SubViewRequest | undefined>(undefined);
  const requestSubView = useCallback((view: WorkbenchSubView) => {
    setSubViewRequest((prev) => ({ view, seq: (prev?.seq ?? 0) + 1 }));
    setActiveScreen(view);
  }, []);
  const [userRole, setUserRole] = useState<UserRole>('dev');
  const [themeMode, setThemeMode] = useState<ThemeMode>('light');
  const [alertCvssThreshold, setAlertCvssThreshold] = useState<number>(8.0);
  const [browserNotificationsEnabled, setBrowserNotificationsEnabled] = useState<boolean>(false);

  const [networkMode, setNetworkMode] = useState<NetworkMode>('LIVE_OSV');
  const [intelligenceSource, setIntelligenceSource] = useState<IntelligenceSource>('UNIFIED');
  const [refreshIntervalMinutes, setRefreshIntervalMinutes] = useState<RefreshIntervalMinutes>(5);
  const [countdownSeconds, setCountdownSeconds] = useState<number>(300);

  const [customProfiles, setCustomProfiles] = useState<TechStackProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string>('profile-all');

  const [radarItems, setRadarItems] = useState<RadarVulnerability[]>(() =>
    buildBundledRadarSnapshot()
  );
  const [radarStatuses, setRadarStatuses] = useState<SourceFetchStatus[]>([]);
  const [radarLastSyncedAt, setRadarLastSyncedAt] = useState<string | null>(null);
  const [isRadarSyncing, setIsRadarSyncing] = useState(false);
  const [liveSearchResult, setLiveSearchResult] = useState<LiveGlobalSearchResult | null>(null);
  const [isLiveSearching, setIsLiveSearching] = useState(false);

  const [documents, setDocuments] = useState<IngestedDocument[]>([]);
  const [packages, setPackages] = useState<ParsedPackage[]>([]);
  const [vitRecords, setVitRecords] = useState<ServiceNowVitRecord[]>([]);
  const [artifactRecords, setArtifactRecords] = useState<ArtifactScanRecord[]>([]);
  const [findings, setFindings] = useState<CorrelatedFinding[]>([]);
  const [triageNotes, setTriageNotes] = useState<Record<string, TriageNote>>({});
  const [customKevCatalog, setCustomKevCatalog] = useState<CisaKevCatalog | null>(null);

  const [isScanning, setIsScanning] = useState(false);
  const [scanStatusText, setScanStatusText] = useState('');
  const [bannerMessage, setBannerMessage] = useState<BannerMessage | null>(null);
  const [blockedAuditCount, setBlockedAuditCount] = useState(0);
  const [hydrated, setHydrated] = useState(false);

  const allProfiles = useMemo(
    () => [...DEFAULT_TECH_STACK_PROFILES, ...customProfiles],
    [customProfiles]
  );

  const activeProfile = useMemo(
    () => allProfiles.find((p) => p.id === activeProfileId) || allProfiles[0],
    [allProfiles, activeProfileId]
  );

  // Keep <html> .dark class in sync on hydration/imports
  useEffect(() => {
    document.documentElement.classList.toggle('dark', themeMode === 'dark');
  }, [themeMode]);

  // Atomic, flicker-free Light/Dark theme switch using GPU View Transitions when available
  const handleToggleTheme = useCallback(() => {
    const next: ThemeMode = themeMode === 'light' ? 'dark' : 'light';
    const root = document.documentElement;
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const doc = document as Document & {
      startViewTransition?: (updateCallback: () => void) => { finished: Promise<void> };
    };

    const applyAtomicSwap = () => {
      root.classList.add('theme-switching');
      root.classList.toggle('dark', next === 'dark');
      flushSync(() => {
        setThemeMode(next);
      });
      // Force synchronous style flush so every element is at its exact final color
      void window.getComputedStyle(root).backgroundColor;
    };

    if (!prefersReduced && typeof doc.startViewTransition === 'function') {
      try {
        const vt = doc.startViewTransition(applyAtomicSwap);
        void vt.finished.finally(() => {
          root.classList.remove('theme-switching');
        });
        return;
      } catch {
        // Fall through to atomic single-frame swap if View Transition is unavailable
      }
    }

    applyAtomicSwap();
    window.requestAnimationFrame(() => {
      root.classList.remove('theme-switching');
    });
  }, [themeMode]);

  const maybeSendBrowserNotification = useCallback(
    (correlated: CorrelatedFinding[], threshold: number, enabled: boolean) => {
      if (!enabled || typeof window === 'undefined' || !('Notification' in window)) return;
      if (Notification.permission !== 'granted') return;
      const highRisk = correlated.filter((f) => f.cvssScore >= threshold || Boolean(f.kevEntry));
      if (highRisk.length === 0) return;
      const top = [...highRisk].sort((a, b) => b.cvssScore - a.cvssScore)[0];
      try {
        new Notification(
          `VulnLens Alert: ${highRisk.length} finding(s) >= CVSS ${threshold.toFixed(1)}`,
          {
            body: `Top risk: ${top.cveId} (${top.cvssScore.toFixed(1)}) in ${top.packageName}. Open Overview & Alerts to export the summary report.`,
          }
        );
      } catch {
        // Ignore browser notification restrictions in embedded iframes
      }
    },
    []
  );

  const handleToggleBrowserNotifications = useCallback(async () => {
    if (browserNotificationsEnabled) {
      setBrowserNotificationsEnabled(false);
      setBannerMessage({ tone: 'info', text: 'Local browser desktop alerts turned off.' });
      return;
    }

    if (typeof window === 'undefined' || !('Notification' in window)) {
      setBannerMessage({
        tone: 'warning',
        text: 'This browser context does not support desktop notifications. Use Summary Report (.md) or Email Draft instead.',
      });
      return;
    }

    if (Notification.permission === 'granted') {
      setBrowserNotificationsEnabled(true);
      setBannerMessage({
        tone: 'success',
        text: `Local browser alerts enabled for CVSS >= ${alertCvssThreshold.toFixed(1)} findings.`,
      });
      return;
    }

    if (Notification.permission === 'denied') {
      setBannerMessage({
        tone: 'warning',
        text: 'Browser notifications are blocked in site settings. Use Email Draft or Summary Report (.md).',
      });
      return;
    }

    try {
      const perm = await Notification.requestPermission();
      if (perm === 'granted') {
        setBrowserNotificationsEnabled(true);
        setBannerMessage({
          tone: 'success',
          text: `Local browser alerts enabled for CVSS >= ${alertCvssThreshold.toFixed(1)} findings.`,
        });
      } else {
        setBannerMessage({
          tone: 'info',
          text: 'Browser notification permission was not granted. Summary Report & Email Draft remain ready.',
        });
      }
    } catch {
      setBannerMessage({
        tone: 'warning',
        text: 'Browser notifications are unavailable in this embedded preview frame. Use Summary Report (.md) or Email Draft.',
      });
    }
  }, [alertCvssThreshold, browserNotificationsEnabled]);

  const refreshRadarFeed = useCallback(
    async (opts?: {
      source?: IntelligenceSource;
      mode?: NetworkMode;
      profile?: TechStackProfile;
      kev?: CisaKevCatalog | null;
    }) => {
      const targetMode = opts?.mode ?? networkMode;
      const targetSource = opts?.source ?? intelligenceSource;
      const targetProfile = opts?.profile ?? activeProfile;
      const targetKev = opts?.kev !== undefined ? opts.kev : customKevCatalog;

      setIsRadarSyncing(true);
      try {
        const result = await syncGlobalThreatRadar({
          source: targetSource,
          networkMode: targetMode,
          ecosystems: targetProfile?.ecosystems || ['Maven', 'npm', 'PyPI'],
          repoPackages: packages,
          customKevCatalog: targetKev,
        });
        setRadarItems(result.items);
        setRadarLastSyncedAt(result.syncedAt);
        setRadarStatuses(result.statuses);
      } finally {
        setIsRadarSyncing(false);
      }
    },
    [activeProfile, customKevCatalog, intelligenceSource, networkMode, packages]
  );

  const handleRunLiveGlobalSearch = useCallback(
    async (query: string, ecosystem?: 'ALL' | RadarVulnerability['ecosystem']) => {
      const trimmed = query.trim();
      if (!trimmed) {
        setLiveSearchResult(null);
        return;
      }
      setIsLiveSearching(true);
      try {
        const res = await searchGlobalThreatsLive({
          query: trimmed,
          ecosystem: ecosystem || 'ALL',
          networkMode,
          customKevCatalog,
        });
        setLiveSearchResult(res);
      } finally {
        setIsLiveSearching(false);
      }
    },
    [customKevCatalog, networkMode]
  );

  const handleClearLiveSearch = useCallback(() => {
    setLiveSearchResult(null);
  }, []);

  const runCorrelation = useCallback(
    async (params: {
      pkgs: ParsedPackage[];
      vits: ServiceNowVitRecord[];
      arts: ArtifactScanRecord[];
      mode: NetworkMode;
      kev: CisaKevCatalog | null;
      silentBanner?: boolean;
    }) => {
      setIsScanning(true);
      setScanStatusText(
        params.mode === 'LIVE_OSV'
          ? 'Loaded local scan — enriching live from OSV.dev...'
          : 'Correlating locally against bundled OSV & CISA KEV snapshots...'
      );
      try {
        // Phase 1 (Instant < 20ms): Render local bundled OSV + VIT + Xray + Dockerfile correlation immediately
        // so the user never stares at an empty screen waiting for network requests.
        const instantMap = new Map<string, ReturnType<typeof matchBundledAdvisories>>();
        for (const pkg of params.pkgs) {
          if (pkg.ecosystem === 'Docker') continue;
          const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
          if (!instantMap.has(key)) {
            const matched = matchBundledAdvisories(pkg);
            if (matched.length > 0) instantMap.set(key, matched);
          }
        }
        const instantCorrelated = correlateWorkspaceFindings({
          packages: params.pkgs,
          advisoriesByPackageKey: instantMap,
          vitRecords: params.vits,
          artifactRecords: params.arts,
          kevCatalog: params.kev,
        });
        setFindings(instantCorrelated);

        // Phase 2: In Air-Gapped mode we are already done; in LIVE_OSV mode enrich with live OSV.dev results.
        if (params.mode === 'AIR_GAPPED' || params.pkgs.length === 0) {
          maybeSendBrowserNotification(
            instantCorrelated,
            alertCvssThreshold,
            browserNotificationsEnabled
          );
          return;
        }

        const osvResult = await queryVulnerabilitiesForPackages(
          params.pkgs,
          params.mode,
          setScanStatusText
        );
        const correlated = correlateWorkspaceFindings({
          packages: params.pkgs,
          advisoriesByPackageKey: osvResult.advisoriesByPackageKey,
          vitRecords: params.vits,
          artifactRecords: params.arts,
          kevCatalog: params.kev,
        });
        setFindings(correlated);
        maybeSendBrowserNotification(correlated, alertCvssThreshold, browserNotificationsEnabled);

        if (osvResult.errorMessage) {
          setBannerMessage({ tone: 'warning', text: osvResult.errorMessage });
        } else if (!params.silentBanner && params.mode === 'LIVE_OSV') {
          setBannerMessage({
            tone: 'success',
            text: `Live OSV scan completed: ${correlated.length} findings (${osvResult.cacheHitsCount} cache hits, ${osvResult.liveQueriesCount} live API calls).`,
          });
        }
      } catch (err) {
        setBannerMessage({
          tone: 'warning',
          text:
            err instanceof Error
              ? `Scan notice: ${err.message}`
              : 'Live scan encountered an error; showing local bundled results.',
        });
      } finally {
        setIsScanning(false);
        setScanStatusText('');
      }
    },
    [alertCvssThreshold, browserNotificationsEnabled, maybeSendBrowserNotification]
  );

  // Mount lifecycle: Air-Gap guard, Rust/WASM bridge, IndexedDB hydration (with isMounted cleanup)
  useEffect(() => {
    let isMounted = true;
    installFetchAirGapGuard();
    setNetworkModeGuard('LIVE_OSV');
    void initRustWasmEngine();

    const unsub = subscribeNetworkAudit((entries) => {
      if (isMounted) {
        setBlockedAuditCount(entries.filter((e) => e.status === 'BLOCKED_AIRGAP').length);
      }
    });

    void loadWorkspaceFromDb().then((saved) => {
      if (!isMounted) return;
      const initialMode: NetworkMode = saved?.networkMode || 'LIVE_OSV';
      const initialSource: IntelligenceSource = saved?.intelligenceSource || 'UNIFIED';
      const initialInterval: RefreshIntervalMinutes = saved?.refreshIntervalMinutes ?? 5;
      const initialProfileId = saved?.activeProfileId || 'profile-all';
      const initialCustomProfiles = saved?.customProfiles || [];
      const initialRole: UserRole = saved?.userRole || 'dev';
      const initialTheme: ThemeMode = saved?.themeMode || 'light';
      const initialThreshold: number = saved?.alertCvssThreshold ?? 8.0;
      const initialNotifs: boolean = saved?.browserNotificationsEnabled ?? false;

      setNetworkMode(initialMode);
      setNetworkModeGuard(initialMode);
      setIntelligenceSource(initialSource);
      setRefreshIntervalMinutes(initialInterval);
      setCountdownSeconds(initialInterval * 60);
      setCustomProfiles(initialCustomProfiles);
      setActiveProfileId(initialProfileId);
      setUserRole(initialRole);
      setThemeMode(initialTheme);
      setAlertCvssThreshold(initialThreshold);
      setBrowserNotificationsEnabled(initialNotifs);

      if (saved) {
        setDocuments(saved.documents || []);
        setPackages(saved.packages || []);
        setVitRecords(saved.vitRecords || []);
        setArtifactRecords(saved.artifactRecords || []);
        setFindings(saved.findings || []);
        setTriageNotes(saved.triageNotes || {});
        setCustomKevCatalog(saved.customKevCatalog || null);
        if ((saved.findings || []).length > 0) {
          requestSubView('repo');
        }
      }

      setHydrated(true);

      const allInitProfiles = [...DEFAULT_TECH_STACK_PROFILES, ...initialCustomProfiles];
      const initProfile =
        allInitProfiles.find((p) => p.id === initialProfileId) || allInitProfiles[0];
      void syncGlobalThreatRadar({
        source: initialSource,
        networkMode: initialMode,
        ecosystems: initProfile.ecosystems,
        repoPackages: saved?.packages || [],
        customKevCatalog: saved?.customKevCatalog || null,
      }).then((res) => {
        if (!isMounted) return;
        setRadarItems(res.items);
        setRadarLastSyncedAt(res.syncedAt);
        setRadarStatuses(res.statuses);
      });
    });

    return () => {
      isMounted = false;
      unsub();
    };
  }, []);

  // Configurable Auto-Refresh Engine
  useEffect(() => {
    if (!hydrated || networkMode === 'AIR_GAPPED' || refreshIntervalMinutes === 0) {
      return;
    }

    setCountdownSeconds(refreshIntervalMinutes * 60);

    const timer = window.setInterval(() => {
      setCountdownSeconds((prev) => {
        if (prev <= 1) {
          void refreshRadarFeed();
          return refreshIntervalMinutes * 60;
        }
        return prev - 1;
      });
    }, 1000);

    return () => window.clearInterval(timer);
  }, [hydrated, networkMode, refreshIntervalMinutes, refreshRadarFeed]);

  // Debounced IndexedDB persistence (avoids redundant writes during rapid interactions)
  useEffect(() => {
    if (!hydrated) return;
    const handle = window.setTimeout(() => {
      const snapshot: WorkspaceSnapshot = {
        version: '2.2.0',
        exportedAt: new Date().toISOString(),
        workspaceName: 'VulnLens Local Workspace',
        networkMode,
        userRole,
        themeMode,
        alertCvssThreshold,
        browserNotificationsEnabled,
        intelligenceSource,
        refreshIntervalMinutes,
        activeProfileId,
        customProfiles,
        documents,
        packages,
        vitRecords,
        artifactRecords,
        findings,
        triageNotes,
        customKevCatalog,
      };
      void saveWorkspaceToDb(snapshot);
    }, 300);
    return () => window.clearTimeout(handle);
  }, [
    hydrated,
    networkMode,
    userRole,
    themeMode,
    alertCvssThreshold,
    browserNotificationsEnabled,
    intelligenceSource,
    refreshIntervalMinutes,
    activeProfileId,
    customProfiles,
    documents,
    packages,
    vitRecords,
    artifactRecords,
    findings,
    triageNotes,
    customKevCatalog,
  ]);

  const rebuildFromDocuments = useCallback(
    async (
      nextDocs: IngestedDocument[],
      modeOverride?: NetworkMode,
      kevOverride?: CisaKevCatalog | null,
      silentBanner = false
    ) => {
      const nextPackages: ParsedPackage[] = [];
      const nextVits: ServiceNowVitRecord[] = [];
      const nextArts: ArtifactScanRecord[] = [];
      let nextKev = kevOverride !== undefined ? kevOverride : customKevCatalog;

      for (const doc of nextDocs) {
        const res = parseSingleDocument(doc.filename, doc.rawContent, doc.fileType);
        if (res.ok) {
          nextPackages.push(...res.value.packages);
          nextVits.push(...res.value.vits);
          nextArts.push(...res.value.artifacts);
          if (res.value.kevCatalog) nextKev = res.value.kevCatalog;
        }
      }

      setDocuments(nextDocs);
      setPackages(nextPackages);
      setVitRecords(nextVits);
      setArtifactRecords(nextArts);
      if (nextKev !== customKevCatalog) setCustomKevCatalog(nextKev);

      await runCorrelation({
        pkgs: nextPackages,
        vits: nextVits,
        arts: nextArts,
        mode: modeOverride || networkMode,
        kev: nextKev,
        silentBanner,
      });
    },
    [customKevCatalog, networkMode, runCorrelation]
  );

  const handleIngestFiles = useCallback(
    async (files: Array<{ filename: string; content: string; explicitType?: SourceFileType }>) => {
      const parsedDocs: IngestedDocument[] = [];
      let uploadedKev: CisaKevCatalog | null = customKevCatalog;
      const errors: string[] = [];

      for (const f of files) {
        const res = parseSingleDocument(f.filename, f.content, f.explicitType);
        if (res.ok) {
          if (res.value.kevCatalog) uploadedKev = res.value.kevCatalog;
          parsedDocs.push(res.value.doc);
        } else {
          errors.push(`${f.filename}: ${res.error}`);
        }
      }

      if (errors.length > 0) {
        setBannerMessage({ tone: 'warning', text: `Parse notice — ${errors.join('; ')}` });
      }

      const existingFiltered = documents.filter(
        (d) => !parsedDocs.some((nd) => nd.filename.toLowerCase() === d.filename.toLowerCase())
      );
      const mergedDocs = [...existingFiltered, ...parsedDocs];
      await rebuildFromDocuments(mergedDocs, networkMode, uploadedKev);
    },
    [customKevCatalog, documents, networkMode, rebuildFromDocuments]
  );

  const handleLoadSampleSandbox = useCallback(async () => {
    try {
      const sampleDocs: IngestedDocument[] = [];
      for (const sf of SAMPLE_ENTERPRISE_FILES) {
        const res = parseSingleDocument(sf.filename, sf.content, sf.fileType);
        if (res.ok) sampleDocs.push(res.value.doc);
      }
      // Switch immediately to the dedicated Repo Queue page before async live enrichment
      requestSubView('repo');
      setActiveScreen('repo');
      setBannerMessage({
        tone: 'success',
        text: 'Loaded Enterprise Sample Repo (pom.xml, package.json, requirements.txt, Dockerfile, ServiceNow VIT CSV, JFrog Xray JSON) locally.',
      });
      await rebuildFromDocuments(sampleDocs, networkMode, customKevCatalog, true);
    } catch (err) {
      setBannerMessage({
        tone: 'warning',
        text:
          err instanceof Error
            ? `Failed to load sample repo: ${err.message}`
            : 'Unable to load sample enterprise repository.',
      });
    }
  }, [customKevCatalog, networkMode, rebuildFromDocuments, requestSubView]);

  const handleChangeNetworkMode = useCallback(
    async (nextMode: NetworkMode) => {
      setNetworkMode(nextMode);
      setNetworkModeGuard(nextMode);
      await refreshRadarFeed({ mode: nextMode });
      if (packages.length > 0 || vitRecords.length > 0) {
        await runCorrelation({
          pkgs: packages,
          vits: vitRecords,
          arts: artifactRecords,
          mode: nextMode,
          kev: customKevCatalog,
        });
      }
    },
    [artifactRecords, customKevCatalog, packages, refreshRadarFeed, runCorrelation, vitRecords]
  );

  const handleChangeIntelligenceSource = useCallback(
    async (nextSource: IntelligenceSource) => {
      setIntelligenceSource(nextSource);
      await refreshRadarFeed({ source: nextSource });
    },
    [refreshRadarFeed]
  );

  const handleSaveTriageNote = useCallback((note: TriageNote) => {
    setTriageNotes((prev) => ({ ...prev, [note.findingId]: note }));
    void saveTriageNoteToDb(note);
  }, []);

  const handleExportWorkspace = useCallback(() => {
    exportWorkspaceSnapshot({
      version: '2.2.0',
      exportedAt: new Date().toISOString(),
      workspaceName: 'VulnLens Local Workspace',
      networkMode,
      userRole,
      themeMode,
      alertCvssThreshold,
      browserNotificationsEnabled,
      intelligenceSource,
      refreshIntervalMinutes,
      activeProfileId,
      customProfiles,
      documents,
      packages,
      vitRecords,
      artifactRecords,
      findings,
      triageNotes,
      customKevCatalog,
    });
  }, [
    activeProfileId,
    alertCvssThreshold,
    artifactRecords,
    browserNotificationsEnabled,
    customKevCatalog,
    customProfiles,
    documents,
    findings,
    intelligenceSource,
    networkMode,
    packages,
    refreshIntervalMinutes,
    themeMode,
    triageNotes,
    userRole,
    vitRecords,
  ]);

  const handleImportWorkspace = useCallback(async (content: string) => {
    try {
      const parsed = sanitizeImportedWorkspace(content);
      const nextMode: NetworkMode =
        parsed.networkMode === 'AIR_GAPPED' ? 'AIR_GAPPED' : 'LIVE_OSV';
      setNetworkMode(nextMode);
      setNetworkModeGuard(nextMode);
      if (parsed.userRole) setUserRole(parsed.userRole);
      if (parsed.themeMode) setThemeMode(parsed.themeMode);
      if (parsed.alertCvssThreshold !== undefined) {
        setAlertCvssThreshold(parsed.alertCvssThreshold);
      }
      if (parsed.intelligenceSource) setIntelligenceSource(parsed.intelligenceSource);
      if (parsed.refreshIntervalMinutes !== undefined) {
        setRefreshIntervalMinutes(parsed.refreshIntervalMinutes);
      }
      if (parsed.customProfiles) setCustomProfiles(parsed.customProfiles);
      if (parsed.activeProfileId) setActiveProfileId(parsed.activeProfileId);
      setDocuments(parsed.documents || []);
      setPackages(parsed.packages || []);
      setVitRecords(parsed.vitRecords || []);
      setArtifactRecords(parsed.artifactRecords || []);
      setFindings(parsed.findings || []);
      setTriageNotes(parsed.triageNotes || {});
      setCustomKevCatalog(parsed.customKevCatalog || null);
      requestSubView('repo');
      setActiveScreen('repo');
      setBannerMessage({
        tone: 'success',
        text: `Imported workspace (${(parsed.documents || []).length} sources, ${(parsed.findings || []).length} findings) into IndexedDB.`,
      });
    } catch (err) {
      setBannerMessage({
        tone: 'warning',
        text: err instanceof Error ? err.message : 'Failed to import workspace JSON.',
      });
    }
  }, [requestSubView]);

  const handleConfirmWipe = useCallback(async () => {
    await wipeAllLocalStorage();
    setDocuments([]);
    setPackages([]);
    setVitRecords([]);
    setArtifactRecords([]);
    setFindings([]);
    setTriageNotes({});
    setCustomKevCatalog(null);
    setCustomProfiles([]);
    setActiveProfileId('profile-all');
    setBannerMessage({
      tone: 'info',
      text: 'All local IndexedDB stores, radar caches, OSV caches, and triage notes have been wiped.',
    });
  }, []);

  const handleUploadKevCatalog = useCallback(
    async (content: string) => {
      const catalog = parseCisaKevJson(content);
      setCustomKevCatalog(catalog);
      await refreshRadarFeed({ kev: catalog });
      await runCorrelation({
        pkgs: packages,
        vits: vitRecords,
        arts: artifactRecords,
        mode: networkMode,
        kev: catalog,
      });
    },
    [artifactRecords, networkMode, packages, refreshRadarFeed, runCorrelation, vitRecords]
  );

  const handleChangeRefreshInterval = useCallback((mins: RefreshIntervalMinutes) => {
    setRefreshIntervalMinutes(mins);
    setCountdownSeconds(mins * 60);
  }, []);

  const handleRefreshRadarNow = useCallback(() => {
    if (refreshIntervalMinutes > 0) {
      setCountdownSeconds(refreshIntervalMinutes * 60);
    }
    void refreshRadarFeed();
  }, [refreshIntervalMinutes, refreshRadarFeed]);

  const handleSelectProfile = useCallback(
    (id: string) => {
      setActiveProfileId(id);
      const chosen = allProfiles.find((p) => p.id === id);
      if (chosen && networkMode === 'LIVE_OSV') {
        void refreshRadarFeed({ profile: chosen });
      }
    },
    [allProfiles, networkMode, refreshRadarFeed]
  );

  const handleCreateProfile = useCallback((profile: TechStackProfile) => {
    setCustomProfiles((prev) => [...prev, profile]);
  }, []);

  const handleDeleteProfile = useCallback(
    (id: string) => {
      setCustomProfiles((prev) => prev.filter((p) => p.id !== id));
      if (activeProfileId === id) setActiveProfileId('profile-all');
    },
    [activeProfileId]
  );

  return {
    activeScreen,
    setActiveScreen,
    subViewRequest,
    requestSubView,
    userRole,
    setUserRole,
    themeMode,
    setThemeMode,
    handleToggleTheme,
    alertCvssThreshold,
    setAlertCvssThreshold,
    browserNotificationsEnabled,
    networkMode,
    intelligenceSource,
    refreshIntervalMinutes,
    countdownSeconds,
    allProfiles,
    activeProfileId,
    radarItems,
    radarStatuses,
    radarLastSyncedAt,
    isRadarSyncing,
    liveSearchResult,
    isLiveSearching,
    documents,
    packages,
    vitRecords,
    artifactRecords,
    findings,
    triageNotes,
    customKevCatalog,
    isScanning,
    scanStatusText,
    bannerMessage,
    setBannerMessage,
    blockedAuditCount,
    runCorrelation,
    rebuildFromDocuments,
    handleToggleBrowserNotifications,
    handleIngestFiles,
    handleLoadSampleSandbox,
    handleChangeNetworkMode,
    handleChangeIntelligenceSource,
    handleSaveTriageNote,
    handleExportWorkspace,
    handleImportWorkspace,
    handleConfirmWipe,
    handleUploadKevCatalog,
    handleChangeRefreshInterval,
    handleRefreshRadarNow,
    handleRunLiveGlobalSearch,
    handleClearLiveSearch,
    handleSelectProfile,
    handleCreateProfile,
    handleDeleteProfile,
  };
}
