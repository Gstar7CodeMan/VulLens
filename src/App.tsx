import React, { Suspense, lazy, useState } from 'react';
import { Trash2 } from 'lucide-react';
import { ErrorBoundary } from '@/src/components/ErrorBoundary';
import { RoleWorkbenchView } from '@/src/components/RoleWorkbenchView';
import { WorkspaceHeader } from '@/src/components/WorkspaceHeader';
import { Button } from '@/src/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/src/components/ui/dialog';
import { TooltipProvider } from '@/src/components/ui/primitives';
import type { AdvisorLookupRequest } from '@/src/components/workbench/LibraryVersionAdvisorPanel';
import { useVulnLensWorkspace } from '@/src/hooks/useVulnLensWorkspace';
import type { RegistryEcosystem } from '@/src/lib/package-registry';
import { cn } from '@/src/lib/utils';
import type { CorrelatedFinding, RadarVulnerability } from '@/src/types/vulnlens';

// Code-split secondary screens and heavy drawers per react-frontend skill
const OwaspComparatorView = lazy(() =>
  import('@/src/components/OwaspComparatorView').then((m) => ({ default: m.OwaspComparatorView }))
);
const UploadAndSettingsView = lazy(() =>
  import('@/src/components/UploadAndSettingsView').then((m) => ({
    default: m.UploadAndSettingsView,
  }))
);
const FindingDetailDrawer = lazy(() =>
  import('@/src/components/FindingDetailDrawer').then((m) => ({ default: m.FindingDetailDrawer }))
);
const HelpFaqDialog = lazy(() =>
  import('@/src/components/HelpFaqDialog').then((m) => ({ default: m.HelpFaqDialog }))
);

function ViewFallback() {
  return (
    <div className="rounded-lg border border-border bg-card p-8 space-y-3" aria-busy="true">
      <div className="h-5 w-48 rounded bg-muted animate-pulse" />
      <div className="h-3.5 w-full max-w-lg rounded bg-muted animate-pulse" />
      <div className="h-32 w-full rounded bg-muted animate-pulse" />
    </div>
  );
}

export default function App() {
  const ws = useVulnLensWorkspace();
  const [selectedDetail, setSelectedDetail] = useState<
    CorrelatedFinding | RadarVulnerability | null
  >(null);
  const [comparatorRuleId, setComparatorRuleId] = useState<string | null>(null);
  const [advisorLookupRequest, setAdvisorLookupRequest] = useState<AdvisorLookupRequest | null>(null);
  const [helpDialogOpen, setHelpDialogOpen] = useState(false);
  const [helpInitialTab, setHelpInitialTab] = useState<'guide' | 'selftest' | 'faq'>('guide');
  const [wipeDialogOpen, setWipeDialogOpen] = useState(false);

  return (
    <ErrorBoundary>
      <TooltipProvider>
        <div className="min-h-screen bg-background text-foreground flex flex-col">
          <WorkspaceHeader
            activeScreen={ws.activeScreen}
            userRole={ws.userRole}
            themeMode={ws.themeMode}
            networkMode={ws.networkMode}
            refreshIntervalMinutes={ws.refreshIntervalMinutes}
            countdownSeconds={ws.countdownSeconds}
            isRadarSyncing={ws.isRadarSyncing}
            radarLastSyncedAt={ws.radarLastSyncedAt}
            radarStatuses={ws.radarStatuses}
            findingsCount={ws.findings.length}
            radarCount={ws.radarItems.length}
            documentsCount={ws.documents.length}
            blockedAuditCount={ws.blockedAuditCount}
            onChangeScreen={ws.setActiveScreen}
            onChangeRole={(role) => {
              ws.setUserRole(role);
              if (ws.activeScreen !== 'overview') {
                ws.setActiveScreen('overview');
              }
            }}
            onToggleTheme={ws.handleToggleTheme}
            onChangeNetworkMode={(m) => void ws.handleChangeNetworkMode(m)}
            onChangeRefreshInterval={ws.handleChangeRefreshInterval}
            onRefreshRadarNow={ws.handleRefreshRadarNow}
            onOpenHelp={(tab) => {
              setHelpInitialTab(tab);
              setHelpDialogOpen(true);
            }}
          />

          <main className="flex-1 w-full">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-5">
              {ws.bannerMessage && (
                <div
                  role="status"
                  aria-live="polite"
                  className={cn(
                    'flex items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-xs',
                    ws.bannerMessage.tone === 'warning'
                      ? 'border-amber-200 dark:border-amber-500/35 bg-amber-50 dark:bg-amber-950/30 text-amber-800 dark:text-amber-200'
                      : ws.bannerMessage.tone === 'success'
                      ? 'border-emerald-200 dark:border-emerald-500/35 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
                      : 'border-border bg-card text-foreground'
                  )}
                >
                  <span>{ws.bannerMessage.text}</span>
                  <button
                    type="button"
                    onClick={() => ws.setBannerMessage(null)}
                    className="text-muted-foreground hover:text-foreground text-xs font-medium cursor-pointer shrink-0"
                  >
                    Dismiss
                  </button>
                </div>
              )}

              {ws.activeScreen === 'overview' && (
                <RoleWorkbenchView
                  userRole={ws.userRole}
                  packages={ws.packages}
                  vitRecords={ws.vitRecords}
                  findings={ws.findings}
                  triageNotes={ws.triageNotes}
                  isScanning={ws.isScanning}
                  scanStatusText={ws.scanStatusText}
                  radarItems={ws.radarItems}
                  intelligenceSource={ws.intelligenceSource}
                  networkMode={ws.networkMode}
                  refreshIntervalMinutes={ws.refreshIntervalMinutes}
                  countdownSeconds={ws.countdownSeconds}
                  profiles={ws.allProfiles}
                  activeProfileId={ws.activeProfileId}
                  isRadarSyncing={ws.isRadarSyncing}
                  radarLastSyncedAt={ws.radarLastSyncedAt}
                  radarStatuses={ws.radarStatuses}
                  liveSearchResult={ws.liveSearchResult}
                  isLiveSearching={ws.isLiveSearching}
                  subViewRequest={ws.subViewRequest}
                  advisorLookupRequest={advisorLookupRequest}
                  alertCvssThreshold={ws.alertCvssThreshold}
                  browserNotificationsEnabled={ws.browserNotificationsEnabled}
                  onChangeAlertCvssThreshold={ws.setAlertCvssThreshold}
                  onToggleBrowserNotifications={() => void ws.handleToggleBrowserNotifications()}
                  onChangeIntelligenceSource={(src) => void ws.handleChangeIntelligenceSource(src)}
                  onChangeRefreshInterval={ws.handleChangeRefreshInterval}
                  onRefreshRadarNow={ws.handleRefreshRadarNow}
                  onRunLiveGlobalSearch={(q, eco) => void ws.handleRunLiveGlobalSearch(q, eco)}
                  onClearLiveSearch={ws.handleClearLiveSearch}
                  onSelectProfile={ws.handleSelectProfile}
                  onCreateProfile={ws.handleCreateProfile}
                  onDeleteProfile={ws.handleDeleteProfile}
                  onSelectDetail={setSelectedDetail}
                  onOpenComparatorRule={(ruleId) => {
                    setComparatorRuleId(ruleId);
                    ws.setActiveScreen('fixes');
                  }}
                  onLoadSampleSandbox={() => void ws.handleLoadSampleSandbox()}
                  onGoToUpload={() => ws.setActiveScreen('settings')}
                />
              )}

              <Suspense fallback={<ViewFallback />}>
                {ws.activeScreen === 'fixes' && (
                  <OwaspComparatorView initialRuleId={comparatorRuleId} />
                )}

                {ws.activeScreen === 'settings' && (
                  <UploadAndSettingsView
                    documents={ws.documents}
                    packages={ws.packages}
                    vitRecords={ws.vitRecords}
                    artifactRecords={ws.artifactRecords}
                    isScanning={ws.isScanning}
                    networkMode={ws.networkMode}
                    customKevCatalog={ws.customKevCatalog}
                    onIngestFiles={ws.handleIngestFiles}
                    onRemoveDocument={(docId) => {
                      const remaining = ws.documents.filter((d) => d.id !== docId);
                      void ws.rebuildFromDocuments(remaining);
                    }}
                    onLoadSampleSandbox={ws.handleLoadSampleSandbox}
                    onRescanAll={() =>
                      ws.runCorrelation({
                        pkgs: ws.packages,
                        vits: ws.vitRecords,
                        arts: ws.artifactRecords,
                        mode: ws.networkMode,
                        kev: ws.customKevCatalog,
                      })
                    }
                    onGoToOverview={() => {
                      ws.requestSubView('repo');
                      ws.setActiveScreen('overview');
                    }}
                    onChangeNetworkMode={(m) => void ws.handleChangeNetworkMode(m)}
                    onUploadKevCatalog={ws.handleUploadKevCatalog}
                    onExportWorkspace={ws.handleExportWorkspace}
                    onImportWorkspace={ws.handleImportWorkspace}
                    onRequestWipe={() => setWipeDialogOpen(true)}
                  />
                )}
              </Suspense>
            </div>
          </main>

          <Suspense fallback={null}>
            {selectedDetail && (
              <FindingDetailDrawer
                finding={selectedDetail}
                triageNote={ws.triageNotes[selectedDetail.id]}
                onClose={() => setSelectedDetail(null)}
                onSaveTriageNote={ws.handleSaveTriageNote}
                onOpenComparatorRule={(ruleId) => {
                  setComparatorRuleId(ruleId);
                  setSelectedDetail(null);
                  ws.setActiveScreen('fixes');
                }}
                onCheckLatestVersion={(packageName, ecosystem) => {
                  const validEcosystems: RegistryEcosystem[] = [
                    'Maven',
                    'npm',
                    'PyPI',
                    'Go',
                    'crates.io',
                    'NuGet',
                  ];
                  const nextEco = validEcosystems.includes(ecosystem as RegistryEcosystem)
                    ? (ecosystem as RegistryEcosystem)
                    : 'AUTO';
                  setAdvisorLookupRequest((prev) => ({
                    query: packageName,
                    ecosystem: nextEco,
                    seq: (prev?.seq ?? 0) + 1,
                  }));
                  setSelectedDetail(null);
                  ws.requestSubView('advisor');
                  ws.setActiveScreen('overview');
                }}
              />
            )}

            {helpDialogOpen && (
              <HelpFaqDialog
                open={helpDialogOpen}
                initialTab={helpInitialTab}
                networkMode={ws.networkMode}
                cvssThreshold={ws.alertCvssThreshold}
                onOpenChange={setHelpDialogOpen}
                onLoadSampleSandbox={() => void ws.handleLoadSampleSandbox()}
              />
            )}
          </Suspense>

          <Dialog open={wipeDialogOpen} onOpenChange={setWipeDialogOpen}>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Wipe Local Browser Data?</DialogTitle>
                <DialogDescription>
                  This permanently clears all ingested manifests, custom Tech Stack Profiles, Global
                  Threat Radar caches, OSV advisories, ServiceNow VIT records, and local triage
                  notes stored in IndexedDB. Consider exporting your workspace (.json) first.
                </DialogDescription>
              </DialogHeader>
              <DialogFooter>
                <Button variant="outline" onClick={() => setWipeDialogOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  onClick={() => {
                    void ws.handleConfirmWipe().then(() => {
                      setSelectedDetail(null);
                      setWipeDialogOpen(false);
                    });
                  }}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Wipe Local Data</span>
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </TooltipProvider>
    </ErrorBoundary>
  );
}
