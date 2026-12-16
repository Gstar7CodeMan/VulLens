import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ClipboardPaste,
  Database,
  Download,
  FileCode2,
  FolderUp,
  Loader2,
  Lock,
  Package,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  WifiOff,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { Input, Textarea } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import { TablePagination } from '@/src/components/ui/table-pagination';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/src/components/ui/tabs';
import { BUNDLED_CISA_KEV_CATALOG } from '@/src/data/cisa-kev-snapshot';
import { getStorageStats } from '@/src/lib/indexeddb';
import {
  AirGapBlockedError,
  clearNetworkAuditLog,
  guardedFetch,
  subscribeNetworkAudit,
} from '@/src/lib/network-guard';
import { MAX_BATCH_UPLOAD_FILES, MAX_LOCAL_FILE_BYTES } from '@/src/lib/sanitize';
import { getActiveEngineInfo } from '@/src/lib/wasm-bridge';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  IngestedDocument,
  NetworkAuditEntry,
  NetworkMode,
  ParsedPackage,
  ServiceNowVitRecord,
  SourceFileType,
} from '@/src/types/vulnlens';
import { cn } from '@/src/lib/utils';

interface UploadAndSettingsViewProps {
  documents: IngestedDocument[];
  packages: ParsedPackage[];
  vitRecords: ServiceNowVitRecord[];
  artifactRecords: ArtifactScanRecord[];
  isScanning: boolean;
  networkMode: NetworkMode;
  customKevCatalog: CisaKevCatalog | null;
  onIngestFiles: (
    files: Array<{ filename: string; content: string; explicitType?: SourceFileType }>
  ) => Promise<void>;
  onRemoveDocument: (docId: string) => void;
  onLoadSampleSandbox: () => Promise<void>;
  onRescanAll: () => Promise<void>;
  onGoToOverview: () => void;
  onChangeNetworkMode: (mode: NetworkMode) => void;
  onUploadKevCatalog: (content: string) => Promise<void>;
  onExportWorkspace: () => void;
  onImportWorkspace: (content: string) => Promise<void>;
  onRequestWipe: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function UploadAndSettingsView({
  documents,
  packages,
  vitRecords,
  artifactRecords,
  isScanning,
  networkMode,
  customKevCatalog,
  onIngestFiles,
  onRemoveDocument,
  onLoadSampleSandbox,
  onRescanAll,
  onGoToOverview,
  onChangeNetworkMode,
  onUploadKevCatalog,
  onExportWorkspace,
  onImportWorkspace,
  onRequestWipe,
}: UploadAndSettingsViewProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const kevInputRef = useRef<HTMLInputElement>(null);
  const importInputRef = useRef<HTMLInputElement>(null);

  const [isDragging, setIsDragging] = useState(false);
  const [pasteFilename, setPasteFilename] = useState('pom.xml');
  const [pasteType, setPasteType] = useState<SourceFileType>('pom.xml');
  const [pasteContent, setPasteContent] = useState('');

  // Privacy & Audit state
  const [auditLog, setAuditLog] = useState<NetworkAuditEntry[]>([]);
  const [storageStats, setStorageStats] = useState({
    osvCachedCount: 0,
    triageNotesCount: 0,
    radarCachedCount: 0,
    estimatedBytes: 0,
  });
  const [egressTestResult, setEgressTestResult] = useState<{
    tone: 'blocked' | 'allowed';
    message: string;
  } | null>(null);
  const [kevStatusMsg, setKevStatusMsg] = useState<string | null>(null);

  useEffect(() => {
    const unsub = subscribeNetworkAudit(setAuditLog);
    void getStorageStats().then(setStorageStats);
    return unsub;
  }, [documents.length, packages.length]);

  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [inventorySearch, setInventorySearch] = useState('');
  const [inventoryEco, setInventoryEco] = useState('ALL');
  const [inventoryPage, setInventoryPage] = useState(1);
  const [inventoryPageSize, setInventoryPageSize] = useState(25);

  const inventoryEcosystems = useMemo(
    () => Array.from(new Set(packages.map((p) => p.ecosystem))).sort(),
    [packages]
  );

  const filteredPackages = useMemo(() => {
    const q = inventorySearch.trim().toLowerCase();
    return packages.filter((p) => {
      if (inventoryEco !== 'ALL' && p.ecosystem !== inventoryEco) return false;
      if (!q) return true;
      return `${p.name} ${p.version} ${p.ecosystem} ${p.sourceFile}`.toLowerCase().includes(q);
    });
  }, [packages, inventoryEco, inventorySearch]);

  useEffect(() => {
    setInventoryPage(1);
  }, [inventorySearch, inventoryEco, packages.length]);

  const inventoryTotalPages = Math.max(1, Math.ceil(filteredPackages.length / inventoryPageSize));
  const safeInventoryPage = Math.min(inventoryPage, inventoryTotalPages);
  const pagedPackages = useMemo(() => {
    const start = (safeInventoryPage - 1) * inventoryPageSize;
    return filteredPackages.slice(start, start + inventoryPageSize);
  }, [filteredPackages, safeInventoryPage, inventoryPageSize]);

  const handleFileList = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    setUploadNotice(null);
    const allFiles = Array.from(list).slice(0, MAX_BATCH_UPLOAD_FILES);
    const oversized = allFiles.filter((f) => f.size > MAX_LOCAL_FILE_BYTES);
    const safeFiles = allFiles.filter((f) => f.size <= MAX_LOCAL_FILE_BYTES);

    const notices: string[] = [];
    if (list.length > MAX_BATCH_UPLOAD_FILES) {
      notices.push(`Limited to ${MAX_BATCH_UPLOAD_FILES} files per batch.`);
    }
    if (oversized.length > 0) {
      notices.push(
        `Skipped ${oversized.length} file(s) over 15 MB (${oversized.map((f) => f.name).join(', ')}).`
      );
    }
    if (notices.length > 0) setUploadNotice(notices.join(' '));
    if (safeFiles.length === 0) return;

    const readFiles = await Promise.all(
      safeFiles.map(async (f) => ({
        filename: f.name,
        content: await f.text(),
      }))
    );
    await onIngestFiles(readFiles);
  };

  const handlePasteSubmit = async () => {
    if (!pasteContent.trim()) return;
    await onIngestFiles([
      {
        filename: pasteFilename.trim() || `${pasteType}`,
        content: pasteContent,
        explicitType: pasteType,
      },
    ]);
    setPasteContent('');
  };

  const handleTestEgressBlock = async () => {
    setEgressTestResult(null);
    try {
      await guardedFetch('https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q', { method: 'GET' });
      setEgressTestResult({
        tone: 'allowed',
        message:
          'Live Mode is active: allowlisted public OSV.dev advisory lookup succeeded and was logged below.',
      });
    } catch (err) {
      if (err instanceof AirGapBlockedError) {
        setEgressTestResult({
          tone: 'blocked',
          message:
            'Verified: Air-Gapped Mode hard-blocked the outbound fetch() request at the browser layer (0 bytes sent).',
        });
      } else {
        setEgressTestResult({
          tone: 'blocked',
          message: `Outbound request blocked or failed cleanly: ${
            err instanceof Error ? err.message : 'Network unavailable'
          }`,
        });
      }
    }
  };

  const activeKev = customKevCatalog || BUNDLED_CISA_KEV_CATALOG;
  const blockedCount = auditLog.filter((a) => a.status === 'BLOCKED_AIRGAP').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Upload, Inventory &amp; Privacy Controls
          </h1>
          <p className="text-xs text-muted-foreground mt-1">
            All files are parsed 100% locally in your browser and saved only to local IndexedDB.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            disabled={isScanning}
            onClick={() => void onLoadSampleSandbox()}
          >
            {isScanning ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Sparkles className="h-3.5 w-3.5" />
            )}
            <span>{isScanning ? 'Loading Sample Repo...' : 'Load Sample Enterprise Repo'}</span>
          </Button>
          {documents.length > 0 && (
            <Button type="button" variant="outline" size="sm" onClick={onGoToOverview}>
              <span>View Findings</span>
            </Button>
          )}
        </div>
      </div>

      <Tabs defaultValue="upload">
        <div className="max-w-full overflow-x-auto">
          <TabsList>
            <TabsTrigger value="upload">Upload &amp; Paste ({documents.length})</TabsTrigger>
            <TabsTrigger value="inventory">Parsed Inventory ({packages.length})</TabsTrigger>
            <TabsTrigger value="privacy">
              Privacy &amp; Air-Gap Audit {blockedCount > 0 ? `(${blockedCount})` : ''}
            </TabsTrigger>
          </TabsList>
        </div>

        {/* ================= TAB 1: UPLOAD & PASTE ================= */}
        <TabsContent value="upload" className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Drag & Drop File Zone */}
            <div className="lg:col-span-6 rounded-lg border border-border bg-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-foreground">Upload Local Files</h2>
                <span className="text-[11px] text-emerald-700 dark:text-emerald-400 font-medium">
                  Never uploaded to any server
                </span>
              </div>

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  void handleFileList(e.dataTransfer.files);
                }}
                onClick={() => fileInputRef.current?.click()}
                className={cn(
                  'rounded-lg border-2 border-dashed p-8 text-center transition-colors cursor-pointer space-y-2.5',
                  isDragging
                    ? 'border-blue-500 bg-blue-50/70 dark:bg-blue-500/10'
                    : 'border-border hover:border-blue-400/70 bg-muted/30'
                )}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    void handleFileList(e.target.files);
                    e.target.value = '';
                  }}
                />
                <FolderUp className="h-7 w-7 mx-auto text-blue-600 dark:text-blue-400" />
                <div className="text-sm font-medium text-foreground">
                  Drop manifests, ServiceNow VIT CSV, or Xray/Prisma JSON here
                </div>
                <p className="text-xs text-muted-foreground">
                  Supports <span className="font-mono">pom.xml</span>,{' '}
                  <span className="font-mono">build.gradle</span>,{' '}
                  <span className="font-mono">package.json</span>,{' '}
                  <span className="font-mono">package-lock.json</span>,{' '}
                  <span className="font-mono">requirements.txt</span>,{' '}
                  <span className="font-mono">Dockerfile</span>, ServiceNow VIT CSV/JSON, and
                  JFrog/Prisma JSON.
                </p>
                {uploadNotice && (
                  <p role="alert" className="text-xs text-amber-700 dark:text-amber-400 font-medium">
                    {uploadNotice}
                  </p>
                )}
              </div>
            </div>

            {/* Raw Text Paste */}
            <div className="lg:col-span-6 rounded-lg border border-border bg-card p-5 space-y-3.5">
              <div className="flex items-center gap-2">
                <ClipboardPaste className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <h2 className="text-sm font-semibold text-foreground">Paste Manifest or CSV</h2>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <Select
                  value={pasteType}
                  onValueChange={(v) => {
                    const next = v as SourceFileType;
                    setPasteType(next);
                    if (next === 'servicenow-vit') setPasteFilename('servicenow-vits.csv');
                    else if (next === 'jfrog-xray') setPasteFilename('xray-scan.json');
                    else if (next === 'prisma-cloud') setPasteFilename('prisma-scan.json');
                    else setPasteFilename(next);
                  }}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="pom.xml">Maven (pom.xml)</SelectItem>
                    <SelectItem value="build.gradle">Gradle (build.gradle)</SelectItem>
                    <SelectItem value="package.json">npm (package.json)</SelectItem>
                    <SelectItem value="package-lock.json">npm Lockfile</SelectItem>
                    <SelectItem value="requirements.txt">Python (requirements.txt)</SelectItem>
                    <SelectItem value="Dockerfile">Dockerfile</SelectItem>
                    <SelectItem value="servicenow-vit">ServiceNow VIT (CSV/JSON)</SelectItem>
                    <SelectItem value="jfrog-xray">JFrog Xray JSON</SelectItem>
                    <SelectItem value="prisma-cloud">Prisma Cloud JSON</SelectItem>
                  </SelectContent>
                </Select>

                <Input
                  value={pasteFilename}
                  onChange={(e) => setPasteFilename(e.target.value)}
                  placeholder="Filename label"
                />
              </div>

              <Textarea
                value={pasteContent}
                onChange={(e) => setPasteContent(e.target.value)}
                rows={5}
                placeholder="Paste raw manifest XML/JSON, Dockerfile, or ServiceNow VIT CSV rows..."
                className="font-mono text-xs"
              />

              <div className="flex justify-end">
                <Button
                  type="button"
                  size="sm"
                  disabled={!pasteContent.trim() || isScanning}
                  onClick={() => void handlePasteSubmit()}
                >
                  <span>Parse &amp; Correlate Locally</span>
                </Button>
              </div>
            </div>
          </div>

          {/* Loaded Source Files Table */}
          <div className="rounded-lg border border-border bg-card overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-border bg-muted/40">
              <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                <FileCode2 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <span>Loaded Workspace Sources ({documents.length})</span>
              </div>
              {documents.length > 0 && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={isScanning}
                  onClick={() => void onRescanAll()}
                >
                  <RefreshCw className={cn('h-3.5 w-3.5', isScanning && 'animate-spin')} />
                  <span>Re-Scan All</span>
                </Button>
              )}
            </div>

            {documents.length === 0 ? (
              <div className="p-6 text-center text-xs text-muted-foreground">
                No source files loaded yet. Drop files above or click &ldquo;Load Sample Enterprise
                Repo&rdquo;.
              </div>
            ) : (
              <div className="divide-y divide-border">
                {documents.map((doc) => (
                  <div
                    key={doc.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-medium text-foreground">{doc.filename}</div>
                      <div className="text-[11px] text-muted-foreground mt-0.5">
                        {doc.summary} · {formatBytes(doc.sizeBytes)}
                      </div>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="text-muted-foreground hover:text-rose-600 dark:hover:text-rose-400"
                      onClick={() => onRemoveDocument(doc.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>Remove</span>
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </TabsContent>

        {/* ================= TAB 2: PARSED INVENTORY ================= */}
        <TabsContent value="inventory" className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
            <div className="rounded-lg border border-border bg-card p-4">
              <div className="text-xs text-muted-foreground">Parsed Packages &amp; Images</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
                {packages.length}
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                {packages.filter((p) => p.scope === 'runtime').length} runtime ·{' '}
                {packages.filter((p) => p.scope === 'dev').length} devDependencies
              </div>
            </div>
            <div className="rounded-lg border border-border bg-card p-4">
              <div className="text-xs text-muted-foreground">ServiceNow VIT Records</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
                {vitRecords.length}
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                Imported from CSV/JSON dumps
              </div>
            </div>
            <div className="rounded-lg border border-border bg-card p-4">
              <div className="text-xs text-muted-foreground">Artifact Scan Records</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
                {artifactRecords.length}
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                JFrog Xray / Prisma Cloud exports
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-border bg-card overflow-hidden">
            <div className="px-4 py-3 border-b border-border bg-muted/40 flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                <Package className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <span>Dependency &amp; Base Image Coordinates ({filteredPackages.length})</span>
              </div>
              {packages.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative w-52">
                    <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <Input
                      value={inventorySearch}
                      onChange={(e) => setInventorySearch(e.target.value)}
                      placeholder="Filter package or source..."
                      aria-label="Filter parsed inventory"
                      className="h-7 pl-8 text-xs bg-card"
                    />
                  </div>
                  <div className="w-32">
                    <Select value={inventoryEco} onValueChange={setInventoryEco}>
                      <SelectTrigger className="h-7 text-xs bg-card" aria-label="Filter inventory ecosystem">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="ALL">All Ecosystems</SelectItem>
                        {inventoryEcosystems.map((eco) => (
                          <SelectItem key={eco} value={eco}>
                            {eco}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border bg-muted/30 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                    <th className="py-2.5 px-4 whitespace-nowrap">Ecosystem</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Package / Image</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Resolved Version</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Scope</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Source File</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {filteredPackages.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-muted-foreground">
                        {packages.length === 0
                          ? 'No packages parsed yet.'
                          : 'No packages match the current filter.'}
                      </td>
                    </tr>
                  ) : (
                    pagedPackages.map((pkg) => (
                      <tr key={pkg.id} className="hover:bg-muted/30">
                        <td className="py-2.5 px-4 font-mono text-foreground whitespace-nowrap">
                          {pkg.ecosystem}
                        </td>
                        <td className="py-2.5 px-4 font-mono font-medium text-foreground break-all">
                          {pkg.name}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-blue-700 dark:text-blue-400 whitespace-nowrap">
                          {pkg.version}
                          {pkg.resolvedFromProperty && (
                            <span className="ml-1.5 text-[11px] text-muted-foreground">
                              ({pkg.resolvedFromProperty})
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={cn(
                              'text-[11px] font-medium',
                              pkg.scope === 'runtime'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-muted-foreground'
                            )}
                          >
                            {pkg.scope}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                          {pkg.sourceFile}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <TablePagination
              totalItems={filteredPackages.length}
              page={safeInventoryPage}
              pageSize={inventoryPageSize}
              itemLabel="packages"
              onPageChange={setInventoryPage}
              onPageSizeChange={(nextSize) => {
                setInventoryPageSize(nextSize);
                setInventoryPage(1);
              }}
            />
          </div>
        </TabsContent>

        {/* ================= TAB 3: PRIVACY & AIR-GAP AUDIT ================= */}
        <TabsContent value="privacy" className="space-y-5">
          {/* Parser Runtime & GitHub Actions CI/CD Banner */}
          {(() => {
            const engine = getActiveEngineInfo();
            return (
              <div className="rounded-lg border border-border bg-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <span className="font-semibold text-foreground">Parser Runtime: </span>
                  <span className="font-mono text-blue-700 dark:text-blue-400">
                    {engine.version}
                  </span>
                  <span className="text-muted-foreground ml-2">{engine.detail}</span>
                </div>
                <span className="font-mono text-[11px] text-muted-foreground">
                  CI/CD: .github/workflows/ci-deploy-pages.yml · vulnlens-repo-scan.yml
                </span>
              </div>
            );
          })()}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Air-Gap Enforcement Card */}
            <div className="rounded-lg border border-border bg-card p-5 space-y-4">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Lock className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                  <h2 className="text-sm font-semibold text-foreground">
                    Network Mode &amp; Air-Gap Guard
                  </h2>
                </div>
                <span
                  className={cn(
                    'text-xs font-semibold',
                    networkMode === 'AIR_GAPPED'
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-blue-700 dark:text-blue-400'
                  )}
                >
                  {networkMode === 'AIR_GAPPED'
                    ? 'Strict Air-Gapped'
                    : 'Live GHSA / NVD / OSV / KEV / EPSS'}
                </span>
              </div>

              <p className="text-xs text-muted-foreground leading-relaxed">
                In Live mode, only public package coordinates (ecosystem, name, version) are sent to
                allowlisted CSP endpoints. In Air-Gapped mode, every outbound fetch() call is
                hard-blocked at the browser layer.
              </p>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={networkMode === 'LIVE_OSV' ? 'default' : 'outline'}
                  onClick={() => onChangeNetworkMode('LIVE_OSV')}
                >
                  <Radio className="h-3.5 w-3.5" />
                  <span>Live Intel Mode</span>
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={networkMode === 'AIR_GAPPED' ? 'default' : 'outline'}
                  onClick={() => onChangeNetworkMode('AIR_GAPPED')}
                >
                  <WifiOff className="h-3.5 w-3.5" />
                  <span>Strict Air-Gap Mode</span>
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => void handleTestEgressBlock()}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>Test Egress Block</span>
                </Button>
              </div>

              {egressTestResult && (
                <div
                  className={cn(
                    'rounded-md border px-3.5 py-2.5 text-xs',
                    egressTestResult.tone === 'blocked'
                      ? 'border-emerald-200 dark:border-emerald-500/35 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
                      : 'border-blue-200 dark:border-blue-500/35 bg-blue-50 dark:bg-blue-950/30 text-blue-800 dark:text-blue-200'
                  )}
                >
                  {egressTestResult.message}
                </div>
              )}
            </div>

            {/* IndexedDB Storage & Offline CISA KEV Card */}
            <div className="rounded-lg border border-border bg-card p-5 space-y-4">
              <div className="flex items-center gap-2">
                <Database className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <h2 className="text-sm font-semibold text-foreground">
                  Local IndexedDB &amp; Offline CISA KEV
                </h2>
              </div>

              <div className="grid grid-cols-3 gap-3 text-xs">
                <div className="rounded-md border border-border bg-muted/30 p-3">
                  <div className="text-[11px] text-muted-foreground">OSV Cache</div>
                  <div className="mt-0.5 font-mono font-semibold text-foreground tabular-nums">
                    {storageStats.osvCachedCount}
                  </div>
                </div>
                <div className="rounded-md border border-border bg-muted/30 p-3">
                  <div className="text-[11px] text-muted-foreground">Radar Cache</div>
                  <div className="mt-0.5 font-mono font-semibold text-foreground tabular-nums">
                    {storageStats.radarCachedCount}
                  </div>
                </div>
                <div className="rounded-md border border-border bg-muted/30 p-3">
                  <div className="text-[11px] text-muted-foreground">Triage Notes</div>
                  <div className="mt-0.5 font-mono font-semibold text-foreground tabular-nums">
                    {storageStats.triageNotesCount}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button type="button" variant="outline" size="sm" onClick={onExportWorkspace}>
                  <Download className="h-3.5 w-3.5" />
                  <span>Export Workspace (.json)</span>
                </Button>

                <input
                  ref={importInputRef}
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    if (file.size > MAX_LOCAL_FILE_BYTES) {
                      setKevStatusMsg('Blocked workspace import: file exceeds 15 MB limit.');
                      e.target.value = '';
                      return;
                    }
                    await onImportWorkspace(await file.text());
                    e.target.value = '';
                  }}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => importInputRef.current?.click()}
                >
                  <Upload className="h-3.5 w-3.5" />
                  <span>Import Workspace</span>
                </Button>

                <Button type="button" variant="destructive" size="sm" onClick={onRequestWipe}>
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Wipe Local Data</span>
                </Button>
              </div>

              <div className="pt-3 border-t border-border flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <span className="text-muted-foreground">CISA KEV Catalog: </span>
                  <span className="font-mono font-medium text-foreground">
                    v{activeKev.catalogVersion} ({activeKev.vulnerabilities.length} CVEs)
                  </span>
                </div>
                <input
                  ref={kevInputRef}
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    if (file.size > MAX_LOCAL_FILE_BYTES) {
                      setKevStatusMsg('Blocked KEV catalog: file exceeds 15 MB limit.');
                      e.target.value = '';
                      return;
                    }
                    try {
                      await onUploadKevCatalog(await file.text());
                      setKevStatusMsg('Loaded custom offline CISA KEV JSON catalog.');
                    } catch (err) {
                      setKevStatusMsg(
                        err instanceof Error ? err.message : 'Invalid CISA KEV JSON file.'
                      );
                    }
                    e.target.value = '';
                  }}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => kevInputRef.current?.click()}
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  <span>Upload Offline KEV JSON</span>
                </Button>
              </div>
              {kevStatusMsg && (
                <div className="flex items-center gap-1.5 text-xs text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{kevStatusMsg}</span>
                </div>
              )}
            </div>
          </div>

          {/* Fetch-Layer Network & Cache Audit Log */}
          <div className="rounded-lg border border-border bg-card overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-border bg-muted/40">
              <span className="text-xs font-semibold text-foreground">
                Fetch-Layer Network &amp; Cache Audit Log ({auditLog.length})
              </span>
              {auditLog.length > 0 && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 text-xs"
                  onClick={clearNetworkAuditLog}
                >
                  Clear Log
                </Button>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border bg-muted/30 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                    <th className="py-2 px-4">Time</th>
                    <th className="py-2 px-4">Decision</th>
                    <th className="py-2 px-4">Endpoint</th>
                    <th className="py-2 px-4">Payload Audit</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {auditLog.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-8 text-center text-muted-foreground">
                        No outbound network calls recorded yet.
                      </td>
                    </tr>
                  ) : (
                    auditLog.slice(0, 40).map((entry) => (
                      <tr key={entry.id}>
                        <td className="py-2 px-4 font-mono text-[11px] tabular-nums text-muted-foreground whitespace-nowrap">
                          {new Date(entry.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="py-2 px-4 whitespace-nowrap font-mono text-[11px] font-semibold">
                          <span
                            className={
                              entry.status === 'BLOCKED_AIRGAP'
                                ? 'text-amber-700 dark:text-amber-400'
                                : entry.status === 'CACHE_HIT'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-blue-700 dark:text-blue-400'
                            }
                          >
                            {entry.status}
                          </span>
                        </td>
                        <td className="py-2 px-4 font-mono text-[11px] text-foreground break-all">
                          {entry.method} {entry.url}
                        </td>
                        <td className="py-2 px-4 text-muted-foreground">
                          {entry.payloadSummary}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
