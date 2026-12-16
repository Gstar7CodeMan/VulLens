import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Loader2,
  Package,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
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
import {
  checkRepoLatestVersions,
  lookupLibraryLatestVersion,
  POPULAR_LIBRARY_CHIPS,
  REGISTRY_ECOSYSTEMS,
  type PackageAdvisorResult,
  type RegistryEcosystem,
  type RepoPackageUpgradeRow,
} from '@/src/lib/package-registry';
import { sanitizeExternalUrl } from '@/src/lib/sanitize';
import { cn } from '@/src/lib/utils';
import type { CorrelatedFinding, NetworkMode, ParsedPackage } from '@/src/types/vulnlens';

export interface AdvisorLookupRequest {
  readonly query: string;
  readonly ecosystem: RegistryEcosystem | 'AUTO';
  readonly seq: number;
}

interface LibraryVersionAdvisorPanelProps {
  readonly networkMode: NetworkMode;
  readonly packages: ParsedPackage[];
  readonly findings: CorrelatedFinding[];
  readonly initialLookup?: AdvisorLookupRequest | null;
  readonly onSearchGlobalCves: (query: string) => void;
}

export const LibraryVersionAdvisorPanel = React.memo(function LibraryVersionAdvisorPanel({
  networkMode,
  packages,
  findings,
  initialLookup,
  onSearchGlobalCves,
}: LibraryVersionAdvisorPanelProps) {
  const [query, setQuery] = useState('');
  const [ecosystem, setEcosystem] = useState<RegistryEcosystem | 'AUTO'>('AUTO');
  const [isLookingUp, setIsLookingUp] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [result, setResult] = useState<PackageAdvisorResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Batch repo latest-version check state
  const [isCheckingRepo, setIsCheckingRepo] = useState(false);
  const [repoUpgradeRows, setRepoUpgradeRows] = useState<RepoPackageUpgradeRow[]>([]);
  const [repoCheckedAt, setRepoCheckedAt] = useState<string | null>(null);

  const vulnerablePackageNames = useMemo(
    () => new Set(findings.map((f) => f.packageName.toLowerCase())),
    [findings]
  );

  const handleCopy = useCallback((key: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1800);
  }, []);

  const runLookup = useCallback(
    async (nextQuery: string, nextEco: RegistryEcosystem | 'AUTO') => {
      const trimmed = nextQuery.trim();
      if (!trimmed) return;
      setQuery(trimmed);
      setEcosystem(nextEco);
      setIsLookingUp(true);
      setLookupError(null);
      try {
        const res = await lookupLibraryLatestVersion({
          query: trimmed,
          ecosystem: nextEco,
          networkMode,
          repoPackages: packages,
        });
        setResult(res);
      } catch (err) {
        setResult(null);
        setLookupError(
          err instanceof Error ? err.message : 'Unable to resolve package version from registry.'
        );
      } finally {
        setIsLookingUp(false);
      }
    },
    [networkMode, packages]
  );

  const lastProcessedSeqRef = useRef<number>(0);

  useEffect(() => {
    if (!initialLookup || initialLookup.seq === lastProcessedSeqRef.current) return;
    lastProcessedSeqRef.current = initialLookup.seq;
    void runLookup(initialLookup.query, initialLookup.ecosystem);
  }, [initialLookup, runLookup]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runLookup(query, ecosystem);
  };

  const handleCheckRepoPackages = useCallback(async () => {
    setIsCheckingRepo(true);
    try {
      const rows = await checkRepoLatestVersions({
        packages,
        vulnerablePackageNames,
        networkMode,
      });
      setRepoUpgradeRows(rows);
      setRepoCheckedAt(new Date().toISOString());
    } finally {
      setIsCheckingRepo(false);
    }
  }, [packages, vulnerablePackageNames, networkMode]);

  const upgradeTone = (type: RepoPackageUpgradeRow['upgradeType'] | undefined) => {
    switch (type) {
      case 'UP_TO_DATE':
        return 'text-emerald-700 dark:text-emerald-400';
      case 'PATCH':
        return 'text-blue-700 dark:text-blue-400';
      case 'MINOR':
        return 'text-amber-700 dark:text-amber-400';
      case 'MAJOR':
        return 'text-rose-700 dark:text-rose-400';
      default:
        return 'text-muted-foreground';
    }
  };

  const upgradeLabel = (type: RepoPackageUpgradeRow['upgradeType'] | undefined) => {
    switch (type) {
      case 'UP_TO_DATE':
        return 'Up to date';
      case 'PATCH':
        return 'Patch available';
      case 'MINOR':
        return 'Minor upgrade';
      case 'MAJOR':
        return 'Major upgrade';
      default:
        return 'Check version';
    }
  };

  return (
    <div className="space-y-4">
      {/* Search & Registry Query Bar */}
      <div className="rounded-lg border border-border bg-card p-4 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-foreground">
              Library &amp; Latest Safe Version Advisor
            </h2>
            <p className="text-xs text-muted-foreground">
              Look up any Maven, npm, PyPI, Go, Cargo, or NuGet library to get its official latest
              stable version, license, CVE safety check, and copy-ready upgrade snippet.
            </p>
          </div>
          <div className="text-[11px] text-muted-foreground whitespace-nowrap shrink-0">
            {networkMode === 'LIVE_OSV' ? (
              <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                Live: deps.dev + OSV.dev
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
                <WifiOff className="h-3 w-3" />
                <span>Air-Gap Offline Catalog</span>
              </span>
            )}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search library (e.g. spring-webmvc, org.springframework.boot:spring-boot-starter-web, express, django)..."
              aria-label="Search library for latest safe version"
              className="w-full h-9 pl-8 pr-3 rounded-md border border-input bg-background text-xs text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            />
          </div>

          <div className="w-36 shrink-0">
            <Select
              value={ecosystem}
              onValueChange={(v) => setEcosystem(v as RegistryEcosystem | 'AUTO')}
            >
              <SelectTrigger className="h-9 text-xs bg-background" aria-label="Package ecosystem">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="AUTO">Auto-Detect</SelectItem>
                {REGISTRY_ECOSYSTEMS.map((eco) => (
                  <SelectItem key={eco} value={eco}>
                    {eco}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <Button
            type="submit"
            size="sm"
            disabled={isLookingUp || !query.trim()}
            className="h-9 px-4 whitespace-nowrap shrink-0"
          >
            {isLookingUp ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Package className="h-3.5 w-3.5" />
            )}
            <span>{isLookingUp ? 'Resolving...' : 'Get Latest Version'}</span>
          </Button>
        </form>

        {/* Popular Developer Libraries Quick Lookup */}
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] pt-0.5">
          <span className="text-muted-foreground mr-1">Popular libraries:</span>
          {POPULAR_LIBRARY_CHIPS.map((chip) => (
            <button
              key={`${chip.ecosystem}-${chip.label}`}
              type="button"
              disabled={isLookingUp}
              onClick={() => void runLookup(chip.query, chip.ecosystem)}
              className="px-2 py-0.5 rounded border border-border bg-muted/40 hover:bg-muted text-foreground font-mono text-[11px] transition-colors cursor-pointer disabled:opacity-50"
            >
              {chip.label}
            </button>
          ))}
        </div>
      </div>

      {/* Error State */}
      {lookupError && (
        <div
          role="alert"
          className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50/70 dark:bg-rose-950/25 px-4 py-3 flex items-start gap-2.5 text-xs text-rose-800 dark:text-rose-300"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{lookupError}</span>
        </div>
      )}

      {/* Detailed Library Result Card */}
      {result && (
        <div className="rounded-lg border border-border bg-card overflow-hidden">
          <div className="p-4 sm:p-5 border-b border-border flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="font-medium text-foreground">{result.ecosystem}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[11px] truncate">{result.purl}</span>
                {result.licenses.length > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>License: {result.licenses.join(', ')}</span>
                  </>
                )}
              </div>

              <div className="flex flex-wrap items-baseline gap-3">
                <h3 className="text-base font-semibold font-mono text-foreground break-all">
                  {result.packageName}
                </h3>
                <span className="font-mono text-sm font-semibold tabular-nums text-blue-700 dark:text-blue-400">
                  Latest: {result.latestVersion}
                </span>
                {result.latestPublishedAt && (
                  <span className="text-xs font-mono tabular-nums text-muted-foreground">
                    Released {result.latestPublishedAt.slice(0, 10)}
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                {result.safetyVerdict === 'SAFE_LATEST' ? (
                  <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>0 known OSV advisories on {result.latestVersion} (Safe Latest)</span>
                  </span>
                ) : result.safetyVerdict === 'HAS_ADVISORIES' ? (
                  <span className="inline-flex items-center gap-1.5 font-medium text-rose-700 dark:text-rose-400">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    <span>
                      {result.latestVulnCount} advisory match{result.latestVulnCount === 1 ? '' : 'es'} on{' '}
                      {result.latestVersion}: {result.latestVulnIds.slice(0, 3).join(', ')}
                    </span>
                  </span>
                ) : (
                  <span className="text-amber-700 dark:text-amber-400">
                    Offline snapshot — switch to Live Mode for real-time registry &amp; OSV CVE verification.
                  </span>
                )}

                {result.historicalVulnCount > 0 && (
                  <>
                    <span aria-hidden="true" className="text-muted-foreground">·</span>
                    <button
                      type="button"
                      onClick={() => onSearchGlobalCves(result.packageName)}
                      className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                    >
                      <span className="font-mono tabular-nums">
                        {result.historicalVulnCount} historical advisories in OSV
                      </span>
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  </>
                )}
              </div>
            </div>

            {/* Repo Comparison Callout */}
            {result.repoCurrentVersion && (
              <div className="rounded-md border border-border bg-muted/40 px-3.5 py-2.5 text-xs shrink-0 space-y-0.5">
                <div className="text-[11px] text-muted-foreground">Installed in Your Repo</div>
                <div className="font-mono font-semibold tabular-nums text-foreground">
                  {result.repoCurrentVersion} -&gt; {result.latestVersion}
                </div>
                <div className={cn('text-[11px] font-medium', upgradeTone(result.upgradeType))}>
                  {upgradeLabel(result.upgradeType)}
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-border">
            {/* Copy-Ready Upgrade Snippets */}
            <div className="lg:col-span-7 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-foreground">
                  Copy-Ready Upgrade Coordinates
                </h4>
                <span className="text-[11px] font-mono tabular-nums text-muted-foreground">
                  {result.totalVersions} published releases indexed
                </span>
              </div>

              <div className="space-y-2.5">
                {result.snippets.map((snip) => {
                  const key = `snip-${snip.label}`;
                  const copied = copiedKey === key;
                  return (
                    <div
                      key={snip.label}
                      className="rounded-md border border-border bg-muted/30 overflow-hidden"
                    >
                      <div className="px-3 py-1.5 border-b border-border/70 flex items-center justify-between">
                        <span className="text-[11px] font-medium text-muted-foreground">
                          {snip.label}
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopy(key, snip.code)}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                        >
                          {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                          <span>{copied ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <pre className="p-3 text-xs font-mono text-foreground overflow-x-auto leading-relaxed">
                        {snip.code}
                      </pre>
                    </div>
                  );
                })}
              </div>

              {(() => {
                const safeLinks = result.links
                  .map((lnk) => {
                    const safeUrl = sanitizeExternalUrl(lnk.url);
                    return safeUrl ? { label: lnk.label, url: safeUrl } : null;
                  })
                  .filter((x): x is { label: string; url: string } => Boolean(x));
                if (safeLinks.length === 0) return null;
                return (
                  <div className="flex flex-wrap items-center gap-3 pt-1 text-xs">
                    {safeLinks.slice(0, 4).map((lnk) => (
                      <a
                        key={lnk.url}
                        href={lnk.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground underline-offset-2 hover:underline"
                      >
                        <span>{lnk.label}</span>
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    ))}
                  </div>
                );
              })()}
            </div>

            {/* Recent Stable Release History */}
            <div className="lg:col-span-5 p-4 space-y-2.5">
              <h4 className="text-xs font-semibold text-foreground">
                Recent Stable Releases
              </h4>
              <div className="divide-y divide-border/70 border border-border rounded-md overflow-hidden">
                {result.recentVersions.map((rel) => (
                  <div
                    key={rel.version}
                    className="px-3 py-2 flex items-center justify-between gap-2 text-xs bg-background"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono font-medium tabular-nums text-foreground truncate">
                        {rel.version}
                      </span>
                      {rel.isDefault && (
                        <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                          · Latest
                        </span>
                      )}
                      {rel.isDeprecated && (
                        <span className="text-[11px] font-medium text-rose-700 dark:text-rose-400 whitespace-nowrap">
                          · Deprecated
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] tabular-nums text-muted-foreground shrink-0">
                      {rel.publishedAt ? rel.publishedAt.slice(0, 10) : '—'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Pre-Upgrade Security & Supply-Chain Guardrails */}
          {(() => {
            const ecoCommandMap: Record<
              RegistryEcosystem,
              { label: string; command: string; rationale: string }
            > = {
              npm: {
                label: 'Safe Install & Script Guard',
                command: 'npm ci --ignore-scripts && npm audit --omit=dev',
                rationale:
                  'Blocks malicious preinstall/postinstall lifecycle scripts and enforces package-lock.json SHA-512 integrity hashes.',
              },
              Maven: {
                label: 'Transitive Tree & Override Check',
                command: 'mvn dependency:tree -Dincludes=' + result.packageName,
                rationale:
                  'Confirms transitive dependencies or parent BOMs do not silently pin an older vulnerable version on the classpath.',
              },
              PyPI: {
                label: 'Hash-Pinned Audit Check',
                command: 'pip install --require-hashes -r requirements.txt && pip-audit',
                rationale:
                  'Prevents dependency confusion and verifies installed wheels match pinned cryptographic digests.',
              },
              Go: {
                label: 'Module Checksum & Vuln Check',
                command: 'go mod verify && govulncheck ./...',
                rationale:
                  'Validates go.sum against the Go checksum database and checks whether vulnerable symbols are actually reachable.',
              },
              'crates.io': {
                label: 'Lockfile & Advisory Check',
                command: 'cargo build --locked && cargo audit',
                rationale:
                  'Enforces Cargo.lock reproducibility and flags RustSec advisories or unexpected build.rs changes.',
              },
              NuGet: {
                label: 'Locked Restore & Audit Check',
                command: 'dotnet restore --locked-mode && dotnet list package --vulnerable',
                rationale:
                  'Verifies NuGet package signatures and locked dependency hashes against known advisories.',
              },
            };
            const ecoGuard = ecoCommandMap[result.ecosystem];
            const guardCopyKey = `guard-${result.ecosystem}-${result.packageName}`;
            const guardCopied = copiedKey === guardCopyKey;

            const guardItems: Array<{
              tone: 'emerald' | 'amber' | 'rose';
              title: string;
              detail: string;
            }> = [
              {
                tone: 'emerald',
                title: 'Verify Package Provenance (Anti-Typosquatting)',
                detail: `Confirm exact coordinate ${result.purl} matches the official upstream publisher before bumping your manifest.`,
              },
              {
                tone: 'emerald',
                title: ecoGuard.label,
                detail: ecoGuard.rationale,
              },
            ];

            if (result.upgradeType === 'MAJOR') {
              guardItems.push({
                tone: 'amber',
                title: 'Major Upgrade — Audit Breaking Security Defaults',
                detail:
                  'Major bumps often change auth filters, deserializers, or TLS/redirect defaults. Re-run staging regression tests (Burp Repeater / unit tests) before release.',
              });
            }
            if (result.safetyVerdict === 'HAS_ADVISORIES') {
              guardItems.push({
                tone: 'rose',
                title: 'Open Advisory on Latest Release',
                detail: `Latest version ${result.latestVersion} still matches ${result.latestVulnIds.slice(0, 3).join(', ')}. Review reachability and compensating controls before deploying.`,
              });
            }

            return (
              <div className="border-t border-border bg-muted/20 p-4 sm:p-5 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <h4 className="text-xs font-semibold text-foreground">
                      Pre-Upgrade Security &amp; Supply-Chain Guardrails
                    </h4>
                  </div>
                  <div className="flex items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1 text-[11px] font-mono max-w-full overflow-x-auto">
                    <span className="text-foreground truncate">{ecoGuard.command}</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(guardCopyKey, ecoGuard.command)}
                      className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline shrink-0 cursor-pointer"
                    >
                      {guardCopied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      <span>{guardCopied ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {guardItems.map((item) => (
                    <div
                      key={item.title}
                      className={cn(
                        'rounded-md border px-3 py-2.5 text-xs space-y-1 bg-card',
                        item.tone === 'rose'
                          ? 'border-rose-200 dark:border-rose-500/35'
                          : item.tone === 'amber'
                          ? 'border-amber-200 dark:border-amber-500/35'
                          : 'border-border'
                      )}
                    >
                      <div
                        className={cn(
                          'font-semibold',
                          item.tone === 'rose'
                            ? 'text-rose-700 dark:text-rose-400'
                            : item.tone === 'amber'
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-foreground'
                        )}
                      >
                        {item.title}
                      </div>
                      <p className="text-[11px] text-muted-foreground leading-relaxed">
                        {item.detail}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            );
          })()}
        </div>
      )}

      {/* Batch Repo Dependencies vs. Latest Available Version Matrix */}
      <div className="rounded-lg border border-border bg-card overflow-hidden">
        <div className="px-4 py-3 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div>
            <h3 className="text-xs font-semibold text-foreground">
              Repository Dependency Freshness &amp; Latest Version Check
            </h3>
            <p className="text-[11px] text-muted-foreground">
              Compare your uploaded repo&apos;s packages against live upstream registries to identify
              latest stable versions in one click.
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isCheckingRepo || packages.length === 0}
            onClick={() => void handleCheckRepoPackages()}
            className="h-8 whitespace-nowrap shrink-0"
          >
            {isCheckingRepo ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            <span>
              {isCheckingRepo
                ? 'Checking Upstream...'
                : repoUpgradeRows.length > 0
                ? 'Re-check Repo Latest'
                : 'Check Latest for My Repo'}
            </span>
          </Button>
        </div>

        {packages.length === 0 ? (
          <div className="p-6 text-center text-xs text-muted-foreground">
            Upload a manifest (<span className="font-mono">pom.xml</span>,{' '}
            <span className="font-mono">package.json</span>,{' '}
            <span className="font-mono">requirements.txt</span>) or load the sample enterprise repo
            to batch-compare your dependencies against latest upstream releases.
          </div>
        ) : repoUpgradeRows.length === 0 ? (
          <div className="p-5 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-muted-foreground">
            <span>
              {packages.length} packages loaded in your workspace. Run the upstream check to fetch
              the latest stable release for your prioritized runtime and vulnerable libraries.
            </span>
            <span className="font-mono text-[11px] tabular-nums shrink-0">
              0 outbound calls until clicked
            </span>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-xs border-collapse">
              <thead>
                <tr className="border-b border-border bg-muted/40 text-left text-[11px] font-medium text-muted-foreground">
                  <th className="px-4 py-2 whitespace-nowrap">Package</th>
                  <th className="px-3 py-2 whitespace-nowrap">Ecosystem</th>
                  <th className="px-3 py-2 whitespace-nowrap">Installed</th>
                  <th className="px-3 py-2 whitespace-nowrap">Latest Stable</th>
                  <th className="px-3 py-2 whitespace-nowrap">Status</th>
                  <th className="px-4 py-2 text-right whitespace-nowrap">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {repoUpgradeRows.map((row) => {
                  const rowKey = `repo-${row.ecosystem}-${row.packageName}`;
                  const copied = copiedKey === rowKey;
                  return (
                    <tr key={rowKey} className="hover:bg-muted/35 transition-colors">
                      <td className="px-4 py-2.5">
                        <div className="font-mono font-medium text-foreground">{row.packageName}</div>
                        <div className="text-[11px] text-muted-foreground">
                          {row.sourceFile}
                          {row.hasActiveFinding && (
                            <span className="text-rose-700 dark:text-rose-400 font-medium">
                              {' '}· Active Vulnerability
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-muted-foreground">{row.ecosystem}</td>
                      <td className="px-3 py-2.5 font-mono tabular-nums text-foreground">
                        {row.currentVersion}
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums font-semibold text-blue-700 dark:text-blue-400">
                        {row.latestVersion || '—'}
                        {row.latestPublishedAt && (
                          <span className="block text-[10px] font-normal text-muted-foreground">
                            {row.latestPublishedAt.slice(0, 10)}
                          </span>
                        )}
                      </td>
                      <td className={cn('px-3 py-2.5 font-medium', upgradeTone(row.upgradeType))}>
                        <span className="inline-flex items-center gap-1">
                          {row.upgradeType === 'UP_TO_DATE' && (
                            <CheckCircle2 className="h-3.5 w-3.5" />
                          )}
                          <span>{upgradeLabel(row.upgradeType)}</span>
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => void runLookup(row.packageName, row.ecosystem)}
                            className="text-[11px] font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                          >
                            Inspect
                          </button>
                          {row.latestVersion && (
                            <button
                              type="button"
                              onClick={() => handleCopy(rowKey, row.snippet)}
                              className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground cursor-pointer"
                              title={`Copy ${row.snippet}`}
                            >
                              {copied ? (
                                <Check className="h-3 w-3 text-emerald-600" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                              <span>{copied ? 'Copied' : 'Copy'}</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {repoCheckedAt && (
              <div className="px-4 py-2 border-t border-border bg-muted/20 text-[11px] text-muted-foreground font-mono tabular-nums flex items-center justify-between">
                <span>Checked {repoUpgradeRows.length} prioritized repo packages</span>
                <span>Updated {new Date(repoCheckedAt).toLocaleTimeString()}</span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
});
