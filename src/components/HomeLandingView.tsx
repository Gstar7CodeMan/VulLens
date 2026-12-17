import React, { useState } from 'react';
import {
  ArrowRight,
  BarChart3,
  Briefcase,
  Check,
  Code2,
  FlaskConical,
  GitBranch,
  KeyRound,
  Layers,
  Loader2,
  Minus,
  Play,
  Radar,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { Input } from '@/src/components/ui/input';
import type { ActiveScreen } from '@/src/hooks/useVulnLensWorkspace';
import { cn } from '@/src/lib/utils';
import type { NetworkMode, UserRole } from '@/src/types/vulnlens';

interface HomeLandingViewProps {
  readonly userRole: UserRole;
  readonly networkMode: NetworkMode;
  readonly findingsCount: number;
  readonly radarCount: number;
  readonly rulesCount: number;
  readonly isScanning: boolean;
  readonly onNavigateProfile: (role: UserRole, screen: ActiveScreen) => void;
  readonly onLoadSampleAndStart: () => void;
  readonly onScanGitHubRepo: (
    repoInput: string,
    options?: { token?: string }
  ) => Promise<{ ok: boolean; message: string }>;
  readonly onSwitchToLiveMode: () => void;
  readonly onOpenVerification: () => void;
}

const SAMPLE_GITHUB_REPOS = [
  'expressjs/express',
  'spring-projects/spring-petclinic',
  'gin-gonic/gin',
] as const;

const ROLE_CARDS: ReadonlyArray<{
  readonly id: UserRole;
  readonly title: string;
  readonly summary: string;
  readonly destinationLabel: string;
  readonly defaultScreen: ActiveScreen;
  readonly icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'dev',
    title: 'Developer',
    summary: 'Exact version upgrades, hardened code diffs, and safe library checks.',
    destinationLabel: 'Repo Queue',
    defaultScreen: 'repo',
    icon: Code2,
  },
  {
    id: 'seceng',
    title: 'Security Eng',
    summary: 'Hourly GHSA, NIST NVD, OSV, and CISA KEV across Cloud, IaC, and OSS.',
    destinationLabel: 'Threat Radar',
    defaultScreen: 'radar',
    icon: ShieldCheck,
  },
  {
    id: 'architect',
    title: 'Architect',
    summary: 'Container base-image lifecycle, OWASP Top 10 posture, and stack standards.',
    destinationLabel: 'Repo Queue',
    defaultScreen: 'repo',
    icon: Layers,
  },
  {
    id: 'po',
    title: 'Product Owner',
    summary: 'Release blockers, ticket SLA due dates, and team accountability.',
    destinationLabel: 'Repo Queue',
    defaultScreen: 'repo',
    icon: Briefcase,
  },
  {
    id: 'manager',
    title: 'Manager',
    summary: 'Pivot backlog by repo, team, and risk type. Export Executive PDFs.',
    destinationLabel: 'Repo Queue',
    defaultScreen: 'repo',
    icon: BarChart3,
  },
];

const COMPARISON_ROWS: ReadonlyArray<{
  readonly capability: string;
  readonly scanners: string;
  readonly codeHosts: string;
  readonly trackers: string;
  readonly vulnlens: string;
}> = [
  {
    capability: 'Cross-Tool Correlation',
    scanners: 'Siloed per scanner',
    codeHosts: 'Repo lockfiles only',
    trackers: 'Manual ticket triage',
    vulnlens: 'Unifies repos, Terraform, containers, scans & tickets',
  },
  {
    capability: 'Early Warning & Build Drift Detection',
    scanners: 'Built artifacts only',
    codeHosts: 'Source manifests only',
    trackers: 'Post-scan backlog',
    vulnlens: 'Spots drift between source, containers & open tickets',
  },
  {
    capability: 'Live Multi-Source Cloud & OSS Radar',
    scanners: 'Single vendor DB',
    codeHosts: 'Repo-scoped alerts',
    trackers: 'Not included',
    vulnlens: 'Unified GHSA + NIST NVD 2.0 + OSV + CISA KEV',
  },
  {
    capability: 'Safe Library Advisor & Code Playbooks',
    scanners: 'CVE list only',
    codeHosts: 'Version bump PRs',
    trackers: 'Ticket notes only',
    vulnlens: 'Verified clean versions + hardened code diffs & checks',
  },
  {
    capability: 'Zero-Backend Privacy & Strict Air-Gap',
    scanners: 'Cloud / CI agents',
    codeHosts: 'Cloud hosted',
    trackers: 'Enterprise SaaS',
    vulnlens: '100% browser-local execution with verifiable Air-Gap',
  },
];

export const HomeLandingView = React.memo(function HomeLandingView({
  userRole,
  networkMode,
  findingsCount,
  radarCount,
  rulesCount,
  isScanning,
  onNavigateProfile,
  onLoadSampleAndStart,
  onScanGitHubRepo,
  onSwitchToLiveMode,
  onOpenVerification,
}: HomeLandingViewProps) {
  const [infoTab, setInfoTab] = useState<'compare' | 'workflow'>('compare');
  const [repoUrl, setRepoUrl] = useState('');
  const [showPatInput, setShowPatInput] = useState(false);
  const [sessionPat, setSessionPat] = useState('');
  const [repoError, setRepoError] = useState<string | null>(null);

  const handleRepoSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoUrl.trim() || isScanning) return;
    setRepoError(null);
    const res = await onScanGitHubRepo(repoUrl, {
      token: sessionPat.trim() || undefined,
    });
    if (!res.ok) {
      setRepoError(res.message);
    } else {
      setRepoUrl('');
    }
  };

  return (
    <div className="max-w-5xl mx-auto pt-6 sm:pt-10 pb-10 space-y-16">
      <section className="space-y-6">
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground tracking-[-0.005em]">
          <span className="font-semibold text-foreground">VulnLens</span>
          <span aria-hidden="true">·</span>
          <span>Browser-Local Security Workbench</span>
          <span aria-hidden="true">·</span>
          <span>{networkMode === 'LIVE_OSV' ? 'Live Intelligence Active' : 'Air-Gap Enforced'}</span>
        </div>

        <h1 className="text-[clamp(2.25rem,4.8vw,3.75rem)] font-semibold tracking-[-0.035em] leading-[1.06] text-foreground text-balance max-w-4xl">
          Security clarity, before a ticket opens.
        </h1>

        <p className="text-base sm:text-[17px] text-muted-foreground leading-relaxed tracking-[-0.01em] max-w-2xl">
          One quiet, browser-local workspace unifying source manifests, lockfiles, SBOMs, container
          configs, and scanner exports—so engineering teams catch risk earlier, verify safer
          upgrades, and ship hardened code faster.
        </p>

        <div className="flex flex-wrap items-center gap-3 pt-2">
          {findingsCount > 0 ? (
            <Button
              type="button"
              variant="monochrome"
              size="lg"
              className="rounded-full"
              onClick={() => onNavigateProfile(userRole, 'repo')}
            >
              <span>Open Repo Queue ({findingsCount})</span>
              <ArrowRight className="h-4 w-4" />
            </Button>
          ) : (
            <Button
              type="button"
              variant="monochrome"
              size="lg"
              className="rounded-full"
              disabled={isScanning}
              onClick={onLoadSampleAndStart}
            >
              <Play className="h-4 w-4" />
              <span>{isScanning ? 'Loading Sample Repo...' : 'Load Sample Enterprise Repo'}</span>
            </Button>
          )}

          <Button
            type="button"
            variant="outline"
            size="lg"
            className="rounded-full"
            onClick={() => onNavigateProfile('seceng', 'radar')}
          >
            <Radar className="h-4 w-4 text-primary" />
            <span>Open Threat Radar</span>
          </Button>

          <button
            type="button"
            onClick={() => onNavigateProfile(userRole, 'settings')}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-primary hover:underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            <span>Upload Manifests, Scans or Tickets</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <form
          onSubmit={(e) => void handleRepoSubmit(e)}
          className="rounded-2xl border border-border bg-card p-4 sm:p-5 space-y-3 max-w-3xl"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-foreground">
              <GitBranch className="h-3.5 w-3.5 text-primary" />
              <span>Instant GitHub Repo Scan (Public &amp; Private)</span>
            </span>
            <span className="text-muted-foreground">
              {networkMode === 'LIVE_OSV'
                ? 'Fetches manifests read-only in browser · Saves locally for offline triage'
                : 'Air-Gap Mode active · Switch to Live Mode or upload local SBOM/manifests'}
            </span>
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <Input
              value={repoUrl}
              onChange={(e) => {
                setRepoUrl(e.target.value);
                if (repoError) setRepoError(null);
              }}
              placeholder="Paste github.com/owner/repo or owner/repo (e.g. expressjs/express)"
              aria-label="GitHub repository URL"
              className="font-mono text-xs h-10 flex-1"
            />
            {networkMode === 'AIR_GAPPED' ? (
              <Button
                type="button"
                variant="outline"
                className="h-10 px-4 whitespace-nowrap shrink-0"
                onClick={onSwitchToLiveMode}
              >
                <span>Switch to Live Mode</span>
              </Button>
            ) : (
              <Button
                type="submit"
                disabled={!repoUrl.trim() || isScanning}
                className="h-10 px-5 whitespace-nowrap shrink-0"
              >
                {isScanning ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <ArrowRight className="h-3.5 w-3.5" />
                )}
                <span>{isScanning ? 'Scanning Repo...' : 'Scan Repository'}</span>
              </Button>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span>Try:</span>
              {SAMPLE_GITHUB_REPOS.map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => {
                    setRepoUrl(sample);
                    setRepoError(null);
                  }}
                  className="font-mono text-foreground/80 hover:text-primary hover:underline underline-offset-4 cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setShowPatInput((prev) => !prev)}
              className="inline-flex items-center gap-1 font-medium text-foreground/80 hover:text-primary cursor-pointer"
            >
              <KeyRound className="h-3 w-3" />
              <span>
                {sessionPat
                  ? 'Private Repo PAT Active'
                  : showPatInput
                  ? 'Hide Private Repo PAT'
                  : 'Private Repo? Use Session PAT'}
              </span>
            </button>
          </div>

          {showPatInput && (
            <div className="rounded-lg border border-border bg-muted/40 p-3 space-y-2">
              <div className="flex flex-col sm:flex-row gap-2">
                <Input
                  type="password"
                  value={sessionPat}
                  onChange={(e) => setSessionPat(e.target.value)}
                  placeholder="Optional GitHub PAT (Fine-grained Contents: Read-only)"
                  aria-label="Optional GitHub Personal Access Token"
                  autoComplete="off"
                  spellCheck={false}
                  className="font-mono text-xs h-9 flex-1 bg-background"
                />
                {sessionPat && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setSessionPat('')}
                    className="h-9 shrink-0"
                  >
                    Clear Token
                  </Button>
                )}
              </div>
              <p className="text-[11px] text-muted-foreground">
                Held strictly in browser memory for this tab — never persisted to IndexedDB/localStorage, never exported, and sent exclusively to <code className="font-mono">api.github.com</code>.
              </p>
            </div>
          )}

          {repoError && (
            <p role="alert" className="text-xs text-amber-700 dark:text-amber-400">
              {repoError}
            </p>
          )}
        </form>

        <div className="pt-6">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 sm:gap-0 border-y border-border/80 py-6">
            <div className="sm:pr-8">
              <div className="font-mono text-2xl sm:text-3xl font-semibold tracking-[-0.03em] tabular-nums text-foreground">
                {radarCount}
              </div>
              <div className="mt-1 text-xs font-medium text-foreground">Live Threat Advisories</div>
              <div className="text-xs text-muted-foreground mt-0.5">
                GHSA, NIST NVD 2.0, OSV &amp; CISA KEV
              </div>
            </div>

            <div className="sm:px-8 sm:border-l sm:border-border/80">
              <div className="font-mono text-2xl sm:text-3xl font-semibold tracking-[-0.03em] tabular-nums text-foreground">
                {rulesCount}
              </div>
              <div className="mt-1 text-xs font-medium text-foreground">Hardened Code Playbooks</div>
              <div className="text-xs text-muted-foreground mt-0.5">
                Before/after diffs &amp; benign staging tests
              </div>
            </div>

            <div className="sm:pl-8 sm:border-l sm:border-border/80">
              <div className="font-mono text-2xl sm:text-3xl font-semibold tracking-[-0.03em] tabular-nums text-foreground">
                0 B
              </div>
              <div className="mt-1 text-xs font-medium text-foreground">Source Code Uploaded</div>
              <div className="text-xs text-muted-foreground mt-0.5">
                100% browser-local parsing &amp; Air-Gap guard
              </div>
            </div>
          </div>
        </div>
      </section>

      <section aria-labelledby="profiles-heading" className="space-y-5">
        <div className="space-y-1">
          <h2
            id="profiles-heading"
            className="text-2xl font-semibold tracking-[-0.025em] text-foreground"
          >
            Designed for every role.
          </h2>
          <p className="text-sm text-muted-foreground">
            Select your profile to jump directly into the screen built for your decisions.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
          {ROLE_CARDS.map((role) => {
            const Icon = role.icon;
            const active = userRole === role.id;
            return (
              <button
                key={role.id}
                type="button"
                onClick={() => onNavigateProfile(role.id, role.defaultScreen)}
                className={cn(
                  'group text-left rounded-2xl border p-5 flex flex-col justify-between gap-5 transition-all duration-200 hover:-translate-y-0.5 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  active
                    ? 'border-foreground/40 bg-card shadow-sm'
                    : 'border-border bg-card hover:border-foreground/25'
                )}
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <Icon
                      className={cn(
                        'h-4 w-4 shrink-0 transition-colors',
                        active
                          ? 'text-primary'
                          : 'text-muted-foreground group-hover:text-foreground'
                      )}
                    />
                    {active && (
                      <span className="text-[11px] font-medium text-primary">Selected</span>
                    )}
                  </div>
                  <div className="space-y-1.5">
                    <div className="text-[15px] font-semibold tracking-[-0.015em] text-foreground">
                      {role.title}
                    </div>
                    <p className="text-xs text-muted-foreground leading-relaxed">{role.summary}</p>
                  </div>
                </div>

                <div className="inline-flex items-center gap-1 text-xs font-medium text-primary">
                  <span>{role.destinationLabel}</span>
                  <ArrowRight className="h-3.5 w-3.5 group-hover:translate-x-0.5 transition-transform" />
                </div>
              </button>
            );
          })}
        </div>
      </section>

      <section className="space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-foreground">
              Built for any stack, scanner, or workflow.
            </h2>
            <p className="text-sm text-muted-foreground">
              Compare how VulnLens complements existing scanners and trackers, or see how live and
              offline scans work.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Learn about VulnLens"
            className="inline-flex items-center self-start sm:self-auto rounded-full border border-border bg-muted/70 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={infoTab === 'compare'}
              onClick={() => setInfoTab('compare')}
              className={cn(
                'rounded-full px-4 py-1.5 text-xs font-medium transition-all duration-150 cursor-pointer whitespace-nowrap',
                infoTab === 'compare'
                  ? 'bg-card text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground'
              )}
            >
              Comparison
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={infoTab === 'workflow'}
              onClick={() => setInfoTab('workflow')}
              className={cn(
                'rounded-full px-4 py-1.5 text-xs font-medium transition-all duration-150 cursor-pointer whitespace-nowrap',
                infoTab === 'workflow'
                  ? 'bg-card text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground'
              )}
            >
              Live &amp; Offline Scan
            </button>
          </div>
        </div>

        {infoTab === 'compare' ? (
          <div className="rounded-2xl border border-border bg-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px] text-left border-collapse">
                <thead>
                  <tr className="border-b border-border text-xs font-medium text-muted-foreground align-top">
                    <th className="py-3.5 px-5">Capability</th>
                    <th className="py-3.5 px-5">
                      <div className="text-foreground font-semibold">CI &amp; Artifact Scanners</div>
                      <div className="text-[11px] font-normal text-muted-foreground mt-0.5">
                        Trivy · Snyk · JFrog Xray · Grype · Prisma
                      </div>
                    </th>
                    <th className="py-3.5 px-5">
                      <div className="text-foreground font-semibold">Code &amp; IaC Stack</div>
                      <div className="text-[11px] font-normal text-muted-foreground mt-0.5">
                        GitHub · GitLab · Docker · K8s · Terraform
                      </div>
                    </th>
                    <th className="py-3.5 px-5">
                      <div className="text-foreground font-semibold">Issue &amp; GRC Trackers</div>
                      <div className="text-[11px] font-normal text-muted-foreground mt-0.5">
                        Jira · ServiceNow · Qualys · Wiz · Tenable
                      </div>
                    </th>
                    <th className="py-3.5 px-5 bg-muted/50">
                      <div className="text-foreground font-semibold">VulnLens</div>
                      <div className="text-[11px] font-normal text-muted-foreground mt-0.5">
                        Browser-Local Workbench
                      </div>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/80 text-[13px]">
                  {COMPARISON_ROWS.map((row) => (
                    <tr key={row.capability}>
                      <td className="py-4 px-5 font-medium text-foreground">{row.capability}</td>
                      <td className="py-4 px-5 text-muted-foreground">
                        <span className="inline-flex items-center gap-1.5">
                          <Minus className="h-3 w-3 opacity-50 shrink-0" />
                          <span>{row.scanners}</span>
                        </span>
                      </td>
                      <td className="py-4 px-5 text-muted-foreground">
                        <span className="inline-flex items-center gap-1.5">
                          <Minus className="h-3 w-3 opacity-50 shrink-0" />
                          <span>{row.codeHosts}</span>
                        </span>
                      </td>
                      <td className="py-4 px-5 text-muted-foreground">
                        <span className="inline-flex items-center gap-1.5">
                          <Minus className="h-3 w-3 opacity-50 shrink-0" />
                          <span>{row.trackers}</span>
                        </span>
                      </td>
                      <td className="py-4 px-5 font-medium text-foreground bg-muted/35">
                        <span className="inline-flex items-center gap-2">
                          <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                          <span>{row.vulnlens}</span>
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="rounded-2xl border border-border bg-card p-6 sm:p-8 space-y-8">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
              <div className="space-y-2">
                <div className="text-sm font-semibold tracking-[-0.01em] text-foreground">
                  01. Connect Any Repo, IaC, Scanner or Ticket Export
                </div>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Scan any public GitHub repo in seconds, or drop outputs from{' '}
                  <span className="text-foreground font-medium">Trivy, Snyk, JFrog Xray, Grype, Prisma, OWASP DC, SARIF</span>,{' '}
                  <span className="text-foreground font-medium">CycloneDX / SPDX SBOMs</span>,{' '}
                  <span className="text-foreground font-medium">Jira / ServiceNow / Qualys CSVs</span>,{' '}
                  <span className="text-foreground font-medium">Terraform (.tf / .hcl)</span>,{' '}
                  <span className="text-foreground font-medium">Docker / K8s YAML</span>, and app
                  manifests (<span className="font-mono text-foreground">pom.xml</span>,{' '}
                  <span className="font-mono text-foreground">.csproj</span>,{' '}
                  <span className="font-mono text-foreground">package.json</span>,{' '}
                  <span className="font-mono text-foreground">go.mod</span>,{' '}
                  <span className="font-mono text-foreground">Cargo.lock</span>).
                </p>
              </div>
              <div className="space-y-2">
                <div className="text-sm font-semibold tracking-[-0.01em] text-foreground">
                  02. Correlate &amp; Prioritize
                </div>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Reconciles source manifests, Terraform providers, container YAML, SBOMs, scanner
                  reports, and issue tracker exports to surface early warnings, build drift, CISA
                  KEV exploits, and SLA aging in one prioritized queue.
                </p>
              </div>
              <div className="space-y-2">
                <div className="text-sm font-semibold tracking-[-0.01em] text-foreground">
                  03. Upgrade &amp; Verify Safely
                </div>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Check clean versions in Library Advisor, apply hardened side-by-side code fixes
                  with staging checks, and export Executive PDF, SARIF, CSV, or CycloneDX SBOM.
                </p>
              </div>
            </div>

            <div className="pt-6 border-t border-border/80 flex items-start gap-3.5">
              <WifiOff className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
              <div className="text-[13px] text-muted-foreground leading-relaxed">
                <strong className="text-foreground font-semibold">
                  How Offline / Air-Gap Scan Works:
                </strong>{' '}
                In Air-Gap Mode, VulnLens hard-blocks all outbound network calls (including GitHub
                repo fetches) while keeping 100% of local manifest, Terraform HCL, container YAML,
                SBOM, CSV, and scanner report parsing active offline against (1) embedded findings
                inside Trivy, Grype, Snyk, npm audit, JFrog Xray, OWASP DC, CycloneDX VEX, and SARIF
                files, (2) the built-in OSV &amp; CISA KEV snapshot, (3) prior Live Mode scans
                cached in IndexedDB, and (4) any offline CISA KEV JSON you upload.
              </div>
            </div>
          </div>
        )}
      </section>

      <footer className="pt-8 border-t border-border/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <span className="font-semibold text-foreground tracking-[-0.01em]">VulnLens</span>
          <button
            type="button"
            onClick={() => onNavigateProfile(userRole, 'repo')}
            className="hover:text-foreground transition-colors cursor-pointer"
          >
            Repo Queue
          </button>
          <button
            type="button"
            onClick={() => onNavigateProfile('seceng', 'radar')}
            className="hover:text-foreground transition-colors cursor-pointer"
          >
            Threat Radar
          </button>
          <button
            type="button"
            onClick={() => onNavigateProfile(userRole, 'advisor')}
            className="hover:text-foreground transition-colors cursor-pointer"
          >
            Library Advisor
          </button>
          <button
            type="button"
            onClick={() => onNavigateProfile(userRole, 'fixes')}
            className="hover:text-foreground transition-colors cursor-pointer"
          >
            Code Fixes
          </button>
          <button
            type="button"
            onClick={() => onNavigateProfile(userRole, 'settings')}
            className="hover:text-foreground transition-colors cursor-pointer"
          >
            Upload
          </button>
        </div>

        <button
          type="button"
          onClick={onOpenVerification}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-foreground hover:text-primary transition-colors cursor-pointer self-start sm:self-auto"
        >
          <FlaskConical className="h-3.5 w-3.5 text-primary" />
          <span>Run System Verification</span>
        </button>
      </footer>
    </div>
  );
});
