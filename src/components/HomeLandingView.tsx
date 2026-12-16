import React, { useState } from 'react';
import {
  ArrowRight,
  BarChart3,
  Briefcase,
  Check,
  Code2,
  FlaskConical,
  Layers,
  Minus,
  Play,
  Radar,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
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
  readonly onOpenVerification: () => void;
}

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
    summary: 'Release blockers, ServiceNow SLA due dates, and team accountability.',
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
  readonly jfrog: string;
  readonly github: string;
  readonly servicenow: string;
  readonly vulnlens: string;
}> = [
  {
    capability: 'Pre-VIT Early Warning & Build Drift',
    jfrog: 'Artifacts only',
    github: 'Git manifests only',
    servicenow: 'Post-scan tickets',
    vulnlens: 'Correlates Git, Artifact & VIT in one queue',
  },
  {
    capability: 'Live Multi-Source Cloud & OSS Radar',
    jfrog: 'Paid Xray feed',
    github: 'Repo-scoped GHSA',
    servicenow: 'Not included',
    vulnlens: 'Unified GHSA + NIST NVD 2.0 + OSV + CISA KEV',
  },
  {
    capability: 'Safe Library Version Advisor',
    jfrog: 'Catalog view',
    github: 'Auto PR bumps',
    servicenow: 'Not included',
    vulnlens: 'Live clean-version check + supply-chain guardrails',
  },
  {
    capability: 'Hardened Code Diffs & Staging Verification',
    jfrog: 'Version only',
    github: 'Static alerts',
    servicenow: 'Ticket notes',
    vulnlens: '19 secure playbooks across 5 stacks + staging checks',
  },
  {
    capability: 'Zero-Backend Privacy & Strict Air-Gap',
    jfrog: 'Server / SaaS',
    github: 'Cloud hosted',
    servicenow: 'Enterprise SaaS',
    vulnlens: '100% local browser execution with verifiable Air-Gap',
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
  onOpenVerification,
}: HomeLandingViewProps) {
  const [infoTab, setInfoTab] = useState<'compare' | 'workflow'>('compare');

  return (
    <div className="max-w-5xl mx-auto pt-6 sm:pt-10 pb-10 space-y-16">
      {/* 1. Flagship Hero — Apple / Tesla Typographic Clarity */}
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
          One quiet, zero-upload workspace unifying JFrog Xray, GitHub advisories, ServiceNow VIT
          tickets, and live CVE feeds—so every role spots risk earlier, verifies safer upgrades, and
          ships hardened code faster.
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
            <span>Upload local files</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Spec-Sheet Telemetry Strip (Real Live Workspace Metrics Only) */}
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

      {/* 2. Role Profiles — Clean Monochrome Precision Grid */}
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

      {/* 3. Architectural Comparison & Live / Air-Gap Overview */}
      <section className="space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-2xl font-semibold tracking-[-0.025em] text-foreground">
              Why teams pair it with JFrog &amp; GitHub.
            </h2>
            <p className="text-sm text-muted-foreground">
              Compare capabilities or inspect how browser-local live and offline scanning operate.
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
                  <tr className="border-b border-border text-xs font-medium text-muted-foreground">
                    <th className="py-3.5 px-5">Capability</th>
                    <th className="py-3.5 px-5">JFrog Xray</th>
                    <th className="py-3.5 px-5">GitHub</th>
                    <th className="py-3.5 px-5">ServiceNow</th>
                    <th className="py-3.5 px-5 font-semibold text-foreground bg-muted/50">
                      VulnLens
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
                          <span>{row.jfrog}</span>
                        </span>
                      </td>
                      <td className="py-4 px-5 text-muted-foreground">
                        <span className="inline-flex items-center gap-1.5">
                          <Minus className="h-3 w-3 opacity-50 shrink-0" />
                          <span>{row.github}</span>
                        </span>
                      </td>
                      <td className="py-4 px-5 text-muted-foreground">
                        <span className="inline-flex items-center gap-1.5">
                          <Minus className="h-3 w-3 opacity-50 shrink-0" />
                          <span>{row.servicenow}</span>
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
                  01. Drop Local Files
                </div>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Upload <span className="font-mono text-foreground">pom.xml</span>,{' '}
                  <span className="font-mono text-foreground">package.json</span>,{' '}
                  <span className="font-mono text-foreground">requirements.txt</span>,{' '}
                  <span className="font-mono text-foreground">Dockerfile</span>, or ServiceNow VIT
                  exports—parsed strictly inside your browser.
                </p>
              </div>
              <div className="space-y-2">
                <div className="text-sm font-semibold tracking-[-0.01em] text-foreground">
                  02. Correlate &amp; Prioritize
                </div>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Reconciles Git versions, built artifacts, and open VIT tickets to surface early
                  warnings, build drift, CISA KEV exploits, and exact first-found SLA aging.
                </p>
              </div>
              <div className="space-y-2">
                <div className="text-sm font-semibold tracking-[-0.01em] text-foreground">
                  03. Upgrade &amp; Verify Safely
                </div>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Check clean versions in Library Advisor, apply hardened side-by-side code fixes
                  with staging checks, and export Executive PDF, SARIF, or CycloneDX SBOM.
                </p>
              </div>
            </div>

            <div className="pt-6 border-t border-border/80 flex items-start gap-3.5">
              <WifiOff className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
              <div className="text-[13px] text-muted-foreground leading-relaxed">
                <strong className="text-foreground font-semibold">
                  How Offline / Air-Gap Scan Works:
                </strong>{' '}
                In Air-Gap Mode, VulnLens hard-blocks outbound browser network calls at the fetch,
                XHR, and beacon layers and scans locally using (1) the built-in OSV &amp; CISA KEV
                snapshot, (2) any live advisories cached in IndexedDB from earlier Live sessions,
                (3) local Dockerfile base-image EOL &amp; OWASP rules, and (4) any offline CISA KEV
                JSON catalog you upload.
              </div>
            </div>
          </div>
        )}
      </section>

      {/* 4. Quiet Minimal Footer with Route Mirror & Verification Shortcut */}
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
