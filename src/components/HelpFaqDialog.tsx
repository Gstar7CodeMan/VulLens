import React, { useState } from 'react';
import {
  BookOpen,
  CheckCircle2,
  FlaskConical,
  HelpCircle,
  Play,
  Radio,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  WifiOff,
  XCircle,
} from 'lucide-react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/src/components/ui/dialog';
import { Button } from '@/src/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/src/components/ui/tabs';
import {
  runLiveAndOfflineSelfTest,
  type SelfTestSuiteResult,
} from '@/src/lib/self-test';
import type { NetworkMode } from '@/src/types/vulnlens';
import { cn } from '@/src/lib/utils';

interface HelpFaqDialogProps {
  open: boolean;
  initialTab?: 'guide' | 'selftest' | 'faq';
  networkMode: NetworkMode;
  cvssThreshold: number;
  onOpenChange: (open: boolean) => void;
  onLoadSampleSandbox: () => void;
}

const FAQ_ITEMS: Array<{ q: string; a: string }> = [
  {
    q: 'How do I know if Live Mode is actually working and fetching real data?',
    a: 'Check the Live Status Bar directly below the top header—it displays the live connection state for OSV.dev, NIST NVD 2.0, and CISA KEV plus the exact last-synced timestamp. You can also click "Run Full Live + Offline Test" in the Self-Test tab here to send a harmless dummy Maven coordinate (log4j-core 2.14.1) to api.osv.dev and verify an HTTP 200 response with measured latency in milliseconds.',
  },
  {
    q: 'Where do I configure the auto-refresh frequency?',
    a: 'The Refresh Frequency selector (Manual, Every 5 mins, Every 15 mins, Every 30 mins) is pinned directly in the Live Status Bar right under the top header, alongside the live countdown timer and a manual Refresh Now button. Switching to Strict Air-Gap Mode automatically pauses all timers.',
  },
  {
    q: 'Does VulnLens ever upload my source code, filenames, or ServiceNow CSVs?',
    a: 'No—never. All XML, JSON, Gradle, Dockerfile, and CSV parsing runs 100% inside your browser memory and persists only to local browser IndexedDB. In Live Mode, only public package coordinates (ecosystem, package name, version) are sent to api.osv.dev. In Air-Gapped Mode, zero outbound requests are permitted.',
  },
  {
    q: 'Can I get alerts or an email when a repo has CVSS >= 8.0 or 9.0?',
    a: 'Yes, without needing a backend email server or SMTP credentials. Set your CVSS alert threshold (8.0+ or 9.0+) in Overview & Alerts. Whenever a scan finishes, VulnLens highlights a High-Severity Summary Card where you can download a Markdown Summary Report, copy a formatted Slack/Teams alert, open a pre-filled local email draft (mailto:), or enable optional Browser Desktop Notifications.',
  },
  {
    q: 'Is there anything better than TypeScript for a zero-backend browser workbench?',
    a: 'For a 100% client-side web app hosted on GitHub Pages, TypeScript is currently the fastest and lightest choice because browsers run it natively with zero runtime download. Rust compiled to WebAssembly (WASM) is a great upgrade if you later parse massive 100MB+ SBOMs or binary JARs in-browser, while Python/Go are best kept as an optional companion CLI in CI/CD pipelines that outputs the same .json workspace file for VulnLens to open locally.',
  },
  {
    q: 'How do I share my findings with a teammate without a backend?',
    a: 'Go to Upload & Settings -> Privacy & Air-Gap Audit and click "Export Workspace (.json)", or download the Markdown Action Plan / Safe CSV from Overview & Alerts. Your teammate can import that .json snapshot directly into their local browser.',
  },
];

export function HelpFaqDialog({
  open,
  initialTab = 'guide',
  networkMode,
  cvssThreshold,
  onOpenChange,
  onLoadSampleSandbox,
}: HelpFaqDialogProps) {
  const [activeTab, setActiveTab] = useState<'guide' | 'selftest' | 'faq'>(initialTab);
  const [isRunningTest, setIsRunningTest] = useState(false);
  const [testResult, setTestResult] = useState<SelfTestSuiteResult | null>(null);

  React.useEffect(() => {
    if (open) {
      setActiveTab(initialTab);
    }
  }, [open, initialTab]);

  const handleRunTest = async (includeLiveProbe: boolean) => {
    setIsRunningTest(true);
    try {
      const res = await runLiveAndOfflineSelfTest({
        includeLiveProbe,
        cvssThreshold,
      });
      setTestResult(res);
    } finally {
      setIsRunningTest(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <HelpCircle className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <span>VulnLens Guide, FAQ &amp; Live/Offline Verification</span>
          </DialogTitle>
          <DialogDescription>
            Quick-start instructions, architecture answers, and a built-in dummy diagnostic to
            verify both Live API connectivity and Strict Air-Gap blocking.
          </DialogDescription>
        </DialogHeader>

        <Tabs
          value={activeTab}
          onValueChange={(v) => setActiveTab(v as 'guide' | 'selftest' | 'faq')}
          className="mt-2"
        >
          <TabsList className="w-full justify-start">
            <TabsTrigger value="guide" className="gap-1.5">
              <BookOpen className="h-3.5 w-3.5" />
              <span>How to Use</span>
            </TabsTrigger>
            <TabsTrigger value="selftest" className="gap-1.5">
              <FlaskConical className="h-3.5 w-3.5" />
              <span>Live &amp; Offline Self-Test</span>
            </TabsTrigger>
            <TabsTrigger value="faq" className="gap-1.5">
              <HelpCircle className="h-3.5 w-3.5" />
              <span>FAQ</span>
            </TabsTrigger>
          </TabsList>

          {/* TAB 1: HOW TO USE */}
          <TabsContent value="guide" className="space-y-4 pt-2">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="rounded-lg border border-border bg-muted/30 p-3.5 space-y-1">
                <div className="text-xs font-semibold text-foreground">
                  1. Pick Your Role Persona
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  Switch between <strong>Developer</strong>, <strong>Architect</strong>,{' '}
                  <strong>Product Owner</strong>, <strong>Manager</strong>, and{' '}
                  <strong>Security Eng</strong> in the top bar to tailor KPIs, pivots, and table
                  columns to your role.
                </p>
              </div>

              <div className="rounded-lg border border-border bg-muted/30 p-3.5 space-y-1">
                <div className="text-xs font-semibold text-foreground">
                  2. Load Sample or Upload Files
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  Drop local <span className="font-mono">pom.xml</span>,{' '}
                  <span className="font-mono">package.json</span>,{' '}
                  <span className="font-mono">requirements.txt</span>,{' '}
                  <span className="font-mono">Dockerfile</span>, ServiceNow VIT CSV, or JFrog Xray
                  JSON in <strong>Upload &amp; Settings</strong>.
                </p>
              </div>

              <div className="rounded-lg border border-border bg-muted/30 p-3.5 space-y-1">
                <div className="text-xs font-semibold text-foreground">
                  3. Control Live vs. Air-Gap &amp; Frequency
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  Use the top-bar <strong>Live / Air-Gap</strong> switch and the status bar below it
                  to pick refresh frequency (5m / 15m / 30m / Manual) or hard-block all network
                  egress.
                </p>
              </div>

              <div className="rounded-lg border border-border bg-muted/30 p-3.5 space-y-1">
                <div className="text-xs font-semibold text-foreground">
                  4. Export Reports, Check Versions &amp; Patch Code
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  Click any finding for copy-ready patches &amp; OWASP diffs, check latest safe
                  versions in <strong>Library Version Advisor</strong>, or export{' '}
                  <strong>Executive PDF / JSON / SARIF / CycloneDX</strong> and{' '}
                  <strong>CVSS ≥ {cvssThreshold.toFixed(1)}</strong> summaries.
                </p>
              </div>
            </div>

            <div className="rounded-lg border border-emerald-200 dark:border-emerald-500/35 bg-emerald-50 dark:bg-emerald-950/30 p-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 text-xs">
                <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-emerald-800 dark:text-emerald-200">
                    Want to evaluate everything safely in 1 click?
                  </div>
                  <div className="text-emerald-700/90 dark:text-emerald-300/90 mt-0.5">
                    Load our realistic bundled Enterprise Repo + ServiceNow VIT + JFrog Xray sample.
                  </div>
                </div>
              </div>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  onLoadSampleSandbox();
                  onOpenChange(false);
                }}
              >
                <Sparkles className="h-3.5 w-3.5" />
                <span>Load Sample Repo</span>
              </Button>
            </div>
          </TabsContent>

          {/* TAB 2: LIVE & OFFLINE SELF-TEST */}
          <TabsContent value="selftest" className="space-y-4 pt-2">
            <div className="rounded-lg border border-border bg-muted/30 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-foreground">
                    Dummy End-to-End Verification Suite
                  </div>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Tests local parsing, Air-Gap fetch blocking, live{' '}
                    <span className="font-mono">api.osv.dev</span> lookup (using benign dummy{' '}
                    <span className="font-mono">log4j-core 2.14.1</span>), and CVSS threshold
                    alerting without touching your workspace data.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  disabled={isRunningTest}
                  onClick={() => void handleRunTest(true)}
                >
                  {isRunningTest ? (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  <span>Run Full Live + Offline Test</span>
                </Button>

                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={isRunningTest}
                  onClick={() => void handleRunTest(false)}
                >
                  <WifiOff className="h-3.5 w-3.5" />
                  <span>Run Offline-Only Test</span>
                </Button>

                <span className="text-[11px] text-muted-foreground ml-auto">
                  Current Mode:{' '}
                  <strong className="text-foreground">
                    {networkMode === 'LIVE_OSV' ? 'Live Intel' : 'Strict Air-Gap'}
                  </strong>
                </span>
              </div>
            </div>

            {testResult && (
              <div className="rounded-lg border border-border bg-card divide-y divide-border overflow-hidden">
                <div className="px-4 py-2.5 bg-muted/40 flex items-center justify-between text-xs">
                  <span className="font-semibold text-foreground">Diagnostic Results</span>
                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                    {new Date(testResult.ranAt).toLocaleTimeString()}
                  </span>
                </div>
                {testResult.checks.map((chk) => (
                  <div key={chk.id} className="px-4 py-3 flex items-start gap-3 text-xs">
                    {chk.status === 'pass' ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    ) : chk.status === 'fail' ? (
                      <XCircle className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
                    ) : (
                      <Radio className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                    )}
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-foreground">{chk.name}</span>
                        <div className="flex items-center gap-2 shrink-0">
                          {chk.latencyMs !== undefined && (
                            <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                              {chk.latencyMs}ms
                            </span>
                          )}
                          <span
                            className={cn(
                              'font-mono text-[11px] font-semibold uppercase',
                              chk.status === 'pass'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : chk.status === 'fail'
                                ? 'text-rose-700 dark:text-rose-400'
                                : 'text-amber-700 dark:text-amber-400'
                            )}
                          >
                            {chk.status}
                          </span>
                        </div>
                      </div>
                      <p className="text-muted-foreground mt-1 leading-relaxed">{chk.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </TabsContent>

          {/* TAB 3: FAQ */}
          <TabsContent value="faq" className="space-y-3 pt-2">
            {FAQ_ITEMS.map((item, idx) => (
              <div
                key={idx}
                className="rounded-lg border border-border bg-muted/25 p-3.5 space-y-1.5"
              >
                <h3 className="text-xs font-semibold text-foreground">{item.q}</h3>
                <p className="text-xs text-muted-foreground leading-relaxed">{item.a}</p>
              </div>
            ))}
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
