import React, { useEffect, useMemo, useState } from 'react';
import { Check, Search } from 'lucide-react';
import { Input } from '@/src/components/ui/input';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/src/components/ui/tabs';
import { ManifestUpgradeDiff, SideBySideCodeDiff } from '@/src/components/CodeDiffView';
import { OWASP_CATEGORIES, SECURE_CODING_RULES } from '@/src/rules';
import type { SecureCodingRule } from '@/src/types/vulnlens';
import { cn } from '@/src/lib/utils';

interface OwaspComparatorViewProps {
  initialRuleId?: string | null;
}

export function OwaspComparatorView({ initialRuleId }: OwaspComparatorViewProps) {
  const [activeTab, setActiveTab] = useState<
    'java-spring' | 'typescript-node' | 'python-api' | 'dockerfile' | 'owasp-map'
  >('java-spring');
  const [selectedRuleId, setSelectedRuleId] = useState<string>(SECURE_CODING_RULES[0]?.id || '');
  const [search, setSearch] = useState('');

  useEffect(() => {
    if (!initialRuleId) return;
    const found = SECURE_CODING_RULES.find((r) => r.id === initialRuleId);
    if (found) {
      setSearch('');
      setActiveTab(found.language);
      setSelectedRuleId(found.id);
    }
  }, [initialRuleId]);

  const rulesForTab = useMemo(() => {
    if (activeTab === 'owasp-map') return [];
    const q = search.trim().toLowerCase();
    return SECURE_CODING_RULES.filter((r) => {
      if (r.language !== activeTab) return false;
      if (!q) return true;
      return [
        r.title,
        r.cweId,
        r.owaspId,
        r.framework,
        r.relatedPackages.join(' '),
        r.relatedCves.join(' '),
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [activeTab, search]);

  const activeRule: SecureCodingRule | undefined = useMemo(() => {
    const exact = rulesForTab.find((r) => r.id === selectedRuleId);
    return exact || rulesForTab[0];
  }, [rulesForTab, selectedRuleId]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-foreground">
          Secure Code Fixes &amp; OWASP Top 10:2021
        </h1>
        <p className="text-xs text-muted-foreground mt-1">
          Side-by-side vulnerable vs. remediated patterns loaded from modular JSON rule packs in{' '}
          <span className="font-mono text-foreground">src/rules/</span>.
        </p>
      </div>

      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          const next = v as typeof activeTab;
          setActiveTab(next);
          setSearch('');
          if (next !== 'owasp-map') {
            const first = SECURE_CODING_RULES.find((r) => r.language === next);
            if (first) setSelectedRuleId(first.id);
          }
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="max-w-full overflow-x-auto">
            <TabsList>
              <TabsTrigger value="java-spring">Java / Spring</TabsTrigger>
              <TabsTrigger value="typescript-node">TypeScript / Node</TabsTrigger>
              <TabsTrigger value="python-api">Python API</TabsTrigger>
              <TabsTrigger value="dockerfile">Dockerfile</TabsTrigger>
              <TabsTrigger value="owasp-map">OWASP Top 10 Matrix</TabsTrigger>
            </TabsList>
          </div>

          {activeTab !== 'owasp-map' && (
            <div className="relative w-full sm:w-64">
              <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by CVE, CWE, package..."
                aria-label="Filter secure coding rules"
                className="pl-8"
              />
            </div>
          )}
        </div>

        {/* Code Comparator Tabs */}
        {(['java-spring', 'typescript-node', 'python-api', 'dockerfile'] as const).map((langTab) => (
          <TabsContent key={langTab} value={langTab}>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
              {/* Left Rule Selector List */}
              <div className="lg:col-span-4 rounded-lg border border-border bg-card divide-y divide-border overflow-hidden lg:max-h-[calc(100vh-14rem)] lg:overflow-y-auto">
                {rulesForTab.length === 0 ? (
                  <div className="p-6 text-xs text-muted-foreground text-center space-y-2">
                    <div>No rules match &ldquo;{search}&rdquo;.</div>
                    <button
                      type="button"
                      onClick={() => setSearch('')}
                      className="text-blue-700 dark:text-blue-400 font-medium hover:underline cursor-pointer"
                    >
                      Clear filter
                    </button>
                  </div>
                ) : (
                  rulesForTab.map((rule) => {
                    const isSelected = activeRule?.id === rule.id;
                    return (
                      <button
                        key={rule.id}
                        type="button"
                        onClick={() => setSelectedRuleId(rule.id)}
                        className={cn(
                          'w-full text-left px-4 py-3.5 transition-colors duration-150 cursor-pointer focus-visible:outline-none',
                          isSelected
                            ? 'bg-blue-50 dark:bg-blue-500/10 text-foreground'
                            : 'hover:bg-muted/60 text-foreground/85'
                        )}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="font-mono font-medium text-blue-700 dark:text-blue-400">
                            {rule.owaspId} · {rule.cweId}
                          </span>
                          <span
                            className={cn(
                              'font-semibold',
                              rule.severity === 'CRITICAL'
                                ? 'text-rose-600 dark:text-rose-400'
                                : rule.severity === 'HIGH'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-blue-600 dark:text-blue-400'
                            )}
                          >
                            {rule.severity}
                          </span>
                        </div>
                        <div className="text-xs font-medium text-foreground mt-1 leading-snug">
                          {rule.title}
                        </div>
                        <div className="font-mono text-[11px] text-muted-foreground mt-1 truncate">
                          {rule.relatedCves.join(' · ')}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>

              {/* Right Comparator Stage */}
              <div className="lg:col-span-8 space-y-5">
                {activeRule && (
                  <>
                    <div className="rounded-lg border border-border bg-card p-5 space-y-3">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <span className="font-mono text-blue-700 dark:text-blue-400 font-semibold">
                          {activeRule.owaspId}
                        </span>
                        <span>·</span>
                        <span className="font-mono text-foreground">{activeRule.cweId}</span>
                        <span>·</span>
                        <span>{activeRule.framework}</span>
                        <span>·</span>
                        <span className="font-mono text-foreground/85">
                          {activeRule.relatedCves.join(', ')}
                        </span>
                      </div>
                      <h2 className="text-base font-semibold text-foreground">{activeRule.title}</h2>
                      <p className="text-xs text-muted-foreground leading-relaxed">
                        {activeRule.summary}
                      </p>
                      <div className="text-xs text-muted-foreground pt-1">
                        <span className="text-foreground font-medium">Risk Impact: </span>
                        {activeRule.impact}
                      </div>
                    </div>

                    <SideBySideCodeDiff
                      vulnerableCode={activeRule.vulnerableCode}
                      remediatedCode={activeRule.remediatedCode}
                      language={activeRule.language}
                    />

                    {activeRule.manifestUpgrade && (
                      <ManifestUpgradeDiff
                        filename={activeRule.manifestUpgrade.filename}
                        before={activeRule.manifestUpgrade.before}
                        after={activeRule.manifestUpgrade.after}
                        language={
                          activeRule.manifestUpgrade.filename.endsWith('.xml')
                            ? 'xml'
                            : activeRule.manifestUpgrade.filename.endsWith('.json')
                            ? 'json'
                            : 'dockerfile'
                        }
                      />
                    )}

                    <div className="rounded-lg border border-border bg-card p-4 space-y-2.5">
                      <h3 className="text-xs font-semibold text-foreground">
                        Remediation Verification Checklist
                      </h3>
                      <ul className="space-y-2">
                        {activeRule.remediationChecklist.map((step, i) => (
                          <li
                            key={i}
                            className="flex items-start gap-2.5 text-xs text-muted-foreground"
                          >
                            <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                            <span>{step}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </>
                )}
              </div>
            </div>
          </TabsContent>
        ))}

        {/* OWASP Top 10:2021 Matrix */}
        <TabsContent value="owasp-map">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {OWASP_CATEGORIES.map((cat) => (
              <div
                key={cat.id}
                className="rounded-lg border border-border bg-card p-5 space-y-3"
              >
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-semibold text-foreground">{cat.name}</h3>
                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                    {cat.cwes.length} CWEs
                  </span>
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">{cat.description}</p>
                {cat.asvsChapter && (
                  <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400">
                    {cat.asvsChapter}
                  </div>
                )}
                <div className="font-mono text-[11px] text-blue-700 dark:text-blue-400 leading-relaxed">
                  {cat.cwes.join(' · ')}
                </div>
                <ul className="space-y-1.5 pt-2 border-t border-border">
                  {cat.verificationChecklist.map((item, idx) => (
                    <li
                      key={idx}
                      className="text-xs text-muted-foreground flex items-start gap-2"
                    >
                      <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
