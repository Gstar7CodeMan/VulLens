import React, { useMemo } from 'react';
import {
  Bell,
  BellOff,
  FileDown,
  FileText,
  Loader2,
  Mail,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import { CopyButton } from '@/src/components/CodeDiffView';
import {
  buildMailtoSummaryUrl,
  buildThresholdSummaryText,
  exportExecutiveSummaryReport,
} from '@/src/lib/exporters';
import { cn } from '@/src/lib/utils';
import type { CorrelatedFinding, TriageNote } from '@/src/types/vulnlens';

interface AlertSummaryBarProps {
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly alertCvssThreshold: number;
  readonly browserNotificationsEnabled: boolean;
  readonly isExportingPdf?: boolean;
  readonly onExportExecutivePdf?: () => void;
  readonly onChangeAlertCvssThreshold: (threshold: number) => void;
  readonly onToggleBrowserNotifications: () => void;
}

export const AlertSummaryBar = React.memo(function AlertSummaryBar({
  findings,
  triageNotes,
  alertCvssThreshold,
  browserNotificationsEnabled,
  isExportingPdf = false,
  onExportExecutivePdf,
  onChangeAlertCvssThreshold,
  onToggleBrowserNotifications,
}: AlertSummaryBarProps) {
  const highSeverityCount = useMemo(
    () =>
      findings.filter((f) => f.cvssScore >= alertCvssThreshold || Boolean(f.kevEntry)).length,
    [findings, alertCvssThreshold]
  );

  const summaryText = useMemo(
    () => buildThresholdSummaryText(findings, alertCvssThreshold),
    [findings, alertCvssThreshold]
  );

  const mailtoHref = useMemo(
    () => buildMailtoSummaryUrl(findings, alertCvssThreshold),
    [findings, alertCvssThreshold]
  );

  if (findings.length === 0) return null;

  const hasAlerts = highSeverityCount > 0;

  return (
    <div
      role="status"
      aria-live="polite"
      className={cn(
        'rounded-lg border px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3',
        hasAlerts
          ? 'border-rose-200 dark:border-rose-500/35 bg-rose-50/70 dark:bg-rose-950/25'
          : 'border-emerald-200 dark:border-emerald-500/35 bg-emerald-50/70 dark:bg-emerald-950/25'
      )}
    >
      <div className="flex items-start sm:items-center gap-2.5 min-w-0">
        {hasAlerts ? (
          <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5 sm:mt-0" />
        ) : (
          <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5 sm:mt-0" />
        )}
        <div className="text-xs">
          <span className="font-semibold text-foreground tabular-nums">
            {hasAlerts
              ? `${highSeverityCount} finding${highSeverityCount === 1 ? '' : 's'} at or above CVSS ${alertCvssThreshold.toFixed(1)}`
              : `No findings above CVSS ${alertCvssThreshold.toFixed(1)}`}
          </span>
          <span className="text-muted-foreground ml-1.5 hidden sm:inline">
            · Export executive PDF/JSON report, draft an email, or enable browser notifications
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 shrink-0">
        <div className="w-32">
          <Select
            value={alertCvssThreshold.toFixed(1)}
            onValueChange={(v) => onChangeAlertCvssThreshold(parseFloat(v))}
          >
            <SelectTrigger className="h-7 text-[11px] bg-card" aria-label="Alert CVSS threshold">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="7.0">Alert CVSS ≥ 7.0</SelectItem>
              <SelectItem value="8.0">Alert CVSS ≥ 8.0</SelectItem>
              <SelectItem value="9.0">Alert CVSS ≥ 9.0</SelectItem>
            </SelectContent>
          </Select>
        </div>

        {onExportExecutivePdf && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isExportingPdf}
            className="h-7 px-2.5 text-[11px] bg-card whitespace-nowrap shrink-0"
            onClick={onExportExecutivePdf}
          >
            {isExportingPdf ? (
              <Loader2 className="h-3 w-3 animate-spin text-rose-600 dark:text-rose-400" />
            ) : (
              <FileDown className="h-3 w-3 text-rose-600 dark:text-rose-400" />
            )}
            <span>{isExportingPdf ? 'Building PDF...' : 'Exec PDF'}</span>
          </Button>
        )}

        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7 px-2.5 text-[11px] bg-card whitespace-nowrap shrink-0"
          onClick={() => exportExecutiveSummaryReport(findings, triageNotes, alertCvssThreshold)}
        >
          <FileText className="h-3 w-3 text-blue-600 dark:text-blue-400" />
          <span>Summary (.md)</span>
        </Button>

        <CopyButton text={summaryText} label="Copy Summary" />

        <a
          href={mailtoHref}
          className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border border-border bg-card hover:bg-muted text-[11px] font-medium text-foreground transition-colors whitespace-nowrap shrink-0"
        >
          <Mail className="h-3 w-3 text-blue-600 dark:text-blue-400" />
          <span>Email Draft</span>
        </a>

        <Button
          type="button"
          variant={browserNotificationsEnabled ? 'default' : 'outline'}
          size="sm"
          className="h-7 px-2.5 text-[11px] whitespace-nowrap shrink-0"
          onClick={onToggleBrowserNotifications}
          aria-pressed={browserNotificationsEnabled}
        >
          {browserNotificationsEnabled ? (
            <Bell className="h-3 w-3" />
          ) : (
            <BellOff className="h-3 w-3 text-muted-foreground" />
          )}
          <span>{browserNotificationsEnabled ? 'Alerts On' : 'Alerts Off'}</span>
        </Button>
      </div>
    </div>
  );
});
