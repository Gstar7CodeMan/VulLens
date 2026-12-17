import React from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { sanitizeErrorMessage } from '@/src/lib/sanitize';

interface ErrorBoundaryProps {
  readonly children: React.ReactNode;
}

interface ErrorBoundaryState {
  readonly hasError: boolean;
  readonly message: string;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  public static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: sanitizeErrorMessage(error?.message),
    };
  }

  private readonly handleReset = (): void => {
    this.setState({ hasError: false, message: '' });
  };

  public override render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="min-h-screen bg-background text-foreground flex items-center justify-center p-6"
        >
          <div className="max-w-md w-full rounded-lg border border-border bg-card p-6 space-y-4">
            <div className="flex items-center gap-2.5 text-rose-700 dark:text-rose-400">
              <ShieldAlert className="h-5 w-5 shrink-0" />
              <h1 className="text-base font-semibold text-foreground">
                Workbench View Interrupted
              </h1>
            </div>
            <p className="text-xs text-muted-foreground leading-relaxed">
              A local rendering error occurred while displaying this view. Your saved data in
              browser IndexedDB remains untouched.
            </p>
            {this.state.message && (
              <div className="rounded-md bg-muted px-3 py-2 font-mono text-[11px] text-foreground break-words">
                {this.state.message}
              </div>
            )}
            <div className="flex items-center gap-2 pt-1">
              <Button type="button" size="sm" onClick={this.handleReset}>
                <RefreshCw className="h-3.5 w-3.5" />
                <span>Recover View</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => window.location.reload()}
              >
                Reload Workspace
              </Button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
