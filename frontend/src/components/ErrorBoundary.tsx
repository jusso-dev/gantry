import React from 'react';
import { AlertTriangle, Home, RefreshCw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error('[Gantry ErrorBoundary]', error, info.componentStack);
  }

  handleReload = (): void => {
    window.location.reload();
  };

  handleReturnDashboard = (): void => {
    this.setState({ hasError: false, error: null });
    window.location.assign('/');
  };

  render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const message =
      this.state.error?.message || 'An unexpected runtime error occurred while rendering this view.';

    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] p-4">
        <div className="max-w-lg w-full g-surface overflow-hidden">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <AlertTriangle
                className="w-4 h-4 text-[var(--verdict-critical)] shrink-0"
                strokeWidth={1.75}
              />
              <span className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Workbench Runtime Error
              </span>
            </div>
            <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[10px] font-semibold uppercase text-[var(--verdict-critical)]">
              Recovered
            </span>
          </div>

          <div className="p-5 space-y-4">
            <div className="space-y-1.5">
              <h1 className="text-base font-bold text-[var(--color-ink)]">
                This console view encountered an error
              </h1>
              <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">
                Gantry isolated the rendering fault to prevent data loss. Reload the page or return
                to the dashboard to continue operating.
              </p>
            </div>

            <div className="g-surface-inset p-3 font-mono text-[11px] text-[var(--color-ink)] break-words max-h-36 overflow-y-auto">
              {message}
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={this.handleReturnDashboard}
                className="g-btn-secondary"
              >
                <Home className="w-3.5 h-3.5" strokeWidth={1.75} />
                Return to Dashboard
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="g-btn-primary"
              >
                <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.75} />
                Reload Page
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }
}
