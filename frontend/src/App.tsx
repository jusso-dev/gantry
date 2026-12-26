import React from 'react';
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom';
import { AlertTriangle, ArrowLeft, Loader2, RefreshCw, ShieldAlert } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { AccountPage } from './pages/AccountPage';
import { AlertsPage } from './pages/AlertsPage';
import { CleanFilePage } from './pages/CleanFilePage';
import { DashboardPage } from './pages/DashboardPage';
import { GatekeeperPage } from './pages/GatekeeperPage';
import { HeuristicsPage } from './pages/HeuristicsPage';
import { DriveWorkProvider } from './context/DriveWorkContext';
import { DrivesPage } from './pages/DrivesPage';
import { HuntPage } from './pages/HuntPage';
import { ListsPage } from './pages/ListsPage';
import { LoginPage } from './pages/LoginPage';
import { NewPasswordPage } from './pages/NewPasswordPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { PublicSharePage } from './pages/PublicSharePage';
import { SearchPage } from './pages/SearchPage';
import { ServicesPage } from './pages/ServicesPage';
import { SignaturesPage } from './pages/SignaturesPage';
import { StatusPage } from './pages/StatusPage';
import { LookBackPage } from './pages/LookBackPage';
import { StoragePage } from './pages/StoragePage';
import { SubmissionDetailPage } from './pages/SubmissionDetailPage';
import { SubmissionsPage } from './pages/SubmissionsPage';
import { SubmitPage } from './pages/SubmitPage';
import { TransfersPage } from './pages/TransfersPage';
import { UsersPage } from './pages/UsersPage';
import { WorkflowsPage } from './pages/WorkflowsPage';

// The Knowledge Centre carries several hundred KB of documentation text, so it loads on demand.
const DocsPage = React.lazy(() => import('./pages/DocsPage').then((m) => ({ default: m.DocsPage })));
const docsElement = (
  <React.Suspense fallback={<div className="min-h-screen bg-[var(--color-paper)]" />}>
    <DocsPage />
  </React.Suspense>
);

function AdminRoute({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  if (!user?.is_admin) {
    return (
      <div className="py-16 flex items-center justify-center">
        <div className="max-w-md w-full g-surface overflow-hidden">
          <div className="g-panel-header">
            <div className="flex items-center gap-2">
              <ShieldAlert
                className="w-4 h-4 text-[var(--verdict-critical)] shrink-0"
                strokeWidth={1.75}
              />
              <span className="text-[13px] font-semibold text-[var(--color-ink)]">
                Access restricted
              </span>
            </div>
            <span className="text-xs font-mono tabular-nums text-[var(--color-muted)]">
              403
            </span>
          </div>
          <div className="p-5 space-y-4">
            <div className="space-y-1.5">
              <h1 className="text-[15px] font-semibold text-[var(--color-ink)]">
                Administrator access required
              </h1>
              <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">
                This page is restricted to administrator accounts.
              </p>
            </div>
            <Link to="/" className="g-btn-primary inline-flex">
              <ArrowLeft className="w-3.5 h-3.5" strokeWidth={1.75} />
              Back to overview
            </Link>
          </div>
        </div>
      </div>
    );
  }
  return <>{children}</>;
}

function AuthGate() {
  const { status, user, errorMessage, isBusy, refresh } = useAuth();

  if (status === 'loading') {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink-2)] gap-3">
        <Loader2 className="w-6 h-6 animate-spin text-[var(--color-accent)]" strokeWidth={1.75} />
        <span className="text-xs font-medium tracking-wider uppercase text-[var(--color-muted)]">
          Connecting to Gantry…
        </span>
      </div>
    );
  }

  if (status === 'error') {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] p-4">
        <div className="max-w-md w-full g-surface p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="w-5 h-5 text-[var(--verdict-suspicious)] shrink-0" strokeWidth={1.75} />
            <h1 className="text-base font-semibold">
              {isBusy ? 'Too many requests' : 'Gantry cannot be reached'}
            </h1>
          </div>
          <p role="status" className="text-xs text-[var(--color-ink-2)] leading-relaxed">
            {isBusy
              ? 'Gantry had more requests from your network address in the last minute than it allows. It works again shortly, and this page tries again by itself.'
              : `${errorMessage}. This page tries again by itself.`}
          </p>
          <button type="button" onClick={() => void refresh()} className="g-btn-primary">
            <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.75} /> Try now
          </button>
        </div>
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return <LoginPage />;
  }

  if (user?.password_change_due) {
    return <NewPasswordPage />;
  }

  return (
    <ErrorBoundary>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="clean" element={<CleanFilePage />} />
          <Route path="gatekeeper" element={<GatekeeperPage />} />
          <Route path="transfers" element={<TransfersPage />} />
          <Route path="storage" element={<StoragePage />} />
          <Route path="look-back" element={<LookBackPage />} />
          <Route path="drives" element={<DrivesPage />} />
          <Route path="hunt" element={<HuntPage />} />
          <Route path="submit" element={<SubmitPage />} />
          <Route path="submissions" element={<SubmissionsPage />} />
          <Route path="submission/:sid" element={<SubmissionDetailPage />} />
          <Route path="submission/:sid/:sha256" element={<SubmissionDetailPage />} />
          <Route path="submission/detail/:sid" element={<SubmissionDetailPage />} />
          <Route path="submission/detail/:sid/:sha256" element={<SubmissionDetailPage />} />
          <Route path="alerts" element={<AlertsPage />} />
          <Route path="search" element={<SearchPage />} />
          <Route path="manage/policies" element={<PoliciesPage />} />
          <Route path="manage/services" element={<ServicesPage />} />
          <Route path="manage/signatures" element={<SignaturesPage />} />
          <Route path="manage/heuristics" element={<HeuristicsPage />} />
          <Route path="manage/workflows" element={<WorkflowsPage />} />
          <Route path="manage/badlist" element={<ListsPage kind="badlist" />} />
          <Route path="manage/safelist" element={<ListsPage kind="safelist" />} />
          <Route path="status" element={<StatusPage />} />
          <Route
            path="admin/users"
            element={
              <AdminRoute>
                <UsersPage />
              </AdminRoute>
            }
          />
          <Route path="account" element={<AccountPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </ErrorBoundary>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <ErrorBoundary>
              <DriveWorkProvider>
                <Routes>
                  <Route path="/docs" element={docsElement} />
                  <Route path="/docs/:slug" element={docsElement} />
                  <Route path="/share/:token" element={<PublicSharePage />} />
                  <Route path="*" element={<AuthGate />} />
                </Routes>
              </DriveWorkProvider>
            </ErrorBoundary>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
