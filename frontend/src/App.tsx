import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AlertTriangle, Loader2, RefreshCw } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { Layout } from './components/Layout';
import { AccountPage } from './pages/AccountPage';
import { AlertsPage } from './pages/AlertsPage';
import { CleanFilePage } from './pages/CleanFilePage';
import { DashboardPage } from './pages/DashboardPage';
import { HeuristicsPage } from './pages/HeuristicsPage';
import { ListsPage } from './pages/ListsPage';
import { LoginPage } from './pages/LoginPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { SearchPage } from './pages/SearchPage';
import { ServicesPage } from './pages/ServicesPage';
import { SignaturesPage } from './pages/SignaturesPage';
import { StatusPage } from './pages/StatusPage';
import { SubmissionDetailPage } from './pages/SubmissionDetailPage';
import { SubmissionsPage } from './pages/SubmissionsPage';
import { SubmitPage } from './pages/SubmitPage';
import { UsersPage } from './pages/UsersPage';
import { WorkflowsPage } from './pages/WorkflowsPage';

function AuthGate() {
  const { status, errorMessage, refresh } = useAuth();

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
            <h1 className="text-base font-semibold">Gantry API unreachable</h1>
          </div>
          <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">{errorMessage}</p>
          <button type="button" onClick={() => void refresh()} className="g-btn-primary">
            <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.75} /> Retry connection
          </button>
        </div>
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return <LoginPage />;
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="clean" element={<CleanFilePage />} />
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
        <Route path="admin/users" element={<UsersPage />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <AuthGate />
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
