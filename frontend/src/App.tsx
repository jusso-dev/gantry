import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AlertTriangle, Loader2, RefreshCw } from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { Layout } from './components/Layout';
import { AccountPage } from './pages/AccountPage';
import { AlertsPage } from './pages/AlertsPage';
import { DashboardPage } from './pages/DashboardPage';
import { HeuristicsPage } from './pages/HeuristicsPage';
import { ListsPage } from './pages/ListsPage';
import { LoginPage } from './pages/LoginPage';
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
      <div className="min-h-screen flex flex-col items-center justify-center bg-slate-950 text-slate-300 gap-3">
        <Loader2 className="w-7 h-7 animate-spin text-sky-400" />
        <span className="font-mono text-xs tracking-widest uppercase text-slate-400">
          Connecting to Gantry…
        </span>
      </div>
    );
  }

  if (status === 'error') {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-200 p-4">
        <div className="max-w-md w-full rounded-xl border border-red-800/70 bg-slate-900 p-6 text-center space-y-4">
          <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
          <div className="space-y-1">
            <h1 className="text-base font-semibold">Gantry API Unreachable</h1>
            <p className="text-xs text-slate-400">{errorMessage}</p>
          </div>
          <button
            type="button"
            onClick={() => void refresh()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Retry Connection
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
        <Route path="submit" element={<SubmitPage />} />
        <Route path="submissions" element={<SubmissionsPage />} />
        <Route path="submission/:sid" element={<SubmissionDetailPage />} />
        <Route path="submission/:sid/:sha256" element={<SubmissionDetailPage />} />
        <Route path="submission/detail/:sid" element={<SubmissionDetailPage />} />
        <Route path="submission/detail/:sid/:sha256" element={<SubmissionDetailPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="search" element={<SearchPage />} />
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
