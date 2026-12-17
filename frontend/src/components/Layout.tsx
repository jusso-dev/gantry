import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileSearch,
  FolderKanban,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Radio,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sliders,
  Sun,
  Upload,
  User as UserIcon,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useWebSocket } from '../hooks/useWebSocket';
import type { GlobalWsEvent } from '../api/types';
import { ClassificationBanner } from './ClassificationBadge';

interface NavSection {
  label: string;
  items: Array<{
    to: string;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    end?: boolean;
    adminOnly?: boolean;
  }>;
}

const NAV_SECTIONS: NavSection[] = [
  {
    label: 'Analyze',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
      { to: '/submit', label: 'Submit', icon: Upload },
      { to: '/submissions', label: 'Submissions', icon: FolderKanban },
      { to: '/alerts', label: 'Alerts', icon: Bell },
      { to: '/search', label: 'Search', icon: Search },
    ],
  },
  {
    label: 'Detection',
    items: [
      { to: '/manage/services', label: 'Services', icon: Cpu },
      { to: '/manage/signatures', label: 'Signatures', icon: FileSearch },
      { to: '/manage/heuristics', label: 'Heuristics', icon: ShieldAlert },
      { to: '/manage/workflows', label: 'Workflows', icon: GitBranch },
    ],
  },
  {
    label: 'Lists',
    items: [
      { to: '/manage/badlist', label: 'Badlist', icon: ShieldBan },
      { to: '/manage/safelist', label: 'Safelist', icon: ShieldCheck },
    ],
  },
  {
    label: 'System',
    items: [
      { to: '/status', label: 'System Status', icon: Activity },
      { to: '/admin/users', label: 'Users & Admin', icon: Users, adminOnly: true },
      { to: '/account', label: 'Account & API Keys', icon: KeyRound },
    ],
  },
];

export function Layout() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [quickQuery, setQuickQuery] = useState('');
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);

  const onGlobalEvent = useCallback((evt: GlobalWsEvent) => {
    window.dispatchEvent(new CustomEvent('gantry:ws-event', { detail: evt }));
  }, []);

  const { status: wsStatus } = useWebSocket<GlobalWsEvent>('/api/v4/ws/events', onGlobalEvent);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const handleQuickSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickQuery.trim();
    navigate(trimmed ? `/search?q=${encodeURIComponent(trimmed)}` : '/search');
  };

  const wsMeta =
    wsStatus === 'open'
      ? { label: 'Live', dot: 'bg-emerald-500 animate-pulse', text: 'text-emerald-600 dark:text-emerald-400' }
      : wsStatus === 'connecting' || wsStatus === 'reconnecting'
        ? { label: 'Syncing', dot: 'bg-amber-500 animate-pulse', text: 'text-amber-600 dark:text-amber-400' }
        : { label: 'Offline', dot: 'bg-slate-400', text: 'text-slate-500 dark:text-slate-400' };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Dynamic TLP Classification Banner */}
      <ClassificationBanner classification={user?.classification || 'TLP:CLEAR'} />

      {/* Top Bar */}
      <header className="sticky top-0 z-30 h-14 border-b border-slate-200 dark:border-slate-800/90 bg-white/90 dark:bg-slate-950/90 backdrop-blur-md px-3 lg:px-4 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setMobileOpen((o) => !o)}
            className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
            aria-label="Toggle navigation"
          >
            <Menu className="w-5 h-5" />
          </button>

          <Link to="/" className="flex items-center gap-2.5 group">
            <div className="w-8 h-8 rounded-lg bg-slate-900 dark:bg-sky-500/15 border border-slate-700 dark:border-sky-500/40 flex items-center justify-center shadow-xs">
              <svg viewBox="0 0 24 24" className="w-4.5 h-4.5 text-sky-400" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path d="M3 6h18M6 6v13M18 6v13M9.5 6v5h5V6M12 11v7" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <div className="flex flex-col leading-none">
              <span className="font-mono font-bold tracking-[0.18em] text-sm text-slate-900 dark:text-white">
                GANTRY
              </span>
              <span className="text-[10px] font-mono tracking-wider text-slate-500 dark:text-slate-400 hidden sm:block">
                THREAT ANALYSIS
              </span>
            </div>
          </Link>
        </div>

        {/* Global Quick Search */}
        <form onSubmit={handleQuickSearch} className="flex-1 max-w-xl hidden sm:block">
          <div className="relative">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={quickQuery}
              onChange={(e) => setQuickQuery(e.target.value)}
              placeholder="Search hashes, submissions, alerts, YARA… (Enter)"
              className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900/90 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/60 focus:border-sky-500 transition-all"
            />
          </div>
        </form>

        {/* Right Controls */}
        <div className="flex items-center gap-2">
          <Link
            to="/status"
            title={`WebSocket stream: ${wsStatus}`}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900 text-[11px] font-mono"
          >
            <Radio className={`w-3 h-3 ${wsMeta.text}`} />
            <span className={`w-1.5 h-1.5 rounded-full ${wsMeta.dot}`} />
            <span className={`hidden md:inline ${wsMeta.text}`}>{wsMeta.label}</span>
          </Link>

          <button
            type="button"
            onClick={toggleTheme}
            title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>

          {/* User Menu */}
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setMenuOpen((o) => !o)}
              className="inline-flex items-center gap-2 pl-2 pr-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/60 dark:bg-slate-900 hover:bg-slate-200/70 dark:hover:bg-slate-800 transition-colors text-xs"
            >
              <span className="w-6 h-6 rounded-md bg-sky-600 text-white font-mono font-bold text-xs flex items-center justify-center uppercase">
                {(user?.username || 'A').slice(0, 2)}
              </span>
              <span className="hidden md:inline font-medium text-slate-800 dark:text-slate-200 max-w-[110px] truncate">
                {user?.name || user?.username}
              </span>
            </button>

            {menuOpen && (
              <div className="absolute right-0 mt-2 w-56 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl py-1.5 z-40">
                <div className="px-3.5 py-2 border-b border-slate-200 dark:border-slate-800">
                  <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {user?.name || user?.username}
                  </p>
                  <p className="text-[11px] font-mono text-slate-500 truncate">
                    @{user?.username} {user?.no_auth ? '• local lab' : ''}
                  </p>
                </div>
                <Link
                  to="/account"
                  onClick={() => setMenuOpen(false)}
                  className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <UserIcon className="w-3.5 h-3.5" />
                  Account & API Keys
                </Link>
                {user?.is_admin && (
                  <Link
                    to="/admin/users"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Sliders className="w-3.5 h-3.5" />
                    Users & Administration
                  </Link>
                )}
                {!user?.no_auth && (
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      void logout();
                    }}
                    className="w-full flex items-center gap-2.5 px-3.5 py-2 text-xs text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    Sign Out
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </header>

      <div className="flex-1 flex min-h-0">
        {/* Mobile Sidebar Overlay */}
        {mobileOpen && (
          <div
            className="fixed inset-0 z-30 bg-slate-950/60 lg:hidden"
            onClick={() => setMobileOpen(false)}
          />
        )}

        {/* Collapsible Left Sidebar */}
        <aside
          className={`fixed lg:sticky top-14 z-30 h-[calc(100vh-3.5rem)] border-r border-slate-200 dark:border-slate-800/90 bg-white dark:bg-slate-950 flex flex-col transition-all duration-200 ${
            collapsed ? 'w-16' : 'w-60'
          } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
        >
          <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-5">
            {NAV_SECTIONS.map((section) => {
              const visibleItems = section.items.filter(
                (item) => !item.adminOnly || user?.is_admin
              );
              if (visibleItems.length === 0) return null;
              return (
                <div key={section.label} className="space-y-1">
                  {!collapsed && (
                    <div className="px-2.5 pb-1 text-[10px] font-mono font-semibold uppercase tracking-[0.16em] text-slate-400 dark:text-slate-500">
                      {section.label}
                    </div>
                  )}
                  {visibleItems.map((item) => {
                    const Icon = item.icon;
                    return (
                      <NavLink
                        key={item.to}
                        to={item.to}
                        end={item.end}
                        onClick={() => setMobileOpen(false)}
                        title={collapsed ? item.label : undefined}
                        className={({ isActive }) =>
                          `flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium transition-colors ${
                            isActive
                              ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border border-sky-500/25'
                              : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-900 hover:text-slate-900 dark:hover:text-slate-100 border border-transparent'
                          } ${collapsed ? 'justify-center' : ''}`
                        }
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        {!collapsed && <span className="truncate">{item.label}</span>}
                      </NavLink>
                    );
                  })}
                </div>
              );
            })}
          </nav>

          <div className="p-2 border-t border-slate-200 dark:border-slate-800 hidden lg:flex justify-end">
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded-lg text-xs text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-200 dark:hover:bg-slate-900 transition-colors"
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
              {!collapsed && <span>Collapse</span>}
            </button>
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 min-w-0 p-4 lg:p-6 overflow-x-hidden">
          <div className="max-w-[1600px] mx-auto">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
