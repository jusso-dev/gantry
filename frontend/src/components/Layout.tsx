import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowLeftRight,
  Bell,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Crosshair,
  Database,
  FileCheck2,
  FileSearch,
  FolderKanban,
  GitBranch,
  History,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Search,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sliders,
  SlidersHorizontal,
  Sun,
  Upload,
  Usb,
  User as UserIcon,
  Users,
  X,
} from 'lucide-react';
import { useOpenFindings } from '../hooks/useOpenFindings';
import { hasRole, TRANSFER_ROLES } from '../lib/roles';
import { useAuth } from '../context/AuthContext';
import { useDriveWork } from '../context/DriveWorkContext';
import { useTheme } from '../context/ThemeContext';
import { useWebSocket } from '../hooks/useWebSocket';
import type { GlobalWsEvent } from '../api/types';

interface NavSection {
  label: string;
  items: Array<{
    to: string;
    label: string;
    icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
    end?: boolean;
    adminOnly?: boolean;
    /** For approvers, auditors, and administrators. */
    reviewersOnly?: boolean;
  }>;
}

const NAV_SECTIONS: NavSection[] = [
  {
    label: 'Sanitize & transfer',
    items: [
      { to: '/clean', label: 'Clean file', icon: FileCheck2 },
      { to: '/gatekeeper', label: 'Gatekeeper', icon: Shield },
      { to: '/transfers', label: 'Transfers', icon: ArrowLeftRight },
      { to: '/drives', label: 'Drives', icon: Usb },
      { to: '/manage/policies', label: 'Policies', icon: SlidersHorizontal },
    ],
  },
  {
    label: 'Triage',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
      { to: '/submit', label: 'Submit', icon: Upload },
      { to: '/submissions', label: 'Submissions', icon: FolderKanban },
      { to: '/storage', label: 'Storage', icon: Database },
      { to: '/alerts', label: 'Alerts', icon: Bell },
      { to: '/look-back', label: 'Look back', icon: History, reviewersOnly: true },
      { to: '/search', label: 'Search', icon: Search },
    ],
  },
  {
    label: 'Detection',
    items: [
      { to: '/manage/services', label: 'Services', icon: Cpu },
      { to: '/manage/signatures', label: 'Signatures', icon: FileSearch },
      { to: '/hunt', label: 'Hunt', icon: Crosshair },
      { to: '/manage/heuristics', label: 'Heuristics', icon: ShieldAlert },
      { to: '/manage/workflows', label: 'Workflows', icon: GitBranch },
      { to: '/manage/badlist', label: 'Badlist', icon: ShieldBan },
      { to: '/manage/safelist', label: 'Safelist', icon: ShieldCheck },
    ],
  },
  {
    label: 'System',
    items: [
      { to: '/status', label: 'Status', icon: Activity },
      { to: '/admin/users', label: 'Users', icon: Users, adminOnly: true },
      { to: '/account', label: 'Account', icon: KeyRound },
      { to: '/docs', label: 'Documentation', icon: BookOpen },
    ],
  },
];

export function Layout() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const { work } = useDriveWork();

  const isReviewer =
    Boolean(user?.is_admin) || TRANSFER_ROLES.some(({ role }) => hasRole(user?.roles, role));
  const openFindings = useOpenFindings(isReviewer);

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [quickQuery, setQuickQuery] = useState('');
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMenuOpen(false);
        setMobileOpen(false);
        return;
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const target = e.target as HTMLElement | null;
        const tag = target?.tagName?.toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) {
          return;
        }
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleQuickSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickQuery.trim();
    navigate(trimmed ? `/search?q=${encodeURIComponent(trimmed)}` : '/search');
  };

  const wsMeta =
    wsStatus === 'open'
      ? { label: 'Live', dot: 'bg-[var(--verdict-safe)]', text: 'text-[var(--color-ink-2)]' }
      : wsStatus === 'connecting' || wsStatus === 'reconnecting'
        ? {
            label: 'Syncing',
            dot: 'bg-[var(--verdict-suspicious)]',
            text: 'text-[var(--verdict-suspicious)]',
          }
        : { label: 'Offline', dot: 'bg-[var(--color-muted)]', text: 'text-[var(--color-muted)]' };

  return (
    <div className="min-h-screen flex bg-[var(--color-paper)] text-[var(--color-ink)] overflow-x-clip">
      {/* Mobile Drawer Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-[var(--z-drawer)] lg:hidden"
          style={{ backgroundColor: 'rgba(15, 14, 13, 0.45)' }}
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Unified Neutral Left Rail (full height, same tonal plane as workspace) */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-[var(--z-drawer)] lg:z-[var(--z-base)] h-screen border-r border-[var(--color-rail-rule)] bg-[var(--color-rail-bg)] text-[var(--color-rail-ink)] flex flex-col shrink-0 transition-[transform,width] duration-[var(--dur-short)] ${
          collapsed ? 'w-[56px]' : 'w-[224px]'
        } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
      >
        {/* Brand Row */}
        <div
          className={`h-12 border-b border-[var(--color-rail-rule)] flex items-center shrink-0 ${
            collapsed ? 'justify-center px-2' : 'justify-between px-3.5'
          }`}
        >
          <Link
            to="/"
            onClick={() => setMobileOpen(false)}
            className="flex items-center gap-2.5 min-w-0 whitespace-nowrap"
          >
            <img
              src="/logo.png"
              alt="Gantry"
              className="w-6 h-6 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)] shrink-0"
            />
            {!collapsed && (
              <span
                className="font-semibold text-[14px] tracking-[-0.015em] text-[var(--color-ink)] leading-none"
                style={{ fontFamily: 'var(--font-display)' }}
              >
                Gantry
              </span>
            )}
          </Link>

          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="lg:hidden p-1 rounded-[var(--radius-sm)] text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:bg-[var(--color-rail-surface)] cursor-pointer"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" strokeWidth={1.75} />
          </button>
        </div>

        {/* Navigation Groups */}
        <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-5">
          {NAV_SECTIONS.map((section) => {
            const visibleItems = section.items.filter(
              (item) => user?.is_admin || (!item.adminOnly && (isReviewer || !item.reviewersOnly))
            );
            if (visibleItems.length === 0) return null;
            return (
              <div key={section.label} className="space-y-0.5">
                {!collapsed && (
                  <div className="px-2.5 pb-1 text-[11px] font-medium text-[var(--color-muted)]">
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
                        `relative flex items-center gap-2.5 rounded-[var(--radius-sm)] px-2.5 py-[6px] text-[13px] whitespace-nowrap transition-[background-color,color] duration-[var(--dur-short)] ${
                          isActive
                            ? 'bg-[var(--color-rail-surface)] text-[var(--color-ink)] font-medium'
                            : 'text-[var(--color-rail-muted)] hover:bg-[var(--color-paper-3)] hover:text-[var(--color-ink)] font-normal'
                        } ${collapsed ? 'justify-center px-0' : ''}`
                      }
                    >
                      <Icon className="w-[15px] h-[15px] shrink-0" strokeWidth={1.6} />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                      {item.to === '/look-back' && openFindings > 0 && (
                        <span
                          className={`min-w-[18px] px-1 rounded-full bg-[var(--verdict-critical-bg)] text-center text-[11px] font-medium leading-[18px] tabular-nums text-[var(--verdict-critical)] ${
                            collapsed ? 'absolute right-0.5 top-0' : 'ml-auto'
                          }`}
                        >
                          {openFindings > 99 ? '99+' : openFindings}
                          <span className="sr-only"> to deal with</span>
                        </span>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            );
          })}
        </nav>

        {/* Bottom Rail Utility Row */}
        <div className="p-2 border-t border-[var(--color-rail-rule)] shrink-0 space-y-1">
          {!collapsed && (
            <Link
              to="/status"
              title={`Event stream: ${wsStatus}`}
              className="flex items-center justify-between px-2.5 py-1.5 rounded-[var(--radius-sm)] text-xs hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)]"
            >
              <span className="inline-flex items-center gap-2">
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${wsMeta.dot}`} />
                <span className={wsMeta.text}>{wsMeta.label}</span>
              </span>
              <span className="text-[11px] text-[var(--color-muted)]">Stream</span>
            </Link>
          )}
          <div className={`hidden lg:flex items-center ${collapsed ? 'justify-center' : 'justify-between'} gap-1`}>
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className="flex-1 flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-[var(--radius-sm)] text-xs text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer whitespace-nowrap"
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? (
                <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.6} />
              ) : (
                <>
                  <ChevronLeft className="w-3.5 h-3.5" strokeWidth={1.6} />
                  <span>Collapse</span>
                </>
              )}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Quiet Workspace Top Bar */}
        <header className="sticky top-0 z-[var(--z-header)] h-12 border-b border-[var(--color-rule)] bg-[var(--color-paper)]/95 backdrop-blur-sm px-4 lg:px-7 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 flex-1 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen((o) => !o)}
              className="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors cursor-pointer shrink-0"
              aria-label="Toggle navigation"
            >
              <Menu className="w-4 h-4" strokeWidth={1.75} />
            </button>

            <form onSubmit={handleQuickSearch} className="flex-1 max-w-md">
              <div className="relative">
                <Search
                  className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                  strokeWidth={1.75}
                />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={quickQuery}
                  onChange={(e) => setQuickQuery(e.target.value)}
                  aria-label="Search"
                  placeholder="Search hashes, submissions, alerts, YARA…"
                  className="g-input h-8 pl-8 pr-3 sm:pr-8 text-xs bg-[var(--color-paper-2)]"
                />
                <kbd className="hidden sm:inline-block pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 px-1.5 py-0.5 text-[10px] font-mono leading-none rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]">
                  /
                </kbd>
              </div>
            </form>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <Link
              to="/docs"
              className="hidden sm:inline-flex items-center gap-1.5 h-8 px-2.5 rounded-[var(--radius-sm)] text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] whitespace-nowrap"
            >
              <BookOpen className="w-3.5 h-3.5" strokeWidth={1.6} />
              <span>Docs</span>
            </Link>

            <button
              type="button"
              onClick={toggleTheme}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer"
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? (
                <Sun className="w-4 h-4" strokeWidth={1.6} />
              ) : (
                <Moon className="w-4 h-4" strokeWidth={1.6} />
              )}
            </button>

            {/* Operator Menu */}
            <div className="relative" ref={menuRef}>
              <button
                type="button"
                onClick={() => setMenuOpen((o) => !o)}
                className="inline-flex items-center gap-2 h-8 pl-1.5 pr-2.5 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] text-xs cursor-pointer whitespace-nowrap"
              >
                <span className="w-5 h-5 rounded-full bg-[var(--color-paper-3)] border border-[var(--color-rule-strong)] text-[var(--color-ink)] font-medium text-[10px] flex items-center justify-center uppercase shrink-0">
                  {(user?.username || 'OP').slice(0, 2)}
                </span>
                <span className="hidden md:inline font-medium text-[var(--color-ink)] max-w-[120px] truncate">
                  {user?.name || user?.username}
                </span>
              </button>

              {menuOpen && (
                <div className="absolute right-0 mt-1.5 w-52 rounded-[var(--radius-md)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] py-1 z-[var(--z-drawer)]">
                  <div className="px-3.5 py-2 border-b border-[var(--color-rule)]">
                    <p className="text-xs font-medium text-[var(--color-ink)] truncate">
                      {user?.name || user?.username}
                    </p>
                    <p className="text-[11px] text-[var(--color-muted)] truncate">
                      @{user?.username}
                      {user?.no_auth ? ' · local lab' : ''}
                    </p>
                  </div>
                  <Link
                    to="/account"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors"
                  >
                    <UserIcon className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                    Account &amp; API keys
                  </Link>
                  {user?.is_admin && (
                    <Link
                      to="/admin/users"
                      onClick={() => setMenuOpen(false)}
                      className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors"
                    >
                      <Sliders className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                      Users &amp; roles
                    </Link>
                  )}
                  {!user?.no_auth && (
                    <button
                      type="button"
                      onClick={() => {
                        setMenuOpen(false);
                        void logout();
                      }}
                      className="w-full flex items-center gap-2.5 px-3.5 py-2 text-xs text-[var(--verdict-critical)] hover:bg-[var(--verdict-critical-bg)] transition-colors cursor-pointer"
                    >
                      <LogOut className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                      Sign out
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Main Workspace */}
        <main className="flex-1 min-w-0 px-3.5 py-4 sm:px-5 sm:py-5 lg:px-8 lg:py-7 overflow-x-clip">
          <div className="max-w-[1440px] mx-auto min-w-0">
            {user?.second_factor_missing && (
              <div
                role="status"
                className="mb-4 flex items-start gap-2.5 rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] px-3.5 py-2.5 text-xs text-[var(--color-ink-2)]"
              >
                <ShieldAlert
                  className="mt-px h-4 w-4 shrink-0 text-[var(--verdict-suspicious)]"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                <p>
                  <strong className="font-semibold text-[var(--color-ink)]">
                    You did not sign in with a second factor.
                  </strong>{' '}
                  This server needs one to review transfers and to change settings.{' '}
                  {user.single_sign_on ? (
                    <>
                      Your identity provider did not say that it asked you for one. Ask an administrator to
                      check the provider’s settings, then sign out and sign in again.
                    </>
                  ) : (
                    <>
                      Set up{' '}
                      <Link to="/transfers?tab=identity" className="font-medium underline">
                        two-factor authentication
                      </Link>
                      , then sign out and sign in again.
                    </>
                  )}
                </p>
              </div>
            )}
            {work && location.pathname !== '/drives' && (
              <Link
                to={`/drives?id=${encodeURIComponent(work.id)}`}
                className="mb-4 flex items-center gap-2.5 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] px-3.5 py-2 text-xs text-[var(--color-ink-2)] tabular-nums hover:bg-[var(--color-paper-inset)]"
              >
                <Usb className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden />
                <span className="min-w-0 [overflow-wrap:anywhere]">
                  {work.what === 'checking' ? 'Checking' : 'Copying'} {work.label}: {work.done.toLocaleString()} of{' '}
                  {work.all.toLocaleString()} files. Leave the drive in.
                </span>
              </Link>
            )}
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
