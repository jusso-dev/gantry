import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowLeftRight,
  Bell,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileCheck2,
  FileSearch,
  FolderKanban,
  GitBranch,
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
  User as UserIcon,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useWebSocket } from '../hooks/useWebSocket';
import type { GlobalWsEvent } from '../api/types';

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
    label: 'CDR & Rebuild',
    items: [
      { to: '/clean', label: 'Clean File', icon: FileCheck2 },
      { to: '/gatekeeper', label: 'Gatekeeper & DLP', icon: Shield },
      { to: '/transfers', label: 'Transfers & Shares', icon: ArrowLeftRight },
      { to: '/manage/policies', label: 'CDR Policies', icon: SlidersHorizontal },
    ],
  },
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
    <div className="min-h-screen flex flex-col bg-[var(--color-paper)] text-[var(--color-ink)] overflow-x-clip">
      {/* Top Command Bar (52px — flush at top, zero TLP banner) */}
      <header className="sticky top-0 z-[var(--z-header)] h-[52px] border-b border-[var(--color-rule)] bg-[var(--color-paper-2)] px-3 lg:px-4 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setMobileOpen((o) => !o)}
            className="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer"
            aria-label="Toggle navigation"
          >
            <Menu className="w-4 h-4" strokeWidth={1.75} />
          </button>

          <Link to="/" className="flex items-center gap-2.5 whitespace-nowrap">
            <img
              src="/logo.png"
              alt="Gantry"
              className="w-7 h-7 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)] shrink-0"
            />
            <div className="flex items-baseline gap-2">
              <span
                className="font-semibold tracking-[0.06em] text-[15px] text-[var(--color-ink)] leading-none"
                style={{ fontFamily: 'var(--font-display)' }}
              >
                GANTRY
              </span>
              <span className="hidden sm:inline text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-teal)]">
                CDR
              </span>
            </div>
          </Link>
        </div>

        {/* Inline Command Search */}
        <form onSubmit={handleQuickSearch} className="flex-1 max-w-lg hidden sm:block">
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
              placeholder="Search hashes, submissions, alerts, YARA…"
              className="g-input !h-8 !pl-8 !pr-9 text-xs"
            />
            <kbd className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 px-1.5 py-0.5 text-[10px] font-sans font-medium leading-none rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[var(--color-muted)]">
              /
            </kbd>
          </div>
        </form>

        {/* Right Controls */}
        <div className="flex items-center gap-1.5 shrink-0">
          <Link
            to="/status"
            title={`Event stream: ${wsStatus}`}
            className="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] hover:bg-[var(--color-paper-3)] text-xs font-medium whitespace-nowrap transition-colors duration-[var(--dur-short)]"
          >
            <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${wsMeta.dot}`} />
            <span className={`hidden md:inline ${wsMeta.text}`}>{wsMeta.label}</span>
          </Link>

          <button
            type="button"
            onClick={toggleTheme}
            title={`Switch to ${theme === 'dark' ? 'Light Executive' : 'Midnight Marine Dark'} theme`}
            className="inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer"
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4" strokeWidth={1.5} />
            ) : (
              <Moon className="w-4 h-4" strokeWidth={1.5} />
            )}
          </button>

          {/* Operator Menu */}
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setMenuOpen((o) => !o)}
              className="inline-flex items-center gap-2 h-8 pl-1.5 pr-2.5 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] text-xs cursor-pointer whitespace-nowrap"
            >
              <span className="w-5 h-5 rounded-[var(--radius-xs)] bg-[var(--color-accent-soft)] border border-[var(--color-rule-strong)] text-[var(--color-accent)] font-semibold text-[10px] flex items-center justify-center uppercase shrink-0">
                {(user?.username || 'OP').slice(0, 2)}
              </span>
              <span className="hidden md:inline font-medium text-[var(--color-ink)] max-w-[110px] truncate">
                {user?.name || user?.username}
              </span>
            </button>

            {menuOpen && (
              <div className="absolute right-0 mt-1.5 w-56 rounded-[var(--radius-md)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] py-1 z-[var(--z-drawer)]">
                <div className="px-3.5 py-2 border-b border-[var(--color-rule)]">
                  <p className="text-xs font-semibold text-[var(--color-ink)] truncate">
                    {user?.name || user?.username}
                  </p>
                  <p className="text-[11px] text-[var(--color-muted)] truncate">
                    @{user?.username} {user?.no_auth ? '· local lab' : ''}
                  </p>
                </div>
                <Link
                  to="/account"
                  onClick={() => setMenuOpen(false)}
                  className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)]"
                >
                  <UserIcon className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                  Account &amp; API Keys
                </Link>
                {user?.is_admin && (
                  <Link
                    to="/admin/users"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)]"
                  >
                    <Sliders className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                    Users &amp; Administration
                  </Link>
                )}
                {!user?.no_auth && (
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      void logout();
                    }}
                    className="w-full flex items-center gap-2.5 px-3.5 py-2 text-xs text-[var(--verdict-critical)] hover:bg-[var(--verdict-critical-bg)] transition-colors duration-[var(--dur-short)] cursor-pointer"
                  >
                    <LogOut className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                    Sign Out
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </header>

      <div className="flex-1 flex min-h-0">
        {/* Mobile Slide-Over Drawer Backdrop */}
        {mobileOpen && (
          <div
            className="fixed inset-0 z-[var(--z-drawer)] lg:hidden"
            style={{ backgroundColor: 'rgba(4, 15, 28, 0.72)' }}
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
        )}

        {/* Deep Marine Executive Side-Rail N3 */}
        <aside
          className={`fixed lg:sticky top-0 lg:top-[52px] left-0 z-[var(--z-drawer)] lg:z-[var(--z-base)] h-screen lg:h-[calc(100vh-52px)] border-r border-[var(--color-rail-rule)] bg-[var(--color-rail-bg)] text-[var(--color-rail-ink)] flex flex-col shrink-0 transition-[transform,width] duration-[var(--dur-short)] ${
            collapsed ? 'w-14' : 'w-56'
          } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
        >
          {/* Mobile Drawer Header */}
          <div className="lg:hidden h-[52px] px-3 border-b border-[var(--color-rail-rule)] flex items-center justify-between gap-2 shrink-0">
            <Link
              to="/"
              onClick={() => setMobileOpen(false)}
              className="flex items-center gap-2 whitespace-nowrap"
            >
              <img
                src="/logo.png"
                alt="Gantry"
                className="w-6 h-6 rounded-[var(--radius-sm)] border border-[var(--color-rail-rule)]"
              />
              <span
                className="font-semibold tracking-[0.06em] text-sm text-[var(--color-rail-ink)]"
                style={{ fontFamily: 'var(--font-display)' }}
              >
                GANTRY
              </span>
            </Link>
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="p-1.5 rounded-[var(--radius-sm)] text-[var(--color-rail-muted)] hover:text-[var(--color-rail-ink)] hover:bg-[var(--color-rail-surface)] cursor-pointer"
              aria-label="Close navigation"
            >
              <X className="w-4 h-4" strokeWidth={1.75} />
            </button>
          </div>

          <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-5">
            {NAV_SECTIONS.map((section) => {
              const visibleItems = section.items.filter(
                (item) => !item.adminOnly || user?.is_admin
              );
              if (visibleItems.length === 0) return null;
              return (
                <div key={section.label} className="space-y-0.5">
                  {!collapsed && (
                    <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-rail-muted)]">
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
                          `relative flex items-center gap-2.5 rounded-[var(--radius-sm)] px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition-[background-color,color] duration-[var(--dur-short)] ${
                            isActive
                              ? "bg-[var(--color-rail-surface)] text-[var(--color-rail-ink)] before:content-[''] before:absolute before:left-0 before:top-1 before:bottom-1 before:w-[2px] before:bg-[var(--color-rail-accent)]"
                              : 'text-[var(--color-rail-muted)] hover:bg-[var(--color-rail-surface)] hover:text-[var(--color-rail-ink)]'
                          } ${collapsed ? 'justify-center px-0' : ''}`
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

          <div className="p-2 border-t border-[var(--color-rail-rule)] hidden lg:flex justify-end shrink-0">
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded-[var(--radius-sm)] text-xs text-[var(--color-rail-muted)] hover:text-[var(--color-rail-ink)] hover:bg-[var(--color-rail-surface)] transition-colors duration-[var(--dur-short)] cursor-pointer whitespace-nowrap"
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? (
                <ChevronRight className="w-4 h-4" strokeWidth={1.5} />
              ) : (
                <ChevronLeft className="w-4 h-4" strokeWidth={1.5} />
              )}
              {!collapsed && <span>Collapse</span>}
            </button>
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 min-w-0 p-4 lg:p-6 overflow-x-clip">
          <div className="max-w-[1600px] mx-auto min-w-0">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
