import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Check,
  Copy,
  Menu,
  Moon,
  Search,
  Sun,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { DOC_GROUPS, DOC_PAGES, GITHUB_URL, findDocPage, type DocPage } from '../docs/docsData';

const isExternal = (to: string) => /^https?:\/\//i.test(to);

/** Router link for console/docs routes; plain anchor in a new tab for external URLs. */
function DocLink({ to, className, children }: { to: string; className?: string; children: ReactNode }) {
  if (isExternal(to)) {
    return (
      <a href={to} target="_blank" rel="noopener noreferrer" className={className}>
        {children}
      </a>
    );
  }
  return (
    <Link to={to} className={className}>
      {children}
    </Link>
  );
}

function CodeBlock({
  label,
  content,
}: {
  label?: string;
  content: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  return (
    <div className="g-surface overflow-hidden">
      <div className="flex items-center justify-between gap-2 px-3.5 py-2 border-b border-[var(--color-rule)] bg-[var(--color-paper-inset)]">
        <span className="text-[11px] font-medium text-[var(--color-muted)] truncate">
          {label || 'Command'}
        </span>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="g-btn-ghost h-6 px-2 text-[11px]"
        >
          {copied ? (
            <>
              <Check className="w-3 h-3 text-[var(--verdict-safe)]" />
              Copied
            </>
          ) : (
            <>
              <Copy className="w-3 h-3" />
              Copy
            </>
          )}
        </button>
      </div>
      <pre className="p-3.5 text-xs font-mono text-[var(--color-ink)] overflow-x-auto leading-relaxed">
        <code>{content}</code>
      </pre>
    </div>
  );
}

function ArchitectureDiagram() {
  const paths = [
    {
      name: '1 · Clean file (CDR)',
      route: '/clean',
      steps: ['Upload / ICAP', 'Parse structure', 'Strip macros & scripts', 'Rebuild clean file'],
      note: 'Best when you need a safe copy immediately.',
    },
    {
      name: '2 · Malware triage (5-stage DAG)',
      route: '/submit',
      steps: ['FILTER (Lists)', 'EXTRACT (Archives)', 'CORE (YARA, AV, DLP)', 'SECONDARY + POST'],
      note: 'Best for deep investigation, MITRE ATT&CK, and alerts.',
    },
    {
      name: '3 · Gatekeeper channel gate',
      route: '/gatekeeper',
      steps: ['True-Type check', 'Threat score cap', 'Proactive DLP', 'CDR + SBOM/CVE gate'],
      note: 'Best for unified channel policies (email, web, USB).',
    },
    {
      name: '4 · Cross-domain transfer guard',
      route: '/transfers',
      steps: ['Directional policy', 'Gatekeeper + CDR', 'SoD Quarantine hold', 'Two-person release'],
      note: 'Best for low-to-high / high-to-low domain boundaries.',
    },
  ];

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
      {paths.map((p) => (
        <div key={p.name} className="g-surface p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[var(--color-ink)]">{p.name}</span>
            <Link
              to={p.route}
              className="text-[11px] font-medium text-[var(--color-link)] hover:underline whitespace-nowrap"
            >
              Open →
            </Link>
          </div>
          <ol className="space-y-1.5">
            {p.steps.map((step, i) => (
              <li key={step} className="flex items-center gap-2 text-xs text-[var(--color-ink-2)]">
                <span className="w-4 h-4 rounded-full border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[10px] font-mono tabular-nums text-[var(--color-muted)] flex items-center justify-center shrink-0">
                  {i + 1}
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
          <p className="text-[11px] text-[var(--color-muted)] pt-1 border-t border-[var(--color-rule)]">
            {p.note}
          </p>
        </div>
      ))}
    </div>
  );
}

function VerdictScaleDiagram() {
  const tiers = [
    { label: 'Safe', range: '< 0', dot: 'bg-[var(--verdict-safe)]', desc: 'Only a safelisted file hash (-1000) makes a score negative.' },
    { label: 'Info', range: '0 – 99', dot: 'bg-[var(--verdict-info)]', desc: 'No scoring heuristic fired. Built-in heuristics score 0 or at least 100.' },
    { label: 'Suspicious', range: '100 – 499', dot: 'bg-[var(--verdict-suspicious)]', desc: 'Anomalies, embedded URLs, high entropy, or minor indicators.' },
    { label: 'Malicious', range: '500 – 999', dot: 'bg-[var(--verdict-malicious)]', desc: 'Creates an alert at the default threshold (500). Most built-in YARA rules score in this band on their own.' },
    { label: 'Critical', range: '≥ 1000', dot: 'bg-[var(--verdict-critical)]', desc: 'Badlist match, AV detection, fail-closed engine outage, or several heuristics added together.' },
  ];

  return (
    <div className="g-surface overflow-hidden divide-y divide-[var(--color-rule)]">
      {tiers.map((t) => (
        <div
          key={t.label}
          className="px-4 py-2.5 flex flex-wrap sm:flex-nowrap items-center gap-x-4 gap-y-1 text-xs"
        >
          <span className="inline-flex items-center gap-2 font-medium text-[var(--color-ink)] w-24 shrink-0">
            <span className={`w-2 h-2 rounded-full ${t.dot}`} />
            {t.label}
          </span>
          <span className="font-mono text-[11px] tabular-nums text-[var(--color-muted)] w-20 shrink-0">
            {t.range}
          </span>
          <span className="text-[var(--color-ink-2)]">{t.desc}</span>
        </div>
      ))}
    </div>
  );
}

interface SearchHit {
  page: DocPage;
  sectionId?: string;
  sectionHeading?: string;
  snippet: string;
}

export function DocsPage() {
  const { slug } = useParams<{ slug?: string }>();
  const navigate = useNavigate();
  const { status: authStatus } = useAuth();
  const { theme, toggleTheme } = useTheme();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [query, setQuery] = useState('');

  const page = useMemo(() => findDocPage(slug), [slug]);
  const pageIndex = DOC_PAGES.findIndex((p) => p.slug === page.slug);
  const prevPage = pageIndex > 0 ? DOC_PAGES[pageIndex - 1] : null;
  const nextPage = pageIndex >= 0 && pageIndex < DOC_PAGES.length - 1 ? DOC_PAGES[pageIndex + 1] : null;

  useEffect(() => {
    window.scrollTo({ top: 0 });
    setMobileNavOpen(false);
  }, [page.slug]);

  const searchHits = useMemo<SearchHit[]>(() => {
    const q = query.trim().toLowerCase();
    if (q.length < 2) return [];
    // Rank: 0 = page title, 1 = summary or section heading, 2 = section body.
    const hits: Array<SearchHit & { rank: number }> = [];
    for (const p of DOC_PAGES) {
      const inTitle = p.title.toLowerCase().includes(q);
      if (inTitle || p.summary.toLowerCase().includes(q)) {
        hits.push({ page: p, snippet: p.summary, rank: inTitle ? 0 : 1 });
      }
      for (const s of p.sections) {
        const hay = [
          s.heading,
          ...(s.paragraphs ?? []),
          ...(s.bullets ?? []),
          ...(s.steps?.flatMap((st) => [st.title, st.body]) ?? []),
          ...(s.table?.headers ?? []),
          ...(s.table?.rows.flatMap((r) => r.cells) ?? []),
          s.callout?.title ?? '',
          s.callout?.body ?? '',
          s.code?.content ?? '',
        ]
          .join(' ')
          .toLowerCase();
        if (hay.includes(q)) {
          hits.push({
            page: p,
            sectionId: s.id,
            sectionHeading: s.heading,
            snippet: s.paragraphs?.[0] || s.steps?.[0]?.body || s.bullets?.[0] || p.summary,
            rank: s.heading.toLowerCase().includes(q) ? 1 : 2,
          });
        }
      }
    }
    // Array.prototype.sort is stable, so equal ranks keep sidebar order.
    return hits.sort((a, b) => a.rank - b.rank).slice(0, 12);
  }, [query]);

  const isAuthenticated = authStatus === 'authenticated';

  // Inline markup: `code` and **bold** (used for verbatim UI labels). Code spans win over bold.
  const renderInlineCode = (text: string) => {
    const parts = text.split(/(`[^`]+`|\*\*[^*`]+\*\*)/g);
    return parts.map((part, idx) =>
      part.startsWith('`') && part.endsWith('`') && part.length > 1 ? (
        <code
          key={idx}
          className="px-1 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] font-mono text-[11.5px] text-[var(--color-ink)]"
        >
          {part.slice(1, -1)}
        </code>
      ) : part.startsWith('**') && part.endsWith('**') && part.length > 4 ? (
        <strong key={idx} className="font-semibold text-[var(--color-ink)]">
          {part.slice(2, -2)}
        </strong>
      ) : (
        <span key={idx}>{part}</span>
      )
    );
  };

  return (
    <div className="min-h-screen flex flex-col bg-[var(--color-paper)] text-[var(--color-ink)]">
      {/* Top Docs Bar */}
      <header className="sticky top-0 z-[var(--z-header)] min-h-12 py-2 sm:py-0 sm:h-12 border-b border-[var(--color-rule)] bg-[var(--color-paper)]/95 backdrop-blur-sm px-4 lg:px-6 flex flex-wrap sm:flex-nowrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setMobileNavOpen((v) => !v)}
            className="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] cursor-pointer"
            aria-label="Toggle documentation menu"
          >
            <Menu className="w-4 h-4" strokeWidth={1.75} />
          </button>

          <Link to="/docs" className="flex items-center gap-2.5 whitespace-nowrap">
            <img
              src="/logo.png"
              alt="Gantry"
              className="w-6 h-6 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)] shrink-0"
            />
            <span
              className="font-semibold text-[14px] tracking-[-0.015em] text-[var(--color-ink)]"
              style={{ fontFamily: 'var(--font-display)' }}
            >
              Gantry
            </span>
            <span className="text-xs text-[var(--color-muted)]">/ Docs</span>
          </Link>
        </div>

        {/* Instant Docs Search */}
        <div className="relative order-3 basis-full sm:order-none sm:basis-auto sm:flex-1 sm:max-w-md">
          <Search
            className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
            strokeWidth={1.75}
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search docs (CDR, MDE, quarantine, ICAP, TOTP…)"
            className="g-input h-8 pl-8 pr-7 text-xs bg-[var(--color-paper-2)]"
            aria-label="Search documentation"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
              aria-label="Clear search"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}

          {searchHits.length > 0 && (
            <div className="absolute left-0 right-0 mt-1.5 rounded-[var(--radius-md)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] py-1 z-[var(--z-drawer)] max-h-80 overflow-y-auto">
              {searchHits.map((hit, idx) => (
                <button
                  key={`${hit.page.slug}-${hit.sectionId ?? idx}`}
                  type="button"
                  onClick={() => {
                    navigate(`/docs/${hit.page.slug}`);
                    setQuery('');
                    if (hit.sectionId) {
                      window.setTimeout(() => {
                        document.getElementById(hit.sectionId!)?.scrollIntoView({ behavior: 'smooth' });
                      }, 60);
                    }
                  }}
                  className="w-full text-left px-3.5 py-2 hover:bg-[var(--color-paper-inset)] transition-colors cursor-pointer"
                >
                  <div className="text-xs font-medium text-[var(--color-ink)]">
                    {hit.page.title}
                    {hit.sectionHeading && (
                      <span className="text-[var(--color-muted)] font-normal">
                        {' '}
                        · {hit.sectionHeading}
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-[var(--color-muted)] truncate mt-0.5">
                    {hit.snippet.replace(/\*\*|`/g, '')}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={toggleTheme}
            title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors cursor-pointer"
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4" strokeWidth={1.6} />
            ) : (
              <Moon className="w-4 h-4" strokeWidth={1.6} />
            )}
          </button>

          <Link to="/" className="g-btn-primary h-8 px-3 text-xs">
            {isAuthenticated ? 'Open console' : 'Sign in'}
          </Link>
        </div>
      </header>

      <div className="flex-1 flex min-w-0 max-w-[1440px] w-full mx-auto">
        {/* Mobile Backdrop */}
        {mobileNavOpen && (
          <div
            className="fixed inset-0 z-[var(--z-drawer)] lg:hidden"
            style={{ backgroundColor: 'rgba(15, 14, 13, 0.45)' }}
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
        )}

        {/* Left Docs Sidebar */}
        <aside
          className={`fixed lg:sticky top-0 lg:top-12 left-0 z-[var(--z-drawer)] lg:z-[var(--z-base)] h-screen lg:h-[calc(100vh-3rem)] w-[248px] shrink-0 border-r border-[var(--color-rule)] bg-[var(--color-rail-bg)] lg:bg-transparent overflow-y-auto py-5 px-3 space-y-6 transition-transform duration-[var(--dur-short)] ${
            mobileNavOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
          }`}
        >
          <div className="lg:hidden flex items-center justify-between px-2 pb-2 border-b border-[var(--color-rule)]">
            <span className="text-xs font-semibold text-[var(--color-ink)] flex items-center gap-1.5">
              <BookOpen className="w-3.5 h-3.5" />
              Documentation
            </span>
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              className="p-1 text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
              aria-label="Close menu"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {DOC_GROUPS.map((group) => {
            const items = DOC_PAGES.filter((p) => p.group === group);
            return (
              <div key={group} className="space-y-1">
                <div className="px-2.5 pb-1 text-[11px] font-medium text-[var(--color-muted)]">
                  {group}
                </div>
                {items.map((item) => {
                  const active = item.slug === page.slug;
                  return (
                    <Link
                      key={item.slug}
                      to={`/docs/${item.slug}`}
                      className={`block px-2.5 py-1.5 rounded-[var(--radius-sm)] text-[13px] transition-colors ${
                        active
                          ? 'bg-[var(--color-rail-surface)] text-[var(--color-ink)] font-medium'
                          : 'text-[var(--color-rail-muted)] hover:bg-[var(--color-paper-3)] hover:text-[var(--color-ink)]'
                      }`}
                    >
                      {item.title}
                    </Link>
                  );
                })}
              </div>
            );
          })}
        </aside>

        {/* Main Reading Column */}
        <main className="flex-1 min-w-0 px-4 py-6 sm:px-8 lg:px-12 lg:py-9">
          <article className="max-w-[760px] mx-auto space-y-8">
            {/* Page Header */}
            <div className="space-y-3 pb-6 border-b border-[var(--color-rule)]">
              <div className="text-xs text-[var(--color-muted)]">{page.group}</div>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <h1 className="text-[26px] font-semibold tracking-[-0.025em] text-[var(--color-ink)] leading-tight">
                  {page.title}
                </h1>
                {page.primaryAction && (
                  <DocLink to={page.primaryAction.to} className="g-btn-secondary h-8 text-xs shrink-0">
                    {page.primaryAction.label}
                    <ArrowRight className="w-3.5 h-3.5" />
                  </DocLink>
                )}
              </div>
              <p className="text-[14px] text-[var(--color-ink-2)] leading-relaxed">
                {renderInlineCode(page.summary)}
              </p>
            </div>

            {/* Sections */}
            <div className="space-y-9">
              {page.sections.map((section) => (
                <section key={section.id} id={section.id} className="scroll-mt-16 space-y-4">
                  <h2 className="text-[17px] font-semibold tracking-[-0.015em] text-[var(--color-ink)]">
                    {section.heading}
                  </h2>

                  {section.paragraphs?.map((para, i) => (
                    <p key={i} className="text-[13.5px] text-[var(--color-ink-2)] leading-7">
                      {renderInlineCode(para)}
                    </p>
                  ))}

                  {section.diagram === 'architecture' && <ArchitectureDiagram />}
                  {section.diagram === 'verdicts' && <VerdictScaleDiagram />}

                  {section.callout && (
                    <div
                      className={`rounded-[var(--radius-md)] border px-4 py-3 text-xs leading-relaxed ${
                        section.callout.tone === 'warn'
                          ? 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--color-ink)]'
                          : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[var(--color-ink-2)]'
                      }`}
                    >
                      <div className="font-semibold text-[var(--color-ink)] mb-0.5">
                        {section.callout.title}
                      </div>
                      <div>{renderInlineCode(section.callout.body)}</div>
                    </div>
                  )}

                  {section.bullets && (
                    <ul className="space-y-2 list-disc pl-5 text-[13.5px] text-[var(--color-ink-2)] leading-6">
                      {section.bullets.map((b, i) => (
                        <li key={i}>{renderInlineCode(b)}</li>
                      ))}
                    </ul>
                  )}

                  {section.steps && (
                    <ol className="space-y-3">
                      {section.steps.map((step, i) => (
                        <li key={step.title} className="g-surface p-4 space-y-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2.5">
                              <span className="w-5 h-5 rounded-full bg-[var(--color-accent)] text-[var(--color-accent-ink)] text-[11px] font-mono font-semibold tabular-nums flex items-center justify-center shrink-0">
                                {i + 1}
                              </span>
                              <h3 className="text-[13.5px] font-semibold text-[var(--color-ink)]">
                                {step.title}
                              </h3>
                            </div>
                            {step.actionLabel && step.actionTo && (
                              <DocLink
                                to={step.actionTo}
                                className="text-xs font-medium text-[var(--color-link)] hover:underline whitespace-nowrap"
                              >
                                {step.actionLabel} →
                              </DocLink>
                            )}
                          </div>
                          <p className="text-xs text-[var(--color-ink-2)] leading-6 pl-7">
                            {renderInlineCode(step.body)}
                          </p>
                          {step.code && (
                            <div className="pl-7 pt-1">
                              <CodeBlock label={step.code.label} content={step.code.content} />
                            </div>
                          )}
                        </li>
                      ))}
                    </ol>
                  )}

                  {section.table && (
                    <div className="g-surface overflow-hidden">
                      <div className="overflow-x-auto">
                        <table className="w-full min-w-[560px] text-xs text-left border-collapse">
                          <thead>
                            <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                              {section.table.headers.map((h) => (
                                <th key={h} className="px-4 py-2.5 font-medium">
                                  {h}
                                </th>
                              ))}
                              {section.table.rows.some((r) => r.actionTo) && (
                                <th className="px-4 py-2.5 font-medium text-right">Action</th>
                              )}
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--color-rule)]">
                            {section.table.rows.map((row, idx) => (
                              <tr key={idx} className="g-row-hover">
                                {row.cells.map((cell, cIdx) => (
                                  <td
                                    key={cIdx}
                                    className={`px-4 py-2.5 align-top leading-relaxed ${
                                      cIdx === 0
                                        ? 'font-medium text-[var(--color-ink)]'
                                        : 'text-[var(--color-ink-2)]'
                                    }`}
                                  >
                                    {renderInlineCode(cell)}
                                  </td>
                                ))}
                                {section.table!.rows.some((r) => r.actionTo) && (
                                  <td className="px-4 py-2.5 align-top text-right whitespace-nowrap">
                                    {row.actionTo && row.actionLabel ? (
                                      <DocLink
                                        to={row.actionTo}
                                        className="text-xs font-medium text-[var(--color-link)] hover:underline"
                                      >
                                        {row.actionLabel} →
                                      </DocLink>
                                    ) : null}
                                  </td>
                                )}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {section.code && (
                    <CodeBlock label={section.code.label} content={section.code.content} />
                  )}
                </section>
              ))}
            </div>

            {/* Prev / Next Footer */}
            <nav
              aria-label="Documentation pagination"
              className="pt-6 border-t border-[var(--color-rule)] grid grid-cols-1 sm:grid-cols-2 gap-3"
            >
              {prevPage ? (
                <Link
                  to={`/docs/${prevPage.slug}`}
                  className="g-surface p-3.5 hover:bg-[var(--color-paper-inset)] transition-colors flex items-center gap-3"
                >
                  <ArrowLeft className="w-4 h-4 text-[var(--color-muted)] shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[11px] text-[var(--color-muted)]">Previous</div>
                    <div className="text-xs font-semibold text-[var(--color-ink)] truncate">
                      {prevPage.title}
                    </div>
                  </div>
                </Link>
              ) : (
                <div />
              )}

              {nextPage && (
                <Link
                  to={`/docs/${nextPage.slug}`}
                  className="g-surface p-3.5 hover:bg-[var(--color-paper-inset)] transition-colors flex items-center justify-end gap-3 text-right"
                >
                  <div className="min-w-0">
                    <div className="text-[11px] text-[var(--color-muted)]">Next</div>
                    <div className="text-xs font-semibold text-[var(--color-ink)] truncate">
                      {nextPage.title}
                    </div>
                  </div>
                  <ArrowRight className="w-4 h-4 text-[var(--color-muted)] shrink-0" />
                </Link>
              )}
            </nav>

            <p className="text-[11px] text-[var(--color-muted)] text-center">
              Gantry is open source ·{' '}
              <Link to="/docs/open-source" className="hover:text-[var(--color-ink)] hover:underline">
                Apache-2.0
              </Link>{' '}
              ·{' '}
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="hover:text-[var(--color-ink)] hover:underline"
              >
                GitHub
              </a>
            </p>
          </article>
        </main>

        {/* Right "On this page" TOC */}
        <aside className="hidden xl:block w-[220px] shrink-0 py-9 pr-6">
          <div className="sticky top-20 space-y-2">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">On this page</div>
            <ul className="space-y-1.5 border-l border-[var(--color-rule)] pl-3">
              {page.sections.map((s) => (
                <li key={s.id}>
                  <a
                    href={`#${s.id}`}
                    className="block text-xs text-[var(--color-muted)] py-1 hover:text-[var(--color-ink)] transition-colors leading-snug"
                  >
                    {s.heading}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}
