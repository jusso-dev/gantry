import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Download,
  File as FileIcon,
  FileCode,
  FileJson,
  Loader2,
  RotateCcw,
  Trash2,
  X,
} from 'lucide-react';
import { submissionApi } from '../api/client';
import type {
  AnalysisError,
  AnalysisResult,
  FileTreeNode,
  SubmissionFull,
  SubmissionWsEvent,
  VerdictKey,
} from '../api/types';
import {
  deletedMessage,
  bytesToSize,
  downloadJsonFile,
  formatTimestamp,
  getFileTypeLabel,
  normalizeTreeNodeNames,
} from '../lib/format';
import { scoreToVerdict } from '../lib/verdict';
import { useWebSocket } from '../hooks/useWebSocket';
import { HighlightProvider, useHighlight } from '../context/HighlightContext';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { FileInspector } from '../components/FileInspector';
import { ConfirmModal } from '../components/Modal';
import { SubmissionStateBadge } from '../components/VerdictBadge';

const VERDICT_STYLE: Record<
  VerdictKey,
  { fg: string; bg: string; rule: string; label: string }
> = {
  safe: {
    fg: 'var(--verdict-safe)',
    bg: 'var(--verdict-safe-bg)',
    rule: 'var(--verdict-safe-rule)',
    label: 'SAFE',
  },
  info: {
    fg: 'var(--verdict-info)',
    bg: 'var(--verdict-info-bg)',
    rule: 'var(--verdict-info-rule)',
    label: 'INFO',
  },
  suspicious: {
    fg: 'var(--verdict-suspicious)',
    bg: 'var(--verdict-suspicious-bg)',
    rule: 'var(--verdict-suspicious-rule)',
    label: 'SUSPICIOUS',
  },
  malicious: {
    fg: 'var(--verdict-malicious)',
    bg: 'var(--verdict-malicious-bg)',
    rule: 'var(--verdict-malicious-rule)',
    label: 'MALICIOUS',
  },
  highly_malicious: {
    fg: 'var(--verdict-critical)',
    bg: 'var(--verdict-critical-bg)',
    rule: 'var(--verdict-critical-rule)',
    label: 'HIGHLY MALICIOUS',
  },
};

function normalizeChildren(
  children?: FileTreeNode[] | Record<string, FileTreeNode>
): FileTreeNode[] {
  if (!children) return [];
  if (Array.isArray(children)) return children;
  return Object.values(children);
}

function FileTreeRow({
  node,
  depth = 0,
  selectedSha,
  onSelect,
}: {
  node: FileTreeNode;
  depth?: number;
  selectedSha: string | null;
  onSelect: (sha256: string, name: string) => void;
}) {
  const [expanded, setExpanded] = useState(true);
  const { isHighlighted } = useHighlight();
  const children = normalizeChildren(node.children);
  const names = normalizeTreeNodeNames(node.name);
  const displayName = names[0];
  const isSelected = selectedSha === node.sha256;
  const highlighted = isHighlighted(node.sha256);
  const typeLabel = getFileTypeLabel(node);
  const vStyle = VERDICT_STYLE[scoreToVerdict(node.score ?? 0)];

  return (
    <div>
      <div
        onClick={() => onSelect(node.sha256, displayName)}
        style={{
          paddingLeft: `${depth * 14 + 10}px`,
          backgroundColor: isSelected
            ? 'var(--color-paper-3)'
            : highlighted
              ? 'var(--color-accent-soft)'
              : undefined,
          borderLeftColor:
            isSelected || highlighted ? 'var(--color-accent)' : 'transparent',
        }}
        className="flex items-center gap-1.5 pr-3 py-2 border-l-2 cursor-pointer text-xs g-row-hover"
      >
        {children.length > 0 ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setExpanded((v) => !v);
            }}
            className="p-0.5 text-[var(--color-muted)] hover:text-[var(--color-ink)] shrink-0"
            aria-label={expanded ? 'Collapse children' : 'Expand children'}
          >
            {expanded ? (
              <ChevronDown className="w-3.5 h-3.5" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" />
            )}
          </button>
        ) : (
          <span className="w-4 shrink-0" />
        )}

        {typeLabel.startsWith('code/') || typeLabel.startsWith('executable/') ? (
          <FileCode className="w-3.5 h-3.5 text-[var(--color-ink-2)] shrink-0" />
        ) : (
          <FileIcon className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" />
        )}

        <div className="min-w-0 flex-1">
          <div
            className={`truncate ${
              isSelected
                ? 'font-semibold text-[var(--color-ink)]'
                : 'font-medium text-[var(--color-ink)]'
            }`}
            title={names.join(' | ')}
          >
            {displayName}
          </div>
          <div className="text-[10px] text-[var(--color-muted)] truncate tabular-nums">
            {typeLabel} · {bytesToSize(node.size)}
          </div>
        </div>

        <span
          className="text-[11px] font-semibold tabular-nums px-1.5 py-0.5 rounded-[3px] border shrink-0 text-right min-w-[2.5rem]"
          style={{
            color: vStyle.fg,
            backgroundColor: vStyle.bg,
            borderColor: vStyle.rule,
          }}
        >
          {node.score}
        </span>
      </div>

      {expanded && children.length > 0 && (
        <div className="border-l border-[var(--color-rule)] ml-4">
          {children.map((child, idx) => (
            <FileTreeRow
              key={`${child.sha256}-${idx}`}
              node={child}
              depth={depth + 1}
              selectedSha={selectedSha}
              onSelect={onSelect}
            />
          ))}
        </div>
      )}
    </div>
  );
}

interface ExtractedSummary {
  attacks: Array<{ id: string; label: string }>;
  heuristics: Array<{ id: string; name: string; score: number }>;
  tags: Array<{ type: string; value: string; key: string }>;
  highlightMap: Record<string, string[]>;
}

function buildSummaryFromFull(full: SubmissionFull | null): ExtractedSummary {
  const attacksMap = new Map<string, string>();
  const heuristicsMap = new Map<string, { id: string; name: string; score: number }>();
  const tagsMap = new Map<string, { type: string; value: string; key: string }>();
  const highlightMap: Record<string, Set<string>> = {};

  const link = (a: string, b: string) => {
    if (!highlightMap[a]) highlightMap[a] = new Set();
    if (!highlightMap[b]) highlightMap[b] = new Set();
    highlightMap[a].add(b);
    highlightMap[b].add(a);
  };

  if (full?.summary?.map) {
    for (const [k, vals] of Object.entries(full.summary.map)) {
      for (const v of vals) link(k, v);
    }
  }

  const walkSection = (sha256: string, sec: AnalysisResult['sections'][number]) => {
    if (sec.heuristic) {
      const hKey = `heuristic__${sec.heuristic.heur_id}`;
      const existing = heuristicsMap.get(sec.heuristic.heur_id);
      if (!existing || sec.heuristic.score > existing.score) {
        heuristicsMap.set(sec.heuristic.heur_id, {
          id: sec.heuristic.heur_id,
          name: sec.heuristic.name,
          score: sec.heuristic.score,
        });
      }
      link(sha256, hKey);

      for (const att of sec.heuristic.attack_ids ?? []) {
        attacksMap.set(att, att);
        link(sha256, `attack__${att}`);
      }
      for (const att of sec.heuristic.attack ?? []) {
        attacksMap.set(att.attack_id, `${att.attack_id} ${att.pattern}`);
        link(sha256, `attack__${att.attack_id}`);
      }
    }

    if (sec.tags) {
      for (const [tagType, values] of Object.entries(sec.tags)) {
        if (!Array.isArray(values)) continue;
        for (const v of values) {
          const tKey = `${tagType}__${v}`;
          tagsMap.set(tKey, { type: tagType, value: v, key: tKey });
          link(sha256, tKey);
        }
      }
    }

    if (sec.subsections) {
      for (const sub of sec.subsections) walkSection(sha256, sub);
    }
  };

  if (full?.results) {
    for (const res of Object.values(full.results)) {
      const sha = res.sha256;
      const sections = res.sections ?? res.result?.sections ?? [];
      for (const sec of sections) walkSection(sha, sec);
    }
  }

  const normalizedMap: Record<string, string[]> = {};
  for (const [k, set] of Object.entries(highlightMap)) {
    normalizedMap[k] = Array.from(set);
  }

  return {
    attacks: Array.from(attacksMap.entries()).map(([id, label]) => ({ id, label })),
    heuristics: Array.from(heuristicsMap.values()).sort((a, b) => b.score - a.score),
    tags: Array.from(tagsMap.values()).slice(0, 60),
    highlightMap: normalizedMap,
  };
}

const DEFAULT_VISIBLE_IOCS = 14;
const DEFAULT_VISIBLE_HEURISTICS = 14;

function SummaryStrip({ summary }: { summary: ExtractedSummary }) {
  const { isHighlighted, toggleHighlight, clearHighlights, hasHighlights } = useHighlight();
  const [showAllTags, setShowAllTags] = useState(false);
  const [showAllHeuristics, setShowAllHeuristics] = useState(false);

  if (
    summary.attacks.length === 0 &&
    summary.heuristics.length === 0 &&
    summary.tags.length === 0
  ) {
    return null;
  }

  const visibleTags = showAllTags
    ? summary.tags
    : summary.tags.slice(0, DEFAULT_VISIBLE_IOCS);

  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Detection summary
          </h2>
          <span className="text-[11px] text-[var(--color-muted)]">
            Select an indicator to highlight matching files
          </span>
        </div>
        {hasHighlights && (
          <button
            type="button"
            onClick={clearHighlights}
            className="g-btn-ghost h-6 px-2 text-[11px] text-[var(--color-accent)]"
          >
            <X className="w-3 h-3" />
            Clear highlight
          </button>
        )}
      </div>

      <div className="divide-y divide-[var(--color-rule)]">
        {summary.attacks.length > 0 && (
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-start gap-2 sm:gap-4">
            <div className="sm:w-32 shrink-0 text-[11px] font-medium text-[var(--color-muted)] sm:pt-1">
              MITRE ATT&CK
            </div>
            <div className="flex flex-wrap items-center gap-1.5 min-w-0 flex-1">
              {summary.attacks.map((a) => {
                const key = `attack__${a.id}`;
                const active = isHighlighted(key);
                return (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => toggleHighlight(key)}
                    className="px-2 py-0.5 rounded-[3px] border text-[11px] font-medium transition-[background-color,border-color,color] cursor-pointer"
                    style={
                      active
                        ? {
                            backgroundColor: 'var(--verdict-malicious-bg)',
                            borderColor: 'var(--verdict-malicious-rule)',
                            color: 'var(--verdict-malicious)',
                          }
                        : {
                            backgroundColor: 'var(--color-paper-inset)',
                            borderColor: 'var(--color-rule)',
                            color: 'var(--color-ink-2)',
                          }
                    }
                  >
                    {a.label}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {summary.heuristics.length > 0 && (
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-start gap-2 sm:gap-4">
            <div className="sm:w-32 shrink-0 text-[11px] font-medium text-[var(--color-muted)] sm:pt-1">
              Heuristics
            </div>
            <div className="flex flex-wrap items-center gap-1.5 min-w-0 flex-1">
              {summary.heuristics.slice(0, showAllHeuristics ? undefined : DEFAULT_VISIBLE_HEURISTICS).map((h) => {
                const key = `heuristic__${h.id}`;
                const active = isHighlighted(key);
                const vStyle = VERDICT_STYLE[scoreToVerdict(h.score)];
                const scorePrefix = `${h.score >= 0 ? '+' : ''}${h.score}`;
                return (
                  <button
                    key={h.id}
                    type="button"
                    onClick={() => toggleHighlight(key)}
                    className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] border text-[11px] tabular-nums transition-[background-color,border-color,color] cursor-pointer"
                    style={
                      active
                        ? {
                            backgroundColor: 'var(--color-accent-soft)',
                            borderColor: 'var(--color-accent)',
                            color: 'var(--color-ink)',
                          }
                        : {
                            backgroundColor: 'var(--color-paper-inset)',
                            borderColor: 'var(--color-rule)',
                            color: 'var(--color-ink-2)',
                          }
                    }
                  >
                    <span className="font-semibold" style={{ color: vStyle.fg }}>
                      {scorePrefix}
                    </span>
                    <span className="text-[var(--color-ink)]">{h.id}</span>
                    <span className="text-[var(--color-muted)]">·</span>
                    <span className="truncate max-w-[240px]">{h.name}</span>
                  </button>
                );
              })}
              {summary.heuristics.length > DEFAULT_VISIBLE_HEURISTICS && (
                <button
                  type="button"
                  onClick={() => setShowAllHeuristics((shown) => !shown)}
                  className="g-btn-ghost h-6 px-2 text-[11px] text-[var(--color-accent)]"
                >
                  {showAllHeuristics ? 'Show fewer' : `Show all ${summary.heuristics.length}`}
                </button>
              )}
            </div>
          </div>
        )}

        {summary.tags.length > 0 && (
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-start gap-2 sm:gap-4">
            <div className="sm:w-32 shrink-0 text-[11px] font-medium text-[var(--color-muted)] sm:pt-1">
              Extracted IOCs
            </div>
            <div className="flex flex-wrap items-center gap-1.5 min-w-0 flex-1">
              {visibleTags.map((t) => {
                const active = isHighlighted(t.key);
                return (
                  <button
                    key={t.key}
                    type="button"
                    onClick={() => toggleHighlight(t.key)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] border text-[11px] transition-[background-color,border-color,color] max-w-full cursor-pointer"
                    style={
                      active
                        ? {
                            backgroundColor: 'var(--color-accent-soft)',
                            borderColor: 'var(--color-accent)',
                            color: 'var(--color-ink)',
                          }
                        : {
                            backgroundColor: 'var(--color-paper-inset)',
                            borderColor: 'var(--color-rule)',
                            color: 'var(--color-ink-2)',
                          }
                    }
                  >
                    <span className="text-[var(--color-muted)]">{t.type}:</span>
                    <span className="truncate max-w-[200px]">{t.value}</span>
                  </button>
                );
              })}
              {summary.tags.length > DEFAULT_VISIBLE_IOCS && (
                <button
                  type="button"
                  onClick={() => setShowAllTags((v) => !v)}
                  className="g-btn-ghost h-6 px-2 text-[11px]"
                >
                  {showAllTags
                    ? 'Show fewer'
                    : `Show all ${summary.tags.length}`}
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

export function SubmissionDetailPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const { sid, sha256: routeSha } = useParams<{ sid: string; sha256?: string }>();
  const navigate = useNavigate();
  const toast = useToast();

  const [full, setFull] = useState<SubmissionFull | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedSha, setSelectedSha] = useState<string | null>(routeSha ?? null);
  const [selectedName, setSelectedName] = useState<string | undefined>(undefined);
  const [liveEventsCount, setLiveEventsCount] = useState(0);

  const loadFull = useCallback(async () => {
    if (!sid) return;
    try {
      const data = await submissionApi.getFull(sid);
      setFull(data);
      setError(null);
      setSelectedSha((prev) => {
        if (prev && (data.files?.[prev] || data.file_tree?.some((n) => n.sha256 === prev))) {
          return prev;
        }
        const root = data.file_tree?.[0]?.sha256 ?? data.submission.files?.[0]?.sha256 ?? null;
        return root;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load submission');
    } finally {
      setLoading(false);
    }
  }, [sid]);

  useEffect(() => {
    setLoading(true);
    void loadFull();
  }, [loadFull]);

  // Connect live WebSocket while submission is still analyzing
  const wsPath =
    sid && full?.submission.state === 'submitted'
      ? `/api/v4/ws/submission/${encodeURIComponent(sid)}`
      : null;

  const onWsEvent = useCallback(
    (evt: SubmissionWsEvent) => {
      setLiveEventsCount((c) => c + 1);
      if (evt.type === 'completed') {
        toast.success(`Analysis completed for ${evt.sid}`);
      }
      void loadFull();
    },
    [loadFull, toast]
  );

  const { status: wsStatus } = useWebSocket<SubmissionWsEvent>(wsPath, onWsEvent);

  // Fallback polling every 3s while submitted in case WS frames are missed
  useEffect(() => {
    if (full?.submission.state !== 'submitted') return;
    const timer = window.setInterval(() => {
      void loadFull();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [full?.submission.state, loadFull]);

  const summary = useMemo(() => buildSummaryFromFull(full), [full]);

  const selectedFileInfo = selectedSha ? full?.files?.[selectedSha] : undefined;

  const selectedResults = useMemo<AnalysisResult[]>(() => {
    if (!selectedSha || !full?.results) return [];
    return Object.entries(full.results)
      .filter(([key, r]) => r.sha256 === selectedSha || key.startsWith(selectedSha))
      .map(([, r]) => r);
  }, [full?.results, selectedSha]);

  const selectedErrors = useMemo<AnalysisError[]>(() => {
    if (!selectedSha || !full?.errors) return [];
    return Object.entries(full.errors)
      .filter(([key, e]) => e.sha256 === selectedSha || key.startsWith(selectedSha))
      .map(([, e]) => e);
  }, [full?.errors, selectedSha]);

  const handleResubmit = async () => {
    if (!sid) return;
    try {
      const next = await submissionApi.resubmit(sid);
      toast.success(`Resubmitted as ${next.sid}`);
      navigate(`/submission/${next.sid}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Resubmit failed');
    }
  };

  const handleExportOntology = async () => {
    if (!sid) return;
    try {
      const ont = await submissionApi.getOntology(sid);
      downloadJsonFile(`gantry-ontology-${sid}.json`, ont);
      toast.success('Exported ontology JSON');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Ontology export failed');
    }
  };

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const handleDelete = async () => {
    if (!sid) return;
    setDeleting(true);
    try {
      const deleted = await submissionApi.delete(sid);
      toast.success(deletedMessage(sid, deleted));
      setDeleteOpen(false);
      navigate('/submissions');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  if (loading) {
    return (
      <div className="py-20 flex flex-col items-center justify-center gap-3 text-[var(--color-muted)]">
        <Loader2 className="w-5 h-5 animate-spin" style={{ color: 'var(--color-accent)' }} />
        <span className="text-xs text-[var(--color-muted)]">Loading submission <span className="font-mono">{sid}</span>…</span>
      </div>
    );
  }

  if (error || !full) {
    return (
      <div
        className="g-surface p-6 text-center space-y-3"
        style={{ borderColor: 'var(--verdict-critical-rule)' }}
      >
        <p className="text-sm font-semibold" style={{ color: 'var(--verdict-critical)' }}>
          {error || 'Submission not found'}
        </p>
        <Link to="/submissions" className="g-btn-secondary inline-flex">
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to submissions
        </Link>
      </div>
    );
  }

  const sub = full.submission;
  const vStyle = VERDICT_STYLE[scoreToVerdict(sub.max_score ?? 0)];
  const treeNodes: FileTreeNode[] =
    full.file_tree && full.file_tree.length > 0
      ? full.file_tree
      : sub.files.map((f) => ({
          sha256: f.sha256,
          name: [f.name],
          size: f.size,
          score: sub.max_score,
          file_type: full.files?.[f.sha256]?.file_type,
        }));

  const fileCount = Object.keys(full.files ?? {}).length || sub.file_count;

  return (
    <HighlightProvider highlightMap={summary.highlightMap}>
      <div className="space-y-4">
        {/* Compact Authoritative Header Panel */}
        <header className="g-surface p-4 lg:p-5 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-4 min-w-0 flex-1">
              {/* Crisp Verdict Score Block */}
              <div
                className="rounded-[4px] border px-3.5 py-2.5 min-w-[120px] text-center shrink-0"
                style={{
                  backgroundColor: vStyle.bg,
                  borderColor: vStyle.rule,
                  color: vStyle.fg,
                }}
              >
                <div
                  className="text-2xl font-bold tabular-nums leading-none tracking-tight"
                  style={{ fontFamily: 'var(--font-display)' }}
                >
                  {sub.max_score}
                </div>
                <div className="text-[10px] uppercase tracking-wider mt-1.5 font-semibold whitespace-nowrap">
                  {vStyle.label}
                </div>
              </div>

              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-snug">
                    {sub.params?.description || sub.files?.[0]?.name || sub.sid}
                  </h1>
                  <ClassificationBadge classification={sub.classification} />
                  <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                  {sub.state === 'submitted' && (
                    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[11px] font-medium tabular-nums text-[var(--color-ink-2)]">
                      <span
                        className="w-1.5 h-1.5 rounded-full animate-pulse"
                        style={{ backgroundColor: 'var(--color-accent)' }}
                      />
                      WS {wsStatus} ({liveEventsCount})
                    </span>
                  )}
                </div>

                {/* Compact Metadata Row */}
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] tabular-nums text-[var(--color-muted)]">
                  <span className="inline-flex items-center gap-1">
                    <span>SID</span>
                    <span className="font-mono text-[var(--color-ink)]">{sub.sid}</span>
                    <CopyButton value={sub.sid} />
                  </span>
                  {sub.params?.submitter && (
                    <span>
                      Submitter{' '}
                      <span className="text-[var(--color-ink-2)]">{sub.params.submitter}</span>
                    </span>
                  )}
                  <span>
                    Submitted{' '}
                    <span className="text-[var(--color-ink-2)]">
                      {formatTimestamp(sub.times?.submitted)}
                    </span>
                  </span>
                  {sub.times?.completed && (
                    <span>
                      Completed{' '}
                      <span className="text-[var(--color-ink-2)]">
                        {formatTimestamp(sub.times.completed)}
                      </span>
                    </span>
                  )}
                  <span>
                    Files <span className="text-[var(--color-ink-2)]">{sub.file_count}</span>
                  </span>
                </div>
              </div>
            </div>

            {/* Single-line Action Buttons */}
            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => void handleResubmit()}
                className="g-btn-secondary h-8 px-2.5 text-xs"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Resubmit
              </button>
              <button
                type="button"
                onClick={() => downloadJsonFile(`gantry-submission-${sub.sid}.json`, full)}
                className="g-btn-secondary h-8 px-2.5 text-xs"
              >
                <FileJson className="w-3.5 h-3.5" />
                JSON
              </button>
              <button
                type="button"
                onClick={() => void handleExportOntology()}
                className="g-btn-secondary h-8 px-2.5 text-xs"
              >
                <Download className="w-3.5 h-3.5" />
                Ontology
              </button>
              <a
                href={`/api/v4/intel/stix/submission/${encodeURIComponent(sub.sid)}`}
                download={`gantry-${sub.sid}.stix.json`}
                className="g-btn-secondary h-8 px-2.5 text-xs"
                title="For threat intelligence platforms (STIX 2.1)"
              >
                <Download className="w-3.5 h-3.5" />
                STIX
              </a>
              {(isAdmin || sub.params?.submitter === user?.username) && (
                <button
                  type="button"
                  onClick={() => setDeleteOpen(true)}
                  className="g-btn-danger h-8 px-2.5 text-xs"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Delete
                </button>
              )}
            </div>
          </div>

          {sub.state === 'submitted' && (
            <div className="w-full h-1 rounded-[2px] bg-[var(--color-paper-3)] overflow-hidden">
              <div
                className="h-full w-2/3 animate-pulse"
                style={{ backgroundColor: 'var(--color-accent)' }}
              />
            </div>
          )}
        </header>

        {/* Structured Detection Summary Ledger */}
        <SummaryStrip summary={summary} />

        {/* Split-Pane Workbench: File Tree (4 cols) + File Inspector (8 cols) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <aside className="lg:col-span-4 min-w-0 g-surface overflow-hidden lg:sticky lg:top-16">
            <div className="g-panel-header">
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                File tree
              </h2>
              <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                {fileCount} {fileCount === 1 ? 'file' : 'files'}
              </span>
            </div>
            <div className="divide-y divide-[var(--color-rule)] max-h-[72vh] overflow-y-auto py-1">
              {treeNodes.map((node, idx) => (
                <FileTreeRow
                  key={`${node.sha256}-${idx}`}
                  node={node}
                  selectedSha={selectedSha}
                  onSelect={(sha, name) => {
                    setSelectedSha(sha);
                    setSelectedName(name);
                  }}
                />
              ))}
            </div>
          </aside>

          <div className="lg:col-span-8 min-w-0">
            {selectedSha ? (
              <FileInspector
                sha256={selectedSha}
                fileName={
                  selectedName ||
                  sub.files.find((f) => f.sha256 === selectedSha)?.name ||
                  selectedSha.slice(0, 16)
                }
                fileInfo={selectedFileInfo}
                results={selectedResults}
                errors={selectedErrors}
                onSelectFile={(sha) => {
                  setSelectedSha(sha);
                  setSelectedName(undefined);
                }}
              />
            ) : (
              <div className="g-surface p-12 text-center text-xs text-[var(--color-muted)]">
                Select a file in the File Tree to inspect analysis results, hex bytes, and strings.
              </div>
            )}
          </div>
        </div>

        <ConfirmModal
          open={deleteOpen}
          onClose={() => setDeleteOpen(false)}
          onConfirm={handleDelete}
          title="Delete Submission"
          confirmLabel={deleting ? 'Deleting…' : 'Delete submission'}
          busy={deleting}
          message={
            <>
              Permanently delete submission{' '}
              <span className="font-mono font-semibold text-[var(--color-ink)]">{sub.sid}</span>{' '}
              with its results and files? Files that another submission, a transfer, or an external share
              uses are kept.{isAdmin ? '' : ' So are files that raised an alert.'} This cannot be undone.
            </>
          }
        />
      </div>
    </HighlightProvider>
  );
}
