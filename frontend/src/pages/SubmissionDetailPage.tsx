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
  FolderTree,
  Loader2,
  Radio,
  RotateCcw,
  ShieldAlert,
  Tag as TagIcon,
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
} from '../api/types';
import {
  bytesToSize,
  downloadJsonFile,
  formatTimestamp,
  getFileTypeLabel,
  normalizeTreeNodeNames,
} from '../lib/format';
import { getVerdictMeta } from '../lib/verdict';
import { useWebSocket } from '../hooks/useWebSocket';
import { HighlightProvider, useHighlight } from '../context/HighlightContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { FileInspector } from '../components/FileInspector';
import { SubmissionStateBadge, VerdictBadge } from '../components/VerdictBadge';

function normalizeChildren(children?: FileTreeNode[] | Record<string, FileTreeNode>): FileTreeNode[] {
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

  return (
    <div>
      <div
        onClick={() => onSelect(node.sha256, displayName)}
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
        className={`flex items-center gap-1.5 pr-2 py-1.5 rounded-lg cursor-pointer text-xs transition-colors ${
          isSelected
            ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/35'
            : highlighted
              ? 'bg-amber-500/15 border border-amber-500/40 text-slate-900 dark:text-slate-100'
              : 'hover:bg-slate-100 dark:hover:bg-slate-800/70 border border-transparent text-slate-700 dark:text-slate-300'
        }`}
      >
        {children.length > 0 ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setExpanded((v) => !v);
            }}
            className="p-0.5 text-slate-400 hover:text-slate-800 dark:hover:text-slate-100"
          >
            {expanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          </button>
        ) : (
          <span className="w-4 shrink-0" />
        )}

        {typeLabel.startsWith('code/') || typeLabel.startsWith('executable/') ? (
          <FileCode className="w-3.5 h-3.5 text-sky-500 shrink-0" />
        ) : (
          <FileIcon className="w-3.5 h-3.5 text-slate-400 shrink-0" />
        )}

        <div className="min-w-0 flex-1">
          <div className="font-medium truncate" title={names.join(' | ')}>
            {displayName}
          </div>
          <div className="text-[10px] font-mono text-slate-400 truncate">
            {typeLabel} • {bytesToSize(node.size)}
          </div>
        </div>

        <VerdictBadge score={node.score} compact className="shrink-0" />
      </div>

      {expanded && children.length > 0 && (
        <div className="border-l border-slate-200 dark:border-slate-800 ml-3.5">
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

function SummaryStrip({ summary }: { summary: ExtractedSummary }) {
  const { isHighlighted, toggleHighlight, clearHighlights, hasHighlights } = useHighlight();

  if (
    summary.attacks.length === 0 &&
    summary.heuristics.length === 0 &&
    summary.tags.length === 0
  ) {
    return null;
  }

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          Detection Summary (Click any chip to highlight matching files & sections)
        </span>
        {hasHighlights && (
          <button
            type="button"
            onClick={clearHighlights}
            className="inline-flex items-center gap-1 text-xs text-sky-600 dark:text-sky-400 hover:underline"
          >
            <X className="w-3.5 h-3.5" /> Clear highlight
          </button>
        )}
      </div>

      {summary.attacks.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-semibold text-slate-500 mr-1">MITRE ATT&CK:</span>
          {summary.attacks.map((a) => {
            const key = `attack__${a.id}`;
            return (
              <button
                key={a.id}
                type="button"
                onClick={() => toggleHighlight(key)}
                className={`px-2 py-0.5 rounded border text-[11px] font-mono transition-colors ${
                  isHighlighted(key)
                    ? 'bg-sky-600 text-white border-sky-500'
                    : 'border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300'
                }`}
              >
                {a.label}
              </button>
            );
          })}
        </div>
      )}

      {summary.heuristics.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-semibold text-slate-500 mr-1">Heuristics:</span>
          {summary.heuristics.slice(0, 14).map((h) => {
            const key = `heuristic__${h.id}`;
            const meta = getVerdictMeta(h.score);
            return (
              <button
                key={h.id}
                type="button"
                onClick={() => toggleHighlight(key)}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono transition-colors ${
                  isHighlighted(key) ? 'bg-sky-600 text-white border-sky-500' : meta.softClass
                }`}
              >
                <ShieldAlert className="w-3 h-3" />
                {h.id}: {h.name} ({h.score})
              </button>
            );
          })}
        </div>
      )}

      {summary.tags.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-semibold text-slate-500 mr-1">Tags:</span>
          {summary.tags.slice(0, 20).map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => toggleHighlight(t.key)}
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono transition-colors ${
                isHighlighted(t.key)
                  ? 'bg-sky-600 text-white border-sky-500'
                  : 'border-slate-200 dark:border-slate-700 bg-slate-100/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:border-sky-400'
              }`}
            >
              <TagIcon className="w-2.5 h-2.5 opacity-60" />
              <span className="opacity-65">{t.type}:</span>
              <span className="truncate max-w-[180px]">{t.value}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function SubmissionDetailPage() {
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

  const handleDelete = async () => {
    if (!sid || !window.confirm(`Delete submission ${sid}?`)) return;
    try {
      await submissionApi.delete(sid);
      toast.success(`Deleted ${sid}`);
      navigate('/submissions');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  if (loading) {
    return (
      <div className="py-20 flex flex-col items-center justify-center gap-3 text-slate-500">
        <Loader2 className="w-6 h-6 animate-spin text-sky-500" />
        <span className="text-xs font-mono">Loading submission {sid}…</span>
      </div>
    );
  }

  if (error || !full) {
    return (
      <div className="rounded-xl border border-red-300 dark:border-red-900 bg-red-50/70 dark:bg-red-950/30 p-6 text-center space-y-3">
        <p className="text-sm font-semibold text-red-700 dark:text-red-300">
          {error || 'Submission not found'}
        </p>
        <Link
          to="/submissions"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Submissions
        </Link>
      </div>
    );
  }

  const sub = full.submission;
  const verdictMeta = getVerdictMeta(sub.max_score);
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

  return (
    <HighlightProvider highlightMap={summary.highlightMap}>
      <div className="space-y-4">
        {/* Verdict Summary Header */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 lg:p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-4 min-w-0">
              <div
                className={`rounded-xl px-4 py-3 text-center shrink-0 border ${verdictMeta.softClass}`}
              >
                <div className="text-2xl font-bold font-mono tabular-nums leading-none">
                  {sub.max_score}
                </div>
                <div className="text-[10px] font-mono uppercase tracking-wider mt-1 font-semibold">
                  {verdictMeta.label}
                </div>
              </div>

              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-base lg:text-lg font-bold text-slate-900 dark:text-white break-words">
                    {sub.params?.description || sub.files?.[0]?.name || sub.sid}
                  </h1>
                  <ClassificationBadge classification={sub.classification} />
                  <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                  {sub.state === 'submitted' && (
                    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-mono bg-sky-500/15 text-sky-500 border border-sky-500/30">
                      <Radio className="w-3 h-3 animate-pulse" />
                      WS {wsStatus} ({liveEventsCount})
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                  <span className="inline-flex items-center gap-1 font-mono">
                    SID: <span className="text-slate-800 dark:text-slate-200">{sub.sid}</span>
                    <CopyButton value={sub.sid} />
                  </span>
                  {sub.params?.submitter && <span>Submitter: {sub.params.submitter}</span>}
                  <span>Submitted: {formatTimestamp(sub.times?.submitted)}</span>
                  {sub.times?.completed && (
                    <span>Completed: {formatTimestamp(sub.times.completed)}</span>
                  )}
                  <span>Files: {sub.file_count}</span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => void handleResubmit()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Resubmit
              </button>
              <button
                type="button"
                onClick={() => downloadJsonFile(`gantry-submission-${sub.sid}.json`, full)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <FileJson className="w-3.5 h-3.5" /> Export JSON
              </button>
              <button
                type="button"
                onClick={() => void handleExportOntology()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Download className="w-3.5 h-3.5" /> Ontology
              </button>
              <button
                type="button"
                onClick={() => void handleDelete()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-red-300 dark:border-red-800 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
              >
                <Trash2 className="w-3.5 h-3.5" /> Delete
              </button>
            </div>
          </div>

          {sub.state === 'submitted' && (
            <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div className="h-full w-2/3 bg-sky-500 animate-pulse rounded-full" />
            </div>
          )}
        </div>

        {/* Detection Summary Strip */}
        <SummaryStrip summary={summary} />

        {/* Split-Pane Workspace: Interactive File Tree (left) + File Inspector (right) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <div className="lg:col-span-4 xl:col-span-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden lg:sticky lg:top-20">
            <div className="px-3.5 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
                <FolderTree className="w-4 h-4 text-sky-500" />
                File Tree
              </div>
              <span className="font-mono text-[11px] text-slate-500">
                {Object.keys(full.files ?? {}).length || sub.file_count} files
              </span>
            </div>
            <div className="p-2 max-h-[70vh] overflow-y-auto space-y-0.5">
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
          </div>

          <div className="lg:col-span-8 xl:col-span-9 min-w-0">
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
              <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-800 p-12 text-center text-sm text-slate-500">
                Select a file in the File Tree to inspect analysis results, hex bytes, and strings.
              </div>
            )}
          </div>
        </div>
      </div>
    </HighlightProvider>
  );
}
