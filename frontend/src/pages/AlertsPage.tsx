import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Bug,
  CheckCircle2,
  ExternalLink,
  Plus,
  RefreshCw,
  Search,
  Tag as TagIcon,
  UserCheck,
  X,
} from 'lucide-react';
import { alertApi } from '../api/client';
import type { Alert, AlertPriority, AlertStatistics, AlertStatus } from '../api/types';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { SlideOver } from '../components/Modal';
import { VerdictBadge } from '../components/VerdictBadge';

const STATUSES: AlertStatus[] = ['ASSESS', 'TRIAGED', 'MALICIOUS', 'NON-MALICIOUS'];
const PRIORITIES: AlertPriority[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function priorityBadgeClass(p?: string | null): string {
  switch (p) {
    case 'CRITICAL':
      return 'bg-red-600/15 text-red-600 dark:text-red-400 border-red-500/30';
    case 'HIGH':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    case 'MEDIUM':
      return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30';
    case 'LOW':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    default:
      return 'bg-slate-200/70 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-300 dark:border-slate-700';
  }
}

function statusBadgeClass(s?: string | null): string {
  switch (s) {
    case 'MALICIOUS':
      return 'bg-red-600 text-white';
    case 'NON-MALICIOUS':
      return 'bg-emerald-600 text-white';
    case 'TRIAGED':
      return 'bg-sky-600 text-white';
    default:
      return 'bg-slate-600 text-white';
  }
}

function getMaliciousVotes(a: Alert): string[] {
  if (Array.isArray(a.verdict_malicious)) return a.verdict_malicious;
  if (a.verdict && typeof a.verdict === 'object' && Array.isArray(a.verdict.malicious)) {
    return a.verdict.malicious;
  }
  return [];
}

function getNonMaliciousVotes(a: Alert): string[] {
  if (Array.isArray(a.verdict_non_malicious)) return a.verdict_non_malicious;
  if (a.verdict && typeof a.verdict === 'object' && Array.isArray(a.verdict.non_malicious)) {
    return a.verdict.non_malicious;
  }
  return [];
}

export function AlertsPage() {
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<AlertStatistics | null>(null);
  const [loading, setLoading] = useState(true);

  // Filters
  const [queryInput, setQueryInput] = useState('');
  const [q, setQ] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('');

  // Selection & Batch
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [batchLabel, setBatchLabel] = useState('');

  // Drawer detail
  const [activeAlert, setActiveAlert] = useState<Alert | null>(null);
  const [newLabel, setNewLabel] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [listRes, statsRes] = await Promise.allSettled([
        alertApi.list({
          q: q || undefined,
          status: statusFilter || undefined,
          priority: priorityFilter || undefined,
          verdict: verdictFilter || undefined,
          rows: 50,
          offset: 0,
        }),
        alertApi.statistics(),
      ]);

      if (listRes.status === 'fulfilled') {
        setAlerts(listRes.value.items ?? []);
        setTotal(listRes.value.total ?? (listRes.value.items?.length ?? 0));
      }
      if (statsRes.status === 'fulfilled') {
        setStats(statsRes.value);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load alerts');
    } finally {
      setLoading(false);
    }
  }, [q, statusFilter, priorityFilter, verdictFilter, toast]);

  useEffect(() => {
    void load();
  }, [load]);

  // Open alert from ?id=... query parameter
  useEffect(() => {
    const id = searchParams.get('id');
    if (id) {
      alertApi
        .get(id)
        .then(setActiveAlert)
        .catch(() => {
          // ignore
        });
    }
  }, [searchParams]);

  const refreshActiveAlert = async (alertId: string) => {
    try {
      const fresh = await alertApi.get(alertId);
      setActiveAlert(fresh);
      setAlerts((prev) => prev.map((a) => (a.alert_id === alertId ? fresh : a)));
    } catch {
      void load();
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    if (selectedIds.size === alerts.length) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(alerts.map((a) => a.alert_id)));
    }
  };

  const runBatch = async (action: string, value?: unknown) => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      const res = await alertApi.batch(ids, action, value);
      toast.success(`Updated ${res.updated ?? ids.length} alert(s)`);
      setSelectedIds(new Set());
      setBatchLabel('');
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Batch update failed');
    }
  };

  const handleSetStatus = async (alertId: string, status: AlertStatus) => {
    try {
      await alertApi.setStatus(alertId, status);
      toast.success(`Status updated to ${status}`);
      await refreshActiveAlert(alertId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update status');
    }
  };

  const handleSetPriority = async (alertId: string, priority: AlertPriority) => {
    try {
      await alertApi.setPriority(alertId, priority);
      toast.success(`Priority updated to ${priority}`);
      await refreshActiveAlert(alertId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update priority');
    }
  };

  const handleVote = async (alertId: string, verdict: 'malicious' | 'non_malicious') => {
    try {
      await alertApi.setVerdict(alertId, verdict);
      toast.success(`Recorded ${verdict.replace('_', '-')} verdict`);
      await refreshActiveAlert(alertId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to record verdict');
    }
  };

  const handleClaim = async (alertId: string) => {
    try {
      const res = await alertApi.claimOwnership(alertId);
      toast.success(`Ownership claimed by ${res.owner}`);
      await refreshActiveAlert(alertId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to claim ownership');
    }
  };

  const handleAddLabel = async (alertId: string) => {
    const clean = newLabel.trim().toUpperCase();
    if (!clean) return;
    try {
      await alertApi.addLabels(alertId, [clean]);
      setNewLabel('');
      await refreshActiveAlert(alertId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add label');
    }
  };

  const handleRemoveLabel = async (alertId: string, label: string) => {
    try {
      await alertApi.removeLabel(alertId, label);
      await refreshActiveAlert(alertId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove label');
    }
  };

  const closeDrawer = () => {
    setActiveAlert(null);
    if (searchParams.has('id')) {
      searchParams.delete('id');
      setSearchParams(searchParams, { replace: true });
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Alerts & Triage
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Investigate escalated detections, vote verdicts, assign priority, and batch-triage alerts.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Statistics Header Bar */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5">
          <div className="text-[11px] text-slate-500">Total Alerts</div>
          <div className="text-2xl font-bold font-mono tabular-nums mt-1">
            {stats?.total ?? total}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5">
          <div className="text-[11px] text-slate-500">By Status</div>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            {Object.entries(stats?.by_status ?? {}).map(([k, v]) => (
              <span key={k} className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]">
                {k}: <b>{v}</b>
              </span>
            ))}
            {Object.keys(stats?.by_status ?? {}).length === 0 && (
              <span className="text-xs text-slate-400">—</span>
            )}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5">
          <div className="text-[11px] text-slate-500">By Priority</div>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            {Object.entries(stats?.by_priority ?? {}).map(([k, v]) => (
              <span key={k} className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]">
                {k}: <b>{v}</b>
              </span>
            ))}
            {Object.keys(stats?.by_priority ?? {}).length === 0 && (
              <span className="text-xs text-slate-400">—</span>
            )}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5">
          <div className="text-[11px] text-slate-500">By Verdict</div>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            {Object.entries(stats?.by_verdict ?? {}).map(([k, v]) => (
              <span key={k} className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]">
                {k}: <b>{v}</b>
              </span>
            ))}
            {Object.keys(stats?.by_verdict ?? {}).length === 0 && (
              <span className="text-xs text-slate-400">—</span>
            )}
          </div>
        </div>
      </div>

      {/* Filter Controls */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3 flex flex-wrap items-center gap-2.5">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setQ(queryInput.trim());
          }}
          className="relative flex-1 min-w-[220px]"
        >
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            placeholder="Filter alerts (filename, hash, IOC, label)…"
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </form>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs"
        >
          <option value="">All Statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>

        <select
          value={priorityFilter}
          onChange={(e) => setPriorityFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs"
        >
          <option value="">All Priorities</option>
          {PRIORITIES.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>

        <select
          value={verdictFilter}
          onChange={(e) => setVerdictFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs"
        >
          <option value="">All Verdicts</option>
          <option value="malicious">Malicious</option>
          <option value="suspicious">Suspicious</option>
          <option value="info">Info</option>
          <option value="safe">Safe</option>
        </select>
      </div>

      {/* Batch Action Toolbar */}
      {selectedIds.size > 0 && (
        <div className="rounded-xl border border-sky-500/40 bg-sky-500/10 px-4 py-2.5 flex flex-wrap items-center gap-2.5 text-xs">
          <span className="font-semibold text-sky-700 dark:text-sky-300">
            {selectedIds.size} selected
          </span>

          <select
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) void runBatch('status', e.target.value);
              e.target.value = '';
            }}
            className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
          >
            <option value="">Set Status…</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) void runBatch('priority', e.target.value);
              e.target.value = '';
            }}
            className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
          >
            <option value="">Set Priority…</option>
            {PRIORITIES.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>

          <div className="inline-flex items-center gap-1">
            <input
              type="text"
              value={batchLabel}
              onChange={(e) => setBatchLabel(e.target.value)}
              placeholder="Add label…"
              className="w-32 px-2 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
            />
            <button
              type="button"
              onClick={() => batchLabel.trim() && void runBatch('label', batchLabel.trim().toUpperCase())}
              className="px-2.5 py-1 rounded-lg bg-sky-600 text-white font-medium hover:bg-sky-500"
            >
              Add
            </button>
          </div>

          <button
            type="button"
            onClick={() => void runBatch('ownership')}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-sky-500/40 bg-white dark:bg-slate-900 text-sky-700 dark:text-sky-300 font-medium hover:bg-sky-500/10"
          >
            <UserCheck className="w-3.5 h-3.5" /> Claim Ownership
          </button>
        </div>
      )}

      {/* Alerts Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-3 py-3 w-8">
                  <input
                    type="checkbox"
                    checked={alerts.length > 0 && selectedIds.size === alerts.length}
                    onChange={toggleAll}
                    className="rounded border-slate-400"
                  />
                </th>
                <th className="px-3 py-3">Verdict</th>
                <th className="px-3 py-3">Sample & Labels</th>
                <th className="px-3 py-3">Priority</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3">Owner</th>
                <th className="px-3 py-3">Reported</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {alerts.map((al) => {
                const score = al.score ?? al.al?.score ?? 0;
                const checked = selectedIds.has(al.alert_id);
                return (
                  <tr
                    key={al.alert_id}
                    onClick={() => setActiveAlert(al)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition-colors"
                  >
                    <td
                      className="px-3 py-2.5"
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleSelect(al.alert_id);
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {}}
                        className="rounded border-slate-400"
                      />
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <VerdictBadge score={score} compact />
                    </td>
                    <td className="px-3 py-2.5 max-w-md">
                      <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {al.file?.name || al.alert_id}
                      </div>
                      <div className="flex flex-wrap items-center gap-1 mt-1">
                        <span className="font-mono text-[10px] text-slate-400">
                          {al.file?.sha256?.slice(0, 14)}
                        </span>
                        {(al.labels ?? []).slice(0, 4).map((lbl) => (
                          <span
                            key={lbl}
                            className="px-1.5 py-0.2 rounded bg-sky-500/10 text-sky-700 dark:text-sky-300 border border-sky-500/20 font-mono text-[10px]"
                          >
                            {lbl}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded border font-mono text-[11px] font-semibold ${priorityBadgeClass(al.priority)}`}
                      >
                        {al.priority || 'UNSET'}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold ${statusBadgeClass(al.status)}`}
                      >
                        {al.status || 'ASSESS'}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-400 font-mono">
                      {al.owner || '—'}
                    </td>
                    <td className="px-3 py-2.5 text-slate-500 whitespace-nowrap">
                      {formatRelativeTime(al.reporting_ts || al.ts)}
                    </td>
                  </tr>
                );
              })}
              {!loading && alerts.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-slate-500">
                    No alerts match your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Alert Detail Slide-Over Drawer */}
      <SlideOver
        open={activeAlert !== null}
        onClose={closeDrawer}
        title={activeAlert?.file?.name || 'Alert Details'}
        subtitle={activeAlert?.alert_id}
        headerExtra={
          activeAlert && (
            <Link
              to={`/submission/${activeAlert.sid}`}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
            >
              Submission <ExternalLink className="w-3.5 h-3.5" />
            </Link>
          )
        }
      >
        {activeAlert && (
          <div className="space-y-5 text-xs">
            {/* Top Meta & Verdict Voting */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <VerdictBadge score={activeAlert.score ?? activeAlert.al?.score ?? 0} />
                  <ClassificationBadge classification={activeAlert.classification} />
                </div>
                <button
                  type="button"
                  onClick={() => void handleClaim(activeAlert.alert_id)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                >
                  <UserCheck className="w-3.5 h-3.5 text-sky-500" />
                  {activeAlert.owner ? `Owner: ${activeAlert.owner}` : 'Claim Ownership'}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-slate-200/80 dark:border-slate-800">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Status</label>
                  <select
                    value={activeAlert.status || 'ASSESS'}
                    onChange={(e) =>
                      void handleSetStatus(activeAlert.alert_id, e.target.value as AlertStatus)
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-mono"
                  >
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Priority</label>
                  <select
                    value={activeAlert.priority || 'MEDIUM'}
                    onChange={(e) =>
                      void handleSetPriority(activeAlert.alert_id, e.target.value as AlertPriority)
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-mono"
                  >
                    {PRIORITIES.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Analyst Verdict Voting */}
              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-200/80 dark:border-slate-800">
                <span className="text-[11px] text-slate-500 mr-auto">Analyst Verdict Vote:</span>
                <button
                  type="button"
                  onClick={() => void handleVote(activeAlert.alert_id, 'malicious')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600/15 hover:bg-red-600/25 border border-red-500/40 text-red-700 dark:text-red-300 font-semibold"
                >
                  <Bug className="w-3.5 h-3.5" />
                  Malicious ({getMaliciousVotes(activeAlert).length})
                </button>
                <button
                  type="button"
                  onClick={() => void handleVote(activeAlert.alert_id, 'non_malicious')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600/15 hover:bg-emerald-600/25 border border-emerald-500/40 text-emerald-700 dark:text-emerald-300 font-semibold"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Non-Malicious ({getNonMaliciousVotes(activeAlert).length})
                </button>
              </div>
            </div>

            {/* Labels */}
            <div className="space-y-2">
              <h3 className="font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                <TagIcon className="w-3.5 h-3.5 text-sky-500" /> Labels
              </h3>
              <div className="flex flex-wrap gap-1.5">
                {(activeAlert.labels ?? []).map((lbl) => (
                  <span
                    key={lbl}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/30 font-mono text-[11px]"
                  >
                    {lbl}
                    <button
                      type="button"
                      onClick={() => void handleRemoveLabel(activeAlert.alert_id, lbl)}
                      className="hover:text-red-500"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  </span>
                ))}
              </div>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleAddLabel(activeAlert.alert_id);
                }}
                className="flex gap-2"
              >
                <input
                  type="text"
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="Add label (e.g. PHISHING, RANSOMWARE)…"
                  className="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-medium"
                >
                  <Plus className="w-3.5 h-3.5" /> Add
                </button>
              </form>
            </div>

            {/* File Metadata */}
            <div className="space-y-2">
              <h3 className="font-semibold text-slate-700 dark:text-slate-300">File Info</h3>
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800">
                <div className="flex items-center justify-between px-3 py-1.5">
                  <span className="text-slate-500">Type / Size</span>
                  <span className="font-mono">
                    {activeAlert.file?.file_type || activeAlert.file?.type || 'unknown'} •{' '}
                    {bytesToSize(activeAlert.file?.size)}
                  </span>
                </div>
                {(['sha256', 'sha1', 'md5'] as const).map(
                  (h) =>
                    activeAlert.file?.[h] && (
                      <div key={h} className="flex items-center justify-between gap-2 px-3 py-1.5">
                        <span className="text-slate-500 uppercase">{h}</span>
                        <span className="font-mono text-[11px] truncate flex-1 text-right">
                          {activeAlert.file[h]}
                        </span>
                        <CopyButton value={activeAlert.file[h]!} />
                      </div>
                    )
                )}
              </div>
            </div>

            {/* IOCs */}
            {activeAlert.al && (
              <div className="space-y-3">
                <h3 className="font-semibold text-slate-700 dark:text-slate-300">
                  Indicators & Detections
                </h3>
                {(
                  [
                    { label: 'Attribution', items: activeAlert.al.attrib, color: 'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30' },
                    { label: 'YARA', items: activeAlert.al.yara, color: 'bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30' },
                    { label: 'AV / Signatures', items: activeAlert.al.av, color: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30' },
                    {
                      label: 'MITRE ATT&CK',
                      items: [
                        ...(activeAlert.attack_patterns ?? []),
                        ...(activeAlert.al.attack ?? []),
                      ],
                      color: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30',
                    },
                    {
                      label: 'Heuristics',
                      items: activeAlert.heuristics,
                      color: 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30',
                    },
                    { label: 'Behaviors', items: activeAlert.al.behavior, color: 'bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700' },
                    {
                      label: 'Domains',
                      items: [
                        ...(activeAlert.al.domain ?? []),
                        ...(activeAlert.al.domain_static ?? []),
                        ...(activeAlert.al.domain_dynamic ?? []),
                      ],
                      color: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
                    },
                    {
                      label: 'IP Addresses',
                      items: [
                        ...(activeAlert.al.ip ?? []),
                        ...(activeAlert.al.ip_static ?? []),
                        ...(activeAlert.al.ip_dynamic ?? []),
                      ],
                      color: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30',
                    },
                    {
                      label: 'URLs / URIs',
                      items: [
                        ...(activeAlert.al.uri ?? []),
                        ...(activeAlert.al.uri_static ?? []),
                        ...(activeAlert.al.uri_dynamic ?? []),
                      ],
                      color: 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30',
                    },
                  ] as Array<{ label: string; items?: string[]; color: string }>
                )
                  .filter((g) => g.items && g.items.length > 0)
                  .map((group) => (
                    <div key={group.label} className="space-y-1">
                      <div className="text-[11px] font-medium text-slate-500">{group.label}</div>
                      <div className="flex flex-wrap gap-1.5">
                        {Array.from(new Set(group.items)).map((val) => (
                          <span
                            key={val}
                            className={`px-2 py-0.5 rounded border font-mono text-[11px] break-all ${group.color}`}
                          >
                            {val}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
              </div>
            )}

            {/* Event Audit Log */}
            <div className="space-y-2">
              <h3 className="font-semibold text-slate-700 dark:text-slate-300">Event Audit Log</h3>
              {activeAlert.events && activeAlert.events.length > 0 ? (
                <ol className="space-y-2 border-l border-slate-200 dark:border-slate-800 pl-3 ml-1">
                  {activeAlert.events.map((ev, idx) => (
                    <li key={idx} className="space-y-0.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-800 dark:text-slate-200">
                          {ev.entity_name || ev.entity_id || 'system'}
                          {ev.action ? ` — ${ev.action}` : ''}
                        </span>
                        <span className="font-mono text-[10px] text-slate-400">
                          {formatTimestamp(ev.ts)}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {ev.status && `Status: ${ev.status} `}
                        {ev.priority && `Priority: ${ev.priority} `}
                        {ev.labels && ev.labels.length > 0 && `+Labels: ${ev.labels.join(', ')} `}
                        {ev.details}
                      </div>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="text-slate-500">No audit events recorded yet.</p>
              )}
            </div>
          </div>
        )}
      </SlideOver>
    </div>
  );
}
