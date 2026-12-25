import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Bug,
  CheckCircle2,
  ExternalLink,
  Plus,
  RefreshCw,
  Search,
  UserCheck,
  X,
  Download,
} from 'lucide-react';
import { alertApi } from '../api/client';
import type { Alert, AlertPriority, AlertStatistics, AlertStatus } from '../api/types';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { SlideOver } from '../components/Modal';
import { VerdictBadge } from '../components/VerdictBadge';
import { Field } from '../components/Field';
import { useAuth } from '../context/AuthContext';
import { useConfirm } from '../hooks/useConfirm';
import { useLiveReload } from '../hooks/useLiveReload';

const STATUSES: AlertStatus[] = ['ASSESS', 'TRIAGED', 'MALICIOUS', 'NON-MALICIOUS'];
const PRIORITIES: AlertPriority[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function priorityBadgeClass(p?: string | null): string {
  switch (p) {
    case 'CRITICAL':
      return 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] border-[var(--verdict-critical-rule)]';
    case 'HIGH':
      return 'bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)] border-[var(--verdict-malicious-rule)]';
    case 'MEDIUM':
      return 'bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] border-[var(--verdict-suspicious-rule)]';
    case 'LOW':
      return 'bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] border-[var(--verdict-safe-rule)]';
    default:
      return 'bg-[var(--color-paper-inset)] text-[var(--color-muted)] border-[var(--color-rule)]';
  }
}

function statusBadgeClass(s?: string | null): string {
  switch (s) {
    case 'MALICIOUS':
      return 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] border-[var(--verdict-critical-rule)]';
    case 'NON-MALICIOUS':
      return 'bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] border-[var(--verdict-safe-rule)]';
    case 'TRIAGED':
      return 'bg-[var(--verdict-info-bg)] text-[var(--verdict-info)] border-[var(--verdict-info-rule)]';
    default:
      return 'bg-[var(--color-paper-3)] text-[var(--color-ink-2)] border-[var(--color-rule-strong)]';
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
  const { user } = useAuth();
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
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

  useLiveReload('alert', load);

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

  const handleClaim = async (alert: Alert) => {
    const alertId = alert.alert_id;
    if (
      alert.owner &&
      alert.owner !== user?.username &&
      !(await confirm({
        title: 'Take over this alert?',
        confirmLabel: 'Take over',
        variant: 'primary',
        message: (
          <>
            <strong>{alert.owner}</strong> is working on it. You become its owner instead.
          </>
        ),
      }))
    ) {
      return;
    }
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

  const statusEntries = Object.entries(stats?.by_status ?? {});
  const priorityEntries = Object.entries(stats?.by_priority ?? {});
  const verdictEntries = Object.entries(stats?.by_verdict ?? {});

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            Alerts & triage
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Review escalated detections, verdicts, and alert queues.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="g-btn-secondary"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
          Refresh
        </button>
      </div>

      {/* Compact Hairline-Divided Alert Telemetry Strip */}
      <div className="g-surface grid grid-cols-1 md:grid-cols-12 divide-y md:divide-y-0 md:divide-x divide-[var(--color-rule)]">
        <div className="md:col-span-2 px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            Total
          </div>
          <div className="text-2xl font-bold tabular-nums text-[var(--color-ink)] mt-0.5">
            {(stats?.total ?? total).toLocaleString()}
          </div>
        </div>

        <div className="md:col-span-4 px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            By status
          </div>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            {statusEntries.map(([k, v]) => (
              <span
                key={k}
                className="inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[10px] font-medium tabular-nums text-[var(--color-ink-2)]"
              >
                <span>{k}</span>
                <span className="font-semibold text-[var(--color-ink)]">{v}</span>
              </span>
            ))}
            {statusEntries.length === 0 && (
              <span className="text-xs text-[var(--color-muted)]">—</span>
            )}
          </div>
        </div>

        <div className="md:col-span-3 px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            By priority
          </div>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            {priorityEntries.map(([k, v]) => (
              <span
                key={k}
                className={`inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-medium tabular-nums ${priorityBadgeClass(k)}`}
              >
                <span>{k}</span>
                <span className="font-semibold">{v}</span>
              </span>
            ))}
            {priorityEntries.length === 0 && (
              <span className="text-xs text-[var(--color-muted)]">—</span>
            )}
          </div>
        </div>

        <div className="md:col-span-3 px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            By verdict
          </div>
          <div className="flex flex-wrap gap-1.5 mt-1.5">
            {verdictEntries.map(([k, v]) => (
              <span
                key={k}
                className="inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[10px] font-medium tabular-nums text-[var(--color-ink-2)]"
              >
                <span className="uppercase">{k}</span>
                <span className="font-semibold text-[var(--color-ink)]">{v}</span>
              </span>
            ))}
            {verdictEntries.length === 0 && (
              <span className="text-xs text-[var(--color-muted)]">—</span>
            )}
          </div>
        </div>
      </div>

      {/* Filter Controls */}
      <div className="g-surface p-2.5 flex flex-wrap items-center gap-2">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setQ(queryInput.trim());
          }}
          className="relative flex-1 min-w-[220px]"
        >
          <Search
            className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
            strokeWidth={1.75}
          />
          <input
            type="text"
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            aria-label="Filter alerts"
            placeholder="Filter alerts (filename, hash, IOC, label)…"
            className="g-input pl-9!"
          />
        </form>

        <select
          aria-label="Status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="g-input w-auto! min-w-[136px] text-xs"
        >
          <option value="">All Statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>

        <select
          aria-label="Priority"
          value={priorityFilter}
          onChange={(e) => setPriorityFilter(e.target.value)}
          className="g-input w-auto! min-w-[136px] text-xs"
        >
          <option value="">All Priorities</option>
          {PRIORITIES.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>

        <select
          aria-label="Verdict"
          value={verdictFilter}
          onChange={(e) => setVerdictFilter(e.target.value)}
          className="g-input w-auto! min-w-[130px] text-xs"
        >
          <option value="">All Verdicts</option>
          <option value="malicious">Malicious</option>
          <option value="suspicious">Suspicious</option>
          <option value="info">Info</option>
          <option value="safe">Safe</option>
        </select>
      </div>

      {/* Inline Batch Action Bar */}
      {selectedIds.size > 0 && (
        <div className="rounded-[var(--radius-sm)] border border-[var(--color-accent)] bg-[var(--color-accent-soft)] px-3.5 py-2 flex flex-wrap items-center gap-2 text-xs">
          <span className="font-semibold tabular-nums text-[var(--color-accent)] mr-1">
            {selectedIds.size} selected
          </span>

          <select
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) void runBatch('status', e.target.value);
              e.target.value = '';
            }}
            className="g-input h-8! w-auto! text-xs"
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
            className="g-input h-8! w-auto! text-xs"
          >
            <option value="">Set Priority…</option>
            {PRIORITIES.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>

          <div className="inline-flex items-center gap-1.5">
            <input
              type="text"
              value={batchLabel}
              onChange={(e) => setBatchLabel(e.target.value)}
              placeholder="Add label…"
              className="g-input h-8! w-36! text-xs"
            />
            <button
              type="button"
              onClick={() => batchLabel.trim() && void runBatch('label', batchLabel.trim().toUpperCase())}
              className="g-btn-primary h-8! px-3!"
            >
              Add
            </button>
          </div>

          <button
            type="button"
            onClick={() => void runBatch('ownership')}
            className="g-btn-secondary h-8!"
          >
            <UserCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
            Claim ownership
          </button>

          <button
            type="button"
            onClick={() => setSelectedIds(new Set())}
            className="g-btn-ghost ml-auto"
          >
            Clear
          </button>
        </div>
      )}

      {/* Alerts Ledger Table */}
      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-3 py-2.5 w-9">
                  <input
                    type="checkbox"
                    checked={alerts.length > 0 && selectedIds.size === alerts.length}
                    onChange={toggleAll}
                    aria-label="Select all alerts"
                    className="accent-[var(--color-accent)] cursor-pointer"
                  />
                </th>
                <th className="px-3 py-2.5 font-medium">Verdict</th>
                <th className="px-3 py-2.5 font-medium">Sample & labels</th>
                <th className="px-3 py-2.5 font-medium">Priority</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="px-3 py-2.5 font-medium">Owner</th>
                <th className="px-3 py-2.5 font-medium text-right">Reported</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {alerts.map((al) => {
                const score = al.score ?? al.al?.score ?? 0;
                const checked = selectedIds.has(al.alert_id);
                return (
                  <tr
                    key={al.alert_id}
                    onClick={() => setActiveAlert(al)}
                    className={`g-row-hover cursor-pointer ${
                      checked ? 'bg-[var(--color-accent-soft)]' : ''
                    }`}
                  >
                    <td
                      className="px-3 py-2.5 align-middle"
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleSelect(al.alert_id);
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {}}
                        aria-label={`Select alert ${al.alert_id}`}
                        className="accent-[var(--color-accent)] cursor-pointer"
                      />
                    </td>
                    <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                      <VerdictBadge score={score} compact />
                    </td>
                    <td className="px-3 py-2.5 align-middle max-w-md">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setActiveAlert(al);
                        }}
                        className="block max-w-full font-semibold text-left text-[var(--color-ink)] truncate cursor-pointer hover:underline"
                      >
                        {al.file?.name || al.alert_id}
                      </button>
                      <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                        <span className="font-mono text-[10px] text-[var(--color-muted)]">
                          {al.file?.sha256?.slice(0, 14)}
                        </span>
                        {(al.labels ?? []).slice(0, 4).map((lbl) => (
                          <span
                            key={lbl}
                            className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] text-[10px] font-medium leading-none"
                          >
                            {lbl}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                      <span
                        className={`inline-flex px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold uppercase ${priorityBadgeClass(al.priority)}`}
                      >
                        {al.priority || 'UNSET'}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                      <span
                        className={`inline-flex px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold uppercase ${statusBadgeClass(al.status)}`}
                      >
                        {al.status || 'ASSESS'}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 align-middle text-[var(--color-ink-2)] whitespace-nowrap">
                      {al.owner || '—'}
                    </td>
                    <td className="px-3 py-2.5 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                      {formatRelativeTime(al.reporting_ts || al.ts)}
                    </td>
                  </tr>
                );
              })}
              {!loading && alerts.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-[var(--color-muted)]">
                    No alerts match your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Alert Investigation SlideOver Drawer */}
      <SlideOver
        open={activeAlert !== null}
        onClose={closeDrawer}
        title={activeAlert?.file?.name || 'Alert Details'}
        subtitle={activeAlert?.alert_id}
        headerExtra={
          activeAlert && (
            <Link
              to={`/submission/${activeAlert.sid}`}
              className="g-btn-primary h-7! px-2.5! text-xs!"
            >
              Submission <ExternalLink className="w-3.5 h-3.5" strokeWidth={1.75} />
            </Link>
          )
        }
      >
        {activeAlert && (
          <div className="divide-y divide-[var(--color-rule)] text-xs -my-1">
            {/* Section 1: Verdict, Status, Priority, Ownership & Analyst Voting */}
            <section className="pb-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <VerdictBadge score={activeAlert.score ?? activeAlert.al?.score ?? 0} />
                  <ClassificationBadge classification={activeAlert.classification} />
                </div>
                <a
                  href={`/api/v4/intel/stix/alert/${encodeURIComponent(activeAlert.alert_id)}`}
                  download={`gantry-alert-${activeAlert.alert_id}.stix.json`}
                  className="g-btn-secondary h-7! px-2.5! text-xs! ml-auto"
                  title="For threat intelligence platforms (STIX 2.1)"
                >
                  <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                  STIX
                </a>
                <button
                  type="button"
                  onClick={() => void handleClaim(activeAlert)}
                  className="g-btn-secondary h-7! px-2.5! text-xs!"
                >
                  <UserCheck className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
                  {activeAlert.owner ? `Owner: ${activeAlert.owner}` : 'Claim ownership'}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="Status" compact>
                  <select
                    value={activeAlert.status || ''}
                    onChange={(e) =>
                      void handleSetStatus(activeAlert.alert_id, e.target.value as AlertStatus)
                    }
                    className="g-input text-xs"
                  >
                    {!activeAlert.status && <option value="">Not set</option>}
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Priority" compact>
                  <select
                    value={activeAlert.priority || ''}
                    onChange={(e) =>
                      void handleSetPriority(activeAlert.alert_id, e.target.value as AlertPriority)
                    }
                    className="g-input text-xs"
                  >
                    {!activeAlert.priority && <option value="">Not set</option>}
                    {PRIORITIES.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-[11px] font-medium text-[var(--color-muted)] mr-auto">
                  Analyst verdict vote
                </span>
                <button
                  type="button"
                  onClick={() => void handleVote(activeAlert.alert_id, 'malicious')}
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] text-xs font-semibold tabular-nums cursor-pointer transition-colors duration-[140ms] hover:bg-[var(--verdict-critical-rule)] whitespace-nowrap"
                >
                  <Bug className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Malicious ({getMaliciousVotes(activeAlert).length})
                </button>
                <button
                  type="button"
                  onClick={() => void handleVote(activeAlert.alert_id, 'non_malicious')}
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-[var(--radius-sm)] border border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] text-xs font-semibold tabular-nums cursor-pointer transition-colors duration-[140ms] hover:bg-[var(--verdict-safe-rule)] whitespace-nowrap"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Non-Malicious ({getNonMaliciousVotes(activeAlert).length})
                </button>
              </div>
            </section>

            {/* Section 2: Labels */}
            <section className="py-5 space-y-2.5">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Labels
              </h3>
              {(activeAlert.labels ?? []).length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {(activeAlert.labels ?? []).map((lbl) => (
                    <span
                      key={lbl}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-ink)] text-[11px] font-medium"
                    >
                      {lbl}
                      <button
                        type="button"
                        onClick={() => void handleRemoveLabel(activeAlert.alert_id, lbl)}
                        aria-label={`Remove label ${lbl}`}
                        className="text-[var(--color-muted)] hover:text-[var(--verdict-critical)] cursor-pointer transition-colors duration-[140ms]"
                      >
                        <X className="w-3 h-3" strokeWidth={1.75} />
                      </button>
                    </span>
                  ))}
                </div>
              )}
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
                  className="g-input flex-1 text-xs"
                />
                <button type="submit" className="g-btn-primary">
                  <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Add
                </button>
              </form>
            </section>

            {/* Section 3: File Hashes & Info */}
            <section className="py-5 space-y-2.5">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                File hashes & metadata
              </h3>
              <div className="g-surface-inset divide-y divide-[var(--color-rule)]">
                <div className="flex items-center justify-between gap-2 px-3 py-2">
                  <span className="text-[11px] font-medium text-[var(--color-muted)]">
                    Type / size
                  </span>
                  <span className="text-[11px] font-medium tabular-nums text-[var(--color-ink)]">
                    {activeAlert.file?.file_type || activeAlert.file?.type || 'unknown'} ·{' '}
                    {bytesToSize(activeAlert.file?.size)}
                  </span>
                </div>
                {(['sha256', 'sha1', 'md5'] as const).map(
                  (h) =>
                    activeAlert.file?.[h] && (
                      <div key={h} className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-[10px] font-semibold uppercase text-[var(--color-muted)] shrink-0">
                          {h}
                        </span>
                        <span className="font-mono text-[11px] text-[var(--color-ink)] truncate flex-1 text-right">
                          {activeAlert.file[h]}
                        </span>
                        <CopyButton value={activeAlert.file[h]!} />
                      </div>
                    )
                )}
              </div>
            </section>

            {/* Section 4: Attribution / YARA / ATT&CK / Heuristics / Behaviors / Network */}
            {activeAlert.al && (
              <section className="py-5 space-y-3">
                <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  Indicators & detections
                </h3>
                {(
                  [
                    {
                      label: 'Attribution',
                      items: activeAlert.al.attrib,
                      chipClass:
                        'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]',
                    },
                    {
                      label: 'YARA',
                      items: activeAlert.al.yara,
                      chipClass:
                        'border-[var(--verdict-malicious-rule)] bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)]',
                    },
                    {
                      label: 'AV / Signatures',
                      items: activeAlert.al.av,
                      chipClass:
                        'border-[var(--verdict-malicious-rule)] bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)]',
                    },
                    {
                      label: 'MITRE ATT&CK',
                      items: [
                        ...(activeAlert.attack_patterns ?? []),
                        ...(activeAlert.al.attack ?? []),
                      ],
                      chipClass:
                        'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
                    },
                    {
                      label: 'Heuristics',
                      items: activeAlert.heuristics,
                      chipClass:
                        'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
                    },
                    {
                      label: 'Behaviors',
                      items: activeAlert.al.behavior,
                      chipClass:
                        'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)]',
                    },
                    {
                      label: 'Domains',
                      items: [
                        ...(activeAlert.al.domain ?? []),
                        ...(activeAlert.al.domain_static ?? []),
                        ...(activeAlert.al.domain_dynamic ?? []),
                      ],
                      chipClass:
                        'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink)]',
                    },
                    {
                      label: 'IP Addresses',
                      items: [
                        ...(activeAlert.al.ip ?? []),
                        ...(activeAlert.al.ip_static ?? []),
                        ...(activeAlert.al.ip_dynamic ?? []),
                      ],
                      chipClass:
                        'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink)]',
                    },
                    {
                      label: 'URLs / URIs',
                      items: [
                        ...(activeAlert.al.uri ?? []),
                        ...(activeAlert.al.uri_static ?? []),
                        ...(activeAlert.al.uri_dynamic ?? []),
                      ],
                      chipClass:
                        'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink)]',
                    },
                  ] as Array<{ label: string; items?: string[]; chipClass: string }>
                )
                  .filter((g) => g.items && g.items.length > 0)
                  .map((group) => (
                    <div key={group.label} className="space-y-1.5">
                      <div className="text-[11px] font-medium text-[var(--color-ink-2)]">
                        {group.label}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {Array.from(new Set(group.items)).map((val) => (
                          <span
                            key={val}
                            className={`px-2 py-0.5 rounded-[var(--radius-xs)] border text-[11px] break-all ${group.chipClass}`}
                          >
                            {val}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
              </section>
            )}

            {/* Section 5: Event Audit Log */}
            <section className="pt-5 space-y-2.5">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Event audit log
              </h3>
              {activeAlert.events && activeAlert.events.length > 0 ? (
                <ol className="space-y-2.5 border-l border-[var(--color-rule-strong)] pl-3.5 ml-1">
                  {activeAlert.events.map((ev, idx) => (
                    <li key={idx} className="space-y-0.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[var(--color-ink)]">
                          {ev.entity_name || ev.entity_id || 'system'}
                          {ev.action ? ` — ${ev.action}` : ''}
                        </span>
                        <span className="text-[10px] tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                          {formatTimestamp(ev.ts)}
                        </span>
                      </div>
                      <div className="text-[11px] text-[var(--color-ink-2)]">
                        {ev.status && `Status: ${ev.status} `}
                        {ev.priority && `Priority: ${ev.priority} `}
                        {ev.labels && ev.labels.length > 0 && `+Labels: ${ev.labels.join(', ')} `}
                        {ev.details}
                      </div>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="text-[var(--color-muted)]">No audit events recorded yet.</p>
              )}
            </section>
          </div>
        )}
      </SlideOver>
      {confirmDialog}
    </div>
  );
}
