import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Loader2, RefreshCw, Upload } from 'lucide-react';
import { alertApi, serviceApi, submissionApi, systemApi } from '../api/client';
import type { Alert, ServiceSpec, Submission, SystemStatusResponse, VerdictKey } from '../api/types';
import { scoreToVerdict } from '../lib/verdict';
import { bytesToSize, formatRelativeTime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import type { VerdictDistributionData } from '../components/Charts';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { SubmissionStateBadge, VerdictBadge } from '../components/VerdictBadge';

const VERDICT_TIERS: Array<{ key: VerdictKey; label: string; colorVar: string }> = [
  { key: 'highly_malicious', label: 'Critical', colorVar: 'var(--verdict-critical)' },
  { key: 'malicious', label: 'Malicious', colorVar: 'var(--verdict-malicious)' },
  { key: 'suspicious', label: 'Suspicious', colorVar: 'var(--verdict-suspicious)' },
  { key: 'info', label: 'Info', colorVar: 'var(--verdict-info)' },
  { key: 'safe', label: 'Safe', colorVar: 'var(--verdict-safe)' },
];

export function DashboardPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [loading, setLoading] = useState(true);
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [submissions, setSubmissions] = useState<Submission[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [services, setServices] = useState<ServiceSpec[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const [uploading, setUploading] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [sysRes, subRes, alertRes, svcRes] = await Promise.allSettled([
        systemApi.status(),
        submissionApi.list({ rows: 25, offset: 0 }),
        alertApi.list({ rows: 8, offset: 0 }),
        serviceApi.all(),
      ]);

      if (sysRes.status === 'fulfilled') setStatus(sysRes.value);
      if (subRes.status === 'fulfilled') setSubmissions(subRes.value.items ?? []);
      if (alertRes.status === 'fulfilled') setAlerts(alertRes.value.items ?? []);
      if (svcRes.status === 'fulfilled') setServices(svcRes.value ?? []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Live WebSocket refresh from Layout's global stream
  useEffect(() => {
    const handler = () => {
      void loadAll();
    };
    window.addEventListener('gantry:ws-event', handler);
    return () => window.removeEventListener('gantry:ws-event', handler);
  }, [loadAll]);

  const verdictDistribution = useMemo<VerdictDistributionData>(() => {
    const dist: VerdictDistributionData = {
      safe: 0,
      info: 0,
      suspicious: 0,
      malicious: 0,
      highly_malicious: 0,
    };
    for (const sub of submissions) {
      dist[scoreToVerdict(sub.max_score ?? 0)] += 1;
    }
    return dist;
  }, [submissions]);

  const recentSubmissions = useMemo(() => {
    return [...submissions]
      .sort((a, b) => (b.max_score ?? 0) - (a.max_score ?? 0))
      .slice(0, 10);
  }, [submissions]);

  const quickUpload = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setUploading(true);
    try {
      const files = Array.from(fileList);
      const sub = await submissionApi.submitFiles(files, {
        description: `Quick scan: ${files.map((f) => f.name).join(', ')}`,
      });
      toast.success(`Submitted ${files.length} file(s) — SID ${sub.sid}`);
      navigate(`/submission/${sub.sid}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Quick upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    void quickUpload(e.dataTransfer.files);
  };

  const enabledServices = services.filter((s) => s.enabled).length;
  const maliciousCount =
    verdictDistribution.malicious + verdictDistribution.highly_malicious;
  const totalAnalyzed = submissions.length;

  const telemetryCells = [
    {
      label: 'Submissions',
      value: status?.counts?.submissions ?? status?.counts?.submission ?? submissions.length,
      to: '/submissions',
    },
    {
      label: 'Active alerts',
      value: status?.counts?.alerts ?? status?.counts?.alert ?? alerts.length,
      tone:
        (status?.counts?.alerts ?? status?.counts?.alert ?? alerts.length) > 0
          ? 'var(--verdict-suspicious)'
          : undefined,
      to: '/alerts',
    },
    {
      label: 'Malicious',
      value: maliciousCount,
      tone: maliciousCount > 0 ? 'var(--verdict-malicious)' : undefined,
      to: '/submissions',
    },
    {
      label: 'Services',
      value: enabledServices,
      suffix: `/ ${services.length}`,
      to: '/manage/services',
    },
    {
      label: 'Stored files',
      value: status?.counts?.files ?? status?.counts?.file ?? 0,
      suffix: status ? bytesToSize(status.storage_bytes) : undefined,
      to: '/status',
    },
    {
      label: 'Queue',
      value: status?.queue_depth ?? 0,
      to: '/status',
    },
  ];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Overview
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Recent triage activity, active alerts, and quick intake.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadAll()}
            className="g-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link to="/submit" className="g-btn-primary">
            <Upload className="w-3.5 h-3.5" />
            Submit file
          </Link>
        </div>
      </div>

      {/* Single Horizontal Telemetry Strip */}
      <section
        aria-label="Pipeline telemetry"
        className="g-surface overflow-hidden"
      >
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-[1px] bg-[var(--color-rule)]">
          {telemetryCells.map((cell) => (
            <Link
              key={cell.label}
              to={cell.to}
              className="block px-4 py-3.5 bg-[var(--color-paper-2)] g-row-hover min-w-0"
            >
              <div className="text-[11px] font-medium text-[var(--color-muted)] truncate">
                {cell.label}
              </div>
              <div className="mt-1.5 flex items-baseline gap-1.5 min-w-0">
                <span
                  className="text-2xl font-semibold tabular-nums leading-none tracking-[-0.02em]"
                  style={{
                    fontFamily: 'var(--font-display)',
                    color: cell.tone ?? 'var(--color-ink)',
                  }}
                >
                  {typeof cell.value === 'number' ? cell.value.toLocaleString() : cell.value}
                </span>
                {cell.suffix && (
                  <span className="text-[11px] tabular-nums text-[var(--color-muted)] truncate">
                    {cell.suffix}
                  </span>
                )}
              </div>
            </Link>
          ))}
        </div>
      </section>

      {/* Asymmetric 7/5 Workbench Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left (7 cols): Recent Submissions Ledger + Integrated Verdict Bar */}
        <div className="xl:col-span-7 min-w-0 space-y-5">
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <div className="flex items-center gap-2 min-w-0">
                <h2 className="text-[13px] font-semibold text-[var(--color-ink)] truncate">
                  Recent submissions
                </h2>
                <span className="text-xs tabular-nums text-[var(--color-muted)]">
                  {totalAnalyzed}
                </span>
              </div>
              <Link
                to="/submissions"
                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] transition-colors whitespace-nowrap"
              >
                All submissions
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            {/* Integrated Compact Verdict Distribution Strip */}
            <div className="px-4 py-2.5 border-b border-[var(--color-rule)] space-y-2">
              <div
                className="flex h-1.5 w-full overflow-hidden rounded-[2px] bg-[var(--color-paper-3)]"
                role="img"
                aria-label="Verdict distribution across recent submissions"
              >
                {totalAnalyzed > 0 &&
                  VERDICT_TIERS.map((tier) => {
                    const count = verdictDistribution[tier.key] || 0;
                    if (count === 0) return null;
                    const pct = (count / totalAnalyzed) * 100;
                    return (
                      <div
                        key={tier.key}
                        title={`${tier.label}: ${count}`}
                        style={{
                          width: `${pct}%`,
                          backgroundColor: tier.colorVar,
                        }}
                      />
                    );
                  })}
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[11px] tabular-nums text-[var(--color-muted)]">
                <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1">
                  {VERDICT_TIERS.map((tier) => {
                    const count = verdictDistribution[tier.key] || 0;
                    return (
                      <span key={tier.key} className="inline-flex items-center gap-1.5">
                        <span
                          className="w-2 h-2 rounded-[1px] shrink-0"
                          style={{ backgroundColor: tier.colorVar }}
                        />
                        <span className="text-[var(--color-ink-2)]">{tier.label}</span>
                        <span>{count}</span>
                      </span>
                    );
                  })}
                </div>
                <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                  Last {totalAnalyzed}
                </span>
              </div>
            </div>

            {/* Submissions Ledger Table */}
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] text-xs text-left border-collapse">
                <thead className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <tr>
                    <th className="px-4 py-2 font-medium">Verdict</th>
                    <th className="px-4 py-2 font-medium">Description</th>
                    <th className="px-4 py-2 font-medium text-right">Files</th>
                    <th className="px-4 py-2 font-medium">State</th>
                    <th className="px-4 py-2 font-medium text-right">Submitted</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-rule)]">
                  {recentSubmissions.map((sub) => (
                    <tr
                      key={sub.sid}
                      onClick={() => navigate(`/submission/${sub.sid}`)}
                      className="g-row-hover cursor-pointer"
                    >
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <VerdictBadge score={sub.max_score} compact />
                      </td>
                      <td className="px-4 py-2.5 max-w-[260px]">
                        <Link
                          to={`/submission/${sub.sid}`}
                          onClick={(e) => e.stopPropagation()}
                          className="block font-medium text-[var(--color-ink)] truncate hover:underline"
                        >
                          {sub.params?.description || sub.files?.[0]?.name || sub.sid}
                        </Link>
                        <div className="font-mono text-[10px] text-[var(--color-muted)] truncate">
                          {sub.sid}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 tabular-nums text-[var(--color-ink-2)] text-right whitespace-nowrap">
                        {sub.file_count}
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                      </td>
                      <td className="px-4 py-2.5 text-[11px] tabular-nums text-[var(--color-muted)] text-right whitespace-nowrap">
                        {formatRelativeTime(sub.times?.submitted)}
                      </td>
                    </tr>
                  ))}
                  {recentSubmissions.length === 0 && (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-4 py-10 text-center text-xs text-[var(--color-muted)]"
                      >
                        No submissions yet. Drop a file in Quick scan to begin.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Compact Pipeline Services Ledger Strip */}
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <div className="flex items-center gap-2">
                <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  Pipeline services
                </h2>
                <span className="text-xs tabular-nums text-[var(--color-muted)]">
                  {enabledServices}/{services.length} active
                </span>
              </div>
              <Link
                to="/manage/services"
                className="text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] transition-colors whitespace-nowrap"
              >
                Manage services
              </Link>
            </div>
            <div className="p-3.5 flex flex-wrap gap-2">
              {services.map((svc) => (
                <Link
                  key={svc.name}
                  to="/manage/services"
                  className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[var(--radius-sm)] border border-[var(--color-rule)] hover:border-[var(--color-rule-strong)] text-xs transition-colors"
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{
                      backgroundColor: svc.enabled
                        ? 'var(--verdict-safe)'
                        : 'var(--color-muted)',
                    }}
                  />
                  <span
                    className={
                      svc.enabled
                        ? 'font-medium text-[var(--color-ink)]'
                        : 'text-[var(--color-muted)]'
                    }
                  >
                    {svc.name}
                  </span>
                  <span className="text-[11px] text-[var(--color-muted)]">
                    {svc.stage}
                  </span>
                </Link>
              ))}
              {services.length === 0 && (
                <span className="text-xs text-[var(--color-muted)] px-1 py-1">
                  No analysis services registered.
                </span>
              )}
            </div>
          </section>
        </div>

        {/* Right (5 cols): Active Alerts Queue + Compact Drop-to-Scan Intake Strip */}
        <div className="xl:col-span-5 min-w-0 space-y-5">
          {/* Active Alerts Queue */}
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <div className="flex items-center gap-2">
                <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  Active alerts
                </h2>
                <span className="text-xs tabular-nums text-[var(--color-muted)]">
                  {alerts.length}
                </span>
              </div>
              <Link
                to="/alerts"
                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] transition-colors whitespace-nowrap"
              >
                Triage queue
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
            <div className="divide-y divide-[var(--color-rule)]">
              {alerts.map((al) => {
                const score = al.score ?? al.al?.score ?? 0;
                return (
                  <Link
                    key={al.alert_id}
                    to={`/alerts?id=${encodeURIComponent(al.alert_id)}`}
                    className="block px-4 py-3 g-row-hover"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-[var(--color-ink)] truncate">
                        {al.file?.name || al.alert_id}
                      </span>
                      <VerdictBadge score={score} compact className="shrink-0" />
                    </div>
                    <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-[var(--color-muted)]">
                      <div className="flex items-center gap-2 min-w-0">
                        <ClassificationBadge classification={al.classification} size="xs" />
                        {al.priority && (
                          <span className="text-[11px] text-[var(--color-muted)]">
                            {al.priority}
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] tabular-nums whitespace-nowrap">
                        {formatRelativeTime(al.reporting_ts || al.ts)}
                      </span>
                    </div>
                  </Link>
                );
              })}
              {alerts.length === 0 && (
                <div className="px-4 py-8 text-center text-xs text-[var(--color-muted)]">
                  No active alerts in queue.
                </div>
              )}
            </div>
          </section>

          {/* Compact Drop-to-Scan Intake */}
          <section className="g-surface overflow-hidden" aria-label="Quick file scan intake">
            <div className="g-panel-header">
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Quick scan
              </h2>
              <Link
                to="/submit"
                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] transition-colors whitespace-nowrap"
              >
                Advanced options
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
            <div className="p-4">
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => void quickUpload(e.target.files)}
              />
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={handleDrop}
                className={`rounded-[var(--radius-sm)] border border-dashed px-4 py-5 text-center transition-[background-color,border-color] duration-[var(--dur-short)] ${
                  dragOver
                    ? 'border-[var(--color-focus)] bg-[var(--color-accent-soft)]'
                    : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] hover:border-[var(--color-muted)]'
                }`}
              >
                {uploading ? (
                  <Loader2 className="w-4 h-4 mx-auto animate-spin text-[var(--color-muted)]" />
                ) : (
                  <Upload className="w-4 h-4 mx-auto text-[var(--color-muted)]" />
                )}
                <p className="text-xs font-medium text-[var(--color-ink)] mt-2">
                  {uploading ? 'Submitting sample…' : 'Drop files here to scan immediately'}
                </p>
                <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
                  Runs automated inspection and CDR preview.
                </p>
                <div className="mt-3">
                  <button
                    type="button"
                    disabled={uploading}
                    onClick={() => fileInputRef.current?.click()}
                    className="g-btn-secondary h-8"
                  >
                    Choose file
                  </button>
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
