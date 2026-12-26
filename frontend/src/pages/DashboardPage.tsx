import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Loader2, RefreshCw, Upload } from 'lucide-react';
import { alertApi, submissionApi } from '../api/client';
import type { Alert, Submission } from '../api/types';
import { formatRelativeTime, submissionName } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { SubmissionStateBadge, VerdictBadge } from '../components/VerdictBadge';
import { useLiveReload } from '../hooks/useLiveReload';

export function DashboardPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [loading, setLoading] = useState(true);
  const [submissions, setSubmissions] = useState<Submission[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const [uploading, setUploading] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [subRes, alertRes] = await Promise.allSettled([
        submissionApi.list({ rows: 25, offset: 0 }),
        alertApi.list({ rows: 8, offset: 0 }),
      ]);

      if (subRes.status === 'fulfilled') setSubmissions(subRes.value.items ?? []);
      if (alertRes.status === 'fulfilled') setAlerts(alertRes.value.items ?? []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useLiveReload('any', loadAll);

  const recentSubmissions = submissions.slice(0, 12);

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

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Overview
          </h1>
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

      {/* Asymmetric 7/5 Workbench Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left (7 cols): Recent Submissions Ledger + Integrated Verdict Bar */}
        <div className="xl:col-span-7 min-w-0 space-y-5">
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)] truncate">
                Recent submissions
              </h2>
              <Link
                to="/submissions"
                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] transition-colors whitespace-nowrap"
              >
                All submissions
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            {/* Submissions Ledger Table */}
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] text-xs text-left border-collapse">
                <thead className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <tr>
                    <th className="px-4 py-2 font-medium">Verdict</th>
                    <th className="px-4 py-2 font-medium">Name</th>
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
                        <div className="flex items-center gap-3">
                          <Link
                            to={`/submission/${sub.sid}`}
                            onClick={(e) => e.stopPropagation()}
                            className="font-medium text-[var(--color-ink)] truncate hover:underline"
                          >
                            {submissionName(sub)}
                          </Link>
                          <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-[11px] tabular-nums text-[var(--color-muted)] text-right whitespace-nowrap">
                        {formatRelativeTime(sub.times?.submitted)}
                      </td>
                    </tr>
                  ))}
                  {recentSubmissions.length === 0 && (
                    <tr>
                      <td
                        colSpan={3}
                        className="px-4 py-10 text-center text-xs text-[var(--color-muted)]"
                      >
                        No submissions yet. Drop a file to scan it.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

        </div>

        {/* Right (5 cols): Active Alerts Queue + Compact Drop-to-Scan Intake Strip */}
        <div className="xl:col-span-5 min-w-0 space-y-5">
          {/* Active Alerts Queue */}
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">Active alerts</h2>
              <Link
                to="/alerts"
                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)] transition-colors whitespace-nowrap"
              >
                All alerts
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
                  No active alerts.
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
                More options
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
                  {uploading ? 'Submitting…' : 'Drop files here'}
                </p>
                <div className="mt-3">
                  <button
                    type="button"
                    disabled={uploading}
                    onClick={() => fileInputRef.current?.click()}
                    className="g-btn-secondary h-8"
                  >
                    Choose files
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
