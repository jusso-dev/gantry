import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Bell,
  Cpu,
  Database,
  FolderKanban,
  Layers,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { alertApi, serviceApi, submissionApi, systemApi } from '../api/client';
import type { Alert, ServiceSpec, Submission, SystemStatusResponse } from '../api/types';
import { scoreToVerdict } from '../lib/verdict';
import { bytesToSize, formatRelativeTime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { VerdictDonutChart, type VerdictDistributionData } from '../components/Charts';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { SubmissionStateBadge, VerdictBadge } from '../components/VerdictBadge';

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

  const highScoreSubmissions = useMemo(() => {
    return [...submissions]
      .sort((a, b) => (b.max_score ?? 0) - (a.max_score ?? 0))
      .slice(0, 8);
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

  const kpis = [
    {
      label: 'Total Submissions',
      value: status?.counts?.submissions ?? status?.counts?.submission ?? submissions.length,
      icon: FolderKanban,
      accent: 'text-sky-500',
      to: '/submissions',
    },
    {
      label: 'Active Alerts',
      value: status?.counts?.alerts ?? status?.counts?.alert ?? alerts.length,
      icon: Bell,
      accent: 'text-amber-500',
      to: '/alerts',
    },
    {
      label: 'Malicious Detections',
      value: maliciousCount,
      icon: ShieldAlert,
      accent: 'text-red-500',
      to: '/submissions',
    },
    {
      label: 'Enabled Services',
      value: `${enabledServices} / ${services.length}`,
      icon: Cpu,
      accent: 'text-emerald-500',
      to: '/manage/services',
    },
    {
      label: 'Stored Files',
      value: status?.counts?.files ?? status?.counts?.file ?? 0,
      sub: status ? bytesToSize(status.storage_bytes) : undefined,
      icon: Database,
      accent: 'text-purple-500',
      to: '/status',
    },
    {
      label: 'Queue Depth',
      value: status?.queue_depth ?? 0,
      icon: Layers,
      accent: 'text-cyan-500',
      to: '/status',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Operations Dashboard
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Real-time malware analysis pipeline telemetry, triage queues, and quick intake.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link
            to="/submit"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold transition-colors"
          >
            <Upload className="w-3.5 h-3.5" />
            New Submission
          </Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {kpis.map((k) => {
          const Icon = k.icon;
          return (
            <Link
              key={k.label}
              to={k.to}
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-sky-500/50 transition-all group"
            >
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {k.label}
                </span>
                <Icon className={`w-4 h-4 ${k.accent}`} />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
                  {k.value}
                </span>
                {k.sub && (
                  <span className="text-[11px] font-mono text-slate-400">{k.sub}</span>
                )}
              </div>
            </Link>
          );
        })}
      </div>

      {/* Middle Grid: Verdict Chart + Quick Submit Dropzone */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Verdict Distribution
              </h2>
              <p className="text-xs text-slate-500">Recent {submissions.length} submissions by threat tier</p>
            </div>
            <Link
              to="/submissions"
              className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline inline-flex items-center gap-1"
            >
              All Submissions <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
          <VerdictDonutChart data={verdictDistribution} />
        </div>

        {/* Quick Submit Dropzone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`rounded-xl border-2 border-dashed p-6 flex flex-col items-center justify-center text-center cursor-pointer transition-all ${
            dragOver
              ? 'border-sky-500 bg-sky-500/10'
              : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:border-sky-500/60'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => void quickUpload(e.target.files)}
          />
          <div className="w-11 h-11 rounded-xl bg-sky-500/10 border border-sky-500/30 flex items-center justify-center mb-3">
            {uploading ? (
              <Loader2 className="w-5 h-5 text-sky-500 animate-spin" />
            ) : (
              <Upload className="w-5 h-5 text-sky-500" />
            )}
          </div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {uploading ? 'Submitting Sample…' : 'Quick File Scan'}
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-[230px]">
            Drop suspicious files here or click to browse for immediate automated analysis.
          </p>
          <Link
            to="/submit"
            onClick={(e) => e.stopPropagation()}
            className="mt-4 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline"
          >
            Configure advanced scan options →
          </Link>
        </div>
      </div>

      {/* Bottom Grid: High-Score Submissions + Active Alerts */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent High-Score Submissions
            </h2>
            <Link to="/submissions" className="text-xs text-sky-600 dark:text-sky-400 hover:underline">
              View all
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Verdict</th>
                  <th className="px-4 py-2.5">Description / Sample</th>
                  <th className="px-4 py-2.5">Files</th>
                  <th className="px-4 py-2.5">State</th>
                  <th className="px-4 py-2.5">Submitted</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {highScoreSubmissions.map((sub) => (
                  <tr
                    key={sub.sid}
                    onClick={() => navigate(`/submission/${sub.sid}`)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <VerdictBadge score={sub.max_score} compact />
                    </td>
                    <td className="px-4 py-2.5 max-w-xs">
                      <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {sub.params?.description || sub.files?.[0]?.name || sub.sid}
                      </div>
                      <div className="font-mono text-[10px] text-slate-400">{sub.sid}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                      {sub.file_count}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                    </td>
                    <td className="px-4 py-2.5 text-slate-500 whitespace-nowrap">
                      {formatRelativeTime(sub.times?.submitted)}
                    </td>
                  </tr>
                ))}
                {highScoreSubmissions.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                      No submissions yet. Drop a file above to run your first analysis.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Active Alerts Queue */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Alerts Queue
            </h2>
            <Link to="/alerts" className="text-xs text-sky-600 dark:text-sky-400 hover:underline">
              Triage Queue
            </Link>
          </div>
          <div className="divide-y divide-slate-200/70 dark:divide-slate-800/70 flex-1">
            {alerts.map((al) => {
              const score = al.score ?? al.al?.score ?? 0;
              return (
                <Link
                  key={al.alert_id}
                  to={`/alerts?id=${encodeURIComponent(al.alert_id)}`}
                  className="block px-4 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {al.file?.name || al.alert_id}
                    </span>
                    <VerdictBadge score={score} compact />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-slate-500">
                    <div className="flex items-center gap-1.5">
                      <ClassificationBadge classification={al.classification} size="xs" />
                      {al.priority && (
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]">
                          {al.priority}
                        </span>
                      )}
                    </div>
                    <span>{formatRelativeTime(al.reporting_ts || al.ts)}</span>
                  </div>
                </Link>
              );
            })}
            {alerts.length === 0 && (
              <div className="p-10 text-center text-xs text-slate-500">
                No active alerts in queue.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Service Health Pills */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-sky-500" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Analysis Pipeline Services
            </h2>
          </div>
          <Link to="/manage/services" className="text-xs text-sky-600 dark:text-sky-400 hover:underline">
            Manage Services
          </Link>
        </div>
        <div className="flex flex-wrap gap-2">
          {services.map((svc) => (
            <Link
              key={svc.name}
              to="/manage/services"
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs transition-colors ${
                svc.enabled
                  ? 'border-emerald-300/70 dark:border-emerald-800/70 bg-emerald-50/60 dark:bg-emerald-950/30 text-slate-800 dark:text-slate-200'
                  : 'border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-950 text-slate-500'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${svc.enabled ? 'bg-emerald-500' : 'bg-slate-400'}`}
              />
              <span className="font-semibold">{svc.name}</span>
              <span className="text-[10px] font-mono uppercase opacity-70">{svc.stage}</span>
            </Link>
          ))}
          {services.length === 0 && (
            <span className="text-xs text-slate-500">No services registered.</span>
          )}
        </div>
      </div>
    </div>
  );
}
