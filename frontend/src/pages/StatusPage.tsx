import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Clock,
  Cpu,
  Database,
  HardDrive,
  Layers,
  Loader2,
  Plus,
  Radio,
  RefreshCw,
  Send,
  Shield,
  Trash2,
  Zap,
} from 'lucide-react';
import { systemApi } from '../api/client';
import type { AddSinkPayload, SinkStatus, SystemStatusResponse } from '../api/types';
import { bytesToSize, formatRelativeTime, formatUptime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { CopyButton } from '../components/CopyButton';
import { Modal } from '../components/Modal';

type UiSinkKind = 'cef_syslog' | 'sentinel_webhook' | 'elastic_ecs' | 'generic_webhook';

const SINK_TYPE_OPTIONS: Array<{
  value: UiSinkKind;
  label: string;
  subtitle: string;
}> = [
  {
    value: 'cef_syslog',
    label: 'CEF Syslog',
    subtitle: 'RFC 5424 + CEF v0 (Sentinel / QRadar / Splunk)',
  },
  {
    value: 'sentinel_webhook',
    label: 'Sentinel Webhook',
    subtitle: 'Azure Monitor DCE/DCR JSON ingestion',
  },
  {
    value: 'elastic_ecs',
    label: 'Elastic ECS',
    subtitle: 'ECS 8.11 Elasticsearch _bulk or NDJSON file',
  },
  {
    value: 'generic_webhook',
    label: 'Generic Webhook',
    subtitle: 'JSON POST for SOAR / Slack / Teams / Logic Apps',
  },
];

function formatSinkKind(kind: string): { label: string; badgeClass: string } {
  const norm = kind.toLowerCase().replace(/[^a-z]/g, '');
  if (norm.includes('cef') || norm.includes('syslog')) {
    return {
      label: 'CEF Syslog',
      badgeClass: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30',
    };
  }
  if (norm.includes('sentinel')) {
    return {
      label: 'Sentinel Webhook',
      badgeClass: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30',
    };
  }
  if (norm.includes('elastic') || norm.includes('ecs')) {
    return {
      label: 'Elastic ECS',
      badgeClass: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
    };
  }
  return {
    label: 'Generic Webhook',
    badgeClass: 'bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30',
  };
}

export function StatusPage() {
  const toast = useToast();
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);

  // SIEM Sinks state
  const [sinks, setSinks] = useState<SinkStatus[]>([]);
  const [sinksLoading, setSinksLoading] = useState(true);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  // Add Sink modal state
  const [addOpen, setAddOpen] = useState(false);
  const [addBusy, setAddBusy] = useState(false);
  const [sinkKind, setSinkKind] = useState<UiSinkKind>('cef_syslog');
  const [sinkName, setSinkName] = useState('');
  const [syslogHost, setSyslogHost] = useState('127.0.0.1');
  const [syslogPort, setSyslogPort] = useState(514);
  const [syslogProto, setSyslogProto] = useState<'udp' | 'tcp'>('udp');
  const [sinkTarget, setSinkTarget] = useState('');
  const [sinkIndex, setSinkIndex] = useState('gantry-events');
  const [sinkSecret, setSinkSecret] = useState('');
  const [sinkMinScore, setSinkMinScore] = useState(500);

  const loadSinks = useCallback(async () => {
    setSinksLoading(true);
    try {
      const list = await systemApi.sinks();
      setSinks(Array.isArray(list) ? list : []);
    } catch {
      // Keep UI responsive even if backend is still starting or sinks endpoint is disabled
    } finally {
      setSinksLoading(false);
    }
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await systemApi.status();
      setStatus(res);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to fetch system status');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  const refreshAll = useCallback(async () => {
    await Promise.all([load(), loadSinks()]);
  }, [load, loadSinks]);

  useEffect(() => {
    void refreshAll();
    const id = window.setInterval(() => void refreshAll(), 10000);
    return () => window.clearInterval(id);
  }, [refreshAll]);

  const resetAddForm = () => {
    setSinkKind('cef_syslog');
    setSinkName('');
    setSyslogHost('127.0.0.1');
    setSyslogPort(514);
    setSyslogProto('udp');
    setSinkTarget('');
    setSinkIndex('gantry-events');
    setSinkSecret('');
    setSinkMinScore(500);
  };

  const handleAddSink = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = sinkName.trim();
    if (!trimmedName) {
      toast.error('Sink name is required');
      return;
    }

    let payload: AddSinkPayload;
    if (sinkKind === 'cef_syslog') {
      const host = syslogHost.trim();
      const port = Math.max(1, Math.min(65535, Number(syslogPort) || 514));
      if (!host) {
        toast.error('Syslog host is required');
        return;
      }
      payload = {
        name: trimmedName,
        kind: 'cef_syslog',
        target: `${syslogProto}://${host}:${port}`,
        host,
        port,
        protocol: syslogProto,
        min_score: Number(sinkMinScore) || 0,
        enabled: true,
      };
    } else if (sinkKind === 'sentinel_webhook') {
      const url = sinkTarget.trim();
      if (!url) {
        toast.error('Sentinel webhook URL is required');
        return;
      }
      payload = {
        name: trimmedName,
        kind: 'sentinel_webhook',
        target: url,
        url,
        ...(sinkSecret.trim() ? { bearer_token: sinkSecret.trim() } : {}),
        min_score: Number(sinkMinScore) || 0,
        enabled: true,
      };
    } else if (sinkKind === 'elastic_ecs') {
      const target = sinkTarget.trim();
      if (!target) {
        toast.error('Elasticsearch URL or NDJSON path is required');
        return;
      }
      const isHttp = /^https?:\/\//i.test(target);
      payload = {
        name: trimmedName,
        kind: 'elastic_ecs',
        target,
        ...(isHttp ? { url: target } : { ndjson_path: target }),
        index: sinkIndex.trim() || 'gantry-events',
        ...(sinkSecret.trim() ? { api_key: sinkSecret.trim() } : {}),
        min_score: Number(sinkMinScore) || 0,
        enabled: true,
      };
    } else {
      const url = sinkTarget.trim();
      if (!url) {
        toast.error('Webhook URL is required');
        return;
      }
      payload = {
        name: trimmedName,
        kind: 'generic_webhook',
        target: url,
        url,
        ...(sinkSecret.trim() ? { secret_header: sinkSecret.trim() } : {}),
        min_score: Number(sinkMinScore) || 0,
        enabled: true,
      };
    }

    setAddBusy(true);
    try {
      await systemApi.addSink(payload);
      toast.success(`Added SIEM sink "${trimmedName}"`);
      setAddOpen(false);
      resetAddForm();
      await loadSinks();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add SIEM sink');
    } finally {
      setAddBusy(false);
    }
  };

  const handleTestSink = async (sink: SinkStatus) => {
    setTestingId(sink.id);
    try {
      const res = await systemApi.testSink(sink.id);
      if (res.success) {
        toast.success(res.message || `Test event delivered to ${sink.name}`);
      } else {
        toast.error(res.message || `Test delivery failed for ${sink.name}`);
      }
      await loadSinks();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to test sink ${sink.name}`);
    } finally {
      setTestingId(null);
    }
  };

  const handleDeleteSink = async (sink: SinkStatus) => {
    setDeletingId(sink.id);
    try {
      await systemApi.deleteSink(sink.id);
      toast.success(`Removed sink "${sink.name}"`);
      await loadSinks();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to remove sink ${sink.name}`);
    } finally {
      setDeletingId(null);
    }
  };

  const mcpUrl = `${window.location.origin}/api/v4/mcp`;
  const ingestUrl = `${window.location.origin}/api/v4/ingest/`;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            System Status & Telemetry
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Live Gantry server runtime health, datastore collections, SIEM sinks, fast-path ingress, and MCP integration.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refreshAll()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Top Runtime Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Server Health</span>
            <Activity className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" />
            <span className="text-xl font-bold font-mono uppercase text-emerald-600 dark:text-emerald-400">
              {status?.status || 'ONLINE'}
            </span>
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1">
            v{status?.version || '0.1.0'}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Uptime</span>
            <Clock className="w-4 h-4 text-sky-500" />
          </div>
          <div className="mt-2 text-xl font-bold font-mono tabular-nums">
            {formatUptime(status?.uptime_secs)}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Queue Depth</span>
            <Layers className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-2 text-xl font-bold font-mono tabular-nums">
            {status?.queue_depth ?? 0}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Filestore Usage</span>
            <HardDrive className="w-4 h-4 text-purple-500" />
          </div>
          <div className="mt-2 text-xl font-bold font-mono tabular-nums">
            {bytesToSize(status?.storage_bytes)}
          </div>
        </div>
      </div>

      {/* Collection Counts */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Database className="w-4 h-4 text-sky-500" />
          Datastore Collection Counts
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3">
          {Object.entries(status?.counts ?? {}).map(([col, count]) => (
            <div
              key={col}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3"
            >
              <div className="text-[11px] font-mono uppercase text-slate-500">{col}</div>
              <div className="text-lg font-bold font-mono tabular-nums mt-0.5">
                {Number(count).toLocaleString()}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* SIEM / Sentinel Output Sinks */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Radio className="w-4 h-4 text-indigo-500" />
              SIEM / Sentinel Output Sinks
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Stream completed triage verdicts & alerts directly to Microsoft Sentinel, CEF Syslog, Elastic ECS, or SOAR webhooks.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setAddOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Sink
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Sink</th>
                <th className="px-4 py-2.5">Type</th>
                <th className="px-4 py-2.5">Target</th>
                <th className="px-4 py-2.5">Min Score</th>
                <th className="px-4 py-2.5">Sent / Errors</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {sinks.map((sink) => {
                const kindInfo = formatSinkKind(sink.kind);
                const isTesting = testingId === sink.id;
                const isDeleting = deletingId === sink.id;
                return (
                  <tr key={sink.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            sink.enabled ? 'bg-emerald-500' : 'bg-slate-400'
                          }`}
                          title={sink.enabled ? 'Enabled' : 'Disabled'}
                        />
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {sink.name}
                        </span>
                      </div>
                      {sink.last_error && (
                        <div
                          className="text-[10px] font-mono text-red-600 dark:text-red-400 truncate max-w-xs mt-0.5"
                          title={sink.last_error}
                        >
                          Last error: {sink.last_error}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded-full border text-[10px] font-semibold ${kindInfo.badgeClass}`}
                      >
                        {kindInfo.label}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-300 max-w-xs truncate" title={sink.target}>
                      {sink.target}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      ≥ {sink.min_score}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <div className="flex items-center gap-2 font-mono tabular-nums">
                        <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                          {sink.sent_count.toLocaleString()} sent
                        </span>
                        <span className="text-slate-300 dark:text-slate-700">/</span>
                        <span
                          className={
                            sink.error_count > 0
                              ? 'text-red-600 dark:text-red-400 font-semibold'
                              : 'text-slate-500'
                          }
                        >
                          {sink.error_count.toLocaleString()} err
                        </span>
                      </div>
                      {sink.last_sent && (
                        <div className="text-[10px] text-slate-400 mt-0.5">
                          Last sent {formatRelativeTime(sink.last_sent)}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={isTesting || isDeleting}
                          onClick={() => void handleTestSink(sink)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors"
                          title="Send synthetic test event to this sink"
                        >
                          {isTesting ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Send className="w-3 h-3" />
                          )}
                          Test
                        </button>
                        <button
                          type="button"
                          disabled={isDeleting || isTesting}
                          onClick={() => void handleDeleteSink(sink)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-red-200 dark:border-red-900/70 text-[11px] font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/50 disabled:opacity-50 transition-colors"
                          title="Delete sink"
                        >
                          {isDeleting ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Trash2 className="w-3 h-3" />
                          )}
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}

              {!sinksLoading && sinks.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center">
                    <div className="text-xs text-slate-500 dark:text-slate-400 space-y-1">
                      <p className="font-medium text-slate-700 dark:text-slate-300">
                        No SIEM output sinks configured yet.
                      </p>
                      <p>
                        Click <span className="font-semibold">Add Sink</span> above or configure via{' '}
                        <code className="font-mono text-[11px]">GANTRY_SYSLOG_ADDR</code>,{' '}
                        <code className="font-mono text-[11px]">GANTRY_SENTINEL_WEBHOOK_URL</code>,{' '}
                        <code className="font-mono text-[11px]">GANTRY_ELASTIC_URL</code>, or{' '}
                        <code className="font-mono text-[11px]">GANTRY_WEBHOOK_URL</code>.
                      </p>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Service Health Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2 text-sm font-semibold">
          <Cpu className="w-4 h-4 text-sky-500" />
          Service Health Summary
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Service</th>
                <th className="px-4 py-2.5">Stage</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Runs</th>
                <th className="px-4 py-2.5">Errors</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {(status?.services_summary ?? []).map((svc) => (
                <tr key={svc.name}>
                  <td className="px-4 py-2.5 font-semibold">{svc.name}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-500">{svc.stage}</td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                        svc.enabled
                          ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          svc.enabled ? 'bg-emerald-500' : 'bg-slate-400'
                        }`}
                      />
                      {svc.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono">{svc.runs ?? 0}</td>
                  <td className="px-4 py-2.5 font-mono">{svc.errors ?? 0}</td>
                </tr>
              ))}
              {(status?.services_summary ?? []).length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No service telemetry reported yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Fast-Path Ingress & External Engines Info Card */}
      <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-800 dark:text-emerald-300">
            <Zap className="w-4 h-4" />
            Fast-Path Ingress (/api/v4/ingest/) & External Engines
          </div>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 text-[10px] font-semibold">
            <Shield className="w-3 h-3" />
            TLP:RED Outbound Guard Active
          </span>
        </div>

        <p className="text-xs text-slate-600 dark:text-slate-400">
          Strelka-inspired synchronous scanning endpoint for email gateways, ICAP proxies, and Zeek/Suricata pipelines. Returns flat JSON verdicts with configurable persistence (<code className="font-mono">persist=malicious|always|never</code>) so clean traffic never bloats storage.
        </p>

        <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 font-mono text-xs">
          <span className="truncate">POST {ingestUrl}</span>
          <CopyButton value={ingestUrl} label="Copy URL" />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
          <div className="rounded-lg border border-slate-200/80 dark:border-slate-800 bg-white/80 dark:bg-slate-950/60 p-3 space-y-1">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              ClamAV (<code className="font-mono">clamd</code> INSTREAM)
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Pure-Rust TCP <code className="font-mono">zINSTREAM</code> scanner (zero C deps). Configure via{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">GANTRY_CLAMD_ADDR</code> or{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">ClamAvService</code> config <code className="font-mono">addr</code>.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200/80 dark:border-slate-800 bg-white/80 dark:bg-slate-950/60 p-3 space-y-1">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              OPSWAT MetaDefender Cloud v4
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Multi-engine AV hash lookup (<code className="font-mono">/v4/hash/&#123;sha256&#125;</code>). Set{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">GANTRY_METADEFENDER_API_KEY</code> or{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">MetaDefenderService</code> <code className="font-mono">api_key</code>.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200/80 dark:border-slate-800 bg-white/80 dark:bg-slate-950/60 p-3 space-y-1">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              VirusTotal v3
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Hash reputation & engine breakdown (<code className="font-mono">/api/v3/files/&#123;sha256&#125;</code>). Set{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">GANTRY_VT_API_KEY</code> or{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">VirusTotalService</code> <code className="font-mono">api_key</code>.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200/80 dark:border-slate-800 bg-white/80 dark:bg-slate-950/60 p-3 space-y-1">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              CAPEv2 Sandbox & CDR Hook
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Dynamic detonation & process trees via{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">GANTRY_CAPE_URL</code> /{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">GANTRY_CAPE_TOKEN</code>; optional pixel CDR via{' '}
              <code className="font-mono text-slate-700 dark:text-slate-300">GANTRY_DANGERZONE_CMD</code>.
            </p>
          </div>
        </div>
      </div>

      {/* Built-in MCP Server Info Card */}
      <div className="rounded-xl border border-sky-500/30 bg-sky-500/5 p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-sky-700 dark:text-sky-300">
          <Bot className="w-4 h-4" />
          Built-in Model Context Protocol (MCP) Server
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Connect AI agents directly to Gantry via JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) for automated sample submission, search, alert triage, badlist/safelist management, and signature lookups.
        </p>
        <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 font-mono text-xs">
          <span className="truncate">POST {mcpUrl}</span>
          <CopyButton value={mcpUrl} label="Copy URL" />
        </div>
      </div>

      {/* Add SIEM Sink Modal */}
      <Modal
        open={addOpen}
        onClose={() => {
          setAddOpen(false);
          resetAddForm();
        }}
        title="Add SIEM / Telemetry Output Sink"
        subtitle="Route Gantry alerts & verdicts to external SIEM, Syslog, Elastic, or SOAR destinations"
        maxWidth="max-w-xl"
        footer={
          <>
            <button
              type="button"
              onClick={() => {
                setAddOpen(false);
                resetAddForm();
              }}
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              form="add-sink-form"
              disabled={addBusy}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-50"
            >
              {addBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {addBusy ? 'Saving…' : 'Create Sink'}
            </button>
          </>
        }
      >
        <form id="add-sink-form" onSubmit={(e) => void handleAddSink(e)} className="space-y-4">
          {/* Sink Type Grid */}
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Sink Type
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {SINK_TYPE_OPTIONS.map((opt) => {
                const selected = sinkKind === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setSinkKind(opt.value)}
                    className={`text-left p-2.5 rounded-lg border transition-colors ${
                      selected
                        ? 'border-sky-500 bg-sky-500/10 text-slate-900 dark:text-white'
                        : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    <div className="text-xs font-semibold">{opt.label}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      {opt.subtitle}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Sink Name */}
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Display Name
            </label>
            <input
              type="text"
              required
              value={sinkName}
              onChange={(e) => setSinkName(e.target.value)}
              placeholder={
                sinkKind === 'cef_syslog'
                  ? 'e.g. Microsoft Sentinel AMA Syslog'
                  : sinkKind === 'sentinel_webhook'
                  ? 'e.g. Azure Monitor Sentinel DCR'
                  : sinkKind === 'elastic_ecs'
                  ? 'e.g. SOC Elastic ECS Cluster'
                  : 'e.g. SOAR Triage Webhook'
              }
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          {/* Kind-Specific Target Fields */}
          {sinkKind === 'cef_syslog' ? (
            <div className="grid grid-cols-12 gap-2.5">
              <div className="col-span-3">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Protocol
                </label>
                <select
                  value={syslogProto}
                  onChange={(e) => setSyslogProto(e.target.value === 'tcp' ? 'tcp' : 'udp')}
                  className="w-full px-2.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="udp">UDP</option>
                  <option value="tcp">TCP</option>
                </select>
              </div>
              <div className="col-span-6">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Syslog Host / IP
                </label>
                <input
                  type="text"
                  required
                  value={syslogHost}
                  onChange={(e) => setSyslogHost(e.target.value)}
                  placeholder="10.0.10.25"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
              <div className="col-span-3">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Port
                </label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  required
                  value={syslogPort}
                  onChange={(e) => setSyslogPort(Number(e.target.value) || 514)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {sinkKind === 'elastic_ecs'
                    ? 'Elasticsearch URL or Local NDJSON Path'
                    : 'Target Webhook URL'}
                </label>
                <input
                  type="text"
                  required
                  value={sinkTarget}
                  onChange={(e) => setSinkTarget(e.target.value)}
                  placeholder={
                    sinkKind === 'sentinel_webhook'
                      ? 'https://<dce>.ingest.monitor.azure.com/dataCollectionRules/.../streams/Custom-GantryAlerts_CL?api-version=2023-01-01'
                      : sinkKind === 'elastic_ecs'
                      ? 'https://elastic.internal:9200 or /var/log/gantry-ecs.ndjson'
                      : 'https://soar.internal/hooks/gantry'
                  }
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              {sinkKind === 'elastic_ecs' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Index / Data Stream Name
                  </label>
                  <input
                    type="text"
                    value={sinkIndex}
                    onChange={(e) => setSinkIndex(e.target.value)}
                    placeholder="gantry-events"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {sinkKind === 'sentinel_webhook'
                    ? 'Bearer Token (optional)'
                    : sinkKind === 'elastic_ecs'
                    ? 'Elastic API Key (optional)'
                    : 'Secret Header Value (optional)'}
                </label>
                <input
                  type="password"
                  value={sinkSecret}
                  onChange={(e) => setSinkSecret(e.target.value)}
                  placeholder="Stored server-side and redacted in API responses"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
            </div>
          )}

          {/* Minimum Score */}
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Minimum Score Threshold
            </label>
            <div className="flex items-center gap-3">
              <input
                type="number"
                min={0}
                max={10000}
                value={sinkMinScore}
                onChange={(e) => setSinkMinScore(Math.max(0, Number(e.target.value) || 0))}
                className="w-28 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                0 = all scans • 500 = suspicious & above • 1000 = malicious only
              </span>
            </div>
          </div>
        </form>
      </Modal>
    </div>
  );
}
