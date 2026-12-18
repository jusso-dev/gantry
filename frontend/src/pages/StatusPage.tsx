import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  ClipboardList,
  Cpu,
  Database,
  ExternalLink,
  FileCode2,
  HeartPulse,
  Loader2,
  Lock,
  Network,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Send,
  Shield,
  Trash2,
  Zap,
} from 'lucide-react';
import { systemApi } from '../api/client';
import type {
  AddSinkPayload,
  AuditLogEntry,
  IcapStatus,
  SinkStatus,
  SystemStatusResponse,
} from '../api/types';
import { bytesToSize, formatRelativeTime, formatTimestamp, formatUptime } from '../lib/format';
import { useAuth } from '../context/AuthContext';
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
      badgeClass: 'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]',
    };
  }
  if (norm.includes('sentinel')) {
    return {
      label: 'Sentinel Webhook',
      badgeClass: 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-accent)]',
    };
  }
  if (norm.includes('elastic') || norm.includes('ecs')) {
    return {
      label: 'Elastic ECS',
      badgeClass:
        'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
    };
  }
  return {
    label: 'Generic Webhook',
    badgeClass: 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)]',
  };
}

function formatAuditOutcome(outcome: string): string {
  const norm = outcome.toLowerCase();
  if (norm === 'ok' || norm === 'success' || norm === 'allowed' || norm === 'created' || norm === 'updated') {
    return 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]';
  }
  if (norm === 'denied' || norm === 'failed' || norm === 'failure' || norm === 'error' || norm === 'blocked') {
    return 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]';
  }
  return 'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]';
}

export function StatusPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const toast = useToast();
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [icap, setIcap] = useState<IcapStatus | null>(null);
  const [loading, setLoading] = useState(true);

  // Security Audit Log state (admin-only)
  const [auditItems, setAuditItems] = useState<AuditLogEntry[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditActionFilter, setAuditActionFilter] = useState('');
  const [auditError, setAuditError] = useState<string | null>(null);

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

  const loadIcap = useCallback(async () => {
    try {
      const res = await systemApi.icap();
      setIcap(res);
    } catch {
      // ICAP status endpoint may be unavailable during early startup
    }
  }, []);

  const loadAudit = useCallback(
    async (actionOverride?: string) => {
      if (!isAdmin) return;
      setAuditLoading(true);
      setAuditError(null);
      const filterVal = (actionOverride ?? auditActionFilter).trim();
      try {
        const res = await systemApi.audit({
          limit: 50,
          action: filterVal || undefined,
        });
        setAuditItems(Array.isArray(res?.items) ? res.items : []);
        setAuditTotal(typeof res?.total === 'number' ? res.total : res?.items?.length ?? 0);
      } catch (err) {
        setAuditError(err instanceof Error ? err.message : 'Unable to load security audit log');
      } finally {
        setAuditLoading(false);
      }
    },
    [isAdmin, auditActionFilter]
  );

  const refreshAll = useCallback(async () => {
    await Promise.all([load(), loadSinks(), loadIcap(), isAdmin ? loadAudit() : Promise.resolve()]);
  }, [load, loadSinks, loadIcap, isAdmin, loadAudit]);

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
    if (!isAdmin) return;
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
    if (!isAdmin) return;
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
    if (!isAdmin) return;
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
  const openApiUrl = `${window.location.origin}/api/v4/openapi.json`;
  const collectionEntries = Object.entries(status?.counts ?? {});

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
            System Status & Telemetry
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Runtime health, datastore collection inventory, SIEM output sinks, fast-path ingress, and MCP endpoints.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refreshAll()}
          className="g-btn-secondary"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
          Refresh
        </button>
      </div>

      {/* Horizontal System Telemetry Strip */}
      <div className="g-surface grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)]">
        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
            Status
          </div>
          <div className="mt-1 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-[var(--verdict-safe)] shrink-0" />
            <span className="text-lg font-bold uppercase text-[var(--verdict-safe)]">
              {status?.status || 'ONLINE'}
            </span>
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
            Version
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            v{status?.version || '0.1.0'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
            Uptime
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            {formatUptime(status?.uptime_secs)}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
            Queue Depth
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            {(status?.queue_depth ?? 0).toLocaleString()}
          </div>
        </div>

        <div className="px-4 py-3 col-span-2 sm:col-span-1">
          <div className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
            Storage Size
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            {bytesToSize(status?.storage_bytes)}
          </div>
        </div>
      </div>

      {/* ICAP Server (RFC 3507) & OpenAPI 3.1 Telemetry Strip */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <Network className="w-3.5 h-3.5 text-[var(--color-teal)]" strokeWidth={1.75} />
            <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              ICAP Server (RFC 3507) &amp; OpenAPI 3.1
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold uppercase ${
                icap?.enabled
                  ? 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]'
                  : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[var(--color-muted)]'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  icap?.enabled ? 'bg-[var(--color-teal)]' : 'bg-[var(--color-rule-strong)]'
                }`}
              />
              {icap?.enabled ? 'ICAP Active' : 'ICAP Standby'}
            </span>
            <a
              href="/api/v4/openapi.json"
              target="_blank"
              rel="noopener noreferrer"
              className="g-btn-secondary !h-7 !px-2.5 !text-[11px]"
            >
              <FileCode2 className="w-3 h-3" strokeWidth={1.75} />
              OpenAPI 3.1 JSON
              <ExternalLink className="w-3 h-3" strokeWidth={1.75} />
            </a>
            <a
              href="/metrics"
              target="_blank"
              rel="noopener noreferrer"
              className="g-btn-secondary !h-7 !px-2.5 !text-[11px]"
              title="Prometheus metrics scrape endpoint"
            >
              <Activity className="w-3 h-3" strokeWidth={1.75} />
              Prometheus /metrics
              <ExternalLink className="w-3 h-3" strokeWidth={1.75} />
            </a>
            <a
              href="/readyz"
              target="_blank"
              rel="noopener noreferrer"
              className="g-btn-secondary !h-7 !px-2.5 !text-[11px]"
              title="Kubernetes readiness probe endpoint"
            >
              <HeartPulse className="w-3 h-3" strokeWidth={1.75} />
              Readiness /readyz
              <ExternalLink className="w-3 h-3" strokeWidth={1.75} />
            </a>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)] bg-[var(--color-paper-2)]">
          <div className="px-4 py-3">
            <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
              ICAP Bind
            </div>
            <div className="mt-1 font-mono text-xs font-semibold text-[var(--color-ink)] truncate" title={icap?.bind || 'Disabled'}>
              {icap?.bind || '—'}
            </div>
            <div className="text-[10px] text-[var(--color-muted)] mt-0.5 truncate">
              Policy: {icap?.default_policy || 'default'}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
              ICAP Requests
            </div>
            <div className="mt-1 text-base font-bold tabular-nums text-[var(--color-ink)]">
              {(icap?.requests_total ?? 0).toLocaleString()}
            </div>
            <div className="text-[10px] tabular-nums text-[var(--color-muted)] mt-0.5">
              Errors: {(icap?.errors_count ?? 0).toLocaleString()}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
              Clean
            </div>
            <div className="mt-1 text-base font-bold tabular-nums text-[var(--verdict-safe)]">
              {(icap?.clean_count ?? 0).toLocaleString()}
            </div>
            <div className="text-[10px] text-[var(--color-muted)] mt-0.5">
              204 / Verified
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
              Sanitised
            </div>
            <div className="mt-1 text-base font-bold tabular-nums text-[var(--color-teal)]">
              {(icap?.sanitised_count ?? 0).toLocaleString()}
            </div>
            <div className="text-[10px] text-[var(--color-muted)] mt-0.5">
              200 / Rebuilt
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
              Disallowed
            </div>
            <div
              className={`mt-1 text-base font-bold tabular-nums ${
                (icap?.disallowed_count ?? 0) > 0
                  ? 'text-[var(--verdict-critical)]'
                  : 'text-[var(--color-ink)]'
              }`}
            >
              {(icap?.disallowed_count ?? 0).toLocaleString()}
            </div>
            <div className="text-[10px] text-[var(--color-muted)] mt-0.5">
              403 / Blocked
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="flex items-center justify-between gap-1">
              <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                OpenAPI Spec
              </span>
              <CopyButton value={openApiUrl} />
            </div>
            <a
              href="/api/v4/openapi.json"
              target="_blank"
              rel="noopener noreferrer"
              className="mt-1 block font-mono text-xs font-semibold text-[var(--color-accent)] hover:underline truncate"
            >
              /api/v4/openapi.json
            </a>
            <div className="text-[10px] text-[var(--color-muted)] mt-0.5">
              REST v4 &amp; CDR Schema
            </div>
          </div>
        </div>
      </section>

      {/* Compact Hairline-Divided Collection Inventory Ledger */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <Database className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
            <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              Collection Inventory
            </h2>
          </div>
          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
            {collectionEntries.length} collections
          </span>
        </div>

        {collectionEntries.length > 0 ? (
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-px bg-[var(--color-rule)]">
            {collectionEntries.map(([col, count]) => (
              <div key={col} className="bg-[var(--color-paper-2)] px-3.5 py-2.5">
                <div className="text-[10px] font-semibold uppercase tracking-[0.05em] text-[var(--color-muted)] truncate">
                  {col}
                </div>
                <div className="text-base font-semibold tabular-nums text-[var(--color-ink)] mt-0.5">
                  {Number(count).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="px-4 py-6 text-center text-xs text-[var(--color-muted)]">
            No collection metrics reported yet.
          </div>
        )}
      </section>

      {/* SIEM / Sentinel Output Sinks */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap bg-[var(--color-paper-inset)]">
          <div>
            <div className="flex items-center gap-2">
              <Radio className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
              <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                SIEM / Sentinel Output Sinks
              </h2>
            </div>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              Stream completed triage verdicts & alerts directly to Microsoft Sentinel, CEF Syslog, Elastic ECS, or SOAR webhooks.
            </p>
          </div>
          {isAdmin ? (
            <button
              type="button"
              onClick={() => setAddOpen(true)}
              className="g-btn-primary h-8!"
            >
              <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              Add sink
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2 py-1 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[11px] font-medium text-[var(--color-muted)]">
              <Lock className="w-3 h-3" strokeWidth={1.75} />
              Read-only · Admin required to manage sinks
            </span>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Sink</th>
                <th className="px-4 py-2 font-medium">Type</th>
                <th className="px-4 py-2 font-medium">Target</th>
                <th className="px-4 py-2 font-medium text-right">Min Score</th>
                <th className="px-4 py-2 font-medium text-right">Sent / Errors</th>
                <th className="px-4 py-2 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {sinks.map((sink) => {
                const kindInfo = formatSinkKind(sink.kind);
                const isTesting = testingId === sink.id;
                const isDeleting = deletingId === sink.id;
                return (
                  <tr key={sink.id} className="g-row-hover">
                    <td className="px-4 py-2.5 align-middle">
                      <div className="flex items-center gap-2">
                        <span
                          className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            sink.enabled
                              ? 'bg-[var(--verdict-safe)]'
                              : 'bg-[var(--color-rule-strong)]'
                          }`}
                          title={sink.enabled ? 'Enabled' : 'Disabled'}
                        />
                        <span className="font-semibold text-[var(--color-ink)]">
                          {sink.name}
                        </span>
                      </div>
                      {sink.last_error && (
                        <div
                          className="text-[10px] text-[var(--verdict-critical)] truncate max-w-xs mt-0.5"
                          title={sink.last_error}
                        >
                          Last error: {sink.last_error}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                      <span
                        className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${kindInfo.badgeClass}`}
                      >
                        {kindInfo.label}
                      </span>
                    </td>
                    <td
                      className="px-4 py-2.5 align-middle font-mono text-[11px] text-[var(--color-ink-2)] max-w-xs truncate"
                      title={sink.target}
                    >
                      {sink.target}
                    </td>
                    <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
                      ≥ {sink.min_score}
                    </td>
                    <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5 tabular-nums">
                        <span className="text-[var(--verdict-safe)] font-semibold">
                          {sink.sent_count.toLocaleString()}
                        </span>
                        <span className="text-[var(--color-rule-strong)]">/</span>
                        <span
                          className={
                            sink.error_count > 0
                              ? 'text-[var(--verdict-critical)] font-semibold'
                              : 'text-[var(--color-muted)]'
                          }
                        >
                          {sink.error_count.toLocaleString()}
                        </span>
                      </div>
                      {sink.last_sent && (
                        <div className="text-[10px] tabular-nums text-[var(--color-muted)] mt-0.5">
                          {formatRelativeTime(sink.last_sent)}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                      {isAdmin ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isTesting || isDeleting}
                            onClick={() => void handleTestSink(sink)}
                            className="g-btn-secondary h-7! px-2.5! text-[11px]!"
                            title="Send synthetic test event to this sink"
                          >
                            {isTesting ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : (
                              <Send className="w-3 h-3" strokeWidth={1.75} />
                            )}
                            Test
                          </button>
                          <button
                            type="button"
                            disabled={isDeleting || isTesting}
                            onClick={() => void handleDeleteSink(sink)}
                            className="g-btn-danger h-7! px-2.5! text-[11px]!"
                            title="Delete sink"
                          >
                            {isDeleting ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : (
                              <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                            )}
                            Delete
                          </button>
                        </div>
                      ) : (
                        <span className="text-[11px] text-[var(--color-muted)]">Read-only</span>
                      )}
                    </td>
                  </tr>
                );
              })}

              {!sinksLoading && sinks.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center">
                    <div className="text-xs text-[var(--color-muted)] space-y-1">
                      <p className="font-medium text-[var(--color-ink-2)]">
                        No SIEM output sinks configured yet.
                      </p>
                      <p>
                        Click <span className="font-semibold text-[var(--color-ink)]">Add sink</span> above or configure via{' '}
                        <code className="font-mono text-[11px] text-[var(--color-ink-2)]">GANTRY_SYSLOG_ADDR</code>,{' '}
                        <code className="font-mono text-[11px] text-[var(--color-ink-2)]">GANTRY_SENTINEL_WEBHOOK_URL</code>,{' '}
                        <code className="font-mono text-[11px] text-[var(--color-ink-2)]">GANTRY_ELASTIC_URL</code>, or{' '}
                        <code className="font-mono text-[11px] text-[var(--color-ink-2)]">GANTRY_WEBHOOK_URL</code>.
                      </p>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Fast-Path Ingress (/api/v4/ingest/) & MCP (/api/v4/mcp) Technical Reference Panel */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <Zap className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
            <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              Fast-Path Ingress (/api/v4/ingest/) & MCP (/api/v4/mcp)
            </h2>
          </div>
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] text-[10px] font-semibold">
            <Shield className="w-3 h-3" strokeWidth={1.75} />
            TLP:RED Outbound Guard Active
          </span>
        </div>

        <div className="p-4 space-y-4 bg-[var(--color-paper-inset)]">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {/* Ingest Endpoint */}
            <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                  Synchronous Scan Ingress
                </span>
                <CopyButton value={ingestUrl} label="Copy URL" />
              </div>
              <div className="font-mono text-xs text-[var(--color-ink)] truncate">
                POST {ingestUrl}
              </div>
              <p className="text-[11px] text-[var(--color-ink-2)] leading-relaxed">
                Strelka-inspired synchronous endpoint for email gateways, ICAP proxies, and Zeek/Suricata pipelines. Returns flat JSON verdicts with configurable persistence (
                <code className="font-mono text-[var(--color-ink)]">persist=malicious|always|never</code>).
              </p>
            </div>

            {/* MCP Endpoint */}
            <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                  <Bot className="w-3 h-3 text-[var(--color-accent)]" strokeWidth={1.75} />
                  Model Context Protocol (MCP)
                </span>
                <CopyButton value={mcpUrl} label="Copy URL" />
              </div>
              <div className="font-mono text-xs text-[var(--color-ink)] truncate">
                POST {mcpUrl}
              </div>
              <p className="text-[11px] text-[var(--color-ink-2)] leading-relaxed">
                JSON-RPC 2.0 server (<code className="font-mono text-[var(--color-ink)]">initialize</code>,{' '}
                <code className="font-mono text-[var(--color-ink)]">tools/list</code>,{' '}
                <code className="font-mono text-[var(--color-ink)]">tools/call</code>) for AI-assisted sample submission, search, alert triage, badlist/safelist management, and signature lookups.
              </p>
            </div>
          </div>

          {/* External Engines Technical Reference Ledger */}
          <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] overflow-hidden grid grid-cols-1 md:grid-cols-2 gap-px bg-[var(--color-rule)]">
            <div className="bg-[var(--color-paper-2)] p-3 space-y-1">
              <div className="text-xs font-semibold text-[var(--color-ink)]">
                ClamAV (<code className="font-mono">clamd</code> INSTREAM)
              </div>
              <p className="text-[11px] text-[var(--color-muted)]">
                Pure-Rust TCP <code className="font-mono text-[var(--color-ink-2)]">zINSTREAM</code> scanner (zero C deps). Configure via{' '}
                <code className="font-mono text-[var(--color-ink-2)]">GANTRY_CLAMD_ADDR</code> or{' '}
                <code className="font-mono text-[var(--color-ink-2)]">ClamAvService</code> config{' '}
                <code className="font-mono text-[var(--color-ink-2)]">addr</code>.
              </p>
            </div>

            <div className="bg-[var(--color-paper-2)] p-3 space-y-1">
              <div className="text-xs font-semibold text-[var(--color-ink)]">
                OPSWAT MetaDefender Cloud v4
              </div>
              <p className="text-[11px] text-[var(--color-muted)]">
                Multi-engine AV hash lookup (<code className="font-mono text-[var(--color-ink-2)]">/v4/hash/&#123;sha256&#125;</code>). Set{' '}
                <code className="font-mono text-[var(--color-ink-2)]">GANTRY_METADEFENDER_API_KEY</code> or{' '}
                <code className="font-mono text-[var(--color-ink-2)]">MetaDefenderService</code>{' '}
                <code className="font-mono text-[var(--color-ink-2)]">api_key</code>.
              </p>
            </div>

            <div className="bg-[var(--color-paper-2)] p-3 space-y-1">
              <div className="text-xs font-semibold text-[var(--color-ink)]">
                VirusTotal v3
              </div>
              <p className="text-[11px] text-[var(--color-muted)]">
                Hash reputation & engine breakdown (<code className="font-mono text-[var(--color-ink-2)]">/api/v3/files/&#123;sha256&#125;</code>). Set{' '}
                <code className="font-mono text-[var(--color-ink-2)]">GANTRY_VT_API_KEY</code> or{' '}
                <code className="font-mono text-[var(--color-ink-2)]">VirusTotalService</code>{' '}
                <code className="font-mono text-[var(--color-ink-2)]">api_key</code>.
              </p>
            </div>

            <div className="bg-[var(--color-paper-2)] p-3 space-y-1">
              <div className="text-xs font-semibold text-[var(--color-ink)]">
                CAPEv2 Sandbox & CDR Hook
              </div>
              <p className="text-[11px] text-[var(--color-muted)]">
                Dynamic detonation & process trees via{' '}
                <code className="font-mono text-[var(--color-ink-2)]">GANTRY_CAPE_URL</code> /{' '}
                <code className="font-mono text-[var(--color-ink-2)]">GANTRY_CAPE_TOKEN</code>; optional pixel CDR via{' '}
                <code className="font-mono text-[var(--color-ink-2)]">GANTRY_DANGERZONE_CMD</code>.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Service Health Ledger */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <Cpu className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
            <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              Service Health Ledger
            </h2>
          </div>
          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
            {(status?.services_summary ?? []).length} services
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Service</th>
                <th className="px-4 py-2 font-medium">Stage</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium text-right">Runs</th>
                <th className="px-4 py-2 font-medium text-right">Errors</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {(status?.services_summary ?? []).map((svc) => (
                <tr key={svc.name} className="g-row-hover">
                  <td className="px-4 py-2.5 font-semibold text-[var(--color-ink)]">{svc.name}</td>
                  <td className="px-4 py-2.5 text-[11px] font-medium text-[var(--color-muted)]">
                    {svc.stage}
                  </td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                        svc.enabled
                          ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                          : 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]'
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          svc.enabled ? 'bg-[var(--verdict-safe)]' : 'bg-[var(--color-rule-strong)]'
                        }`}
                      />
                      {svc.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-right tabular-nums text-[var(--color-ink)]">
                    {(svc.runs ?? 0).toLocaleString()}
                  </td>
                  <td
                    className={`px-4 py-2.5 text-right tabular-nums ${
                      (svc.errors ?? 0) > 0
                        ? 'text-[var(--verdict-critical)] font-semibold'
                        : 'text-[var(--color-muted)]'
                    }`}
                  >
                    {(svc.errors ?? 0).toLocaleString()}
                  </td>
                </tr>
              ))}
              {(status?.services_summary ?? []).length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-[var(--color-muted)]">
                    No service telemetry reported yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Security Audit Log (Admin-only) */}
      {isAdmin && (
        <section className="g-surface overflow-hidden">
          <div className="g-panel-header flex-wrap bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <ClipboardList className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
              <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Security Audit Log
              </h2>
              <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                ({auditTotal.toLocaleString()})
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void loadAudit();
                }}
                className="relative"
              >
                <Search
                  className="w-3 h-3 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                  strokeWidth={1.75}
                />
                <input
                  type="text"
                  value={auditActionFilter}
                  onChange={(e) => setAuditActionFilter(e.target.value)}
                  placeholder="Filter action (e.g. auth.login)"
                  className="g-input !h-7 !w-52 !pl-7 text-[11px]"
                  aria-label="Filter audit log by action"
                />
              </form>
              <button
                type="button"
                onClick={() => void loadAudit()}
                disabled={auditLoading}
                className="g-btn-secondary !h-7 !px-2.5 !text-[11px]"
              >
                <RefreshCw
                  className={`w-3 h-3 ${auditLoading ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
                Refresh
              </button>
            </div>
          </div>

          {auditError ? (
            <div className="px-4 py-6 text-xs text-[var(--verdict-critical)]">{auditError}</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--color-rule)] text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                    <th className="px-4 py-2 font-medium">Timestamp</th>
                    <th className="px-4 py-2 font-medium">Actor</th>
                    <th className="px-4 py-2 font-medium">Action</th>
                    <th className="px-4 py-2 font-medium">Target</th>
                    <th className="px-4 py-2 font-medium text-right">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-rule)]">
                  {auditItems.map((entry) => (
                    <tr key={entry.id} className="g-row-hover">
                      <td
                        className="px-4 py-2 align-middle text-[11px] tabular-nums text-[var(--color-muted)] whitespace-nowrap"
                        title={formatTimestamp(entry.ts)}
                      >
                        {formatRelativeTime(entry.ts)}
                      </td>
                      <td className="px-4 py-2 align-middle font-semibold text-[var(--color-ink)] whitespace-nowrap">
                        {entry.actor || 'system'}
                      </td>
                      <td className="px-4 py-2 align-middle whitespace-nowrap">
                        <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[10px] font-semibold text-[var(--color-ink-2)]">
                          {entry.action}
                        </span>
                      </td>
                      <td
                        className="px-4 py-2 align-middle font-mono text-[11px] text-[var(--color-ink-2)] max-w-xs truncate"
                        title={entry.target || undefined}
                      >
                        {entry.target || '—'}
                      </td>
                      <td className="px-4 py-2 align-middle text-right whitespace-nowrap">
                        <span
                          className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold uppercase ${formatAuditOutcome(entry.outcome)}`}
                        >
                          {entry.outcome}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {!auditLoading && auditItems.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-[var(--color-muted)]">
                        No audit events recorded{auditActionFilter.trim() ? ` matching "${auditActionFilter.trim()}"` : ''}.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Add SIEM Sink Modal */}
      <Modal
        open={isAdmin && addOpen}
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
              className="g-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="submit"
              form="add-sink-form"
              disabled={addBusy}
              className="g-btn-primary"
            >
              {addBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {addBusy ? 'Saving…' : 'Create sink'}
            </button>
          </>
        }
      >
        <form id="add-sink-form" onSubmit={(e) => void handleAddSink(e)} className="space-y-4">
          {/* Sink Type Grid */}
          <div>
            <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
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
                    className={`text-left p-2.5 rounded-[var(--radius-sm)] border cursor-pointer transition-colors duration-[140ms] ${
                      selected
                        ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-ink)]'
                        : 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] hover:border-[var(--color-rule-strong)] text-[var(--color-ink-2)]'
                    }`}
                  >
                    <div className="text-xs font-semibold text-[var(--color-ink)]">{opt.label}</div>
                    <div className="text-[11px] text-[var(--color-muted)] mt-0.5">
                      {opt.subtitle}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Sink Name */}
          <div>
            <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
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
              className="g-input"
            />
          </div>

          {/* Kind-Specific Target Fields */}
          {sinkKind === 'cef_syslog' ? (
            <div className="grid grid-cols-12 gap-2.5">
              <div className="col-span-3">
                <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                  Protocol
                </label>
                <select
                  value={syslogProto}
                  onChange={(e) => setSyslogProto(e.target.value === 'tcp' ? 'tcp' : 'udp')}
                  className="g-input"
                >
                  <option value="udp">UDP</option>
                  <option value="tcp">TCP</option>
                </select>
              </div>
              <div className="col-span-6">
                <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                  Syslog Host / IP
                </label>
                <input
                  type="text"
                  required
                  value={syslogHost}
                  onChange={(e) => setSyslogHost(e.target.value)}
                  placeholder="10.0.10.25"
                  className="g-input font-mono"
                />
              </div>
              <div className="col-span-3">
                <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                  Port
                </label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  required
                  value={syslogPort}
                  onChange={(e) => setSyslogPort(Number(e.target.value) || 514)}
                  className="g-input tabular-nums"
                />
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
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
                  className="g-input font-mono"
                />
              </div>

              {sinkKind === 'elastic_ecs' && (
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    Index / Data Stream Name
                  </label>
                  <input
                    type="text"
                    value={sinkIndex}
                    onChange={(e) => setSinkIndex(e.target.value)}
                    placeholder="gantry-events"
                    className="g-input"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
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
                  className="g-input"
                />
              </div>
            </div>
          )}

          {/* Minimum Score */}
          <div>
            <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
              Minimum Score Threshold
            </label>
            <div className="flex flex-wrap items-center gap-3">
              <input
                type="number"
                min={0}
                max={10000}
                value={sinkMinScore}
                onChange={(e) => setSinkMinScore(Math.max(0, Number(e.target.value) || 0))}
                className="g-input w-28! tabular-nums"
              />
              <span className="text-[11px] text-[var(--color-muted)]">
                0 = all scans · 500 = suspicious & above · 1000 = malicious only
              </span>
            </div>
          </div>
        </form>
      </Modal>
    </div>
  );
}
