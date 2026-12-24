import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ExternalLink,
  FileCode2,
  HeartPulse,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Send,
  Shield,
  Trash2,
} from 'lucide-react';
import { ApiError, systemApi } from '../api/client';
import type {
  AddSinkPayload,
  AuditLogEntry,
  AvEngineSummaryItem,
  AvHealthResponse,
  AvTestResponse,
  IcapStatus,
  MdeSystemStatus,
  SinkStatus,
  SystemStatusResponse,
} from '../api/types';
import { bytesToSize, formatRelativeTime, formatTimestamp, formatUptime } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { CopyButton } from '../components/CopyButton';
import { Modal } from '../components/Modal';

type UiSinkKind =
  | 'cef_syslog'
  | 'sentinel_webhook'
  | 'elastic_ecs'
  | 'generic_webhook'
  | 'mde_indicators';

const MDE_REGIONS = [
  { label: 'Australia (au.api.security.microsoft.com)', url: 'https://au.api.security.microsoft.com' },
  { label: 'Global (api.security.microsoft.com)', url: 'https://api.security.microsoft.com' },
  { label: 'Europe (eu.api.security.microsoft.com)', url: 'https://eu.api.security.microsoft.com' },
  { label: 'United Kingdom (uk.api.security.microsoft.com)', url: 'https://uk.api.security.microsoft.com' },
  { label: 'United States (us.api.security.microsoft.com)', url: 'https://us.api.security.microsoft.com' },
];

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
  {
    value: 'mde_indicators',
    label: 'MDE Indicators',
    subtitle: 'Closed-loop SHA-256 block/audit push to Microsoft Defender',
  },
];

function formatSinkKind(kind: string): { label: string; badgeClass: string } {
  const norm = kind.toLowerCase().replace(/[^a-z]/g, '');
  if (norm.includes('mde')) {
    return {
      label: 'MDE Indicators',
      badgeClass: 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]',
    };
  }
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
  const canReadAudit =
    isAdmin || (user?.roles ?? []).some((role) => role.toLowerCase() === 'auditor');
  const toast = useToast();
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [icap, setIcap] = useState<IcapStatus | null>(null);
  const [mdeStatus, setMdeStatus] = useState<MdeSystemStatus | null>(null);
  const [avHealth, setAvHealth] = useState<AvHealthResponse | null>(null);
  const [testingEngineId, setTestingEngineId] = useState<string | null>(null);
  const [avTestResults, setAvTestResults] = useState<Record<string, AvTestResponse>>({});
  const [loading, setLoading] = useState(true);

  // Security Audit Log state (admin-only)
  const [auditItems, setAuditItems] = useState<AuditLogEntry[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditActionFilter, setAuditActionFilter] = useState('');
  const [auditFilter, setAuditFilter] = useState('');
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditRefused, setAuditRefused] = useState(false);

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
  const [sinkAuditEvents, setSinkAuditEvents] = useState(false);
  const [mdeTenantId, setMdeTenantId] = useState('');
  const [mdeClientId, setMdeClientId] = useState('');
  const [mdeSecretEnv, setMdeSecretEnv] = useState('GANTRY_MDE_CLIENT_SECRET');
  const [mdeApiUrl, setMdeApiUrl] = useState('https://au.api.security.microsoft.com');
  const [mdeAction, setMdeAction] = useState<'Audit' | 'Warn' | 'Block' | 'BlockAndRemediate'>('Block');
  const [mdeExpirationDays, setMdeExpirationDays] = useState(90);

  const loadSinks = useCallback(async () => {
    if (!isAdmin) return;
    setSinksLoading(true);
    try {
      const list = await systemApi.sinks();
      setSinks(Array.isArray(list) ? list : []);
    } catch {
      // Keep UI responsive even if backend is still starting or sinks endpoint is disabled
    } finally {
      setSinksLoading(false);
    }
  }, [isAdmin]);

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

  const loadMde = useCallback(async () => {
    if (!isAdmin) return;
    try {
      const res = await systemApi.mde();
      setMdeStatus(res);
    } catch {
      // MDE status endpoint may be unavailable during early startup
    }
  }, [isAdmin]);

  const loadAvHealth = useCallback(async () => {
    try {
      const res = await systemApi.avHealth();
      setAvHealth(res);
    } catch {
      // AV health endpoint may be unavailable during early startup
    }
  }, []);

  const handleTestAvEngine = useCallback(
    async (engineId: string, label: string) => {
      if (!isAdmin) return;
      setTestingEngineId(engineId);
      try {
        const res = await systemApi.avTest(engineId);
        setAvTestResults((prev) => ({ ...prev, [engineId]: res }));
        if (res.ok) {
          toast.success(`${label}: ${res.message}`);
        } else {
          toast.error(`${label}: ${res.message}`);
        }
        void loadAvHealth();
        if (engineId.startsWith('mde_')) {
          void loadMde();
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : `Failed to test ${label}`);
      } finally {
        setTestingEngineId(null);
      }
    },
    [isAdmin, toast, loadAvHealth, loadMde]
  );

  const loadAudit = useCallback(async () => {
    if (!canReadAudit) return;
    setAuditLoading(true);
    setAuditError(null);
    try {
      const res = await systemApi.audit({ limit: 50, action: auditFilter || undefined });
      setAuditItems(Array.isArray(res?.items) ? res.items : []);
      setAuditTotal(typeof res?.total === 'number' ? res.total : res?.items?.length ?? 0);
      setAuditRefused(false);
    } catch (err) {
      setAuditRefused(err instanceof ApiError && err.statusCode === 403);
      setAuditError(err instanceof Error ? err.message : 'Unable to load security audit log');
    } finally {
      setAuditLoading(false);
    }
  }, [canReadAudit, auditFilter]);

  /** Setting a new filter reloads the page, and an unchanged one does not. */
  const applyAuditFilter = () => {
    const typed = auditActionFilter.trim();
    if (typed === auditFilter) void loadAudit();
    else setAuditFilter(typed);
  };

  const refreshAll = useCallback(async () => {
    await Promise.all([
      load(),
      loadSinks(),
      loadIcap(),
      loadMde(),
      loadAvHealth(),
      canReadAudit ? loadAudit() : Promise.resolve(),
    ]);
  }, [load, loadSinks, loadIcap, loadMde, loadAvHealth, canReadAudit, loadAudit]);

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
    setSinkAuditEvents(false);
    setMdeTenantId('');
    setMdeClientId('');
    setMdeSecretEnv('GANTRY_MDE_CLIENT_SECRET');
    setMdeApiUrl('https://au.api.security.microsoft.com');
    setMdeAction('Block');
    setMdeExpirationDays(90);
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
    } else if (sinkKind === 'mde_indicators') {
      const tenant_id = mdeTenantId.trim();
      const client_id = mdeClientId.trim();
      if (!tenant_id || !client_id) {
        toast.error('Entra ID Tenant ID and Client ID are required');
        return;
      }
      const api_url = mdeApiUrl.trim() || 'https://au.api.security.microsoft.com';
      payload = {
        name: trimmedName,
        kind: 'mde_indicators',
        target: api_url,
        tenant_id,
        client_id,
        client_secret_env: mdeSecretEnv.trim() || 'GANTRY_MDE_CLIENT_SECRET',
        ...(sinkSecret.trim() ? { client_secret: sinkSecret.trim() } : {}),
        api_url,
        action: mdeAction,
        expiration_days: Math.max(1, Math.min(3650, Number(mdeExpirationDays) || 90)),
        min_score: Number(sinkMinScore) || 500,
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
      await systemApi.addSink({
        ...payload,
        audit_events: sinkAuditEvents && sinkKind !== 'mde_indicators',
      });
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
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            System status
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Runtime health, datastore inventory, SIEM sinks, and endpoints.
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

      {!!status?.audit_write_failures && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
        >
          {status.audit_write_failures === 1
            ? 'An entry is missing from the audit log because it could not be written.'
            : `${status.audit_write_failures.toLocaleString()} entries are missing from the audit log because they could not be written.`}{' '}
          Check that the server&apos;s disk is not full. The server log says what each entry was
          about. While this lasts, files are not released.
        </p>
      )}

      {/* Horizontal System Telemetry Strip */}
      <div className="g-surface grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)]">
        <div className="px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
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
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            Version
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            v{status?.version || '0.1.0'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            Uptime
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            {formatUptime(status?.uptime_secs)}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            Queue depth
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            {status?.queue_depth == null ? '—' : status.queue_depth.toLocaleString()}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            Storage size
          </div>
          <div className="mt-1 text-lg font-bold tabular-nums text-[var(--color-ink)]">
            {status?.storage_bytes == null ? '—' : bytesToSize(status.storage_bytes)}
          </div>
        </div>

        <div className="px-4 py-3" title={status?.sandbox_mode || 'Unknown'}>
          <div className="text-[11px] font-medium text-[var(--color-muted)]">
            Parser sandbox
          </div>
          <div className="mt-1 flex items-center gap-1.5">
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                !status?.sandbox_mode
                  ? 'bg-[var(--color-rule-strong)]'
                  : status.sandbox_mode.startsWith('out-of-process')
                    ? 'bg-[var(--verdict-safe)]'
                    : 'bg-[var(--verdict-suspicious)]'
              }`}
            />
            <span className="text-sm font-bold uppercase text-[var(--color-ink)] truncate">
              {status?.sandbox_mode?.includes('seccomp-bpf')
                ? 'SECCOMP-BPF'
                : status?.sandbox_mode?.startsWith('out-of-process')
                  ? 'RLIMITS'
                  : status?.sandbox_mode
                    ? 'IN-PROCESS'
                    : '—'}
            </span>
          </div>
          <div className="text-[10px] text-[var(--color-muted)] truncate">
            {status?.sandbox_mode?.includes('seccomp-bpf')
              ? 'CDR + 5 parsers isolated'
              : status?.sandbox_mode?.startsWith('out-of-process')
                ? 'OS rlimits + cleared env'
                : status?.sandbox_mode
                  ? 'Sandbox disabled'
                  : isAdmin
                    ? 'Not reported'
                    : 'Visible to administrators'}
          </div>
        </div>
      </div>

      {/* ICAP Server (RFC 3507) & OpenAPI 3.1 Telemetry Strip */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            ICAP server (RFC 3507) &amp; OpenAPI 3.1
          </h2>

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
              className="g-btn-secondary h-7 px-2.5 text-[11px]"
            >
              <FileCode2 className="w-3 h-3" strokeWidth={1.75} />
              OpenAPI 3.1 JSON
              <ExternalLink className="w-3 h-3" strokeWidth={1.75} />
            </a>
            <a
              href="/metrics"
              target="_blank"
              rel="noopener noreferrer"
              className="g-btn-secondary h-7 px-2.5 text-[11px]"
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
              className="g-btn-secondary h-7 px-2.5 text-[11px]"
              title="Kubernetes readiness probe endpoint"
            >
              <HeartPulse className="w-3 h-3" strokeWidth={1.75} />
              Readiness /readyz
              <ExternalLink className="w-3 h-3" strokeWidth={1.75} />
            </a>
          </div>
        </div>

        {icap?.enabled && (
          <p
            role={icap.upload_policy ? undefined : 'alert'}
            className={`px-4 py-2.5 border-b border-[var(--color-rule)] text-xs ${
              icap.upload_policy ? 'text-[var(--color-ink-2)]' : 'text-[var(--verdict-critical)]'
            }`}
          >
            {icap.upload_policy
              ? `Uploads must satisfy the "${icap.upload_policy.policy}" transfer policy for ${icap.upload_policy.target_classification}. ${icap.upload_blocked_count.toLocaleString()} blocked.`
              : 'Uploads are not checked for protective markings, caveats, dirty words, or DLP, so ICAP will not stop marked files leaving. Set --icap-upload-policy to check them.'}
          </p>
        )}

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)] bg-[var(--color-paper-2)]">
          <div className="px-4 py-3">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
              ICAP bind
            </div>
            <div className="mt-1 font-mono text-xs font-semibold text-[var(--color-ink)] truncate" title={icap?.bind || 'Disabled'}>
              {icap?.bind || '—'}
            </div>
            <div className="text-[10px] text-[var(--color-muted)] mt-0.5 truncate">
              Policy: {icap?.default_policy || 'default'}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
              ICAP requests
            </div>
            <div className="mt-1 text-base font-bold tabular-nums text-[var(--color-ink)]">
              {(icap?.requests_total ?? 0).toLocaleString()}
            </div>
            <div className="text-[10px] tabular-nums text-[var(--color-muted)] mt-0.5">
              Errors: {(icap?.errors_count ?? 0).toLocaleString()}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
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
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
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
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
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
              {(icap?.scan_incomplete_count ?? 0) > 0
                ? `${icap?.scan_incomplete_count.toLocaleString()} unscanned: check antivirus`
                : `${(icap?.malware_blocked_count ?? 0).toLocaleString()} malware`}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="flex items-center justify-between gap-1">
              <span className="text-[11px] font-medium text-[var(--color-muted)]">
                OpenAPI spec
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

      {/* Unified Antivirus & Threat Intelligence Engine Inventory */}
      <section className="g-surface overflow-hidden" data-testid="av-engines-panel">
        <div className="g-panel-header flex-wrap gap-2">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Antivirus &amp; threat intelligence engines
            </h2>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              Live configuration &amp; reachability matrix — distinguishes active scanners from unconfigured no-op services.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {avHealth?.summary && (
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[11px] font-medium tabular-nums text-[var(--color-ink-2)]">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    avHealth.status === 'degraded_fail_closed'
                      ? 'bg-[var(--verdict-critical)]'
                      : 'bg-[var(--verdict-safe)]'
                  }`}
                />
                {avHealth.summary.configured_engines} / {avHealth.summary.total_engines} configured
                {avHealth.summary.degraded_engines > 0
                  ? ` · ${avHealth.summary.degraded_engines} degraded`
                  : ''}
              </span>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Engine</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium">Configuration &amp; Telemetry</th>
                <th className="px-4 py-2 font-medium text-right">Live Test</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {(avHealth?.engines ?? []).map((eng: AvEngineSummaryItem) => {
                const probe = avTestResults[eng.id];
                const badgeMeta =
                  eng.status === 'healthy'
                    ? {
                        label: 'Active & Healthy',
                        cls: 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]',
                        dot: 'bg-[var(--verdict-safe)]',
                      }
                    : eng.status === 'configured'
                      ? {
                          label: 'Configured (Cloud)',
                          cls: 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]',
                          dot: 'bg-[var(--color-teal)]',
                        }
                      : eng.status === 'unreachable'
                        ? {
                            label: 'Unreachable',
                            cls: 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]',
                            dot: 'bg-[var(--verdict-critical)]',
                          }
                        : {
                            label: 'Not Configured (No-op)',
                            cls: 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]',
                            dot: 'bg-[var(--color-rule-strong)]',
                          };

                return (
                  <tr key={eng.id} className="g-row-hover">
                    <td className="px-4 py-2.5 align-top whitespace-nowrap">
                      <div className="font-semibold text-[var(--color-ink)]">{eng.display_name}</div>
                      <div className="text-[10px] text-[var(--color-muted)] font-mono mt-0.5">
                        {eng.service_name} · {eng.category}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 align-top whitespace-nowrap">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${badgeMeta.cls}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${badgeMeta.dot}`} />
                          {badgeMeta.label}
                        </span>
                        {eng.fail_closed && (
                          <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] text-[10px] font-semibold uppercase">
                            Fail-Closed
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 align-top">
                      <div className="text-[11px] text-[var(--color-ink-2)]">{eng.detail}</div>
                      {!eng.configured && eng.env_hint && (
                        <div className="text-[10px] font-mono text-[var(--color-muted)] mt-0.5">
                          Configure: {eng.env_hint}
                        </div>
                      )}
                      {probe && (
                        <div
                          className={`mt-1.5 px-2 py-1 rounded-[var(--radius-xs)] border text-[10px] font-mono ${
                            probe.ok
                              ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                              : 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
                          }`}
                        >
                          [{probe.ok ? 'PASS' : 'FAIL'} · {probe.latency_ms}ms] {probe.message}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 align-top text-right whitespace-nowrap">
                      {isAdmin && eng.testable ? (
                        <button
                          type="button"
                          disabled={testingEngineId === eng.id}
                          onClick={() => void handleTestAvEngine(eng.id, eng.display_name)}
                          className="g-btn-secondary h-7 px-2.5 text-[11px]"
                        >
                          {testingEngineId === eng.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Shield className="w-3 h-3" strokeWidth={1.75} />
                          )}
                          Test
                        </button>
                      ) : (
                        <span className="text-[10px] text-[var(--color-muted)]">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
              {(avHealth?.engines ?? []).length === 0 && (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-[var(--color-muted)]">
                    Loading AV engine health matrix...
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Microsoft Defender for Endpoint (MDE) 3-Layer Integration Status */}
      {isAdmin && (
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Microsoft Defender for Endpoint (MDE)
            </h2>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              On-prem mdatp/MpCmdRun engine, geo-pinned cloud reputation, and closed-loop indicator blocking.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)]">
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                mdeStatus?.local.healthy ||
                mdeStatus?.cloud.configured ||
                (mdeStatus?.indicator_sinks_enabled ?? 0) > 0
                  ? 'bg-[var(--verdict-safe)]'
                  : 'bg-[var(--color-rule-strong)]'
              }`}
            />
            {mdeStatus?.local.healthy ||
            mdeStatus?.cloud.configured ||
            (mdeStatus?.indicator_sinks_enabled ?? 0) > 0
              ? 'Active'
              : 'Standby (unconfigured)'}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[var(--color-rule)]">
          <div className="px-4 py-3 space-y-1">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
              Layer 1 · Local AV engine
            </div>
            <div className="text-xs font-semibold text-[var(--color-ink)] flex items-center gap-1.5">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  mdeStatus?.local.healthy
                    ? 'bg-[var(--verdict-safe)]'
                    : mdeStatus?.local.configured
                      ? 'bg-[var(--verdict-critical)]'
                      : 'bg-[var(--color-rule-strong)]'
                }`}
              />
              {mdeStatus?.local.healthy
                ? 'Healthy'
                : mdeStatus?.local.configured
                  ? 'Degraded'
                  : 'Not configured'}
            </div>
            <div className="text-[11px] text-[var(--color-muted)] font-mono truncate">
              {mdeStatus?.local.definitions_version
                ? `Defs ${mdeStatus.local.definitions_version} · Engine ${mdeStatus.local.engine_version ?? '—'}`
                : mdeStatus?.local.error
                  ? mdeStatus.local.error
                  : 'Set GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp'}
            </div>
            {isAdmin && (
              <div className="pt-1">
                <button
                  type="button"
                  disabled={testingEngineId === 'mde_local'}
                  onClick={() => void handleTestAvEngine('mde_local', 'MDE Local AV')}
                  className="g-btn-secondary h-6 px-2 text-[10px]"
                >
                  {testingEngineId === 'mde_local' ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <Shield className="w-3 h-3" strokeWidth={1.75} />
                  )}
                  Test Local MDE
                </button>
              </div>
            )}
          </div>

          <div className="px-4 py-3 space-y-1">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
              Layer 2 · Cloud reputation &amp; fleet
            </div>
            <div className="text-xs font-semibold text-[var(--color-ink)] flex items-center gap-1.5">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  mdeStatus?.cloud.configured
                    ? 'bg-[var(--verdict-safe)]'
                    : 'bg-[var(--color-rule-strong)]'
                }`}
              />
              {mdeStatus?.cloud.configured ? 'Configured' : 'Not configured'}
            </div>
            <div className="text-[11px] text-[var(--color-muted)] font-mono truncate">
              {mdeStatus?.cloud.api_url || 'https://au.api.security.microsoft.com'}
            </div>
            {isAdmin && (
              <div className="pt-1">
                <button
                  type="button"
                  disabled={testingEngineId === 'mde_cloud'}
                  onClick={() => void handleTestAvEngine('mde_cloud', 'MDE Cloud API')}
                  className="g-btn-secondary h-6 px-2 text-[10px]"
                >
                  {testingEngineId === 'mde_cloud' ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <Shield className="w-3 h-3" strokeWidth={1.75} />
                  )}
                  Test MDE Cloud API
                </button>
              </div>
            )}
          </div>

          <div className="px-4 py-3 space-y-1">
            <div className="text-[11px] font-medium text-[var(--color-muted)]">
              Layer 3 · Indicator push sinks
            </div>
            <div className="text-xs font-semibold text-[var(--color-ink)] tabular-nums">
              {mdeStatus?.indicator_sinks_enabled ?? 0} active
              {(mdeStatus?.indicator_sinks_count ?? 0) > (mdeStatus?.indicator_sinks_enabled ?? 0)
                ? ` / ${mdeStatus?.indicator_sinks_count} total`
                : ''}
            </div>
            <div className="text-[11px] text-[var(--color-muted)]">
              Auto-blocks detected SHA-256 hashes across tenant endpoints (TLP:RED safe).
            </div>
          </div>
        </div>
      </section>
      )}

      {/* Compact Hairline-Divided Collection Inventory Ledger */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Collection inventory
          </h2>
          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
            {collectionEntries.length} collections
          </span>
        </div>

        {collectionEntries.length > 0 ? (
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-px bg-[var(--color-rule)]">
            {collectionEntries.map(([col, count]) => (
              <div key={col} className="bg-[var(--color-paper-2)] px-3.5 py-2.5">
                <div className="text-[11px] font-medium text-[var(--color-muted)] truncate">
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
      {isAdmin && (
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              SIEM / Sentinel output sinks
            </h2>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              Forward verdicts, alerts, and, if chosen, the audit log to Sentinel, Syslog, Elastic, or webhooks.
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
          <table className="w-full min-w-[580px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Sink</th>
                <th className="px-4 py-2 font-medium">Type</th>
                <th className="px-4 py-2 font-medium">Target</th>
                <th className="px-4 py-2 font-medium text-right">Sends</th>
                <th className="px-4 py-2 font-medium text-right">Sent / errors</th>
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
                      Scans ≥ {sink.min_score}
                      {sink.audit_events && <div>Audit log</div>}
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
      )}

      {/* Fast-Path Ingress (/api/v4/ingest/) & MCP (/api/v4/mcp) Technical Reference Panel */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Fast-path ingress &amp; MCP endpoints
          </h2>
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] text-[10px] font-semibold">
            <Shield className="w-3 h-3" strokeWidth={1.75} />
            TLP:RED Outbound Guard Active
          </span>
        </div>

        <div className="divide-y divide-[var(--color-rule)]">
          <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[var(--color-rule)]">
            {/* Ingest Endpoint */}
            <div className="p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-[var(--color-muted)]">
                  Synchronous scan ingress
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
            <div className="p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-[var(--color-muted)]">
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
          <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-[var(--color-rule)]">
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
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Service health
          </h2>
          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
            {(status?.services_summary ?? []).length} services
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[580px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Service</th>
                <th className="px-4 py-2 font-medium">Stage</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium text-right">Runs</th>
                <th className="px-4 py-2 font-medium text-right">Errors</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {(status?.services_summary ?? []).map((svc) => {
                const avMatch = (avHealth?.engines ?? []).find((e) => e.service_name === svc.name);
                const isUnconfiguredNoop = Boolean(svc.enabled && avMatch && !avMatch.configured);
                const isDegraded = Boolean(svc.enabled && avMatch && avMatch.status === 'unreachable');
                return (
                <tr key={svc.name} className="g-row-hover">
                  <td className="px-4 py-2.5 font-semibold text-[var(--color-ink)]">{svc.name}</td>
                  <td className="px-4 py-2.5 text-[11px] font-medium text-[var(--color-muted)]">
                    {svc.stage}
                  </td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                        !svc.enabled
                          ? 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]'
                          : isDegraded
                            ? 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
                            : isUnconfiguredNoop
                              ? 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]'
                              : 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          !svc.enabled
                            ? 'bg-[var(--color-rule-strong)]'
                            : isDegraded
                              ? 'bg-[var(--verdict-critical)]'
                              : isUnconfiguredNoop
                                ? 'bg-[var(--color-rule-strong)]'
                                : 'bg-[var(--verdict-safe)]'
                        }`}
                      />
                      {!svc.enabled
                        ? 'Disabled'
                        : isDegraded
                          ? 'Unreachable'
                          : isUnconfiguredNoop
                            ? 'Not Configured (No-op)'
                            : 'Enabled'}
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
                );
              })}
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

      {/* Security audit log (administrators and auditors) */}
      {canReadAudit && (
        <section className="g-surface overflow-hidden">
          <div className="g-panel-header flex-wrap">
            <div className="flex items-center gap-2">
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Security audit log
              </h2>
              {!auditRefused && (
                <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                  {auditTotal > auditItems.length
                    ? `Newest ${auditItems.length} of ${auditTotal.toLocaleString()}`
                    : `(${auditTotal.toLocaleString()})`}
                </span>
              )}
            </div>

            {!auditRefused && (
            <div className="flex flex-wrap items-center gap-2">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  applyAuditFilter();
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
                  className="g-input h-7 w-full sm:w-52 pl-7 text-[11px]"
                  aria-label="Filter audit log by action"
                />
              </form>
              <button
                type="button"
                onClick={applyAuditFilter}
                disabled={auditLoading}
                className="g-btn-secondary h-7 px-2.5 text-[11px]"
              >
                <RefreshCw
                  className={`w-3 h-3 ${auditLoading ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
                Refresh
              </button>
            </div>
            )}
          </div>

          {auditRefused ? (
            <div className="p-5 flex items-center gap-2.5 text-xs text-[var(--color-muted)]">
              <Lock className="w-4 h-4 shrink-0" strokeWidth={1.75} />
              <span>
                Reading the audit log needs the highest clearance as well as the auditor role, because
                entries can name files of any classification.
              </span>
            </div>
          ) : auditError ? (
            <div className="px-4 py-6 text-xs text-[var(--verdict-critical)]">{auditError}</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[580px] text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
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
                        No audit events recorded{auditFilter ? ` matching "${auditFilter}"` : ''}.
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
        subtitle="Send verdicts, alerts, and, if chosen, the audit log to a SIEM, syslog, Elastic, or SOAR"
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
                  : sinkKind === 'mde_indicators'
                  ? 'e.g. AU Government MDE Auto-Block'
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
          ) : sinkKind === 'mde_indicators' ? (
            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                  MDE Geo Endpoint
                </label>
                <select
                  value={mdeApiUrl}
                  onChange={(e) => setMdeApiUrl(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {MDE_REGIONS.map((r) => (
                    <option key={r.url} value={r.url}>
                      {r.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    Entra ID Tenant ID
                  </label>
                  <input
                    type="text"
                    required
                    value={mdeTenantId}
                    onChange={(e) => setMdeTenantId(e.target.value)}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    className="g-input font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    App Registration Client ID
                  </label>
                  <input
                    type="text"
                    required
                    value={mdeClientId}
                    onChange={(e) => setMdeClientId(e.target.value)}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    className="g-input font-mono text-xs"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    Client Secret Env Var (recommended)
                  </label>
                  <input
                    type="text"
                    value={mdeSecretEnv}
                    onChange={(e) => setMdeSecretEnv(e.target.value)}
                    placeholder="GANTRY_MDE_CLIENT_SECRET"
                    className="g-input font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    Inline Client Secret (optional)
                  </label>
                  <input
                    type="password"
                    value={sinkSecret}
                    onChange={(e) => setSinkSecret(e.target.value)}
                    placeholder="Leave blank to read from env var"
                    className="g-input text-xs"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    Indicator Action
                  </label>
                  <select
                    value={mdeAction}
                    onChange={(e) =>
                      setMdeAction(
                        e.target.value as 'Audit' | 'Warn' | 'Block' | 'BlockAndRemediate'
                      )
                    }
                    className="g-input text-xs"
                  >
                    <option value="Block">Block (prevent execution)</option>
                    <option value="BlockAndRemediate">BlockAndRemediate (block + quarantine)</option>
                    <option value="Warn">Warn (user bypass allowed)</option>
                    <option value="Audit">Audit (log alert only)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                    Expiration (days)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    value={mdeExpirationDays}
                    onChange={(e) => setMdeExpirationDays(Number(e.target.value) || 90)}
                    className="g-input tabular-nums text-xs"
                  />
                </div>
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

          {sinkKind !== 'mde_indicators' && (
            <div className="space-y-0.5">
              <label className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={sinkAuditEvents}
                  onChange={(e) => setSinkAuditEvents(e.target.checked)}
                  aria-describedby="sink-audit-help"
                  className="accent-[var(--color-accent)]"
                />
                <span>Also send the audit log</span>
              </label>
              <p id="sink-audit-help" className="pl-5 text-[11px] text-[var(--color-muted)]">
                Sends every entry, whatever the minimum score, including sign-ins, changes to settings,
                and transfer reviews. Account names and the addresses that people sign in from are sent.
                File names are not. To change this later, delete the sink and add it again.
              </p>
            </div>
          )}
        </form>
      </Modal>
    </div>
  );
}
