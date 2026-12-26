import { useCallback, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import {
  Loader2,
  Plus,
  RefreshCw,
} from 'lucide-react';
import { systemApi } from '../api/client';
import type {
  AddSinkPayload,
  AvEngineSummaryItem,
  AvHealthResponse,
  AvTestResponse,
  IcapStatus,
  SmtpStatus,
  SinkStatus,
  SystemStatusResponse,
} from '../api/types';
import { bytesToSize, formatUptime } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { AuditLog } from '../components/AuditLog';
import { CopyButton } from '../components/CopyButton';
import { ConfirmModal, Modal } from '../components/Modal';
import { Field } from '../components/Field';

type SyslogProtocol = 'udp' | 'tcp' | 'tls';

type UiSinkKind =
  | 'cef_syslog'
  | 'splunk_hec'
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

const SYSLOG_PORTS: Record<SyslogProtocol, number> = { tls: 6514, tcp: 514, udp: 514 };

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
    value: 'splunk_hec',
    label: 'Splunk',
    subtitle: 'HTTP Event Collector (HEC)',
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

function formatSinkKind(kind: string): { label: string } {
  const norm = kind.toLowerCase().replace(/[^a-z]/g, '');
  if (norm.includes('mde')) {
    return {
      label: 'MDE Indicators',
    };
  }
  if (norm.includes('cef') || norm.includes('syslog')) {
    return {
      label: 'CEF Syslog',
    };
  }
  if (norm.includes('splunk')) {
    return {
      label: 'Splunk',
    };
  }
  if (norm.includes('sentinel')) {
    return {
      label: 'Sentinel Webhook',
    };
  }
  if (norm.includes('elastic') || norm.includes('ecs')) {
    return {
      label: 'Elastic ECS',
    };
  }
  return {
    label: 'Generic Webhook',
  };
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div>
      <dt>{name}</dt>
      <dd className="text-[var(--color-ink)] tabular-nums">{children}</dd>
    </div>
  );
}

function EngineTable({
  engines,
  canTest,
  testing,
  results,
  onTest,
}: {
  engines: AvEngineSummaryItem[];
  canTest: boolean;
  testing: string | null;
  results: Record<string, AvTestResponse>;
  onTest: (engine: AvEngineSummaryItem) => void;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] text-xs text-left border-collapse">
        <tbody className="divide-y divide-[var(--color-rule)]">
          {engines.map((engine) => {
            const result = results[engine.id];
            return (
              <tr key={engine.id} className="align-top">
                <td className="px-4 py-3 whitespace-nowrap">
                  <div className="font-medium text-[var(--color-ink)]">{engine.display_name}</div>
                  {engine.status === 'unreachable' && (
                    <div className="text-[var(--verdict-critical)]">
                      {engine.fail_closed ? 'Does not answer, so files are held' : 'Does not answer'}
                    </div>
                  )}
                </td>
                <td className="w-full px-4 py-3 text-[var(--color-ink-2)]">
                  {engine.detail}
                  {result && (
                    <div
                      role="status"
                      className={result.ok ? 'text-[var(--verdict-safe)]' : 'text-[var(--verdict-critical)]'}
                    >
                      {result.ok ? 'Works' : 'Failed'} after {result.latency_ms} ms: {result.message}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3 text-right">
                  {canTest && engine.testable && (
                    <button
                      type="button"
                      disabled={testing === engine.id}
                      onClick={() => onTest(engine)}
                      aria-label={`Test ${engine.display_name}`}
                      className="g-btn-secondary h-7 px-2.5 text-[11px]"
                    >
                      {testing === engine.id ? 'Testing…' : 'Test'}
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function StatusPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const canReadAudit =
    isAdmin || (user?.roles ?? []).some((role) => role.toLowerCase() === 'auditor');
  const toast = useToast();
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [icap, setIcap] = useState<IcapStatus | null>(null);
  const [smtp, setSmtp] = useState<SmtpStatus | null>(null);
  const [avHealth, setAvHealth] = useState<AvHealthResponse | null>(null);
  const [testingEngineId, setTestingEngineId] = useState<string | null>(null);
  const [avTestResults, setAvTestResults] = useState<Record<string, AvTestResponse>>({});
  const [loading, setLoading] = useState(true);

  // Security Audit Log state (admin-only)

  // SIEM Sinks state
  const [sinks, setSinks] = useState<SinkStatus[]>([]);
  const [sinksLoading, setSinksLoading] = useState(true);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [sinkToDelete, setSinkToDelete] = useState<SinkStatus | null>(null);

  // Add Sink modal state
  const [addOpen, setAddOpen] = useState(false);
  const [addBusy, setAddBusy] = useState(false);
  const [sinkKind, setSinkKind] = useState<UiSinkKind>('cef_syslog');
  const [sinkName, setSinkName] = useState('');
  const [syslogHost, setSyslogHost] = useState('');
  const [syslogPort, setSyslogPort] = useState(6514);
  const [syslogProto, setSyslogProto] = useState<SyslogProtocol>('tls');
  const [syslogCa, setSyslogCa] = useState('');
  const [syslogServerName, setSyslogServerName] = useState('');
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
    try {
      setSmtp(await systemApi.smtp());
    } catch {
      // Not critical: the section is left out
    }
  }, []);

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
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : `Failed to test ${label}`);
      } finally {
        setTestingEngineId(null);
      }
    },
    [isAdmin, toast, loadAvHealth]
  );

  const refreshAll = useCallback(async () => {
    await Promise.all([
      load(),
      loadSinks(),
      loadIcap(),
      loadAvHealth(),
    ]);
  }, [load, loadSinks, loadIcap, loadAvHealth]);

  useEffect(() => {
    void refreshAll();
    const id = window.setInterval(() => void refreshAll(), 10000);
    return () => window.clearInterval(id);
  }, [refreshAll]);

  const resetAddForm = () => {
    setSinkKind('cef_syslog');
    setSinkName('');
    setSyslogHost('');
    setSyslogPort(6514);
    setSyslogProto('tls');
    setSyslogCa('');
    setSyslogServerName('');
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
      const port = Math.max(1, Math.min(65535, Number(syslogPort) || SYSLOG_PORTS[syslogProto]));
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
        ...(syslogProto === 'tls'
          ? { ca_cert_pem: syslogCa.trim(), tls_server_name: syslogServerName.trim() || undefined }
          : {}),
        min_score: Number(sinkMinScore) || 0,
        enabled: true,
      };
    } else if (sinkKind === 'splunk_hec') {
      const url = sinkTarget.trim();
      if (!url) {
        toast.error('Splunk URL is required');
        return;
      }
      payload = {
        name: trimmedName,
        kind: 'splunk_hec',
        target: url,
        url,
        ...(sinkSecret.trim() ? { hec_token: sinkSecret.trim() } : {}),
        ...(sinkIndex.trim() ? { index: sinkIndex.trim() } : {}),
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

  const handleDeleteSink = async () => {
    const sink = sinkToDelete;
    if (!isAdmin || !sink) return;
    setDeletingId(sink.id);
    try {
      await systemApi.deleteSink(sink.id);
      toast.success(`Removed sink "${sink.name}"`);
      await loadSinks();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to remove sink ${sink.name}`);
    } finally {
      setDeletingId(null);
      setSinkToDelete(null);
    }
  };

  const engines = avHealth?.engines ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            System status
          </h1>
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
          {status.audit_log_works === false &&
            "The audit log cannot be written to, so no files are released. Check that the server's disk is not full. "}
          {status.audit_write_failures === 1
            ? 'One entry is missing from the audit log. '
            : `${status.audit_write_failures.toLocaleString()} entries are missing from the audit log. `}
          The server log says what is missing.
        </p>
      )}

      <dl className="g-surface px-4 py-4 flex flex-wrap gap-x-10 gap-y-3 text-xs [&_dt]:text-[11px] [&_dt]:text-[var(--color-muted)]">
        <Fact name="Version">{status?.version}</Fact>
        <Fact name="Running for">{formatUptime(status?.uptime_secs)}</Fact>
        <Fact name="Storage">{status?.storage_bytes == null ? '' : bytesToSize(status.storage_bytes)}</Fact>
        {!!status?.queue_depth && <Fact name="Files waiting">{status.queue_depth.toLocaleString()}</Fact>}
        {status?.sandbox_mode && (
          <Fact name="Sandbox">
            {status.sandbox_mode.startsWith('out-of-process') ? (
              'On'
            ) : (
              <span className="text-[var(--verdict-critical)]" title={status.sandbox_mode}>
                Off: files are opened in the server itself
              </span>
            )}
          </Fact>
        )}
      </dl>

      {icap?.enabled && (
        <section className="g-surface overflow-hidden" aria-labelledby="web-gateway">
          <div className="px-4 py-4 space-y-3 text-xs">
            <h2 id="web-gateway" className="text-[13px] font-semibold text-[var(--color-ink)]">
              Web gateway (ICAP)
            </h2>
            <p
              role={icap.upload_policy ? undefined : 'alert'}
              className={icap.upload_policy ? 'text-[var(--color-ink-2)]' : 'text-[var(--verdict-critical)]'}
            >
              {icap.upload_policy
                ? `Uploads must satisfy the "${icap.upload_policy.policy}" transfer policy for ${icap.upload_policy.target_classification}. ${icap.upload_blocked_count.toLocaleString()} blocked.`
                : 'Uploads are not checked for protective markings, caveats, dirty words, or DLP, so ICAP will not stop marked files leaving. Set --icap-upload-policy to check them.'}
            </p>
            <dl className="flex flex-wrap gap-x-10 gap-y-3 [&_dt]:text-[11px] [&_dt]:text-[var(--color-muted)]">
              <Fact name="Address">{icap.bind}</Fact>
              <Fact name="CDR policy">{icap.default_policy}</Fact>
              <Fact name="Requests">{icap.requests_total.toLocaleString()}</Fact>
              <Fact name="Cleaned">{icap.sanitised_count.toLocaleString()}</Fact>
              <Fact name="Blocked">
                {icap.disallowed_count.toLocaleString()}
                {icap.malware_blocked_count > 0 && `, ${icap.malware_blocked_count.toLocaleString()} with malware`}
              </Fact>
              {icap.scan_incomplete_count > 0 && (
                <Fact name="Not scanned">
                  <span className="text-[var(--verdict-critical)]">
                    {icap.scan_incomplete_count.toLocaleString()}: check the antivirus engines
                  </span>
                </Fact>
              )}
              {icap.errors_count > 0 && <Fact name="Errors">{icap.errors_count.toLocaleString()}</Fact>}
            </dl>
          </div>
        </section>
      )}

      {smtp?.enabled && (
        <section className="g-surface overflow-hidden" aria-labelledby="mail-gateway">
          <div className="g-panel-header">
            <div>
              <h2 id="mail-gateway" className="text-[13px] font-semibold text-[var(--color-ink)]">
                Mail gateway
              </h2>
              <p className="text-xs text-[var(--color-ink-2)] mt-0.5">
                Listens on {smtp.bind} and passes mail on to {smtp.upstream}. Counts are since the last start.
              </p>
              <p className="text-xs text-[var(--color-muted)] mt-0.5">
                {
                  {
                    required: 'Senders have to encrypt.',
                    offered: 'Senders can encrypt, but do not have to.',
                    off: 'Mail arrives unencrypted.',
                  }[smtp.tls]
                }{' '}
                {smtp.upstream_tls
                  ? 'Mail is only passed on encrypted.'
                  : 'Mail is passed on unencrypted.'}
              </p>
            </div>
          </div>
          <dl className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)]">
            {[
              ['Delivered unchanged', smtp.messages_forwarded - smtp.messages_sanitised, ''],
              ['Delivered, something removed', smtp.messages_sanitised, 'text-[var(--color-teal)]'],
              ['Held', smtp.messages_quarantined, 'text-[var(--verdict-suspicious)]'],
              ['Errors', smtp.errors_total, 'text-[var(--verdict-critical)]'],
            ].map(([label, count, tone]) => (
              <div key={label} className="px-4 py-3">
                <dt className="text-[11px] font-medium text-[var(--color-muted)]">{label}</dt>
                <dd
                  className={`mt-1 text-base font-bold tabular-nums ${
                    Number(count) > 0 ? tone : 'text-[var(--color-ink)]'
                  }`}
                >
                  {Number(count).toLocaleString()}
                </dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      <section className="g-surface overflow-hidden" data-testid="av-engines-panel">
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">Antivirus and threat intelligence</h2>
        </div>
        <EngineTable
          engines={engines.filter((engine) => engine.configured)}
          canTest={isAdmin}
          testing={testingEngineId}
          results={avTestResults}
          onTest={(engine) => void handleTestAvEngine(engine.id, engine.display_name)}
        />
        {engines.some((engine) => !engine.configured) && (
          <details className="border-t border-[var(--color-rule)]">
            <summary className="px-4 py-3 text-xs text-[var(--color-ink-2)] cursor-pointer hover:text-[var(--color-ink)]">
              Not set up
            </summary>
            <dl className="px-4 pb-4 grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-3 text-xs">
              {engines
                .filter((engine) => !engine.configured)
                .map((engine) => (
                  <div key={engine.id}>
                    <dt className="text-[var(--color-ink)]">{engine.display_name}</dt>
                    <dd className="font-mono text-[11px] text-[var(--color-muted)] break-words">{engine.env_hint}</dd>
                  </div>
                ))}
            </dl>
          </details>
        )}
      </section>

      {/* SIEM / Sentinel Output Sinks */}
      {isAdmin && (
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Results go to
            </h2>
          </div>
          <button type="button" onClick={() => setAddOpen(true)} className="g-btn-secondary h-8!">
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Add sink
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[580px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Name</th>
                <th className="px-4 py-2 font-medium">Address</th>
                <th className="px-4 py-2 font-medium">What is sent</th>
                <th className="px-4 py-2 font-medium text-right">Sent</th>
                <th className="px-4 py-2">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {sinks.map((sink) => {
                const kindInfo = formatSinkKind(sink.kind);
                const isTesting = testingId === sink.id;
                const isDeleting = deletingId === sink.id;
                return (
                  <tr key={sink.id} className="g-row-hover">
                    <td className="px-4 py-2.5 align-top">
                      <div className="font-medium text-[var(--color-ink)]">{sink.name}</div>
                      <div className="text-[var(--color-muted)]">{kindInfo.label}</div>
                      {!sink.enabled && <div className="text-[var(--verdict-suspicious)]">Paused</div>}
                      {sink.last_error && (
                        <div className="text-[var(--verdict-critical)] max-w-xs break-words">{sink.last_error}</div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 align-top text-[var(--color-ink-2)] max-w-xs truncate" title={sink.target}>
                      {sink.target}
                    </td>
                    <td className="px-4 py-2.5 align-top text-[var(--color-ink-2)] tabular-nums">
                      {sink.min_score > 0 ? `Results from a score of ${sink.min_score}` : 'All results'}
                      {sink.audit_events && ', audit log'}
                    </td>
                    <td className="px-4 py-2.5 align-top text-right whitespace-nowrap tabular-nums text-[var(--color-ink)]">
                      {sink.sent_count.toLocaleString()}
                      {sink.error_count > 0 && (
                        <div className="text-[var(--verdict-critical)]">{sink.error_count.toLocaleString()} failed</div>
                      )}
                      {(sink.waiting_count ?? 0) > 0 && (
                        <div
                          className="text-[var(--verdict-suspicious)]"
                          title="These events could not be delivered. Gantry keeps sending them again until they arrive."
                        >
                          {sink.waiting_count?.toLocaleString()} waiting
                        </div>
                      )}
                      {(sink.withheld_count ?? 0) > 0 && (
                        <div
                          className="text-[var(--color-muted)]"
                          title="These events have a marking that may not leave Gantry, so they were not sent."
                        >
                          {sink.withheld_count?.toLocaleString()} kept back for their marking
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 align-top text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={isDeleting || isTesting}
                          onClick={() => setSinkToDelete(sink)}
                          className="g-btn-ghost h-7! px-2! text-[11px]!"
                        >
                          {isDeleting ? 'Deleting…' : 'Delete'}
                        </button>
                        <button
                          type="button"
                          disabled={isTesting || isDeleting}
                          onClick={() => void handleTestSink(sink)}
                          className="g-btn-secondary h-7! px-2.5! text-[11px]!"
                        >
                          {isTesting ? 'Testing…' : 'Test'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}

              {!sinksLoading && sinks.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-[var(--color-muted)]">
                    Send verdicts, alerts, and the audit log to a SIEM such as Sentinel, Splunk, or Elastic.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
      )}

      <section className="g-surface px-4 py-4 space-y-3 text-xs">
        <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">Addresses for programs</h2>
        <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-3">
          {[
            ['Scan a file and wait for the verdict', '/api/v4/ingest/'],
            ['Tools for an AI assistant (MCP)', '/api/v4/mcp'],
            ['Description of the API (OpenAPI)', '/api/v4/openapi.json'],
            ['Metrics (Prometheus)', '/metrics'],
            ['Whether the server is ready', '/readyz'],
          ].map(([what, path]) => (
            <div key={path}>
              <dt className="text-[11px] text-[var(--color-muted)]">{what}</dt>
              <dd className="flex items-center gap-1.5 min-w-0 font-mono text-[var(--color-ink)]">
                <span className="truncate">{window.location.origin + path}</span>
                <CopyButton value={window.location.origin + path} />
              </dd>
            </div>
          ))}
        </dl>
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
      {canReadAudit && <AuditLog />}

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
            <div id="sink-type" className="text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
              Sink Type
            </div>
            <div
              role="group"
              aria-labelledby="sink-type"
              className="grid grid-cols-1 sm:grid-cols-2 gap-2"
            >
              {SINK_TYPE_OPTIONS.map((opt) => {
                const selected = sinkKind === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => {
                      setSinkKind(opt.value);
                      setSinkIndex(opt.value === 'elastic_ecs' ? 'gantry-events' : '');
                    }}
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
          <Field label="Display Name">
            <input
              type="text"
              required
              value={sinkName}
              onChange={(e) => setSinkName(e.target.value)}
              placeholder={
                sinkKind === 'cef_syslog'
                  ? 'e.g. Microsoft Sentinel AMA Syslog'
                  : sinkKind === 'splunk_hec'
                  ? 'e.g. SOC Splunk'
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
          </Field>

          <Field
            label="Minimum Score Threshold"
            hint="0 = all scans · 100 = suspicious and above · 500 = malicious and above"
          >
            <input
              type="number"
              min={0}
              max={10000}
              value={sinkMinScore}
              onChange={(e) => setSinkMinScore(Math.max(0, Number(e.target.value) || 0))}
              className="g-input w-28! tabular-nums"
            />
          </Field>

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

          {/* Kind-Specific Target Fields */}
          {sinkKind === 'cef_syslog' ? (
            <div className="grid grid-cols-12 gap-2.5">
              <Field label="Protocol" className="col-span-3">
                <select
                  value={syslogProto}
                  onChange={(e) => {
                    const protocol = e.target.value as SyslogProtocol;
                    if (syslogPort === SYSLOG_PORTS[syslogProto]) {
                      setSyslogPort(SYSLOG_PORTS[protocol]);
                    }
                    setSyslogProto(protocol);
                  }}
                  className="g-input"
                >
                  <option value="tls">TLS</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </Field>
              <Field label="Syslog Host / IP" className="col-span-6">
                <input
                  type="text"
                  required
                  value={syslogHost}
                  onChange={(e) => setSyslogHost(e.target.value)}
                  placeholder="10.0.10.25"
                  className="g-input font-mono"
                />
              </Field>
              <Field label="Port" className="col-span-3">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  required
                  value={syslogPort}
                  onChange={(e) => setSyslogPort(Number(e.target.value) || SYSLOG_PORTS[syslogProto])}
                  className="g-input tabular-nums"
                />
              </Field>
              {syslogProto === 'tls' ? (
                <>
                  <Field
                    label="CA Certificate (PEM)"
                    className="col-span-12"
                    hint="The authority that issued the certificate of your syslog server. Gantry sends nothing to a server that it cannot verify with it."
                  >
                    <textarea
                      required
                      rows={4}
                      value={syslogCa}
                      onChange={(e) => setSyslogCa(e.target.value)}
                      placeholder="-----BEGIN CERTIFICATE-----"
                      spellCheck={false}
                      className="g-input h-auto! py-2! font-mono text-[11px]"
                    />
                  </Field>
                  <Field label="Name in the Certificate (optional)" className="col-span-12">
                    <input
                      type="text"
                      value={syslogServerName}
                      onChange={(e) => setSyslogServerName(e.target.value)}
                      placeholder="Only if it differs from the host above"
                      className="g-input font-mono"
                    />
                  </Field>
                </>
              ) : (
                <p className="col-span-12 text-[11px] text-[var(--verdict-suspicious)]">
                  {syslogProto.toUpperCase()} syslog is not encrypted. Anyone on the network path can read
                  file names, verdicts, and account names.
                  {syslogProto === 'udp' &&
                    ' UDP also does not say whether an event arrived: lost ones still count as sent.'}
                </p>
              )}
            </div>
          ) : sinkKind === 'mde_indicators' ? (
            <div className="space-y-3">
              <Field label="MDE Geo Endpoint">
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
              </Field>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <Field label="Entra ID Tenant ID">
                  <input
                    type="text"
                    required
                    value={mdeTenantId}
                    onChange={(e) => setMdeTenantId(e.target.value)}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    className="g-input font-mono text-xs"
                  />
                </Field>
                <Field label="App Registration Client ID">
                  <input
                    type="text"
                    required
                    value={mdeClientId}
                    onChange={(e) => setMdeClientId(e.target.value)}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    className="g-input font-mono text-xs"
                  />
                </Field>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <Field label="Client Secret Env Var (recommended)">
                  <input
                    type="text"
                    value={mdeSecretEnv}
                    onChange={(e) => setMdeSecretEnv(e.target.value)}
                    placeholder="GANTRY_MDE_CLIENT_SECRET"
                    className="g-input font-mono text-xs"
                  />
                </Field>
                <Field label="Inline Client Secret (optional)">
                  <input
                    type="password"
                    value={sinkSecret}
                    onChange={(e) => setSinkSecret(e.target.value)}
                    placeholder="Leave blank to read from env var"
                    className="g-input text-xs"
                  />
                </Field>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <Field label="Indicator Action">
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
                </Field>
                <Field label="Expiration (days)">
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    value={mdeExpirationDays}
                    onChange={(e) => setMdeExpirationDays(Number(e.target.value) || 90)}
                    className="g-input tabular-nums text-xs"
                  />
                </Field>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <Field
                label={sinkKind === 'elastic_ecs' ? 'Elasticsearch URL or Local NDJSON Path' : sinkKind === 'splunk_hec' ? 'Splunk URL' : 'Target Webhook URL'}
              >
                <input
                  type="text"
                  required
                  value={sinkTarget}
                  onChange={(e) => setSinkTarget(e.target.value)}
                  placeholder={
                    sinkKind === 'sentinel_webhook'
                      ? 'https://<dce>.ingest.monitor.azure.com/dataCollectionRules/.../streams/Custom-GantryAlerts_CL?api-version=2023-01-01'
                      : sinkKind === 'elastic_ecs'
                      ? 'https://elastic.internal:9200 or gantry-ecs.ndjson'
                      : sinkKind === 'splunk_hec'
                      ? 'https://splunk.internal:8088'
                      : 'https://soar.internal/hooks/gantry'
                  }
                  className="g-input font-mono"
                />
              </Field>

              {(sinkKind === 'elastic_ecs' || sinkKind === 'splunk_hec') && (
                <Field label={sinkKind === 'splunk_hec' ? 'Index (optional)' : 'Index / Data Stream Name'}>
                  <input
                    type="text"
                    value={sinkIndex}
                    onChange={(e) => setSinkIndex(e.target.value)}
                    placeholder={
                      sinkKind === 'splunk_hec' ? 'The default index of the token' : 'gantry-events'
                    }
                    className="g-input"
                  />
                </Field>
              )}

              <Field
                label={sinkKind === 'sentinel_webhook' ? 'Bearer Token (optional)' : sinkKind === 'splunk_hec' ? 'HEC Token' : sinkKind === 'elastic_ecs' ? 'Elastic API Key (optional)' : 'Secret Header Value (optional)'}
              >
                <input
                  type="password"
                  required={sinkKind === 'splunk_hec'}
                  value={sinkSecret}
                  onChange={(e) => setSinkSecret(e.target.value)}
                  placeholder="Stored server-side and redacted in API responses"
                  className="g-input"
                />
              </Field>
            </div>
          )}

          {/* Minimum Score */}
        </form>
      </Modal>

      <ConfirmModal
        open={sinkToDelete !== null}
        onClose={() => setSinkToDelete(null)}
        onConfirm={handleDeleteSink}
        busy={deletingId !== null}
        title="Delete this sink?"
        confirmLabel="Delete sink"
        message={
          <>
            Gantry stops sending events to <strong>{sinkToDelete?.name}</strong>.{' '}
            {sinkToDelete?.id.startsWith('env-')
              ? 'It is set up in the environment of the server, so it comes back when Gantry restarts.'
              : 'Its settings and secret are deleted and cannot be shown again.'}
            {(sinkToDelete?.waiting_count ?? 0) > 0 &&
              ` Undelivered events that will be lost: ${sinkToDelete?.waiting_count?.toLocaleString()}.`}
          </>
        }
      />
    </div>
  );
}
