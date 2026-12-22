import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Globe, Lock, RefreshCw, Settings2, Shield } from 'lucide-react';
import { serviceApi, systemApi } from '../api/client';
import type { AvEngineSummaryItem, AvHealthResponse, ServiceSpec, ServiceStage } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';

const STAGE_ORDER: ServiceStage[] = ['FILTER', 'EXTRACT', 'CORE', 'SECONDARY', 'POST'];

export function ServicesPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const toast = useToast();
  const [services, setServices] = useState<ServiceSpec[]>([]);
  const [avHealth, setAvHealth] = useState<AvHealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState<ServiceSpec | null>(null);
  const [timeoutVal, setTimeoutVal] = useState(60);
  const [acceptsVal, setAcceptsVal] = useState('');
  const [rejectsVal, setRejectsVal] = useState('');
  const [configJson, setConfigJson] = useState('{}');
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, av] = await Promise.all([
        serviceApi.all(),
        systemApi.avHealth().catch(() => null),
      ]);
      setServices(list ?? []);
      setAvHealth(av);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load services');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  const avEngineByService = useMemo(() => {
    const map = new Map<string, AvEngineSummaryItem>();
    for (const eng of avHealth?.engines ?? []) {
      map.set(eng.service_name, eng);
    }
    return map;
  }, [avHealth]);

  useEffect(() => {
    void load();
  }, [load]);

  const grouped = useMemo(() => {
    return STAGE_ORDER.map((stage, index) => ({
      stage,
      stageNumber: String(index + 1).padStart(2, '0'),
      items: services.filter((s) => (s.stage || 'CORE').toUpperCase() === stage),
    })).filter((g) => g.items.length > 0);
  }, [services]);

  const enabledCount = useMemo(() => services.filter((s) => s.enabled).length, [services]);

  const toggleEnabled = async (svc: ServiceSpec) => {
    if (!isAdmin) return;
    const next = !svc.enabled;
    try {
      await serviceApi.update(svc.name, { enabled: next });
      setServices((prev) =>
        prev.map((s) => (s.name === svc.name ? { ...s, enabled: next } : s))
      );
      toast.success(`${svc.name} ${next ? 'enabled' : 'disabled'}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to update ${svc.name}`);
    }
  };

  const openEditor = (svc: ServiceSpec) => {
    if (!isAdmin) return;
    setEditing(svc);
    setTimeoutVal(svc.timeout || 60);
    setAcceptsVal(svc.accepts || '.*');
    setRejectsVal(svc.rejects || '');
    setConfigJson(JSON.stringify(svc.config ?? {}, null, 2));
  };

  const saveEditor = async () => {
    if (!editing) return;
    let parsedConfig: Record<string, unknown>;
    try {
      parsedConfig = JSON.parse(configJson || '{}') as Record<string, unknown>;
    } catch {
      toast.error('Config must be valid JSON.');
      return;
    }

    setSaving(true);
    try {
      await serviceApi.update(editing.name, {
        timeout: timeoutVal,
        accepts: acceptsVal,
        rejects: rejectsVal,
        config: parsedConfig,
      });
      toast.success(`Updated ${editing.name} configuration`);
      setEditing(null);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save service config');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            Analysis services
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Staged execution order: FILTER → EXTRACT → CORE → SECONDARY → POST.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {services.length > 0 && (
            <span className="text-xs tabular-nums text-[var(--color-muted)]">
              <span className="font-semibold text-[var(--color-ink)]">{enabledCount}</span> /{' '}
              {services.length} enabled
            </span>
          )}
          <button
            type="button"
            onClick={() => void load()}
            className="g-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
            Refresh
          </button>
        </div>
      </div>

      {avHealth?.summary && (
        <div className="g-surface px-4 py-3 flex flex-wrap items-center justify-between gap-3" data-testid="services-av-summary">
          <div className="flex items-center gap-2.5 text-xs">
            <Shield className="w-4 h-4 text-[var(--color-accent)] shrink-0" strokeWidth={1.75} />
            <div>
              <span className="font-semibold text-[var(--color-ink)]">
                Configured AV &amp; Threat Engines:{' '}
                {avHealth.summary.configured_engines} / {avHealth.summary.total_engines}
              </span>
              <span className="text-[var(--color-muted)] ml-2">
                ({(avHealth.engines ?? [])
                  .filter((e) => e.configured)
                  .map((e) => e.display_name)
                  .join(', ') || 'None'})
              </span>
            </div>
          </div>
          <Link to="/status" className="g-btn-secondary h-7 px-2.5 text-[11px]">
            Inspect &amp; Test Engines →
          </Link>
        </div>
      )}

      {!isAdmin && (
        <div className="g-surface-inset px-4 py-2.5 flex items-center gap-2 text-xs text-[var(--color-ink-2)]">
          <Lock className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
          <span>
            Read-only view — administrator privileges are required to toggle or reconfigure
            analysis services.
          </span>
        </div>
      )}

      {grouped.map((group) => {
        const stageEnabled = group.items.filter((s) => s.enabled).length;
        return (
          <section key={group.stage} className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[11px] font-medium tabular-nums text-[var(--color-muted)]">
                  Stage {group.stageNumber}
                </span>
                <span className="text-[var(--color-rule-strong)]">·</span>
                <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  {group.stage}
                </h2>
              </div>
              <span className="text-[11px] tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                {stageEnabled} / {group.items.length} active
              </span>
            </div>

            {/* Mobile Stacked Cards */}
            <div className="md:hidden divide-y divide-[var(--color-rule)]">
              {group.items.map((svc) => {
                const runs = svc.stats?.runs ?? svc.stats?.total_runs ?? 0;
                const errors = svc.stats?.errors ?? 0;
                return (
                  <div
                    key={svc.name}
                    className={`p-4 space-y-2.5 ${svc.enabled ? '' : 'opacity-65'}`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span
                            className="font-semibold text-sm text-[var(--color-ink)]"
                            style={{ fontFamily: 'var(--font-display)' }}
                          >
                            {svc.name}
                          </span>
                          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                            v{svc.version}
                          </span>
                          {svc.is_external && (
                            <span
                              title="External worker service"
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] text-[10px] font-semibold uppercase"
                            >
                              <Globe className="w-3 h-3" strokeWidth={1.75} />
                              Ext
                            </span>
                          )}
                          {(() => {
                            const av = avEngineByService.get(svc.name);
                            if (!av) return null;
                            const badge =
                              av.status === 'healthy'
                                ? { label: 'Configured · Active', cls: 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]' }
                                : av.status === 'configured'
                                  ? { label: 'Configured', cls: 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]' }
                                  : av.status === 'unreachable'
                                    ? { label: 'Unreachable', cls: 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]' }
                                    : { label: 'Not Configured (No-op)', cls: 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]' };
                            return (
                              <span
                                title={av.detail}
                                className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${badge.cls}`}
                              >
                                {badge.label}
                              </span>
                            );
                          })()}
                        </div>
                        <div className="text-[11px] text-[var(--color-muted)] mt-0.5">
                          {svc.category}
                        </div>
                      </div>

                      {isAdmin ? (
                        <div className="flex items-center gap-2.5 shrink-0">
                          <button
                            type="button"
                            role="switch"
                            aria-checked={svc.enabled}
                            aria-label={`${svc.enabled ? 'Disable' : 'Enable'} ${svc.name}`}
                            onClick={() => void toggleEnabled(svc)}
                            className={`relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full p-[2px] cursor-pointer transition-colors duration-[140ms] ${
                              svc.enabled
                                ? 'bg-[var(--color-accent)]'
                                : 'bg-[var(--color-rule-strong)]'
                            }`}
                          >
                            <span
                              className={`inline-block h-3.5 w-3.5 rounded-full bg-[var(--color-paper)] transition-transform duration-[140ms] ${
                                svc.enabled ? 'translate-x-3.5' : 'translate-x-0'
                              }`}
                            />
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditor(svc)}
                            className="g-btn-secondary h-7 px-2.5 text-xs"
                          >
                            <Settings2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                            Configure
                          </button>
                        </div>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)] shrink-0">
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              svc.enabled ? 'bg-[var(--verdict-safe)]' : 'bg-[var(--color-rule-strong)]'
                            }`}
                          />
                          {svc.enabled ? 'Enabled' : 'Disabled'}
                        </span>
                      )}
                    </div>

                    <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">
                      {svc.description || 'Built-in analysis service.'}
                    </p>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--color-muted)] tabular-nums">
                      <span className="font-mono text-[var(--color-ink-2)] break-all">
                        {svc.accepts || '.*'}
                      </span>
                      <span>{svc.timeout}s timeout</span>
                      <span>{runs.toLocaleString()} runs</span>
                      {errors > 0 && (
                        <span className="text-[var(--verdict-critical)] font-medium">
                          {errors.toLocaleString()} errors
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Desktop Table */}
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full min-w-[820px] text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                    <th className="px-4 py-2.5 font-medium w-[200px]">Service</th>
                    <th className="px-4 py-2.5 font-medium">Description</th>
                    <th className="px-4 py-2.5 font-medium w-[200px]">Accepts / timeout</th>
                    <th className="px-4 py-2.5 font-medium text-right w-[68px]">Runs</th>
                    <th className="px-4 py-2.5 font-medium text-right w-[68px]">Errors</th>
                    <th className="px-4 py-2.5 font-medium text-right w-[168px]">Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-rule)]">
                  {group.items.map((svc) => {
                    const runs = svc.stats?.runs ?? svc.stats?.total_runs ?? 0;
                    const errors = svc.stats?.errors ?? 0;
                    return (
                      <tr
                        key={svc.name}
                        className={`g-row-hover ${svc.enabled ? '' : 'opacity-65'}`}
                      >
                        <td className="px-4 py-3 align-middle whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <span
                              className="font-semibold text-sm text-[var(--color-ink)]"
                              style={{ fontFamily: 'var(--font-display)' }}
                            >
                              {svc.name}
                            </span>
                            <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                              v{svc.version}
                            </span>
                            {svc.is_external && (
                              <span
                                title="External worker service"
                                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] text-[10px] font-semibold uppercase"
                              >
                                <Globe className="w-3 h-3" strokeWidth={1.75} />
                                Ext
                              </span>
                            )}
                            {(() => {
                              const av = avEngineByService.get(svc.name);
                              if (!av) return null;
                              const badge =
                                av.status === 'healthy'
                                  ? { label: 'Configured · Active', cls: 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]' }
                                  : av.status === 'configured'
                                    ? { label: 'Configured', cls: 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]' }
                                    : av.status === 'unreachable'
                                      ? { label: 'Unreachable', cls: 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]' }
                                      : { label: 'Not Configured (No-op)', cls: 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]' };
                              return (
                                <span
                                  title={av.detail}
                                  className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${badge.cls}`}
                                >
                                  {badge.label}
                                </span>
                              );
                            })()}
                          </div>
                          <div className="text-[11px] text-[var(--color-muted)] mt-0.5">
                            {svc.category}
                          </div>
                        </td>

                        <td className="px-4 py-3 align-middle max-w-[380px]">
                          <p
                            className="text-xs text-[var(--color-ink-2)] line-clamp-2"
                            title={svc.description || 'Built-in analysis service.'}
                          >
                            {svc.description || 'Built-in analysis service.'}
                          </p>
                        </td>

                        <td className="px-4 py-3 align-middle max-w-[200px]">
                          <div className="flex items-center gap-2 text-[11px]">
                            <span
                              className="font-mono text-[var(--color-ink-2)] truncate"
                              title={`accepts: ${svc.accepts || '.*'}${svc.rejects ? ` | rejects: ${svc.rejects}` : ''}`}
                            >
                              {svc.accepts || '.*'}
                            </span>
                            <span className="text-[var(--color-rule-strong)]">·</span>
                            <span className="tabular-nums text-[var(--color-muted)] shrink-0">
                              {svc.timeout}s
                            </span>
                          </div>
                          {svc.rejects && (
                            <div
                              className="font-mono text-[10px] text-[var(--color-muted)] truncate mt-0.5"
                              title={`rejects: ${svc.rejects}`}
                            >
                              ! {svc.rejects}
                            </div>
                          )}
                        </td>

                        <td className="px-4 py-3 align-middle text-right tabular-nums text-[var(--color-ink)] whitespace-nowrap">
                          {runs.toLocaleString()}
                        </td>

                        <td
                          className={`px-4 py-3 align-middle text-right tabular-nums whitespace-nowrap ${
                            errors > 0
                              ? 'text-[var(--verdict-critical)] font-semibold'
                              : 'text-[var(--color-muted)]'
                          }`}
                        >
                          {errors.toLocaleString()}
                        </td>

                        <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                          {isAdmin ? (
                            <div className="inline-flex items-center justify-end gap-3">
                              <button
                                type="button"
                                role="switch"
                                aria-checked={svc.enabled}
                                aria-label={`${svc.enabled ? 'Disable' : 'Enable'} ${svc.name}`}
                                onClick={() => void toggleEnabled(svc)}
                                className={`relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full p-[2px] cursor-pointer transition-colors duration-[140ms] ${
                                  svc.enabled
                                    ? 'bg-[var(--color-accent)]'
                                    : 'bg-[var(--color-rule-strong)]'
                                }`}
                              >
                                <span
                                  className={`inline-block h-3.5 w-3.5 rounded-full bg-[var(--color-paper)] transition-transform duration-[140ms] ${
                                    svc.enabled ? 'translate-x-3.5' : 'translate-x-0'
                                  }`}
                                />
                              </button>

                              <button
                                type="button"
                                onClick={() => openEditor(svc)}
                                className="g-btn-secondary h-7 px-2.5 text-xs"
                              >
                                <Settings2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                                Configure
                              </button>
                            </div>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)]">
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  svc.enabled
                                    ? 'bg-[var(--verdict-safe)]'
                                    : 'bg-[var(--color-rule-strong)]'
                                }`}
                              />
                              {svc.enabled ? 'Enabled' : 'Disabled'}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}

      {!loading && services.length === 0 && (
        <div className="g-surface border-dashed p-12 text-center text-sm text-[var(--color-muted)]">
          No services registered with the server.
        </div>
      )}

      {/* Service Config Modal */}
      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={`Configure ${editing?.name || ''}`}
        subtitle={`${editing?.stage || ''} · ${editing?.category || ''}`}
        footer={
          <>
            <button
              type="button"
              onClick={() => setEditing(null)}
              className="g-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void saveEditor()}
              className="g-btn-primary"
            >
              {saving ? 'Saving…' : 'Save changes'}
            </button>
          </>
        }
      >
        <div className="space-y-3.5 text-xs">
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Timeout (seconds)
            </label>
            <input
              type="number"
              min={5}
              max={600}
              value={timeoutVal}
              onChange={(e) => setTimeoutVal(Number(e.target.value) || 60)}
              className="g-input tabular-nums"
            />
          </div>
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Accepts Regex
            </label>
            <input
              type="text"
              value={acceptsVal}
              onChange={(e) => setAcceptsVal(e.target.value)}
              className="g-input font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Rejects Regex
            </label>
            <input
              type="text"
              value={rejectsVal}
              onChange={(e) => setRejectsVal(e.target.value)}
              className="g-input font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Service Config JSON
            </label>
            <textarea
              rows={8}
              value={configJson}
              onChange={(e) => setConfigJson(e.target.value)}
              spellCheck={false}
              className="g-textarea font-mono text-[11px] leading-5"
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
