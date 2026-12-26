import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import { serviceApi, systemApi } from '../api/client';
import type { AvEngineSummaryItem, AvHealthResponse, ServiceSpec, ServiceStage } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';
import { Field } from '../components/Field';

const STAGE_ORDER: ServiceStage[] = ['FILTER', 'EXTRACT', 'CORE', 'SECONDARY', 'POST'];

/** The stages that a file goes through, in this order. */
const STAGES: Record<string, string> = {
  FILTER: 'First: known files',
  EXTRACT: 'Then: what is inside',
  CORE: 'Then: analysis',
  SECONDARY: 'Then: deeper analysis and outside services',
  POST: 'Last: results',
};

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
            Services
          </h1>
        </div>
        <div className="flex items-center gap-3">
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

      {!isAdmin && (
        <p className="text-xs text-[var(--color-muted)]">Only administrators can change services.</p>
      )}

      {services.length > 0 && (
        <section className="g-surface overflow-x-auto">
              <table className="w-full min-w-[640px] text-xs text-left border-collapse">
                <thead>
                  <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                    <th className="px-4 py-2.5 font-medium w-[200px]">Name</th>
                    <th className="px-4 py-2.5 font-medium">What it does</th>
                    <th className="px-4 py-2.5 font-medium text-right w-[88px]">Runs</th>
                    <th className="px-4 py-2.5 w-[168px]">
                      <span className="sr-only">Settings</span>
                    </th>
                  </tr>
                </thead>
                {grouped.map((group) => (
                  <tbody key={group.stage} className="divide-y divide-[var(--color-rule)] border-b last:border-b-0 border-[var(--color-rule)]">
                    <tr>
                      <th colSpan={4} scope="rowgroup" className="px-4 pt-5 pb-2 text-[13px] font-semibold text-[var(--color-ink)]">
                        {STAGES[group.stage]}
                      </th>
                    </tr>
                  {group.items.map((svc) => {
                    const runs = svc.stats?.runs ?? svc.stats?.total_runs ?? 0;
                    const errors = svc.stats?.errors ?? 0;
                    const engine = avEngineByService.get(svc.name)?.status;
                    const isSetUp = engine !== 'unconfigured';
                    return (
                      <tr
                        key={svc.name}
                        className={`g-row-hover ${svc.enabled && isSetUp ? '' : 'text-[var(--color-muted)]'}`}
                      >
                        <td className="px-4 py-2.5 align-middle">
                          <div className={svc.enabled && isSetUp ? 'font-medium text-[var(--color-ink)]' : 'font-medium'}>
                            {svc.name}
                          </div>
                          {engine === 'unreachable' && (
                            <div className="text-[var(--verdict-critical)]">Does not answer</div>
                          )}
                        </td>

                        <td className={`px-4 py-2.5 align-middle ${svc.enabled && isSetUp ? 'text-[var(--color-ink-2)]' : ''}`}>
                          {svc.description}
                        </td>

                        <td className="px-4 py-2.5 align-middle text-right tabular-nums whitespace-nowrap">
                          {isSetUp && runs.toLocaleString()}
                          {errors > 0 && (
                            <div className="text-[var(--verdict-critical)]">{errors.toLocaleString()} failed</div>
                          )}
                        </td>

                        <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                          {!isSetUp ? (
                            <Link to="/status" className="hover:underline hover:text-[var(--color-ink)]">
                              Not set up
                            </Link>
                          ) : isAdmin ? (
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
                                Configure
                              </button>
                            </div>
                          ) : (
                            !svc.enabled && <span className="text-[var(--color-muted)]">Off</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  </tbody>
                ))}
              </table>
        </section>
      )}

      {!loading && services.length === 0 && (
        <div className="g-surface border-dashed p-12 text-center text-sm text-[var(--color-muted)]">
          No services.
        </div>
      )}

      {/* Service Config Modal */}
      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={`Configure ${editing?.name || ''}`}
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
          <Field label="Timeout (seconds)">
            <input
              type="number"
              min={5}
              max={600}
              value={timeoutVal}
              onChange={(e) => setTimeoutVal(Number(e.target.value) || 60)}
              className="g-input tabular-nums"
            />
          </Field>
          <Field label="Kinds of files to look at (pattern)">
            <input
              type="text"
              value={acceptsVal}
              onChange={(e) => setAcceptsVal(e.target.value)}
              className="g-input font-mono"
            />
          </Field>
          <Field label="Kinds of files to leave out (pattern)">
            <input
              type="text"
              value={rejectsVal}
              onChange={(e) => setRejectsVal(e.target.value)}
              className="g-input font-mono"
            />
          </Field>
          <Field label="Settings (JSON)">
            <textarea
              rows={8}
              value={configJson}
              onChange={(e) => setConfigJson(e.target.value)}
              spellCheck={false}
              className="g-textarea font-mono text-[11px] leading-5"
            />
          </Field>
        </div>
      </Modal>
    </div>
  );
}
