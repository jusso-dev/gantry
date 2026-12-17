import { useCallback, useEffect, useMemo, useState } from 'react';
import { Cpu, Globe, RefreshCw, Settings2 } from 'lucide-react';
import { serviceApi } from '../api/client';
import type { ServiceSpec, ServiceStage } from '../api/types';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';

const STAGE_ORDER: ServiceStage[] = ['FILTER', 'EXTRACT', 'CORE', 'SECONDARY', 'POST'];

export function ServicesPage() {
  const toast = useToast();
  const [services, setServices] = useState<ServiceSpec[]>([]);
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
      const list = await serviceApi.all();
      setServices(list ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load services');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const grouped = useMemo(() => {
    return STAGE_ORDER.map((stage) => ({
      stage,
      items: services.filter((s) => (s.stage || 'CORE').toUpperCase() === stage),
    })).filter((g) => g.items.length > 0);
  }, [services]);

  const toggleEnabled = async (svc: ServiceSpec) => {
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
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Analysis Services
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            DAG pipeline execution stages: FILTER → EXTRACT → CORE → SECONDARY → POST.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {grouped.map((group) => (
        <div key={group.stage} className="space-y-3">
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-0.5 rounded-md bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/30 font-mono text-[11px] font-bold">
              STAGE: {group.stage}
            </span>
            <span className="text-xs text-slate-500">{group.items.length} service(s)</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {group.items.map((svc) => (
              <div
                key={svc.name}
                className={`rounded-xl border p-4 flex flex-col justify-between gap-4 transition-colors ${
                  svc.enabled
                    ? 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900'
                    : 'border-slate-200/70 dark:border-slate-800/60 bg-slate-50/70 dark:bg-slate-950/60 opacity-75'
                }`}
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <Cpu className="w-4 h-4 text-sky-500 shrink-0" />
                        <h3 className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate">
                          {svc.name}
                        </h3>
                        <span className="font-mono text-[10px] text-slate-400">v{svc.version}</span>
                        {svc.is_external && (
                          <span title="External worker service">
                            <Globe className="w-3.5 h-3.5 text-amber-500" />
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-500 mt-0.5">{svc.category}</p>
                    </div>

                    {/* Enable / Disable Toggle */}
                    <button
                      type="button"
                      role="switch"
                      aria-checked={svc.enabled}
                      onClick={() => void toggleEnabled(svc)}
                      className={`relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors ${
                        svc.enabled ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 rounded-full bg-white shadow transform transition-transform ${
                          svc.enabled ? 'translate-x-4' : 'translate-x-0'
                        }`}
                      />
                    </button>
                  </div>

                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {svc.description || 'Built-in analysis service.'}
                  </p>

                  <div className="space-y-1 pt-2 border-t border-slate-200/70 dark:border-slate-800 text-[11px] font-mono">
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-500">accepts:</span>
                      <span className="text-slate-800 dark:text-slate-200 truncate" title={svc.accepts}>
                        {svc.accepts || '.*'}
                      </span>
                    </div>
                    {svc.rejects && (
                      <div className="flex justify-between gap-2">
                        <span className="text-slate-500">rejects:</span>
                        <span className="text-slate-800 dark:text-slate-200 truncate" title={svc.rejects}>
                          {svc.rejects}
                        </span>
                      </div>
                    )}
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-500">timeout:</span>
                      <span className="text-slate-800 dark:text-slate-200">{svc.timeout}s</span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-200/70 dark:border-slate-800 text-[11px]">
                  <span className="font-mono text-slate-500">
                    Runs: <b>{svc.stats?.runs ?? svc.stats?.total_runs ?? 0}</b> • Errors:{' '}
                    <b>{svc.stats?.errors ?? 0}</b>
                  </span>
                  <button
                    type="button"
                    onClick={() => openEditor(svc)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Settings2 className="w-3.5 h-3.5" /> Configure
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      ))}

      {!loading && services.length === 0 && (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-800 p-12 text-center text-sm text-slate-500">
          No services registered with the server.
        </div>
      )}

      {/* Service Config Modal */}
      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={`Configure ${editing?.name || ''}`}
        subtitle={`${editing?.stage || ''} • ${editing?.category || ''}`}
        footer={
          <>
            <button
              type="button"
              onClick={() => setEditing(null)}
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void saveEditor()}
              className="px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save Changes'}
            </button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Timeout (seconds)
            </label>
            <input
              type="number"
              min={5}
              max={600}
              value={timeoutVal}
              onChange={(e) => setTimeoutVal(Number(e.target.value) || 60)}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Accepts Regex
            </label>
            <input
              type="text"
              value={acceptsVal}
              onChange={(e) => setAcceptsVal(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Rejects Regex
            </label>
            <input
              type="text"
              value={rejectsVal}
              onChange={(e) => setRejectsVal(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Service Config JSON
            </label>
            <textarea
              rows={8}
              value={configJson}
              onChange={(e) => setConfigJson(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
