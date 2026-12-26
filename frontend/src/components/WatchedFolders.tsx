import React, { useCallback, useEffect, useState } from 'react';
import { Pencil, Plus, Trash2, X } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { formatRelativeTime, idOfName, inWords } from '../lib/format';
import { asBoolean, asNullableString, asNumber, asRecord, asString, extractRawList } from '../lib/records';
import type { GatekeeperProfileOption, TransferPolicy } from '../lib/transferPolicy';
import { CheckField, Field } from './Field';
import { Modal } from './Modal';

const CONNECTOR_KINDS = {
  watched_folder: 'Local folder',
  scheduled_pull: 'Local folder',
  sftp: 'SFTP',
  smb: 'SMB',
  s3: 'S3',
  azure_blob: 'Azure Blob',
  sharepoint: 'SharePoint',
} as const;

type ConnectorKind = keyof typeof CONNECTOR_KINDS;

interface WatchedFolderConnector {
  id: string;
  name: string;
  kind: ConnectorKind;
  enabled: boolean;
  watch_subdir: string;
  output_subdir: string;
  quarantine_subdir: string;
  profile_name: string;
  directional_policy_name: string;
  poll_interval_secs: number;
  classification: string;
  target_classification: string;
  delete_source_after_ingest: boolean;
  last_run: string | null;
  files_processed: number;
  files_quarantined: number;
  last_error: string | null;
  /** Remote server settings. Not editable here, but kept so that saving does not erase them. */
  mft_config: unknown;
  /** Kept as they are: this page does not show them. */
  retention_days: number | null;
  retention_purpose: string | null;
}

interface ConnectorRunResult {
  name: string;
  processed: number;
  released: number;
  quarantined: number;
  results: Array<{ filename: string; status: string; reason?: string }>;
}

function makeEmptyConnectorDraft(defaultCls: string): WatchedFolderConnector {
  return {
    id: '',
    name: '',
    kind: 'watched_folder',
    enabled: true,
    watch_subdir: 'inbox',
    output_subdir: 'released',
    quarantine_subdir: 'quarantine',
    profile_name: 'default',
    directional_policy_name: 'one-way-low-to-high',
    poll_interval_secs: 30,
    classification: defaultCls,
    target_classification: defaultCls,
    delete_source_after_ingest: true,
    last_run: null,
    files_processed: 0,
    files_quarantined: 0,
    last_error: null,
    mft_config: null,
    retention_days: null,
    retention_purpose: null,
  };
}

function normalizeConnector(raw: unknown, defaultCls = 'TLP:CLEAR'): WatchedFolderConnector {
  const o = asRecord(raw);
  const rawKind = asString(o.kind, 'watched_folder');
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, '')),
    kind: rawKind in CONNECTOR_KINDS ? (rawKind as ConnectorKind) : 'watched_folder',
    enabled: asBoolean(o.enabled, true),
    watch_subdir: asString(o.watch_subdir, 'inbox'),
    output_subdir: asString(o.output_subdir, 'released'),
    quarantine_subdir: asString(o.quarantine_subdir, 'quarantine'),
    profile_name: asString(o.profile_name, 'default'),
    directional_policy_name: asString(o.directional_policy_name, 'one-way-low-to-high'),
    poll_interval_secs: asNumber(o.poll_interval_secs, 30),
    classification: asString(o.classification, defaultCls),
    target_classification: asString(o.target_classification, defaultCls),
    delete_source_after_ingest: asBoolean(o.delete_source_after_ingest, true),
    last_run: asNullableString(o.last_run),
    files_processed: asNumber(o.files_processed, 0),
    files_quarantined: asNumber(o.files_quarantined, 0),
    last_error: asNullableString(o.last_error),
    mft_config: o.mft_config ?? null,
    retention_days: typeof o.retention_days === 'number' ? o.retention_days : null,
    retention_purpose: asNullableString(o.retention_purpose),
  };
}

/** The folders and stores that Gantry looks in on its own. */
export function WatchedFolders({
  policies,
  gatekeeperProfiles,
  classificationOptions,
  defaultClassification,
}: {
  policies: TransferPolicy[];
  gatekeeperProfiles: GatekeeperProfileOption[];
  classificationOptions: string[];
  defaultClassification: string;
}) {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [connectors, setConnectors] = useState<WatchedFolderConnector[]>([]);
  const [loadingConnectors, setLoadingConnectors] = useState(false);
  // The one in the dialog. It has no ID until it is saved.
  const [connectorDraft, setConnectorDraft] = useState<WatchedFolderConnector | null>(null);
  const change = (values: Partial<WatchedFolderConnector>) =>
    setConnectorDraft((draft) => draft && { ...draft, ...values });
  const [savingConnector, setSavingConnector] = useState(false);
  const [runningConnectorId, setRunningConnectorId] = useState<string | null>(null);
  const [deletingConnectorId, setDeletingConnectorId] = useState<string | null>(null);
  const [lastSweepResult, setLastSweepResult] = useState<ConnectorRunResult | null>(null);

  const [error, setError] = useState<string | null>(null);

  const loadConnectors = useCallback(async () => {
    setLoadingConnectors(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/transfer/connectors');
      setConnectors(
        extractRawList(raw).map((item) => normalizeConnector(item, defaultClassification))
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The folders could not be loaded');
    } finally {
      setLoadingConnectors(false);
    }
  }, [defaultClassification]);

  useEffect(() => {
    void loadConnectors();
  }, [loadConnectors]);

  const handleSaveConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connectorDraft) return;
    const cleanId = connectorDraft.id || idOfName(connectorDraft.name);
    if (!cleanId) {
      toast.error('The name needs a letter or a digit.');
      return;
    }
    if (!connectorDraft.id && connectors.some((c) => c.id.toLowerCase() === cleanId)) {
      toast.error('There is one with this name already.');
      return;
    }
    if (
      connectorDraft.watch_subdir.includes('..') ||
      connectorDraft.output_subdir.includes('..') ||
      connectorDraft.quarantine_subdir.includes('..')
    ) {
      toast.error('A folder cannot have “..” in it.');
      return;
    }

    setSavingConnector(true);
    try {
      const payload = {
        ...connectorDraft,
        id: cleanId,
        name: connectorDraft.name.trim() || cleanId,
        kind: connectorDraft.kind || 'watched_folder',
        poll_interval_secs: Math.max(5, connectorDraft.poll_interval_secs || 30),
      };
      await apiRequest<unknown>(`/api/v4/transfer/connectors/${encodeURIComponent(cleanId)}`, {
        method: 'PUT',
        body: payload,
      });
      toast.success(`Saved ${payload.name}`);
      setConnectorDraft(null);
      await loadConnectors();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The folder could not be saved');
    } finally {
      setSavingConnector(false);
    }
  };

  const handleRunConnector = async (connector: WatchedFolderConnector) => {
    setRunningConnectorId(connector.id);
    try {
      const raw = await apiRequest<unknown>(
        `/api/v4/transfer/connectors/${encodeURIComponent(connector.id)}/run`,
        { method: 'POST', body: {} }
      );
      const o = asRecord(raw);
      const rawResults = Array.isArray(o.results) ? o.results : [];
      const results = rawResults.map((r) => {
        const ro = asRecord(r);
        return {
          filename: asString(ro.filename, 'file'),
          status: asString(ro.status, 'processed'),
          reason: asNullableString(ro.reason) ?? undefined,
        };
      });
      const res: ConnectorRunResult = {
        name: connector.name,
        processed: asNumber(o.processed, asNumber(o.scanned, 0)),
        released: asNumber(o.released, 0),
        quarantined: asNumber(o.quarantined, 0),
        results,
      };
      setLastSweepResult(res);
      await loadConnectors();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Gantry could not look in the folder');
    } finally {
      setRunningConnectorId(null);
    }
  };

  const handleDeleteConnector = async (connector: WatchedFolderConnector) => {
    const isSure = await confirm({
      title: 'Stop watching this folder?',
      confirmLabel: 'Stop watching',
      message: (
        <>
          Gantry takes no more files from <strong>{connector.name}</strong>, and its settings are deleted. Files
          that are already in Gantry stay.
        </>
      ),
    });
    if (!isSure) return;
    setDeletingConnectorId(connector.id);
    try {
      await apiRequest<unknown>(`/api/v4/transfer/connectors/${encodeURIComponent(connector.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Gantry no longer watches ${connector.name}`);
      await loadConnectors();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The folder could not be deleted');
    } finally {
      setDeletingConnectorId(null);
    }
  };

  const isNew = connectorDraft?.id === '';
  const markings = (value: string, onChange: (marking: string) => void) => (
    <select value={value} onChange={(e) => onChange(e.target.value)} className="g-input text-xs">
      {classificationOptions.map((marking) => (
        <option key={marking} value={marking}>
          {marking}
        </option>
      ))}
    </select>
  );

  return (
    <div className="space-y-4">
      {confirmDialog}
      {error && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <span>{error}</span>
          <button type="button" onClick={() => void loadConnectors()} className="g-btn-secondary h-7 px-2 text-[11px]">
            Try again
          </button>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-[var(--color-muted)]">
          Gantry takes files from these folders by itself, checks them, and delivers what may leave.
        </p>
        <button
          type="button"
          onClick={() => setConnectorDraft(makeEmptyConnectorDraft(defaultClassification))}
          className="g-btn-primary"
        >
          <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
          Add folder
        </button>
      </div>

      {lastSweepResult && (
        <div role="status" className="g-surface px-4 py-3 text-xs text-[var(--color-ink-2)]">
          <div className="flex items-center justify-between gap-2">
            <p className="tabular-nums">
              <span className="font-semibold text-[var(--color-ink)]">{lastSweepResult.name}</span>:{' '}
              {lastSweepResult.processed === 0
                ? 'no new files'
                : `${lastSweepResult.released} released, ${lastSweepResult.quarantined} held`}
            </p>
            <button
              type="button"
              onClick={() => setLastSweepResult(null)}
              className="g-btn-ghost h-6! w-6! p-0!"
              aria-label="Dismiss"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.75} />
            </button>
          </div>
          {lastSweepResult.results.length > 0 && (
            <ul className="mt-1.5 space-y-0.5">
              {lastSweepResult.results.map((r, idx) => (
                <li key={idx} className="break-words">
                  {r.filename}: {inWords(r.status)}
                  {r.reason ? `. ${r.reason}` : ''}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {connectors.length === 0 ? (
        <p className="g-surface px-4 py-10 text-center text-xs text-[var(--color-muted)]">
          {loadingConnectors ? 'Loading…' : 'Gantry watches no folder yet.'}
        </p>
      ) : (
        <div className="g-surface overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">From and to</th>
                  <th className="px-4 py-2.5 font-medium">Policy</th>
                  <th className="px-4 py-2.5 font-medium text-right">Files</th>
                  <th className="px-4 py-2.5 font-medium text-right">Held</th>
                  <th className="px-4 py-2.5 font-medium text-right">Last run</th>
                  <th className="px-4 py-2.5">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
                {connectors.map((c) => (
                  <tr key={c.id} className="g-row-hover">
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-[var(--color-ink)]">{c.name}</div>
                      <div className="text-[11px] text-[var(--color-muted)]">
                        {CONNECTOR_KINDS[c.kind]}
                        {!c.enabled && <span className="text-[var(--verdict-suspicious)]">, paused</span>}
                      </div>
                      {c.last_error && (
                        <p role="alert" className="mt-1 max-w-sm text-[11px] text-[var(--verdict-critical)] break-words">
                          {c.last_error}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)] break-all">
                      /{c.watch_subdir} → /{c.output_subdir}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)]">{c.directional_policy_name}</td>
                    <td className="px-4 py-2.5 text-right tabular-nums">{c.files_processed}</td>
                    <td className="px-4 py-2.5 text-right tabular-nums">{c.files_quarantined}</td>
                    <td className="px-4 py-2.5 text-right text-[var(--color-muted)] tabular-nums whitespace-nowrap">
                      {c.last_run ? formatRelativeTime(c.last_run) : 'Never'}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void handleRunConnector(c)}
                        disabled={runningConnectorId !== null}
                        className="g-btn-ghost h-7! px-2! text-xs!"
                      >
                        {runningConnectorId === c.id ? 'Running…' : 'Run now'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConnectorDraft({ ...c })}
                        className="g-btn-ghost h-7! w-7! p-0!"
                        title="Edit"
                        aria-label={`Edit ${c.name}`}
                      >
                        <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteConnector(c)}
                        disabled={deletingConnectorId === c.id}
                        className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                        title="Delete"
                        aria-label={`Delete ${c.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {connectorDraft && (
        <Modal
          open
          onClose={() => setConnectorDraft(null)}
          title={isNew ? 'Add folder' : `Edit ${connectorDraft.name}`}
          footer={
            <>
              <button type="button" onClick={() => setConnectorDraft(null)} className="g-btn-secondary">
                Cancel
              </button>
              <button type="submit" form="folder-form" disabled={savingConnector} className="g-btn-primary">
                {savingConnector ? 'Saving…' : 'Save'}
              </button>
            </>
          }
        >
          <form id="folder-form" onSubmit={(e) => void handleSaveConnector(e)} className="space-y-4">
            <Field label="Name">
              <input
                type="text"
                required
                maxLength={64}
                value={connectorDraft.name}
                onChange={(e) => change({ name: e.target.value })}
                className="g-input text-xs"
              />
            </Field>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Field label="Folder to watch">
                <input
                  type="text"
                  required
                  value={connectorDraft.watch_subdir}
                  onChange={(e) => change({ watch_subdir: e.target.value })}
                  className="g-input text-xs"
                />
              </Field>
              <Field label="Released files go to">
                <input
                  type="text"
                  required
                  value={connectorDraft.output_subdir}
                  onChange={(e) => change({ output_subdir: e.target.value })}
                  className="g-input text-xs"
                />
              </Field>
              <Field label="Held files go to">
                <input
                  type="text"
                  required
                  value={connectorDraft.quarantine_subdir}
                  onChange={(e) => change({ quarantine_subdir: e.target.value })}
                  className="g-input text-xs"
                />
              </Field>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Transfer policy">
                <select
                  value={connectorDraft.directional_policy_name}
                  onChange={(e) => change({ directional_policy_name: e.target.value })}
                  className="g-input text-xs"
                >
                  {policies.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Gatekeeper profile">
                <select
                  value={connectorDraft.profile_name}
                  onChange={(e) => change({ profile_name: e.target.value })}
                  className="g-input text-xs"
                >
                  {gatekeeperProfiles.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Marking of the files">
                {markings(connectorDraft.classification, (classification) => change({ classification }))}
              </Field>
              <Field label="Marking where they go">
                {markings(connectorDraft.target_classification, (target_classification) =>
                  change({ target_classification })
                )}
              </Field>
              <Field label="Seconds between checks">
                <input
                  type="number"
                  min={5}
                  max={86400}
                  value={connectorDraft.poll_interval_secs}
                  onChange={(e) => change({ poll_interval_secs: Number.parseInt(e.target.value, 10) || 30 })}
                  className="g-input text-xs tabular-nums"
                />
              </Field>
            </div>
            <CheckField
              label="Delete files from the folder once Gantry has them"
              checked={connectorDraft.delete_source_after_ingest}
              onChange={(delete_source_after_ingest) => change({ delete_source_after_ingest })}
            />
            <CheckField
              label="Watch this folder"
              checked={connectorDraft.enabled}
              onChange={(enabled) => change({ enabled })}
            />
          </form>
        </Modal>
      )}
    </div>
  );
}
