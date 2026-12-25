import { useCallback, useEffect, useMemo, useState } from 'react';
import type { FormEvent } from 'react';
import { Loader2, Plus, RefreshCw } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { classificationChoices } from '../lib/classification';
import { formatRelativeTime } from '../lib/format';
import { linesOf } from '../lib/records';
import { CheckField, Field, FormError, Section } from './Field';
import { Modal } from './Modal';
import { SecretInput } from './SecretInput';

type Kind = 'opencti' | 'misp' | 'taxii2';

interface Platform {
  id: string;
  name: string;
  kind: Kind;
  enabled: boolean;
  url: string;
  has_api_token: boolean;
  has_basic_auth: boolean;
  username: string | null;
  collection_id: string | null;
  opencti_connector_id: string | null;
  filter_tags: string[];
  default_classification: string;
  enable_live_lookup: boolean;
  enable_outbound_push: boolean;
  last_sync_at: string | null;
  sync_interval_minutes: number;
  last_sync_error: string | null;
  is_catching_up: boolean;
}

interface SyncSummary {
  imported: number;
  withdrawn: number;
  skipped: number;
  errors: string[];
  is_complete: boolean;
}

const KINDS: Record<Kind, { label: string; address: string }> = {
  opencti: { label: 'OpenCTI', address: 'https://opencti.agency.gov.au' },
  misp: { label: 'MISP', address: 'https://misp.agency.gov.au' },
  taxii2: { label: 'TAXII 2.1', address: 'https://taxii.example.org/api-root' },
};

const INTERVALS: Array<[number, string]> = [
  [0, 'Only when somebody starts it'],
  [15, 'Every 15 minutes'],
  [60, 'Every hour'],
  [360, 'Every 6 hours'],
  [1440, 'Every day'],
];

const plural = (count: number, one: string, many: string) =>
  `${count.toLocaleString()} ${count === 1 ? one : many}`;

function idFor(name: string, used: string[]): string {
  const base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'platform';
  let id = base;
  for (let n = 2; used.includes(id); n += 1) id = `${base}-${n}`;
  return id;
}

/** The OpenCTI, MISP, and TAXII servers that fill the badlist. Only for administrators. */
export function ThreatPlatforms() {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [platforms, setPlatforms] = useState<Platform[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Platform | 'new' | null>(null);
  /** What is going on with which platform. */
  const [busy, setBusy] = useState<{ id: string; doing: 'sync' | 'test' } | null>(null);

  const load = useCallback(async () => {
    try {
      setPlatforms(await apiRequest<Platform[]>('/api/v4/intel/tip'));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'The platforms could not be loaded');
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const sync = async (platform: Platform) => {
    setBusy({ id: platform.id, doing: 'sync' });
    try {
      const path = `/api/v4/intel/tip/${encodeURIComponent(platform.id)}/sync`;
      const result = await apiRequest<SyncSummary>(path, { method: 'POST' });
      const parts = [plural(result.imported, 'indicator', 'indicators')];
      if (result.withdrawn > 0) parts.push(`${result.withdrawn.toLocaleString()} withdrawn`);
      if (result.skipped > 0) parts.push(`${result.skipped.toLocaleString()} skipped`);
      const more = result.is_complete ? '' : ' There is more: sync again to go on.';
      toast.success(`${platform.name}: ${parts.join(', ')}.${more}`);
      if (result.errors.length > 0) toast.error(`${platform.name}: ${result.errors[0]}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The sync failed');
    } finally {
      setBusy(null);
      void load();
    }
  };

  const test = async (platform: Platform) => {
    setBusy({ id: platform.id, doing: 'test' });
    try {
      const path = `/api/v4/intel/tip/${encodeURIComponent(platform.id)}/test`;
      const result = await apiRequest<{ reachable: boolean; detail: string }>(path, { method: 'POST' });
      (result.reachable ? toast.success : toast.error)(`${platform.name}: ${result.detail}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The test failed');
    } finally {
      setBusy(null);
    }
  };

  const remove = async (platform: Platform) => {
    const isSure = await confirm({
      title: 'Delete this connection?',
      confirmLabel: 'Delete connection',
      message: (
        <>
          The key for <strong>{platform.name}</strong> is deleted. Indicators that came from it stay on the
          badlist, also if they are withdrawn there later.
        </>
      ),
    });
    if (!isSure) return;
    try {
      await apiRequest<unknown>(`/api/v4/intel/tip/${encodeURIComponent(platform.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted ${platform.name}`);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The connection could not be deleted');
    }
  };

  return (
    <section className="g-surface overflow-hidden" aria-labelledby="threat-platforms">
      {confirmDialog}
      {editing && (
        <PlatformDialog
          platform={editing === 'new' ? null : editing}
          usedIds={(platforms ?? []).map((p) => p.id)}
          onClose={() => setEditing(null)}
          onSaved={() => void load()}
        />
      )}
      <div className="g-panel-header flex-wrap">
        <div>
          <h2 id="threat-platforms" className="text-[13px] font-semibold text-[var(--color-ink)]">
            Threat intelligence platforms
          </h2>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Indicators from OpenCTI, MISP, and TAXII 2.1 servers go to the badlist, and off it when they are
            withdrawn.
          </p>
        </div>
        <button type="button" onClick={() => setEditing('new')} className="g-btn-primary h-8">
          <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
          Add platform
        </button>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
        >
          <span>{loadError}</span>
          <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
            Try again
          </button>
        </div>
      ) : platforms === null ? (
        <div className="p-6 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
        </div>
      ) : platforms.length === 0 ? (
        <p className="p-6 text-center text-xs text-[var(--color-muted)]">
          No platform is connected. Without one, add indicators with the feed importer below or on the
          Badlist page.
        </p>
      ) : (
        <ul className="divide-y divide-[var(--color-rule)]">
          {platforms.map((p) => {
            const isSyncing = busy?.id === p.id && busy.doing === 'sync';
            return (
              <li
                key={p.id}
                className="px-4 py-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2"
              >
                <div className="min-w-0 flex-1 basis-72 space-y-0.5">
                  <div className="flex items-baseline gap-2">
                    <span className="text-[13px] font-medium text-[var(--color-ink)]">{p.name}</span>
                    <span className="text-[11px] text-[var(--color-muted)]">{KINDS[p.kind].label}</span>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--color-muted)] truncate" title={p.url}>
                    {p.url}
                  </div>
                  <div className="text-[11px] text-[var(--color-ink-2)]">
                    {!p.enabled
                      ? 'Off'
                      : (INTERVALS.find(([m]) => m === p.sync_interval_minutes)?.[1] ??
                        `Every ${p.sync_interval_minutes} minutes`)}
                    {' · '}
                    {p.last_sync_at ? `Last synced ${formatRelativeTime(p.last_sync_at)}` : 'Never synced'}
                    {p.is_catching_up && ' · More to fetch'}
                  </div>
                  {p.last_sync_error && (
                    <div className="text-[11px] text-[var(--verdict-critical)] break-words">
                      The last sync failed: {p.last_sync_error}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => void remove(p)}
                    aria-label={`Delete ${p.name}`}
                    className="g-btn-ghost h-7 px-2 text-[11px]"
                  >
                    Delete
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    onClick={() => void test(p)}
                    aria-label={`Test ${p.name}`}
                    className="g-btn-secondary h-7 px-2.5 text-[11px]"
                  >
                    {busy?.id === p.id && busy.doing === 'test' ? 'Testing…' : 'Test'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditing(p)}
                    aria-label={`Edit ${p.name}`}
                    className="g-btn-secondary h-7 px-2.5 text-[11px]"
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null || !p.enabled}
                    onClick={() => void sync(p)}
                    aria-label={`Sync ${p.name}`}
                    className="g-btn-secondary h-7 px-2.5 text-[11px]"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${isSyncing ? 'animate-spin' : ''}`}
                      strokeWidth={1.75}
                    />
                    {isSyncing ? 'Syncing…' : 'Sync now'}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function PlatformDialog({
  platform,
  usedIds,
  onClose,
  onSaved,
}: {
  platform: Platform | null;
  usedIds: string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const { user } = useAuth();
  const toast = useToast();
  const markings = useMemo(
    () => classificationChoices(user?.classification_definition),
    [user?.classification_definition]
  );
  const [kind, setKind] = useState<Kind>(platform?.kind ?? 'misp');
  const [name, setName] = useState(platform?.name ?? '');
  const [url, setUrl] = useState(platform?.url ?? '');
  const [token, setToken] = useState('');
  const [username, setUsername] = useState(platform?.username ?? '');
  const [signIn, setSignIn] = useState<'password' | 'token' | 'none'>(
    platform?.has_api_token ? 'token' : platform && !platform.has_basic_auth ? 'none' : 'password'
  );
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [collection, setCollection] = useState(platform?.collection_id ?? '');
  const [tags, setTags] = useState((platform?.filter_tags ?? []).join('\n'));
  const [marking, setMarking] = useState(platform?.default_classification ?? markings.unrestricted);
  const [interval, setInterval] = useState(platform?.sync_interval_minutes ?? 60);
  const [enabled, setEnabled] = useState(platform?.enabled ?? true);
  const [lookUp, setLookUp] = useState(platform?.enable_live_lookup ?? true);
  const [push, setPush] = useState(platform?.enable_outbound_push ?? false);
  const [saving, setSaving] = useState(false);

  // Values that were set through the API stay as they are.
  const intervals = INTERVALS.some(([m]) => m === interval)
    ? INTERVALS
    : [...INTERVALS, [interval, `Every ${interval} minutes`] as [number, string]];
  const options = markings.options.includes(marking) ? markings.options : [marking, ...markings.options];
  const kept = 'Leave this empty to keep the one that is stored.';

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await apiRequest<unknown>('/api/v4/intel/tip', {
        method: 'POST',
        body: {
          id: platform?.id ?? idFor(name, usedIds),
          name: name.trim(),
          kind,
          url: url.trim(),
          enabled,
          // The server forgets what belongs to another way of signing in.
          sign_in: kind === 'taxii2' ? signIn : 'token',
          api_token: token,
          username: username.trim(),
          password,
          collection_id: kind === 'taxii2' ? collection.trim() : null,
          opencti_connector_id: platform?.opencti_connector_id ?? null,
          filter_tags: kind === 'misp' ? linesOf(tags) : [],
          default_classification: marking,
          enable_live_lookup: kind !== 'taxii2' && lookUp,
          enable_outbound_push: kind !== 'taxii2' && push,
          sync_interval_minutes: interval,
        },
      });
      toast.success(platform ? `Saved ${name.trim()}` : `Added ${name.trim()}`);
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The connection could not be saved');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={platform ? `Edit ${platform.name}` : 'Add a threat intelligence platform'}
      footer={
        <>
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" form="threat-platform" disabled={saving} className="g-btn-primary">
            {saving ? 'Saving…' : platform ? 'Save' : 'Add platform'}
          </button>
        </>
      }
    >
      <form id="threat-platform" onSubmit={(e) => void save(e)} className="space-y-5">
        <div className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="Kind">
              <select
                value={kind}
                disabled={platform !== null}
                onChange={(e) => setKind(e.target.value as Kind)}
                className="g-input"
              >
                {Object.entries(KINDS).map(([value, { label }]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Name">
              <input
                type="text"
                required
                autoComplete="off"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="ACSC CTIS"
                className="g-input"
              />
            </Field>
          </div>
          <Field
            label="Address"
            hint={kind === 'taxii2' ? 'Of the API root, without "/collections".' : undefined}
          >
            <input
              type="url"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={KINDS[kind].address}
              className="g-input font-mono"
            />
          </Field>
          {kind === 'taxii2' && (
            <Field label="Collection ID">
              <input
                type="text"
                required
                autoComplete="off"
                value={collection}
                onChange={(e) => setCollection(e.target.value)}
                className="g-input font-mono"
              />
            </Field>
          )}
        </div>

        <Section title="Signing in">
          {kind === 'taxii2' && (
            <Field label="Sign in with">
              <select
                value={signIn}
                onChange={(e) => setSignIn(e.target.value as typeof signIn)}
                className="g-input sm:max-w-xs"
              >
                <option value="password">Username and password</option>
                <option value="token">API token</option>
                <option value="none">Nothing</option>
              </select>
            </Field>
          )}
          {kind === 'taxii2' && signIn === 'password' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Username">
                <input
                  type="text"
                  required
                  autoComplete="off"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="g-input"
                />
              </Field>
              <Field label="Password" hint={platform?.has_basic_auth ? kept : undefined}>
                <SecretInput
                  name="password"
                  required={!platform?.has_basic_auth}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </Field>
            </div>
          )}
          {(kind !== 'taxii2' || signIn === 'token') && (
            <Field
              label={kind === 'misp' ? 'Authentication key' : 'API token'}
              hint={platform?.has_api_token ? kept : undefined}
            >
              <SecretInput
                name="key"
                required={!platform?.has_api_token}
                autoComplete="new-password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
              />
            </Field>
          )}
        </Section>

        <Section title="What to fetch, and when">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="Sync">
              <select
                value={interval}
                onChange={(e) => setInterval(Number(e.target.value))}
                className="g-input"
              >
                {intervals.map(([minutes, label]) => (
                  <option key={minutes} value={minutes}>
                    {label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Marking" hint="For indicators that have none.">
              <select value={marking} onChange={(e) => setMarking(e.target.value)} className="g-input">
                {options.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          {kind === 'misp' && (
            <Field
              label="Only with these tags"
              hint="One on each line, such as tlp:green. Leave this empty for all that MISP marks for detection."
            >
              <textarea
                rows={2}
                spellCheck={false}
                value={tags}
                onChange={(e) => setTags(e.target.value)}
                className="g-textarea font-mono"
              />
            </Field>
          )}
        </Section>

        <Section title={kind === 'taxii2' ? 'Use' : 'What else it is used for'}>
          {kind !== 'taxii2' && (
            <>
              <CheckField
                label="Look indicators up there"
                hint="When somebody looks up a hash, domain, or address on this page. The platform then sees what they look for."
                checked={lookUp}
                onChange={setLookUp}
              />
              <CheckField
                label="Administrators may send findings there"
                hint="Through the API. Nothing is sent by itself, and nothing with a restricted marking."
                checked={push}
                onChange={setPush}
              />
            </>
          )}
          <CheckField
            label="The connection is on"
            hint="Turn it off to keep the settings without using them."
            checked={enabled}
            onChange={setEnabled}
          />
        </Section>
        <FormError>{error}</FormError>
      </form>
    </Modal>
  );
}
