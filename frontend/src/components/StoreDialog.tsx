import { useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { apiRequest } from '../api/client';
import type { StorageKind, StorageOverview, StorageSettings, StoreAction } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { classificationChoices } from '../lib/classification';
import { CheckField, Field, FormError, Section } from './Field';
import { Modal } from './Modal';

export const STORE_KINDS: Record<StorageKind, { label: string; bucket: string }> = {
  s3: { label: 'Amazon S3 or compatible', bucket: 'Bucket' },
  azure_blob: { label: 'Azure Blob Storage', bucket: 'Container' },
};

const INTERVALS: Array<[number, string]> = [
  [0, 'Only by hand'],
  [5, 'Every 5 minutes'],
  [15, 'Every 15 minutes'],
  [60, 'Every hour'],
  [360, 'Every 6 hours'],
  [1440, 'Every day'],
  [10080, 'Every week'],
];

const RESCANS: Array<[number, string]> = [
  [0, 'Never'],
  [7, 'After a week'],
  [30, 'After 30 days'],
  [90, 'After 90 days'],
];

const ACTIONS: Record<StoreAction, string> = {
  report: 'Leave it, and report it',
  quarantine: 'Move it to quarantine',
  delete: 'Delete it',
};

/** `choices` with one for `value`, which can be another if it was set through the API. */
function withValue(choices: Array<[number, string]>, value: number, unit: string) {
  const isThere = choices.some(([choice]) => choice === value);
  return isThere ? choices : [...choices, [value, `Every ${value} ${unit}`] as [number, string]];
}

export function intervalLabel(minutes: number): string {
  const known = INTERVALS.find(([choice]) => choice === minutes);
  return known ? known[1] : `Every ${minutes.toLocaleString()} minutes`;
}

/** Settings of a store whose files are scanned where they are. */
export function StoreDialog({
  store,
  onClose,
  onSaved,
}: {
  store: StorageOverview | null;
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const { user } = useAuth();
  const toast = useToast();
  const markings = useMemo(
    () => classificationChoices(user?.classification_definition),
    [user?.classification_definition]
  );
  const [kind, setKind] = useState<StorageKind>(store?.kind ?? 's3');
  const [name, setName] = useState(store?.name ?? '');
  const [endpoint, setEndpoint] = useState(store?.endpoint ?? '');
  const [bucket, setBucket] = useState(store?.bucket ?? '');
  const [region, setRegion] = useState(store?.region ?? (store ? '' : 'ap-southeast-2'));
  const [path, setPath] = useState(store?.path ?? '');
  const [hasSecret, setHasSecret] = useState(Boolean(store?.secret_env));
  const [accessId, setAccessId] = useState(store?.access_id ?? '');
  const [secretEnv, setSecretEnv] = useState(store?.secret_env ?? '');
  const [marking, setMarking] = useState(store?.classification ?? markings.unrestricted);
  const [interval, setInterval] = useState(store?.interval_minutes ?? 60);
  const [rescan, setRescan] = useState(store?.rescan_days ?? 30);
  const [writeTags, setWriteTags] = useState(store?.write_tags ?? true);
  const [onMalware, setOnMalware] = useState<StoreAction>(store?.on_malware ?? 'report');
  const [onSpill, setOnSpill] = useState<StoreAction>(store?.on_spill ?? 'report');
  const [quarantine, setQuarantine] = useState(store?.quarantine_path ?? 'gantry-quarantine');
  const { confirm, confirmDialog } = useConfirm();
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tested, setTested] = useState<string | null>(null);
  const testedRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    testedRef.current?.scrollIntoView({ block: 'nearest' });
  }, [tested]);

  const isS3 = kind === 's3';
  // What was tested is not what would be saved any more.
  useEffect(() => setTested(null), [kind, endpoint, bucket, region, path, hasSecret, accessId, secretEnv]);
  const options = markings.options.includes(marking) ? markings.options : [marking, ...markings.options];
  const settings = (): StorageSettings => ({
    name: name.trim(),
    kind,
    endpoint: endpoint.trim(),
    bucket: bucket.trim(),
    region: isS3 ? region.trim() || null : null,
    path: path.trim(),
    access_id: accessId.trim() || null,
    secret_env: hasSecret ? secretEnv.trim() || null : null,
    classification: marking,
    interval_minutes: interval,
    rescan_days: rescan,
    write_tags: writeTags,
    on_malware: onMalware,
    on_spill: onSpill,
    quarantine_path: quarantine.trim(),
  });

  const test = async () => {
    setBusy('test');
    setError(null);
    setTested(null);
    try {
      const body = { ...settings(), name: name.trim() || 'Test' };
      const said = await apiRequest<{ ok: boolean; files?: string; error?: string }>(
        '/api/v4/storage/test',
        { method: 'POST', body }
      );
      if (said.ok) setTested(`Gantry can use it. Files on the first page: ${said.files}.`);
      else setError(said.error ?? 'The store cannot be used');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The store could not be tested');
    } finally {
      setBusy(null);
    }
  };

  /** Ask before Gantry touches files by itself, or forgets what it found. */
  const isSure = async () => {
    const next = settings();
    const takes = (action: StoreAction) => action !== 'report';
    const isNew =
      (takes(onMalware) && onMalware !== store?.on_malware) ||
      (takes(onSpill) && onSpill !== store?.on_spill);
    const place = (s: StorageSettings) => [s.endpoint, s.bucket, s.region ?? '', s.path].join('\n');
    const isElsewhere = store !== null && store.files > 0 && place(store) !== place(next);
    if (!isNew && !isElsewhere) return true;
    const what = [
      takes(onMalware) && `${onMalware === 'delete' ? 'delete' : 'move'} malicious files`,
      takes(onSpill) && 'move files that are marked too high',
    ].filter(Boolean);
    const when = interval > 0 ? 'The first scan starts within a minute.' : '';
    return confirm({
      title: isElsewhere ? 'Forget what was found?' : 'Let Gantry change files?',
      confirmLabel: 'Save',
      variant: onMalware === 'delete' && isNew ? 'danger' : 'primary',
      message: (
        <>
          {isElsewhere && (
            <p>
              This is another place. What Gantry knows about the {store.files.toLocaleString()} files in the
              old one is forgotten.
            </p>
          )}
          {isNew && (
            <p>
              Gantry will {what.join(' and ')} in <strong>{bucket.trim()}</strong>, without asking
              again. {when}
            </p>
          )}
        </>
      ),
    });
  };

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (!(await isSure())) return;
    setBusy('save');
    setError(null);
    setTested(null);
    try {
      const saved = await apiRequest<StorageOverview>(
        store ? `/api/v4/storage/${encodeURIComponent(store.id)}` : '/api/v4/storage',
        { method: store ? 'PUT' : 'POST', body: settings() }
      );
      toast.success(store ? `Saved ${saved.name}` : `Added ${saved.name}`);
      onSaved(saved.id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The store could not be saved');
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <Modal
        open
        onClose={onClose}
        title={store ? `Edit ${store.name}` : 'Add a store'}
        footer={
          <>
            <button
              type="button"
              disabled={busy !== null || !bucket.trim()}
              title={bucket.trim() ? undefined : `Enter the ${STORE_KINDS[kind].bucket.toLowerCase()} first`}
              onClick={() => void test()}
              className="g-btn-secondary mr-auto"
            >
              {busy === 'test' ? 'Testing…' : 'Test connection'}
            </button>
            <button type="button" onClick={onClose} className="g-btn-secondary">
              Cancel
            </button>
            <button type="submit" form="store" disabled={busy !== null} className="g-btn-primary">
              {busy === 'save' ? 'Saving…' : store ? 'Save' : 'Add store'}
            </button>
          </>
        }
      >
        <form id="store" onSubmit={(e) => void save(e)} className="space-y-5">
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Kind">
                <select
                  value={kind}
                  disabled={store !== null}
                  onChange={(e) => setKind(e.target.value as StorageKind)}
                  className="g-input"
                >
                  {Object.entries(STORE_KINDS).map(([value, { label }]) => (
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
                  placeholder="Case records"
                  className="g-input"
                />
              </Field>
              <Field label={STORE_KINDS[kind].bucket}>
                <input
                  type="text"
                  required
                  autoComplete="off"
                  spellCheck={false}
                  value={bucket}
                  onChange={(e) => setBucket(e.target.value)}
                  className="g-input font-mono"
                />
              </Field>
              <Field label="Folder, or start of the names" hint="Empty for all files.">
                <input
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  placeholder="incoming/"
                  className="g-input font-mono"
                />
              </Field>
              {isS3 && (
                <Field label="Region">
                  <input
                    type="text"
                    required={!endpoint.trim()}
                    autoComplete="off"
                    spellCheck={false}
                    value={region}
                    onChange={(e) => setRegion(e.target.value)}
                    className="g-input font-mono"
                  />
                </Field>
              )}
              <Field
                label="Address"
                hint={isS3 ? 'Only for a service other than Amazon S3, such as MinIO.' : undefined}
                className={isS3 ? undefined : 'sm:col-span-2'}
              >
                <input
                  type="url"
                  required={!isS3}
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder={isS3 ? 'https://minio.agency.gov.au' : 'https://account.blob.core.windows.net'}
                  className="g-input font-mono"
                />
              </Field>
            </div>
          </div>

          <Section title="Signing in">
            <Field label="Sign in with">
              <select
                value={hasSecret ? 'secret' : 'role'}
                onChange={(e) => setHasSecret(e.target.value === 'secret')}
                className="g-input sm:max-w-sm"
              >
                <option value="role">
                  {isS3 ? 'The AWS role of this server' : 'The managed identity of this server'}
                </option>
                <option value="secret">
                  {isS3 ? 'An access key' : 'An account key or a SAS token'}
                </option>
              </select>
            </Field>
            {(hasSecret || !isS3) && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {hasSecret && (
                  <Field
                    label="Environment variable with the secret"
                    hint="Set it where Gantry runs. The secret itself is not stored here."
                  >
                    <input
                      type="text"
                      required
                      autoComplete="off"
                      spellCheck={false}
                      pattern="GANTRY_MFT_[A-Z0-9_]+"
                      title="GANTRY_MFT_, and then capitals, digits, and underscores"
                      value={secretEnv}
                      onChange={(e) => setSecretEnv(e.target.value)}
                      placeholder="GANTRY_MFT_RECORDS_KEY"
                      className="g-input font-mono"
                    />
                  </Field>
                )}
                <Field
                  label={isS3 ? 'Access key ID' : hasSecret ? 'Storage account' : 'Client ID'}
                  hint={
                    isS3
                      ? undefined
                      : hasSecret
                        ? 'Only if it is not the first part of the address.'
                        : 'Only if this server has several identities.'
                  }
                >
                  <input
                    type="text"
                    required={isS3}
                    autoComplete="off"
                    spellCheck={false}
                    value={accessId}
                    onChange={(e) => setAccessId(e.target.value)}
                    className="g-input font-mono"
                  />
                </Field>
              </div>
            )}
          </Section>

          <Section title="What to look for, and when">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field
                label="Highest marking allowed"
                hint="A file that is marked higher counts as a data spill."
                className="sm:col-span-2"
              >
                <select
                  value={marking}
                  onChange={(e) => setMarking(e.target.value)}
                  className="g-input sm:max-w-sm"
                >
                  {options.map((option) => (
                    <option key={option} value={option}>
                      {option}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Scan new and changed files">
                <select
                  value={interval}
                  onChange={(e) => setInterval(Number(e.target.value))}
                  className="g-input"
                >
                  {withValue(INTERVALS, interval, 'minutes').map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Scan unchanged files again" hint="More malware is known by then.">
                <select
                  value={rescan}
                  onChange={(e) => setRescan(Number(e.target.value))}
                  className="g-input"
                >
                  {withValue(RESCANS, rescan, 'days').map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          </Section>

          <Section title="What to do">
            <CheckField
              label="Write the verdict on each file"
              hint="As the tag gantry-verdict, next to the tags that are there. A policy of the bucket can then keep people from files that are not clean."
              checked={writeTags}
              onChange={setWriteTags}
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="If a file is malicious" hint="Gantry keeps a copy as a submission. Without one, the file is moved and not deleted.">
                <select
                  value={onMalware}
                  onChange={(e) => setOnMalware(e.target.value as StoreAction)}
                  className="g-input"
                >
                  {Object.entries(ACTIONS).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="If a file is marked too high" hint="Gantry keeps no copy, because that would be another spill.">
                <select
                  value={onSpill}
                  onChange={(e) => setOnSpill(e.target.value as StoreAction)}
                  className="g-input"
                >
                  <option value="report">{ACTIONS.report}</option>
                  <option value="quarantine">{ACTIONS.quarantine}</option>
                </select>
              </Field>
              {(onMalware === 'quarantine' || onSpill === 'quarantine') && (
                <Field
                  label="Quarantine"
                  hint="A folder in the same store. Keep everybody else out of it."
                >
                  <input
                    type="text"
                    required
                    autoComplete="off"
                    spellCheck={false}
                    value={quarantine}
                    onChange={(e) => setQuarantine(e.target.value)}
                    className="g-input font-mono"
                  />
                </Field>
              )}
            </div>
          </Section>
          {tested && (
            <p
              role="status"
              ref={testedRef}
              className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] px-3 py-2 text-xs text-[var(--color-ink-2)]"
            >
              {tested}
            </p>
          )}
          <FormError>{error}</FormError>
        </form>
      </Modal>
      {confirmDialog}
    </>
  );
}
