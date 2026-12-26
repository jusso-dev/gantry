import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, ChevronRight, Loader2, Usb } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { DriveFile, DriveFileState, DriveImport, DriveImportAndFiles } from '../api/types';
import { Field, FormError } from '../components/Field';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  canUseDrives,
  checkFile,
  copyFile,
  each,
  filesIn,
  listedOn,
  noteFiles,
  othersOn,
  pickFolder,
  writeList,
} from '../lib/drives';
import type { FoundFile, LeftOutFile } from '../lib/drives';
import { classificationChoices } from '../lib/classification';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { TRANSFER_ROLES, hasRole } from '../lib/roles';
import { asRecord } from '../lib/records';
import { readTransferPolicy } from '../lib/transferPolicy';
import type { TransferPolicy } from '../lib/transferPolicy';

const PAGE_SIZE = 100;
const NOTED_AT_ONCE = 500;
const NOT_YET = 'Not checked yet';

const count = (n: number) => n.toLocaleString();
const files = (n: number) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;
const messageOf = (err: unknown, otherwise: string) => (err instanceof Error ? err.message : otherwise);

const STATES: Record<DriveFileState, { label: string; className: string }> = {
  released: { label: 'Released', className: 'text-[var(--verdict-safe)]' },
  held: { label: 'Waits for a reviewer', className: 'text-[var(--verdict-suspicious)]' },
  rejected: { label: 'Rejected', className: 'text-[var(--verdict-critical)]' },
  left_out: { label: 'Left out', className: 'text-[var(--color-muted)]' },
  gone: { label: 'Deleted since', className: 'text-[var(--color-muted)]' },
};
const ORDER: DriveFileState[] = ['released', 'held', 'rejected', 'left_out', 'gone'];

/** A drive that somebody chose, and what is on it. */
interface Source {
  folder: FileSystemDirectoryHandle;
  files: FoundFile[];
  leftOut: LeftOutFile[];
}

/** What is going on, with how far it is. */
interface Work {
  what: 'checking' | 'copying';
  done: number;
  all: number;
}

interface Copied {
  drive: string;
  folder: string | null;
  files: number;
  others: number;
  failed: Array<{ path: string; why: string }>;
}

export function DrivesPage() {
  const toast = useToast();
  const [search, setSearch] = useSearchParams();
  const id = search.get('id');
  const [imports, setImports] = useState<DriveImport[] | null>(null);
  const [current, setCurrent] = useState<DriveImportAndFiles | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [work, setWork] = useState<Work | null>(null);
  const [copied, setCopied] = useState<Copied | null>(null);
  const source = useRef<Source | null>(null);
  const isStopped = useRef(false);
  const title = useRef<HTMLHeadingElement>(null);

  const load = useCallback(async () => {
    try {
      setImports(await apiRequest<DriveImport[]>('/api/v4/drive'));
      setError(null);
    } catch (err) {
      setError(messageOf(err, 'The imports could not be loaded'));
    }
  }, []);
  const open = useCallback(async (which: string) => {
    const found = await apiRequest<DriveImportAndFiles>(`/api/v4/drive/${encodeURIComponent(which)}`);
    setCurrent(found);
    return found;
  }, []);

  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => {
    if (!id) {
      setCurrent(null);
      setCopied(null);
      return;
    }
    open(id).catch((err) => setError(messageOf(err, 'The import could not be loaded')));
  }, [id, open]);
  useEffect(() => {
    if (!work) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [work]);

  /** Record what is on the drive, and then send one file after another. */
  const check = async (started: DriveImport, from: Source) => {
    source.current = from;
    isStopped.current = false;
    setCopied(null);
    setWork({ what: 'checking', done: 0, all: from.files.length });
    setCurrent({ ...started, files: [] });
    setSearch({ id: started.id });
    try {
      const seen = [
        ...from.leftOut,
        ...from.files.map(({ path, size }) => ({ path, size, why: NOT_YET })),
      ];
      for (let at = 0; at < seen.length; at += NOTED_AT_ONCE) {
        await noteFiles(started.id, seen.slice(at, at + NOTED_AT_ONCE));
      }
      await open(started.id);
      await each(from.files, 3, () => isStopped.current, async (file) => {
        const checked = await checkFile(started, file);
        setCurrent((now) => now && withFile(now, checked));
        setWork((now) => now && { ...now, done: now.done + 1 });
      });
    } catch (err) {
      setError(messageOf(err, 'The drive could not be checked to the end'));
    }
    setWork(null);
    await open(started.id).catch(() => undefined);
    await load();
    title.current?.focus();
  };

  const copy = async () => {
    if (!current) return;
    let to: FileSystemDirectoryHandle | null;
    try {
      to = await pickFolder('gantry-to', 'readwrite');
    } catch (err) {
      toast.error(messageOf(err, 'The drive could not be opened'));
      return;
    }
    if (!to) return;
    const from = source.current?.folder;
    if (from && ((await from.isSameEntry(to)) || (await from.resolve(to)) || (await to.resolve(from)))) {
      toast.error('That is the drive that the files came from. Choose the other one.');
      return;
    }
    const drive = to;
    const waiting = current.files.filter((file) => file.state === 'released');
    const known = await listedOn(drive, current.id);
    const wanted = waiting.filter((file) => !file.copied_at || !known.has(file.transfer_id ?? ''));
    const failed: Copied['failed'] = [];
    const listed = waiting
      .filter((file) => file.copied_sha256 && known.has(file.transfer_id ?? ''))
      .map((file) => ({ path: file.path, sha256: file.copied_sha256 ?? '' }));
    isStopped.current = false;
    setCopied(null);
    setWork({ what: 'copying', done: 0, all: wanted.length });
    let written = 0;
    let folder: string | null = null;
    const others = await othersOn(drive).catch(() => 0);
    await each(wanted, 2, () => isStopped.current, async (file) => {
      try {
        listed.push({ path: file.path, sha256: await copyFile(drive, file) });
        written += 1;
      } catch (err) {
        failed.push({ path: file.path, why: messageOf(err, 'It could not be written') });
      }
      setWork((now) => now && { ...now, done: now.done + 1 });
    });
    if (listed.length > 0) {
      try {
        folder = await writeList(drive, current.id, listed);
      } catch (err) {
        failed.push({ path: 'The signed list', why: messageOf(err, 'It could not be written') });
      }
    }
    setWork(null);
    setCopied({ drive: drive.name, folder, files: written, others: known.size > 0 ? 0 : others, failed });
    await open(current.id).catch(() => undefined);
    await load();
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">Drives</h1>
        <p className="text-xs text-[var(--color-muted)] mt-1">
          Check every file on a USB drive, memory card, or disc, and copy what was released to another drive.
        </p>
      </div>

      {error && (
        <div role="alert" className="g-surface p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]">
          <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
          <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
            Try again
          </button>
        </div>
      )}

      {!id && <CheckForm onStart={(started, from) => void check(started, from)} />}
      {id && !current && !error && (
        <div role="status" className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-hidden />
          <span className="sr-only">Loading</span>
        </div>
      )}
      {id && current && (
        <Import
          drive={current}
          title={title}
          work={work}
          copied={copied}
          onStop={() => {
            isStopped.current = true;
          }}
          onCopy={() => void copy()}
          onLeave={() => setSearch({})}
        />
      )}

      {!work && imports && imports.length > 0 && (
        <Earlier imports={imports} current={id} onOpen={(which) => setSearch({ id: which })} />
      )}
    </div>
  );
}

/** The import with a file that is known better now. */
function withFile(drive: DriveImportAndFiles, file: DriveFile): DriveImportAndFiles {
  const before = drive.files.find((known) => known.path === file.path);
  const counts = { ...drive.counts };
  if (before) counts[before.state] -= 1;
  counts[file.state] += 1;
  return { ...drive, counts, files: drive.files.map((known) => (known.path === file.path ? file : known)) };
}

function CheckForm({ onStart }: { onStart: (started: DriveImport, from: Source) => void }) {
  const { user } = useAuth();
  const definition = user?.classification_definition;
  const choices = useMemo(() => classificationChoices(definition), [definition]);
  const [policies, setPolicies] = useState<TransferPolicy[]>([]);
  const [draft, setDraft] = useState({
    label: '',
    reason: '',
    policy: '',
    source_domain: '',
    target_domain: '',
    classification: '',
    target_classification: '',
  });
  const [source, setSource] = useState<Source | null>(null);
  const [reading, setReading] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const choosePolicy = (policy: TransferPolicy) =>
    setDraft((now) => ({
      ...now,
      policy: policy.name,
      source_domain: policy.source_domain,
      target_domain: policy.target_domain,
    }));
  useEffect(() => {
    apiRequest<unknown>('/api/v4/transfer/policy')
      .then((raw) => {
        const list = Array.isArray(raw) ? raw : asRecord(raw).items;
        const all = Array.isArray(list) ? list.map(readTransferPolicy) : [];
        setPolicies(all);
        if (all[0]) choosePolicy(all[0]);
      })
      .catch((err) => setError(messageOf(err, 'The policies could not be loaded')));
  }, []);

  if (!canUseDrives()) {
    return (
      <section className="g-surface p-5 text-xs text-[var(--color-ink-2)] space-y-1.5">
        <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">This browser cannot read drives</h2>
        <p>
          Open this page in Chrome or Edge, with an address that starts with https. Firefox and Safari do not let a
          page read a folder and write to another.
        </p>
      </section>
    );
  }

  const chooseDrive = async () => {
    setError(null);
    try {
      const folder = await pickFolder('gantry-from', 'read');
      if (!folder) return;
      setSource(null);
      setReading(0);
      const found = await filesIn(folder, setReading);
      setSource({ folder, ...found });
    } catch (err) {
      setError(messageOf(err, 'The drive could not be read'));
    } finally {
      setReading(null);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!source) {
      setError('Choose the drive first.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const body = {
        ...draft,
        classification: draft.classification || choices.unrestricted,
        target_classification: draft.target_classification || choices.unrestricted,
      };
      onStart(await apiRequest<DriveImport>('/api/v4/drive', { method: 'POST', body }), source);
    } catch (err) {
      setError(messageOf(err, 'The import could not be started'));
      setBusy(false);
    }
  };

  const text = (field: keyof typeof draft) => ({
    value: draft[field],
    onChange: (e: { target: { value: string } }) => setDraft({ ...draft, [field]: e.target.value }),
    className: 'g-input',
  });
  const marking = (field: 'classification' | 'target_classification') => (
    <select {...text(field)} value={draft[field] || choices.unrestricted}>
      {choices.options.map((option) => (
        <option key={option}>{option}</option>
      ))}
    </select>
  );
  const size = source?.files.reduce((sum, file) => sum + file.size, 0) ?? 0;

  return (
    <section className="g-surface" aria-labelledby="check-drive">
      <div className="g-panel-header">
        <div>
          <h2 id="check-drive" className="text-[13px] font-semibold text-[var(--color-ink)]">
            Check a drive
          </h2>
          <p className="text-[11px] text-[var(--color-muted)]">Nothing is written to it.</p>
        </div>
      </div>
      <form onSubmit={(e) => void submit(e)} className="p-4 space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="What is written on it, or where it is from">
            <input type="text" required maxLength={500} {...text('label')} />
          </Field>
          <Field label="Why the files are needed">
            <input type="text" required maxLength={500} {...text('reason')} />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <Field label="Transfer policy">
            <select
              {...text('policy')}
              onChange={(e) => {
                const policy = policies.find((p) => p.name === e.target.value);
                if (policy) choosePolicy(policy);
              }}
            >
              {policies.map((policy) => (
                <option key={policy.name}>{policy.name}</option>
              ))}
            </select>
          </Field>
          <Field label="From">
            <input type="text" {...text('source_domain')} />
          </Field>
          <Field label="To">
            <input type="text" {...text('target_domain')} />
          </Field>
          <Field label="Marking of the files">{marking('classification')}</Field>
          <Field label="Marking where they go">{marking('target_classification')}</Field>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => void chooseDrive()}
            disabled={reading !== null}
            className={source ? 'g-btn-secondary' : 'g-btn-primary'}
          >
            <Usb className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden />
            {source ? 'Choose another drive' : 'Choose the drive'}
          </button>
          <p role="status" className="min-w-0 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
            {reading !== null && `Reading the drive, ${files(reading)} so far…`}
            {source &&
              `${source.folder.name}: ${files(source.files.length)}, ${bytesToSize(size)}${
                source.leftOut.length > 0 ? `. ${count(source.leftOut.length)} left out, and noted with the reason` : ''
              }`}
          </p>
        </div>
        {source && (
          <button type="submit" disabled={busy || source.files.length === 0} className="g-btn-primary">
            {source.files.length === 0 ? 'There is nothing to check' : `Check ${files(source.files.length)}`}
          </button>
        )}
        <FormError>{error}</FormError>
      </form>
    </section>
  );
}

function Import({
  drive,
  title,
  work,
  copied,
  onStop,
  onCopy,
  onLeave,
}: {
  drive: DriveImportAndFiles;
  title: React.RefObject<HTMLHeadingElement | null>;
  work: Work | null;
  copied: Copied | null;
  onStop: () => void;
  onCopy: () => void;
  onLeave: () => void;
}) {
  const { user } = useAuth();
  const isOwn = drive.username.toLowerCase() === (user?.username ?? '').toLowerCase();
  const isReviewer = Boolean(user?.is_admin) || TRANSFER_ROLES.some(({ role }) => hasRole(user?.roles, role));
  const { counts } = drive;
  const toCopy = drive.files.filter((file) => file.state === 'released' && !file.copied_at).length;
  const unchecked = drive.files.filter((file) => file.why === NOT_YET).length;

  return (
    <section className="g-surface overflow-hidden" aria-labelledby="import-title">
      <div className="g-panel-header flex-wrap">
        <div className="min-w-0">
          <h2
            id="import-title"
            ref={title}
            tabIndex={-1}
            className="text-[13px] font-semibold text-[var(--color-ink)] outline-none [overflow-wrap:anywhere]"
          >
            {drive.label}
          </h2>
          <p className="text-[11px] text-[var(--color-muted)] [overflow-wrap:anywhere]" title={formatTimestamp(drive.started_at)}>
            {drive.source_domain} → {drive.target_domain} · {drive.classification} → {drive.target_classification} ·{' '}
            {drive.username}, {formatRelativeTime(drive.started_at)} · {drive.id}
          </p>
          <p className="text-[11px] text-[var(--color-muted)] [overflow-wrap:anywhere]">{drive.reason}</p>
        </div>
        {!work && (
          <button type="button" onClick={onLeave} className="g-btn-secondary h-8">
            Check another drive
          </button>
        )}
      </div>

      <div className="p-4 space-y-4 text-xs">
        {work ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p role="status" className="text-[var(--color-ink)] tabular-nums">
                {work.what === 'checking' ? 'Checked' : 'Copied and compared'} {count(work.done)} of {files(work.all)}.{' '}
                <span className="text-[var(--color-muted)]">Keep this page open, and the drive in.</span>
              </p>
              <button type="button" onClick={onStop} className="g-btn-secondary h-8">
                Stop
              </button>
            </div>
            <div className="h-1.5 rounded-full bg-[var(--color-paper-3)] overflow-hidden" aria-hidden>
              <div
                className="h-full bg-[var(--color-ink)] transition-[width]"
                style={{ width: `${work.all === 0 ? 100 : (100 * work.done) / work.all}%` }}
              />
            </div>
          </div>
        ) : (
          <>
            {copied && <Outcome copied={copied} />}
            {isOwn && toCopy > 0 && (
              <div className="flex flex-wrap items-center gap-3">
                <button type="button" onClick={onCopy} className="g-btn-primary">
                  <Usb className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden />
                  Copy {files(toCopy)} to another drive
                </button>
                <p className="text-[var(--color-muted)]">Put in the other drive, and choose it next.</p>
              </div>
            )}
            {counts.held > 0 && (
              <p className="text-[var(--color-ink-2)]">
                {files(counts.held)} {counts.held === 1 ? 'waits' : 'wait'} for a reviewer. Come back to this import to
                copy {counts.held === 1 ? 'it' : 'them'} after the release.{' '}
                {isReviewer && (
                  <Link to="/transfers" className="font-medium text-[var(--color-accent)] hover:underline">
                    Open the quarantine
                  </Link>
                )}
              </p>
            )}
            {unchecked > 0 && (
              <p className="text-[var(--verdict-suspicious)]">
                {files(unchecked)} {unchecked === 1 ? 'was' : 'were'} not checked, because somebody stopped or left this
                page. Check the drive again for {unchecked === 1 ? 'it' : 'them'}.
              </p>
            )}
          </>
        )}
      </div>
      <Files drive={drive} />
    </section>
  );
}

function Outcome({ copied }: { copied: Copied }) {
  const isFine = copied.failed.length === 0 && copied.folder;
  const Icon = isFine ? CheckCircle2 : AlertTriangle;
  return (
    <div
      role="alert"
      className={`flex gap-2.5 p-3 rounded-[var(--radius-sm)] border ${
        isFine
          ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
          : 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
      }`}
    >
      <Icon className="w-4 h-4 shrink-0" strokeWidth={1.75} aria-hidden />
      <div className="min-w-0 space-y-1.5 [overflow-wrap:anywhere]">
        <p className="font-medium">
          {files(copied.files)} copied to {copied.drive}, and compared after writing.
          {isFine && ' You can take out both drives.'}
        </p>
        {copied.failed.length > 0 && (
          <ul className="space-y-1">
            {copied.failed.slice(0, 20).map((file) => (
              <li key={file.path}>
                {file.path}: {file.why}
              </li>
            ))}
            {copied.failed.length > 20 && <li>… and {files(copied.failed.length - 20)} more</li>}
          </ul>
        )}
        {copied.folder && (
          <p className="text-[var(--color-ink-2)]">
            The signed list is in <span className="font-mono">{copied.folder}</span>. Another computer can{' '}
            <Link to="/docs/drives" className="font-medium text-[var(--color-accent)] hover:underline">
              check the drive with it
            </Link>
            .
          </p>
        )}
        {copied.others > 0 && (
          <p className="text-[var(--color-ink-2)]">
            Other files were on the drive before. A check will report them, because they are on no list.
          </p>
        )}
      </div>
    </div>
  );
}

function Files({ drive }: { drive: DriveImportAndFiles }) {
  const [state, setState] = useState<DriveFileState | null>(null);
  const [most, setMost] = useState(PAGE_SIZE);
  const shown = drive.files.filter((file) => !state || file.state === state);
  const chip = (value: DriveFileState | null, label: string, n: number): ReactNode => (
    <button
      key={label}
      type="button"
      aria-pressed={state === value}
      onClick={() => {
        setState(value);
        setMost(PAGE_SIZE);
      }}
      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--radius-sm)] text-xs cursor-pointer ${
        state === value
          ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)] font-medium'
          : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
      }`}
    >
      {label} <span className="tabular-nums">{count(n)}</span>
    </button>
  );
  return (
    <div className="border-t border-[var(--color-rule)]">
      <div className="px-2 py-2 flex flex-wrap gap-1">
        {chip(null, 'All files', drive.files.length)}
        {ORDER.filter((s) => drive.counts[s] > 0).map((s) => chip(s, STATES[s].label, drive.counts[s]))}
      </div>
      <ul className="divide-y divide-[var(--color-rule)] border-t border-[var(--color-rule)]">
        {shown.slice(0, most).map((file) => (
          <li key={file.path} className="px-4 py-2 flex flex-wrap sm:flex-nowrap items-baseline gap-x-4 gap-y-0.5 text-xs">
            <span className="min-w-0 basis-full sm:basis-auto sm:flex-1 [overflow-wrap:anywhere]">
              <span className="text-[var(--color-ink)]">{file.path}</span>
              {file.copy_to && file.copy_to !== file.path && (
                <span className="text-[var(--color-muted)]"> → {file.copy_to}</span>
              )}
            </span>
            <span className="text-[11px] text-[var(--color-muted)] tabular-nums whitespace-nowrap">
              {bytesToSize(file.size)}
            </span>
            <span className={`sm:w-56 sm:text-right ${STATES[file.state].className}`}>
              {file.transfer_id ? (
                <Link to={`/transfers?id=${encodeURIComponent(file.transfer_id)}`} className="hover:underline">
                  {STATES[file.state].label}
                </Link>
              ) : (
                file.why || STATES[file.state].label
              )}
              {file.copied_at && <span className="text-[var(--color-muted)]">, copied</span>}
            </span>
          </li>
        ))}
      </ul>
      {shown.length > most && (
        <div className="px-4 py-3 border-t border-[var(--color-rule)]">
          <button type="button" onClick={() => setMost(most + 5 * PAGE_SIZE)} className="g-btn-secondary h-8">
            Show more
          </button>
          <span className="ml-3 text-[11px] text-[var(--color-muted)]">
            {count(most)} of {files(shown.length)}
          </span>
        </div>
      )}
    </div>
  );
}

function Earlier({
  imports,
  current,
  onOpen,
}: {
  imports: DriveImport[];
  current: string | null;
  onOpen: (id: string) => void;
}) {
  const { user } = useAuth();
  const inShort = ({ counts }: DriveImport) =>
    [
      files(counts.files),
      counts.held > 0 && `${count(counts.held)} waiting`,
      counts.copied > 0 ? `${count(counts.copied)} copied` : counts.released > 0 && 'none copied',
    ]
      .filter(Boolean)
      .join(', ');
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="earlier">
      <div className="g-panel-header">
        <h2 id="earlier" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Drives that were checked
        </h2>
      </div>
      <ul className="divide-y divide-[var(--color-rule)]">
        {imports.map((drive) => (
          <li key={drive.id}>
            <button
              type="button"
              onClick={() => onOpen(drive.id)}
              aria-current={drive.id === current ? 'true' : undefined}
              className="w-full px-4 py-2.5 flex items-center gap-3 text-left cursor-pointer g-row-hover aria-[current]:bg-[var(--color-paper-inset)]"
            >
              <span className="min-w-0 flex-1">
                <span className="block text-xs font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
                  {drive.label}
                </span>
                <span className="block text-[11px] text-[var(--color-muted)]">
                  {formatRelativeTime(drive.started_at)}
                  {drive.username !== user?.username && `, by ${drive.username}`}
                </span>
              </span>
              <span className="text-xs text-right text-[var(--color-muted)] tabular-nums">{inShort(drive)}</span>
              <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]" strokeWidth={1.75} aria-hidden />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
