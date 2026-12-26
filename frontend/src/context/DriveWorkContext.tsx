import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { apiRequest } from '../api/client';
import type { DriveFile, DriveImport, DriveImportAndFiles } from '../api/types';
import { useConfirm } from '../hooks/useConfirm';
import {
  DriveIsGone,
  SignedOut,
  checkFile,
  copyFile,
  each,
  filesIn,
  noteFiles,
  pickFolder,
  unlistedOn,
  writeList,
} from '../lib/drives';
import type { FoundFile, PassedFile } from '../lib/drives';

const NOTED_AT_ONCE = 500;
export const NOT_YET = 'Nobody got to it yet';

/** A drive that somebody chose, and what is on it. */
export interface Source {
  folder: FileSystemDirectoryHandle;
  files: FoundFile[];
  passed: PassedFile[];
}

/** What is going on, with how far it is. */
export interface DriveWork {
  id: string;
  label: string;
  what: 'checking' | 'copying';
  done: number;
  all: number;
  isStopping: boolean;
}

/** How copying to another drive went. */
export interface Copied {
  id: string;
  drive: string;
  folder: string | null;
  files: number;
  wanted: number;
  unlisted: number;
  isStopped: boolean;
  failed: Array<{ path: string; why: string }>;
}

interface DriveWorkState {
  work: DriveWork | null;
  current: DriveImportAndFiles | null;
  copied: Copied | null;
  /** What went wrong with an import. */
  problem: { id: string; text: string } | null;
  open: (id: string) => Promise<void>;
  check: (started: DriveImport, from: Source) => Promise<void>;
  goOn: (drive: DriveImportAndFiles) => Promise<void>;
  copy: (drive: DriveImportAndFiles, files: DriveFile[]) => Promise<void>;
  stop: () => void;
}

const DriveWorkContext = createContext<DriveWorkState | null>(null);

const messageOf = (err: unknown, otherwise: string) => (err instanceof Error ? err.message : otherwise);

/** Run `work` unless another tab is at the same import. */
async function alone(id: string, work: () => Promise<void>): Promise<boolean> {
  return navigator.locks.request(`gantry-drive-${id}`, { ifAvailable: true }, async (lock) => {
    if (lock) await work();
    return lock !== null;
  });
}

/** Checks and copies drives, also while the person looks at other pages. */
export function DriveWorkProvider({ children }: { children: ReactNode }) {
  const [work, setWork] = useState<DriveWork | null>(null);
  const [current, setCurrent] = useState<DriveImportAndFiles | null>(null);
  const [copied, setCopied] = useState<Copied | null>(null);
  const [problem, setProblem] = useState<DriveWorkState['problem']>(null);
  const { confirm, confirmDialog } = useConfirm();
  const source = useRef<{ id: string; folder: FileSystemDirectoryHandle } | null>(null);
  const isStopped = useRef(false);
  /** Counts what was asked for, because an older answer can come after a newer one. */
  const asked = useRef(0);

  useEffect(() => {
    if (!work) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [work]);

  const open = useCallback(async (id: string) => {
    asked.current += 1;
    const number = asked.current;
    try {
      const found = await apiRequest<DriveImportAndFiles>(`/api/v4/drive/${encodeURIComponent(id)}`);
      if (number !== asked.current) return;
      setCurrent(found);
      setProblem((now) => (now?.id === id ? now : null));
    } catch (err) {
      setProblem({ id, text: messageOf(err, 'The import could not be loaded') });
    }
  }, []);
  const stepOn = () => setWork((now) => now && { ...now, done: now.done + 1 });

  /** Send one file after another. */
  const run = useCallback(
    async (drive: DriveImport, folder: FileSystemDirectoryHandle, files: FoundFile[], before?: () => Promise<void>) => {
      const { id, label } = drive;
      source.current = { id, folder };
      isStopped.current = false;
      setCopied(null);
      setProblem(null);
      setWork({ id, label, what: 'checking', done: 0, all: files.length, isStopping: false });
      let failure: unknown = null;
      const isAlone = await alone(id, async () => {
        try {
          await before?.();
          await open(id);
          await each(files, 3, () => isStopped.current, async (file) => {
            const checked = await checkFile(drive, folder, file).catch((err: unknown) => {
              isStopped.current = true;
              throw err;
            });
            setCurrent((now) => (now?.id === id ? withFile(now, checked) : now));
            stepOn();
          });
        } catch (err) {
          failure = err;
        }
      });
      setWork(null);
      await open(id);
      if (!isAlone) setProblem({ id, text: 'Another tab of this browser is working on this import.' });
      else if (failure) setProblem({ id, text: messageOf(failure, 'The drive could not be checked to the end') });
    },
    [open]
  );

  const check = useCallback(
    (started: DriveImport, from: Source) =>
      run(started, from.folder, from.files, async () => {
        // First the record of all that is on the drive, whatever happens later.
        const seen = [
          ...from.passed,
          ...from.files.map(({ path, size }) => ({ path, size, why: NOT_YET, is_left_out: false })),
        ];
        for (let at = 0; at < seen.length; at += NOTED_AT_ONCE) {
          await noteFiles(started.id, seen.slice(at, at + NOTED_AT_ONCE));
        }
      }),
    [run]
  );

  const goOn = useCallback(
    async (drive: DriveImportAndFiles) => {
      try {
        const folder = await pickFolder('gantry-from', 'read');
        if (!folder) return;
        const { files } = await filesIn(folder, () => undefined);
        const known = new Map(drive.files.map((file) => [file.path, file]));
        const isLeft = (file: FoundFile) => {
          const before = known.get(file.path);
          return !before || before.state === 'not_checked' || (before.size !== file.size && !before.copied_at);
        };
        const left = files.filter(isLeft);
        if (!files.some((file) => known.has(file.path))) {
          const text = 'None of the files of this import are on that drive. Choose the one that it began with.';
          setProblem({ id: drive.id, text });
          return;
        }
        await run(drive, folder, left);
      } catch (err) {
        setProblem({ id: drive.id, text: messageOf(err, 'The drive could not be read') });
      }
    },
    [run]
  );

  const copy = useCallback(
    async (drive: DriveImportAndFiles, files: DriveFile[]) => {
      const { id, label } = drive;
      const refuse = (text: string) => setProblem({ id, text });
      try {
        const to = await pickFolder('gantry-to', 'readwrite');
        if (!to) return;
        const from = source.current?.id === id ? source.current.folder : null;
        if (from && ((await from.isSameEntry(to)) || (await from.resolve(to)) || (await to.resolve(from)))) {
          refuse('That is the drive that the files came from. Choose the other one.');
          return;
        }
        const unlisted = await unlistedOn(to);
        if (unlisted > 0) {
          const isSure = await confirm({
            title: 'This drive is not empty',
            message: (
              <>
                Gantry did not check {unlisted === 1 ? 'one file or folder' : `${unlisted.toLocaleString()} files or folders`}{' '}
                on <strong className="break-all">{to.name}</strong>. Whoever gets the drive could take{' '}
                {unlisted === 1 ? 'it' : 'them'} for checked. Use an empty drive, and never the one that the files came
                from.
              </>
            ),
            confirmLabel: 'Copy to it anyway',
          });
          if (!isSure) return;
        }
        isStopped.current = false;
        setProblem(null);
        setCopied(null);
        setWork({ id, label, what: 'copying', done: 0, all: files.length, isStopping: false });
        const failed: Copied['failed'] = [];
        const written: Array<{ path: string; sha256: string }> = [];
        let folder: string | null = null;
        const isAlone = await alone(id, async () => {
          await each(files, 2, () => isStopped.current, async (file) => {
            try {
              written.push({ path: file.path, sha256: await copyFile(to, file) });
            } catch (err) {
              if (err instanceof SignedOut || err instanceof DriveIsGone) isStopped.current = true;
              failed.push({ path: file.path, why: messageOf(err, 'It could not be written') });
            }
            stepOn();
          });
          if (written.length === 0) return;
          try {
            folder = await writeList(to, id, written);
          } catch (err) {
            failed.push({ path: 'The signed list', why: messageOf(err, 'It could not be written') });
          }
        });
        setWork(null);
        if (!isAlone) {
          refuse('Another tab of this browser is working on this import.');
          return;
        }
        setCopied({
          id,
          drive: to.name,
          folder,
          files: written.length,
          wanted: files.length,
          unlisted,
          isStopped: isStopped.current,
          failed,
        });
        await open(id);
      } catch (err) {
        setWork(null);
        refuse(messageOf(err, 'The drive could not be written to'));
      }
    },
    [confirm, open]
  );

  const stop = useCallback(() => {
    isStopped.current = true;
    setWork((now) => now && { ...now, isStopping: true });
  }, []);

  const value = useMemo(
    () => ({ work, current, copied, problem, open, check, goOn, copy, stop }),
    [work, current, copied, problem, open, check, goOn, copy, stop]
  );
  return (
    <DriveWorkContext.Provider value={value}>
      {children}
      {confirmDialog}
    </DriveWorkContext.Provider>
  );
}

/** The import with a file that is known better now. */
function withFile(drive: DriveImportAndFiles, file: DriveFile): DriveImportAndFiles {
  const at = drive.files.findIndex((known) => known.path === file.path);
  const files = [...drive.files];
  const counts = { ...drive.counts };
  if (at < 0) {
    files.push(file);
    counts.files += 1;
  } else {
    counts[files[at].state] -= 1;
    files[at] = file;
  }
  counts[file.state] += 1;
  return { ...drive, counts, files };
}

export function useDriveWork(): DriveWorkState {
  const state = useContext(DriveWorkContext);
  if (!state) throw new Error('useDriveWork needs a DriveWorkProvider');
  return state;
}
