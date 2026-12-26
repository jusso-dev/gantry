import { ApiError, SIGN_IN_NEEDED_EVENT, apiRequest } from '../api/client';
import type { DriveFile, DriveImport, SignedDriveList } from '../api/types';

/** The part of the File System Access API that the types of TypeScript do not have. */
type PickFolder = (options: { id: string; mode: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandle>;
type Entries = AsyncIterable<[string, FileSystemDirectoryHandle | FileSystemFileHandle]>;

const picker = () => (window as unknown as { showDirectoryPicker?: PickFolder }).showDirectoryPicker;

/** Chrome and Edge can, on a page with HTTPS. */
export const canUseDrives = () => typeof picker() === 'function' && Boolean(window.crypto?.subtle);

/** Ask for a folder. Null if the person changed their mind. */
export async function pickFolder(id: string, mode: 'read' | 'readwrite'): Promise<FileSystemDirectoryHandle | null> {
  try {
    return (await picker()?.call(window, { id, mode })) ?? null;
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') return null;
    throw err;
  }
}

export interface FoundFile {
  /** With `/` between folders. */
  path: string;
  handle: FileSystemFileHandle;
  size: number;
}

/** A file that is not sent. */
export interface PassedFile {
  path: string;
  size: number;
  why: string;
  /** Whether nobody needs it. Otherwise it should have been checked. */
  is_left_out: boolean;
}

/** Somebody took the drive out. */
export class DriveIsGone extends Error {
  constructor() {
    super('The drive cannot be read any more. Put it back in, and go on with it.');
  }
}

/** The session ended, as it does after some time without anybody at the computer. */
export class SignedOut extends Error {
  constructor() {
    super('You were signed out. Sign in again, and go on with the drive.');
  }
}

/** What Windows and macOS put on every drive. */
const SYSTEM_FOLDERS = [
  'System Volume Information',
  '$RECYCLE.BIN',
  '.Spotlight-V100',
  '.fseventsd',
  '.Trashes',
  '.TemporaryItems',
  '.DocumentRevisions-V100',
];
const isOfSystem = (name: string) => /^(\.DS_Store|\._.*|Thumbs\.db|desktop\.ini)$/i.test(name);

/** All files in a folder, and those that are not sent, with the reason. */
export async function filesIn(
  root: FileSystemDirectoryHandle,
  onFound: (files: number) => void
): Promise<{ files: FoundFile[]; passed: PassedFile[] }> {
  const files: FoundFile[] = [];
  const passed: PassedFile[] = [];
  const pass = (path: string, size: number, why: string, is_left_out: boolean) =>
    passed.push({ path, size, why, is_left_out });
  const waiting: Array<{ folder: FileSystemDirectoryHandle; path: string }> = [{ folder: root, path: '' }];
  for (let next = waiting.shift(); next; next = waiting.shift()) {
    const { folder, path } = next;
    try {
      for await (const [name, handle] of folder as unknown as Entries) {
        const place = path + name;
        if (handle.kind === 'directory') {
          if (path === '' && SYSTEM_FOLDERS.includes(name)) {
            pass(`${place}/`, 0, 'Left out because of its name', true);
          } else {
            waiting.push({ folder: handle, path: `${place}/` });
          }
          continue;
        }
        try {
          const { size } = await handle.getFile();
          if (isOfSystem(name)) pass(place, size, 'Left out because of its name', true);
          else if (size === 0) pass(place, size, 'It is empty', true);
          else files.push({ path: place, handle, size });
        } catch {
          pass(place, 0, 'It cannot be read', false);
        }
        onFound(files.length);
      }
    } catch {
      if (path === '') throw new DriveIsGone();
      pass(path, 0, 'This folder cannot be read', false);
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, passed };
}

/** Run `work` on all items, a few at a time, until `isStopped`. */
export async function each<T>(
  items: T[],
  atOnce: number,
  isStopped: () => boolean,
  work: (item: T) => Promise<void>
): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < items.length && !isStopped()) await work(items[next++]);
  };
  await Promise.all(Array.from({ length: Math.min(atOnce, items.length) }, worker));
}

/** Whether the drive is still there. */
async function canRead(root: FileSystemDirectoryHandle): Promise<boolean> {
  try {
    for await (const entry of root as unknown as Entries) return Boolean(entry);
    return true;
  } catch {
    return false;
  }
}

/** Ask again if the server is busy, or cannot be reached for a moment. */
async function patiently<T>(request: () => Promise<T>): Promise<T> {
  for (let attempt = 1; ; ) {
    try {
      return await request();
    } catch (err) {
      if (!(err instanceof ApiError)) throw err;
      if (err.statusCode === 401) throw new SignedOut();
      const isBusy = err.statusCode === 429;
      if (!isBusy && ![0, 502, 503, 504].includes(err.statusCode)) throw err;
      if (!isBusy && attempt === 5) throw err;
      const seconds = Math.min(err.retryAfterSecs ?? 2 ** attempt, 60);
      if (!isBusy) attempt += 1;
      await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
    }
  }
}

const address = (id: string, rest = '') => `/api/v4/drive/${encodeURIComponent(id)}${rest}`;

export const noteFiles = (
  id: string,
  files: Array<{ path: string; size: number; transfer_id?: string; why?: string; is_left_out?: boolean }>
) => patiently(() => apiRequest<DriveFile[]>(address(id, '/files'), { method: 'POST', body: { files } }));

/** Send a file as a transfer, and note what became of it. */
export async function checkFile(
  drive: DriveImport,
  root: FileSystemDirectoryHandle,
  file: FoundFile
): Promise<DriveFile> {
  const note = async (rest: { transfer_id?: string; why?: string }) =>
    (await noteFiles(drive.id, [{ path: file.path, size: file.size, ...rest }]))[0];
  try {
    const content = await file.handle.getFile();
    const sent = await patiently(async () => {
      const form = new FormData();
      form.append('bin', content, content.name);
      form.append('policy', drive.policy_name);
      form.append('profile', drive.profile_name);
      form.append('source_domain', drive.source_domain);
      form.append('target_domain', drive.target_domain);
      form.append('classification', drive.classification);
      form.append('target_classification', drive.target_classification);
      try {
        return await apiRequest<{ transfer: { id: string } }>('/api/v4/transfer/submit', { method: 'POST', body: form });
      } catch (err) {
        // A drive that is gone looks like a network that is.
        if (err instanceof ApiError && err.statusCode === 0 && !(await canRead(root))) throw new DriveIsGone();
        throw err;
      }
    });
    return await note({ transfer_id: sent.transfer.id });
  } catch (err) {
    if (err instanceof SignedOut || err instanceof DriveIsGone) throw err;
    if (!(await canRead(root))) throw new DriveIsGone();
    if (err instanceof DOMException) return note({ why: 'It cannot be read' });
    const isTooLarge = err instanceof ApiError && err.statusCode === 413;
    const why = err instanceof Error ? err.message : 'It could not be sent';
    return note({ why: isTooLarge ? 'It is larger than Gantry accepts' : why.slice(0, 400) });
  }
}

const hex = (bytes: ArrayBuffer) =>
  [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
const sha256 = async (bytes: ArrayBuffer) => hex(await crypto.subtle.digest('SHA-256', bytes));

/** The file at `path`, or null if there is none. */
async function fileAt(root: FileSystemDirectoryHandle, path: string): Promise<File | null> {
  const parts = path.split('/');
  const name = parts.pop() ?? '';
  try {
    let folder = root;
    for (const part of parts) folder = await folder.getDirectoryHandle(part);
    return await (await folder.getFileHandle(name)).getFile();
  } catch (err) {
    if (err instanceof DOMException && err.name === 'NotFoundError') return null;
    throw err;
  }
}

async function write(root: FileSystemDirectoryHandle, path: string, content: BufferSource | string): Promise<File> {
  const parts = path.split('/');
  const name = parts.pop() ?? '';
  let folder = root;
  for (const part of parts) folder = await folder.getDirectoryHandle(part, { create: true });
  const handle = await folder.getFileHandle(name, { create: true });
  try {
    const stream = await handle.createWritable();
    await stream.write(content);
    await stream.close();
    return await handle.getFile();
  } catch (err) {
    // Half a file would look like a whole one.
    await folder.removeEntry(name).catch(() => undefined);
    throw err;
  }
}

async function remove(root: FileSystemDirectoryHandle, path: string): Promise<void> {
  const parts = path.split('/');
  const name = parts.pop() ?? '';
  let folder = root;
  for (const part of parts) folder = await folder.getDirectoryHandle(part);
  await folder.removeEntry(name);
}

/** Write the released copy of a file to the other drive, and read it back. Returns its hash. */
export async function copyFile(root: FileSystemDirectoryHandle, file: DriveFile): Promise<string> {
  if (!file.transfer_id || !file.copy_to) throw new Error('It was not released');
  const url = `/api/v4/transfer/quarantine/${encodeURIComponent(file.transfer_id)}/download`;
  const content = await patiently(async () => {
    let reply: Response;
    try {
      reply = await fetch(url, { credentials: 'same-origin' });
    } catch {
      throw new ApiError(0, 'The server cannot be reached');
    }
    if (reply.ok) return reply.arrayBuffer();
    if (reply.status === 401) window.dispatchEvent(new Event(SIGN_IN_NEEDED_EVENT));
    const why = (await reply.json().catch(() => null)) as { api_error_message?: string } | null;
    const error = new ApiError(reply.status, why?.api_error_message ?? `The server answered ${reply.status}`);
    error.retryAfterSecs = Number(reply.headers.get('retry-after')) || undefined;
    throw error;
  });
  const wanted = await sha256(content);
  const known = await fileAt(root, file.copy_to);
  if (known) {
    if ((await sha256(await known.arrayBuffer())) === wanted) return wanted;
    throw new Error('Another file with this name is on the drive already, and was left as it is');
  }
  const copy = await write(root, file.copy_to, content);
  if ((await sha256(await copy.arrayBuffer())) !== wanted) {
    await remove(root, file.copy_to).catch(() => undefined);
    throw new Error('What the drive gives back is not what was written to it. Use another drive');
  }
  return wanted;
}

/** Get the signed list of these copies, and put it on the drive. Returns its folder. */
export async function writeList(
  root: FileSystemDirectoryHandle,
  id: string,
  files: Array<{ path: string; sha256: string }>
): Promise<string> {
  const list = await patiently(() =>
    apiRequest<SignedDriveList>(address(id, '/list'), { method: 'POST', body: { files } })
  );
  const signature = Uint8Array.from(atob(list.signature_b64), (c) => c.charCodeAt(0));
  await write(root, `${list.folder}/import.json`, list.about);
  await write(root, `${list.folder}/SHA256SUMS`, list.sums);
  await write(root, `${list.folder}/SHA256SUMS.sig`, signature);
  return list.folder;
}

/**
 * How many files and folders at the top of a drive are on no list that Gantry put there. Whoever gets
 * the drive could take them for checked ones.
 */
export async function unlistedOn(root: FileSystemDirectoryHandle): Promise<number> {
  const listed = new Set<string>(['_gantry']);
  try {
    const lists = await root.getDirectoryHandle('_gantry');
    for await (const [, folder] of lists as unknown as Entries) {
      if (folder.kind !== 'directory') continue;
      const about = await fileAt(folder, 'import.json');
      const { files } = JSON.parse((await about?.text()) ?? '{"files":[]}') as { files: Array<{ path: string }> };
      for (const file of files) listed.add(file.path.split('/')[0]);
    }
  } catch {
    // There is no list yet, or none that can be read.
  }
  let unlisted = 0;
  for await (const [name] of root as unknown as Entries) {
    if (!listed.has(name) && !SYSTEM_FOLDERS.includes(name) && !isOfSystem(name)) unlisted += 1;
  }
  return unlisted;
}
