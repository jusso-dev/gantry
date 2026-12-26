import { ApiError, apiRequest } from '../api/client';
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

export interface LeftOutFile {
  path: string;
  size: number;
  why: string;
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
): Promise<{ files: FoundFile[]; leftOut: LeftOutFile[] }> {
  const files: FoundFile[] = [];
  const leftOut: LeftOutFile[] = [];
  const waiting: Array<{ folder: FileSystemDirectoryHandle; path: string }> = [{ folder: root, path: '' }];
  for (let next = waiting.shift(); next; next = waiting.shift()) {
    const { folder, path } = next;
    try {
      for await (const [name, handle] of folder as unknown as Entries) {
        const place = path + name;
        if (handle.kind === 'directory') {
          if (path === '' && SYSTEM_FOLDERS.includes(name)) {
            leftOut.push({ path: `${place}/`, size: 0, why: 'The computer put this folder there' });
          } else {
            waiting.push({ folder: handle, path: `${place}/` });
          }
          continue;
        }
        try {
          const { size } = await handle.getFile();
          if (isOfSystem(name)) leftOut.push({ path: place, size, why: 'The computer put this file there' });
          else if (size === 0) leftOut.push({ path: place, size, why: 'It is empty' });
          else files.push({ path: place, handle, size });
        } catch {
          leftOut.push({ path: place, size: 0, why: 'The browser could not read it' });
        }
        onFound(files.length);
      }
    } catch {
      leftOut.push({ path: path || '/', size: 0, why: 'The browser could not read this folder' });
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, leftOut };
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

/** Ask again if the server is busy or cannot be reached for a moment. */
async function patiently<T>(request: () => Promise<T>): Promise<T> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await request();
    } catch (err) {
      const isBusy = err instanceof ApiError && [0, 429, 502, 503, 504].includes(err.statusCode);
      if (!isBusy || attempt === 6) throw err;
      const seconds = Math.min(err.retryAfterSecs ?? 2 ** attempt, 60);
      await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
    }
  }
}

const address = (id: string, rest = '') => `/api/v4/drive/${encodeURIComponent(id)}${rest}`;

export const noteFiles = (
  id: string,
  files: Array<{ path: string; size: number; transfer_id?: string; why?: string }>
) => patiently(() => apiRequest<DriveFile[]>(address(id, '/files'), { method: 'POST', body: { files } }));

/** Send a file as a transfer, and note what became of it. */
export async function checkFile(drive: DriveImport, file: FoundFile): Promise<DriveFile> {
  const note = async (rest: { transfer_id?: string; why?: string }) =>
    (await noteFiles(drive.id, [{ path: file.path, size: file.size, ...rest }]))[0];
  try {
    const content = await file.handle.getFile();
    const sent = await patiently(() => {
      const form = new FormData();
      form.append('bin', content, content.name);
      form.append('policy', drive.policy_name);
      form.append('profile', drive.profile_name);
      form.append('source_domain', drive.source_domain);
      form.append('target_domain', drive.target_domain);
      form.append('classification', drive.classification);
      form.append('target_classification', drive.target_classification);
      return apiRequest<{ transfer: { id: string } }>('/api/v4/transfer/submit', { method: 'POST', body: form });
    });
    return await note({ transfer_id: sent.transfer.id });
  } catch (err) {
    const isTooLarge = err instanceof ApiError && err.statusCode === 413;
    const why = isTooLarge ? 'It is larger than Gantry accepts' : err instanceof Error ? err.message : 'It could not be sent';
    return note({ why: why.slice(0, 400) });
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
  const stream = await handle.createWritable();
  await stream.write(content);
  await stream.close();
  return handle.getFile();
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

/** The transfers whose files an earlier visit with this import put on the drive. */
export async function listedOn(root: FileSystemDirectoryHandle, id: string): Promise<Set<string>> {
  try {
    const about = await fileAt(root, `_gantry/${id}/import.json`);
    const { files } = JSON.parse((await about?.text()) ?? '{"files":[]}') as { files: Array<{ transfer: string }> };
    return new Set(files.map((file) => file.transfer));
  } catch {
    return new Set();
  }
}

/** What is on a drive already that this import did not put there. */
export async function othersOn(root: FileSystemDirectoryHandle): Promise<number> {
  let others = 0;
  for await (const [name] of root as unknown as Entries) {
    if (name !== '_gantry' && !SYSTEM_FOLDERS.includes(name) && !isOfSystem(name)) others += 1;
  }
  return others;
}
