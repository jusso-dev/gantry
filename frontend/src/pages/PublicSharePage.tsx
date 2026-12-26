import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  FileCheck2,
  Loader2,
  Moon,
  Sun,
  Upload,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { bytesToSize, formatTimestamp, truncateHash } from '../lib/format';
import { setLargestFile, whyTooLarge } from '../lib/largestFile';

interface PublicShareMeta {
  entity_name: string;
  folder_label: string;
  mode: 'write_only' | 'read_only' | 'read_write';
  filename: string | null;
  expires_at: string;
  has_passphrase: boolean;
    remaining_uses: number | null;
  max_file_size: number;
}

interface PublicUploadReceipt {
  share_id: string;
  entity_name: string;
  filename: string;
  sha256: string;
  clean_sha256: string | null;
  size: number;
  quarantine_id: string | null;
  remaining_uses: number | null;
  gatekeeper?: {
    final_action?: string;
    allowed?: boolean;
    blocked_reasons?: string[];
  };
}

/** What the server calls the file. The page does not know the name of one with a passphrase before. */
function nameOfDownload(response: Response): string | undefined {
  const header = response.headers.get('content-disposition') ?? '';
  const encoded = /filename\*=UTF-8''([^;]+)/i.exec(header)?.[1];
  if (encoded) return decodeURIComponent(encoded);
  return /filename="([^"]+)"/i.exec(header)?.[1];
}

export function PublicSharePage() {
  const { token = '' } = useParams<{ token: string }>();
  const { theme, toggleTheme } = useTheme();
  const [meta, setMeta] = useState<PublicShareMeta | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [passphrase, setPassphrase] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<PublicUploadReceipt | null>(null);

  const loadShare = useCallback(async () => {
    if (!token.trim()) {
      setLoadError('Missing external share token.');
      setLoading(false);
      return;
    }
    setLoading(true);
    setLoadError(null);
    try {
      const res = await fetch(`/api/v4/public/share/${encodeURIComponent(token.trim())}`);
      const json = await res.json().catch(() => null);
      if (!res.ok) {
        const msg =
          json && typeof json === 'object' && 'api_error_message' in json
            ? String((json as Record<string, unknown>).api_error_message)
            : `Share unavailable (HTTP ${res.status})`;
        setLoadError(msg);
        setMeta(null);
      } else {
        const payload =
          json && typeof json === 'object' && 'api_response' in json
            ? (json as { api_response: PublicShareMeta }).api_response
            : (json as PublicShareMeta);
        setMeta(payload);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to reach Gantry server');
      setMeta(null);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadShare();
  }, [loadShare]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setActionError('Select a file to upload.');
      return;
    }
    if (meta?.has_passphrase && !passphrase.trim()) {
      setActionError('This dropbox requires a passphrase.');
      return;
    }
        const fd = new FormData();
    fd.append('file', selectedFile, selectedFile.name);
    setLargestFile(meta?.max_file_size);
    const problem = whyTooLarge(fd);
    if (problem) {
      setActionError(problem);
      return;
    }
    setUploading(true);
    setActionError(null);
    setReceipt(null);
    try {
      const headers: Record<string, string> = {};
      if (passphrase.trim()) {
        headers['X-Share-Passphrase'] = passphrase.trim();
      }
      const res = await fetch(`/api/v4/public/share/${encodeURIComponent(token.trim())}/upload`, {
        method: 'POST',
        headers,
        body: fd,
      });
      const json = await res.json().catch(() => null);
      if (!res.ok) {
        const msg =
          json && typeof json === 'object' && 'api_error_message' in json
            ? String((json as Record<string, unknown>).api_error_message)
            : `Upload rejected (HTTP ${res.status})`;
        setActionError(msg);
      } else {
        const payload =
          json && typeof json === 'object' && 'api_response' in json
            ? (json as { api_response: PublicUploadReceipt }).api_response
            : (json as PublicUploadReceipt);
        setReceipt(payload);
        setSelectedFile(null);
        if (meta && payload.remaining_uses !== undefined) {
          setMeta({ ...meta, remaining_uses: payload.remaining_uses });
        }
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleDownload = async () => {
    if (meta?.has_passphrase && !passphrase.trim()) {
      setActionError('This share link requires a passphrase.');
      return;
    }
    setDownloading(true);
    setActionError(null);
    try {
      const headers: Record<string, string> = {};
      if (passphrase.trim()) {
        headers['X-Share-Passphrase'] = passphrase.trim();
      }
      const res = await fetch(`/api/v4/public/share/${encodeURIComponent(token.trim())}/download`, {
        method: 'GET',
        headers,
      });
      if (!res.ok) {
        const json = await res.json().catch(() => null);
        const msg =
          json && typeof json === 'object' && 'api_error_message' in json
            ? String((json as Record<string, unknown>).api_error_message)
            : `Download failed (HTTP ${res.status})`;
        setActionError(msg);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = meta?.filename || nameOfDownload(res) || 'shared-file';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      void loadShare();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Download failed');
    } finally {
      setDownloading(false);
    }
  };

  const canUpload = meta?.mode === 'write_only' || meta?.mode === 'read_write';
  const canDownload = meta?.mode === 'read_only' || meta?.mode === 'read_write';

  return (
    <div className="min-h-screen relative flex flex-col items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] px-4 py-10">
      <button
        type="button"
        onClick={toggleTheme}
        title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        className="fixed top-4 right-4 inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors cursor-pointer"
        aria-label="Toggle theme"
      >
        {theme === 'dark' ? (
          <Sun className="w-4 h-4" strokeWidth={1.6} />
        ) : (
          <Moon className="w-4 h-4" strokeWidth={1.6} />
        )}
      </button>

      <div className="w-full max-w-[480px] space-y-6">
        <div className="flex items-center gap-2.5">
          <img
            src="/logo.png"
            alt="Gantry"
            className="w-7 h-7 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)]"
          />
          <span
            className="text-[15px] font-semibold tracking-[-0.015em] text-[var(--color-ink)]"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Gantry
          </span>
          <span className="text-xs text-[var(--color-muted)]">/ File exchange</span>
        </div>

        <div className="g-surface p-6 space-y-5">
          {loading ? (
            <div className="py-10 flex flex-col items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin text-[var(--color-ink-2)]" />
              <span>Checking share link…</span>
            </div>
          ) : loadError || !meta ? (
            <div className="flex items-start gap-2.5 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-3 text-xs text-[var(--verdict-critical)]">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
              <div>
                <div className="font-medium">Share link unavailable</div>
                <p className="mt-0.5 opacity-90">{loadError || 'This link is invalid, expired, or revoked.'}</p>
              </div>
            </div>
          ) : (
            <>
              <div className="pb-4 border-b border-[var(--color-rule)] space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <h1 className="text-[17px] font-semibold tracking-[-0.015em] text-[var(--color-ink)]">
                    {meta.entity_name}
                  </h1>
                  <span className="text-xs text-[var(--color-muted)] font-mono">
                    {meta.mode.replace('_', ' ')}
                  </span>
                </div>
                {meta.folder_label && (
                  <p className="text-xs text-[var(--color-ink-2)]">
                    Folder: <span className="font-mono">{meta.folder_label}</span>
                  </p>
                )}
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--color-muted)] tabular-nums pt-0.5">
                  <span>Expires {formatTimestamp(meta.expires_at)}</span>
                  <span>
                    Uses remaining:{' '}
                    <span className="text-[var(--color-ink-2)] font-medium">
                      {meta.remaining_uses === null ? 'Unlimited' : meta.remaining_uses}
                    </span>
                  </span>
                </div>
              </div>

              {meta.has_passphrase && (
                <div>
                  <label
                    htmlFor="share-passphrase"
                    className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5"
                  >
                    Passphrase
                  </label>
                  <input
                    id="share-passphrase"
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    className="g-input"
                    placeholder="Enter passphrase provided by sender"
                  />
                </div>
              )}

              {actionError && (
                <div className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2.5 text-xs text-[var(--verdict-critical)]">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
                  <span>{actionError}</span>
                </div>
              )}

              {canDownload && (
                <div className="flex items-center justify-between gap-3 py-3 border-y border-[var(--color-rule)]">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--color-ink)]">
                      Available file
                    </div>
                    <div className="text-xs font-mono text-[var(--color-muted)] truncate mt-0.5">
                      {meta.filename || 'shared-file.bin'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDownload()}
                    disabled={downloading}
                    className="g-btn-primary shrink-0"
                  >
                    {downloading ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Download className="w-3.5 h-3.5" />
                    )}
                    <span>{downloading ? 'Downloading…' : 'Download'}</span>
                  </button>
                </div>
              )}

              {canUpload && (
                <form onSubmit={handleUpload} className="space-y-3.5">
                  <div>
                    <label
                      htmlFor="share-file-input"
                      className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5"
                    >
                      Choose file
                    </label>
                    <input
                      id="share-file-input"
                      type="file"
                      onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                      className="block w-full text-xs text-[var(--color-ink-2)] file:mr-3 file:py-1.5 file:px-3 file:rounded-[var(--radius-sm)] file:border file:border-[var(--color-rule-strong)] file:bg-[var(--color-paper-2)] file:text-xs file:font-medium file:text-[var(--color-ink)] hover:file:bg-[var(--color-paper-3)] cursor-pointer"
                    />
                    {selectedFile && (
                      <p className="mt-1.5 text-xs text-[var(--color-muted)] tabular-nums">
                        <span className="font-mono text-[var(--color-ink-2)]">{selectedFile.name}</span>{' '}
                        ({bytesToSize(selectedFile.size)})
                      </p>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={uploading || !selectedFile}
                    className="g-btn-primary w-full"
                  >
                    {uploading ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Upload className="w-3.5 h-3.5" />
                    )}
                    <span>{uploading ? 'Uploading…' : 'Upload file'}</span>
                  </button>
                </form>
              )}

              {receipt && (
                <div className="pt-4 border-t border-[var(--color-rule)] space-y-2 text-xs">
                  <div className="flex items-center gap-2 font-medium text-[var(--color-ink)]">
                    {receipt.quarantine_id ? (
                      <FileCheck2 className="w-4 h-4 text-[var(--verdict-suspicious)]" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-[var(--verdict-safe)]" />
                    )}
                    <span>
                      {receipt.quarantine_id
                        ? 'Received — held for review'
                        : 'Received and cleared'}
                    </span>
                  </div>
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-[var(--color-ink-2)] tabular-nums">
                    <div>
                      <dt className="text-[var(--color-muted)] inline">File: </dt>
                      <dd className="inline font-mono">{receipt.filename}</dd>
                    </div>
                    <div>
                      <dt className="text-[var(--color-muted)] inline">Size: </dt>
                      <dd className="inline font-mono">{bytesToSize(receipt.size)}</dd>
                    </div>
                    <div>
                      <dt className="text-[var(--color-muted)] inline">SHA-256: </dt>
                      <dd className="inline font-mono">{truncateHash(receipt.sha256, 16)}</dd>
                    </div>
                    {receipt.quarantine_id && (
                      <div>
                        <dt className="text-[var(--color-muted)] inline">Receipt: </dt>
                        <dd className="inline font-mono">{receipt.quarantine_id}</dd>
                      </div>
                    )}
                  </dl>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
