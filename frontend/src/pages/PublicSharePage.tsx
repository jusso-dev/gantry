import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Download,
  FileCheck2,
  Loader2,
  Lock,
  Moon,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Upload,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { bytesToSize, formatTimestamp, truncateHash } from '../lib/format';

interface PublicShareMeta {
  entity_name: string;
  folder_label: string;
  mode: 'write_only' | 'read_only' | 'read_write';
  filename: string | null;
  expires_at: string;
  has_passphrase: boolean;
  remaining_uses: number | null;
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
    setUploading(true);
    setActionError(null);
    setReceipt(null);
    try {
      const fd = new FormData();
      fd.append('file', selectedFile, selectedFile.name);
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
      a.download = meta?.filename || 'shared-file.bin';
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
    <div className="min-h-screen relative flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] p-6">
      <button
        type="button"
        onClick={toggleTheme}
        title={`Switch to ${theme === 'dark' ? 'Light Executive' : 'Midnight Marine Dark'} theme`}
        className="fixed top-4 right-4 inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors cursor-pointer"
        aria-label="Toggle theme"
      >
        {theme === 'dark' ? (
          <Sun className="w-4 h-4" strokeWidth={1.5} />
        ) : (
          <Moon className="w-4 h-4" strokeWidth={1.5} />
        )}
      </button>

      <div className="w-full max-w-lg g-surface overflow-hidden">
        <div className="h-[2px] w-full bg-[var(--color-rail-accent)]" />
        <div className="px-6 py-5 border-b border-[var(--color-rail-rule)] bg-[var(--color-rail-bg)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3.5 min-w-0">
            <img
              src="/logo.png"
              alt="Gantry"
              className="w-10 h-10 rounded-[var(--radius-sm)] border border-[var(--color-rail-rule)] shrink-0"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-[0.06em] text-[var(--color-rail-ink)] leading-none">
                  GANTRY
                </h1>
                <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rail-rule)] bg-[var(--color-rail-surface)] text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-rail-accent)]">
                  EXTERNAL DROPBOX
                </span>
              </div>
              <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--color-rail-muted)] mt-1.5">
                Controlled Secure File Exchange
              </p>
            </div>
          </div>
          <ShieldCheck className="w-5 h-5 text-[var(--color-rail-accent)] shrink-0" strokeWidth={1.5} />
        </div>

        <div className="p-6 space-y-4">
          {loading ? (
            <div className="py-8 flex flex-col items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-5 h-5 animate-spin text-[var(--color-accent)]" />
              <span>Verifying external share link…</span>
            </div>
          ) : loadError || !meta ? (
            <div className="flex items-start gap-2.5 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-3 text-xs text-[var(--verdict-critical)]">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
              <div>
                <div className="font-semibold">Share Link Unavailable</div>
                <p className="mt-0.5 opacity-90">{loadError || 'This link is invalid, expired, or revoked.'}</p>
              </div>
            </div>
          ) : (
            <>
              <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-3.5 space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[var(--color-ink)]">{meta.entity_name}</span>
                  <span className="px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[10px] font-semibold uppercase tracking-wider text-[var(--color-ink-2)]">
                    {meta.mode.replace('_', ' ')}
                  </span>
                </div>
                {meta.folder_label && (
                  <div className="text-[var(--color-ink-2)]">
                    Folder: <span className="font-mono">{meta.folder_label}</span>
                  </div>
                )}
                <div className="flex flex-wrap items-center gap-4 text-[11px] text-[var(--color-muted)]">
                  <span className="inline-flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" />
                    Expires {formatTimestamp(meta.expires_at)}
                  </span>
                  <span>
                    Remaining uses:{' '}
                    <strong className="text-[var(--color-ink-2)]">
                      {meta.remaining_uses === null ? 'Unlimited' : meta.remaining_uses}
                    </strong>
                  </span>
                </div>
              </div>

              {meta.has_passphrase && (
                <div>
                  <label
                    htmlFor="share-passphrase"
                    className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
                  >
                    Share Passphrase
                  </label>
                  <div className="relative">
                    <Lock
                      className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                      strokeWidth={1.75}
                    />
                    <input
                      id="share-passphrase"
                      type="password"
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      className="g-input pl-9!"
                      placeholder="Enter passphrase provided by sender"
                    />
                  </div>
                </div>
              )}

              {actionError && (
                <div className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2.5 text-xs text-[var(--verdict-critical)]">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
                  <span>{actionError}</span>
                </div>
              )}

              {canDownload && (
                <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] p-3.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--color-ink)]">
                      Shared Artifact Ready
                    </div>
                    <div className="text-[11px] font-mono text-[var(--color-muted)] truncate">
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
                    <span>{downloading ? 'Downloading…' : 'Download File'}</span>
                  </button>
                </div>
              )}

              {canUpload && (
                <form onSubmit={handleUpload} className="space-y-3">
                  <div>
                    <label
                      htmlFor="share-file-input"
                      className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
                    >
                      Upload File to Entity Dropbox
                    </label>
                    <input
                      id="share-file-input"
                      type="file"
                      onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                      className="block w-full text-xs text-[var(--color-ink-2)] file:mr-3 file:py-1.5 file:px-3 file:rounded-[var(--radius-sm)] file:border file:border-[var(--color-rule)] file:bg-[var(--color-paper-2)] file:text-xs file:font-medium file:text-[var(--color-ink)] hover:file:bg-[var(--color-paper-3)] cursor-pointer"
                    />
                    {selectedFile && (
                      <p className="mt-1 text-[11px] text-[var(--color-muted)]">
                        Selected: <span className="font-mono">{selectedFile.name}</span> (
                        {bytesToSize(selectedFile.size)})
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
                    <span>{uploading ? 'Scanning & Uploading…' : 'Upload & Screen File'}</span>
                  </button>
                </form>
              )}

              {receipt && (
                <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-3.5 space-y-2 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-[var(--color-ink)]">
                    {receipt.quarantine_id ? (
                      <FileCheck2 className="w-4 h-4 text-[var(--verdict-suspicious)]" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-[var(--verdict-safe)]" />
                    )}
                    <span>
                      {receipt.quarantine_id
                        ? 'Received & Held for Security Review'
                        : 'Received & Cleared by Gatekeeper'}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 text-[11px] text-[var(--color-ink-2)]">
                    <div>
                      File: <span className="font-mono">{receipt.filename}</span>
                    </div>
                    <div>
                      Size: <span className="font-mono">{bytesToSize(receipt.size)}</span>
                    </div>
                    <div>
                      SHA-256: <span className="font-mono">{truncateHash(receipt.sha256, 16)}</span>
                    </div>
                    {receipt.quarantine_id && (
                      <div>
                        Receipt ID: <span className="font-mono">{receipt.quarantine_id}</span>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
