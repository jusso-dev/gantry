import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckSquare,
  File as FileIcon,
  Loader2,
  Send,
  Square,
  Trash2,
  Upload,
} from 'lucide-react';
import { serviceApi, submissionApi } from '../api/client';
import type { ServiceSpec } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { classificationChoices } from '../lib/classification';
import { bytesToSize } from '../lib/format';
import { useToast } from '../context/ToastContext';

type IntakeMode = 'file' | 'payload';

const PRIORITY_OPTIONS = [
  { label: 'Low (500)', value: 500 },
  { label: 'Medium (1000)', value: 1000 },
  { label: 'High (1500)', value: 1500 },
  { label: 'Critical (2000)', value: 2000 },
];

export function SubmitPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [mode, setMode] = useState<IntakeMode>('file');
  const [files, setFiles] = useState<File[]>([]);
  const [dragOver, setDragOver] = useState(false);

  // URL / Text / Hash mode
  const [payloadText, setPayloadText] = useState('');
  const [payloadName, setPayloadName] = useState('');

  // Submission parameters
  const [description, setDescription] = useState('');
  const { options: classificationOptions, unrestricted } = useMemo(
    () => classificationChoices(user?.classification_definition),
    [user?.classification_definition],
  );
  const [classification, setClassification] = useState<string>(unrestricted);
  const [priority, setPriority] = useState<number>(1000);
  const [ttl, setTtl] = useState<number>(30);
  const [maxDepth, setMaxDepth] = useState<number>(5);
  const [deepScan, setDeepScan] = useState(false);
  const [ignoreCache, setIgnoreCache] = useState(false);
  const [generateAlert, setGenerateAlert] = useState(true);

  // Service selection tree
  const [services, setServices] = useState<ServiceSpec[]>([]);
  const [selectedServices, setSelectedServices] = useState<Set<string>>(() => new Set());
  const [filePassword, setFilePassword] = useState('');
  const [showFilePassword, setShowFilePassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    serviceApi
      .all()
      .then((list) => {
        setServices(list);
        setSelectedServices(new Set(list.filter((s) => s.enabled).map((s) => s.name)));
      })
      .catch(() => {
        // non-fatal
      });
  }, []);

  const groupedServices = useMemo(() => {
    const map = new Map<string, ServiceSpec[]>();
    for (const svc of services) {
      const cat = svc.category || 'General';
      const arr = map.get(cat) ?? [];
      arr.push(svc);
      map.set(cat, arr);
    }
    return Array.from(map.entries()).sort(([a], [b]) => a.localeCompare(b));
  }, [services]);

  const toggleService = (name: string) => {
    setSelectedServices((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  };

  const toggleCategory = (catServices: ServiceSpec[]) => {
    const allSelected = catServices.every((s) => selectedServices.has(s.name));
    setSelectedServices((prev) => {
      const next = new Set(prev);
      for (const s of catServices) {
        if (allSelected) next.delete(s.name);
        else next.add(s.name);
      }
      return next;
    });
  };

  const selectAllServices = () => {
    setSelectedServices(new Set(services.map((s) => s.name)));
  };

  const clearAllServices = () => {
    setSelectedServices(new Set());
  };

  const addFiles = (list: FileList | null) => {
    if (!list) return;
    const incoming = Array.from(list);
    setFiles((prev) => {
      const existing = new Set(prev.map((f) => `${f.name}:${f.size}`));
      return [...prev, ...incoming.filter((f) => !existing.has(`${f.name}:${f.size}`))];
    });
  };

  const removeFile = (index: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    const params = {
      description:
        description.trim() ||
        (mode === 'file'
          ? `Inspection of ${files.map((f) => f.name).join(', ')}`
          : `Inspection of ${payloadName.trim() || payloadText.trim().slice(0, 60)}`),
      classification,
      priority,
      ttl,
      max_depth: maxDepth,
      deep_scan: deepScan,
      ignore_cache: ignoreCache,
      generate_alert: generateAlert,
      services: {
        selected: Array.from(selectedServices),
      },
    };

    setSubmitting(true);
    try {
      if (mode === 'file') {
        if (files.length === 0) {
          toast.error('Please select at least one file to submit.');
          setSubmitting(false);
          return;
        }
        const sub = await submissionApi.submitFiles(files, params, filePassword);
        toast.success(`Submission created (${sub.sid})`);
        navigate(`/submission/${sub.sid}`);
      } else {
        const raw = payloadText.trim();
        if (!raw) {
          toast.error('Enter a URL, SHA256 hash, or raw text snippet.');
          setSubmitting(false);
          return;
        }

        const isSha256 = /^[a-fA-F0-9]{64}$/.test(raw);
        const isUrl = /^https?:\/\/\S+$/i.test(raw);

        const body = isSha256
          ? { sha256: raw.toLowerCase(), name: payloadName.trim() || raw.slice(0, 16), params }
          : isUrl
            ? { url: raw, name: payloadName.trim() || 'url-target', params }
            : { content: raw, name: payloadName.trim() || 'snippet.txt', params };

        const sub = await submissionApi.submitPayload(body);
        toast.success(`Submission created (${sub.sid})`);
        navigate(`/submission/${sub.sid}`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Submission failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-5">
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
          Submit
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-0.5">
          Upload files or submit a URL, SHA-256 hash, or snippet.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Intake & Parameters */}
        <div className="xl:col-span-8 min-w-0 space-y-5">
          {/* Tabbed Intake Surface */}
          <section className="g-surface overflow-hidden">
            <div className="g-tabs px-4 pt-1" role="tablist" aria-label="Submission input type">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'file'}
                onClick={() => setMode('file')}
                className="g-tab"
              >
                File upload
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'payload'}
                onClick={() => setMode('payload')}
                className="g-tab"
              >
                URL, hash, or text
              </button>
            </div>

            <div className="p-4">
              {mode === 'file' ? (
                <div className="space-y-4">
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragOver(true);
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setDragOver(false);
                      addFiles(e.dataTransfer.files);
                    }}
                    className={`rounded-[var(--radius-sm)] border border-dashed px-5 py-6 transition-[background-color,border-color] duration-[var(--dur-short)] ${
                      dragOver
                        ? 'border-[var(--color-focus)] bg-[var(--color-accent-soft)]'
                        : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] hover:border-[var(--color-muted)]'
                    }`}
                  >
                    <input
                      ref={fileInputRef}
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => addFiles(e.target.files)}
                    />
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div className="flex items-start gap-3 min-w-0">
                        <Upload className="w-4 h-4 mt-0.5 shrink-0 text-[var(--color-muted)]" />
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[var(--color-ink)]">
                            Drop files here for analysis
                          </p>
                          <p className="text-xs text-[var(--color-muted)] mt-0.5">
                            Binaries, documents, archives, scripts, or multi-file batches.
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        className="g-btn-secondary shrink-0"
                      >
                        Choose files
                      </button>
                    </div>
                  </div>

                  {files.length > 0 && (
                    <div className="pt-3 border-t border-[var(--color-rule)] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-[var(--color-ink)]">
                          Queued files
                        </span>
                        <span className="text-xs tabular-nums text-[var(--color-muted)]">
                          {files.length}
                        </span>
                      </div>
                      <ul className="divide-y divide-[var(--color-rule)] border-t border-[var(--color-rule)]">
                        {files.map((f, idx) => (
                          <li
                            key={`${f.name}-${idx}`}
                            className="flex items-center justify-between gap-3 py-2 text-xs"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <FileIcon className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" />
                              <span className="font-medium text-[var(--color-ink)] truncate">
                                {f.name}
                              </span>
                            </div>
                            <div className="flex items-center gap-3 shrink-0">
                              <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                                {bytesToSize(f.size)}
                              </span>
                              <button
                                type="button"
                                onClick={() => removeFile(idx)}
                                className="g-btn-ghost h-6 w-6 px-0 text-[var(--color-muted)] hover:text-[var(--verdict-critical)]"
                                aria-label={`Remove ${f.name}`}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-3.5">
                  <div>
                    <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                      URL, SHA-256 hash, or raw snippet
                    </label>
                    <textarea
                      rows={5}
                      value={payloadText}
                      onChange={(e) => setPayloadText(e.target.value)}
                      placeholder="Paste https://example.invalid/payload, a 64-char SHA256 hash, or a suspicious PowerShell / JS / YARA snippet…"
                      className="g-textarea font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                      Artifact filename (optional)
                    </label>
                    <input
                      type="text"
                      value={payloadName}
                      onChange={(e) => setPayloadName(e.target.value)}
                      placeholder="e.g. stage1.ps1 or invoice.url"
                      className="g-input"
                    />
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Submission Parameters */}
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Submission parameters
              </h2>
            </div>

            <div className="p-4 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                    Description
                  </label>
                  <input
                    type="text"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Optional case number, ticket ID, or triage context"
                    className="g-input"
                  />
                </div>

                {mode === 'file' && (
                  <div className="md:col-span-2">
                    <label
                      htmlFor="submit-file-password"
                      className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5"
                    >
                      File / archive password (optional)
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        id="submit-file-password"
                        type={showFilePassword ? 'text' : 'password'}
                        value={filePassword}
                        onChange={(e) => setFilePassword(e.target.value)}
                        autoComplete="off"
                        placeholder="Password for encrypted PDF, ZIP, or 7z files (used in memory only, never saved)"
                        className="g-input flex-1"
                      />
                      <button
                        type="button"
                        onClick={() => setShowFilePassword((prev) => !prev)}
                        className="g-btn-secondary h-9 px-3 text-xs shrink-0"
                      >
                        {showFilePassword ? 'Hide' : 'Show'}
                      </button>
                    </div>
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                    Classification
                  </label>
                  <select
                    value={classification}
                    onChange={(e) => setClassification(e.target.value)}
                    className="g-input"
                  >
                    {classificationOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                    Priority
                  </label>
                  <select
                    value={priority}
                    onChange={(e) => setPriority(Number(e.target.value))}
                    className="g-input"
                  >
                    {PRIORITY_OPTIONS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                    TTL (days)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={365}
                    value={ttl}
                    onChange={(e) => setTtl(Number(e.target.value) || 30)}
                    className="g-input tabular-nums"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                    Max extraction depth
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={10}
                    value={maxDepth}
                    onChange={(e) => setMaxDepth(Math.max(0, Number(e.target.value) || 0))}
                    className="g-input tabular-nums"
                  />
                </div>
              </div>

              <div className="flex flex-wrap gap-5 pt-3 border-t border-[var(--color-rule)]">
                <label className="inline-flex items-center gap-2 text-xs text-[var(--color-ink-2)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={deepScan}
                    onChange={(e) => setDeepScan(e.target.checked)}
                    className="accent-[var(--color-accent)]"
                  />
                  Deep scan
                </label>
                <label className="inline-flex items-center gap-2 text-xs text-[var(--color-ink-2)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={ignoreCache}
                    onChange={(e) => setIgnoreCache(e.target.checked)}
                    className="accent-[var(--color-accent)]"
                  />
                  Ignore cache
                </label>
                <label className="inline-flex items-center gap-2 text-xs text-[var(--color-ink-2)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={generateAlert}
                    onChange={(e) => setGenerateAlert(e.target.checked)}
                    className="accent-[var(--color-accent)]"
                  />
                  Generate alert
                </label>
              </div>
            </div>
          </section>
        </div>

        {/* Right: Grouped Service Selection Tree + Submit CTA */}
        <div className="xl:col-span-4 min-w-0 space-y-4">
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <div className="flex items-center gap-2">
                <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  Service selection
                </h2>
                <span className="text-xs tabular-nums text-[var(--color-muted)]">
                  {selectedServices.size}/{services.length}
                </span>
              </div>
              {services.length > 0 && (
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={selectAllServices}
                    className="g-btn-ghost h-6 px-1.5 text-[11px]"
                  >
                    All
                  </button>
                  <button
                    type="button"
                    onClick={clearAllServices}
                    className="g-btn-ghost h-6 px-1.5 text-[11px]"
                  >
                    None
                  </button>
                </div>
              )}
            </div>

            <div className="divide-y divide-[var(--color-rule)] max-h-[460px] overflow-y-auto">
              {groupedServices.map(([category, catServices]) => {
                const allSelected = catServices.every((s) => selectedServices.has(s.name));
                const selectedInCat = catServices.filter((s) => selectedServices.has(s.name)).length;
                return (
                  <div key={category} className="px-4 py-3 space-y-2">
                    <button
                      type="button"
                      onClick={() => toggleCategory(catServices)}
                      className="w-full flex items-center justify-between gap-2 text-xs font-semibold text-[var(--color-ink)] hover:text-[var(--color-ink-2)] transition-colors cursor-pointer"
                    >
                      <span className="inline-flex items-center gap-2">
                        {allSelected ? (
                          <CheckSquare
                            className="w-3.5 h-3.5 shrink-0"
                            style={{ color: 'var(--color-accent)' }}
                          />
                        ) : (
                          <Square className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]" />
                        )}
                        <span>{category}</span>
                      </span>
                      <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                        {selectedInCat}/{catServices.length}
                      </span>
                    </button>

                    <div className="pl-5 border-l border-[var(--color-rule)] ml-1.5 space-y-1">
                      {catServices.map((svc) => {
                        const checked = selectedServices.has(svc.name);
                        return (
                          <label
                            key={svc.name}
                            className="flex items-center justify-between gap-2 py-0.5 text-xs text-[var(--color-ink-2)] hover:text-[var(--color-ink)] cursor-pointer select-none"
                          >
                            <span className="inline-flex items-center gap-2 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleService(svc.name)}
                                className="accent-[var(--color-accent)] shrink-0"
                              />
                              <span className="truncate">{svc.name}</span>
                            </span>
                            <span className="text-[11px] text-[var(--color-muted)] shrink-0">
                              {svc.stage}
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
              {groupedServices.length === 0 && (
                <p className="px-4 py-6 text-xs text-[var(--color-muted)]">
                  Loading pipeline services…
                </p>
              )}
            </div>
          </section>

          <button
            type="submit"
            disabled={submitting}
            className="g-btn-primary w-full h-10 text-sm"
          >
            {submitting ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Send className="w-4 h-4" />
            )}
            <span>{submitting ? 'Starting analysis…' : 'Start analysis'}</span>
          </button>
        </div>
      </div>
    </form>
  );
}
