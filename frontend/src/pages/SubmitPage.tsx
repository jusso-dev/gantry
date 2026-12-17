import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckSquare,
  File as FileIcon,
  Globe,
  Loader2,
  Send,
  Settings2,
  Square,
  Trash2,
  Upload,
} from 'lucide-react';
import { serviceApi, submissionApi } from '../api/client';
import type { ServiceSpec } from '../api/types';
import { TLP_OPTIONS } from '../lib/classification';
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
  const [classification, setClassification] = useState<string>('TLP:CLEAR');
  const [priority, setPriority] = useState<number>(1000);
  const [ttl, setTtl] = useState<number>(30);
  const [maxDepth, setMaxDepth] = useState<number>(5);
  const [deepScan, setDeepScan] = useState(false);
  const [ignoreCache, setIgnoreCache] = useState(false);
  const [generateAlert, setGenerateAlert] = useState(true);

  // Service selection tree
  const [services, setServices] = useState<ServiceSpec[]>([]);
  const [selectedServices, setSelectedServices] = useState<Set<string>>(() => new Set());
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
        const sub = await submissionApi.submitFiles(files, params);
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
    <form onSubmit={handleSubmit} className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
          Submit for Analysis
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Upload suspicious binaries, archives, documents, URLs, SHA256 hashes, or raw script snippets.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Left 2 cols: Intake & Parameters */}
        <div className="xl:col-span-2 space-y-5">
          {/* Tabbed Intake Card */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="flex border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
              <button
                type="button"
                onClick={() => setMode('file')}
                className={`flex items-center gap-2 px-5 py-3 text-xs font-semibold border-b-2 transition-colors ${
                  mode === 'file'
                    ? 'border-sky-500 text-sky-600 dark:text-sky-400 bg-white dark:bg-slate-900'
                    : 'border-transparent text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Upload className="w-4 h-4" />
                File Upload
              </button>
              <button
                type="button"
                onClick={() => setMode('payload')}
                className={`flex items-center gap-2 px-5 py-3 text-xs font-semibold border-b-2 transition-colors ${
                  mode === 'payload'
                    ? 'border-sky-500 text-sky-600 dark:text-sky-400 bg-white dark:bg-slate-900'
                    : 'border-transparent text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Globe className="w-4 h-4" />
                URL / Text / Hash
              </button>
            </div>

            <div className="p-5">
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
                    onClick={() => fileInputRef.current?.click()}
                    className={`rounded-xl border-2 border-dashed p-8 text-center cursor-pointer transition-all ${
                      dragOver
                        ? 'border-sky-500 bg-sky-500/10'
                        : 'border-slate-300 dark:border-slate-700 hover:border-sky-500/70 bg-slate-50/60 dark:bg-slate-950/50'
                    }`}
                  >
                    <input
                      ref={fileInputRef}
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => addFiles(e.target.files)}
                    />
                    <Upload className="w-8 h-8 mx-auto text-sky-500 mb-2.5" />
                    <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Drag & drop files here, or click to select
                    </p>
                    <p className="text-xs text-slate-500 mt-1">
                      Supports PE, ELF, Mach-O, PDF, Office, ZIP/TAR/GZIP, Scripts, and multi-file batches.
                    </p>
                  </div>

                  {files.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                        Selected Files ({files.length})
                      </div>
                      <ul className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                        {files.map((f, idx) => (
                          <li
                            key={`${f.name}-${idx}`}
                            className="flex items-center justify-between gap-3 px-3.5 py-2 bg-slate-50/60 dark:bg-slate-950/50 text-xs"
                          >
                            <div className="flex items-center gap-2.5 min-w-0">
                              <FileIcon className="w-4 h-4 text-sky-500 shrink-0" />
                              <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                                {f.name}
                              </span>
                            </div>
                            <div className="flex items-center gap-3 shrink-0">
                              <span className="font-mono text-slate-500">{bytesToSize(f.size)}</span>
                              <button
                                type="button"
                                onClick={() => removeFile(idx)}
                                className="text-slate-400 hover:text-red-500 transition-colors"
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
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      URL, SHA256 Hash, or Raw Snippet
                    </label>
                    <textarea
                      rows={5}
                      value={payloadText}
                      onChange={(e) => setPayloadText(e.target.value)}
                      placeholder="Paste https://malicious.example/payload, a 64-char SHA256 hash, or a suspicious PowerShell / JS / YARA snippet…"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Optional Artifact Filename
                    </label>
                    <input
                      type="text"
                      value={payloadName}
                      onChange={(e) => setPayloadName(e.target.value)}
                      placeholder="e.g. stage1.ps1 or invoice.url"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Submission Parameters */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Settings2 className="w-4 h-4 text-sky-500" />
              Submission Parameters
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Description
                </label>
                <input
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Optional case number, ticket ID, or context"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Classification (TLP)
                </label>
                <select
                  value={classification}
                  onChange={(e) => setClassification(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  {TLP_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Priority
                </label>
                <select
                  value={priority}
                  onChange={(e) => setPriority(Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  {PRIORITY_OPTIONS.map((p) => (
                    <option key={p.value} value={p.value}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  TTL (Days to Live)
                </label>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={ttl}
                  onChange={(e) => setTtl(Number(e.target.value) || 30)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Max Extraction Depth
                </label>
                <input
                  type="number"
                  min={0}
                  max={10}
                  value={maxDepth}
                  onChange={(e) => setMaxDepth(Math.max(0, Number(e.target.value) || 0))}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-5 pt-2 border-t border-slate-200/70 dark:border-slate-800">
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={deepScan}
                  onChange={(e) => setDeepScan(e.target.checked)}
                  className="rounded border-slate-400 text-sky-600 focus:ring-sky-500"
                />
                Deep Scan
              </label>
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ignoreCache}
                  onChange={(e) => setIgnoreCache(e.target.checked)}
                  className="rounded border-slate-400 text-sky-600 focus:ring-sky-500"
                />
                Ignore Cache
              </label>
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={generateAlert}
                  onChange={(e) => setGenerateAlert(e.target.checked)}
                  className="rounded border-slate-400 text-sky-600 focus:ring-sky-500"
                />
                Generate Alert
              </label>
            </div>
          </div>
        </div>

        {/* Right col: Service Selection Tree + Submit Button */}
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Service Selection
              </h2>
              <span className="text-[11px] font-mono text-slate-500">
                {selectedServices.size} / {services.length}
              </span>
            </div>

            <div className="space-y-4 max-h-[440px] overflow-y-auto pr-1">
              {groupedServices.map(([category, catServices]) => {
                const allSelected = catServices.every((s) => selectedServices.has(s.name));
                return (
                  <div key={category} className="space-y-1.5">
                    <button
                      type="button"
                      onClick={() => toggleCategory(catServices)}
                      className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:text-sky-500 transition-colors"
                    >
                      {allSelected ? (
                        <CheckSquare className="w-4 h-4 text-sky-500" />
                      ) : (
                        <Square className="w-4 h-4 text-slate-400" />
                      )}
                      <span>{category}</span>
                    </button>
                    <div className="pl-6 space-y-1">
                      {catServices.map((svc) => {
                        const checked = selectedServices.has(svc.name);
                        return (
                          <label
                            key={svc.name}
                            className="flex items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer hover:text-slate-900 dark:hover:text-slate-200"
                          >
                            <span className="inline-flex items-center gap-2 truncate">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleService(svc.name)}
                                className="rounded border-slate-400 text-sky-600 focus:ring-sky-500"
                              />
                              <span className="truncate">{svc.name}</span>
                            </span>
                            <span className="text-[10px] font-mono uppercase text-slate-400">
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
                <p className="text-xs text-slate-500">Loading pipeline services…</p>
              )}
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 text-white font-semibold text-sm shadow-lg shadow-sky-900/20 transition-colors disabled:opacity-50"
          >
            {submitting ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Send className="w-4 h-4" />
            )}
            <span>{submitting ? 'Starting Analysis…' : 'Start Analysis'}</span>
          </button>
        </div>
      </div>
    </form>
  );
}
