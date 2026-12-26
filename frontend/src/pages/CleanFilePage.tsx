import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Download,
  Loader2,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  X,
} from 'lucide-react';
import { cdrApi } from '../api/client';
import type {
  ArchiveManifest,
  ArchiveMemberReport,
  CdrAnalysisReport,
  CdrOutcome,
  CdrPolicy,
  CdrProtectResponse,
  CdrReportItem,
} from '../api/types';
import { bytesToSize, downloadJsonFile } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { CopyButton } from '../components/CopyButton';
import { SecretInput } from '../components/SecretInput';

type ReportTab = 'summary' | 'xml' | 'json';

const FALLBACK_POLICIES = ['default', 'strict', 'permissive'];

const ACCEPTED_EXTENSIONS =
  '.docx,.docm,.xlsx,.xlsm,.pptx,.pptm,.dotx,.dotm,.xltx,.xltm,.potx,.potm,.ppsx,.ppsm,.vsdx,.vsdm,.vstx,.vstm,.vssx,.vssm,.odt,.ods,.odp,.doc,.xls,.ppt,.msg,.rtf,.pdf,.epub,.html,.htm,.xhtml,.xml,.svg,.svgz,.jpg,.jpeg,.png,.gif,.bmp,.webp,.tif,.tiff,.ico,.qoi,.tga,.pnm,.ppm,.zip,.tar,.gz,.tgz,.7z,.bz2,.xz,.zst,.eml,.ics,.vcf,.csv,.tsv,.json,.txt,.md,.log,.pt,.pth,.ckpt,.pkl,.bin,.safetensors,.gguf,.onnx,.npy,.npz';

function normalizePolicyList(raw: unknown): CdrPolicy[] {
  if (Array.isArray(raw)) return raw as CdrPolicy[];
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.policies)) return obj.policies as CdrPolicy[];
    if (Array.isArray(obj.items)) return obj.items as CdrPolicy[];
  }
  return [];
}

function formatSnakeLabel(raw?: string | null): string {
  if (!raw) return '—';
  return raw
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function downloadBase64File(base64: string, filename: string, _mime: string): void {
  try {
    const binary = window.atob(base64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'cleaned.bin';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // Ignore malformed base64 payload gracefully
  }
}

function downloadTextFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function getOutcomeMeta(outcome: CdrOutcome) {
  switch (outcome) {
    case 'sanitised':
      return {
        label: 'Cleaned',
        textColor: 'text-[var(--color-teal)]',
      };
    case 'clean':
      return {
        label: 'Nothing to take out',
        textColor: 'text-[var(--verdict-safe)]',
      };
    case 'disallowed':
      return {
        label: 'Blocked by the policy',
        textColor: 'text-[var(--verdict-critical)]',
      };
    default:
      return {
        label: 'Gantry cannot clean this kind of file',
        textColor: 'text-[var(--verdict-suspicious)]',
      };
  }
}

function getSeverityMeta(severity?: string): { dotColor: string; textColor: string } {
  const s = (severity || '').toLowerCase();
  if (s === 'high' || s === 'critical') {
    return { dotColor: 'var(--verdict-critical)', textColor: 'text-[var(--verdict-critical)]' };
  }
  if (s === 'medium' || s === 'warn' || s === 'warning') {
    return { dotColor: 'var(--verdict-suspicious)', textColor: 'text-[var(--verdict-suspicious)]' };
  }
  if (s === 'low') {
    return { dotColor: 'var(--verdict-info)', textColor: 'text-[var(--verdict-info)]' };
  }
  return { dotColor: 'var(--color-muted)', textColor: 'text-[var(--color-muted)]' };
}

function ReportItemsTable({
  title,
  items,
}: {
  title: string;
  items: CdrReportItem[];
}) {
  if (items.length === 0) return null;
  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header">
        <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">{title}</h3>
      </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">What</th>
                <th className="px-4 py-2 font-medium">Where</th>
                <th className="px-4 py-2 font-medium whitespace-nowrap">Risk</th>
                <th className="px-4 py-2 font-medium whitespace-nowrap">Code</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {items.map((item, idx) => {
                const severity = item.severity || item.risk_level || 'info';
                const sevMeta = getSeverityMeta(severity);
                const count = item.instance_count ?? item.count ?? 1;
                return (
                  <tr key={`${item.item_id ?? ''}-${item.code}-${item.location}-${idx}`} className="align-top">
                    <td className="px-4 py-2.5 text-[var(--color-ink)]">
                      {item.description}
                      {count > 1 && <span className="text-[var(--color-muted)]"> ({count} times)</span>}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)] max-w-[260px] truncate" title={item.location}>
                      {item.location}
                    </td>
                    <td className={`px-4 py-2.5 whitespace-nowrap ${sevMeta.textColor}`}>{formatSnakeLabel(severity)}</td>
                    <td className="px-4 py-2.5 text-[var(--color-muted)] whitespace-nowrap">{item.code}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
    </section>
  );
}

function ArchiveManifestCard({ manifest }: { manifest: ArchiveManifest }) {
  const rebuilt = manifest.rebuilt ?? [];
  const failed = manifest.failed ?? [];
  const totalCount = rebuilt.length + failed.length;

  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header">
        <div className="min-w-0">
          <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Archive manifest
          </h3>
        </div>
        <div className="flex items-center gap-3 text-xs tabular-nums shrink-0">
          <span className="text-[var(--color-muted)]">{rebuilt.length} rebuilt</span>
          <span className={failed.length > 0 ? 'text-[var(--verdict-critical)] font-medium' : 'text-[var(--color-muted)]'}>
            {failed.length} failed
          </span>
        </div>
      </div>

      {totalCount === 0 ? (
        <div className="px-4 py-5 text-xs text-[var(--color-muted)]">
          Archive manifest recorded no member entries.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[var(--color-rule)]">
          {/* Rebuilt Entries */}
          <div className="min-w-0">
            <div className="px-4 py-2 border-b border-[var(--color-rule)] flex items-center justify-between text-[11px] font-medium text-[var(--color-muted)]">
              <span>Rebuilt entries</span>
              <span className="tabular-nums">{rebuilt.length}</span>
            </div>
            {rebuilt.length > 0 ? (
              <ul className="divide-y divide-[var(--color-rule)] max-h-72 overflow-y-auto">
                {rebuilt.map((entry, idx) => {
                  const name = entry.filename || entry.path || `entry-${idx + 1}`;
                  const orig = entry.original_filename || entry.original_path || null;
                  const renamed = Boolean(orig && orig !== name);
                  return (
                    <li key={`rebuilt-${name}-${idx}`} className="px-4 py-2.5 text-xs g-row-hover space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[var(--color-ink)] truncate" title={name}>
                          {name}
                        </span>
                      </div>
                      {renamed && orig && (
                        <div className="flex items-center gap-1.5 text-[11px] text-[var(--verdict-suspicious)]">
                          <span className="font-medium shrink-0">Path normalised:</span>
                          <span className="truncate text-[var(--color-muted)]" title={orig}>
                            {orig}
                          </span>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            ) : (
              <div className="px-4 py-5 text-xs text-[var(--color-muted)]">
                No rebuilt archive entries.
              </div>
            )}
          </div>

          {/* Failed / Blocked Entries */}
          <div className="min-w-0">
            <div className="px-4 py-2 border-b border-[var(--color-rule)] flex items-center justify-between text-[11px] font-medium text-[var(--color-muted)]">
              <span>Failed or disallowed entries</span>
              <span className="tabular-nums">{failed.length}</span>
            </div>
            {failed.length > 0 ? (
              <ul className="divide-y divide-[var(--color-rule)] max-h-72 overflow-y-auto">
                {failed.map((entry, idx) => {
                  const name = entry.filename || entry.path || `failed-${idx + 1}`;
                  const orig = entry.original_filename || entry.original_path || null;
                  const renamed = Boolean(orig && orig !== name);
                  return (
                    <li key={`failed-${name}-${idx}`} className="px-4 py-2.5 text-xs g-row-hover space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[var(--verdict-critical)] truncate" title={name}>
                          {name}
                        </span>
                        {entry.outcome && (
                          <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[var(--verdict-critical)] shrink-0 capitalize">
                            <span
                              className="w-1.5 h-1.5 rounded-full shrink-0"
                              style={{ backgroundColor: 'var(--verdict-critical)' }}
                            />
                            {entry.outcome}
                          </span>
                        )}
                      </div>
                      {renamed && orig && (
                        <div className="text-[11px] text-[var(--color-muted)] truncate" title={orig}>
                          Original path: {orig}
                        </div>
                      )}
                      {entry.reason && (
                        <div className="text-[11px] text-[var(--color-ink-2)] leading-snug">
                          {entry.reason}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            ) : (
              <div className="px-4 py-5 text-xs text-[var(--color-muted)]">
                No failed or blocked archive entries.
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

function ArchiveMembersTable({ members }: { members: ArchiveMemberReport[] }) {
  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header">
        <div className="min-w-0">
          <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Files in the archive
          </h3>
        </div>
        <span className="text-xs tabular-nums text-[var(--color-muted)] shrink-0">
          {members.length} files
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left border-collapse">
          <thead>
            <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
              <th className="px-4 py-2 font-medium">Name</th>
              <th className="px-4 py-2 font-medium">Type</th>
              <th className="px-4 py-2 font-medium">Result</th>
              <th className="px-4 py-2 font-medium text-right">Size</th>
              <th className="px-4 py-2 font-medium text-right">Findings</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--color-rule)]">
            {members.map((m, i) => {
              const meta = getOutcomeMeta(m.outcome);
              const sanCount =
                m.sanitisation_count ?? m.sanitised_count ?? m.sanitisation_items?.length ?? 0;
              const issCount = m.issue_count ?? m.issue_items?.length ?? 0;
              return (
                <tr key={`${m.path}-${i}`} className="g-row-hover">
                  <td
                    className="px-4 py-2.5 text-[11px] font-medium text-[var(--color-ink)] max-w-[300px] truncate"
                    title={m.path}
                  >
                    {m.path}
                  </td>
                  <td className="px-4 py-2.5 text-[11px] text-[var(--color-muted)] whitespace-nowrap">
                    {m.file_type || m.mime}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <span className={meta.textColor}>{meta.label}</span>
                  </td>
                  <td className="px-4 py-2.5 text-right text-[11px] tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
                    {bytesToSize(m.original_size)} → {bytesToSize(m.sanitized_size)}
                  </td>
                  <td className="px-4 py-2.5 text-right text-[11px] tabular-nums whitespace-nowrap">
                    {sanCount + issCount}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function CleanFilePage() {
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [policies, setPolicies] = useState<CdrPolicy[]>([]);
  const [searchParams] = useSearchParams();
  const [selectedPolicy, setSelectedPolicy] = useState(searchParams.get('policy') || 'default');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [filePassword, setFilePassword] = useState('');

  const [processing, setProcessing] = useState(false);
  const [response, setResponse] = useState<CdrProtectResponse | null>(null);
  const [activeTab, setActiveTab] = useState<ReportTab>('summary');

  const loadPolicies = useCallback(async () => {
    try {
      const raw = await cdrApi.listPolicies();
      const list = normalizePolicyList(raw);
      if (list.length > 0) {
        setPolicies(list);
        setSelectedPolicy((name) => (list.some((p) => p.name === name) ? name : list[0].name));
      }
    } catch {
      // Fallback policy names remain usable if policy list endpoint is temporarily unavailable
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  const policyNames = useMemo(() => {
    if (policies.length > 0) return policies.map((p) => p.name);
    return FALLBACK_POLICIES;
  }, [policies]);

  const selectedPolicyObj = useMemo(
    () => policies.find((p) => p.name === selectedPolicy) ?? null,
    [policies, selectedPolicy]
  );

  const handleFilePick = (file: File | null) => {
    if (!file) return;
    setSelectedFile(file);
    setResponse(null);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0] ?? null;
    handleFilePick(file);
  };

  const handleClean = async () => {
    if (!selectedFile) {
      toast.error('Select a file to clean and rebuild.');
      return;
    }

    setProcessing(true);
    setResponse(null);
    setActiveTab('summary');

    try {
      const res = await cdrApi.protectFile(selectedFile, selectedPolicy, filePassword);
      setResponse(res);

      const outcome = res.report?.outcome;
      const origName = res.report?.filename || res.report?.original_filename || selectedFile.name;
      if (outcome === 'sanitised') {
        toast.success(
          `Rebuilt "${res.report.sanitized_filename}". Taken out: ${res.report.sanitisation_items?.length ?? 0}`
        );
      } else if (outcome === 'clean') {
        toast.success(`Nothing to take out of "${origName}"`);
      } else if (outcome === 'disallowed') {
        toast.error(`The policy "${selectedPolicy}" does not allow this file`);
      } else {
        toast.info('Gantry cannot clean this kind of file');
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The file could not be cleaned');
    } finally {
      setProcessing(false);
    }
  };

  const report: CdrAnalysisReport | null = response?.report ?? null;
  const sanitisationItems = report?.sanitisation_items ?? [];
  const allowedItems = report?.allowed_items ?? [];
  const remedyItems = report?.remedy_items ?? [];
  const issueItems = report?.issue_items ?? [];
  const archiveMembers = report?.archive_members ?? [];
  const archiveManifest = report?.archive_manifest ?? null;

  const reportFilename = report?.filename || report?.original_filename || 'cdr';

  const isRebuilt = report?.outcome === 'sanitised' || report?.outcome === 'clean';
  const outcomeMeta = report ? getOutcomeMeta(report.outcome) : null;

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Clean file
          </h1>
        </div>

        <Link to="/manage/policies" className="g-btn-secondary shrink-0">
          <SlidersHorizontal className="w-3.5 h-3.5" strokeWidth={1.75} />
          Policies
        </Link>
      </div>

      {/* File Sanitization Workbench */}
      <section className="g-surface overflow-hidden">
        <div className="p-4 lg:p-5 space-y-4">
          {/* Drop Zone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            className={`rounded-[var(--radius-sm)] border border-dashed px-6 py-7 text-center cursor-pointer transition-[background-color,border-color] duration-[var(--dur-short)] ${
              dragActive
                ? 'border-[var(--color-focus)] bg-[var(--color-accent-soft)]'
                : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] hover:border-[var(--color-muted)]'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept={ACCEPTED_EXTENSIONS}
              className="hidden"
              onChange={(e) => handleFilePick(e.target.files?.[0] ?? null)}
            />

            <Upload className="w-5 h-5 mx-auto text-[var(--color-muted)] mb-2.5" strokeWidth={1.6} />

            {selectedFile ? (
              <div className="space-y-1">
                <div className="text-sm font-medium text-[var(--color-ink)] break-all">
                  {selectedFile.name}
                </div>
                <div className="text-xs tabular-nums text-[var(--color-muted)]">
                  {bytesToSize(selectedFile.size)}
                </div>
              </div>
            ) : (
              <p className="text-sm font-medium text-[var(--color-ink)]">Drop a file here, or click to choose one</p>
            )}
          </div>

          {/* Optional File Password for Encrypted PDF / ZIP / 7z */}
          {(() => {
            const encryptedBlocked =
              response?.report?.outcome === 'disallowed' &&
              (response.report.issue_items ?? []).some(
                (item: CdrReportItem) =>
                  item.code === 'PDF-ENCRYPTED' ||
                  item.code === 'ARCH-ENCRYPTED' ||
                  item.description?.toLowerCase().includes('password') ||
                  item.description?.toLowerCase().includes('encrypted')
              );
            return (
              <div className="flex flex-wrap items-start gap-4">
                <div className="w-56">
                  <label
                    htmlFor="cdr-policy-select"
                    className="block mb-1 text-xs font-medium text-[var(--color-ink-2)]"
                  >
                    Policy
                  </label>
                  <select
                    id="cdr-policy-select"
                    value={selectedPolicy}
                    onChange={(e) => {
                      setSelectedPolicy(e.target.value);
                      // The report on the page is about the other policy.
                      setResponse(null);
                    }}
                    title={selectedPolicyObj?.description || undefined}
                    className="g-input text-xs"
                  >
                    {policyNames.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="w-64">
                  <label
                    htmlFor="cdr-file-password"
                    className="block mb-1 text-xs font-medium text-[var(--color-ink-2)]"
                  >
                    File password (optional)
                  </label>
                  <SecretInput
                    id="cdr-file-password"
                    name="file password"
                    value={filePassword}
                    onChange={(e) => setFilePassword(e.target.value)}
                    className="text-xs w-full"
                  />
                  {encryptedBlocked && (
                    <p role="alert" className="mt-1 text-[11px] text-[var(--verdict-critical)]">
                      The file is locked. Enter its password and try again.
                    </p>
                  )}
                </div>
              </div>
            );
          })()}

          {/* Action Row */}
          <div>
            <div className="flex items-center gap-2 flex-row-reverse justify-end">
              {selectedFile && (
                <button
                  type="button"
                  disabled={processing}
                  onClick={() => {
                    setSelectedFile(null);
                    setResponse(null);
                    if (fileInputRef.current) fileInputRef.current.value = '';
                  }}
                  className="g-btn-secondary"
                >
                  <X className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Clear
                </button>
              )}
              <button
                type="button"
                disabled={!selectedFile || processing}
                onClick={() => void handleClean()}
                className="g-btn-primary"
              >
                {processing ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                {processing ? 'Cleaning…' : 'Clean file'}
              </button>
            </div>
          </div>
        </div>

      </section>

      {/* Reconstruction Outcome Report */}
      {report && outcomeMeta && (
        <div className="space-y-5">
          {/* Outcome Summary Surface */}
          <section className="g-surface overflow-hidden">
            <div className="px-4 lg:px-5 py-4 flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <h2 className={`text-[13px] font-semibold ${outcomeMeta.textColor}`}>{outcomeMeta.label}</h2>
              </div>

              {/* Download Actions */}
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {response?.sanitized_base64 &&
                  (report.outcome === 'sanitised' || report.outcome === 'clean') && (
                    <button
                      type="button"
                      onClick={() =>
                        downloadBase64File(
                          response.sanitized_base64 as string,
                          report.sanitized_filename || `clean_${reportFilename}`,
                          report.mime
                        )
                      }
                      className="g-btn-primary"
                    >
                      <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                      Download clean file
                    </button>
                  )}
              </div>
            </div>

            <dl className="border-t border-[var(--color-rule)] px-4 lg:px-5 py-4 grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-3 text-xs [&_dt]:text-[11px] [&_dt]:text-[var(--color-muted)] [&_dd]:text-[var(--color-ink)]">
              <div>
                <dt>Name</dt>
                <dd className="break-all">{isRebuilt ? report.sanitized_filename : reportFilename}</dd>
              </div>
              <div>
                <dt>Size</dt>
                <dd className="tabular-nums">
                  {bytesToSize(report.original_size)}
                  {isRebuilt && ` → ${bytesToSize(report.sanitized_size)}`}
                </dd>
              </div>
              <div>
                <dt>SHA-256 before</dt>
                <dd className="flex items-center gap-1.5 min-w-0">
                  <span className="font-mono truncate" title={report.original_sha256}>
                    {report.original_sha256}
                  </span>
                  <CopyButton value={report.original_sha256} />
                </dd>
              </div>
              {isRebuilt && report.sanitized_sha256 && (
                <div>
                  <dt>SHA-256 after</dt>
                  <dd className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono truncate" title={report.sanitized_sha256}>
                      {report.sanitized_sha256}
                    </span>
                    <CopyButton value={report.sanitized_sha256} />
                  </dd>
                </div>
              )}
            </dl>
          </section>

          {/* Underline Report Tabs */}
          <div className="g-tabs" role="tablist" aria-label="Report views">
            {(
              [
                {
                  id: 'summary',
                  label: 'What changed',
                },
                { id: 'xml', label: 'XML report' },
                { id: 'json', label: 'JSON report' },
              ] as Array<{ id: ReportTab; label: string }>
            ).map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setActiveTab(tab.id)}
                  className="g-tab"
                >
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {/* Tab Panel: Summary */}
          {activeTab === 'summary' && (
            <div className="space-y-4">
              {archiveManifest && <ArchiveManifestCard manifest={archiveManifest} />}

              {archiveMembers.length > 0 && <ArchiveMembersTable members={archiveMembers} />}

              <ReportItemsTable
                title="Taken out"
                items={sanitisationItems}
              />

              <ReportItemsTable
                title="Left in, because the policy allows it"
                items={allowedItems}
              />

              <ReportItemsTable
                title="Repaired"
                items={remedyItems}
              />

              <ReportItemsTable
                title="Why it is blocked"
                items={issueItems}
              />
            </div>
          )}

          {/* Tab Panel: XML Report */}
          {activeTab === 'xml' && (
            <section className="g-surface overflow-hidden">
              <div className="g-panel-header">
                <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  XML report
                </h3>
                <div className="flex items-center gap-2">
                  <CopyButton value={response?.xml_report || ''} label="Copy XML" />
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextFile(
                        `${reportFilename}.analysis-report.xml`,
                        response?.xml_report ?? '',
                        'application/xml'
                      )
                    }
                    className="g-btn-secondary h-8"
                  >
                    Download
                  </button>
                </div>
              </div>
              <pre className="p-4 bg-[var(--color-paper-inset)] text-[11px] font-mono text-[var(--color-ink)] overflow-x-auto leading-relaxed max-h-[560px]">
                {response?.xml_report || '<!-- No XML report returned -->'}
              </pre>
            </section>
          )}

          {/* Tab Panel: JSON Report */}
          {activeTab === 'json' && (
            <section className="g-surface overflow-hidden">
              <div className="g-panel-header">
                <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  JSON report
                </h3>
                <div className="flex items-center gap-2">
                  <CopyButton value={JSON.stringify(report, null, 2)} label="Copy JSON" />
                  <button
                    type="button"
                    onClick={() => downloadJsonFile(`${reportFilename}.analysis-report.json`, report)}
                    className="g-btn-secondary h-8"
                  >
                    Download
                  </button>
                </div>
              </div>
              <pre className="p-4 bg-[var(--color-paper-inset)] text-[11px] font-mono text-[var(--color-ink)] overflow-x-auto leading-relaxed max-h-[560px]">
                {JSON.stringify(report, null, 2)}
              </pre>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
