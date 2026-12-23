import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Ban,
  CheckCircle2,
  Code2,
  Download,
  Eye,
  EyeOff,
  FileCode,
  KeyRound,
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
import { bytesToSize, downloadJsonFile, truncateHash } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { CopyButton } from '../components/CopyButton';

type ReportTab = 'summary' | 'xml' | 'json';

const FALLBACK_POLICIES = ['default', 'strict', 'permissive'];

const ACCEPTED_EXTENSIONS =
  '.docx,.docm,.xlsx,.xlsm,.pptx,.pptm,.dotx,.dotm,.xltx,.xltm,.potx,.potm,.ppsx,.ppsm,.vsdx,.vsdm,.vstx,.vstm,.vssx,.vssm,.odt,.ods,.odp,.doc,.xls,.ppt,.msg,.rtf,.pdf,.epub,.html,.htm,.xhtml,.xml,.svg,.svgz,.jpg,.jpeg,.png,.gif,.bmp,.webp,.tif,.tiff,.ico,.qoi,.tga,.pnm,.ppm,.zip,.tar,.gz,.tgz,.7z,.bz2,.xz,.zst,.eml,.ics,.vcf,.csv,.tsv,.json,.txt,.md,.log';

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
        label: 'Sanitised',
        headline: 'Active content removed and file rebuilt',
        dotColor: 'var(--color-teal)',
        textColor: 'text-[var(--color-teal)]',
      };
    case 'clean':
      return {
        label: 'Clean',
        headline: 'File verified structurally clean',
        dotColor: 'var(--verdict-safe)',
        textColor: 'text-[var(--verdict-safe)]',
      };
    case 'disallowed':
      return {
        label: 'Disallowed',
        headline: 'File blocked by active CDR policy',
        dotColor: 'var(--verdict-critical)',
        textColor: 'text-[var(--verdict-critical)]',
      };
    default:
      return {
        label: 'Unsupported',
        headline: 'Format not supported for structural reconstruction',
        dotColor: 'var(--verdict-suspicious)',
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
  subtitle,
  items,
  emptyText,
}: {
  title: string;
  subtitle: string;
  items: CdrReportItem[];
  emptyText: string;
}) {
  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header">
        <div className="min-w-0">
          <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
            {title}
          </h3>
          <p className="text-xs text-[var(--color-muted)]">{subtitle}</p>
        </div>
        <span className="text-xs tabular-nums text-[var(--color-muted)] shrink-0">
          {items.length}
        </span>
      </div>

      {items.length > 0 ? (
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium whitespace-nowrap">ID</th>
                <th className="px-4 py-2 font-medium whitespace-nowrap">Code</th>
                <th className="px-4 py-2 font-medium whitespace-nowrap">Severity</th>
                <th className="px-4 py-2 font-medium">Location</th>
                <th className="px-4 py-2 font-medium">Description</th>
                <th className="px-4 py-2 font-medium text-right whitespace-nowrap">Count</th>
                <th className="px-4 py-2 font-medium text-right whitespace-nowrap">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {items.map((item, idx) => {
                const severity = item.severity || item.risk_level || 'info';
                const sevMeta = getSeverityMeta(severity);
                const action = item.action || item.action_taken;
                const count = item.instance_count ?? item.count;
                return (
                  <tr key={`${item.item_id ?? ''}-${item.code}-${item.location}-${idx}`} className="g-row-hover">
                    <td className="px-4 py-2.5 font-mono text-[11px] tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                      {item.item_id !== undefined && item.item_id > 0 ? `#${item.item_id}` : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-[11px] font-medium text-[var(--color-ink)] whitespace-nowrap">
                      {item.code || '—'}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium capitalize ${sevMeta.textColor}`}>
                        <span
                          className="w-1.5 h-1.5 rounded-full shrink-0"
                          style={{ backgroundColor: sevMeta.dotColor }}
                        />
                        {severity}
                      </span>
                    </td>
                    <td
                      className="px-4 py-2.5 text-[11px] text-[var(--color-ink-2)] max-w-[220px] truncate"
                      title={item.location}
                    >
                      {item.location || '—'}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)] leading-relaxed">
                      {item.description}
                    </td>
                    <td className="px-4 py-2.5 text-right text-[11px] tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
                      {count !== undefined ? `×${count}` : '×1'}
                    </td>
                    <td className="px-4 py-2.5 text-right text-[11px] text-[var(--color-muted)] whitespace-nowrap">
                      {action ? formatSnakeLabel(action) : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="px-4 py-5 text-xs text-[var(--color-muted)]">{emptyText}</div>
      )}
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
          <p className="text-xs text-[var(--color-muted)]">
            Rebuilt entries, path normalisations, and blocked members.
          </p>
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
                        <div className="flex items-center gap-2 shrink-0 text-[11px] text-[var(--color-muted)]">
                          {entry.file_type && <span>{entry.file_type}</span>}
                          {typeof entry.sanitized_size === 'number' ? (
                            <span className="tabular-nums">
                              {bytesToSize(entry.sanitized_size)}
                            </span>
                          ) : typeof entry.size === 'number' ? (
                            <span className="tabular-nums">
                              {bytesToSize(entry.size)}
                            </span>
                          ) : null}
                        </div>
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
                      {entry.placeholder && (
                        <div className="text-[11px] text-[var(--color-muted)]">
                          Placeholder written: <span className="font-medium text-[var(--color-ink-2)]">{entry.placeholder}</span>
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
            Archive members
          </h3>
          <p className="text-xs text-[var(--color-muted)]">
            Recursive reconstruction results per archive entry.
          </p>
        </div>
        <span className="text-xs tabular-nums text-[var(--color-muted)] shrink-0">
          {members.length} files
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left border-collapse">
          <thead>
            <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
              <th className="px-4 py-2 font-medium">Member path</th>
              <th className="px-4 py-2 font-medium">Engine / type</th>
              <th className="px-4 py-2 font-medium">Outcome</th>
              <th className="px-4 py-2 font-medium text-right">Size (orig → clean)</th>
              <th className="px-4 py-2 font-medium text-right">Sanitised / issues</th>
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
                    {m.engine || m.file_type || m.mime || '—'}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${meta.textColor}`}>
                      <span
                        className="w-1.5 h-1.5 rounded-full shrink-0"
                        style={{ backgroundColor: meta.dotColor }}
                      />
                      {meta.label}
                    </span>
                    {m.action_taken && (
                      <span className="ml-2 text-[11px] text-[var(--color-muted)]">
                        {m.action_taken}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-right text-[11px] tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
                    {bytesToSize(m.original_size)} → {bytesToSize(m.sanitized_size)}
                  </td>
                  <td className="px-4 py-2.5 text-right text-[11px] tabular-nums whitespace-nowrap">
                    <span className={sanCount > 0 ? 'text-[var(--color-teal)] font-medium' : 'text-[var(--color-muted)]'}>
                      {sanCount}
                    </span>
                    <span className="text-[var(--color-rule-strong)] mx-1">/</span>
                    <span className={issCount > 0 ? 'text-[var(--verdict-critical)] font-medium' : 'text-[var(--color-muted)]'}>
                      {issCount}
                    </span>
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
  const [selectedPolicy, setSelectedPolicy] = useState('default');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [filePassword, setFilePassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [processing, setProcessing] = useState(false);
  const [activeStage, setActiveStage] = useState<number>(-1);
  const [clientElapsedMs, setClientElapsedMs] = useState<number | null>(null);
  const [response, setResponse] = useState<CdrProtectResponse | null>(null);
  const [activeTab, setActiveTab] = useState<ReportTab>('summary');

  const loadPolicies = useCallback(async () => {
    try {
      const raw = await cdrApi.listPolicies();
      const list = normalizePolicyList(raw);
      if (list.length > 0) {
        setPolicies(list);
        if (!list.some((p) => p.name === selectedPolicy)) {
          setSelectedPolicy(list[0].name);
        }
      }
    } catch {
      // Fallback policy names remain usable if policy list endpoint is temporarily unavailable
    }
  }, [selectedPolicy]);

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
    setActiveStage(-1);
    setClientElapsedMs(null);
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
    setActiveStage(0);

    const startedAt = performance.now();
    const t1 = window.setTimeout(() => setActiveStage((s) => (s < 1 ? 1 : s)), 120);
    const t2 = window.setTimeout(() => setActiveStage((s) => (s < 2 ? 2 : s)), 280);

    try {
      const res = await cdrApi.protectFile(selectedFile, selectedPolicy, filePassword);
      const elapsed = Math.max(1, Math.round(performance.now() - startedAt));
      setClientElapsedMs(elapsed);
      setResponse(res);
      setActiveStage(4);

      const outcome = res.report?.outcome;
      const origName = res.report?.filename || res.report?.original_filename || selectedFile.name;
      if (outcome === 'sanitised') {
        toast.success(
          `Rebuilt "${res.report.sanitized_filename}" safely (${res.report.sanitisation_items?.length ?? 0} threat elements removed)`
        );
      } else if (outcome === 'clean') {
        toast.success(`Verified "${origName}" clean — ready for delivery`);
      } else if (outcome === 'disallowed') {
        toast.error(`File disallowed by "${selectedPolicy}" CDR policy`);
      } else {
        toast.info('Format is not supported by structural CDR');
      }
    } catch (err) {
      setActiveStage(-1);
      toast.error(err instanceof Error ? err.message : 'CDR rebuild request failed');
    } finally {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
      setProcessing(false);
    }
  };

  const report: CdrAnalysisReport | null = response?.report ?? null;
  const sanitisationItems = report?.sanitisation_items ?? [];
  const allowedItems = report?.allowed_items ?? [];
  const remedyItems = report?.remedy_items ?? [];
  const issueItems = report?.issue_items ?? [];
  const contentItems = report?.content_items ?? [];
  const archiveMembers = report?.archive_members ?? [];
  const archiveManifest = report?.archive_manifest ?? null;

  const elapsedMs = report?.processing_time_ms ?? report?.elapsed_ms ?? clientElapsedMs;
  const sizeDelta = report ? report.sanitized_size - report.original_size : 0;
  const reportFilename = report?.filename || report?.original_filename || 'cdr';

  const pipelineStages = [
    { key: 'inspect', label: 'Inspect', detail: 'Parse structure & format' },
    { key: 'sanitise', label: 'Sanitise', detail: 'Apply policy rules' },
    { key: 'rebuild', label: 'Rebuild', detail: 'Reconstruct clean output' },
    { key: 'deliver', label: 'Deliver', detail: 'Emit file & audit ledger' },
  ];

  const getStageState = (idx: number): 'idle' | 'active' | 'done' | 'blocked' => {
    if (processing) {
      if (idx < activeStage) return 'done';
      if (idx === activeStage) return 'active';
      return 'idle';
    }
    if (!report) return 'idle';
    if (report.outcome === 'disallowed') {
      if (idx === 0) return 'done';
      if (idx === 1) return 'blocked';
      return 'idle';
    }
    if (report.outcome === 'unsupported') {
      if (idx === 0) return 'done';
      return 'idle';
    }
    return 'done';
  };

  const outcomeMeta = report ? getOutcomeMeta(report.outcome) : null;

  const resultCodeDisplay =
    report?.result_code !== undefined
      ? report.result_label
        ? `${report.result_code} · ${report.result_label}`
        : String(report.result_code)
      : report?.result_label || outcomeMeta?.label || '—';

  const complexityDisplay =
    typeof report?.complexity_level === 'number' && Number.isFinite(report.complexity_level)
      ? report.complexity_level.toFixed(2)
      : '—';

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Clean file
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Strip active content and rebuild files by policy.
          </p>
        </div>

        <Link to="/manage/policies" className="g-btn-secondary shrink-0">
          <SlidersHorizontal className="w-3.5 h-3.5" strokeWidth={1.75} />
          Manage policies
        </Link>
      </div>

      {/* File Sanitization Workbench */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            File sanitization
          </h2>

          <div className="flex flex-wrap items-center gap-2">
            <label
              htmlFor="cdr-policy-select"
              className="text-xs font-medium text-[var(--color-muted)]"
            >
              Policy
            </label>
            <select
              id="cdr-policy-select"
              value={selectedPolicy}
              onChange={(e) => setSelectedPolicy(e.target.value)}
              className="g-input h-8 w-auto min-w-[160px] text-xs font-medium"
            >
              {policyNames.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="p-4 lg:p-5 space-y-4">
          {selectedPolicyObj?.description && (
            <div className="flex items-center justify-between gap-3 pb-3 border-b border-[var(--color-rule)] text-xs">
              <span className="text-[var(--color-ink-2)] truncate">
                <span className="font-medium text-[var(--color-ink)]">{selectedPolicyObj.name}</span>
                {' — '}
                {selectedPolicyObj.description}
              </span>
              <Link
                to={`/manage/policies?policy=${encodeURIComponent(selectedPolicyObj.name)}`}
                className="text-xs font-medium text-[var(--color-link)] hover:underline whitespace-nowrap shrink-0"
              >
                Inspect rules
              </Link>
            </div>
          )}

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
                  {bytesToSize(selectedFile.size)} · {selectedFile.type || 'application/octet-stream'}
                </div>
              </div>
            ) : (
              <div className="space-y-1">
                <p className="text-sm font-medium text-[var(--color-ink)]">
                  Drop a file here, or click to browse
                </p>
                <p className="text-xs text-[var(--color-muted)]">
                  PDF, Office, Visio, OLE2, EPUB, HTML/SVG, images, and ZIP/7z/TAR archives (85 extensions).
                </p>
              </div>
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
              <div
                className={`rounded-[var(--radius-sm)] border p-3 ${
                  encryptedBlocked
                    ? 'border-[var(--color-focus)] bg-[var(--color-paper-2)]'
                    : 'border-[var(--color-rule)] bg-[var(--color-paper-inset)]'
                }`}
              >
                <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 justify-between">
                  <div className="flex items-center gap-2 min-w-0">
                    <KeyRound className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
                    <label
                      htmlFor="cdr-file-password"
                      className="text-xs font-medium text-[var(--color-ink)] whitespace-nowrap"
                    >
                      File password (optional)
                    </label>
                    <span className="text-xs text-[var(--color-muted)] truncate">
                      {encryptedBlocked
                        ? 'File is encrypted — enter password and re-run to decrypt & disarm in memory.'
                        : 'Used only in memory to unlock password-protected PDF, ZIP, or 7z files; never stored.'}
                    </span>
                  </div>
                  <div className="relative flex items-center sm:w-64 shrink-0">
                    <input
                      id="cdr-file-password"
                      type={showPassword ? 'text' : 'password'}
                      value={filePassword}
                      onChange={(e) => setFilePassword(e.target.value)}
                      autoComplete="off"
                      placeholder="Enter document or archive password"
                      className="g-input h-8 pr-8 text-xs w-full"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-2 text-[var(--color-muted)] hover:text-[var(--color-ink)]"
                      aria-label={showPassword ? 'Hide file password' : 'Show file password'}
                    >
                      {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
              </div>
            );
          })()}

          {/* Action Row */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-[var(--color-muted)]">
              {selectedFile ? (
                <span>
                  Ready to apply <span className="font-medium text-[var(--color-ink)]">{selectedPolicy}</span> policy to{' '}
                  <span className="font-medium text-[var(--color-ink)]">{selectedFile.name}</span>.
                </span>
              ) : (
                <span>Select a file to rebuild with the active policy.</span>
              )}
            </div>

            <div className="flex items-center gap-2">
              {selectedFile && (
                <button
                  type="button"
                  disabled={processing}
                  onClick={() => {
                    setSelectedFile(null);
                    setResponse(null);
                    setActiveStage(-1);
                    setClientElapsedMs(null);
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
                {processing ? 'Rebuilding…' : 'Clean & rebuild'}
              </button>
            </div>
          </div>
        </div>

        {/* 4-Stage CDR Pipeline Indicator */}
        <div className="border-t border-[var(--color-rule)]">
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[var(--color-rule)]">
            {pipelineStages.map((stage, idx) => {
              const state = getStageState(idx);
              return (
                <div key={stage.key} className="px-4 py-3 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`w-5 h-5 rounded-full border text-[11px] font-medium flex items-center justify-center shrink-0 tabular-nums ${
                        state === 'done'
                          ? 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]'
                          : state === 'active'
                            ? 'border-[var(--color-focus)] bg-[var(--color-accent-soft)] text-[var(--color-ink)]'
                            : state === 'blocked'
                              ? 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
                              : 'border-[var(--color-rule)] text-[var(--color-muted)]'
                      }`}
                    >
                      {state === 'done' ? (
                        <CheckCircle2 className="w-3 h-3" strokeWidth={2} />
                      ) : state === 'active' ? (
                        <Loader2 className="w-3 h-3 animate-spin" strokeWidth={2} />
                      ) : state === 'blocked' ? (
                        <Ban className="w-3 h-3" strokeWidth={2} />
                      ) : (
                        idx + 1
                      )}
                    </span>
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-[var(--color-ink)]">
                        {stage.label}
                      </div>
                      <div className="text-[11px] text-[var(--color-muted)] truncate">
                        {stage.detail}
                      </div>
                    </div>
                  </div>

                  {idx === pipelineStages.length - 1 && elapsedMs !== null && (
                    <span className="text-xs font-medium tabular-nums text-[var(--color-teal)] shrink-0">
                      {elapsedMs} ms
                    </span>
                  )}
                </div>
              );
            })}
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
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${outcomeMeta.textColor}`}>
                    <span
                      className="w-2 h-2 rounded-full shrink-0"
                      style={{ backgroundColor: outcomeMeta.dotColor }}
                    />
                    {outcomeMeta.label}
                  </span>
                  <span className="text-[var(--color-rule-strong)]">·</span>
                  <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                    {outcomeMeta.headline}
                  </h2>
                </div>
                <p className="text-xs text-[var(--color-muted)] mt-1">
                  Policy <span className="font-medium text-[var(--color-ink-2)]">{report.policy_name}</span> · Engine{' '}
                  <span className="font-medium text-[var(--color-ink-2)]">{report.engine}</span> ·{' '}
                  <span className="tabular-nums">
                    {sanitisationItems.length} sanitised, {allowedItems.length} allowed, {remedyItems.length} remedies, {issueItems.length} issues
                  </span>
                </p>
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
                {report.outcome === 'disallowed' && (
                  <span className="inline-flex items-center gap-1.5 px-2.5 h-8 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] text-xs font-medium">
                    <Ban className="w-3.5 h-3.5" strokeWidth={1.75} />
                    Blocked — download disabled
                  </span>
                )}
                {report.outcome === 'unsupported' && (
                  <span className="inline-flex items-center gap-1.5 px-2.5 h-8 rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] text-xs font-medium">
                    Unsupported — not rebuilt
                  </span>
                )}
                {response?.xml_report && (
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextFile(
                        `${reportFilename}.analysis-report.xml`,
                        response.xml_report,
                        'application/xml'
                      )
                    }
                    className="g-btn-secondary"
                  >
                    <FileCode className="w-3.5 h-3.5" strokeWidth={1.75} />
                    XML report
                  </button>
                )}
                <button
                  type="button"
                  onClick={() =>
                    downloadJsonFile(`${reportFilename}.analysis-report.json`, report)
                  }
                  className="g-btn-secondary"
                >
                  <Code2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                  JSON report
                </button>
              </div>
            </div>

            {/* Row 1: Original → Reconstructed Telemetry Diff Strip */}
            <div className="border-t border-[var(--color-rule)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)]">
              <div className="px-4 py-3">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Size (original → rebuilt)
                </div>
                <div className="mt-1 text-sm font-semibold tabular-nums text-[var(--color-ink)]">
                  {bytesToSize(report.original_size)} → {bytesToSize(report.sanitized_size)}
                </div>
                <div className="text-[11px] tabular-nums text-[var(--color-muted)] mt-0.5">
                  Delta: {sizeDelta > 0 ? `+${bytesToSize(sizeDelta)}` : sizeDelta < 0 ? `-${bytesToSize(Math.abs(sizeDelta))}` : '0 B'}
                </div>
              </div>

              <div className="px-4 py-3">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Rebuilt output &amp; MIME
                </div>
                <div
                  className={`mt-1 text-xs font-medium truncate ${
                    report.outcome === 'disallowed'
                      ? 'text-[var(--verdict-critical)]'
                      : report.outcome === 'unsupported'
                        ? 'text-[var(--verdict-suspicious)]'
                        : 'text-[var(--color-ink)]'
                  }`}
                  title={
                    report.outcome === 'disallowed'
                      ? 'Blocked by CDR policy'
                      : report.outcome === 'unsupported'
                        ? 'Not rebuilt (unsupported format)'
                        : report.sanitized_filename
                  }
                >
                  {report.outcome === 'disallowed'
                    ? 'None (blocked by policy)'
                    : report.outcome === 'unsupported'
                      ? 'Not rebuilt (unsupported)'
                      : report.sanitized_filename || '—'}
                </div>
                <div className="text-[11px] text-[var(--color-muted)] truncate mt-0.5" title={report.mime}>
                  {report.mime || 'application/octet-stream'}
                </div>
              </div>

              <div className="px-4 py-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-[var(--color-muted)]">
                    Original SHA-256
                  </span>
                  {report.original_sha256 && <CopyButton value={report.original_sha256} />}
                </div>
                <div className="mt-1 font-mono text-xs tabular-nums text-[var(--color-ink-2)] truncate" title={report.original_sha256}>
                  {truncateHash(report.original_sha256, 22)}
                </div>
                <div className="text-[11px] tabular-nums text-[var(--color-muted)] mt-0.5">
                  Elapsed: {elapsedMs ?? 0} ms
                </div>
              </div>

              <div className="px-4 py-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-[var(--color-muted)]">
                    Rebuilt SHA-256
                  </span>
                  {(report.outcome === 'sanitised' || report.outcome === 'clean') &&
                    report.sanitized_sha256 && <CopyButton value={report.sanitized_sha256} />}
                </div>
                <div
                  className={`mt-1 font-mono text-xs tabular-nums truncate ${
                    report.outcome === 'disallowed'
                      ? 'text-[var(--verdict-critical)]'
                      : report.outcome === 'unsupported'
                        ? 'text-[var(--verdict-suspicious)]'
                        : 'text-[var(--color-teal)]'
                  }`}
                  title={
                    report.outcome === 'sanitised' || report.outcome === 'clean'
                      ? report.sanitized_sha256 || ''
                      : ''
                  }
                >
                  {report.outcome === 'disallowed'
                    ? 'None (blocked)'
                    : report.outcome === 'unsupported'
                      ? 'Not rebuilt (unsupported)'
                      : report.sanitized_sha256
                        ? truncateHash(report.sanitized_sha256, 22)
                        : 'None (blocked)'}
                </div>
                <div className="text-[11px] text-[var(--color-muted)] mt-0.5">
                  {report.outcome === 'disallowed'
                    ? 'No output emitted (disallowed)'
                    : report.outcome === 'unsupported'
                      ? 'Not rebuilt (unsupported)'
                      : report.sanitized_sha256 && report.sanitized_sha256 !== report.original_sha256
                        ? 'Digest changed (reconstructed)'
                        : report.outcome === 'clean' && report.sanitized_sha256
                          ? 'Digest identical (clean)'
                          : 'No output emitted'}
                </div>
              </div>
            </div>

            {/* Row 2: Reconstruction Metadata Strip */}
            <div className="border-t border-[var(--color-rule)] grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 sm:divide-x divide-[var(--color-rule)]">
              <div className="px-4 py-2.5">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Result code
                </div>
                <div className="mt-0.5 text-xs font-medium tabular-nums text-[var(--color-ink)]">
                  {resultCodeDisplay}
                </div>
              </div>

              <div className="px-4 py-2.5">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Complexity
                </div>
                <div className="mt-0.5 text-xs font-medium tabular-nums text-[var(--color-ink)]">
                  {complexityDisplay}
                </div>
              </div>

              <div className="px-4 py-2.5">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Applied policy
                </div>
                <div className="mt-0.5 text-xs font-medium text-[var(--color-ink)] truncate">
                  {report.policy_name}
                  {report.applied_policy_source && (
                    <span className="ml-1.5 font-normal text-[var(--color-muted)]">
                      ({formatSnakeLabel(report.applied_policy_source)})
                    </span>
                  )}
                </div>
              </div>

              <div className="px-4 py-2.5">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Detection method
                </div>
                <div className="mt-0.5 text-xs font-medium text-[var(--color-ink)] truncate">
                  {formatSnakeLabel(report.file_type_detection_method)}
                  {report.file_type && (
                    <span className="ml-1.5 font-normal text-[var(--color-muted)]">
                      ({report.file_type})
                    </span>
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* Underline Report Tabs */}
          <div className="g-tabs" role="tablist" aria-label="Report views">
            {(
              [
                {
                  id: 'summary',
                  label: 'Summary',
                  count:
                    sanitisationItems.length +
                    allowedItems.length +
                    remedyItems.length +
                    issueItems.length +
                    contentItems.length +
                    archiveMembers.length,
                },
                { id: 'xml', label: 'XML report' },
                { id: 'json', label: 'JSON report' },
              ] as Array<{ id: ReportTab; label: string; count?: number }>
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
                  {tab.count !== undefined && (
                    <span className="g-tab-count">{tab.count}</span>
                  )}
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
                title="Sanitisation items"
                subtitle="Active threats, macros, scripts, or external references removed."
                items={sanitisationItems}
                emptyText="No active threat elements required sanitisation."
              />

              <ReportItemsTable
                title="Allowed items"
                subtitle="Constructs explicitly permitted by the active policy."
                items={allowedItems}
                emptyText="No policy-allowed constructs recorded."
              />

              <ReportItemsTable
                title="Remedy items"
                subtitle="Structural repairs, metadata stripping, or format normalizations."
                items={remedyItems}
                emptyText="No structural remedies were required."
              />

              <ReportItemsTable
                title="Issue items"
                subtitle="Policy violations, malformed structures, or blocked elements."
                items={issueItems}
                emptyText="No policy violations or structural issues recorded."
              />

              <ReportItemsTable
                title="Content items"
                subtitle="Structural content elements inspected inside the file."
                items={contentItems}
                emptyText="No additional structural content items reported."
              />
            </div>
          )}

          {/* Tab Panel: XML Report */}
          {activeTab === 'xml' && (
            <section className="g-surface overflow-hidden">
              <div className="g-panel-header">
                <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                  XML analysis report
                </h3>
                <div className="flex items-center gap-2">
                  <CopyButton value={response?.xml_report || ''} label="Copy XML" />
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
                  JSON analysis report
                </h3>
                <div className="flex items-center gap-2">
                  <CopyButton value={JSON.stringify(report, null, 2)} label="Copy JSON" />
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
