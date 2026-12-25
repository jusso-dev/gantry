import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  ArrowRight,
  Binary,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileCode2,
  FileText,
  Info,
  Layers,
  Loader2,
  Package,
  Search,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { fileApi, listApi } from '../api/client';
import type {
  AnalysisError,
  AnalysisResult,
  CdrReport,
  FileHexResponse,
  FileInfo,
  FileStringsResponse,
} from '../api/types';
import { bytesToSize, formatRelativeTime, getFileTypeLabel } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { CopyButton } from './CopyButton';
import { EntropyBar } from './Charts';
import { Modal } from './Modal';
import { ResultSectionRenderer } from './ResultSectionRenderer';
import { SafeText } from './SafeText';
import { VerdictBadge } from './VerdictBadge';
import { Field } from './Field';

type InspectorTab = 'results' | 'text' | 'hex' | 'strings' | 'errors';

function cdrSeverityTokens(severity: string): { fg: string; bg: string; rule: string } {
  switch (severity.toLowerCase()) {
    case 'critical':
      return {
        fg: 'var(--verdict-critical)',
        bg: 'var(--verdict-critical-bg)',
        rule: 'var(--verdict-critical-rule)',
      };
    case 'high':
      return {
        fg: 'var(--verdict-malicious)',
        bg: 'var(--verdict-malicious-bg)',
        rule: 'var(--verdict-malicious-rule)',
      };
    case 'medium':
      return {
        fg: 'var(--verdict-suspicious)',
        bg: 'var(--verdict-suspicious-bg)',
        rule: 'var(--verdict-suspicious-rule)',
      };
    default:
      return {
        fg: 'var(--verdict-info)',
        bg: 'var(--verdict-info-bg)',
        rule: 'var(--verdict-info-rule)',
      };
  }
}

function normalizeResult(res: AnalysisResult) {
  const serviceName = res.service_name || res.response?.service_name || 'Unknown Service';
  const serviceVersion = res.service_version || res.response?.service_version || '';
  const score = typeof res.score === 'number' ? res.score : res.result?.score ?? 0;
  const sections = res.sections ?? res.result?.sections ?? [];
  const extracted = res.extracted ?? res.response?.extracted ?? [];
  const supplementary = res.supplementary ?? res.response?.supplementary ?? [];
  return { serviceName, serviceVersion, score, sections, extracted, supplementary };
}

function ServiceResultCard({
  result,
  onSelectFile,
}: {
  result: AnalysisResult;
  onSelectFile?: (sha256: string) => void;
}) {
  const norm = normalizeResult(result);
  const isEmpty =
    norm.score === 0 &&
    norm.sections.length === 0 &&
    norm.extracted.length === 0 &&
    norm.supplementary.length === 0;
  const [open, setOpen] = useState(!isEmpty);

  return (
    <section className="g-surface overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 bg-[var(--color-paper-2)] g-row-hover text-left cursor-pointer"
      >
        <div className="flex items-center gap-2 min-w-0">
          {open ? (
            <ChevronDown className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" />
          )}
          <span className="font-semibold text-xs text-[var(--color-ink)] truncate">
            {norm.serviceName}
          </span>
          {norm.serviceVersion && (
            <span className="text-[11px] tabular-nums text-[var(--color-muted)] shrink-0">
              v{norm.serviceVersion}
            </span>
          )}
          <VerdictBadge score={norm.score} compact />
        </div>
        <div className="flex items-center gap-3 text-[11px] tabular-nums text-[var(--color-muted)] shrink-0">
          <span>
            {norm.sections.length} {norm.sections.length === 1 ? 'section' : 'sections'}
          </span>
          {norm.extracted.length > 0 && (
            <span style={{ color: 'var(--color-accent)' }}>
              +{norm.extracted.length} extracted
            </span>
          )}
        </div>
      </button>

      {open && (
        <div className="border-t border-[var(--color-rule)] bg-[var(--color-paper-2)]">
          {norm.sections.length === 0 ? (
            <p className="px-4 py-3 text-xs text-[var(--color-muted)]">
              No result sections emitted.
            </p>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {norm.sections.map((sec, idx) => (
                <ResultSectionRenderer key={idx} section={sec} />
              ))}
            </div>
          )}

          {norm.extracted.length > 0 && (
            <div className="border-t border-[var(--color-rule)] bg-[var(--color-paper-inset)]">
              <div className="px-4 py-2 border-b border-[var(--color-rule)] text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
                Extracted Files ({norm.extracted.length})
              </div>
              <div className="divide-y divide-[var(--color-rule)]">
                {norm.extracted.map((f, idx) => (
                  <div
                    key={`${f.sha256}-${idx}`}
                    className="flex items-center justify-between gap-3 px-4 py-2 text-xs g-row-hover"
                  >
                    <button
                      type="button"
                      onClick={() => onSelectFile?.(f.sha256)}
                      className="text-left font-medium hover:underline truncate cursor-pointer"
                      style={{ color: 'var(--color-accent)' }}
                    >
                      {f.name}
                    </button>
                    <span className="text-[11px] text-[var(--color-muted)] truncate max-w-xs hidden md:inline">
                      {f.description}
                    </span>
                    <span className="font-mono text-[11px] text-[var(--color-muted)] shrink-0">
                      {f.sha256.slice(0, 12)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {norm.supplementary.length > 0 && (
            <div className="border-t border-[var(--color-rule)] bg-[var(--color-paper-inset)]">
              <div className="px-4 py-2 border-b border-[var(--color-rule)] text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
                Supplementary Artifacts ({norm.supplementary.length})
              </div>
              <div className="divide-y divide-[var(--color-rule)]">
                {norm.supplementary.map((f, idx) => (
                  <div
                    key={`${f.sha256}-${idx}`}
                    className="flex items-center justify-between gap-3 px-4 py-2 text-xs"
                  >
                    <span className="font-medium text-[var(--color-ink-2)] truncate">
                      {f.name}
                    </span>
                    <a
                      href={fileApi.downloadUrl(f.sha256, 'raw', f.name)}
                      className="inline-flex items-center gap-1 text-xs font-medium hover:underline shrink-0 whitespace-nowrap"
                      style={{ color: 'var(--color-accent)' }}
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download
                    </a>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export function FileInspector({
  sha256,
  fileName,
  fileInfo,
  results,
  errors,
  onSelectFile,
}: {
  sha256: string;
  fileName?: string;
  fileInfo?: FileInfo;
  results: AnalysisResult[];
  errors: AnalysisError[];
  onSelectFile?: (sha256: string) => void;
}) {
  const toast = useToast();
  // Adding to the badlist/safelist is admin-only on the server.
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const [tab, setTab] = useState<InspectorTab>('results');

  // Hex state
  const [hexOffset, setHexOffset] = useState(0);
  const [hexData, setHexData] = useState<FileHexResponse | null>(null);
  const [hexLoading, setHexLoading] = useState(false);

  // Strings state
  const [minLen, setMinLen] = useState(4);
  const [stringFilter, setStringFilter] = useState('');
  const [stringsData, setStringsData] = useState<FileStringsResponse | null>(null);
  const [stringsLoading, setStringsLoading] = useState(false);

  // Badlist/Safelist modal
  const [listModal, setListModal] = useState<'badlist' | 'safelist' | null>(null);
  const [listReason, setListReason] = useState('');
  const [listBusy, setListBusy] = useState(false);

  // CDR Disarm preview modal
  const [cdrOpen, setCdrOpen] = useState(false);
  const [cdrLoading, setCdrLoading] = useState(false);
  const [cdrReport, setCdrReport] = useState<CdrReport | null>(null);
  const [cdrError, setCdrError] = useState<string | null>(null);

  // Reset sub-viewer caches when switching files
  useEffect(() => {
    setHexOffset(0);
    setHexData(null);
    setStringsData(null);
    setCdrOpen(false);
    setCdrReport(null);
    setCdrError(null);
  }, [sha256]);

  useEffect(() => {
    if (tab !== 'hex') return;
    let active = true;
    setHexLoading(true);
    fileApi
      .hex(sha256, hexOffset, 2048)
      .then((res) => {
        if (active) setHexData(res);
      })
      .catch((err) => {
        if (active) toast.error(err instanceof Error ? err.message : 'Failed to load hex dump');
      })
      .finally(() => {
        if (active) setHexLoading(false);
      });
    return () => {
      active = false;
    };
  }, [tab, sha256, hexOffset, toast]);

  useEffect(() => {
    if (tab !== 'strings') return;
    let active = true;
    setStringsLoading(true);
    fileApi
      .strings(sha256, minLen, 1000)
      .then((res) => {
        if (active) setStringsData(res);
      })
      .catch((err) => {
        if (active) toast.error(err instanceof Error ? err.message : 'Failed to extract strings');
      })
      .finally(() => {
        if (active) setStringsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [tab, sha256, minLen, toast]);

  const sortedResults = useMemo(() => {
    return [...results].sort((a, b) => {
      const sa = normalizeResult(a).score;
      const sb = normalizeResult(b).score;
      if (sb !== sa) return sb - sa;
      return normalizeResult(a).serviceName.localeCompare(normalizeResult(b).serviceName);
    });
  }, [results]);

  const filteredStrings = useMemo(() => {
    const items = stringsData?.strings ?? [];
    if (!stringFilter.trim()) return items;
    const q = stringFilter.toLowerCase();
    return items.filter((s) => s.value.toLowerCase().includes(q));
  }, [stringsData, stringFilter]);

  const handleAddToList = async () => {
    if (!listModal) return;
    setListBusy(true);
    try {
      await listApi.add(listModal, {
        entry_type: 'file',
        type: 'file',
        hashes: {
          sha256,
          sha1: fileInfo?.sha1,
          md5: fileInfo?.md5,
          ssdeep: fileInfo?.ssdeep,
        },
        sources: [
          {
            name: 'analyst',
            type: 'user',
            reason: [
              listReason.trim() || `Added from file inspector (${fileName || sha256.slice(0, 12)})`,
            ],
          },
        ],
        enabled: true,
      });
      toast.success(`Added ${sha256.slice(0, 12)}… to ${listModal}`);
      setListModal(null);
      setListReason('');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to add to ${listModal}`);
    } finally {
      setListBusy(false);
    }
  };

  const handleOpenCdr = async () => {
    setCdrOpen(true);
    setCdrLoading(true);
    setCdrError(null);
    setCdrReport(null);
    try {
      const report = await fileApi.disarmInfo(sha256, fileName);
      setCdrReport(report);
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : 'Failed to analyze file for CDR disarmament';
      setCdrError(msg);
      toast.error(msg);
    } finally {
      setCdrLoading(false);
    }
  };

  const fileType = getFileTypeLabel(fileInfo);
  const totalScore = sortedResults.reduce((acc, r) => acc + normalizeResult(r).score, 0);

  const cdrDisallowed = Boolean(
    cdrReport &&
      (cdrReport.disallowed ||
        (cdrReport.supported && cdrReport.original_size > 0 && cdrReport.sanitized_size === 0))
  );
  const cdrUnsupported = Boolean(cdrReport && !cdrReport.supported);
  const cdrCanDownloadClean = Boolean(
    cdrReport &&
      cdrReport.supported &&
      !cdrDisallowed &&
      (cdrReport.sanitized_size > 0 || cdrReport.original_size === 0)
  );

  const hashRows = [
    { label: 'SHA256', value: sha256, copy: true },
    ...(fileInfo?.sha1 ? [{ label: 'SHA1', value: fileInfo.sha1, copy: true }] : []),
    ...(fileInfo?.md5 ? [{ label: 'MD5', value: fileInfo.md5, copy: true }] : []),
    ...(fileInfo?.ssdeep ? [{ label: 'SSDEEP', value: fileInfo.ssdeep, copy: true }] : []),
  ];

  return (
    <div className="space-y-4">
      {/* File Metadata Header & Compact 2-Column Hash/Entropy Ledger */}
      <section className="g-surface overflow-hidden">
        <div className="p-4 flex flex-wrap items-start justify-between gap-3 border-b border-[var(--color-rule)]">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-sm font-bold text-[var(--color-ink)] break-all">
                {fileName || sha256}
              </h3>
              <VerdictBadge score={totalScore} compact />
              <span className="px-2 py-0.5 rounded-[3px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[11px] font-medium text-[var(--color-ink-2)]">
                {fileType}
              </span>
            </div>
            {fileInfo?.magic && (
              <p className="text-xs text-[var(--color-muted)] mt-1">{fileInfo.magic}</p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <a
              href={fileApi.downloadUrl(sha256, 'raw', fileName)}
              className="g-btn-secondary h-8 px-2.5 text-xs"
            >
              <Download className="w-3.5 h-3.5" />
              Raw
            </a>
            <a
              href={fileApi.downloadUrl(sha256, 'zip', fileName ? `${fileName}.zip` : undefined)}
              className="g-btn-secondary h-8 px-2.5 text-xs"
              title="Download password-protected ZIP (password: infected)"
            >
              <Archive className="w-3.5 h-3.5" />
              ZIP
            </a>
            <a
              href={fileApi.downloadUrl(sha256, 'cart', fileName ? `${fileName}.cart` : undefined)}
              className="g-btn-secondary h-8 px-2.5 text-xs"
              title="Download CaRT neutered malware container"
            >
              <Package className="w-3.5 h-3.5" />
              CaRT
            </a>
            <button
              type="button"
              onClick={() => void handleOpenCdr()}
              className="g-btn-secondary h-8 px-2.5 text-xs font-semibold"
              style={{ borderColor: 'var(--color-accent)' }}
              title="Preview Content Disarm & Reconstruction (CDR) report and download clean copy"
            >
              <ShieldCheck className="w-3.5 h-3.5" style={{ color: 'var(--color-accent)' }} />
              CDR Disarm
            </button>
            {isAdmin && (
              <>
                <button
                  type="button"
                  onClick={() => setListModal('badlist')}
                  className="g-btn-secondary h-8 px-2.5 text-xs"
                >
                  <ShieldBan
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--verdict-malicious)' }}
                  />
                  Badlist
                </button>
                <button
                  type="button"
                  onClick={() => setListModal('safelist')}
                  className="g-btn-secondary h-8 px-2.5 text-xs"
                >
                  <ShieldCheck
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--verdict-safe)' }}
                  />
                  Safelist
                </button>
              </>
            )}
          </div>
        </div>

        {/* 2-Column Hash & Entropy Ledger */}
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-x-6 gap-y-1.5 px-4 py-3 bg-[var(--color-paper-inset)] text-xs">
          {hashRows.map((row) => (
            <div key={row.label} className="flex items-center justify-between gap-2 min-w-0">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)] w-14 shrink-0">
                {row.label}
              </span>
              <span className="font-mono text-[11px] text-[var(--color-ink)] truncate flex-1">
                {row.value}
              </span>
              {row.copy && <CopyButton value={row.value} />}
            </div>
          ))}
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)] w-14 shrink-0">
              Size
            </span>
            <span className="text-[11px] font-medium tabular-nums text-[var(--color-ink)] flex-1">
              {fileInfo ? `${bytesToSize(fileInfo.size)} (${fileInfo.size.toLocaleString()} B)` : '—'}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)] w-14 shrink-0">
              Entropy
            </span>
            <div className="flex-1 min-w-0">
              <EntropyBar entropy={fileInfo?.entropy} />
            </div>
          </div>
        </div>
      </section>

      {/* Crisp Underline Tabs */}
      <div
        role="tablist"
        aria-label="File inspection views"
        onKeyDown={(e) => {
          const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
          const tabs = [...e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
          const at = tabs.indexOf(document.activeElement as HTMLButtonElement);
          if (!step || at < 0) return;
          const next = tabs[(at + step + tabs.length) % tabs.length];
          next.focus();
          next.click();
        }}
        className="flex items-center gap-1 border-b border-[var(--color-rule)] overflow-x-auto"
      >
        {(
          [
            { id: 'results', label: 'Analysis Results', count: sortedResults.length, icon: Layers },
            { id: 'text', label: 'Text', icon: FileText },
            { id: 'hex', label: 'Hex Viewer', icon: Binary },
            { id: 'strings', label: 'Strings Viewer', icon: FileCode2 },
            { id: 'errors', label: 'Errors', count: errors.length, icon: AlertTriangle },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(item.id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border-b-2 whitespace-nowrap transition-[color,border-color] cursor-pointer ${
                active
                  ? 'border-[var(--color-accent)] text-[var(--color-ink)]'
                  : 'border-transparent text-[var(--color-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{item.label}</span>
              {'count' in item && (
                <span
                  className="text-[11px] tabular-nums"
                  style={{
                    color:
                      item.id === 'errors' && item.count > 0
                        ? 'var(--verdict-critical)'
                        : 'var(--color-muted)',
                  }}
                >
                  ({item.count})
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Tab Content: Analysis Results */}
      {tab === 'results' && (
        <div className="space-y-3">
          {sortedResults.length === 0 ? (
            <div className="g-surface p-10 text-center text-xs text-[var(--color-muted)]">
              <FileText className="w-5 h-5 mx-auto mb-2 opacity-50" />
              No service results recorded for this file yet.
            </div>
          ) : (
            sortedResults.map((res, idx) => (
              <ServiceResultCard
                key={res.key || `${res.service_name}-${idx}`}
                result={res}
                onSelectFile={onSelectFile}
              />
            ))
          )}
        </div>
      )}

      {/* Tab Content: Hex Viewer */}
      {tab === 'hex' && (
        <section className="g-surface overflow-hidden">
          <div className="g-panel-header text-xs">
            <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
              Offset{' '}
              <span className="font-mono text-[var(--color-ink-2)]">
                0x{hexOffset.toString(16).padStart(8, '0')}
              </span>
              {hexData ? ` · Total ${bytesToSize(hexData.total_size)}` : ''}
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={hexOffset === 0 || hexLoading}
                onClick={() => setHexOffset((o) => Math.max(0, o - 2048))}
                className="g-btn-secondary h-7 px-2.5 text-xs"
              >
                Previous 2 KB
              </button>
              <button
                type="button"
                disabled={hexLoading || (hexData ? hexOffset + 2048 >= hexData.total_size : false)}
                onClick={() => setHexOffset((o) => o + 2048)}
                className="g-btn-secondary h-7 px-2.5 text-xs"
              >
                Next 2 KB
              </button>
            </div>
          </div>

          {hexLoading ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" /> Loading hex dump…
            </div>
          ) : (
            <div className="p-4 overflow-x-auto bg-[var(--color-paper-inset)] font-mono text-[11px] leading-5 max-h-[540px]">
              {hexData && hexData.hex_lines.length > 0 ? (
                <table className="w-full border-collapse">
                  <tbody>
                    {hexData.hex_lines.map((line, i) => {
                      const off =
                        typeof line.offset === 'number'
                          ? line.offset.toString(16).padStart(8, '0')
                          : line.offset;
                      return (
                        <tr key={i} className="g-row-hover">
                          <td className="pr-4 text-[var(--color-muted)] select-none whitespace-nowrap tabular-nums">
                            {off}
                          </td>
                          <td className="pr-5 text-[var(--color-ink)] whitespace-pre">
                            {line.hex}
                          </td>
                          <td className="text-[var(--color-ink-2)] border-l border-[var(--color-rule)] pl-4 whitespace-pre">
                            {line.ascii}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <p className="text-[var(--color-muted)]">Empty binary or no bytes in range.</p>
              )}
            </div>
          )}
        </section>
      )}

      {/* Tab Content: Strings Viewer */}
      {tab === 'text' && <SafeText sha256={sha256} />}

      {tab === 'strings' && (
        <section className="g-surface overflow-hidden">
          <div className="flex flex-wrap items-center gap-3 px-4 py-2.5 border-b border-[var(--color-rule)] bg-[var(--color-paper-2)] text-xs">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none" />
              <input
                type="text"
                value={stringFilter}
                onChange={(e) => setStringFilter(e.target.value)}
                placeholder="Filter extracted strings…"
                className="g-input h-8 pl-8 text-xs"
              />
            </div>
            <label className="inline-flex items-center gap-2 text-[var(--color-ink-2)]">
              <span>Min length</span>
              <input
                type="number"
                min={2}
                max={64}
                value={minLen}
                onChange={(e) => setMinLen(Math.max(2, Number(e.target.value) || 4))}
                className="g-input h-8 w-16 px-2 text-xs tabular-nums"
              />
            </label>
            <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
              {filteredStrings.length.toLocaleString()} strings
            </span>
          </div>

          {stringsLoading ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" /> Extracting ASCII & UTF-16 strings…
            </div>
          ) : (
            <div className="overflow-auto max-h-[540px] bg-[var(--color-paper-inset)]">
              <table className="w-full text-xs text-left border-collapse">
                <thead className="sticky top-0 bg-[var(--color-paper-2)] border-b border-[var(--color-rule)] text-[10px] uppercase tracking-wider text-[var(--color-muted)]">
                  <tr>
                    <th className="px-3 py-2 w-24 font-medium">Offset</th>
                    <th className="px-3 py-2 w-20 font-medium">Enc</th>
                    <th className="px-3 py-2 font-medium">String</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-rule)] font-mono">
                  {filteredStrings.map((s, idx) => (
                    <tr key={idx} className="g-row-hover">
                      <td className="px-3 py-1 text-[var(--color-muted)] tabular-nums whitespace-nowrap">
                        0x{s.offset.toString(16).padStart(6, '0')}
                      </td>
                      <td className="px-3 py-1 text-[var(--color-muted)] uppercase text-[10px] whitespace-nowrap">
                        {s.encoding}
                      </td>
                      <td className="px-3 py-1 text-[var(--color-ink)] break-all">
                        {s.value}
                      </td>
                    </tr>
                  ))}
                  {filteredStrings.length === 0 && (
                    <tr>
                      <td
                        colSpan={3}
                        className="px-4 py-8 text-center text-[var(--color-muted)] font-sans"
                      >
                        No matching strings found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Tab Content: Errors */}
      {tab === 'errors' && (
        <div className="space-y-2.5">
          {errors.length === 0 ? (
            <div className="g-surface p-8 text-center text-xs text-[var(--color-muted)]">
              No service errors for this file.
            </div>
          ) : (
            errors.map((err, idx) => (
              <div
                key={err.key || idx}
                className="g-surface overflow-hidden border-l-2"
                style={{ borderLeftColor: 'var(--verdict-critical)' }}
              >
                <div className="px-4 py-2.5 border-b border-[var(--color-rule)] flex items-center justify-between gap-2 text-xs">
                  <span
                    className="font-semibold"
                    style={{ color: 'var(--verdict-critical)' }}
                  >
                    {err.service_name || err.response?.service_name} — {err.error_type || 'ERROR'}
                  </span>
                  <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                    {formatRelativeTime(err.created)}
                  </span>
                </div>
                <pre className="p-3 text-xs font-mono text-[var(--color-ink)] bg-[var(--color-paper-inset)] whitespace-pre-wrap break-words">
                  {err.message || err.response?.message}
                </pre>
              </div>
            ))
          )}
        </div>
      )}

      {/* Quick Add to Badlist / Safelist Modal */}
      <Modal
        open={listModal !== null}
        onClose={() => setListModal(null)}
        title={listModal === 'badlist' ? 'Add File to Badlist' : 'Add File to Safelist'}
        subtitle={sha256}
        footer={
          <>
            <button
              type="button"
              onClick={() => setListModal(null)}
              className="g-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={listBusy}
              onClick={() => void handleAddToList()}
              className={listModal === 'badlist' ? 'g-btn-danger' : 'g-btn-primary'}
            >
              {listBusy
                ? 'Saving…'
                : `Confirm ${listModal === 'badlist' ? 'badlist' : 'safelist'}`}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-xs text-[var(--color-ink-2)]">
            {listModal === 'badlist'
              ? 'Files matching this hash will be flagged immediately by the SafelistBadlist service with a malicious score.'
              : 'Files matching this hash will be marked safe and short-circuited during future scans.'}
          </p>
          <Field label="Analyst Reason" compact>
            <input
              type="text"
              value={listReason}
              onChange={(e) => setListReason(e.target.value)}
              placeholder="e.g. Confirmed Emotet loader / Verified signed vendor binary"
              className="g-input"
            />
          </Field>
        </div>
      </Modal>

      {/* Dangerzone-Inspired CDR Disarm Modal */}
      <Modal
        open={cdrOpen}
        onClose={() => setCdrOpen(false)}
        title="Content Disarm & Reconstruction"
        subtitle={fileName || sha256}
        maxWidth="max-w-3xl"
        footer={
          <>
            <button
              type="button"
              onClick={() => setCdrOpen(false)}
              className="g-btn-secondary"
            >
              Close
            </button>
            {cdrCanDownloadClean && cdrReport && (
              <a
                href={fileApi.disarmDownloadUrl(sha256, fileName)}
                download={cdrReport.sanitized_filename || undefined}
                className="g-btn-primary"
              >
                <Download className="w-3.5 h-3.5" />
                Download clean copy
              </a>
            )}
          </>
        }
      >
        {cdrLoading ? (
          <div className="py-12 flex flex-col items-center justify-center gap-2.5 text-xs text-[var(--color-muted)]">
            <Loader2
              className="w-5 h-5 animate-spin"
              style={{ color: 'var(--color-accent)' }}
            />
            <span>Inspecting document structure and rebuilding clean copy…</span>
          </div>
        ) : cdrError ? (
          <div
            className="rounded-[4px] border border-l-2 bg-[var(--color-paper-inset)] p-4 space-y-2.5 text-xs"
            style={{
              borderColor: 'var(--color-rule)',
              borderLeftColor: 'var(--verdict-critical)',
            }}
          >
            <div
              className="flex items-center gap-2 font-semibold"
              style={{ color: 'var(--verdict-critical)' }}
            >
              <AlertTriangle className="w-4 h-4 shrink-0" />
              CDR reconstruction failed
            </div>
            <p className="text-[var(--color-ink-2)] break-words">{cdrError}</p>
            <button
              type="button"
              onClick={() => void handleOpenCdr()}
              className="g-btn-secondary h-7 px-2.5 text-xs"
            >
              Retry preview
            </button>
          </div>
        ) : cdrReport ? (
          <div className="space-y-4">
            {/* Calm Editorial Reconstruction Summary Banner */}
            <div
              className="rounded-[4px] border border-l-2 bg-[var(--color-paper-inset)] px-4 py-3 text-xs flex items-start gap-3"
              style={{
                borderColor: 'var(--color-rule)',
                borderLeftColor: cdrDisallowed
                  ? 'var(--verdict-critical)'
                  : cdrUnsupported
                    ? 'var(--verdict-suspicious)'
                    : 'var(--verdict-safe)',
              }}
            >
              {cdrDisallowed ? (
                <ShieldBan
                  className="w-4 h-4 shrink-0 mt-0.5"
                  style={{ color: 'var(--verdict-critical)' }}
                />
              ) : cdrUnsupported ? (
                <Info
                  className="w-4 h-4 shrink-0 mt-0.5"
                  style={{ color: 'var(--verdict-suspicious)' }}
                />
              ) : cdrReport.modified ? (
                <ShieldCheck
                  className="w-4 h-4 shrink-0 mt-0.5"
                  style={{ color: 'var(--verdict-safe)' }}
                />
              ) : (
                <CheckCircle2
                  className="w-4 h-4 shrink-0 mt-0.5"
                  style={{ color: 'var(--verdict-safe)' }}
                />
              )}
              <div className="min-w-0">
                <div
                  className="font-semibold"
                  style={{
                    color: cdrDisallowed ? 'var(--verdict-critical)' : 'var(--color-ink)',
                  }}
                >
                  {cdrDisallowed
                    ? 'Disallowed by CDR policy — file blocked'
                    : cdrUnsupported
                      ? 'Format not supported for structural CDR — not sanitized'
                      : cdrReport.modified
                        ? `Safe copy reconstructed — ${cdrReport.disarmed_items.length} active ${
                            cdrReport.disarmed_items.length === 1 ? 'element' : 'elements'
                          } neutralized`
                        : 'Document structure verified clean — no active content detected'}
                </div>
                <p className="text-[var(--color-ink-2)] mt-0.5">
                  {cdrDisallowed
                    ? 'This file violated the active CDR policy or could not be safely reconstructed. No clean copy was emitted and download is disabled.'
                    : cdrUnsupported
                      ? 'Structural CDR does not reconstruct this format. No clean copy was generated; use the Raw, ZIP, or CaRT actions in the file header only if you intentionally require the original unsanitized bytes.'
                      : cdrReport.modified
                        ? 'Macros, embedded scripts, external templates, and active triggers were stripped from the reconstructed artifact.'
                        : 'The CDR engine parsed this file and confirmed there were no macros, scripts, or unsafe triggers to strip.'}
                </p>
              </div>
            </div>

            {/* Source -> Reconstructed 2-Column Ledger */}
            <div className="rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] overflow-hidden">
              <div className="grid grid-cols-1 sm:grid-cols-[1fr_auto_1fr] items-center">
                <div className="px-4 py-3 min-w-0">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
                    Source
                  </div>
                  <div
                    className="mt-1 text-xs font-semibold text-[var(--color-ink)] truncate"
                    title={fileName || sha256}
                  >
                    {fileName || sha256.slice(0, 16)}
                  </div>
                  <div className="mt-0.5 text-[11px] tabular-nums text-[var(--color-muted)]">
                    {bytesToSize(cdrReport.original_size)} ({cdrReport.original_size.toLocaleString()} B)
                  </div>
                </div>

                <div className="hidden sm:flex items-center justify-center px-2 text-[var(--color-muted)]">
                  <ArrowRight className="w-4 h-4" />
                </div>

                <div className="px-4 py-3 min-w-0 border-t sm:border-t-0 sm:border-l border-[var(--color-rule)]">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
                    Reconstructed
                  </div>
                  <div
                    className="mt-1 text-xs font-semibold truncate"
                    style={{
                      color: cdrDisallowed
                        ? 'var(--verdict-critical)'
                        : cdrUnsupported
                          ? 'var(--verdict-suspicious)'
                          : 'var(--color-ink)',
                    }}
                    title={
                      cdrDisallowed
                        ? 'Blocked by CDR policy'
                        : cdrUnsupported
                          ? 'Not rebuilt (unsupported format)'
                          : cdrReport.sanitized_filename
                    }
                  >
                    {cdrDisallowed
                      ? 'None (blocked by policy)'
                      : cdrUnsupported
                        ? 'Not rebuilt (unsupported)'
                        : cdrReport.sanitized_filename}
                  </div>
                  <div className="mt-0.5 text-[11px] tabular-nums text-[var(--color-muted)]">
                    {cdrDisallowed
                      ? '0 B (no clean output emitted)'
                      : cdrUnsupported
                        ? 'Unsanitized format — no clean copy emitted'
                        : `${bytesToSize(cdrReport.sanitized_size)} (${
                            cdrReport.original_size === cdrReport.sanitized_size
                              ? '0 B delta'
                              : `${cdrReport.sanitized_size - cdrReport.original_size > 0 ? '+' : ''}${(
                                  cdrReport.sanitized_size - cdrReport.original_size
                                ).toLocaleString()} B`
                          })`}
                  </div>
                </div>
              </div>

              <div className="px-4 py-2 border-t border-[var(--color-rule)] bg-[var(--color-paper-2)] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--color-muted)] tabular-nums">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                  <span>
                    Engine <span className="font-medium text-[var(--color-ink)]">{cdrReport.engine}</span>
                  </span>
                  {cdrReport.mime && (
                    <span>
                      MIME <span className="text-[var(--color-ink-2)]">{cdrReport.mime}</span>
                    </span>
                  )}
                </div>
                <span
                  className="font-medium"
                  style={{ color: cdrDisallowed ? 'var(--verdict-critical)' : 'var(--color-ink)' }}
                >
                  {cdrDisallowed
                    ? `${cdrReport.disarmed_items.length} blocking ${
                        cdrReport.disarmed_items.length === 1 ? 'issue' : 'issues'
                      }`
                    : `${cdrReport.disarmed_items.length} ${
                        cdrReport.disarmed_items.length === 1
                          ? 'active element'
                          : 'active elements'
                      } neutralized`}
                </span>
              </div>
            </div>

            {/* Neutralized Elements / Blocking Issues Ledger Table */}
            {cdrReport.disarmed_items.length > 0 ? (
              <div className="rounded-[4px] border border-[var(--color-rule)] overflow-hidden">
                <div
                  className="px-3.5 py-2 bg-[var(--color-paper-inset)] border-b border-[var(--color-rule)] text-[10px] font-semibold uppercase tracking-wider"
                  style={{
                    color: cdrDisallowed ? 'var(--verdict-critical)' : 'var(--color-muted)',
                  }}
                >
                  {cdrDisallowed
                    ? `Blocking Issues (${cdrReport.disarmed_items.length})`
                    : `Neutralized Elements (${cdrReport.disarmed_items.length})`}
                </div>
                <div className="overflow-x-auto max-h-[300px]">
                  <table className="w-full text-xs text-left border-collapse">
                    <thead className="sticky top-0 bg-[var(--color-paper-2)] border-b border-[var(--color-rule)] text-[10px] uppercase tracking-wider text-[var(--color-muted)]">
                      <tr>
                        <th className="px-3 py-2 font-medium whitespace-nowrap">Code</th>
                        <th className="px-3 py-2 font-medium whitespace-nowrap">Severity</th>
                        <th className="px-3 py-2 font-medium whitespace-nowrap">Location</th>
                        <th className="px-3 py-2 font-medium">
                          {cdrDisallowed ? 'Issue details' : 'Action taken'}
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--color-rule)] bg-[var(--color-paper-2)]">
                      {cdrReport.disarmed_items.map((item, idx) => {
                        const sev = cdrSeverityTokens(item.severity);
                        return (
                          <tr
                            key={`${item.code}-${item.location}-${idx}`}
                            className="g-row-hover"
                          >
                            <td className="px-3 py-2 text-[11px] font-semibold whitespace-nowrap text-[var(--color-ink)]">
                              {item.code}
                            </td>
                            <td className="px-3 py-2 whitespace-nowrap">
                              <span
                                className="inline-flex items-center px-1.5 py-0.5 rounded-[3px] border text-[10px] font-semibold uppercase"
                                style={{
                                  color: sev.fg,
                                  backgroundColor: sev.bg,
                                  borderColor: sev.rule,
                                }}
                              >
                                {item.severity}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-[11px] text-[var(--color-ink-2)] whitespace-nowrap">
                              {item.location}
                            </td>
                            <td className="px-3 py-2 text-[var(--color-ink-2)]">
                              {item.description}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <div className="rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-6 text-center text-xs text-[var(--color-muted)]">
                {cdrDisallowed
                  ? 'File was disallowed by CDR policy — no clean copy emitted.'
                  : cdrReport.supported
                    ? 'No active threats found in this document.'
                    : 'No disarmed elements — unsupported format for structural CDR.'}
              </div>
            )}
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
