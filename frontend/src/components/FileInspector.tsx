import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Archive,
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
import { useToast } from '../context/ToastContext';
import { CopyButton } from './CopyButton';
import { EntropyBar } from './Charts';
import { Modal } from './Modal';
import { ResultSectionRenderer } from './ResultSectionRenderer';
import { VerdictBadge } from './VerdictBadge';

type InspectorTab = 'results' | 'hex' | 'strings' | 'errors';

function cdrSeverityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'high':
    case 'critical':
      return 'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30';
    case 'medium':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    default:
      return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30';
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
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden shadow-xs">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="w-full flex items-center justify-between gap-3 px-4 py-2.5 bg-slate-50/80 dark:bg-slate-950/60 hover:bg-slate-100/80 dark:hover:bg-slate-800/60 transition-colors text-left"
      >
        <div className="flex items-center gap-2.5 min-w-0">
          {open ? (
            <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
          ) : (
            <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
          )}
          <span className="font-semibold text-sm text-slate-900 dark:text-slate-100">
            {norm.serviceName}
          </span>
          {norm.serviceVersion && (
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              v{norm.serviceVersion}
            </span>
          )}
          <VerdictBadge score={norm.score} compact />
        </div>
        <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400 shrink-0">
          <span>{norm.sections.length} sections</span>
          {norm.extracted.length > 0 && (
            <span className="text-sky-600 dark:text-sky-400 font-medium">
              +{norm.extracted.length} extracted
            </span>
          )}
        </div>
      </button>

      {open && (
        <div className="p-4 space-y-3 border-t border-slate-200/80 dark:border-slate-800">
          {norm.sections.length === 0 ? (
            <p className="text-xs text-slate-500 italic">No result sections emitted.</p>
          ) : (
            <div className="space-y-2.5">
              {norm.sections.map((sec, idx) => (
                <ResultSectionRenderer key={idx} section={sec} />
              ))}
            </div>
          )}

          {norm.extracted.length > 0 && (
            <div className="pt-2 border-t border-slate-200/70 dark:border-slate-800">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                Extracted Files ({norm.extracted.length})
              </h4>
              <div className="space-y-1.5">
                {norm.extracted.map((f, idx) => (
                  <div
                    key={`${f.sha256}-${idx}`}
                    className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs"
                  >
                    <button
                      type="button"
                      onClick={() => onSelectFile?.(f.sha256)}
                      className="text-left font-medium text-sky-600 dark:text-sky-400 hover:underline truncate"
                    >
                      {f.name}
                    </button>
                    <span className="text-[11px] text-slate-500 truncate max-w-xs hidden md:inline">
                      {f.description}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 shrink-0">
                      {f.sha256.slice(0, 12)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {norm.supplementary.length > 0 && (
            <div className="pt-2 border-t border-slate-200/70 dark:border-slate-800">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                Supplementary Artifacts ({norm.supplementary.length})
              </h4>
              <div className="space-y-1.5">
                {norm.supplementary.map((f, idx) => (
                  <div
                    key={`${f.sha256}-${idx}`}
                    className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs"
                  >
                    <span className="font-mono text-slate-700 dark:text-slate-300 truncate">
                      {f.name}
                    </span>
                    <a
                      href={fileApi.downloadUrl(f.sha256, 'raw', f.name)}
                      className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline shrink-0"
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
    </div>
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
            reason: [listReason.trim() || `Added from file inspector (${fileName || sha256.slice(0, 12)})`],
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
      const msg = err instanceof Error ? err.message : 'Failed to analyze file for CDR disarmament';
      setCdrError(msg);
      toast.error(msg);
    } finally {
      setCdrLoading(false);
    }
  };

  const fileType = getFileTypeLabel(fileInfo);
  const totalScore = sortedResults.reduce((acc, r) => acc + normalizeResult(r).score, 0);

  return (
    <div className="space-y-4">
      {/* File Metadata Header */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 break-all">
                {fileName || sha256}
              </h3>
              <VerdictBadge score={totalScore} compact />
              <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                {fileType}
              </span>
            </div>
            {fileInfo?.magic && (
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{fileInfo.magic}</p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <a
              href={fileApi.downloadUrl(sha256, 'raw', fileName)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              Raw
            </a>
            <a
              href={fileApi.downloadUrl(sha256, 'zip', fileName ? `${fileName}.zip` : undefined)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              title="Download password-protected ZIP (password: infected)"
            >
              <Archive className="w-3.5 h-3.5" />
              Infected ZIP
            </a>
            <button
              type="button"
              onClick={() => void handleOpenCdr()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-sky-300 dark:border-sky-800/80 bg-sky-50/80 dark:bg-sky-950/40 text-xs font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/50 transition-colors"
              title="Preview Content Disarm & Reconstruction (CDR) report and download sanitized file"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              CDR Disarm
            </button>
            <button
              type="button"
              onClick={() => setListModal('badlist')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-red-300 dark:border-red-800/80 bg-red-50/70 dark:bg-red-950/40 text-xs font-medium text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-900/50 transition-colors"
            >
              <ShieldBan className="w-3.5 h-3.5" />
              Badlist
            </button>
            <button
              type="button"
              onClick={() => setListModal('safelist')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-emerald-300 dark:border-emerald-800/80 bg-emerald-50/70 dark:bg-emerald-950/40 text-xs font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/50 transition-colors"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Safelist
            </button>
          </div>
        </div>

        {/* Hashes & Properties Grid */}
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-x-6 gap-y-1.5 pt-2 border-t border-slate-200/70 dark:border-slate-800 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-slate-500 w-16 shrink-0">SHA256</span>
            <span className="font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate flex-1">
              {sha256}
            </span>
            <CopyButton value={sha256} />
          </div>
          {fileInfo?.sha1 && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500 w-16 shrink-0">SHA1</span>
              <span className="font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate flex-1">
                {fileInfo.sha1}
              </span>
              <CopyButton value={fileInfo.sha1} />
            </div>
          )}
          {fileInfo?.md5 && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500 w-16 shrink-0">MD5</span>
              <span className="font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate flex-1">
                {fileInfo.md5}
              </span>
              <CopyButton value={fileInfo.md5} />
            </div>
          )}
          {fileInfo?.ssdeep && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500 w-16 shrink-0">SSDEEP</span>
              <span className="font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate flex-1">
                {fileInfo.ssdeep}
              </span>
              <CopyButton value={fileInfo.ssdeep} />
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="text-slate-500 w-16 shrink-0">Size</span>
            <span className="font-mono text-slate-800 dark:text-slate-200 flex-1">
              {fileInfo ? `${bytesToSize(fileInfo.size)} (${fileInfo.size.toLocaleString()} B)` : '—'}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-slate-500 w-16 shrink-0">Entropy</span>
            <div className="flex-1">
              <EntropyBar entropy={fileInfo?.entropy} />
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-slate-200 dark:border-slate-800">
        {(
          [
            { id: 'results', label: 'Analysis Results', count: sortedResults.length, icon: Layers },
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
              onClick={() => setTab(item.id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors ${
                active
                  ? 'border-sky-500 text-sky-600 dark:text-sky-400'
                  : 'border-transparent text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {item.label}
              {'count' in item && (
                <span
                  className={`px-1.5 py-0.2 rounded-full text-[10px] font-mono ${
                    item.id === 'errors' && item.count > 0
                      ? 'bg-red-500/20 text-red-500'
                      : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {item.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      {tab === 'results' && (
        <div className="space-y-3">
          {sortedResults.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-800 p-8 text-center text-sm text-slate-500">
              <FileText className="w-6 h-6 mx-auto mb-2 opacity-40" />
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

      {tab === 'hex' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs">
            <span className="font-mono text-slate-600 dark:text-slate-400">
              Offset 0x{hexOffset.toString(16).padStart(8, '0')}
              {hexData ? ` • Total ${bytesToSize(hexData.total_size)}` : ''}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={hexOffset === 0 || hexLoading}
                onClick={() => setHexOffset((o) => Math.max(0, o - 2048))}
                className="px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Previous 2 KB
              </button>
              <button
                type="button"
                disabled={hexLoading || (hexData ? hexOffset + 2048 >= hexData.total_size : false)}
                onClick={() => setHexOffset((o) => o + 2048)}
                className="px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Next 2 KB
              </button>
            </div>
          </div>

          {hexLoading ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-slate-500">
              <Loader2 className="w-4 h-4 animate-spin" /> Loading hex dump…
            </div>
          ) : (
            <div className="p-4 overflow-x-auto bg-slate-950 text-slate-200 font-mono text-[11px] leading-5 max-h-[540px]">
              {hexData && hexData.hex_lines.length > 0 ? (
                <table className="w-full border-collapse">
                  <tbody>
                    {hexData.hex_lines.map((line, i) => {
                      const off =
                        typeof line.offset === 'number'
                          ? line.offset.toString(16).padStart(8, '0')
                          : line.offset;
                      return (
                        <tr key={i} className="hover:bg-slate-900">
                          <td className="pr-4 text-sky-400/80 select-none whitespace-nowrap">{off}</td>
                          <td className="pr-5 text-slate-200 whitespace-pre">{line.hex}</td>
                          <td className="text-emerald-400/90 border-l border-slate-800 pl-4 whitespace-pre">
                            {line.ascii}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <p className="text-slate-500">Empty binary or no bytes in range.</p>
              )}
            </div>
          )}
        </div>
      )}

      {tab === 'strings' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="flex flex-wrap items-center gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={stringFilter}
                onChange={(e) => setStringFilter(e.target.value)}
                placeholder="Filter extracted strings…"
                className="w-full pl-8 pr-3 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs focus:outline-none focus:ring-1 focus:ring-sky-500"
              />
            </div>
            <label className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-400">
              <span>Min length</span>
              <input
                type="number"
                min={2}
                max={64}
                value={minLen}
                onChange={(e) => setMinLen(Math.max(2, Number(e.target.value) || 4))}
                className="w-16 px-2 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-xs"
              />
            </label>
            <span className="font-mono text-slate-500">
              {filteredStrings.length} strings
            </span>
          </div>

          {stringsLoading ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-slate-500">
              <Loader2 className="w-4 h-4 animate-spin" /> Extracting ASCII & UTF-16 strings…
            </div>
          ) : (
            <div className="overflow-auto max-h-[540px]">
              <table className="w-full text-xs text-left font-mono">
                <thead className="sticky top-0 bg-slate-100 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <tr>
                    <th className="px-3 py-2 w-24">Offset</th>
                    <th className="px-3 py-2 w-20">Enc</th>
                    <th className="px-3 py-2">String</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/60">
                  {filteredStrings.map((s, idx) => (
                    <tr key={idx} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                      <td className="px-3 py-1 text-sky-600 dark:text-sky-400">
                        0x{s.offset.toString(16).padStart(6, '0')}
                      </td>
                      <td className="px-3 py-1 text-slate-500 uppercase text-[10px]">
                        {s.encoding}
                      </td>
                      <td className="px-3 py-1 text-slate-800 dark:text-slate-200 break-all">
                        {s.value}
                      </td>
                    </tr>
                  ))}
                  {filteredStrings.length === 0 && (
                    <tr>
                      <td colSpan={3} className="px-4 py-8 text-center text-slate-500 font-sans">
                        No matching strings found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'errors' && (
        <div className="space-y-2.5">
          {errors.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-800 p-8 text-center text-sm text-slate-500">
              No service errors for this file.
            </div>
          ) : (
            errors.map((err, idx) => (
              <div
                key={err.key || idx}
                className="rounded-xl border border-red-300 dark:border-red-900 bg-red-50/70 dark:bg-red-950/30 p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-red-700 dark:text-red-300">
                    {err.service_name || err.response?.service_name} — {err.error_type || 'ERROR'}
                  </span>
                  <span className="text-slate-500">{formatRelativeTime(err.created)}</span>
                </div>
                <pre className="text-xs font-mono text-red-900 dark:text-red-200 whitespace-pre-wrap break-words bg-white/60 dark:bg-slate-950/60 p-2.5 rounded">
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
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={listBusy}
              onClick={() => void handleAddToList()}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white disabled:opacity-50 ${
                listModal === 'badlist'
                  ? 'bg-red-600 hover:bg-red-500'
                  : 'bg-emerald-600 hover:bg-emerald-500'
              }`}
            >
              {listBusy ? 'Saving…' : `Confirm ${listModal === 'badlist' ? 'Badlist' : 'Safelist'}`}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {listModal === 'badlist'
              ? 'Files matching this hash will be flagged immediately by the SafelistBadlist service with a malicious score.'
              : 'Files matching this hash will be marked safe and short-circuited during future scans.'}
          </p>
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Analyst Reason
            </label>
            <input
              type="text"
              value={listReason}
              onChange={(e) => setListReason(e.target.value)}
              placeholder="e.g. Confirmed Emotet loader / Verified signed vendor binary"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>
        </div>
      </Modal>

      {/* CDR Disarm Preview Modal */}
      <Modal
        open={cdrOpen}
        onClose={() => setCdrOpen(false)}
        title="Content Disarm & Reconstruction (CDR)"
        subtitle={fileName || sha256}
        maxWidth="max-w-2xl"
        footer={
          <>
            <button
              type="button"
              onClick={() => setCdrOpen(false)}
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Close
            </button>
            {cdrReport && (
              <a
                href={fileApi.disarmDownloadUrl(sha256, fileName)}
                download={cdrReport.sanitized_filename || undefined}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                Download Sanitized File
              </a>
            )}
          </>
        }
      >
        {cdrLoading ? (
          <div className="py-10 flex flex-col items-center justify-center gap-2.5 text-xs text-slate-500">
            <Loader2 className="w-5 h-5 animate-spin text-sky-500" />
            <span>Running structural CDR sanitization preview…</span>
          </div>
        ) : cdrError ? (
          <div className="rounded-xl border border-red-300 dark:border-red-900 bg-red-50/70 dark:bg-red-950/30 p-4 space-y-2.5 text-xs">
            <div className="flex items-center gap-2 font-semibold text-red-700 dark:text-red-300">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              CDR preview failed
            </div>
            <p className="text-red-800 dark:text-red-200 font-mono break-words">{cdrError}</p>
            <button
              type="button"
              onClick={() => void handleOpenCdr()}
              className="px-2.5 py-1 rounded-lg border border-red-300 dark:border-red-800 text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-900/50 font-medium"
            >
              Retry
            </button>
          </div>
        ) : cdrReport ? (
          <div className="space-y-4">
            {/* Status Banner */}
            {!cdrReport.supported ? (
              <div className="flex items-start gap-2.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3.5 text-xs">
                <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-800 dark:text-slate-200">
                    Unsupported format — passthrough mode
                  </div>
                  <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                    Structural CDR currently targets Office OOXML documents, PDFs, HTML, and SVG files. Downloading will return the original file unchanged.
                  </p>
                </div>
              </div>
            ) : cdrReport.modified ? (
              <div className="flex items-start gap-2.5 rounded-xl border border-amber-300 dark:border-amber-800/70 bg-amber-50/70 dark:bg-amber-950/30 p-3.5 text-xs">
                <ShieldCheck className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-amber-900 dark:text-amber-200">
                    Active threats stripped ({cdrReport.disarmed_items.length}{' '}
                    {cdrReport.disarmed_items.length === 1 ? 'element' : 'elements'} disarmed)
                  </div>
                  <p className="text-amber-800/90 dark:text-amber-300/80 mt-0.5">
                    Executable macros, scripts, external links, or active triggers were neutralized into a reconstructed safe copy.
                  </p>
                </div>
              </div>
            ) : (
              <div className="flex items-start gap-2.5 rounded-xl border border-emerald-300 dark:border-emerald-800/70 bg-emerald-50/70 dark:bg-emerald-950/30 p-3.5 text-xs">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-emerald-900 dark:text-emerald-200">
                    Clean structure — no active threats found
                  </div>
                  <p className="text-emerald-800/90 dark:text-emerald-300/80 mt-0.5">
                    The CDR engine inspected this document and found no active macros, scripts, or unsafe external triggers to remove.
                  </p>
                </div>
              </div>
            )}

            {/* Engine & Size Metadata */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  CDR Engine
                </div>
                <div className="mt-1 font-mono font-semibold text-sky-600 dark:text-sky-400">
                  {cdrReport.engine}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Original → Sanitized
                </div>
                <div className="mt-1 font-mono font-semibold text-slate-800 dark:text-slate-100">
                  {bytesToSize(cdrReport.original_size)} → {bytesToSize(cdrReport.sanitized_size)}
                </div>
                <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                  {cdrReport.original_size === cdrReport.sanitized_size
                    ? '0 B delta'
                    : `${cdrReport.sanitized_size - cdrReport.original_size > 0 ? '+' : ''}${(
                        cdrReport.sanitized_size - cdrReport.original_size
                      ).toLocaleString()} B`}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 min-w-0">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Output Artifact
                </div>
                <div
                  className="mt-1 font-mono font-semibold text-slate-800 dark:text-slate-100 truncate"
                  title={cdrReport.sanitized_filename}
                >
                  {cdrReport.sanitized_filename}
                </div>
                <div className="text-[10px] font-mono text-slate-500 truncate mt-0.5">
                  {cdrReport.mime || 'application/octet-stream'}
                </div>
              </div>
            </div>

            {/* Disarmed Elements Table */}
            {cdrReport.disarmed_items.length > 0 ? (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
                <div className="px-3.5 py-2 bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Disarmed Elements ({cdrReport.disarmed_items.length})
                </div>
                <div className="overflow-x-auto max-h-[300px]">
                  <table className="w-full text-xs text-left">
                    <thead className="sticky top-0 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                      <tr>
                        <th className="px-3 py-2">Code</th>
                        <th className="px-3 py-2">Severity</th>
                        <th className="px-3 py-2">Location</th>
                        <th className="px-3 py-2">Description</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                      {cdrReport.disarmed_items.map((item, idx) => (
                        <tr
                          key={`${item.code}-${item.location}-${idx}`}
                          className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40"
                        >
                          <td className="px-3 py-2 font-mono text-[11px] font-semibold whitespace-nowrap text-slate-800 dark:text-slate-200">
                            {item.code}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center px-2 py-0.5 rounded-full border text-[10px] font-semibold uppercase ${cdrSeverityBadgeClass(
                                item.severity
                              )}`}
                            >
                              {item.severity}
                            </span>
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                            {item.location}
                          </td>
                          <td className="px-3 py-2 text-slate-700 dark:text-slate-300">
                            {item.description}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-800 p-6 text-center text-xs text-slate-500">
                {cdrReport.supported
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
