import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Clock,
  ExternalLink,
  Image as ImageIcon,
  Layers,
  ShieldAlert,
  Tag as TagIcon,
  Terminal,
} from 'lucide-react';
import type { ResultSection } from '../api/types';
import { getVerdictMeta } from '../lib/verdict';
import { toTitleCase } from '../lib/format';
import { useHighlight } from '../context/HighlightContext';
import { ColormapGraph } from './Charts';
import { CopyButton } from './CopyButton';
import { VerdictBadge } from './VerdictBadge';

function safeParseJson<T = unknown>(input: unknown): T | null {
  if (input === null || input === undefined) return null;
  if (typeof input !== 'string') return input as T;
  try {
    return JSON.parse(input) as T;
  } catch {
    return null;
  }
}

function JsonNode({ name, value, depth = 0 }: { name?: string; value: unknown; depth?: number }) {
  const [open, setOpen] = useState(depth < 2);

  if (value === null || value === undefined) {
    return (
      <div className="font-mono text-xs leading-5">
        {name !== undefined && <span className="text-sky-600 dark:text-sky-400">{name}: </span>}
        <span className="text-slate-400 italic">null</span>
      </div>
    );
  }

  if (typeof value !== 'object') {
    const valClass =
      typeof value === 'number'
        ? 'text-amber-600 dark:text-amber-400'
        : typeof value === 'boolean'
          ? 'text-purple-600 dark:text-purple-400'
          : 'text-emerald-700 dark:text-emerald-400';
    return (
      <div className="font-mono text-xs leading-5 break-all">
        {name !== undefined && <span className="text-sky-600 dark:text-sky-400">{name}: </span>}
        <span className={valClass}>
          {typeof value === 'string' ? `"${value}"` : String(value)}
        </span>
      </div>
    );
  }

  const isArr = Array.isArray(value);
  const entries = isArr
    ? (value as unknown[]).map((v, i) => [String(i), v] as const)
    : Object.entries(value as Record<string, unknown>);

  return (
    <div className="font-mono text-xs leading-5">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="inline-flex items-center gap-1 hover:text-sky-500 text-left"
      >
        {open ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
        {name !== undefined && <span className="text-sky-600 dark:text-sky-400">{name}: </span>}
        <span className="text-slate-500">
          {isArr ? `Array(${entries.length})` : `{${entries.length} keys}`}
        </span>
      </button>
      {open && (
        <div className="pl-4 border-l border-slate-200 dark:border-slate-800 ml-1.5 mt-0.5 space-y-0.5">
          {entries.map(([k, v]) => (
            <JsonNode key={k} name={k} value={v} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

interface ProcessNodeData {
  process_pid?: number | string;
  pid?: number | string;
  process_name?: string;
  name?: string;
  command_line?: string;
  cmd?: string;
  signatures?: Record<string, number>;
  children?: ProcessNodeData[];
}

function ProcessTreeNode({ node, depth = 0 }: { node: ProcessNodeData; depth?: number }) {
  const [open, setOpen] = useState(depth < 2);
  const sigSum = node.signatures
    ? Object.values(node.signatures).reduce((a, b) => a + b, 0)
    : 0;
  const meta = getVerdictMeta(sigSum);
  const hasChildren = Boolean(node.children && node.children.length > 0);
  const pid = node.process_pid ?? node.pid ?? '?';
  const pname = node.process_name ?? node.name ?? 'unknown';
  const cmd = node.command_line ?? node.cmd;

  return (
    <div className="space-y-1.5">
      <div
        className={`rounded-lg border px-3 py-2 text-xs ${
          sigSum >= 100
            ? meta.softClass
            : 'border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60'
        }`}
      >
        <div className="flex items-center gap-2 flex-wrap">
          {hasChildren ? (
            <button
              type="button"
              onClick={() => setOpen((o) => !o)}
              className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
            >
              {open ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </button>
          ) : (
            <Terminal className="w-3.5 h-3.5 text-slate-400" />
          )}
          <span className="font-mono px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-[11px] font-semibold">
            PID {pid}
          </span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">{pname}</span>
          {sigSum > 0 && <VerdictBadge score={sigSum} compact />}
        </div>
        {cmd && (
          <div className="mt-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all bg-white/70 dark:bg-slate-900/70 px-2 py-1 rounded">
            {cmd}
          </div>
        )}
      </div>
      {hasChildren && open && (
        <div className="pl-5 border-l border-slate-300 dark:border-slate-700 ml-2.5 space-y-1.5">
          {node.children!.map((child, idx) => (
            <ProcessTreeNode key={idx} node={child} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

function renderCellValue(val: unknown): React.ReactNode {
  if (val === null || val === undefined) return <span className="text-slate-400">—</span>;
  if (Array.isArray(val)) return val.map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join(' | ');
  if (typeof val === 'object') return <code className="text-[11px]">{JSON.stringify(val)}</code>;
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  return String(val);
}

export function SectionBodyRenderer({
  format,
  body,
}: {
  format: string;
  body?: string | null;
}) {
  const fmt = (format || 'TEXT').toUpperCase();

  if (fmt === 'DIVIDER') {
    return <hr className="border-slate-200 dark:border-slate-800 my-1" />;
  }

  if (body === null || body === undefined || body === '') {
    return null;
  }

  if (fmt === 'TEXT') {
    return (
      <div className="text-xs leading-relaxed text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-words">
        {body}
      </div>
    );
  }

  if (fmt === 'MEMORY_DUMP' || fmt === 'HEX') {
    return (
      <div className="relative group">
        <div className="absolute top-1.5 right-1.5 opacity-0 group-hover:opacity-100 transition-opacity">
          <CopyButton value={body} label="Copy" />
        </div>
        <pre className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-slate-950 font-mono text-[11px] leading-5 text-slate-800 dark:text-slate-200 overflow-x-auto max-h-96 whitespace-pre-wrap">
          {body}
        </pre>
      </div>
    );
  }

  if (fmt === 'KEY_VALUE') {
    const parsed = safeParseJson<Record<string, unknown>>(body);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const entries = Object.entries(parsed);
      return (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
          <table className="w-full text-xs">
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {entries.map(([k, v]) => (
                <tr key={k} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="px-3 py-1.5 font-medium text-slate-600 dark:text-slate-400 w-44 align-top bg-slate-50/70 dark:bg-slate-950/40">
                    {toTitleCase(k)}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                    {renderCellValue(v)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    }
  }

  if (fmt === 'ORDERED_KEY_VALUE') {
    const parsed = safeParseJson<Array<[string, unknown]>>(body);
    if (Array.isArray(parsed)) {
      return (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
          <table className="w-full text-xs">
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {parsed.map((pair, i) => (
                <tr key={i} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="px-3 py-1.5 font-medium text-slate-600 dark:text-slate-400 w-44 align-top bg-slate-50/70 dark:bg-slate-950/40">
                    {toTitleCase(String(pair?.[0] ?? ''))}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                    {renderCellValue(pair?.[1])}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    }
  }

  if (fmt === 'TABLE') {
    const parsed = safeParseJson<Array<Record<string, unknown>>>(body);
    if (Array.isArray(parsed) && parsed.length > 0) {
      const colSet = new Set<string>();
      for (const row of parsed) {
        if (row && typeof row === 'object') {
          for (const k of Object.keys(row)) colSet.add(k);
        }
      }
      const cols = Array.from(colSet);
      return (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-auto max-h-96">
          <table className="w-full text-xs text-left">
            <thead className="sticky top-0 bg-slate-100 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800">
              <tr>
                {cols.map((col) => (
                  <th
                    key={col}
                    className="px-3 py-2 font-semibold text-slate-600 dark:text-slate-300 whitespace-nowrap"
                  >
                    {toTitleCase(col)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {parsed.map((row, rIdx) => (
                <tr
                  key={rIdx}
                  className="odd:bg-white even:bg-slate-50/50 dark:odd:bg-slate-900/40 dark:even:bg-slate-950/40"
                >
                  {cols.map((col) => (
                    <td
                      key={col}
                      className="px-3 py-1.5 font-mono text-slate-800 dark:text-slate-200 break-words max-w-xs"
                    >
                      {renderCellValue(row?.[col])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    }
  }

  if (fmt === 'JSON') {
    const parsed = safeParseJson(body);
    if (parsed !== null) {
      return (
        <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/70 overflow-x-auto max-h-96">
          <JsonNode value={parsed} />
        </div>
      );
    }
  }

  if (fmt === 'GRAPH_DATA') {
    const parsed = safeParseJson<{
      type?: string;
      data?: { domain?: [number, number]; values?: number[] };
      domain?: [number, number];
      values?: number[];
    }>(body);
    const values = parsed?.data?.values ?? parsed?.values;
    const domain = parsed?.data?.domain ?? parsed?.domain ?? [0, 8];
    if (Array.isArray(values)) {
      return <ColormapGraph values={values} domain={domain} label={parsed?.type} />;
    }
  }

  if (fmt === 'PROCESS_TREE') {
    const parsed = safeParseJson<ProcessNodeData[] | ProcessNodeData>(body);
    const nodes = Array.isArray(parsed) ? parsed : parsed ? [parsed] : [];
    if (nodes.length > 0) {
      return (
        <div className="space-y-2">
          {nodes.map((n, i) => (
            <ProcessTreeNode key={i} node={n} />
          ))}
        </div>
      );
    }
  }

  if (fmt === 'URL') {
    const parsed = safeParseJson<Array<{ url: string; name?: string }> | { url: string; name?: string }>(body);
    const items = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && 'url' in parsed
        ? [parsed]
        : [{ url: body, name: body }];
    return (
      <ul className="space-y-1.5">
        {items.map((item, i) => (
          <li
            key={i}
            className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 text-xs"
          >
            <a
              href={item.url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 font-mono text-sky-600 dark:text-sky-400 hover:underline break-all"
            >
              <ExternalLink className="w-3.5 h-3.5 shrink-0" />
              {item.name || item.url}
            </a>
            <CopyButton value={item.url} />
          </li>
        ))}
      </ul>
    );
  }

  if (fmt === 'TIMELINE') {
    const parsed = safeParseJson<
      Array<{ title?: string; content?: string; opposite_content?: string; timestamp?: string; icon?: string }>
    >(body);
    if (Array.isArray(parsed)) {
      return (
        <ol className="relative border-l border-slate-300 dark:border-slate-700 ml-2.5 space-y-3 pl-5">
          {parsed.map((item, idx) => (
            <li key={idx} className="relative">
              <span className="absolute -left-[25px] top-1 w-3 h-3 rounded-full bg-sky-500 ring-4 ring-white dark:ring-slate-900" />
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <Clock className="w-3 h-3 text-slate-400" />
                <span>{item.title || 'Event'}</span>
                {(item.opposite_content || item.timestamp) && (
                  <span className="font-mono text-[11px] font-normal text-slate-500">
                    {item.opposite_content || item.timestamp}
                  </span>
                )}
              </div>
              {item.content && (
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{item.content}</p>
              )}
            </li>
          ))}
        </ol>
      );
    }
  }

  if (fmt === 'IMAGE') {
    const parsed = safeParseJson<Array<{ img?: { sha256?: string; name?: string; description?: string } }>>(body);
    if (Array.isArray(parsed)) {
      return (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {parsed.map((item, idx) => (
            <div
              key={idx}
              className="rounded-lg border border-slate-200 dark:border-slate-800 p-2 bg-slate-50 dark:bg-slate-950"
            >
              {item.img?.sha256 ? (
                <img
                  src={`/api/v4/file/download/${encodeURIComponent(item.img.sha256)}/?encoding=raw`}
                  alt={item.img.description || item.img.name || 'Section image'}
                  className="max-h-64 w-full object-contain rounded"
                />
              ) : (
                <div className="flex items-center gap-2 text-xs text-slate-500 p-4">
                  <ImageIcon className="w-4 h-4" />
                  <span>Image artifact</span>
                </div>
              )}
              {(item.img?.description || item.img?.name) && (
                <p className="text-[11px] text-slate-500 mt-1.5 truncate">
                  {item.img.description || item.img.name}
                </p>
              )}
            </div>
          ))}
        </div>
      );
    }
  }

  if (fmt === 'MULTI') {
    const parsed = safeParseJson<Array<[string, unknown]>>(body);
    if (Array.isArray(parsed)) {
      return (
        <div className="space-y-3">
          {parsed.map((entry, idx) => {
            const subFmt = Array.isArray(entry) ? String(entry[0]) : 'TEXT';
            const subBody = Array.isArray(entry)
              ? typeof entry[1] === 'string'
                ? entry[1]
                : JSON.stringify(entry[1])
              : String(entry);
            return <SectionBodyRenderer key={idx} format={subFmt} body={subBody} />;
          })}
        </div>
      );
    }
  }

  // Fallback for unknown or unparseable body
  return (
    <pre className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] text-slate-700 dark:text-slate-300 overflow-x-auto whitespace-pre-wrap">
      {body}
    </pre>
  );
}

export function ResultSectionRenderer({
  section,
  depth = 0,
}: {
  section: ResultSection;
  depth?: number;
}) {
  const [collapsed, setCollapsed] = useState(Boolean(section.auto_collapse));
  const { isHighlighted, toggleHighlight } = useHighlight();

  const score = section.heuristic?.score ?? 0;
  const meta = getVerdictMeta(score);

  const tagEntries: Array<{ type: string; value: string; key: string }> = [];
  if (section.tags) {
    for (const [tagType, values] of Object.entries(section.tags)) {
      if (Array.isArray(values)) {
        for (const v of values) {
          tagEntries.push({ type: tagType, value: v, key: `${tagType}__${v}` });
        }
      }
    }
  }

  const heurKey = section.heuristic ? `heuristic__${section.heuristic.heur_id}` : null;
  const attackIds = [
    ...(section.heuristic?.attack_ids ?? []),
    ...(section.heuristic?.attack?.map((a) => a.attack_id) ?? []),
  ];
  const uniqueAttacks = Array.from(new Set(attackIds));

  const sectionHighlighted =
    (heurKey !== null && isHighlighted(heurKey)) ||
    uniqueAttacks.some((id) => isHighlighted(`attack__${id}`)) ||
    tagEntries.some((t) => isHighlighted(t.key));

  return (
    <div
      className={`rounded-lg border transition-colors ${
        sectionHighlighted
          ? 'border-sky-500 ring-1 ring-sky-500/40 bg-sky-500/5'
          : 'border-slate-200/90 dark:border-slate-800/90 bg-white dark:bg-slate-900/60'
      }`}
      style={{ marginLeft: depth > 0 ? 12 : 0 }}
    >
      <div className="flex">
        <div
          className={`w-1.5 rounded-l-lg shrink-0 ${
            sectionHighlighted ? 'bg-sky-500' : score !== 0 ? meta.gutterClass : 'bg-slate-300 dark:bg-slate-700'
          }`}
        />
        <div className="flex-1 min-w-0">
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            className="w-full flex items-center justify-between gap-2 px-3 py-2 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 rounded-tr-lg transition-colors"
          >
            <div className="flex items-center gap-2 min-w-0">
              {collapsed ? (
                <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
              )}
              {section.heuristic && <VerdictBadge score={section.heuristic.score} compact />}
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                {section.title_text}
              </span>
            </div>
            <span className="text-[10px] font-mono uppercase text-slate-400 shrink-0">
              {section.body_format}
            </span>
          </button>

          {!collapsed && (
            <div className="px-3 pb-3 pt-1 space-y-2.5">
              <SectionBodyRenderer format={section.body_format} body={section.body} />

              {(section.heuristic || uniqueAttacks.length > 0 || tagEntries.length > 0) && (
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  {section.heuristic && heurKey && (
                    <button
                      type="button"
                      onClick={() => toggleHighlight(heurKey)}
                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono transition-colors ${
                        isHighlighted(heurKey)
                          ? 'bg-sky-600 text-white border-sky-500'
                          : meta.softClass
                      }`}
                    >
                      <ShieldAlert className="w-3 h-3" />
                      <span>
                        {section.heuristic.heur_id}: {section.heuristic.name}
                      </span>
                      <span className="font-bold">({section.heuristic.score})</span>
                    </button>
                  )}

                  {section.heuristic?.signatures &&
                    Object.entries(section.heuristic.signatures).map(([sigName, count]) => (
                      <span
                        key={sigName}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-purple-300 dark:border-purple-800 bg-purple-50 dark:bg-purple-950/50 text-purple-700 dark:text-purple-300 text-[11px] font-mono"
                      >
                        <Layers className="w-3 h-3" />
                        {sigName}
                        {count > 1 ? ` ×${count}` : ''}
                      </span>
                    ))}

                  {uniqueAttacks.map((attId) => {
                    const key = `attack__${attId}`;
                    return (
                      <button
                        key={attId}
                        type="button"
                        onClick={() => toggleHighlight(key)}
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono transition-colors ${
                          isHighlighted(key)
                            ? 'bg-sky-600 text-white border-sky-500'
                            : 'border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        ATT&CK {attId}
                      </button>
                    );
                  })}

                  {tagEntries.map((t) => (
                    <button
                      key={t.key}
                      type="button"
                      onClick={() => toggleHighlight(t.key)}
                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono transition-colors max-w-full ${
                        isHighlighted(t.key)
                          ? 'bg-sky-600 text-white border-sky-500'
                          : 'border-slate-200 dark:border-slate-700 bg-slate-100/80 dark:bg-slate-800/80 text-slate-700 dark:text-slate-300 hover:border-sky-400'
                      }`}
                    >
                      <TagIcon className="w-2.5 h-2.5 shrink-0 opacity-70" />
                      <span className="opacity-65">{t.type}:</span>
                      <span className="truncate max-w-[220px]">{t.value}</span>
                    </button>
                  ))}
                </div>
              )}

              {section.subsections && section.subsections.length > 0 && (
                <div className="space-y-2 pt-1">
                  {section.subsections.map((sub, i) => (
                    <ResultSectionRenderer key={i} section={sub} depth={depth + 1} />
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
