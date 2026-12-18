import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Clock,
  ExternalLink,
  Image as ImageIcon,
  Layers,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type { ResultSection, VerdictKey } from '../api/types';
import { scoreToVerdict } from '../lib/verdict';
import { toTitleCase } from '../lib/format';
import { useHighlight } from '../context/HighlightContext';
import { ColormapGraph } from './Charts';
import { CopyButton } from './CopyButton';
import { VerdictBadge } from './VerdictBadge';

const VERDICT_TOKENS: Record<VerdictKey, { fg: string; bg: string; rule: string }> = {
  safe: {
    fg: 'var(--verdict-safe)',
    bg: 'var(--verdict-safe-bg)',
    rule: 'var(--verdict-safe-rule)',
  },
  info: {
    fg: 'var(--verdict-info)',
    bg: 'var(--verdict-info-bg)',
    rule: 'var(--verdict-info-rule)',
  },
  suspicious: {
    fg: 'var(--verdict-suspicious)',
    bg: 'var(--verdict-suspicious-bg)',
    rule: 'var(--verdict-suspicious-rule)',
  },
  malicious: {
    fg: 'var(--verdict-malicious)',
    bg: 'var(--verdict-malicious-bg)',
    rule: 'var(--verdict-malicious-rule)',
  },
  highly_malicious: {
    fg: 'var(--verdict-critical)',
    bg: 'var(--verdict-critical-bg)',
    rule: 'var(--verdict-critical-rule)',
  },
};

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
        {name !== undefined && <span className="text-[var(--color-muted)]">{name}: </span>}
        <span className="text-[var(--color-muted)] italic">null</span>
      </div>
    );
  }

  if (typeof value !== 'object') {
    const valColor =
      typeof value === 'number'
        ? 'var(--verdict-suspicious)'
        : typeof value === 'boolean'
          ? 'var(--color-accent)'
          : 'var(--verdict-safe)';
    return (
      <div className="font-mono text-xs leading-5 break-all">
        {name !== undefined && <span className="text-[var(--color-ink-2)]">{name}: </span>}
        <span style={{ color: valColor }}>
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
        className="inline-flex items-center gap-1 text-[var(--color-ink)] hover:text-[var(--color-accent)] text-left cursor-pointer"
      >
        {open ? (
          <ChevronDown className="w-3 h-3 text-[var(--color-muted)]" />
        ) : (
          <ChevronRight className="w-3 h-3 text-[var(--color-muted)]" />
        )}
        {name !== undefined && <span className="text-[var(--color-ink-2)]">{name}: </span>}
        <span className="text-[var(--color-muted)]">
          {isArr ? `Array(${entries.length})` : `{${entries.length} keys}`}
        </span>
      </button>
      {open && (
        <div className="pl-4 border-l border-[var(--color-rule)] ml-1.5 mt-0.5 space-y-0.5">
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
  const vToken = VERDICT_TOKENS[scoreToVerdict(sigSum)];
  const hasChildren = Boolean(node.children && node.children.length > 0);
  const pid = node.process_pid ?? node.pid ?? '?';
  const pname = node.process_name ?? node.name ?? 'unknown';
  const cmd = node.command_line ?? node.cmd;

  return (
    <div className="space-y-1.5">
      <div
        className="rounded-[4px] border border-l-2 px-3 py-2 text-xs bg-[var(--color-paper-inset)]"
        style={{
          borderColor: 'var(--color-rule)',
          borderLeftColor: sigSum >= 100 ? vToken.fg : 'var(--color-rule-strong)',
        }}
      >
        <div className="flex items-center gap-2 flex-wrap">
          {hasChildren ? (
            <button
              type="button"
              onClick={() => setOpen((o) => !o)}
              className="text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
            >
              {open ? (
                <ChevronDown className="w-3.5 h-3.5" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5" />
              )}
            </button>
          ) : (
            <Terminal className="w-3.5 h-3.5 text-[var(--color-muted)]" />
          )}
          <span className="tabular-nums px-1.5 py-0.5 rounded-[2px] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[11px] font-semibold text-[var(--color-ink-2)]">
            PID {pid}
          </span>
          <span className="font-semibold text-[var(--color-ink)]">{pname}</span>
          {sigSum > 0 && <VerdictBadge score={sigSum} compact />}
        </div>
        {cmd && (
          <div className="mt-1.5 font-mono text-[11px] text-[var(--color-ink-2)] break-all bg-[var(--color-paper-2)] border border-[var(--color-rule)] px-2 py-1 rounded-[3px]">
            {cmd}
          </div>
        )}
      </div>
      {hasChildren && open && (
        <div className="pl-4 border-l border-[var(--color-rule-strong)] ml-2.5 space-y-1.5">
          {node.children!.map((child, idx) => (
            <ProcessTreeNode key={idx} node={child} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

function renderCellValue(val: unknown): React.ReactNode {
  if (val === null || val === undefined) {
    return <span className="text-[var(--color-muted)]">—</span>;
  }
  if (Array.isArray(val)) {
    return val
      .map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v)))
      .join(' | ');
  }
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
    return <hr className="border-[var(--color-rule)] my-1" />;
  }

  if (body === null || body === undefined || body === '') {
    return null;
  }

  if (fmt === 'TEXT') {
    return (
      <div className="text-xs leading-relaxed text-[var(--color-ink-2)] whitespace-pre-wrap break-words">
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
        <pre className="p-3 rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] font-mono text-[11px] leading-5 text-[var(--color-ink)] overflow-x-auto max-h-96 whitespace-pre-wrap">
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
        <div className="rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] overflow-hidden">
          <table className="w-full text-xs border-collapse">
            <tbody className="divide-y divide-[var(--color-rule)]">
              {entries.map(([k, v]) => (
                <tr key={k} className="g-row-hover">
                  <td className="px-3 py-1.5 text-[11px] font-medium text-[var(--color-muted)] w-44 align-top bg-[var(--color-paper-2)] border-r border-[var(--color-rule)]">
                    {toTitleCase(k)}
                  </td>
                  <td className="px-3 py-1.5 text-[11px] tabular-nums text-[var(--color-ink)] break-all">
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
        <div className="rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] overflow-hidden">
          <table className="w-full text-xs border-collapse">
            <tbody className="divide-y divide-[var(--color-rule)]">
              {parsed.map((pair, i) => (
                <tr key={i} className="g-row-hover">
                  <td className="px-3 py-1.5 text-[11px] font-medium text-[var(--color-muted)] w-44 align-top bg-[var(--color-paper-2)] border-r border-[var(--color-rule)]">
                    {toTitleCase(String(pair?.[0] ?? ''))}
                  </td>
                  <td className="px-3 py-1.5 text-[11px] tabular-nums text-[var(--color-ink)] break-all">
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
        <div className="rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] overflow-auto max-h-96">
          <table className="w-full text-xs text-left border-collapse">
            <thead className="sticky top-0 bg-[var(--color-paper-2)] border-b border-[var(--color-rule)]">
              <tr>
                {cols.map((col) => (
                  <th
                    key={col}
                    className="px-3 py-2 text-[10px] uppercase tracking-wider font-medium text-[var(--color-muted)] whitespace-nowrap"
                  >
                    {toTitleCase(col)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {parsed.map((row, rIdx) => (
                <tr key={rIdx} className="g-row-hover">
                  {cols.map((col) => (
                    <td
                      key={col}
                      className="px-3 py-1.5 text-[11px] text-[var(--color-ink)] break-words max-w-xs tabular-nums"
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
        <div className="p-3 rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] overflow-x-auto max-h-96">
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
    const parsed = safeParseJson<
      Array<{ url: string; name?: string }> | { url: string; name?: string }
    >(body);
    const items = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && 'url' in parsed
        ? [parsed]
        : [{ url: body, name: body }];

    const defangUrl = (raw: string) =>
      raw
        .replace(/^https:\/\//i, 'hxxps://')
        .replace(/^http:\/\//i, 'hxxp://');

    const isSafeHttpUrl = (raw: string): boolean => {
      try {
        const u = new URL(raw.trim());
        return u.protocol === 'http:' || u.protocol === 'https:';
      } catch {
        return false;
      }
    };

    return (
      <ul className="rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] divide-y divide-[var(--color-rule)] overflow-hidden">
        {items.map((item, i) => {
          const rawUrl = String(item.url ?? '').trim();
          const safeHttp = isSafeHttpUrl(rawUrl);
          const displayLabel = defangUrl(String(item.name || rawUrl));
          return (
            <li
              key={i}
              className="flex items-center justify-between gap-2 px-3 py-1.5 text-xs"
            >
              <div className="inline-flex items-center gap-1.5 min-w-0">
                <ExternalLink
                  className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]"
                  strokeWidth={1.75}
                />
                <span
                  className="font-mono break-all text-[var(--color-ink)]"
                  title={safeHttp ? 'Defanged indicator URL — use Copy to inspect safely' : 'Non-HTTP indicator scheme blocked from navigation'}
                >
                  {displayLabel}
                </span>
                {!safeHttp && (
                  <span className="shrink-0 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[10px] font-semibold uppercase tracking-[0.04em] text-[var(--verdict-critical)]">
                    Blocked Scheme
                  </span>
                )}
              </div>
              <CopyButton value={rawUrl} />
            </li>
          );
        })}
      </ul>
    );
  }

  if (fmt === 'TIMELINE') {
    const parsed = safeParseJson<
      Array<{
        title?: string;
        content?: string;
        opposite_content?: string;
        timestamp?: string;
        icon?: string;
      }>
    >(body);
    if (Array.isArray(parsed)) {
      return (
        <ol className="relative border-l border-[var(--color-rule-strong)] ml-2 space-y-3 pl-4">
          {parsed.map((item, idx) => (
            <li key={idx} className="relative">
              <span
                className="absolute -left-[21px] top-1.5 w-2 h-2 rounded-full"
                style={{ backgroundColor: 'var(--color-accent)' }}
              />
              <div className="flex items-center gap-2 text-xs font-semibold text-[var(--color-ink)]">
                <Clock className="w-3 h-3 text-[var(--color-muted)]" />
                <span>{item.title || 'Event'}</span>
                {(item.opposite_content || item.timestamp) && (
                  <span className="text-[11px] font-normal tabular-nums text-[var(--color-muted)]">
                    {item.opposite_content || item.timestamp}
                  </span>
                )}
              </div>
              {item.content && (
                <p className="text-xs text-[var(--color-ink-2)] mt-0.5">{item.content}</p>
              )}
            </li>
          ))}
        </ol>
      );
    }
  }

  if (fmt === 'IMAGE') {
    const parsed = safeParseJson<
      Array<{ img?: { sha256?: string; name?: string; description?: string } }>
    >(body);
    if (Array.isArray(parsed)) {
      return (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {parsed.map((item, idx) => (
            <div
              key={idx}
              className="rounded-[4px] border border-[var(--color-rule)] p-2 bg-[var(--color-paper-inset)]"
            >
              {item.img?.sha256 ? (
                <img
                  src={`/api/v4/file/download/${encodeURIComponent(item.img.sha256)}/?encoding=raw`}
                  alt={item.img.description || item.img.name || 'Section image'}
                  className="max-h-64 w-full object-contain rounded-[2px]"
                />
              ) : (
                <div className="flex items-center gap-2 text-xs text-[var(--color-muted)] p-4">
                  <ImageIcon className="w-4 h-4" />
                  <span>Image artifact</span>
                </div>
              )}
              {(item.img?.description || item.img?.name) && (
                <p className="text-[11px] text-[var(--color-muted)] mt-1.5 truncate">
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
    <pre className="p-2.5 rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] font-mono text-[11px] text-[var(--color-ink-2)] overflow-x-auto whitespace-pre-wrap">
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
  const vToken = VERDICT_TOKENS[scoreToVerdict(score)];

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

  const isNested = depth > 0;
  const accentColor = sectionHighlighted
    ? 'var(--color-accent)'
    : score !== 0
      ? vToken.fg
      : undefined;

  return (
    <div
      className={
        isNested
          ? 'border-l border-[var(--color-rule-strong)] pl-3 mt-2'
          : 'border-l-2 bg-[var(--color-paper-2)]'
      }
      style={
        isNested
          ? sectionHighlighted
            ? { borderLeftColor: 'var(--color-accent)' }
            : undefined
          : {
              borderLeftColor: accentColor ?? 'transparent',
              backgroundColor: sectionHighlighted ? 'var(--color-accent-soft)' : undefined,
            }
      }
    >
      <button
        type="button"
        onClick={() => setCollapsed((c) => !c)}
        className={`w-full flex items-center justify-between gap-2 text-left g-row-hover cursor-pointer ${
          isNested ? 'py-1.5 px-2 rounded-[3px]' : 'px-3.5 py-2'
        }`}
      >
        <div className="flex items-center gap-2 min-w-0">
          {collapsed ? (
            <ChevronRight className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" />
          )}
          {section.heuristic && <VerdictBadge score={section.heuristic.score} compact />}
          <span className="text-xs font-semibold text-[var(--color-ink)] truncate">
            {section.title_text}
          </span>
        </div>
        <span className="text-[10px] font-medium uppercase tracking-wider text-[var(--color-muted)] shrink-0">
          {section.body_format}
        </span>
      </button>

      {!collapsed && (
        <div className={isNested ? 'pt-1.5 pb-1 pl-2 space-y-2.5' : 'px-4 pb-3.5 pt-1 space-y-2.5'}>
          <SectionBodyRenderer format={section.body_format} body={section.body} />

          {(section.heuristic || uniqueAttacks.length > 0 || tagEntries.length > 0) && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              {section.heuristic && heurKey && (
                <button
                  type="button"
                  onClick={() => toggleHighlight(heurKey)}
                  className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[3px] border text-[11px] tabular-nums transition-[background-color,border-color,color] cursor-pointer"
                  style={
                    isHighlighted(heurKey)
                      ? {
                          backgroundColor: 'var(--color-accent-soft)',
                          borderColor: 'var(--color-accent)',
                          color: 'var(--color-ink)',
                        }
                      : {
                          backgroundColor: 'var(--color-paper-inset)',
                          borderColor: 'var(--color-rule)',
                          color: 'var(--color-ink-2)',
                        }
                  }
                >
                  <ShieldAlert className="w-3 h-3 shrink-0" style={{ color: vToken.fg }} />
                  <span className="font-semibold" style={{ color: vToken.fg }}>
                    {section.heuristic.score >= 0 ? '+' : ''}
                    {section.heuristic.score}
                  </span>
                  <span className="text-[var(--color-ink)]">{section.heuristic.heur_id}</span>
                  <span className="text-[var(--color-muted)]">·</span>
                  <span>{section.heuristic.name}</span>
                </button>
              )}

              {section.heuristic?.signatures &&
                Object.entries(section.heuristic.signatures).map(([sigName, count]) => (
                  <span
                    key={sigName}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] text-[11px] tabular-nums"
                  >
                    <Layers className="w-3 h-3 text-[var(--color-muted)]" />
                    {sigName}
                    {count > 1 ? ` ×${count}` : ''}
                  </span>
                ))}

              {uniqueAttacks.map((attId) => {
                const key = `attack__${attId}`;
                const active = isHighlighted(key);
                return (
                  <button
                    key={attId}
                    type="button"
                    onClick={() => toggleHighlight(key)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] border text-[11px] font-medium transition-[background-color,border-color,color] cursor-pointer"
                    style={
                      active
                        ? {
                            backgroundColor: 'var(--verdict-malicious-bg)',
                            borderColor: 'var(--verdict-malicious-rule)',
                            color: 'var(--verdict-malicious)',
                          }
                        : {
                            backgroundColor: 'var(--color-paper-inset)',
                            borderColor: 'var(--color-rule)',
                            color: 'var(--color-ink-2)',
                          }
                    }
                  >
                    ATT&CK {attId}
                  </button>
                );
              })}

              {tagEntries.map((t) => {
                const active = isHighlighted(t.key);
                return (
                  <button
                    key={t.key}
                    type="button"
                    onClick={() => toggleHighlight(t.key)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] border text-[11px] transition-[background-color,border-color,color] max-w-full cursor-pointer"
                    style={
                      active
                        ? {
                            backgroundColor: 'var(--color-accent-soft)',
                            borderColor: 'var(--color-accent)',
                            color: 'var(--color-ink)',
                          }
                        : {
                            backgroundColor: 'var(--color-paper-inset)',
                            borderColor: 'var(--color-rule)',
                            color: 'var(--color-ink-2)',
                          }
                    }
                  >
                    <span className="text-[var(--color-muted)]">{t.type}:</span>
                    <span className="truncate max-w-[220px]">{t.value}</span>
                  </button>
                );
              })}
            </div>
          )}

          {section.subsections && section.subsections.length > 0 && (
            <div className="space-y-1.5 pt-1">
              {section.subsections.map((sub, i) => (
                <ResultSectionRenderer key={i} section={sub} depth={depth + 1} />
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
