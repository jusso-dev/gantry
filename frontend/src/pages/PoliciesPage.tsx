import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Archive,
  Code,
  FileCheck2,
  FileSpreadsheet,
  FileText,
  Image as ImageIcon,
  Loader2,
  Plus,
  RotateCcw,
  Save,
  Shield,
  Trash2,
} from 'lucide-react';
import { cdrApi } from '../api/client';
import type {
  ArchiveDisallowedAction,
  CdrPolicy,
  HtmlSvgPolicy,
  ImagePolicy,
  OoxmlPolicy,
  PdfPolicy,
  PolicyAction,
} from '../api/types';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';

type RiskLevel = 'High' | 'Medium' | 'Low';

interface RuleDefinition<K extends string> {
  key: K;
  label: string;
  description: string;
  risk: RiskLevel;
}

const BUILTIN_NAMES = new Set(['default', 'strict', 'permissive']);

const PDF_RULES: Array<RuleDefinition<keyof PdfPolicy>> = [
  {
    key: 'javascript',
    label: 'JavaScript',
    description: 'Embedded /JS and /JavaScript streams capable of client-side exploitation or phishing redirects.',
    risk: 'High',
  },
  {
    key: 'actions',
    label: 'Active Actions',
    description: 'Automatic triggers including /OpenAction, /AA, /Launch, and /SubmitForm command execution hooks.',
    risk: 'High',
  },
  {
    key: 'acroform',
    label: 'AcroForm / XFA',
    description: 'Interactive PDF forms and dynamic XML Forms Architecture payloads frequently abused in exploits.',
    risk: 'Medium',
  },
  {
    key: 'embedded_files',
    label: 'Embedded Files',
    description: 'File attachments (/EmbeddedFiles, /FileAttachment) used to smuggle droppers inside benign PDFs.',
    risk: 'High',
  },
  {
    key: 'external_links',
    label: 'External Links',
    description: 'Outbound /URI and /GoToR annotations pointing to external credential-harvesting or SMB servers.',
    risk: 'Medium',
  },
  {
    key: 'metadata',
    label: 'Metadata',
    description: 'Document /Info dictionary and XMP XML streams containing author names, host paths, and tool versions.',
    risk: 'Low',
  },
];

const OOXML_RULES: Array<RuleDefinition<keyof OoxmlPolicy>> = [
  {
    key: 'macros',
    label: 'VBA Macros',
    description: 'Binary vbaProject.bin and macro-enabled parts that execute arbitrary code on Office open.',
    risk: 'High',
  },
  {
    key: 'activex',
    label: 'ActiveX Controls',
    description: 'Embedded ActiveX control XML/binary definitions capable of COM object instantiation.',
    risk: 'High',
  },
  {
    key: 'embedded_files',
    label: 'Embedded OLE Files',
    description: 'Embedded packages, OLE objects, and nested binaries stored in word/xl/ppt embeddings folders.',
    risk: 'High',
  },
  {
    key: 'external_links',
    label: 'External Links & Templates',
    description: 'External relationship targets (TargetMode="External") and remote attached document templates.',
    risk: 'High',
  },
  {
    key: 'dde',
    label: 'DDE & Data Connections',
    description: 'Dynamic Data Exchange fields, external workbook connections, and query tables.',
    risk: 'High',
  },
  {
    key: 'metadata',
    label: 'Document Metadata',
    description: 'Core, app, and custom document properties exposing internal authors, revisions, and org info.',
    risk: 'Low',
  },
];

const HTML_SVG_RULES: Array<RuleDefinition<keyof HtmlSvgPolicy>> = [
  {
    key: 'scripts',
    label: 'Scripts',
    description: 'Inline or external <script> elements executing arbitrary JavaScript in browser or preview contexts.',
    risk: 'High',
  },
  {
    key: 'embedded_objects',
    label: 'Embedded Objects / Iframes',
    description: '<iframe>, <object>, <embed>, and <foreignObject> containers loading active or remote content.',
    risk: 'High',
  },
  {
    key: 'event_handlers',
    label: 'Inline Event Handlers',
    description: 'DOM attributes such as onload, onerror, onclick, and onmouseover used for XSS and SVG payload triggers.',
    risk: 'High',
  },
  {
    key: 'external_uris',
    label: 'External / JS URIs',
    description: 'javascript:, data:, vbscript:, and remote external xlink:href / src references.',
    risk: 'Medium',
  },
  {
    key: 'xml_entities',
    label: 'XML Entities / DTD',
    description: 'DOCTYPE declarations and ENTITY definitions vulnerable to XXE data exfiltration and entity expansion.',
    risk: 'High',
  },
];

const IMAGE_RULES: Array<RuleDefinition<keyof ImagePolicy>> = [
  {
    key: 'metadata',
    label: 'EXIF / XMP / Text Metadata',
    description: 'APP1 EXIF, XMP, ICC comment segments, and PNG tEXt/zTXt/iTXt chunks carrying GPS data or stego payloads.',
    risk: 'Low',
  },
  {
    key: 'trailing_data',
    label: 'Trailing Polyglot Data',
    description: 'Appended bytes after JPEG EOI (FFD9) or PNG IEND markers used to hide archives or executables.',
    risk: 'High',
  },
];

function createDefaultPolicy(name = 'default'): CdrPolicy {
  if (name === 'strict') {
    return {
      name: 'strict',
      description: 'Zero-trust high-assurance policy — disallows active threats and enforces strict archive bounds.',
      builtin: true,
      pdf: {
        javascript: 'disallow',
        actions: 'disallow',
        acroform: 'sanitise',
        embedded_files: 'disallow',
        external_links: 'sanitise',
        metadata: 'sanitise',
      },
      ooxml: {
        macros: 'disallow',
        activex: 'disallow',
        embedded_files: 'disallow',
        external_links: 'sanitise',
        dde: 'disallow',
        metadata: 'sanitise',
      },
      html_svg: {
        scripts: 'disallow',
        embedded_objects: 'disallow',
        event_handlers: 'sanitise',
        external_uris: 'sanitise',
        xml_entities: 'disallow',
      },
      images: {
        metadata: 'sanitise',
        trailing_data: 'sanitise',
      },
      archive: {
        recursive: true,
        max_depth: 3,
        max_files: 100,
        executables: 'disallow',
        on_disallowed_member: 'disallow_archive',
      },
    };
  }

  if (name === 'permissive') {
    return {
      name: 'permissive',
      description: 'Balanced business continuity policy — sanitises active scripts/macros while preserving links and metadata.',
      builtin: true,
      pdf: {
        javascript: 'sanitise',
        actions: 'sanitise',
        acroform: 'allow',
        embedded_files: 'sanitise',
        external_links: 'allow',
        metadata: 'allow',
      },
      ooxml: {
        macros: 'sanitise',
        activex: 'sanitise',
        embedded_files: 'sanitise',
        external_links: 'allow',
        dde: 'sanitise',
        metadata: 'allow',
      },
      html_svg: {
        scripts: 'sanitise',
        embedded_objects: 'sanitise',
        event_handlers: 'sanitise',
        external_uris: 'allow',
        xml_entities: 'sanitise',
      },
      images: {
        metadata: 'allow',
        trailing_data: 'sanitise',
      },
      archive: {
        recursive: true,
        max_depth: 5,
        max_files: 500,
        executables: 'sanitise',
        on_disallowed_member: 'remove',
      },
    };
  }

  return {
    name,
    description: 'Recommended enterprise CDR baseline — sanitises active content across all formats while preserving business fidelity.',
    builtin: BUILTIN_NAMES.has(name),
    pdf: {
      javascript: 'sanitise',
      actions: 'sanitise',
      acroform: 'sanitise',
      embedded_files: 'sanitise',
      external_links: 'sanitise',
      metadata: 'sanitise',
    },
    ooxml: {
      macros: 'sanitise',
      activex: 'sanitise',
      embedded_files: 'sanitise',
      external_links: 'sanitise',
      dde: 'sanitise',
      metadata: 'sanitise',
    },
    html_svg: {
      scripts: 'sanitise',
      embedded_objects: 'sanitise',
      event_handlers: 'sanitise',
      external_uris: 'sanitise',
      xml_entities: 'sanitise',
    },
    images: {
      metadata: 'sanitise',
      trailing_data: 'sanitise',
    },
    archive: {
      recursive: true,
      max_depth: 4,
      max_files: 256,
      executables: 'disallow',
      on_disallowed_member: 'remove',
    },
  };
}

function normalizePolicy(raw: Partial<CdrPolicy> & { name: string }): CdrPolicy {
  const base = createDefaultPolicy(raw.name);
  return {
    name: raw.name,
    description: raw.description ?? base.description,
    builtin: raw.builtin ?? BUILTIN_NAMES.has(raw.name),
    updated_at: raw.updated_at,
    pdf: { ...base.pdf, ...(raw.pdf ?? {}) },
    ooxml: { ...base.ooxml, ...(raw.ooxml ?? {}) },
    html_svg: { ...base.html_svg, ...(raw.html_svg ?? {}) },
    images: { ...base.images, ...(raw.images ?? {}) },
    archive: { ...base.archive, ...(raw.archive ?? {}) },
  };
}

function normalizePolicyList(raw: unknown): CdrPolicy[] {
  const arr = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object'
      ? (Array.isArray((raw as Record<string, unknown>).policies)
          ? ((raw as Record<string, unknown>).policies as unknown[])
          : Array.isArray((raw as Record<string, unknown>).items)
            ? ((raw as Record<string, unknown>).items as unknown[])
            : [])
      : [];
  return arr
    .filter((p): p is Partial<CdrPolicy> & { name: string } => Boolean(p && typeof p === 'object' && 'name' in p))
    .map((p) => normalizePolicy(p));
}

function RiskBadge({ risk }: { risk: RiskLevel }) {
  const cls =
    risk === 'High'
      ? 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
      : risk === 'Medium'
        ? 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
        : 'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]';

  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border font-mono text-[10px] font-semibold uppercase tracking-[0.04em] ${cls}`}
    >
      {risk}
    </span>
  );
}

function ActionSegmentedControl({
  value,
  onChange,
  ariaLabel,
}: {
  value: PolicyAction;
  onChange: (next: PolicyAction) => void;
  ariaLabel: string;
}) {
  const options: Array<{ id: PolicyAction; label: string; activeClass: string }> = [
    {
      id: 'allow',
      label: 'Allow',
      activeClass:
        'bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] border-[var(--verdict-safe-rule)] font-semibold',
    },
    {
      id: 'sanitise',
      label: 'Sanitise',
      activeClass:
        'bg-[var(--color-accent)] text-[var(--color-accent-ink)] border-[var(--color-accent)] font-semibold',
    },
    {
      id: 'disallow',
      label: 'Disallow',
      activeClass:
        'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] border-[var(--verdict-critical-rule)] font-semibold',
    },
  ];

  return (
    <div
      role="group"
      aria-label={ariaLabel}
      className="inline-flex items-center rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] p-0.5 gap-0.5 shrink-0"
    >
      {options.map((opt) => {
        const selected = value === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            onClick={() => onChange(opt.id)}
            aria-pressed={selected}
            className={`px-2.5 h-7 rounded-[var(--radius-xs)] border text-[11px] whitespace-nowrap transition-[background-color,color,border-color] duration-[var(--dur-short)] cursor-pointer ${
              selected
                ? opt.activeClass
                : 'border-transparent text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)]'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

function PolicyMatrixSection<T extends object>({
  title,
  subtitle,
  icon: Icon,
  rules,
  values,
  onRuleChange,
}: {
  title: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
  rules: Array<RuleDefinition<Extract<keyof T, string>>>;
  values: T;
  onRuleChange: (key: Extract<keyof T, string>, action: PolicyAction) => void;
}) {
  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header bg-[var(--color-paper-inset)]">
        <div className="flex items-center gap-2 min-w-0">
          <Icon className="w-4 h-4 text-[var(--color-accent)] shrink-0" strokeWidth={1.75} />
          <div className="min-w-0">
            <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              {title}
            </h2>
            <p className="text-[11px] text-[var(--color-muted)]">{subtitle}</p>
          </div>
        </div>
        <span className="font-mono text-[10px] tabular-nums text-[var(--color-muted)] whitespace-nowrap">
          {rules.length} controls
        </span>
      </div>

      <div className="divide-y divide-[var(--color-rule)]">
        {rules.map((rule) => {
          const current = (values[rule.key] as PolicyAction) || 'sanitise';
          return (
            <div
              key={rule.key}
              className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover"
            >
              <div className="min-w-0 space-y-0.5 pr-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold text-[var(--color-ink)]">{rule.label}</span>
                  <RiskBadge risk={rule.risk} />
                </div>
                <p className="text-[11px] text-[var(--color-muted)] leading-relaxed">
                  {rule.description}
                </p>
              </div>

              <ActionSegmentedControl
                value={current}
                onChange={(next) => onRuleChange(rule.key, next)}
                ariaLabel={`${title} — ${rule.label}`}
              />
            </div>
          );
        })}
      </div>
    </section>
  );
}

export function PoliciesPage() {
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [policies, setPolicies] = useState<CdrPolicy[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedName, setSelectedName] = useState<string>(() => searchParams.get('policy') || 'default');
  const [draft, setDraft] = useState<CdrPolicy | null>(null);
  const [dirty, setDirty] = useState(false);

  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // New Policy Modal
  const [newOpen, setNewOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [cloneSource, setCloneSource] = useState('default');
  const [creating, setCreating] = useState(false);

  const loadPolicies = useCallback(
    async (preferredName?: string) => {
      setLoading(true);
      try {
        const raw = await cdrApi.listPolicies();
        let list = normalizePolicyList(raw);
        if (list.length === 0) {
          list = [
            createDefaultPolicy('default'),
            createDefaultPolicy('strict'),
            createDefaultPolicy('permissive'),
          ];
        }
        setPolicies(list);

        const targetName = preferredName || searchParams.get('policy') || selectedName;
        const found = list.find((p) => p.name === targetName) ?? list[0];
        if (found) {
          setSelectedName(found.name);
          setDraft(structuredClone(found));
          setDirty(false);
        }
      } catch (err) {
        const fallback = [
          createDefaultPolicy('default'),
          createDefaultPolicy('strict'),
          createDefaultPolicy('permissive'),
        ];
        setPolicies(fallback);
        const found = fallback.find((p) => p.name === selectedName) ?? fallback[0];
        setSelectedName(found.name);
        setDraft(structuredClone(found));
        setDirty(false);
        toast.error(err instanceof Error ? err.message : 'Failed to load CDR policies from server');
      } finally {
        setLoading(false);
      }
    },
    [searchParams, selectedName, toast]
  );

  useEffect(() => {
    void loadPolicies();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectPolicy = (policy: CdrPolicy) => {
    setSelectedName(policy.name);
    setDraft(structuredClone(policy));
    setDirty(false);
    setSearchParams({ policy: policy.name }, { replace: true });
  };

  const updateDraft = (updater: (prev: CdrPolicy) => CdrPolicy) => {
    setDraft((prev) => {
      if (!prev) return prev;
      return updater(prev);
    });
    setDirty(true);
  };

  const isBuiltin = useMemo(() => {
    if (!draft) return false;
    return Boolean(draft.builtin || BUILTIN_NAMES.has(draft.name));
  }, [draft]);

  const handleSave = async () => {
    if (!draft) return;
    setSaving(true);
    try {
      const saved = await cdrApi.savePolicy(draft.name, draft);
      const normalized = normalizePolicy(saved && saved.name ? saved : draft);
      setPolicies((prev) => {
        const idx = prev.findIndex((p) => p.name === normalized.name);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = normalized;
          return next;
        }
        return [...prev, normalized];
      });
      setDraft(structuredClone(normalized));
      setDirty(false);
      toast.success(`Saved CDR policy "${normalized.name}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to save policy "${draft.name}"`);
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    if (!draft) return;
    setResetting(true);
    try {
      const reset = await cdrApi.resetPolicy(draft.name);
      const normalized = normalizePolicy(reset && reset.name ? reset : createDefaultPolicy(draft.name));
      setPolicies((prev) => prev.map((p) => (p.name === normalized.name ? normalized : p)));
      setDraft(structuredClone(normalized));
      setDirty(false);
      toast.success(`Reset "${normalized.name}" policy to built-in defaults`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to reset policy "${draft.name}"`);
    } finally {
      setResetting(false);
    }
  };

  const handleDelete = async () => {
    if (!draft || isBuiltin) return;
    setDeleting(true);
    const nameToDelete = draft.name;
    try {
      await cdrApi.deletePolicy(nameToDelete);
      toast.success(`Deleted custom policy "${nameToDelete}"`);
      const remaining = policies.filter((p) => p.name !== nameToDelete);
      setPolicies(remaining);
      const next = remaining[0] ?? createDefaultPolicy('default');
      setSelectedName(next.name);
      setDraft(structuredClone(next));
      setDirty(false);
      setSearchParams({ policy: next.name }, { replace: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to delete policy "${nameToDelete}"`);
    } finally {
      setDeleting(false);
    }
  };

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newName
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-');
    if (!cleaned) {
      toast.error('Enter a valid policy name (letters, numbers, hyphens, underscores).');
      return;
    }
    if (policies.some((p) => p.name === cleaned)) {
      toast.error(`Policy "${cleaned}" already exists.`);
      return;
    }

    const base = policies.find((p) => p.name === cloneSource) ?? createDefaultPolicy('default');
    const createdPolicy: CdrPolicy = {
      ...structuredClone(base),
      name: cleaned,
      description: newDescription.trim() || `Custom CDR policy cloned from ${base.name}.`,
      builtin: false,
    };

    setCreating(true);
    try {
      const saved = await cdrApi.savePolicy(cleaned, createdPolicy);
      const normalized = normalizePolicy(saved && saved.name ? saved : createdPolicy);
      setPolicies((prev) => [...prev, normalized]);
      setSelectedName(normalized.name);
      setDraft(structuredClone(normalized));
      setDirty(false);
      setSearchParams({ policy: normalized.name }, { replace: true });
      setNewOpen(false);
      setNewName('');
      setNewDescription('');
      toast.success(`Created CDR policy "${normalized.name}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to create policy "${cleaned}"`);
    } finally {
      setCreating(false);
    }
  };

  // Summary counts for active draft
  const policyStats = useMemo(() => {
    if (!draft) return { allow: 0, sanitise: 0, disallow: 0 };
    const actions: PolicyAction[] = [
      ...Object.values(draft.pdf),
      ...Object.values(draft.ooxml),
      ...Object.values(draft.html_svg),
      ...Object.values(draft.images),
      draft.archive.executables,
    ];
    return {
      allow: actions.filter((a) => a === 'allow').length,
      sanitise: actions.filter((a) => a === 'sanitise').length,
      disallow: actions.filter((a) => a === 'disallow').length,
    };
  }, [draft]);

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
              CDR Policy Management
            </h1>
            <span className="px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-teal)]">
              Content Management
            </span>
          </div>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Define per-format Content Disarm &amp; Reconstruction rules enforced across REST API, ICAP gateway, and Clean File workbench.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link to="/clean" className="g-btn-secondary">
            <FileCheck2 className="w-3.5 h-3.5" strokeWidth={1.75} />
            Test in Clean File
          </Link>
          <button
            type="button"
            onClick={() => {
              setCloneSource(selectedName || 'default');
              setNewOpen(true);
            }}
            className="g-btn-primary"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            New Policy
          </button>
        </div>
      </div>

      {/* Policy Selector + Editor Split */}
      <div className="grid grid-cols-1 xl:grid-cols-[260px_1fr] gap-5 items-start">
        {/* Left Policy Rail */}
        <aside className="g-surface overflow-hidden">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <Shield className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
              <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Saved Policies
              </h2>
            </div>
            <span className="font-mono text-[10px] tabular-nums text-[var(--color-muted)]">
              {policies.length}
            </span>
          </div>

          {loading ? (
            <div className="p-6 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin text-[var(--color-accent)]" />
              Loading policies…
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {policies.map((pol) => {
                const active = pol.name === selectedName;
                const builtin = Boolean(pol.builtin || BUILTIN_NAMES.has(pol.name));
                return (
                  <button
                    key={pol.name}
                    type="button"
                    onClick={() => handleSelectPolicy(pol)}
                    className={`w-full text-left px-3.5 py-3 transition-colors duration-[var(--dur-short)] cursor-pointer relative ${
                      active
                        ? "bg-[var(--color-accent-soft)] before:content-[''] before:absolute before:left-0 before:top-0 before:bottom-0 before:w-[3px] before:bg-[var(--color-accent)]"
                        : 'hover:bg-[var(--color-paper-3)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-[var(--color-ink)] truncate">
                        {pol.name}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded-[var(--radius-xs)] border font-mono text-[9px] uppercase tracking-[0.04em] shrink-0 ${
                          builtin
                            ? 'border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[var(--color-muted)]'
                            : 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]'
                        }`}
                      >
                        {builtin ? 'Built-in' : 'Custom'}
                      </span>
                    </div>
                    {pol.description && (
                      <p className="text-[11px] text-[var(--color-muted)] mt-1 line-clamp-2 leading-snug">
                        {pol.description}
                      </p>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        {/* Right Policy Matrix Workspace */}
        {draft && (
          <div className="space-y-4 min-w-0">
            {/* Active Policy Control Header */}
            <section className="g-surface overflow-hidden">
              <div className="p-4 flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-2 flex-1 min-w-[240px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono text-base font-bold text-[var(--color-ink)]">
                      {draft.name}
                    </h2>
                    <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] font-mono text-[10px] uppercase text-[var(--color-ink-2)]">
                      {isBuiltin ? 'Built-in Policy' : 'Custom Policy'}
                    </span>
                    {dirty && (
                      <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] font-mono text-[10px] font-semibold uppercase text-[var(--verdict-suspicious)]">
                        Unsaved Changes
                      </span>
                    )}
                  </div>

                  <input
                    type="text"
                    value={draft.description ?? ''}
                    onChange={(e) =>
                      updateDraft((p) => ({ ...p, description: e.target.value }))
                    }
                    placeholder="Policy description…"
                    className="g-input !h-8 text-xs max-w-2xl"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  {isBuiltin ? (
                    <button
                      type="button"
                      disabled={resetting || saving}
                      onClick={() => void handleReset()}
                      className="g-btn-secondary"
                    >
                      {resetting ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <RotateCcw className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Reset to Defaults
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={deleting || saving}
                      onClick={() => void handleDelete()}
                      className="g-btn-danger"
                    >
                      {deleting ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Delete
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSave()}
                    className="g-btn-primary"
                  >
                    {saving ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Save className="w-3.5 h-3.5" strokeWidth={1.75} />
                    )}
                    {saving ? 'Saving…' : 'Save Policy'}
                  </button>
                </div>
              </div>

              {/* Policy Action Distribution Strip */}
              <div className="border-t border-[var(--color-rule)] bg-[var(--color-paper-inset)] grid grid-cols-3 divide-x divide-[var(--color-rule)]">
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                    Sanitise Rules
                  </span>
                  <span className="font-mono text-sm font-bold tabular-nums text-[var(--color-accent)]">
                    {policyStats.sanitise}
                  </span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                    Disallow Rules
                  </span>
                  <span className="font-mono text-sm font-bold tabular-nums text-[var(--verdict-critical)]">
                    {policyStats.disallow}
                  </span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                    Allow Rules
                  </span>
                  <span className="font-mono text-sm font-bold tabular-nums text-[var(--verdict-safe)]">
                    {policyStats.allow}
                  </span>
                </div>
              </div>
            </section>

            {/* Category 1: PDF Documents */}
            <PolicyMatrixSection
              title="PDF Documents"
              subtitle="Structural controls for Adobe PDF streams, scripting, forms, and attachments."
              icon={FileText}
              rules={PDF_RULES}
              values={draft.pdf}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, pdf: { ...p.pdf, [key]: action } }))
              }
            />

            {/* Category 2: Microsoft Office (OOXML) */}
            <PolicyMatrixSection
              title="Microsoft Office (OOXML)"
              subtitle="Reconstruction controls for Word (.docx/.docm), Excel (.xlsx/.xlsm), and PowerPoint (.pptx/.pptm)."
              icon={FileSpreadsheet}
              rules={OOXML_RULES}
              values={draft.ooxml}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, ooxml: { ...p.ooxml, [key]: action } }))
              }
            />

            {/* Category 3: HTML & SVG */}
            <PolicyMatrixSection
              title="HTML & SVG"
              subtitle="DOM & vector markup sanitisation for web documents, email bodies, and scalable vector graphics."
              icon={Code}
              rules={HTML_SVG_RULES}
              values={draft.html_svg}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, html_svg: { ...p.html_svg, [key]: action } }))
              }
            />

            {/* Category 4: Images (JPEG & PNG) */}
            <PolicyMatrixSection
              title="Images (JPEG & PNG)"
              subtitle="Binary segment reconstruction stripping metadata chunks and appended polyglot payloads."
              icon={ImageIcon}
              rules={IMAGE_RULES}
              values={draft.images}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, images: { ...p.images, [key]: action } }))
              }
            />

            {/* Category 5: Archives (ZIP) */}
            <section className="g-surface overflow-hidden">
              <div className="g-panel-header bg-[var(--color-paper-inset)]">
                <div className="flex items-center gap-2">
                  <Archive className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
                  <div>
                    <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                      Archives (ZIP)
                    </h2>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Recursive unpacking limits and containment rules for nested files inside ZIP archives.
                    </p>
                  </div>
                </div>
                <span className="font-mono text-[10px] tabular-nums text-[var(--color-muted)]">
                  5 controls
                </span>
              </div>

              <div className="divide-y divide-[var(--color-rule)]">
                {/* Recursive CDR Toggle */}
                <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--color-ink)]">
                        Recursive CDR
                      </span>
                      <RiskBadge risk="High" />
                    </div>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Unpack archive members, apply this CDR policy recursively to every supported file, and rebuild a clean ZIP.
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={draft.archive.recursive}
                    onClick={() =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, recursive: !p.archive.recursive },
                      }))
                    }
                    className={`inline-flex items-center gap-2 px-3 h-8 rounded-[var(--radius-sm)] border font-mono text-xs font-semibold transition-colors duration-[var(--dur-short)] cursor-pointer shrink-0 ${
                      draft.archive.recursive
                        ? 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]'
                        : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]'
                    }`}
                  >
                    <span
                      className={`w-2 h-2 rounded-full ${
                        draft.archive.recursive ? 'bg-[var(--color-teal)]' : 'bg-[var(--color-rule-strong)]'
                      }`}
                    />
                    {draft.archive.recursive ? 'Enabled' : 'Disabled'}
                  </button>
                </div>

                {/* Max Depth & Max Files */}
                <div className="px-4 py-3 grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <label htmlFor="archive-max-depth" className="text-xs font-semibold text-[var(--color-ink)]">
                          Max Depth
                        </label>
                        <RiskBadge risk="Medium" />
                      </div>
                      <p className="text-[11px] text-[var(--color-muted)]">
                        Maximum nested archive depth before halting recursion (zip-bomb guard).
                      </p>
                    </div>
                    <input
                      id="archive-max-depth"
                      type="number"
                      min={1}
                      max={16}
                      value={draft.archive.max_depth}
                      onChange={(e) =>
                        updateDraft((p) => ({
                          ...p,
                          archive: {
                            ...p.archive,
                            max_depth: Math.max(1, Math.min(16, Number(e.target.value) || 1)),
                          },
                        }))
                      }
                      className="g-input !w-20 !h-8 text-right font-mono tabular-nums shrink-0"
                    />
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <label htmlFor="archive-max-files" className="text-xs font-semibold text-[var(--color-ink)]">
                          Max Files
                        </label>
                        <RiskBadge risk="Medium" />
                      </div>
                      <p className="text-[11px] text-[var(--color-muted)]">
                        Maximum member count processed per archive submission.
                      </p>
                    </div>
                    <input
                      id="archive-max-files"
                      type="number"
                      min={1}
                      max={5000}
                      value={draft.archive.max_files}
                      onChange={(e) =>
                        updateDraft((p) => ({
                          ...p,
                          archive: {
                            ...p.archive,
                            max_files: Math.max(1, Math.min(5000, Number(e.target.value) || 1)),
                          },
                        }))
                      }
                      className="g-input !w-24 !h-8 text-right font-mono tabular-nums shrink-0"
                    />
                  </div>
                </div>

                {/* Executables Inside Archive */}
                <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover">
                  <div className="space-y-0.5 pr-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--color-ink)]">
                        Executables Inside Archive
                      </span>
                      <RiskBadge risk="High" />
                    </div>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Handling for PE, ELF, Mach-O, script, and installer binaries discovered inside ZIP archives.
                    </p>
                  </div>
                  <ActionSegmentedControl
                    value={draft.archive.executables}
                    onChange={(next) =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, executables: next },
                      }))
                    }
                    ariaLabel="Archives — Executables Inside Archive"
                  />
                </div>

                {/* On Disallowed Member */}
                <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover">
                  <div className="space-y-0.5 pr-2">
                    <div className="flex items-center gap-2">
                      <label htmlFor="archive-on-disallowed" className="text-xs font-semibold text-[var(--color-ink)]">
                        On Disallowed Member
                      </label>
                      <RiskBadge risk="High" />
                    </div>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Action when a nested member violates policy: strip the offending member or block the entire archive.
                    </p>
                  </div>
                  <select
                    id="archive-on-disallowed"
                    value={draft.archive.on_disallowed_member}
                    onChange={(e) =>
                      updateDraft((p) => ({
                        ...p,
                        archive: {
                          ...p.archive,
                          on_disallowed_member: e.target.value as ArchiveDisallowedAction,
                        },
                      }))
                    }
                    className="g-input !w-auto min-w-[200px] !h-8 font-mono text-xs shrink-0"
                  >
                    <option value="remove">Remove disallowed member</option>
                    <option value="disallow_archive">Disallow entire archive</option>
                    <option value="pass_through">Pass through unchanged</option>
                  </select>
                </div>
              </div>
            </section>
          </div>
        )}
      </div>

      {/* Create Custom Policy Modal */}
      <Modal
        open={newOpen}
        onClose={() => setNewOpen(false)}
        title="Create Custom CDR Policy"
        subtitle="Clone an existing baseline policy and tailor per-format Allow / Sanitise / Disallow rules"
        footer={
          <>
            <button type="button" onClick={() => setNewOpen(false)} className="g-btn-secondary">
              Cancel
            </button>
            <button
              type="submit"
              form="create-policy-form"
              disabled={creating}
              className="g-btn-primary"
            >
              {creating && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {creating ? 'Creating…' : 'Create Policy'}
            </button>
          </>
        }
      >
        <form id="create-policy-form" onSubmit={(e) => void handleCreatePolicy(e)} className="space-y-4">
          <div>
            <label htmlFor="new-policy-name" className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
              Policy Name
            </label>
            <input
              id="new-policy-name"
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. finance-ingress"
              className="g-input font-mono"
            />
            <p className="text-[11px] text-[var(--color-muted)] mt-1">
              Lowercase identifier used in <code className="font-mono">?policy=&lt;name&gt;</code> API and ICAP URLs.
            </p>
          </div>

          <div>
            <label htmlFor="new-policy-clone" className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
              Clone Baseline From
            </label>
            <select
              id="new-policy-clone"
              value={cloneSource}
              onChange={(e) => setCloneSource(e.target.value)}
              className="g-input font-mono"
            >
              {policies.map((p) => (
                <option key={p.name} value={p.name}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="new-policy-desc" className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
              Description
            </label>
            <textarea
              id="new-policy-desc"
              rows={2}
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="e.g. Strictly blocks VBA macros and external templates for inbound vendor invoices."
              className="g-textarea"
            />
          </div>
        </form>
      </Modal>
    </div>
  );
}
