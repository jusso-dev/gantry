import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  BookOpen,
  FileCheck2,
  Loader2,
  Lock,
  Plus,
  RotateCcw,
  Save,
  Search,
  Trash2,
} from 'lucide-react';
import { cdrApi } from '../api/client';
import type {
  ArchiveDisallowedAction,
  CdrCatalogueEntry,
  CdrPolicy,
  CdrSysPolicy,
  HtmlSvgPolicy,
  ImagePolicy,
  OoxmlPolicy,
  PdfPolicy,
  PolicyAction,
} from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';
import { useConfirm } from '../hooks/useConfirm';

type RiskLevel = 'High' | 'Medium' | 'Low';

interface RuleDefinition<K extends string> {
  key: K;
  label: string;
  description: string;
  risk: RiskLevel;
}

const BUILTIN_NAMES = new Set(['default', 'strict', 'permissive']);

const BYTES_PER_MB = 1024 * 1024;

const DEFAULT_SYS_LIMITS: CdrSysPolicy = {
  max_input_bytes: 50 * BYTES_PER_MB,
  max_stream_bytes: 64 * BYTES_PER_MB,
  max_object_count: 50000,
  max_expansion_ratio: 100,
  timeout_secs: 30,
  icap_malware_scan: true,
};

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
    key: 'internal_hyperlinks',
    label: 'Internal Hyperlinks',
    description: 'Internal /GoTo destination links and cross-page navigation annotations within the PDF.',
    risk: 'Low',
  },
  {
    key: 'embedded_images',
    label: 'Embedded Images',
    description: 'Raster image XObjects inside PDF pages that may carry malformed decoder streams or steganography.',
    risk: 'Low',
  },
  {
    key: 'digital_signatures',
    label: 'Digital Signatures',
    description: 'Cryptographic /Sig dictionaries and byte-range signatures invalidated during structural rebuild.',
    risk: 'Medium',
  },
  {
    key: 'value_outside_reasonable_limits',
    label: 'Out-of-Range Values',
    description: 'Abnormal numeric coordinates, extreme recursion depths, or oversized dictionary fields targeting parsers.',
    risk: 'Medium',
  },
  {
    key: 'metadata',
    label: 'Metadata',
    description: 'Document /Info dictionary and XMP XML streams containing author names, host paths, and tool versions.',
    risk: 'Low',
  },
];

const OOXML_RULES: Array<RuleDefinition<Exclude<keyof OoxmlPolicy, 'dde_connections'>>> = [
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
    key: 'internal_hyperlinks',
    label: 'Internal Hyperlinks',
    description: 'Intra-document bookmark, slide, and worksheet hyperlink references.',
    risk: 'Low',
  },
  {
    key: 'dde',
    label: 'DDE & Data Connections',
    description: 'Dynamic Data Exchange fields, external workbook connections, and query tables.',
    risk: 'High',
  },
  {
    key: 'field_codes',
    label: 'Field Codes',
    description: 'Dynamic Word/Office field instructions (INCLUDEPICTURE, INCLUDETEXT, DDEAUTO) evaluated on load.',
    risk: 'High',
  },
  {
    key: 'embedded_images',
    label: 'Embedded Images',
    description: 'Media images embedded under word/media, xl/media, or ppt/media that can be sanitised or stripped.',
    risk: 'Low',
  },
  {
    key: 'embedded_fonts',
    label: 'Embedded Fonts',
    description: 'Obfuscated TrueType/OpenType font binaries embedded in the package (font parser attack surface).',
    risk: 'Medium',
  },
  {
    key: 'review_comments',
    label: 'Review Comments',
    description: 'Author annotations and comment threads that can leak internal review discussions.',
    risk: 'Low',
  },
  {
    key: 'tracked_changes',
    label: 'Tracked Changes',
    description: 'Revision history (ins/del markup) preserving deleted drafts and editor identities.',
    risk: 'Low',
  },
  {
    key: 'hidden_data',
    label: 'Hidden Data & Sheets',
    description: 'Very-hidden Excel worksheets, hidden slides, and custom XML parts invisible during normal viewing.',
    risk: 'Medium',
  },
  {
    key: 'digital_signatures',
    label: 'Digital Signatures',
    description: 'OOXML _xmlsignatures parts invalidated once active elements are stripped during rebuild.',
    risk: 'Medium',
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
    description: 'APP1 EXIF, XMP, ICC comment segments, GIF/WebP metadata, and PNG tEXt/zTXt/iTXt chunks.',
    risk: 'Low',
  },
  {
    key: 'trailing_data',
    label: 'Trailing Polyglot Data',
    description: 'Appended bytes after image terminators (JPEG EOI, PNG IEND, GIF trailer) used to hide payloads.',
    risk: 'High',
  },
];

function createDefaultPolicy(name = 'default'): CdrPolicy {
  if (name === 'strict') {
    return {
      schema_version: 1,
      name: 'strict',
      description: 'Zero-trust high-assurance policy — disallows active threats and enforces strict archive bounds.',
      builtin: true,
      pdf: {
        javascript: 'disallow',
        actions: 'disallow',
        acroform: 'sanitise',
        embedded_files: 'disallow',
        external_links: 'sanitise',
        internal_hyperlinks: 'allow',
        embedded_images: 'sanitise',
        digital_signatures: 'sanitise',
        value_outside_reasonable_limits: 'disallow',
        metadata: 'sanitise',
      },
      ooxml: {
        macros: 'disallow',
        activex: 'disallow',
        embedded_files: 'disallow',
        external_links: 'sanitise',
        internal_hyperlinks: 'allow',
        dde: 'disallow',
        field_codes: 'disallow',
        embedded_images: 'sanitise',
        embedded_fonts: 'sanitise',
        review_comments: 'sanitise',
        tracked_changes: 'sanitise',
        hidden_data: 'sanitise',
        digital_signatures: 'sanitise',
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
        trailing_data: 'disallow',
      },
      archive: {
        recursive: true,
        max_depth: 3,
        max_files: 100,
        executables: 'disallow',
        unsafe_entry_paths: 'disallow',
        on_disallowed_member: 'disallow',
        max_uncompressed_bytes: 128 * BYTES_PER_MB,
        max_nested_archives: 8,
        write_manifest: true,
        write_placeholders: true,
      },
      sys: {
        max_input_bytes: 25 * BYTES_PER_MB,
        max_stream_bytes: 32 * BYTES_PER_MB,
        max_object_count: 25000,
        max_expansion_ratio: 50,
        timeout_secs: 20,
        icap_malware_scan: true,
      },
    };
  }

  if (name === 'permissive') {
    return {
      schema_version: 1,
      name: 'permissive',
      description: 'Balanced business continuity policy — sanitises active scripts/macros while preserving links and metadata.',
      builtin: true,
      pdf: {
        javascript: 'sanitise',
        actions: 'sanitise',
        acroform: 'allow',
        embedded_files: 'sanitise',
        external_links: 'allow',
        internal_hyperlinks: 'allow',
        embedded_images: 'allow',
        digital_signatures: 'allow',
        value_outside_reasonable_limits: 'sanitise',
        metadata: 'allow',
      },
      ooxml: {
        macros: 'sanitise',
        activex: 'sanitise',
        embedded_files: 'sanitise',
        external_links: 'allow',
        internal_hyperlinks: 'allow',
        dde: 'sanitise',
        field_codes: 'sanitise',
        embedded_images: 'allow',
        embedded_fonts: 'allow',
        review_comments: 'allow',
        tracked_changes: 'allow',
        hidden_data: 'allow',
        digital_signatures: 'allow',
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
        unsafe_entry_paths: 'sanitise',
        on_disallowed_member: 'sanitise',
        max_uncompressed_bytes: 512 * BYTES_PER_MB,
        max_nested_archives: 32,
        write_manifest: true,
        write_placeholders: true,
      },
      sys: {
        max_input_bytes: 100 * BYTES_PER_MB,
        max_stream_bytes: 128 * BYTES_PER_MB,
        max_object_count: 100000,
        max_expansion_ratio: 150,
        timeout_secs: 45,
        icap_malware_scan: true,
      },
    };
  }

  return {
    schema_version: 1,
    name,
    description: 'Recommended enterprise CDR baseline — sanitises active content across all formats while preserving business fidelity.',
    builtin: BUILTIN_NAMES.has(name),
    pdf: {
      javascript: 'sanitise',
      actions: 'sanitise',
      acroform: 'sanitise',
      embedded_files: 'sanitise',
      external_links: 'sanitise',
      internal_hyperlinks: 'allow',
      embedded_images: 'allow',
      digital_signatures: 'sanitise',
      value_outside_reasonable_limits: 'sanitise',
      metadata: 'sanitise',
    },
    ooxml: {
      macros: 'sanitise',
      activex: 'sanitise',
      embedded_files: 'sanitise',
      external_links: 'sanitise',
      internal_hyperlinks: 'allow',
      dde: 'sanitise',
      field_codes: 'sanitise',
      embedded_images: 'allow',
      embedded_fonts: 'allow',
      review_comments: 'sanitise',
      tracked_changes: 'sanitise',
      hidden_data: 'sanitise',
      digital_signatures: 'sanitise',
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
      unsafe_entry_paths: 'sanitise',
      on_disallowed_member: 'sanitise',
      max_uncompressed_bytes: 256 * BYTES_PER_MB,
      max_nested_archives: 16,
      write_manifest: true,
      write_placeholders: true,
    },
    sys: { ...DEFAULT_SYS_LIMITS },
  };
}

function normalizeOnDisallowedMember(raw: unknown, fallback: ArchiveDisallowedAction): ArchiveDisallowedAction {
  if (typeof raw !== 'string') return fallback;
  switch (raw.trim().toLowerCase()) {
    case 'sanitise':
    case 'sanitize':
    case 'remove':
      return 'sanitise';
    case 'disallow':
    case 'disallow_archive':
    case 'block':
      return 'disallow';
    case 'allow':
    case 'pass_through':
    case 'passthrough':
      return 'allow';
    default:
      return fallback;
  }
}

function normalizePolicy(raw: Partial<CdrPolicy> & { name: string }): CdrPolicy {
  const base = createDefaultPolicy(raw.name);
  const rawOoxml = raw.ooxml ?? ({} as Partial<OoxmlPolicy>);
  const rawImages = raw.images ?? raw.image ?? ({} as Partial<ImagePolicy>);
  const rawArchive = raw.archive ?? ({} as Partial<CdrPolicy['archive']>);
  const rawSys = raw.sys ?? ({} as Partial<CdrSysPolicy>);

  return {
    schema_version: raw.schema_version ?? base.schema_version ?? 1,
    name: raw.name,
    description: raw.description ?? base.description,
    builtin: raw.builtin ?? raw.is_builtin ?? BUILTIN_NAMES.has(raw.name),
    updated_at: raw.updated_at,
    pdf: { ...base.pdf, ...(raw.pdf ?? {}) },
    ooxml: {
      ...base.ooxml,
      ...rawOoxml,
      dde: rawOoxml.dde ?? rawOoxml.dde_connections ?? base.ooxml.dde,
    },
    html_svg: { ...base.html_svg, ...(raw.html_svg ?? {}) },
    images: { ...base.images, ...rawImages },
    archive: {
      ...base.archive,
      ...rawArchive,
      recursive: rawArchive.recursive ?? rawArchive.recursive_cdr ?? base.archive.recursive,
      executables: rawArchive.executables ?? rawArchive.strip_executables ?? base.archive.executables,
      on_disallowed_member: normalizeOnDisallowedMember(
        rawArchive.on_disallowed_member,
        base.archive.on_disallowed_member
      ),
      unsafe_entry_paths: rawArchive.unsafe_entry_paths ?? base.archive.unsafe_entry_paths,
      max_uncompressed_bytes: rawArchive.max_uncompressed_bytes ?? base.archive.max_uncompressed_bytes,
      max_nested_archives: rawArchive.max_nested_archives ?? base.archive.max_nested_archives,
      write_manifest: rawArchive.write_manifest ?? base.archive.write_manifest,
      write_placeholders: rawArchive.write_placeholders ?? base.archive.write_placeholders,
    },
    sys: {
      max_input_bytes: rawSys.max_input_bytes ?? base.sys?.max_input_bytes ?? DEFAULT_SYS_LIMITS.max_input_bytes,
      max_stream_bytes: rawSys.max_stream_bytes ?? base.sys?.max_stream_bytes ?? DEFAULT_SYS_LIMITS.max_stream_bytes,
      max_object_count: rawSys.max_object_count ?? base.sys?.max_object_count ?? DEFAULT_SYS_LIMITS.max_object_count,
      max_expansion_ratio:
        rawSys.max_expansion_ratio ?? base.sys?.max_expansion_ratio ?? DEFAULT_SYS_LIMITS.max_expansion_ratio,
      timeout_secs: rawSys.timeout_secs ?? base.sys?.timeout_secs ?? DEFAULT_SYS_LIMITS.timeout_secs,
      icap_malware_scan:
        rawSys.icap_malware_scan ?? base.sys?.icap_malware_scan ?? DEFAULT_SYS_LIMITS.icap_malware_scan,
    },
  };
}

function buildSavePayload(policy: CdrPolicy): CdrPolicy {
  return {
    ...policy,
    schema_version: policy.schema_version ?? 1,
    ooxml: {
      ...policy.ooxml,
      dde_connections: policy.ooxml.dde,
    },
    image: policy.images,
    archive: {
      ...policy.archive,
      recursive_cdr: policy.archive.recursive,
      strip_executables: policy.archive.executables,
    },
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

function RiskBadge({ risk }: { risk: RiskLevel | string }) {
  const norm = risk.toLowerCase();
  const cls =
    norm === 'high' || norm === 'critical'
      ? 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
      : norm === 'medium'
        ? 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
        : 'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]';

  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold uppercase tracking-[0.04em] ${cls}`}
    >
      {risk}
    </span>
  );
}

function ActionSegmentedControl({
  value,
  onChange,
  ariaLabel,
  disabled = false,
}: {
  value: PolicyAction;
  onChange: (next: PolicyAction) => void;
  ariaLabel: string;
  disabled?: boolean;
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
            disabled={disabled}
            onClick={() => onChange(opt.id)}
            aria-pressed={selected}
            className={`px-2.5 h-7 rounded-[var(--radius-xs)] border text-[11px] whitespace-nowrap transition-[background-color,color,border-color] duration-[var(--dur-short)] ${
              disabled ? 'cursor-not-allowed' : 'cursor-pointer'
            } ${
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

function BooleanToggleButton({
  checked,
  onToggle,
  ariaLabel,
  disabled = false,
}: {
  checked: boolean;
  onToggle: () => void;
  ariaLabel: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      disabled={disabled}
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={onToggle}
      className={`inline-flex items-center gap-2 px-3 h-8 rounded-[var(--radius-sm)] border text-xs font-semibold transition-colors duration-[var(--dur-short)] shrink-0 ${
        disabled ? 'cursor-not-allowed' : 'cursor-pointer'
      } ${
        checked
          ? 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]'
          : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]'
      }`}
    >
      <span
        className={`w-2 h-2 rounded-full ${
          checked ? 'bg-[var(--color-teal)]' : 'bg-[var(--color-rule-strong)]'
        }`}
      />
      {checked ? 'Enabled' : 'Disabled'}
    </button>
  );
}

function PolicyMatrixSection<T extends object>({
  title,
  subtitle,
  rules,
  values,
  onRuleChange,
  disabled = false,
}: {
  title: string;
  subtitle: string;
  rules: Array<RuleDefinition<Extract<keyof T, string>>>;
  values: T;
  onRuleChange: (key: Extract<keyof T, string>, action: PolicyAction) => void;
  disabled?: boolean;
}) {
  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header">
        <div className="min-w-0">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            {title}
          </h2>
          <p className="text-[11px] text-[var(--color-muted)]">{subtitle}</p>
        </div>
        <span className="text-[11px] font-medium tabular-nums text-[var(--color-muted)] whitespace-nowrap">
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
                disabled={disabled}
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
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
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

  // Item ID Catalogue Modal
  const [catalogueOpen, setCatalogueOpen] = useState(false);
  const [catalogueLoading, setCatalogueLoading] = useState(false);
  const [catalogueError, setCatalogueError] = useState<string | null>(null);
  const [catalogueEntries, setCatalogueEntries] = useState<CdrCatalogueEntry[]>([]);
  const [catalogueSearch, setCatalogueSearch] = useState('');
  const [catalogueCategory, setCatalogueCategory] = useState<string>('all');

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

  const openCatalogue = async () => {
    setCatalogueOpen(true);
    if (catalogueEntries.length > 0 && !catalogueError) return;
    setCatalogueLoading(true);
    setCatalogueError(null);
    try {
      const res = await cdrApi.catalogue();
      setCatalogueEntries(Array.isArray(res) ? res : []);
    } catch (err) {
      setCatalogueError(
        err instanceof Error ? err.message : 'Unable to load CDR item ID catalogue from server.'
      );
    } finally {
      setCatalogueLoading(false);
    }
  };

  const catalogueCategories = useMemo(() => {
    const cats = new Set<string>();
    for (const entry of catalogueEntries) {
      if (entry.category) cats.add(entry.category);
    }
    return Array.from(cats).sort();
  }, [catalogueEntries]);

  const filteredCatalogue = useMemo(() => {
    const q = catalogueSearch.trim().toLowerCase();
    return catalogueEntries.filter((entry) => {
      if (catalogueCategory !== 'all' && entry.category !== catalogueCategory) return false;
      if (!q) return true;
      return (
        String(entry.id).includes(q) ||
        `#${entry.id}`.includes(q) ||
        entry.code.toLowerCase().includes(q) ||
        entry.category.toLowerCase().includes(q) ||
        entry.risk_level.toLowerCase().includes(q) ||
        entry.description.toLowerCase().includes(q)
      );
    });
  }, [catalogueEntries, catalogueSearch, catalogueCategory]);

  const handleSelectPolicy = async (policy: CdrPolicy) => {
    if (
      dirty &&
      !(await confirm({
        title: 'Discard your changes?',
        confirmLabel: 'Discard changes',
        message: (
          <>
            You changed <strong>{draft?.name}</strong> and did not save it.
          </>
        ),
      }))
    ) {
      return;
    }
    setSelectedName(policy.name);
    setDraft(structuredClone(policy));
    setDirty(false);
    setSearchParams({ policy: policy.name }, { replace: true });
  };

  const updateDraft = (updater: (prev: CdrPolicy) => CdrPolicy) => {
    if (!isAdmin) return;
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
      const saved = await cdrApi.savePolicy(draft.name, buildSavePayload(draft));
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
    const isSure = await confirm({
      title: 'Reset this policy?',
      confirmLabel: 'Reset policy',
      message: (
        <>
          All changes that were made to <strong>{draft.name}</strong> are lost, and the settings that came
          with Gantry apply again.
        </>
      ),
    });
    if (!isSure) return;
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
    const isSure = await confirm({
      title: 'Delete this policy?',
      confirmLabel: 'Delete policy',
      message: (
        <>
          The settings of <strong>{draft.name}</strong> are deleted. Requests that name it are refused from
          then on.
        </>
      ),
    });
    if (!isSure) return;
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
      const saved = await cdrApi.savePolicy(cleaned, buildSavePayload(createdPolicy));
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

  // Summary counts for active draft across all PolicyAction controls
  const policyStats = useMemo(() => {
    if (!draft) return { allow: 0, sanitise: 0, disallow: 0 };
    const actions: Array<PolicyAction | undefined> = [
      ...PDF_RULES.map((r) => draft.pdf[r.key]),
      ...OOXML_RULES.map((r) => draft.ooxml[r.key]),
      ...HTML_SVG_RULES.map((r) => draft.html_svg[r.key]),
      ...IMAGE_RULES.map((r) => draft.images[r.key]),
      draft.archive.executables,
      draft.archive.unsafe_entry_paths ?? 'sanitise',
    ];
    return {
      allow: actions.filter((a) => a === 'allow').length,
      sanitise: actions.filter((a) => a === 'sanitise').length,
      disallow: actions.filter((a) => a === 'disallow').length,
    };
  }, [draft]);

  const sysLimits = draft?.sys ?? DEFAULT_SYS_LIMITS;

  const updateSys = (patch: Partial<CdrSysPolicy>) => {
    updateDraft((p) => ({
      ...p,
      sys: {
        ...(p.sys ?? DEFAULT_SYS_LIMITS),
        ...patch,
      },
    }));
  };

  return (
    <div className="space-y-5">
      {confirmDialog}
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            CDR policies
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Per-format sanitization rules and engine resource limits.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void openCatalogue()}
            className="g-btn-secondary"
          >
            <BookOpen className="w-3.5 h-3.5" strokeWidth={1.75} />
            Item ID Catalogue
          </button>
          <Link to="/clean" className="g-btn-secondary">
            <FileCheck2 className="w-3.5 h-3.5" strokeWidth={1.75} />
            Test in Clean File
          </Link>
          {isAdmin && (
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
          )}
        </div>
      </div>

      {!isAdmin && (
        <div className="g-surface-inset px-4 py-2.5 flex items-center gap-2 text-xs text-[var(--color-ink-2)]">
          <Lock className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
          <span>
            Read-only view — administrator privileges are required to create, modify, reset, or
            delete CDR policies.
          </span>
        </div>
      )}

      {/* Policy Selector + Editor Split */}
      <div className="grid grid-cols-1 xl:grid-cols-[260px_1fr] gap-5 items-start">
        {/* Left Policy Rail */}
        <aside className="g-surface overflow-hidden">
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Saved policies
            </h2>
            <span className="text-[11px] font-medium tabular-nums text-[var(--color-muted)]">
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
                    onClick={() => void handleSelectPolicy(pol)}
                    className={`w-full text-left px-3.5 py-3 transition-colors duration-[var(--dur-short)] cursor-pointer relative ${
                      active
                        ? "bg-[var(--color-accent-soft)] before:content-[''] before:absolute before:left-0 before:top-0 before:bottom-0 before:w-[3px] before:bg-[var(--color-accent)]"
                        : 'hover:bg-[var(--color-paper-3)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[var(--color-ink)] truncate">
                        {pol.name}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[9px] font-semibold uppercase tracking-[0.04em] shrink-0 ${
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
                    <h2 className="text-base font-bold text-[var(--color-ink)]">
                      {draft.name}
                    </h2>
                    <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[10px] font-semibold uppercase text-[var(--color-ink-2)]">
                      {isBuiltin ? 'Built-in Policy' : 'Custom Policy'}
                    </span>
                    <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[10px] font-medium tabular-nums text-[var(--color-muted)]">
                      Schema v{draft.schema_version ?? 1}
                    </span>
                    {dirty && (
                      <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[10px] font-semibold uppercase text-[var(--verdict-suspicious)]">
                        Unsaved Changes
                      </span>
                    )}
                  </div>

                  <input
                    type="text"
                    disabled={!isAdmin}
                    value={draft.description ?? ''}
                    onChange={(e) =>
                      updateDraft((p) => ({ ...p, description: e.target.value }))
                    }
                    aria-label="Policy description"
                    placeholder="Policy description…"
                    className="g-input h-8 text-xs max-w-2xl"
                  />
                </div>

                {isAdmin && (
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
                )}
              </div>

              {/* Policy Action Distribution Strip */}
              <div className="border-t border-[var(--color-rule)] grid grid-cols-3 divide-x divide-[var(--color-rule)]">
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="text-[11px] font-medium text-[var(--color-muted)]">
                    Sanitise rules
                  </span>
                  <span className="text-sm font-bold tabular-nums text-[var(--color-accent)]">
                    {policyStats.sanitise}
                  </span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="text-[11px] font-medium text-[var(--color-muted)]">
                    Disallow rules
                  </span>
                  <span className="text-sm font-bold tabular-nums text-[var(--verdict-critical)]">
                    {policyStats.disallow}
                  </span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="text-[11px] font-medium text-[var(--color-muted)]">
                    Allow rules
                  </span>
                  <span className="text-sm font-bold tabular-nums text-[var(--verdict-safe)]">
                    {policyStats.allow}
                  </span>
                </div>
              </div>
            </section>

            {/* Category 1: PDF Documents */}
            <PolicyMatrixSection
              title="PDF documents"
              subtitle="Structural controls for Adobe PDF streams, scripting, forms, links, signatures, and attachments."
              rules={PDF_RULES}
              values={draft.pdf}
              disabled={!isAdmin}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, pdf: { ...p.pdf, [key]: action } }))
              }
            />

            {/* Category 2: Microsoft Office (OOXML) */}
            <PolicyMatrixSection
              title="Microsoft Office (OOXML)"
              subtitle="Reconstruction controls for Word (.docx/.docm), Excel (.xlsx/.xlsm), and PowerPoint (.pptx/.pptm)."
              rules={OOXML_RULES}
              values={draft.ooxml}
              disabled={!isAdmin}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, ooxml: { ...p.ooxml, [key]: action } }))
              }
            />

            {/* Category 3: HTML & SVG */}
            <PolicyMatrixSection
              title="HTML & SVG"
              subtitle="DOM & vector markup sanitisation for web documents, email bodies, and scalable vector graphics."
              rules={HTML_SVG_RULES}
              values={draft.html_svg}
              disabled={!isAdmin}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, html_svg: { ...p.html_svg, [key]: action } }))
              }
            />

            {/* Category 4: Images */}
            <PolicyMatrixSection
              title="Images (JPEG / PNG / GIF / BMP / WebP)"
              subtitle="Binary segment reconstruction stripping metadata chunks and appended polyglot payloads."
              rules={IMAGE_RULES}
              values={draft.images}
              disabled={!isAdmin}
              onRuleChange={(key, action) =>
                updateDraft((p) => ({ ...p, images: { ...p.images, [key]: action } }))
              }
            />

            {/* Category 5: Archives (ZIP) */}
            <section className="g-surface overflow-hidden">
              <div className="g-panel-header">
                <div>
                  <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                    Archives (ZIP)
                  </h2>
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Recursive unpacking limits, Zip Slip containment, manifest generation, and nested member rules.
                  </p>
                </div>
                <span className="text-[11px] font-medium tabular-nums text-[var(--color-muted)]">
                  10 controls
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
                  <BooleanToggleButton
                    checked={draft.archive.recursive}
                    disabled={!isAdmin}
                    ariaLabel="Archives — Recursive CDR"
                    onToggle={() =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, recursive: !p.archive.recursive },
                      }))
                    }
                  />
                </div>

                {/* Numeric Bounds: Max Depth, Max Files, Max Uncompressed MB, Max Nested Archives */}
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
                      disabled={!isAdmin}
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
                      className="g-input w-20 h-8 text-right tabular-nums shrink-0"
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
                      disabled={!isAdmin}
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
                      className="g-input w-24 h-8 text-right tabular-nums shrink-0"
                    />
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <label htmlFor="archive-max-uncompressed" className="text-xs font-semibold text-[var(--color-ink)]">
                          Max Uncompressed (MB)
                        </label>
                        <RiskBadge risk="High" />
                      </div>
                      <p className="text-[11px] text-[var(--color-muted)]">
                        Cumulative decompressed byte ceiling across all archive entries.
                      </p>
                    </div>
                    <input
                      id="archive-max-uncompressed"
                      type="number"
                      disabled={!isAdmin}
                      min={1}
                      max={4096}
                      value={Math.max(1, Math.round((draft.archive.max_uncompressed_bytes ?? 256 * BYTES_PER_MB) / BYTES_PER_MB))}
                      onChange={(e) => {
                        const mb = Math.max(1, Math.min(4096, Number(e.target.value) || 1));
                        updateDraft((p) => ({
                          ...p,
                          archive: {
                            ...p.archive,
                            max_uncompressed_bytes: mb * BYTES_PER_MB,
                          },
                        }));
                      }}
                      className="g-input w-24 h-8 text-right tabular-nums shrink-0"
                    />
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <label htmlFor="archive-max-nested" className="text-xs font-semibold text-[var(--color-ink)]">
                          Max Nested Archives
                        </label>
                        <RiskBadge risk="Medium" />
                      </div>
                      <p className="text-[11px] text-[var(--color-muted)]">
                        Total nested archive containers unpacked within a single top-level archive.
                      </p>
                    </div>
                    <input
                      id="archive-max-nested"
                      type="number"
                      disabled={!isAdmin}
                      min={1}
                      max={256}
                      value={draft.archive.max_nested_archives ?? 16}
                      onChange={(e) =>
                        updateDraft((p) => ({
                          ...p,
                          archive: {
                            ...p.archive,
                            max_nested_archives: Math.max(1, Math.min(256, Number(e.target.value) || 1)),
                          },
                        }))
                      }
                      className="g-input w-24 h-8 text-right tabular-nums shrink-0"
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
                    disabled={!isAdmin}
                    onChange={(next) =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, executables: next },
                      }))
                    }
                    ariaLabel="Archives — Executables Inside Archive"
                  />
                </div>

                {/* Unsafe Entry Paths / Zip Slip */}
                <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover">
                  <div className="space-y-0.5 pr-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--color-ink)]">
                        Unsafe Entry Paths / Zip Slip
                      </span>
                      <RiskBadge risk="High" />
                    </div>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Directory traversal (../), absolute paths, drive prefixes, or null-byte paths inside archive headers.
                    </p>
                  </div>
                  <ActionSegmentedControl
                    value={draft.archive.unsafe_entry_paths ?? 'sanitise'}
                    disabled={!isAdmin}
                    onChange={(next) =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, unsafe_entry_paths: next },
                      }))
                    }
                    ariaLabel="Archives — Unsafe Entry Paths / Zip Slip"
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
                    disabled={!isAdmin}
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
                    className="g-input w-auto min-w-[210px] h-8 text-xs shrink-0"
                  >
                    <option value="sanitise">Remove disallowed member</option>
                    <option value="disallow">Disallow entire archive</option>
                    <option value="allow">Pass through unchanged</option>
                  </select>
                </div>

                {/* Write manifest.json */}
                <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--color-ink)]">
                        Write manifest.json
                      </span>
                      <RiskBadge risk="Low" />
                    </div>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Include a structured manifest.json inside the rebuilt archive listing every rebuilt and failed member.
                    </p>
                  </div>
                  <BooleanToggleButton
                    checked={draft.archive.write_manifest ?? true}
                    disabled={!isAdmin}
                    ariaLabel="Archives — Write manifest.json"
                    onToggle={() =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, write_manifest: !(p.archive.write_manifest ?? true) },
                      }))
                    }
                  />
                </div>

                {/* Write .txt Placeholders */}
                <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 g-row-hover">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--color-ink)]">
                        Write .txt Placeholders
                      </span>
                      <RiskBadge risk="Low" />
                    </div>
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Replace removed or disallowed archive members with explanatory .txt notice files so recipients know what was stripped.
                    </p>
                  </div>
                  <BooleanToggleButton
                    checked={draft.archive.write_placeholders ?? true}
                    disabled={!isAdmin}
                    ariaLabel="Archives — Write .txt Placeholders"
                    onToggle={() =>
                      updateDraft((p) => ({
                        ...p,
                        archive: { ...p.archive, write_placeholders: !(p.archive.write_placeholders ?? true) },
                      }))
                    }
                  />
                </div>
              </div>
            </section>

            {/* Category 6: Engine Resource Limits (sys) */}
            <section className="g-surface overflow-hidden">
              <div className="g-panel-header">
                <div>
                  <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                    Engine resource limits
                  </h2>
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Parser guardrails protecting worker threads against zip bombs, stream inflation, object floods, and stalls.
                  </p>
                </div>
                <span className="text-[11px] font-medium tabular-nums text-[var(--color-muted)]">
                  5 limits
                </span>
              </div>

              <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                <div className="space-y-1">
                  <label htmlFor="sys-max-input" className="block text-xs font-semibold text-[var(--color-ink)]">
                    Max Input Size (MB)
                  </label>
                  <input
                    id="sys-max-input"
                    type="number"
                    disabled={!isAdmin}
                    min={1}
                    max={2048}
                    value={Math.max(1, Math.round(sysLimits.max_input_bytes / BYTES_PER_MB))}
                    onChange={(e) => {
                      const mb = Math.max(1, Math.min(2048, Number(e.target.value) || 1));
                      updateSys({ max_input_bytes: mb * BYTES_PER_MB });
                    }}
                    className="g-input h-8 tabular-nums"
                  />
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Maximum raw file size accepted by the CDR engine.
                  </p>
                </div>

                <div className="space-y-1">
                  <label htmlFor="sys-max-stream" className="block text-xs font-semibold text-[var(--color-ink)]">
                    Max Stream Size (MB)
                  </label>
                  <input
                    id="sys-max-stream"
                    type="number"
                    disabled={!isAdmin}
                    min={1}
                    max={2048}
                    value={Math.max(1, Math.round(sysLimits.max_stream_bytes / BYTES_PER_MB))}
                    onChange={(e) => {
                      const mb = Math.max(1, Math.min(2048, Number(e.target.value) || 1));
                      updateSys({ max_stream_bytes: mb * BYTES_PER_MB });
                    }}
                    className="g-input h-8 tabular-nums"
                  />
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Decompressed byte limit for individual PDF/OOXML streams.
                  </p>
                </div>

                <div className="space-y-1">
                  <label htmlFor="sys-max-objects" className="block text-xs font-semibold text-[var(--color-ink)]">
                    Max Objects
                  </label>
                  <input
                    id="sys-max-objects"
                    type="number"
                    disabled={!isAdmin}
                    min={100}
                    max={2000000}
                    value={sysLimits.max_object_count}
                    onChange={(e) =>
                      updateSys({
                        max_object_count: Math.max(100, Math.min(2000000, Number(e.target.value) || 100)),
                      })
                    }
                    className="g-input h-8 tabular-nums"
                  />
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Maximum indirect PDF objects or XML nodes parsed per file.
                  </p>
                </div>

                <div className="space-y-1">
                  <label htmlFor="sys-max-expansion" className="block text-xs font-semibold text-[var(--color-ink)]">
                    Max Expansion Ratio
                  </label>
                  <input
                    id="sys-max-expansion"
                    type="number"
                    disabled={!isAdmin}
                    min={2}
                    max={10000}
                    value={sysLimits.max_expansion_ratio}
                    onChange={(e) =>
                      updateSys({
                        max_expansion_ratio: Math.max(2, Math.min(10000, Number(e.target.value) || 2)),
                      })
                    }
                    className="g-input h-8 tabular-nums"
                  />
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Abort inflation if uncompressed-to-compressed ratio exceeds this threshold.
                  </p>
                </div>

                <div className="space-y-1">
                  <label htmlFor="sys-timeout" className="block text-xs font-semibold text-[var(--color-ink)]">
                    Wall-Clock Timeout (secs)
                  </label>
                  <input
                    id="sys-timeout"
                    type="number"
                    disabled={!isAdmin}
                    min={1}
                    max={600}
                    value={sysLimits.timeout_secs}
                    onChange={(e) =>
                      updateSys({
                        timeout_secs: Math.max(1, Math.min(600, Number(e.target.value) || 1)),
                      })
                    }
                    className="g-input h-8 tabular-nums"
                  />
                  <p className="text-[11px] text-[var(--color-muted)]">
                    Hard wall-clock budget for completing reconstruction of a single file.
                  </p>
                </div>
              </div>

              <div className="px-4 pb-4">
                <label className="flex items-start gap-2 text-xs text-[var(--color-ink)]">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={sysLimits.icap_malware_scan}
                    onChange={(e) => updateSys({ icap_malware_scan: e.target.checked })}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-semibold">Malware-scan ICAP traffic</span>
                    <span className="block text-[11px] text-[var(--color-muted)]">
                      Turn off only if another product scans this traffic. Files are still disarmed.
                      Transfers, email, and connectors are always scanned.
                    </span>
                  </span>
                </label>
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
              className="g-input"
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
              className="g-input"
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

      {/* Permanent CDR Item ID Catalogue Modal */}
      <Modal
        open={catalogueOpen}
        onClose={() => setCatalogueOpen(false)}
        hasUnsaved="never"
        title="CDR Item ID Catalogue"
        subtitle="Permanent numeric item identifiers emitted in XML/JSON CDR reports for SIEM correlation and alerting"
        maxWidth="max-w-4xl"
        footer={
          <div className="w-full flex items-center justify-between gap-3">
            <span className="text-xs tabular-nums text-[var(--color-muted)]">
              Showing {filteredCatalogue.length} of {catalogueEntries.length} items
            </span>
            <button type="button" onClick={() => setCatalogueOpen(false)} className="g-btn-secondary">
              Close
            </button>
          </div>
        }
      >
        <div className="space-y-3">
          {/* Search & Category Filter */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[220px]">
              <Search
                className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                strokeWidth={1.75}
              />
              <input
                type="text"
                value={catalogueSearch}
                onChange={(e) => setCatalogueSearch(e.target.value)}
                placeholder="Search by numeric ID (#2001), code, category, or description…"
                className="g-input h-8 pl-9!"
              />
            </div>

            {catalogueCategories.length > 0 && (
              <select
                value={catalogueCategory}
                onChange={(e) => setCatalogueCategory(e.target.value)}
                className="g-input h-8 w-auto min-w-[150px] text-xs"
              >
                <option value="all">All Categories</option>
                {catalogueCategories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            )}
          </div>

          {catalogueLoading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin text-[var(--color-accent)]" />
              Loading CDR item ID catalogue…
            </div>
          ) : catalogueError ? (
            <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] p-4 text-xs text-[var(--verdict-critical)]">
              {catalogueError}
            </div>
          ) : (
            <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] overflow-hidden">
              <div className="overflow-x-auto max-h-[52vh]">
                <table className="w-full text-xs text-left border-collapse">
                  <thead className="sticky top-0 bg-[var(--color-paper-2)] border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                    <tr>
                      <th className="px-3.5 py-2 font-medium whitespace-nowrap">ID</th>
                      <th className="px-3.5 py-2 font-medium whitespace-nowrap">Code</th>
                      <th className="px-3.5 py-2 font-medium whitespace-nowrap">Category</th>
                      <th className="px-3.5 py-2 font-medium whitespace-nowrap">Risk</th>
                      <th className="px-3.5 py-2 font-medium">Description</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--color-rule)] bg-[var(--color-paper-2)]">
                    {filteredCatalogue.map((entry) => (
                      <tr key={entry.id} className="g-row-hover">
                        <td className="px-3.5 py-2 text-[11px] font-semibold tabular-nums text-[var(--color-accent)] whitespace-nowrap">
                          #{entry.id}
                        </td>
                        <td className="px-3.5 py-2 text-[11px] font-semibold text-[var(--color-ink)] whitespace-nowrap">
                          {entry.code}
                        </td>
                        <td className="px-3.5 py-2 whitespace-nowrap">
                          <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[10px] font-medium uppercase text-[var(--color-ink-2)]">
                            {entry.category}
                          </span>
                        </td>
                        <td className="px-3.5 py-2 whitespace-nowrap">
                          <RiskBadge risk={entry.risk_level} />
                        </td>
                        <td className="px-3.5 py-2 text-[var(--color-ink-2)] leading-relaxed">
                          {entry.description}
                        </td>
                      </tr>
                    ))}
                    {filteredCatalogue.length === 0 && (
                      <tr>
                        <td colSpan={5} className="px-4 py-10 text-center text-[var(--color-muted)]">
                          No catalogue items match your search.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
