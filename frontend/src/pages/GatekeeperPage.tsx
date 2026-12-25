import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Download,
  Edit3,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { classificationChoices, getTlpStyle } from '../lib/classification';
import { bytesToSize, downloadJsonFile, formatRelativeTime } from '../lib/format';
import { Field } from '../components/Field';
import { DlpPolicyDialog } from '../components/DlpPolicyDialog';
import { ThreatPlatforms } from '../components/ThreatPlatforms';
import { useConfirm } from '../hooks/useConfirm';
import { BUILTIN_DLP_POLICIES } from '../lib/dlpPolicy';
import type { DlpAction, DlpCategory, DlpPolicy, DlpSeverity } from '../lib/dlpPolicy';

// ============================================================================
// Local Types (100% aligned with gantry-models & gantry-services contracts)
// ============================================================================

type WorkbenchTab = 'profiles' | 'dlp' | 'sbom' | 'feeds';

type GatekeeperAction = 'allow' | 'sanitize' | 'quarantine' | 'block';
type EncryptedArchiveAction = 'allow' | 'quarantine' | 'block';
type DlpGateMode = 'off' | 'detect' | 'redact' | 'block' | 'policy';
type CveSeverityGate = 'none' | 'critical' | 'high' | 'medium' | 'low';

interface TrueTypeCheckResult {
  filename: string;
  extension?: string | null;
  detected_type: string;
  mismatch: boolean;
  reason?: string | null;
}

interface GatekeeperProfile {
  name: string;
  description: string;
  is_builtin: boolean;
  channel: string;
  verify_true_type: boolean;
  block_on_type_mismatch: boolean;
  max_threat_score: number;
  dlp_mode: DlpGateMode;
  dlp_policy_name: string;
  cdr_enabled: boolean;
  cdr_policy_name: string;
  cdr_watermark: boolean;
  cve_gate: CveSeverityGate;
  encrypted_archive_action: EncryptedArchiveAction;
  on_threat_action: GatekeeperAction;
  updated?: string;
}

interface GatekeeperStageOutcome {
  stage: string;
  status: string;
  detail: string;
}

interface GatekeeperDecision {
  profile_name: string;
  final_action: GatekeeperAction;
  allowed: boolean;
  sanitized: boolean;
  redacted: boolean;
  blocked_reasons: string[];
  true_type: TrueTypeCheckResult;
  threat_score: number;
  dlp_matches: number;
  cve_count: number;
  stages: GatekeeperStageOutcome[];
}

interface GatekeeperEvalResponse {
  decision: GatekeeperDecision;
  output_base64?: string | null;
  filename?: string;
}

interface DlpFinding {
  rule_id: string;
  rule_name: string;
  category: DlpCategory;
  severity: DlpSeverity;
  action_taken: DlpAction;
  location: string;
  masked_match: string;
  count: number;
}

interface DlpReport {
  policy_name: string;
  blocked: boolean;
  redacted: boolean;
  total_matches: number;
  findings: DlpFinding[];
  highest_severity?: DlpSeverity | null;
}

interface DlpScanResponse {
  report: DlpReport;
  redacted_base64?: string | null;
  filename?: string;
}

type CveSeverity = 'unknown' | 'low' | 'medium' | 'high' | 'critical';

interface SbomComponent {
  name: string;
  version: string;
  ecosystem: string;
  purl: string;
  source_path: string;
  supplier?: string | null;
}

interface VulnFinding {
  advisory_id: string;
  package: string;
  ecosystem: string;
  installed_version: string;
  fixed_version?: string | null;
  severity: CveSeverity;
  summary: string;
  source_path: string;
  purl: string;
}

interface SbomVulnReport {
  components: SbomComponent[];
  vulnerabilities: VulnFinding[];
  highest_severity?: CveSeverity | null;
  cyclonedx_json: Record<string, unknown>;
}

type ThreatFeedKind =
  | 'malware_bazaar_sha256'
  | 'threat_fox_ioc'
  | 'yara_ruleset'
  | 'osv_advisory_bundle'
  | 'stix2';

interface ThreatFeedSyncSummary {
  kind: ThreatFeedKind;
  source: string;
  imported: number;
  skipped: number;
  errors: string[];
  synced_at: string;
}

interface MetaDefenderQuotaBucket {
  limit: number;
  used: number;
  remaining: number;
}

interface MetaDefenderStatusSnapshot {
  configured: boolean;
  reachable: boolean;
  license_type: string;
  paid_user: boolean;
  enforce_private_scan: boolean;
  time_interval: string;
  max_upload_file_size_mb: number;
  reputation: MetaDefenderQuotaBucket;
  prevention: MetaDefenderQuotaBucket;
  sandbox: MetaDefenderQuotaBucket;
  feed: MetaDefenderQuotaBucket;
  threat_intel_search: MetaDefenderQuotaBucket;
  error?: string | null;
  checked_at: string;
}

type IocType = 'ip' | 'domain' | 'url' | 'hash';

interface IocReputationResult {
  ioc_type: string;
  value: string;
  provider: string;
  detected_by: number;
  total_sources: number;
  verdict: string;
  categories: string[];
  raw_summary?: Record<string, unknown>;
}

// ============================================================================
// Constants & Synthetic Test Samples (100% safe, offline, non-sensitive)
// ============================================================================

const STAGE_ORDER = ['true_type', 'malware_scan', 'proactive_dlp', 'deep_cdr', 'vuln_sbom'] as const;

const STAGE_LABELS: Record<string, { title: string; subtitle: string }> = {
  true_type: { title: 'True file type', subtitle: 'Magic header vs extension' },
  malware_scan: { title: 'Threat score', subtitle: 'Local engines and archive check' },
  proactive_dlp: { title: 'DLP', subtitle: 'Secrets, financial, and PII' },
  deep_cdr: { title: 'CDR', subtitle: 'Structural disarm and rebuild' },
  vuln_sbom: { title: 'SBOM & CVEs', subtitle: 'Offline OSV package check' },
};

const FEED_KIND_META: Record<
  ThreatFeedKind,
  { label: string; defaultSource: string; placeholder: string; accept: string }
> = {
  malware_bazaar_sha256: {
    label: 'MalwareBazaar SHA-256',
    defaultSource: 'abuse.ch-malwarebazaar',
    placeholder: '# SHA-256 hashes (one per line or MalwareBazaar CSV export)\n44d88612fea8a8f36de82e1278abb02f...',
    accept: '.txt,.csv',
  },
  threat_fox_ioc: {
    label: 'ThreatFox IOC JSON',
    defaultSource: 'abuse.ch-threatfox',
    placeholder: '{"query_status":"ok","data":[{"ioc":"198.51.100.42","ioc_type":"ip:port","malware_printable":"Cobalt Strike"}]}',
    accept: '.json,.txt',
  },
  yara_ruleset: {
    label: 'YARA Ruleset Bundle',
    defaultSource: 'local-yara-bundle',
    placeholder: 'rule Suspicious_Dropper_Marker {\n  meta:\n    description = "Example detection rule"\n  strings:\n    $a = "GANTRY_TEST_MARKER"\n  condition:\n    $a\n}',
    accept: '.yar,.yara,.txt',
  },
  osv_advisory_bundle: {
    label: 'OSV Advisory Bundle',
    defaultSource: 'osv-offline-bundle',
    placeholder: '[{"id":"CVE-2021-44228","ecosystem":"Maven","package":"org.apache.logging.log4j:log4j-core","affected_lt":"2.17.0","severity":"critical","summary":"Log4Shell RCE"}]',
    accept: '.json',
  },
  stix2: {
    label: 'STIX 2.1 Bundle',
    defaultSource: 'stix2_bundle',
    placeholder: '{"type":"bundle","id":"bundle--...","objects":[{"type":"indicator","pattern":"[file:hashes.\'SHA-256\' = \'44d88612...\']","pattern_type":"stix"}]}',
    accept: '.json',
  },
};

const EMPTY_PROFILE_DRAFT: GatekeeperProfile = {
  name: '',
  description: '',
  is_builtin: false,
  channel: 'general',
  verify_true_type: true,
  block_on_type_mismatch: false,
  max_threat_score: 500,
  dlp_mode: 'policy',
  dlp_policy_name: 'default',
  cdr_enabled: true,
  cdr_policy_name: 'default',
  cdr_watermark: false,
  cve_gate: 'none',
  encrypted_archive_action: 'quarantine',
  on_threat_action: 'block',
};

const SYNTHETIC_DLP_SAMPLE = `customer_id,contact_email,notes
CUST-1001,analyst@example.org,"Quarterly billing export"
CUST-1002,ops@example.com,"Synthetic token AKIAIOSFODNN7EXAMPLE for staging verification"
CUST-1003,finance@example.net,"Test SSN 123-45-6789 and phone +61 412 345 678"
`;

const SYNTHETIC_GATEKEEPER_SAMPLES: Array<{ label: string; filename: string; content: string }> = [
  {
    label: 'Clean CSV',
    filename: 'report.csv',
    content: 'quarter,region,revenue\nQ1,APAC,142500\nQ2,EMEA,168900\n',
  },
  {
    label: 'Formula + PII CSV',
    filename: 'report.csv',
    content: 'name,email,formula\nAlex,alex@example.org,"=CMD|\' /C calc\'!A0"\nToken,sec@example.org,"AKIAIOSFODNN7EXAMPLE"\n',
  },
  {
    label: 'Spoofed .pdf',
    filename: 'invoice.pdf',
    content: '<html><body><script>alert("spoofed extension")</script>Fake PDF payload</body></html>',
  },
];

const SYNTHETIC_SBOM_SAMPLES: Array<{ label: string; filename: string; content: string }> = [
  {
    label: 'package-lock.json',
    filename: 'package-lock.json',
    content: JSON.stringify(
      {
        name: 'sample-web-app',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'sample-web-app', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
          'node_modules/axios': { version: '0.21.1' },
          'node_modules/minimist': { version: '1.2.5' },
        },
      },
      null,
      2
    ),
  },
  {
    label: 'requirements.txt',
    filename: 'requirements.txt',
    content: 'urllib3==1.26.4\nrequests==2.25.1\nPyYAML==5.3.1\nJinja2==2.11.3\n',
  },
  {
    label: 'Cargo.lock',
    filename: 'Cargo.lock',
    content:
      'version = 3\n\n[[package]]\nname = "openssl"\nversion = "0.10.38"\n\n[[package]]\nname = "serde"\nversion = "1.0.210"\n',
  },
];

// ============================================================================
// Pure Helpers & Response Normalizers
// ============================================================================

function downloadBase64File(base64: string, filename: string): void {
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
    a.download = filename || 'output.bin';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // Ignore malformed base64 payload gracefully
  }
}

function tryDecodeBase64Text(base64: string, maxBytes = 16384): string | null {
  try {
    const binary = window.atob(base64);
    if (binary.length > maxBytes) return null;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      const code = binary.charCodeAt(i);
      if (code === 0) return null;
      bytes[i] = code;
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function normalizeList<T>(raw: unknown): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.items)) return obj.items as T[];
    if (Array.isArray(obj.policies)) return obj.policies as T[];
    if (Array.isArray(obj.profiles)) return obj.profiles as T[];
  }
  return [];
}

function normalizeGatekeeperEval(raw: unknown, fallbackFilename: string): GatekeeperEvalResponse {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const decisionObj = (
    obj.decision && typeof obj.decision === 'object' ? obj.decision : obj
  ) as Partial<GatekeeperDecision>;

  const decision: GatekeeperDecision = {
    profile_name: String(decisionObj.profile_name ?? 'default'),
    final_action: (decisionObj.final_action ?? 'allow') as GatekeeperAction,
    allowed: Boolean(decisionObj.allowed),
    sanitized: Boolean(decisionObj.sanitized),
    redacted: Boolean(decisionObj.redacted),
    blocked_reasons: Array.isArray(decisionObj.blocked_reasons)
      ? decisionObj.blocked_reasons.map(String)
      : [],
    true_type: decisionObj.true_type ?? {
      filename: fallbackFilename,
      detected_type: 'unknown',
      mismatch: false,
    },
    threat_score: typeof decisionObj.threat_score === 'number' ? decisionObj.threat_score : 0,
    dlp_matches: typeof decisionObj.dlp_matches === 'number' ? decisionObj.dlp_matches : 0,
    cve_count: typeof decisionObj.cve_count === 'number' ? decisionObj.cve_count : 0,
    stages: Array.isArray(decisionObj.stages) ? decisionObj.stages : [],
  };

  const outputBase64 =
    typeof obj.output_base64 === 'string'
      ? obj.output_base64
      : typeof obj.cleaned_base64 === 'string'
        ? obj.cleaned_base64
        : typeof obj.redacted_base64 === 'string'
          ? obj.redacted_base64
          : null;

  const filename =
    typeof obj.output_filename === 'string'
      ? obj.output_filename
      : typeof obj.filename === 'string'
        ? obj.filename
        : fallbackFilename;

  return { decision, output_base64: outputBase64, filename };
}

function normalizeDlpScan(raw: unknown, fallbackFilename: string): DlpScanResponse {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const repObj = (
    obj.report && typeof obj.report === 'object' ? obj.report : obj
  ) as Partial<DlpReport>;

  const report: DlpReport = {
    policy_name: String(repObj.policy_name ?? 'default'),
    blocked: Boolean(repObj.blocked),
    redacted: Boolean(repObj.redacted),
    total_matches: typeof repObj.total_matches === 'number' ? repObj.total_matches : 0,
    findings: Array.isArray(repObj.findings) ? repObj.findings : [],
    highest_severity: (repObj.highest_severity ?? null) as DlpSeverity | null,
  };

  const redactedBase64 =
    typeof obj.redacted_base64 === 'string'
      ? obj.redacted_base64
      : typeof obj.output_base64 === 'string'
        ? obj.output_base64
        : null;

  const filename =
    typeof obj.filename === 'string' ? obj.filename : `redacted_${fallbackFilename}`;

  return { report, redacted_base64: redactedBase64, filename };
}

function normalizeSbomReport(raw: unknown): SbomVulnReport {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const rep = (
    obj.report && typeof obj.report === 'object' ? obj.report : obj
  ) as Partial<SbomVulnReport>;

  return {
    components: Array.isArray(rep.components) ? rep.components : [],
    vulnerabilities: Array.isArray(rep.vulnerabilities) ? rep.vulnerabilities : [],
    highest_severity: (rep.highest_severity ?? null) as CveSeverity | null,
    cyclonedx_json:
      rep.cyclonedx_json && typeof rep.cyclonedx_json === 'object'
        ? (rep.cyclonedx_json as Record<string, unknown>)
        : { bomFormat: 'CycloneDX', specVersion: '1.5', components: [] },
  };
}

function formatSnakeLabel(raw?: string | null): string {
  if (!raw) return '—';
  return raw
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function getActionTone(action: string): { dot: string; text: string } {
  const a = action.toLowerCase();
  if (a === 'allow' || a === 'pass' || a === 'clean') {
    return { dot: 'var(--verdict-safe)', text: 'text-[var(--verdict-safe)]' };
  }
  if (a === 'sanitize' || a === 'sanitized' || a === 'redact' || a === 'redacted') {
    return { dot: 'var(--color-teal)', text: 'text-[var(--color-teal)]' };
  }
  if (a === 'detect' || a === 'warn' || a === 'quarantine' || a === 'quarantined' || a === 'suspicious') {
    return { dot: 'var(--verdict-suspicious)', text: 'text-[var(--verdict-suspicious)]' };
  }
  if (a === 'block' || a === 'blocked' || a === 'malicious' || a === 'blocked_tlp') {
    return { dot: 'var(--verdict-critical)', text: 'text-[var(--verdict-critical)]' };
  }
  return { dot: 'var(--color-muted)', text: 'text-[var(--color-muted)]' };
}

function getSeverityTone(severity?: string | null): { dot: string; text: string } {
  const s = (severity || '').toLowerCase();
  if (s === 'critical') {
    return { dot: 'var(--verdict-critical)', text: 'text-[var(--verdict-critical)]' };
  }
  if (s === 'high') {
    return { dot: 'var(--verdict-malicious)', text: 'text-[var(--verdict-malicious)]' };
  }
  if (s === 'medium' || s === 'moderate') {
    return { dot: 'var(--verdict-suspicious)', text: 'text-[var(--verdict-suspicious)]' };
  }
  if (s === 'low') {
    return { dot: 'var(--verdict-info)', text: 'text-[var(--verdict-info)]' };
  }
  return { dot: 'var(--color-muted)', text: 'text-[var(--color-muted)]' };
}

function StatusIndicator({
  label,
  tone,
}: {
  label: string;
  tone: { dot: string; text: string };
}) {
  return (
    <span className={`inline-flex items-center gap-1.5 font-medium ${tone.text}`}>
      <span
        className="w-1.5 h-1.5 rounded-full shrink-0"
        style={{ backgroundColor: tone.dot }}
        aria-hidden="true"
      />
      <span>{label}</span>
    </span>
  );
}

function getGatekeeperVerdictMeta(action: GatekeeperAction) {
  switch (action) {
    case 'allow':
      return {
        label: 'Allow',
        headline: 'File passed all Gatekeeper checks.',
        border: 'border-[var(--verdict-safe-rule)]',
        bg: 'bg-[var(--verdict-safe-bg)]',
        text: 'text-[var(--verdict-safe)]',
        Icon: CheckCircle2,
      };
    case 'sanitize':
      return {
        label: 'Sanitize',
        headline: 'File was disarmed or redacted and is ready for delivery.',
        border: 'border-[var(--color-teal-rule)]',
        bg: 'bg-[var(--color-teal-soft)]',
        text: 'text-[var(--color-teal)]',
        Icon: ShieldCheck,
      };
    case 'quarantine':
      return {
        label: 'Quarantine',
        headline: 'File isolated for analyst review; direct delivery withheld.',
        border: 'border-[var(--verdict-suspicious-rule)]',
        bg: 'bg-[var(--verdict-suspicious-bg)]',
        text: 'text-[var(--verdict-suspicious)]',
        Icon: AlertTriangle,
      };
    default:
      return {
        label: 'Block',
        headline: 'File blocked by profile policy.',
        border: 'border-[var(--verdict-critical-rule)]',
        bg: 'bg-[var(--verdict-critical-bg)]',
        text: 'text-[var(--verdict-critical)]',
        Icon: Ban,
      };
  }
}

// ============================================================================
// Tab 1: Gatekeeper Profiles & 5-Stage Live Evaluation Bench
// ============================================================================

/** `names`, and `current` even if there is no such policy any more, so that it is not lost unseen. */
function withCurrent(names: string[], current: string): string[] {
  return current === '' || names.includes(current) ? names : [current, ...names];
}

function GatekeeperProfilesTab({
  isAdmin,
  profiles,
  dlpPolicyNames,
  cdrPolicyNames,
  loadingProfiles,
  onRefreshProfiles,
}: {
  isAdmin: boolean;
  profiles: GatekeeperProfile[];
  dlpPolicyNames: string[];
  cdrPolicyNames: string[];
  loadingProfiles: boolean;
  onRefreshProfiles: () => Promise<void>;
}) {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const evalFileInputRef = useRef<HTMLInputElement | null>(null);

  const [editingProfile, setEditingProfile] = useState<GatekeeperProfile | null>(null);
  const [isCreatingNew, setIsCreatingNew] = useState(false);
  const [savingProfile, setSavingProfile] = useState(false);
  const [deletingName, setDeletingName] = useState<string | null>(null);

  // Live 5-stage bench state
  const [evalProfileName, setEvalProfileName] = useState('default');
  const [inputMode, setInputMode] = useState<'paste' | 'upload'>('paste');
  const [evalFilename, setEvalFilename] = useState('report.csv');
  const [evalText, setEvalText] = useState(SYNTHETIC_GATEKEEPER_SAMPLES[1].content);
  const [evalFile, setEvalFile] = useState<File | null>(null);
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<GatekeeperEvalResponse | null>(null);
  const [evalError, setEvalError] = useState<string | null>(null);

  useEffect(() => {
    if (profiles.length > 0 && !profiles.some((p) => p.name === evalProfileName)) {
      setEvalProfileName(profiles[0].name);
    }
  }, [profiles, evalProfileName]);

  const openCreateEditor = () => {
    setIsCreatingNew(true);
    setEditingProfile({ ...EMPTY_PROFILE_DRAFT });
  };

  const openEditEditor = (profile: GatekeeperProfile) => {
    setIsCreatingNew(false);
    setEditingProfile({ ...profile });
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingProfile) return;

    const cleanName = editingProfile.name.trim().toLowerCase();
    if (!cleanName || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleanName)) {
      toast.error('Profile name must use lowercase letters, digits, hyphens, or underscores.');
      return;
    }
    if (isCreatingNew && profiles.some((p) => p.name === cleanName)) {
      toast.error(`There is already a profile called "${cleanName}". Choose another name, or edit that one.`);
      return;
    }

    setSavingProfile(true);
    try {
      const payload: GatekeeperProfile = {
        ...editingProfile,
        name: cleanName,
      };
      await apiRequest<GatekeeperProfile>(
        `/api/v4/gatekeeper/profile/${encodeURIComponent(cleanName)}`,
        {
          method: 'PUT',
          body: payload,
        }
      );
      toast.success(`Saved Gatekeeper profile "${cleanName}"`);
      setEditingProfile(null);
      setIsCreatingNew(false);
      await onRefreshProfiles();
      setEvalProfileName(cleanName);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Gatekeeper profile');
    } finally {
      setSavingProfile(false);
    }
  };

  const handleDeleteProfile = async (profile: GatekeeperProfile) => {
    if (profile.is_builtin || profile.name === 'default') return;
    const isSure = await confirm({
      title: 'Delete this profile?',
      confirmLabel: 'Delete profile',
      message: (
        <>
          The settings of <strong>{profile.name}</strong> are deleted. Requests that name it are refused
          from then on.
        </>
      ),
    });
    if (!isSure) return;
    setDeletingName(profile.name);
    try {
      await apiRequest<{ success?: boolean }>(
        `/api/v4/gatekeeper/profile/${encodeURIComponent(profile.name)}`,
        { method: 'DELETE' }
      );
      toast.success(`Deleted Gatekeeper profile "${profile.name}"`);
      if (editingProfile?.name === profile.name) {
        setEditingProfile(null);
      }
      await onRefreshProfiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete Gatekeeper profile');
    } finally {
      setDeletingName(null);
    }
  };

  const handleRunEvaluation = async () => {
    setEvalError(null);
    let blob: Blob;
    let filename: string;

    if (inputMode === 'upload') {
      if (!evalFile) {
        toast.error('Select a file to evaluate through the Gatekeeper pipeline.');
        return;
      }
      blob = evalFile;
      filename = evalFile.name;
    } else {
      if (!evalText.trim()) {
        toast.error('Paste sample text or switch to file upload.');
        return;
      }
      filename = evalFilename.trim() || 'sample.txt';
      blob = new Blob([evalText], { type: 'application/octet-stream' });
    }

    setEvaluating(true);
    setEvalResult(null);
    try {
      const fd = new FormData();
      fd.append('bin', blob, filename);
      fd.append('profile', evalProfileName);
      fd.append('name', filename);
      // Without it, the server refuses files over 10 MiB.
      fd.append('run_scan', 'true');

      const raw = await apiRequest<unknown>(
        `/api/v4/gatekeeper/evaluate?profile=${encodeURIComponent(evalProfileName)}&name=${encodeURIComponent(filename)}`,
        {
          method: 'POST',
          body: fd,
        }
      );

      const normalized = normalizeGatekeeperEval(raw, filename);
      setEvalResult(normalized);

      const act = normalized.decision.final_action;
      if (act === 'allow') {
        toast.success(`Gatekeeper ALLOWED "${filename}" under "${evalProfileName}"`);
      } else if (act === 'sanitize') {
        toast.success(`Gatekeeper SANITIZED "${filename}" — safe output ready`);
      } else if (act === 'quarantine') {
        toast.info(`Gatekeeper QUARANTINED "${filename}" for analyst review`);
      } else {
        toast.error(`Gatekeeper BLOCKED "${filename}"`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gatekeeper evaluation failed';
      setEvalError(msg);
      toast.error(msg);
    } finally {
      setEvaluating(false);
    }
  };

  const stageOutcomesByKey = useMemo(() => {
    const map = new Map<string, GatekeeperStageOutcome>();
    if (evalResult) {
      for (const s of evalResult.decision.stages) {
        map.set(s.stage, s);
      }
    }
    return map;
  }, [evalResult]);

  const verdictMeta = evalResult ? getGatekeeperVerdictMeta(evalResult.decision.final_action) : null;

  return (
    <div className="space-y-5">
      {confirmDialog}
      {/* Profiles Section */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Channel profiles
            </h2>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Policies combining file type, threat score, DLP, CDR, and CVE checks.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void onRefreshProfiles()}
              disabled={loadingProfiles}
              className="g-btn-secondary h-8"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingProfiles ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
            {isAdmin && (
              <button
                type="button"
                onClick={openCreateEditor}
                className="g-btn-primary h-8"
              >
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                New profile
              </button>
            )}
          </div>
        </div>

        <div className="p-4">
          {loadingProfiles && profiles.length === 0 ? (
            <div className="flex items-center justify-center gap-2 py-8 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading profiles...
            </div>
          ) : profiles.length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--color-muted)]">
              No profiles returned by the server.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
              {profiles.map((profile) => {
                const isSelected = evalProfileName === profile.name;
                const metaParts = [formatSnakeLabel(profile.channel)];
                if (profile.is_builtin) metaParts.push('Built-in');
                if (profile.cdr_watermark) metaParts.push('Watermark');
                return (
                  <div
                    key={profile.name}
                    className={`rounded-[var(--radius-sm)] border p-3.5 flex flex-col justify-between gap-3 transition-colors duration-[var(--dur-short)] ${
                      isSelected
                        ? 'border-[var(--color-ink)] bg-[var(--color-accent-soft)]'
                        : 'border-[var(--color-rule)] bg-[var(--color-paper-2)] hover:border-[var(--color-rule-strong)]'
                    }`}
                  >
                    <div className="space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-[13px] font-semibold text-[var(--color-ink)] font-mono truncate">
                            {profile.name}
                          </div>
                          <p className="text-[11px] text-[var(--color-muted)] mt-0.5 truncate">
                            {metaParts.join(' · ')}
                          </p>
                        </div>

                        {isAdmin && (
                          <div className="flex items-center gap-0.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => openEditEditor(profile)}
                              className="g-btn-ghost h-7 px-1.5"
                              title={`Edit ${profile.name}`}
                              aria-label={`Edit ${profile.name}`}
                            >
                              <Edit3 className="w-3.5 h-3.5" strokeWidth={1.75} />
                            </button>
                            {!profile.is_builtin && profile.name !== 'default' && (
                              <button
                                type="button"
                                onClick={() => void handleDeleteProfile(profile)}
                                disabled={deletingName === profile.name}
                                className="g-btn-ghost h-7 px-1.5 text-[var(--verdict-critical)] hover:bg-[var(--verdict-critical-bg)]"
                                title={`Delete ${profile.name}`}
                                aria-label={`Delete ${profile.name}`}
                              >
                                {deletingName === profile.name ? (
                                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                                ) : (
                                  <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                                )}
                              </button>
                            )}
                          </div>
                        )}
                      </div>

                      {profile.description && (
                        <p className="text-xs text-[var(--color-ink-2)] leading-relaxed line-clamp-2">
                          {profile.description}
                        </p>
                      )}

                      <dl className="grid grid-cols-2 gap-x-3 gap-y-2 pt-2.5 border-t border-[var(--color-rule)] text-xs">
                        <div>
                          <dt className="text-[11px] text-[var(--color-muted)]">File type</dt>
                          <dd className="font-medium text-[var(--color-ink)]">
                            {!profile.verify_true_type
                              ? 'Off'
                              : profile.block_on_type_mismatch
                                ? 'Block mismatch'
                                : 'Warn'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-[var(--color-muted)]">Score cap</dt>
                          <dd className="font-medium tabular-nums text-[var(--color-ink)]">
                            &lt; {profile.max_threat_score}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-[var(--color-muted)]">DLP</dt>
                          <dd>
                            <StatusIndicator
                              label={profile.dlp_mode === 'policy' ? 'By policy' : formatSnakeLabel(profile.dlp_mode)}
                              tone={getActionTone(profile.dlp_mode)}
                            />
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-[var(--color-muted)]">CDR</dt>
                          <dd className="font-medium text-[var(--color-ink)] truncate">
                            {profile.cdr_enabled ? profile.cdr_policy_name : 'Off'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-[var(--color-muted)]">CVE gate</dt>
                          <dd>
                            <StatusIndicator
                              label={formatSnakeLabel(profile.cve_gate)}
                              tone={getSeverityTone(profile.cve_gate === 'none' ? '' : profile.cve_gate)}
                            />
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-[var(--color-muted)]">Encrypted / Threat</dt>
                          <dd className="font-medium text-[var(--color-ink-2)]">
                            {formatSnakeLabel(profile.encrypted_archive_action)} /{' '}
                            {formatSnakeLabel(profile.on_threat_action)}
                          </dd>
                        </div>
                      </dl>
                    </div>

                    <button
                      type="button"
                      onClick={() => setEvalProfileName(profile.name)}
                      className={`w-full py-1.5 px-2.5 rounded-[var(--radius-sm)] border text-xs font-medium transition-colors duration-[var(--dur-short)] cursor-pointer ${
                        isSelected
                          ? 'border-[var(--color-accent)] bg-[var(--color-accent)] text-[var(--color-accent-ink)]'
                          : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[var(--color-ink)] hover:bg-[var(--color-paper-3)]'
                      }`}
                    >
                      {isSelected ? 'Selected in test bench' : 'Use in test bench'}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Admin Inline Editor */}
        {isAdmin && editingProfile && (
          <form
            onSubmit={(e) => void handleSaveProfile(e)}
            className="border-t border-[var(--color-rule)]"
          >
            <div className="g-panel-header">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                {isCreatingNew ? 'New profile' : `Edit profile: ${editingProfile.name}`}
              </h3>
              <button
                type="button"
                onClick={() => {
                  setEditingProfile(null);
                  setIsCreatingNew(false);
                }}
                className="g-btn-ghost h-7 px-1.5"
                aria-label="Close editor"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </div>

            <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3.5 text-xs">
              <Field label="Profile name" compact>
                <input
                  type="text"
                  value={editingProfile.name}
                  disabled={!isCreatingNew}
                  onChange={(e) =>
                    setEditingProfile({ ...editingProfile, name: e.target.value })
                  }
                  placeholder="e.g. partner-sftp"
                  className="g-input font-mono"
                  required
                />
              </Field>

              <Field label="Channel" compact>
                <input
                  type="text"
                  value={editingProfile.channel}
                  onChange={(e) =>
                    setEditingProfile({ ...editingProfile, channel: e.target.value })
                  }
                  placeholder="general, web_upload, email, kiosk"
                  className="g-input"
                />
              </Field>

              <Field label="Max threat score" compact>
                <input
                  type="number"
                  min={0}
                  max={5000}
                  step={50}
                  value={editingProfile.max_threat_score}
                  onChange={(e) =>
                    setEditingProfile({
                      ...editingProfile,
                      max_threat_score: Number(e.target.value) || 0,
                    })
                  }
                  className="g-input tabular-nums"
                />
              </Field>

              <Field label="On threat action" compact>
                <select
                  value={editingProfile.on_threat_action}
                  onChange={(e) =>
                    setEditingProfile({
                      ...editingProfile,
                      on_threat_action: e.target.value as GatekeeperAction,
                    })
                  }
                  className="g-input"
                >
                  <option value="block">Block</option>
                  <option value="quarantine">Quarantine</option>
                  <option value="sanitize">Sanitize</option>
                  <option value="allow">Allow</option>
                </select>
              </Field>

              <Field label="Description" compact className="md:col-span-2 lg:col-span-4">
                <input
                  type="text"
                  value={editingProfile.description}
                  onChange={(e) =>
                    setEditingProfile({ ...editingProfile, description: e.target.value })
                  }
                  placeholder="Describe the channel risk posture and controls"
                  className="g-input"
                />
              </Field>

              <Field label="DLP mode" compact>
                <select
                  value={editingProfile.dlp_mode}
                  onChange={(e) =>
                    setEditingProfile({
                      ...editingProfile,
                      dlp_mode: e.target.value as DlpGateMode,
                    })
                  }
                  className="g-input"
                >
                  <option value="policy">As the DLP policy says</option>
                  <option value="detect">Report only, even what the policy blocks</option>
                  <option value="redact">Redact everything that is found</option>
                  <option value="block">Block everything that is found</option>
                  <option value="off">Off</option>
                </select>
              </Field>

              <Field label="DLP policy" compact>
                <select
                  value={editingProfile.dlp_policy_name}
                  onChange={(e) =>
                    setEditingProfile({ ...editingProfile, dlp_policy_name: e.target.value })
                  }
                  className="g-input font-mono"
                >
                  {withCurrent(dlpPolicyNames, editingProfile.dlp_policy_name).map((name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ))}
                </select>
              </Field>

              <Field label="CDR policy" compact>
                <select
                  value={editingProfile.cdr_policy_name}
                  onChange={(e) =>
                    setEditingProfile({ ...editingProfile, cdr_policy_name: e.target.value })
                  }
                  className="g-input font-mono"
                >
                  {withCurrent(cdrPolicyNames, editingProfile.cdr_policy_name).map((name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ))}
                </select>
              </Field>

              <Field label="CVE severity gate" compact>
                <select
                  value={editingProfile.cve_gate}
                  onChange={(e) =>
                    setEditingProfile({
                      ...editingProfile,
                      cve_gate: e.target.value as CveSeverityGate,
                    })
                  }
                  className="g-input"
                >
                  <option value="none">None (report only)</option>
                  <option value="critical">Block critical</option>
                  <option value="high">Block high &amp; critical</option>
                  <option value="medium">Block medium+</option>
                  <option value="low">Block low+</option>
                </select>
              </Field>

              <Field label="Encrypted archives" compact>
                <select
                  value={editingProfile.encrypted_archive_action}
                  onChange={(e) =>
                    setEditingProfile({
                      ...editingProfile,
                      encrypted_archive_action: e.target.value as EncryptedArchiveAction,
                    })
                  }
                  className="g-input"
                >
                  <option value="quarantine">Quarantine</option>
                  <option value="block">Block</option>
                  <option value="allow">Allow</option>
                </select>
              </Field>

              <div className="md:col-span-2 lg:col-span-3 flex flex-wrap items-center gap-4 pt-2">
                <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--color-ink)]">
                  <input
                    type="checkbox"
                    checked={editingProfile.verify_true_type}
                    onChange={(e) =>
                      setEditingProfile({
                        ...editingProfile,
                        verify_true_type: e.target.checked,
                      })
                    }
                    className="rounded border-[var(--color-rule-strong)]"
                  />
                  Verify true file type
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--color-ink)]">
                  <input
                    type="checkbox"
                    checked={editingProfile.block_on_type_mismatch}
                    onChange={(e) =>
                      setEditingProfile({
                        ...editingProfile,
                        block_on_type_mismatch: e.target.checked,
                      })
                    }
                    className="rounded border-[var(--color-rule-strong)]"
                  />
                  Block type mismatch
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--color-ink)]">
                  <input
                    type="checkbox"
                    checked={editingProfile.cdr_enabled}
                    onChange={(e) =>
                      setEditingProfile({ ...editingProfile, cdr_enabled: e.target.checked })
                    }
                    className="rounded border-[var(--color-rule-strong)]"
                  />
                  Enable CDR
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer text-[var(--color-ink)]">
                  <input
                    type="checkbox"
                    checked={editingProfile.cdr_watermark}
                    onChange={(e) =>
                      setEditingProfile({ ...editingProfile, cdr_watermark: e.target.checked })
                    }
                    className="rounded border-[var(--color-rule-strong)]"
                  />
                  Apply watermark
                </label>
              </div>
            </div>

            <div className="px-4 py-3 border-t border-[var(--color-rule)] flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setEditingProfile(null);
                  setIsCreatingNew(false);
                }}
                className="g-btn-secondary h-8"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingProfile}
                className="g-btn-primary h-8"
              >
                {savingProfile ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <Save className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Save profile
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Evaluation Test Bench */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Evaluation test bench
            </h2>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Test a file or pasted payload against file type, threat score, DLP, CDR, and CVE checks.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <label
              htmlFor="gk-eval-profile"
              className="text-xs font-medium text-[var(--color-muted)]"
            >
              Profile
            </label>
            <select
              id="gk-eval-profile"
              value={evalProfileName}
              onChange={(e) => setEvalProfileName(e.target.value)}
              className="g-input h-8 w-auto min-w-[155px] font-mono text-xs"
            >
              {(profiles.length > 0
                ? profiles.map((p) => p.name)
                : ['default', 'zero-trust', 'email-gateway', 'kiosk']
              ).map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-0.5">
              <button
                type="button"
                onClick={() => setInputMode('paste')}
                className={`px-3 py-1 rounded-[var(--radius-xs)] text-xs font-medium transition-colors cursor-pointer ${
                  inputMode === 'paste'
                    ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                    : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                }`}
              >
                Paste sample
              </button>
              <button
                type="button"
                onClick={() => setInputMode('upload')}
                className={`px-3 py-1 rounded-[var(--radius-xs)] text-xs font-medium transition-colors cursor-pointer ${
                  inputMode === 'upload'
                    ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                    : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                }`}
              >
                Upload file
              </button>
            </div>

            {inputMode === 'paste' && (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-[var(--color-muted)]">Presets:</span>
                {SYNTHETIC_GATEKEEPER_SAMPLES.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setEvalFilename(sample.filename);
                      setEvalText(sample.content);
                    }}
                    className="g-btn-secondary h-7 px-2 text-[11px]"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          {inputMode === 'paste' ? (
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <label
                  htmlFor="gk-sample-filename"
                  className="text-[11px] font-medium text-[var(--color-muted)]"
                >
                  Filename
                </label>
                <input
                  id="gk-sample-filename"
                  type="text"
                  value={evalFilename}
                  onChange={(e) => setEvalFilename(e.target.value)}
                  placeholder="invoice.pdf, report.csv, email.eml"
                  className="g-input h-8 w-64 font-mono text-xs"
                />
              </div>
              <textarea
                rows={4}
                value={evalText}
                onChange={(e) => setEvalText(e.target.value)}
                aria-label="Sample text"
                placeholder="Paste sample text, CSV, HTML, email headers, or lockfile manifest..."
                className="g-textarea font-mono text-xs"
              />
            </div>
          ) : (
            <div className="rounded-[var(--radius-sm)] border border-dashed border-[var(--color-rule-strong)] p-5 flex flex-col sm:flex-row items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <Upload className="w-4 h-4 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
                <div className="min-w-0">
                  <p className="text-xs font-medium text-[var(--color-ink)] truncate">
                    {evalFile ? evalFile.name : 'Choose a file to evaluate'}
                  </p>
                  <p className="text-[11px] text-[var(--color-muted)] tabular-nums">
                    {evalFile
                      ? `${bytesToSize(evalFile.size)} · Ready for evaluation`
                      : 'PDF, Office, CSV, RTF, EML, HTML, SVG, images, ZIP, lockfiles, or binaries'}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  ref={evalFileInputRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => setEvalFile(e.target.files?.[0] ?? null)}
                />
                <button
                  type="button"
                  onClick={() => evalFileInputRef.current?.click()}
                  className="g-btn-secondary h-8"
                >
                  Select file
                </button>
                {evalFile && (
                  <button
                    type="button"
                    onClick={() => setEvalFile(null)}
                    className="g-btn-ghost h-8"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="flex items-center justify-between gap-3 flex-wrap">
            <p className="text-[11px] text-[var(--color-muted)]">
              Evaluates locally via <code className="font-mono">POST /api/v4/gatekeeper/evaluate</code>.
            </p>
            <button
              type="button"
              onClick={() => void handleRunEvaluation()}
              disabled={evaluating}
              className="g-btn-primary"
            >
              {evaluating ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              ) : (
                <ShieldCheck className="w-4 h-4" strokeWidth={1.75} />
              )}
              {evaluating ? 'Evaluating...' : 'Run evaluation'}
            </button>
          </div>

          {evalError && (
            <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.75} />
              <span>{evalError}</span>
            </div>
          )}

          {/* Evaluation Output */}
          {evalResult && verdictMeta && (
            <div className="space-y-4 pt-4 border-t border-[var(--color-rule)]">
              {/* Verdict Banner */}
              <div
                className={`rounded-[var(--radius-sm)] border ${verdictMeta.border} ${verdictMeta.bg} p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3`}
              >
                <div className="flex items-start gap-2.5 min-w-0">
                  <verdictMeta.Icon
                    className={`w-4 h-4 mt-0.5 shrink-0 ${verdictMeta.text}`}
                    strokeWidth={1.75}
                  />
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`text-xs font-semibold ${verdictMeta.text}`}>
                        {verdictMeta.label}
                      </span>
                      <span className="text-xs text-[var(--color-ink)]">
                        {verdictMeta.headline}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-[var(--color-ink-2)] tabular-nums">
                      <span>
                        Profile{' '}
                        <strong className="font-mono font-medium text-[var(--color-ink)]">
                          {evalResult.decision.profile_name}
                        </strong>
                      </span>
                      <span className="text-[var(--color-rule-strong)]">·</span>
                      <span>
                        Type{' '}
                        <strong className="font-mono font-medium text-[var(--color-ink)]">
                          {evalResult.decision.true_type.detected_type}
                        </strong>
                        {evalResult.decision.true_type.mismatch && (
                          <span className="ml-1 text-[var(--verdict-critical)] font-medium">
                            (mismatch)
                          </span>
                        )}
                      </span>
                      <span className="text-[var(--color-rule-strong)]">·</span>
                      <span>
                        Threat score{' '}
                        <strong className="font-medium text-[var(--color-ink)]">
                          {evalResult.decision.threat_score}
                        </strong>
                      </span>
                      <span className="text-[var(--color-rule-strong)]">·</span>
                      <span>
                        DLP matches{' '}
                        <strong className="font-medium text-[var(--color-ink)]">
                          {evalResult.decision.dlp_matches}
                        </strong>
                      </span>
                      <span className="text-[var(--color-rule-strong)]">·</span>
                      <span>
                        CVEs{' '}
                        <strong className="font-medium text-[var(--color-ink)]">
                          {evalResult.decision.cve_count}
                        </strong>
                      </span>
                    </div>

                    {evalResult.decision.blocked_reasons.length > 0 && (
                      <ul className="mt-1.5 space-y-0.5 text-xs text-[var(--verdict-critical)] list-disc pl-4">
                        {evalResult.decision.blocked_reasons.map((reason, idx) => (
                          <li key={`${reason}-${idx}`}>{reason}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>

                {evalResult.decision.allowed && evalResult.output_base64 && (
                  <button
                    type="button"
                    onClick={() =>
                      downloadBase64File(
                        evalResult.output_base64 ?? '',
                        evalResult.filename || `clean_${evalFilename}`
                      )
                    }
                    className="g-btn-primary shrink-0"
                  >
                    <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                    Download {evalResult.decision.redacted ? 'redacted' : 'clean'} output
                  </button>
                )}
              </div>

              {/* Stage Results Strip */}
              <div>
                <h3 className="text-xs font-semibold text-[var(--color-ink)] mb-2">
                  Stage results
                </h3>
                <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] grid grid-cols-1 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-[var(--color-rule)] bg-[var(--color-paper-2)]">
                  {STAGE_ORDER.map((stageKey, index) => {
                    const outcome = stageOutcomesByKey.get(stageKey);
                    const meta = STAGE_LABELS[stageKey];
                    const status = outcome?.status ?? 'skipped';
                    return (
                      <div key={stageKey} className="p-3 flex flex-col justify-between gap-2">
                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="font-mono tabular-nums text-[var(--color-muted)]">
                              0{index + 1}
                            </span>
                            <StatusIndicator
                              label={formatSnakeLabel(status)}
                              tone={getActionTone(status)}
                            />
                          </div>
                          <p className="text-xs font-semibold text-[var(--color-ink)]">
                            {meta.title}
                          </p>
                          <p className="text-[11px] text-[var(--color-muted)]">{meta.subtitle}</p>
                        </div>
                        <p className="text-[11px] text-[var(--color-ink-2)] leading-snug pt-2 border-t border-[var(--color-rule)]">
                          {outcome?.detail || 'No detail emitted.'}
                        </p>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

// ============================================================================
// Tab 2: Proactive DLP Policies & Scan / Redact Workbench
// ============================================================================

function ProactiveDlpTab({
  isAdmin,
  profiles,
  loadError,
  policies,
  loadingPolicies,
  onRefreshPolicies,
}: {
  isAdmin: boolean;
  profiles: GatekeeperProfile[];
  loadError: string | null;
  policies: DlpPolicy[];
  loadingPolicies: boolean;
  onRefreshPolicies: () => Promise<void>;
}) {
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [selectedPolicy, setSelectedPolicy] = useState('default');
  const [inlineRedact, setInlineRedact] = useState(true);
  const [inputMode, setInputMode] = useState<'paste' | 'upload'>('paste');
  const [filename, setFilename] = useState('customer-export.csv');
  const [sampleText, setSampleText] = useState(SYNTHETIC_DLP_SAMPLE);
  const [uploadFile, setUploadFile] = useState<File | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<DlpScanResponse | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [showRedactedPreview, setShowRedactedPreview] = useState(false);

  const policyNames = useMemo(() => {
    if (policies.length > 0) return policies.map((p) => p.name);
    return BUILTIN_DLP_POLICIES;
  }, [policies]);

  const { confirm, confirmDialog } = useConfirm();
  const [editing, setEditing] = useState<DlpPolicy | 'new' | null>(null);

  const removePolicy = async (name: string) => {
    const isBuiltin = BUILTIN_DLP_POLICIES.includes(name);
    const isSure = await confirm({
      title: isBuiltin ? 'Reset this policy?' : 'Delete this policy?',
      confirmLabel: isBuiltin ? 'Reset policy' : 'Delete policy',
      message: isBuiltin ? (
        <>
          All changes that were made to <strong>{name}</strong> are lost, and the settings that came
          with Gantry apply again.
        </>
      ) : (
        <>
          The rules of <strong>{name}</strong> are deleted.
        </>
      ),
    });
    if (!isSure) return;
    try {
      await apiRequest<unknown>(`/api/v4/dlp/policy/${encodeURIComponent(name)}`, {
        method: 'DELETE',
      });
      toast.success(`${isBuiltin ? 'Reset' : 'Deleted'} ${name}`);
      if (!isBuiltin && name === selectedPolicy) setSelectedPolicy('default');
      await onRefreshPolicies();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The policy could not be changed');
    }
  };

  const handleScan = async () => {
    setScanError(null);
    let blob: Blob;
    let targetName: string;

    if (inputMode === 'upload') {
      if (!uploadFile) {
        toast.error('Select a file to scan with Proactive DLP.');
        return;
      }
      blob = uploadFile;
      targetName = uploadFile.name;
    } else {
      if (!sampleText.trim()) {
        toast.error('Enter text to scan or upload a file.');
        return;
      }
      targetName = filename.trim() || 'sample.txt';
      blob = new Blob([sampleText], { type: 'text/plain;charset=utf-8' });
    }

    setScanning(true);
    setScanResult(null);
    setShowRedactedPreview(false);

    try {
      const fd = new FormData();
      fd.append('bin', blob, targetName);
      fd.append('policy', selectedPolicy);
      fd.append('redact', inlineRedact ? 'true' : 'false');
      fd.append('name', targetName);

      const raw = await apiRequest<unknown>(
        `/api/v4/dlp/scan?policy=${encodeURIComponent(selectedPolicy)}&redact=${inlineRedact ? 'true' : 'false'}&name=${encodeURIComponent(targetName)}`,
        {
          method: 'POST',
          body: fd,
        }
      );

      const normalized = normalizeDlpScan(raw, targetName);
      setScanResult(normalized);

      if (normalized.report.blocked) {
        toast.error(
          `DLP blocked "${targetName}" (${normalized.report.total_matches} sensitive match(es))`
        );
      } else if (normalized.report.redacted) {
        toast.success(
          `DLP redacted ${normalized.report.total_matches} sensitive match(es) inline`
        );
      } else if (normalized.report.total_matches > 0) {
        toast.info(
          `DLP detected ${normalized.report.total_matches} sensitive match(es) (masked preview only)`
        );
      } else {
        toast.success(`No sensitive DLP patterns detected in "${targetName}"`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Proactive DLP scan failed';
      setScanError(msg);
      toast.error(msg);
    } finally {
      setScanning(false);
    }
  };

  const redactedPreviewText = useMemo(() => {
    if (!scanResult?.redacted_base64) return null;
    return tryDecodeBase64Text(scanResult.redacted_base64);
  }, [scanResult]);

  return (
    <div className="space-y-5">
      {confirmDialog}
      {editing && (
        <DlpPolicyDialog
          policy={editing === 'new' ? null : editing}
          policies={policies}
          uses={profiles
            .filter((p) => editing !== 'new' && p.dlp_policy_name === editing.name)
            .map((p) => ({ profile: p.name, mode: p.dlp_mode }))}
          onClose={() => setEditing(null)}
          onSaved={(name) => {
            setSelectedPolicy(name);
            void onRefreshPolicies();
          }}
        />
      )}
      {/* Active DLP Policies */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              DLP policies
            </h2>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Raw secrets, card numbers, AU TFN/Medicare, and US SSN values are masked before storage or display.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void onRefreshPolicies()}
              disabled={loadingPolicies}
              className="g-btn-secondary h-8"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingPolicies ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
            {isAdmin && policies.length > 0 && (
              <button type="button" onClick={() => setEditing('new')} className="g-btn-primary h-8">
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                New policy
              </button>
            )}
          </div>
        </div>

        <div className="p-4">
          {loadingPolicies && policies.length === 0 ? (
            <div className="flex items-center justify-center gap-2 py-8 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading DLP policies...
            </div>
          ) : loadError ? (
            <div
              role="alert"
              className="flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
            >
              <span>The DLP policies could not be loaded: {loadError}</span>
              <button type="button" onClick={() => void onRefreshPolicies()} className="g-btn-secondary h-8">
                Try again
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {policies.map((policy) => {
                const active = selectedPolicy === policy.name;
                return (
                  <div
                    key={policy.name}
                    className={`flex flex-col rounded-[var(--radius-sm)] border transition-colors duration-[var(--dur-short)] ${
                      active
                        ? 'border-[var(--color-ink)] bg-[var(--color-accent-soft)]'
                        : 'border-[var(--color-rule)] bg-[var(--color-paper-2)] hover:border-[var(--color-rule-strong)]'
                    }`}
                  >
                    <button
                      type="button"
                      aria-pressed={active}
                      onClick={() => setSelectedPolicy(policy.name)}
                      className="flex-1 text-left p-3.5 space-y-2.5 cursor-pointer"
                    >
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="min-w-0 break-words text-[13px] font-semibold font-mono text-[var(--color-ink)]">
                          {policy.name}
                        </span>
                        <span className="font-mono text-[11px] text-[var(--color-muted)] truncate">
                          {policy.redaction_marker || '[REDACTED]'}
                        </span>
                      </div>

                      {!policy.enabled && (
                        <p className="text-xs font-medium text-[var(--verdict-critical)]">
                          Off: nothing is looked for where it is used.
                        </p>
                      )}

                      {policy.description && (
                        <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">
                          {policy.description}
                        </p>
                      )}

                      <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 pt-2.5 border-t border-[var(--color-rule)] text-xs">
                        <div className="flex items-center justify-between gap-1">
                          <dt className="text-[var(--color-muted)]">Secrets</dt>
                          <dd>
                            <StatusIndicator
                              label={formatSnakeLabel(policy.secrets_action)}
                              tone={getActionTone(policy.secrets_action)}
                            />
                          </dd>
                        </div>
                        <div className="flex items-center justify-between gap-1">
                          <dt className="text-[var(--color-muted)]">Financial</dt>
                          <dd>
                            <StatusIndicator
                              label={formatSnakeLabel(policy.financial_action)}
                              tone={getActionTone(policy.financial_action)}
                            />
                          </dd>
                        </div>
                        <div className="flex items-center justify-between gap-1">
                          <dt className="text-[var(--color-muted)]" title="AU TFN / Medicare / US SSN">
                            Gov IDs
                          </dt>
                          <dd>
                            <StatusIndicator
                              label={formatSnakeLabel(policy.gov_id_action)}
                              tone={getActionTone(policy.gov_id_action)}
                            />
                          </dd>
                        </div>
                        <div className="flex items-center justify-between gap-1">
                          <dt className="text-[var(--color-muted)]">PII</dt>
                          <dd>
                            <StatusIndicator
                              label={formatSnakeLabel(policy.pii_action)}
                              tone={getActionTone(policy.pii_action)}
                            />
                          </dd>
                        </div>
                      </dl>

                      <div className="flex items-center justify-between text-[11px] text-[var(--color-muted)] pt-1 tabular-nums">
                        <span>Custom rules: {policy.custom_rules?.length ?? 0}</span>
                        <span className={active ? 'text-[var(--color-ink)] font-medium' : ''}>
                          {active ? 'Selected' : 'Select'}
                        </span>
                      </div>
                    </button>
                    {isAdmin && (
                      <div className="flex items-center justify-end gap-1.5 px-3.5 pb-3">
                        <button
                          type="button"
                          onClick={() => void removePolicy(policy.name)}
                          aria-label={`${BUILTIN_DLP_POLICIES.includes(policy.name) ? 'Reset' : 'Delete'} ${policy.name}`}
                          className="g-btn-ghost h-7 px-2 text-[11px]"
                        >
                          {BUILTIN_DLP_POLICIES.includes(policy.name) ? 'Reset' : 'Delete'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditing(policy)}
                          aria-label={`Edit ${policy.name}`}
                          className="g-btn-secondary h-7 px-2.5 text-[11px]"
                        >
                          Edit
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* DLP Scan & Redact Workbench */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Scan and redact
            </h2>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Inspect plain text, CSV, HTML, DOCX, XLSX, or PDF files and optionally download redacted output.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <label
                htmlFor="dlp-policy-select"
                className="text-xs font-medium text-[var(--color-muted)]"
              >
                Policy
              </label>
              <select
                id="dlp-policy-select"
                value={selectedPolicy}
                onChange={(e) => setSelectedPolicy(e.target.value)}
                className="g-input h-8 w-auto min-w-[140px] font-mono text-xs"
              >
                {policyNames.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>

            <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--color-ink)] cursor-pointer select-none px-2.5 h-8 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)]">
              <input
                type="checkbox"
                checked={inlineRedact}
                onChange={(e) => setInlineRedact(e.target.checked)}
                className="rounded border-[var(--color-rule-strong)]"
              />
              Inline redact
            </label>
          </div>
        </div>

        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-0.5">
              <button
                type="button"
                onClick={() => setInputMode('paste')}
                className={`px-3 py-1 rounded-[var(--radius-xs)] text-xs font-medium transition-colors cursor-pointer ${
                  inputMode === 'paste'
                    ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                    : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                }`}
              >
                Paste text
              </button>
              <button
                type="button"
                onClick={() => setInputMode('upload')}
                className={`px-3 py-1 rounded-[var(--radius-xs)] text-xs font-medium transition-colors cursor-pointer ${
                  inputMode === 'upload'
                    ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                    : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                }`}
              >
                Upload file
              </button>
            </div>

            {inputMode === 'paste' && (
              <button
                type="button"
                onClick={() => {
                  setFilename('customer-export.csv');
                  setSampleText(SYNTHETIC_DLP_SAMPLE);
                }}
                className="g-btn-secondary h-7 px-2.5 text-[11px]"
              >
                Load sample
              </button>
            )}
          </div>

          {inputMode === 'paste' ? (
            <div className="space-y-2.5">
              <div className="flex items-center gap-2">
                <label
                  htmlFor="dlp-filename"
                  className="text-[11px] font-medium text-[var(--color-muted)]"
                >
                  Filename
                </label>
                <input
                  id="dlp-filename"
                  type="text"
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  placeholder="customer-export.csv"
                  className="g-input h-8 w-64 font-mono text-xs"
                />
              </div>
              <textarea
                rows={5}
                value={sampleText}
                onChange={(e) => setSampleText(e.target.value)}
                aria-label="Text to scan"
                placeholder="Paste text, CSV, HTML, or logs to scan for secrets, PANs, Gov IDs, and PII..."
                className="g-textarea font-mono text-xs"
              />
            </div>
          ) : (
            <div className="rounded-[var(--radius-sm)] border border-dashed border-[var(--color-rule-strong)] p-5 flex flex-col sm:flex-row items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <Upload className="w-4 h-4 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
                <div className="min-w-0">
                  <p className="text-xs font-medium text-[var(--color-ink)] truncate">
                    {uploadFile ? uploadFile.name : 'Select a document to scan'}
                  </p>
                  <p className="text-[11px] text-[var(--color-muted)] tabular-nums">
                    {uploadFile
                      ? bytesToSize(uploadFile.size)
                      : 'Supports .txt, .csv, .html, .docx, .xlsx, .pdf'}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".txt,.csv,.html,.htm,.docx,.xlsx,.pdf"
                  className="hidden"
                  onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="g-btn-secondary h-8"
                >
                  Choose file
                </button>
                {uploadFile && (
                  <button
                    type="button"
                    onClick={() => setUploadFile(null)}
                    className="g-btn-ghost h-8"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="flex items-center justify-end">
            <button
              type="button"
              onClick={() => void handleScan()}
              disabled={scanning}
              className="g-btn-primary"
            >
              {scanning ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              ) : (
                <Search className="w-4 h-4" strokeWidth={1.75} />
              )}
              {scanning ? 'Scanning...' : inlineRedact ? 'Scan & redact' : 'Scan content'}
            </button>
          </div>

          {scanError && (
            <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.75} />
              <span>{scanError}</span>
            </div>
          )}

          {scanResult && (
            <div className="space-y-4 pt-4 border-t border-[var(--color-rule)]">
              {/* Flat Hairline Summary Strip */}
              <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[var(--color-rule)] bg-[var(--color-paper-2)]">
                <div className="p-3">
                  <p className="text-[11px] text-[var(--color-muted)]">Total matches</p>
                  <p className="mt-1 text-lg font-semibold tabular-nums text-[var(--color-ink)]">
                    {scanResult.report.total_matches}
                  </p>
                </div>

                <div className="p-3">
                  <p className="text-[11px] text-[var(--color-muted)]">Highest severity</p>
                  <div className="mt-1.5 text-xs">
                    <StatusIndicator
                      label={formatSnakeLabel(scanResult.report.highest_severity || 'none')}
                      tone={getSeverityTone(scanResult.report.highest_severity)}
                    />
                  </div>
                </div>

                <div className="p-3">
                  <p className="text-[11px] text-[var(--color-muted)]">Enforcement</p>
                  <div className="mt-1.5 flex items-center gap-2 flex-wrap text-xs">
                    <StatusIndicator
                      label={scanResult.report.blocked ? 'Blocked' : 'Permitted'}
                      tone={getActionTone(scanResult.report.blocked ? 'block' : 'allow')}
                    />
                    {scanResult.report.redacted && (
                      <>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <StatusIndicator
                          label="Redacted"
                          tone={getActionTone('redacted')}
                        />
                      </>
                    )}
                  </div>
                </div>

                <div className="p-3 flex flex-col justify-between gap-1.5">
                  <p className="text-[11px] text-[var(--color-muted)]">Redacted output</p>
                  {scanResult.redacted_base64 ? (
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <button
                        type="button"
                        onClick={() =>
                          downloadBase64File(
                            scanResult.redacted_base64 ?? '',
                            scanResult.filename || `redacted_${filename}`
                          )
                        }
                        className="g-btn-primary h-7 px-2.5 text-[11px]"
                      >
                        <Download className="w-3 h-3" strokeWidth={1.75} />
                        Download
                      </button>
                      {redactedPreviewText !== null && (
                        <button
                          type="button"
                          onClick={() => setShowRedactedPreview((prev) => !prev)}
                          className="g-btn-secondary h-7 px-2 text-[11px]"
                        >
                          {showRedactedPreview ? (
                            <EyeOff className="w-3 h-3" strokeWidth={1.75} />
                          ) : (
                            <Eye className="w-3 h-3" strokeWidth={1.75} />
                          )}
                          {showRedactedPreview ? 'Hide' : 'Preview'}
                        </button>
                      )}
                    </div>
                  ) : (
                    <span className="text-xs text-[var(--color-muted)]">None</span>
                  )}
                </div>
              </div>

              {showRedactedPreview && redactedPreviewText !== null && (
                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-[var(--color-ink)]">
                    Redacted UTF-8 preview
                  </p>
                  <pre className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-3 text-xs font-mono text-[var(--color-ink)] whitespace-pre-wrap break-all max-h-48 overflow-y-auto">
                    {redactedPreviewText}
                  </pre>
                </div>
              )}

              {/* Masked Findings Table */}
              <div className="pt-2 border-t border-[var(--color-rule)]">
                <div className="flex items-center justify-between gap-2 pb-2.5">
                  <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                    Masked findings{' '}
                    <span className="font-normal text-[var(--color-muted)] tabular-nums">
                      ({scanResult.report.findings.length})
                    </span>
                  </h3>
                  <span className="text-xs text-[var(--color-muted)]">
                    Policy: <code className="font-mono text-[var(--color-ink-2)]">{scanResult.report.policy_name}</code>
                  </span>
                </div>

                {scanResult.report.findings.length === 0 ? (
                  <div className="py-6 text-center text-xs text-[var(--color-muted)]">
                    No sensitive patterns matched under this policy.
                  </div>
                ) : (
                  <div className="overflow-x-auto border-t border-[var(--color-rule)]">
                    <table className="w-full text-xs text-left border-collapse">
                      <thead>
                        <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                          <th className="px-3 py-2 font-medium whitespace-nowrap">Rule ID</th>
                          <th className="px-3 py-2 font-medium whitespace-nowrap">Category</th>
                          <th className="px-3 py-2 font-medium whitespace-nowrap">Severity</th>
                          <th className="px-3 py-2 font-medium whitespace-nowrap">Action</th>
                          <th className="px-3 py-2 font-medium">Location</th>
                          <th className="px-3 py-2 font-medium">Masked preview</th>
                          <th className="px-3 py-2 font-medium text-right whitespace-nowrap">Count</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--color-rule)]">
                        {scanResult.report.findings.map((finding, idx) => (
                          <tr
                            key={`${finding.rule_id}-${finding.location}-${idx}`}
                            className="g-row-hover"
                          >
                            <td className="px-3 py-2.5 whitespace-nowrap">
                              <div className="font-mono font-medium text-[var(--color-ink)]">
                                {finding.rule_id}
                              </div>
                              {finding.rule_name && (
                                <div className="text-[11px] text-[var(--color-muted)]">
                                  {finding.rule_name}
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 whitespace-nowrap text-[var(--color-ink-2)]">
                              {formatSnakeLabel(finding.category)}
                            </td>
                            <td className="px-3 py-2.5 whitespace-nowrap">
                              <StatusIndicator
                                label={formatSnakeLabel(finding.severity)}
                                tone={getSeverityTone(finding.severity)}
                              />
                            </td>
                            <td className="px-3 py-2.5 whitespace-nowrap">
                              <StatusIndicator
                                label={formatSnakeLabel(finding.action_taken)}
                                tone={getActionTone(finding.action_taken)}
                              />
                            </td>
                            <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--color-ink-2)]">
                              {finding.location || 'body'}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--color-ink)]">
                              {finding.masked_match}
                            </td>
                            <td className="px-3 py-2.5 text-right tabular-nums font-medium text-[var(--color-ink)] whitespace-nowrap">
                              ×{finding.count}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

// ============================================================================
// Tab 3: SBOM & Vulnerability Scanner
// ============================================================================

function SbomVulnTab() {
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [inputMode, setInputMode] = useState<'upload' | 'paste'>('upload');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [manifestName, setManifestName] = useState('package-lock.json');
  const [manifestText, setManifestText] = useState(SYNTHETIC_SBOM_SAMPLES[0].content);

  const [assessing, setAssessing] = useState(false);
  const [report, setReport] = useState<SbomVulnReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [componentSearch, setComponentSearch] = useState('');

  const handleAssess = async () => {
    setError(null);
    let blob: Blob;
    let targetName: string;

    if (inputMode === 'upload') {
      if (!selectedFile) {
        toast.error('Drop or select a lockfile, archive, or PE binary to assess.');
        return;
      }
      blob = selectedFile;
      targetName = selectedFile.name;
    } else {
      if (!manifestText.trim()) {
        toast.error('Paste manifest content or switch to file upload.');
        return;
      }
      targetName = manifestName.trim() || 'package-lock.json';
      blob = new Blob([manifestText], { type: 'text/plain;charset=utf-8' });
    }

    setAssessing(true);
    setReport(null);

    try {
      const fd = new FormData();
      fd.append('bin', blob, targetName);
      fd.append('name', targetName);

      const raw = await apiRequest<unknown>(
        `/api/v4/sbom/assess?name=${encodeURIComponent(targetName)}`,
        {
          method: 'POST',
          body: fd,
        }
      );

      const normalized = normalizeSbomReport(raw);
      setReport(normalized);
      toast.success(
        `Extracted ${normalized.components.length} component(s) and matched ${normalized.vulnerabilities.length} CVE(s)`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'SBOM & CVE assessment failed';
      setError(msg);
      toast.error(msg);
    } finally {
      setAssessing(false);
    }
  };

  const filteredComponents = useMemo(() => {
    if (!report) return [];
    const q = componentSearch.trim().toLowerCase();
    if (!q) return report.components;
    return report.components.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.version.toLowerCase().includes(q) ||
        c.ecosystem.toLowerCase().includes(q) ||
        c.purl.toLowerCase().includes(q)
    );
  }, [report, componentSearch]);

  const ecosystemCount = useMemo(() => {
    if (!report) return 0;
    return new Set(report.components.map((c) => c.ecosystem)).size;
  }, [report]);

  return (
    <div className="space-y-5">
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              SBOM and vulnerability scanner
            </h2>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Extract components and generate CycloneDX 1.5 manifests from lockfiles, archives (.zip/.jar/.tar.gz), and PE binaries (.exe/.dll).
            </p>
          </div>

          <div className="inline-flex rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-0.5">
            <button
              type="button"
              onClick={() => setInputMode('upload')}
              className={`px-3 py-1 rounded-[var(--radius-xs)] text-xs font-medium transition-colors cursor-pointer ${
                inputMode === 'upload'
                  ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                  : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              Upload file
            </button>
            <button
              type="button"
              onClick={() => setInputMode('paste')}
              className={`px-3 py-1 rounded-[var(--radius-xs)] text-xs font-medium transition-colors cursor-pointer ${
                inputMode === 'paste'
                  ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                  : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              Paste manifest
            </button>
          </div>
        </div>

        <div className="p-4 space-y-4">
          {inputMode === 'upload' ? (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const f = e.dataTransfer.files?.[0] ?? null;
                if (f) setSelectedFile(f);
              }}
              className={`rounded-[var(--radius-sm)] border border-dashed p-6 text-center transition-colors ${
                dragActive
                  ? 'border-[var(--color-ink)] bg-[var(--color-accent-soft)]'
                  : 'border-[var(--color-rule-strong)]'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".lock,.json,.txt,.xml,.mod,.zip,.jar,.tar,.gz,.tgz,.exe,.dll"
                className="hidden"
                onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              />
              <p className="text-xs font-medium text-[var(--color-ink)] tabular-nums">
                {selectedFile
                  ? `${selectedFile.name} (${bytesToSize(selectedFile.size)})`
                  : 'Drop a lockfile, archive, or Windows PE binary here'}
              </p>
              <p className="text-[11px] text-[var(--color-muted)] mt-1">
                Cargo.lock · package-lock.json · requirements.txt · pom.xml · go.mod · composer.lock · .zip / .jar / .tar.gz · .exe / .dll
              </p>
              <div className="mt-3 flex items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="g-btn-secondary h-8"
                >
                  <Upload className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Select file
                </button>
                {selectedFile && (
                  <button
                    type="button"
                    onClick={() => setSelectedFile(null)}
                    className="g-btn-ghost h-8"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="sbom-manifest-name"
                    className="text-[11px] font-medium text-[var(--color-muted)]"
                  >
                    Manifest filename
                  </label>
                  <input
                    id="sbom-manifest-name"
                    type="text"
                    value={manifestName}
                    onChange={(e) => setManifestName(e.target.value)}
                    className="g-input h-8 w-56 font-mono text-xs"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-[var(--color-muted)]">Samples:</span>
                  {SYNTHETIC_SBOM_SAMPLES.map((s) => (
                    <button
                      key={s.label}
                      type="button"
                      onClick={() => {
                        setManifestName(s.filename);
                        setManifestText(s.content);
                      }}
                      className="g-btn-secondary h-7 px-2 text-[11px] font-mono"
                    >
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
              <textarea
                rows={6}
                value={manifestText}
                onChange={(e) => setManifestText(e.target.value)}
                placeholder="Paste Cargo.lock, package-lock.json, requirements.txt, pom.xml, go.mod, or composer.lock..."
                className="g-textarea font-mono text-xs"
              />
            </div>
          )}

          <div className="flex items-center justify-between gap-3 flex-wrap">
            <p className="text-[11px] text-[var(--color-muted)]">
              Matches packages against the local offline OSV advisory database.
            </p>
            <button
              type="button"
              onClick={() => void handleAssess()}
              disabled={assessing}
              className="g-btn-primary"
            >
              {assessing ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              ) : (
                <Search className="w-4 h-4" strokeWidth={1.75} />
              )}
              {assessing ? 'Assessing...' : 'Assess SBOM & CVEs'}
            </button>
          </div>

          {error && (
            <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.75} />
              <span>{error}</span>
            </div>
          )}
        </div>
      </section>

      {report && (
        <div className="space-y-5">
          {/* Flat Hairline Summary Strip + CycloneDX Export */}
          <div className="g-surface overflow-hidden grid grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-[var(--color-rule)]">
            <div className="p-3.5">
              <p className="text-[11px] text-[var(--color-muted)]">Components</p>
              <p className="mt-1 text-lg font-semibold tabular-nums text-[var(--color-ink)]">
                {report.components.length}
              </p>
            </div>
            <div className="p-3.5">
              <p className="text-[11px] text-[var(--color-muted)]">Matched CVEs</p>
              <p
                className={`mt-1 text-lg font-semibold tabular-nums ${
                  report.vulnerabilities.length > 0
                    ? 'text-[var(--verdict-critical)]'
                    : 'text-[var(--verdict-safe)]'
                }`}
              >
                {report.vulnerabilities.length}
              </p>
            </div>
            <div className="p-3.5">
              <p className="text-[11px] text-[var(--color-muted)]">Highest severity</p>
              <div className="mt-1.5 text-xs">
                <StatusIndicator
                  label={formatSnakeLabel(report.highest_severity || 'none')}
                  tone={getSeverityTone(report.highest_severity)}
                />
              </div>
            </div>
            <div className="p-3.5">
              <p className="text-[11px] text-[var(--color-muted)]">Ecosystems</p>
              <p className="mt-1 text-lg font-semibold tabular-nums text-[var(--color-ink)]">
                {ecosystemCount}
              </p>
            </div>
            <div className="col-span-2 lg:col-span-1 p-3.5 flex items-center justify-center">
              <button
                type="button"
                onClick={() => downloadJsonFile('sbom.cdx.json', report.cyclonedx_json)}
                className="g-btn-primary w-full"
              >
                <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                CycloneDX 1.5 JSON
              </button>
            </div>
          </div>

          {/* Vulnerabilities Table */}
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Vulnerabilities{' '}
                <span className="font-normal text-[var(--color-muted)] tabular-nums">
                  ({report.vulnerabilities.length})
                </span>
              </h3>
            </div>

            {report.vulnerabilities.length === 0 ? (
              <div className="px-4 py-6 text-xs text-[var(--verdict-safe)] flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" strokeWidth={1.75} />
                No known CVEs matched against the extracted components.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Advisory ID</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Severity</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Package</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Installed</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Fixed</th>
                      <th className="px-4 py-2 font-medium">Summary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--color-rule)]">
                    {report.vulnerabilities.map((vuln, idx) => (
                      <tr
                        key={`${vuln.advisory_id}-${vuln.package}-${vuln.installed_version}-${idx}`}
                        className="g-row-hover"
                      >
                        <td className="px-4 py-2.5 font-mono font-medium text-[var(--color-ink)] whitespace-nowrap">
                          {vuln.advisory_id}
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <StatusIndicator
                            label={formatSnakeLabel(vuln.severity)}
                            tone={getSeverityTone(vuln.severity)}
                          />
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span className="font-mono font-medium text-[var(--color-ink)]">
                            {vuln.package}
                          </span>
                          <span className="ml-1.5 text-[11px] text-[var(--color-muted)]">
                            {vuln.ecosystem}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums text-[var(--verdict-critical)] whitespace-nowrap">
                          {vuln.installed_version}
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums text-[var(--verdict-safe)] whitespace-nowrap">
                          {vuln.fixed_version || '—'}
                        </td>
                        <td className="px-4 py-2.5 text-[var(--color-ink-2)] leading-relaxed">
                          {vuln.summary}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Extracted SBOM Components Table */}
          <section className="g-surface overflow-hidden">
            <div className="g-panel-header flex-wrap">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Components{' '}
                <span className="font-normal text-[var(--color-muted)] tabular-nums">
                  ({filteredComponents.length} of {report.components.length})
                </span>
              </h3>
              <input
                type="search"
                value={componentSearch}
                onChange={(e) => setComponentSearch(e.target.value)}
                placeholder="Filter package, ecosystem, or PURL..."
                className="g-input h-8 w-64 text-xs"
              />
            </div>

            {filteredComponents.length === 0 ? (
              <div className="px-4 py-6 text-xs text-[var(--color-muted)]">
                No components match your filter.
              </div>
            ) : (
              <div className="overflow-x-auto max-h-96 overflow-y-auto">
                <table className="w-full text-xs text-left border-collapse">
                  <thead className="sticky top-0 z-10 bg-[var(--color-paper-2)]">
                    <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Name</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Version</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Ecosystem</th>
                      <th className="px-4 py-2 font-medium">PURL</th>
                      <th className="px-4 py-2 font-medium whitespace-nowrap">Source path</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--color-rule)]">
                    {filteredComponents.map((comp, idx) => (
                      <tr key={`${comp.purl}-${idx}`} className="g-row-hover">
                        <td className="px-4 py-2 font-mono font-medium text-[var(--color-ink)] whitespace-nowrap">
                          {comp.name}
                        </td>
                        <td className="px-4 py-2 font-mono tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
                          {comp.version}
                        </td>
                        <td className="px-4 py-2 text-[var(--color-ink-2)] whitespace-nowrap">
                          {comp.ecosystem}
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-[var(--color-muted)] break-all">
                          {comp.purl}
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-[var(--color-ink-2)] whitespace-nowrap">
                          {comp.source_path}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// Tab 4: Open Threat Feeds, IOC Reputation & MetaDefender Quota Strip
// ============================================================================

function QuotaBar({
  label,
  bucket,
}: {
  label: string;
  bucket: MetaDefenderQuotaBucket;
}) {
  const pct =
    bucket.limit > 0 ? Math.min(100, Math.round((bucket.used / bucket.limit) * 100)) : 0;
  const barColor =
    pct >= 90
      ? 'bg-[var(--verdict-critical)]'
      : pct >= 70
        ? 'bg-[var(--verdict-suspicious)]'
        : 'bg-[var(--color-accent)]';

  return (
    <div className="p-3 space-y-1.5">
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="font-medium text-[var(--color-ink)] truncate">{label}</span>
        <span className="font-mono tabular-nums text-[11px] text-[var(--color-muted)] shrink-0">
          {bucket.remaining.toLocaleString()} left
        </span>
      </div>
      <div className="h-1.5 rounded-full bg-[var(--color-rule)] overflow-hidden">
        <div
          className={`h-full rounded-full transition-all ${barColor}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <div className="flex items-center justify-between text-[11px] tabular-nums text-[var(--color-muted)]">
        <span>Used: {bucket.used.toLocaleString()}</span>
        <span>Limit: {bucket.limit.toLocaleString()}</span>
      </div>
    </div>
  );
}

function ThreatFeedsIntelTab({ isAdmin }: { isAdmin: boolean }) {
  const { user } = useAuth();
  const toast = useToast();
  const markings = useMemo(
    () => classificationChoices(user?.classification_definition),
    [user?.classification_definition],
  );
  const feedFileInputRef = useRef<HTMLInputElement | null>(null);

  // MetaDefender live quota state
  const [mdStatus, setMdStatus] = useState<MetaDefenderStatusSnapshot | null>(null);
  const [loadingMd, setLoadingMd] = useState(false);
  const [mdError, setMdError] = useState<string | null>(null);

  // Feed importer state (Admin)
  const [feedKind, setFeedKind] = useState<ThreatFeedKind>('malware_bazaar_sha256');
  const [feedSource, setFeedSource] = useState(FEED_KIND_META.malware_bazaar_sha256.defaultSource);
  const [feedContent, setFeedContent] = useState('');
  const [importingFeed, setImportingFeed] = useState(false);
  const [syncSummary, setSyncSummary] = useState<ThreatFeedSyncSummary | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  // IOC reputation lookup state
  const [iocType, setIocType] = useState<IocType>('hash');
  const [iocValue, setIocValue] = useState('');
  const [iocTlp, setIocTlp] = useState(markings.unrestricted);
  const [lookingUpIoc, setLookingUpIoc] = useState(false);
  const [iocResult, setIocResult] = useState<IocReputationResult | null>(null);
  const [iocError, setIocError] = useState<string | null>(null);

  const loadMetaDefenderStatus = useCallback(async () => {
    setLoadingMd(true);
    setMdError(null);
    try {
      const snap = await apiRequest<MetaDefenderStatusSnapshot>(
        '/api/v4/intel/metadefender/status'
      );
      setMdStatus(snap);
    } catch (err) {
      setMdError(
        err instanceof Error ? err.message : 'Unable to query MetaDefender status endpoint'
      );
    } finally {
      setLoadingMd(false);
    }
  }, []);

  useEffect(() => {
    void loadMetaDefenderStatus();
  }, [loadMetaDefenderStatus]);

  const handleFeedKindChange = (nextKind: ThreatFeedKind) => {
    setFeedKind(nextKind);
    setFeedSource(FEED_KIND_META[nextKind].defaultSource);
  };

  const handleLoadFeedFile = async (file: File | null) => {
    if (!file) return;
    try {
      const text = await file.text();
      setFeedContent(text);
      if (!feedSource.trim()) {
        setFeedSource(file.name);
      }
      toast.info(`Loaded "${file.name}" (${bytesToSize(file.size)}) into feed importer`);
    } catch {
      toast.error('Failed to read selected feed file');
    }
  };

  const handleImportFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin) return;
    if (!feedContent.trim()) {
      toast.error('Paste feed content or upload a feed file before importing.');
      return;
    }

    setImportingFeed(true);
    setImportError(null);
    setSyncSummary(null);

    try {
      const summary = await apiRequest<ThreatFeedSyncSummary>('/api/v4/feeds/import', {
        method: 'POST',
        body: {
          kind: feedKind,
          source: feedSource.trim() || FEED_KIND_META[feedKind].defaultSource,
          data: feedContent,
        },
      });
      setSyncSummary(summary);
      toast.success(
        `Imported ${summary.imported} indicator(s) from "${summary.source}" (${summary.skipped} skipped)`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Threat feed import failed';
      setImportError(msg);
      toast.error(msg);
    } finally {
      setImportingFeed(false);
    }
  };

  const handleCheckIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = iocValue.trim();
    if (!trimmed) {
      toast.error('Enter an IP, domain, URL, or file hash to look up.');
      return;
    }

    setLookingUpIoc(true);
    setIocError(null);
    setIocResult(null);

    try {
      const result = await apiRequest<IocReputationResult>('/api/v4/intel/ioc', {
        method: 'POST',
        body: {
          ioc_type: iocType,
          value: trimmed,
          classification: iocTlp,
        },
      });
      setIocResult(result);
      if (result.verdict === 'blocked_tlp') {
        toast.info(`Nothing marked ${iocTlp} is sent to outside services. The local badlist has no match.`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'IOC reputation lookup failed';
      setIocError(msg);
      toast.error(msg);
    } finally {
      setLookingUpIoc(false);
    }
  };

  const iocPlaceholder: Record<IocType, string> = {
    ip: '198.51.100.42',
    domain: 'malicious.example.invalid',
    url: 'https://example.invalid/payload.bin',
    hash: '44d88612fea8a8f36de82e1278abb02f (MD5 / SHA-1 / SHA-256)',
  };

  const summaryReason =
    iocResult?.raw_summary && typeof iocResult.raw_summary.reason === 'string'
      ? iocResult.raw_summary.reason
      : null;

  return (
    <div className="space-y-5">
      {/* MetaDefender Cloud Quota */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header flex-wrap">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              MetaDefender Cloud quota
            </h2>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Optional cloud enrichment status. Local scanning operates independently when unconfigured.
            </p>
          </div>

          <div className="flex items-center gap-3 flex-wrap">
            {mdStatus && (
              <div className="flex items-center gap-2 text-xs text-[var(--color-muted)] flex-wrap">
                <StatusIndicator
                  label={
                    !mdStatus.configured
                      ? 'Not configured'
                      : mdStatus.reachable
                        ? 'Connected'
                        : mdStatus.license_type === 'unknown'
                          ? 'Configured'
                          : 'Unreachable'
                  }
                  tone={
                    !mdStatus.configured
                      ? { dot: 'var(--color-muted)', text: 'text-[var(--color-muted)]' }
                      : mdStatus.reachable
                        ? { dot: 'var(--verdict-safe)', text: 'text-[var(--verdict-safe)]' }
                        : { dot: 'var(--verdict-suspicious)', text: 'text-[var(--verdict-suspicious)]' }
                  }
                />
                {mdStatus.configured && (
                  <>
                    <span className="text-[var(--color-rule-strong)]">·</span>
                    <span>
                      Tier: {mdStatus.license_type || (mdStatus.paid_user ? 'commercial' : 'community')}
                    </span>
                  </>
                )}
                {mdStatus.configured && mdStatus.enforce_private_scan && (
                  <>
                    <span className="text-[var(--color-rule-strong)]">·</span>
                    <span className="inline-flex items-center gap-1 text-[var(--color-teal)]">
                      <Lock className="w-3 h-3" strokeWidth={1.75} />
                      Private scan
                    </span>
                  </>
                )}
              </div>
            )}
            <button
              type="button"
              onClick={() => void loadMetaDefenderStatus()}
              disabled={loadingMd}
              className="g-btn-secondary h-8"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingMd ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Check
            </button>
          </div>
        </div>

        <div className="p-4">
          {loadingMd && !mdStatus ? (
            <div className="flex items-center gap-2 text-xs text-[var(--color-muted)] py-1">
              <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
              Checking MetaDefender Cloud quota...
            </div>
          ) : mdError ? (
            <p className="text-xs text-[var(--color-ink-2)]">
              MetaDefender status unavailable ({mdError}). Local engines, badlist, YARA, and offline OSV checks remain active.
            </p>
          ) : mdStatus && !mdStatus.configured ? (
            <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">
              No MetaDefender Cloud API key is configured. Gatekeeper profiles, DLP, CDR, SBOM/CVE checks, local badlist lookups, and threat feed imports run locally without external requests.
            </p>
          ) : mdStatus ? (
            <div className="space-y-3">
              {mdStatus.error && (
                <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] px-3 py-2 text-xs text-[var(--verdict-suspicious)]">
                  {mdStatus.error}
                </div>
              )}
              <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x divide-[var(--color-rule)]">
                <QuotaBar label="Reputation" bucket={mdStatus.reputation} />
                <QuotaBar label="Prevention" bucket={mdStatus.prevention} />
                <QuotaBar label="Sandbox" bucket={mdStatus.sandbox} />
                <QuotaBar label="Feed" bucket={mdStatus.feed} />
                <QuotaBar label="Threat intel search" bucket={mdStatus.threat_intel_search} />
              </div>
              <div className="flex items-center justify-between text-xs text-[var(--color-muted)] flex-wrap gap-2 tabular-nums">
                <span>
                  Interval:{' '}
                  <strong className="font-medium text-[var(--color-ink-2)]">
                    {mdStatus.time_interval || 'daily'}
                  </strong>
                  {mdStatus.max_upload_file_size_mb > 0 && (
                    <>
                      {' '}
                      · Max cloud upload:{' '}
                      <strong className="font-medium text-[var(--color-ink-2)]">
                        {mdStatus.max_upload_file_size_mb} MB
                      </strong>
                    </>
                  )}
                </span>
                <span>Checked {formatRelativeTime(mdStatus.checked_at)}</span>
              </div>
            </div>
          ) : null}
        </div>
      </section>

      {isAdmin && <ThreatPlatforms />}

      {/* Lower Two-Column Grid: Feed Importer + IOC Lookup */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* Threat Feed Importer */}
        <section className="g-surface overflow-hidden flex flex-col">
          <div className="g-panel-header">
            <div>
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Threat feed importer
              </h2>
              <p className="text-xs text-[var(--color-muted)] mt-0.5">
                Import MalwareBazaar, ThreatFox, YARA rulesets, or OSV advisories into the local datastore.
              </p>
            </div>
            <span className="text-[11px] text-[var(--color-muted)] shrink-0">Admin only</span>
          </div>

          <div className="p-4 flex-1 flex flex-col gap-4">
            {!isAdmin ? (
              <div className="flex items-start gap-2.5 text-xs text-[var(--color-ink-2)]">
                <Lock className="w-4 h-4 text-[var(--color-muted)] shrink-0 mt-0.5" strokeWidth={1.75} />
                <div>
                  <p className="font-medium text-[var(--color-ink)]">Administrator access required</p>
                  <p className="mt-0.5 text-[var(--color-muted)]">
                    Importing badlist hashes, ThreatFox IOCs, YARA rulesets, and OSV advisory bundles modifies system-wide detection tables.
                  </p>
                </div>
              </div>
            ) : (
              <form onSubmit={(e) => void handleImportFeed(e)} className="space-y-3.5">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="feed-kind"
                      className="block text-[11px] font-medium text-[var(--color-muted)] mb-1"
                    >
                      Feed format
                    </label>
                    <select
                      id="feed-kind"
                      value={feedKind}
                      onChange={(e) => handleFeedKindChange(e.target.value as ThreatFeedKind)}
                      className="g-input"
                    >
                      {(Object.keys(FEED_KIND_META) as ThreatFeedKind[]).map((k) => (
                        <option key={k} value={k}>
                          {FEED_KIND_META[k].label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="feed-source"
                      className="block text-[11px] font-medium text-[var(--color-muted)] mb-1"
                    >
                      Source label
                    </label>
                    <input
                      id="feed-source"
                      type="text"
                      value={feedSource}
                      onChange={(e) => setFeedSource(e.target.value)}
                      placeholder="e.g. abuse.ch-malwarebazaar"
                      className="g-input font-mono text-xs"
                    />
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label
                      htmlFor="feed-content"
                      className="text-[11px] font-medium text-[var(--color-muted)]"
                    >
                      Feed payload
                    </label>
                    <div>
                      <input
                        ref={feedFileInputRef}
                        type="file"
                        accept={FEED_KIND_META[feedKind].accept}
                        className="hidden"
                        onChange={(e) => void handleLoadFeedFile(e.target.files?.[0] ?? null)}
                      />
                      <button
                        type="button"
                        onClick={() => feedFileInputRef.current?.click()}
                        className="g-btn-ghost h-6 px-2 text-[11px]"
                      >
                        <Upload className="w-3 h-3" strokeWidth={1.75} />
                        Load from file
                      </button>
                    </div>
                  </div>
                  <textarea
                    id="feed-content"
                    rows={6}
                    value={feedContent}
                    onChange={(e) => setFeedContent(e.target.value)}
                    placeholder={FEED_KIND_META[feedKind].placeholder}
                    className="g-textarea font-mono text-xs"
                  />
                </div>

                <div className="flex items-center justify-end">
                  <button
                    type="submit"
                    disabled={importingFeed}
                    className="g-btn-primary"
                  >
                    {importingFeed ? (
                      <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
                    ) : (
                      <Upload className="w-4 h-4" strokeWidth={1.75} />
                    )}
                    {importingFeed ? 'Importing...' : 'Import feed'}
                  </button>
                </div>
              </form>
            )}

            {importError && (
              <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2 text-xs text-[var(--verdict-critical)]">
                {importError}
              </div>
            )}

            {syncSummary && (
              <div className="pt-4 border-t border-[var(--color-rule)] space-y-3">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-xs font-semibold text-[var(--color-ink)]">
                    Import summary · <span className="font-mono font-medium">{syncSummary.source}</span>
                  </span>
                  <span className="text-[11px] text-[var(--color-muted)] tabular-nums">
                    {formatRelativeTime(syncSummary.synced_at)}
                  </span>
                </div>
                <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] grid grid-cols-3 divide-x divide-[var(--color-rule)]">
                  <div className="p-2.5">
                    <div className="text-[11px] text-[var(--color-muted)]">Imported</div>
                    <div className="mt-0.5 text-base font-semibold tabular-nums text-[var(--verdict-safe)]">
                      {syncSummary.imported}
                    </div>
                  </div>
                  <div className="p-2.5">
                    <div className="text-[11px] text-[var(--color-muted)]">Skipped</div>
                    <div className="mt-0.5 text-base font-semibold tabular-nums text-[var(--color-ink)]">
                      {syncSummary.skipped}
                    </div>
                  </div>
                  <div className="p-2.5">
                    <div className="text-[11px] text-[var(--color-muted)]">Errors</div>
                    <div
                      className={`mt-0.5 text-base font-semibold tabular-nums ${
                        syncSummary.errors.length > 0
                          ? 'text-[var(--verdict-critical)]'
                          : 'text-[var(--color-ink)]'
                      }`}
                    >
                      {syncSummary.errors.length}
                    </div>
                  </div>
                </div>
                {syncSummary.errors.length > 0 && (
                  <ul className="text-[11px] text-[var(--verdict-critical)] space-y-1 max-h-28 overflow-y-auto list-disc pl-4 font-mono">
                    {syncSummary.errors.map((errLine, idx) => (
                      <li key={`${errLine}-${idx}`}>{errLine}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </section>

        {/* IOC Reputation Lookup */}
        <section className="g-surface overflow-hidden flex flex-col">
          <div className="g-panel-header">
            <div>
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                IOC reputation lookup
              </h2>
              <p className="text-xs text-[var(--color-muted)] mt-0.5">
                Queries local badlist and cache first, then outside services if they are set up.
              </p>
            </div>
          </div>

          <div className="p-4 flex-1 flex flex-col gap-4">
            <form onSubmit={(e) => void handleCheckIoc(e)} className="space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <div id="ioc-type" className="text-[11px] font-medium text-[var(--color-ink-2)] mb-1">
                    Indicator type
                  </div>
                  <div
                    role="group"
                    aria-labelledby="ioc-type"
                    className="grid grid-cols-4 gap-0.5 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-0.5"
                  >
                    {(['ip', 'domain', 'url', 'hash'] as IocType[]).map((t) => (
                      <button
                        key={t}
                        type="button"
                        aria-pressed={iocType === t}
                        onClick={() => setIocType(t)}
                        className={`py-1.5 rounded-[var(--radius-xs)] text-[11px] font-medium uppercase transition-colors cursor-pointer ${
                          iocType === t
                            ? 'bg-[var(--color-paper-2)] text-[var(--color-ink)]'
                            : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                        }`}
                      >
                        {t}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="ioc-tlp"
                    className="block text-[11px] font-medium text-[var(--color-muted)] mb-1"
                  >
                    Classification
                  </label>
                  <div className="relative flex items-center">
                    <span
                      className="w-2.5 h-2.5 rounded-full absolute left-2.5 pointer-events-none"
                      style={{ backgroundColor: getTlpStyle(iocTlp).tokenVar }}
                      aria-hidden="true"
                    />
                    <select
                      id="ioc-tlp"
                      value={iocTlp}
                      onChange={(e) => setIocTlp(e.target.value)}
                      className="g-input pl-7 font-mono text-xs"
                    >
                      {markings.options.map((marking) => (
                        <option key={marking} value={marking}>
                          {marking}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </div>

              {markings.staysInside(iocTlp) && (
                <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2 text-xs text-[var(--verdict-critical)] flex items-center gap-2">
                  <Lock className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} />
                  <span>
                    Nothing marked {iocTlp} is sent to outside services. Only the local badlist is
                    checked.
                  </span>
                </div>
              )}

              <div>
                <label
                  htmlFor="ioc-value"
                  className="block text-[11px] font-medium text-[var(--color-muted)] mb-1"
                >
                  Indicator value
                </label>
                <div className="flex items-center gap-2">
                  <input
                    id="ioc-value"
                    type="text"
                    value={iocValue}
                    onChange={(e) => setIocValue(e.target.value)}
                    placeholder={iocPlaceholder[iocType]}
                    className="g-input font-mono text-xs flex-1"
                  />
                  <button
                    type="submit"
                    disabled={lookingUpIoc}
                    className="g-btn-primary shrink-0"
                  >
                    {lookingUpIoc ? (
                      <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
                    ) : (
                      <Search className="w-4 h-4" strokeWidth={1.75} />
                    )}
                    Check reputation
                  </button>
                </div>
              </div>
            </form>

            {iocError && (
              <div className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2 text-xs text-[var(--verdict-critical)]">
                {iocError}
              </div>
            )}

            {iocResult && (
              <div className="pt-4 border-t border-[var(--color-rule)] space-y-3">
                <div className="flex items-start justify-between gap-3 flex-wrap">
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex items-center gap-2 flex-wrap text-xs">
                      <StatusIndicator
                        label={formatSnakeLabel(iocResult.verdict)}
                        tone={getActionTone(iocResult.verdict)}
                      />
                      <span className="text-[var(--color-rule-strong)]">·</span>
                      <span className="text-[var(--color-ink-2)]">
                        Provider: <span className="font-mono">{iocResult.provider}</span>
                      </span>
                    </div>
                    <p className="font-mono text-xs font-medium text-[var(--color-ink)] break-all">
                      [{iocResult.ioc_type.toUpperCase()}] {iocResult.value}
                    </p>
                  </div>

                  <div className="text-right shrink-0">
                    <p className="text-[11px] text-[var(--color-muted)]">Detections</p>
                    <p className="text-base font-semibold tabular-nums text-[var(--color-ink)]">
                      {iocResult.detected_by} / {iocResult.total_sources}
                    </p>
                  </div>
                </div>

                {summaryReason && (
                  <p className="text-xs text-[var(--color-ink-2)] border-t border-[var(--color-rule)] pt-2.5">
                    {summaryReason}
                  </p>
                )}

                <div className="pt-2.5 border-t border-[var(--color-rule)]">
                  <p className="text-[11px] font-medium text-[var(--color-muted)] mb-1">
                    Categories
                  </p>
                  {iocResult.categories.length > 0 ? (
                    <p className="text-xs text-[var(--color-ink)]">
                      {iocResult.categories.join(' · ')}
                    </p>
                  ) : (
                    <span className="text-xs text-[var(--color-muted)]">
                      No threat categories reported.
                    </span>
                  )}
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

// ============================================================================
// Main Unified Workbench Page
// ============================================================================

export function GatekeeperPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);

  const [activeTab, setActiveTab] = useState<WorkbenchTab>('profiles');

  const [profiles, setProfiles] = useState<GatekeeperProfile[]>([]);
  const [loadingProfiles, setLoadingProfiles] = useState(false);

  const [dlpPolicies, setDlpPolicies] = useState<DlpPolicy[]>([]);
  const [dlpError, setDlpError] = useState<string | null>(null);
  const [loadingDlpPolicies, setLoadingDlpPolicies] = useState(false);

  const loadProfiles = useCallback(async () => {
    setLoadingProfiles(true);
    try {
      const raw = await apiRequest<{ items: GatekeeperProfile[]; total: number } | GatekeeperProfile[]>(
        '/api/v4/gatekeeper/profile'
      );
      setProfiles(normalizeList<GatekeeperProfile>(raw));
    } catch {
      // Keep existing profiles if endpoint is transiently unreachable
    } finally {
      setLoadingProfiles(false);
    }
  }, []);

  const loadDlpPolicies = useCallback(async () => {
    setLoadingDlpPolicies(true);
    try {
      const raw = await apiRequest<{ items: DlpPolicy[] } | DlpPolicy[]>('/api/v4/dlp/policy');
      setDlpPolicies(normalizeList<DlpPolicy>(raw));
      setDlpError(null);
    } catch (err) {
      setDlpError(err instanceof Error ? err.message : 'no answer');
    } finally {
      setLoadingDlpPolicies(false);
    }
  }, []);

  const [cdrPolicyNames, setCdrPolicyNames] = useState<string[]>([]);
  useEffect(() => {
    apiRequest<{ items: Array<{ name: string }> } | Array<{ name: string }>>('/api/v4/cdr/policy')
      .then((raw) => setCdrPolicyNames(normalizeList<{ name: string }>(raw).map((p) => p.name)))
      // The name that a profile has now can still be kept.
      .catch(() => setCdrPolicyNames([]));
  }, []);

  useEffect(() => {
    void loadProfiles();
    void loadDlpPolicies();
  }, [loadProfiles, loadDlpPolicies]);

  const tabs: Array<{
    id: WorkbenchTab;
    label: string;
    count?: number;
  }> = [
    {
      id: 'profiles',
      label: 'Profiles',
      count: profiles.length > 0 ? profiles.length : undefined,
    },
    {
      id: 'dlp',
      label: 'DLP',
      count: dlpPolicies.length > 0 ? dlpPolicies.length : undefined,
    },
    {
      id: 'sbom',
      label: 'SBOM & CVEs',
    },
    {
      id: 'feeds',
      label: 'Threat feeds',
    },
  ];

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
          Gatekeeper
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-0.5">
          Channel profiles, DLP rules, SBOM inspection, and threat feeds.
        </p>
      </div>

      {/* 4-Tab Switcher */}
      <div
        role="tablist"
        aria-label="Gatekeeper sections"
        className="g-tabs"
      >
        {tabs.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isActive}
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

      {/* Active Tab Panel */}
      <div>
        {activeTab === 'profiles' && (
          <GatekeeperProfilesTab
            isAdmin={isAdmin}
            profiles={profiles}
            dlpPolicyNames={dlpPolicies.map((p) => p.name)}
            cdrPolicyNames={cdrPolicyNames}
            loadingProfiles={loadingProfiles}
            onRefreshProfiles={loadProfiles}
          />
        )}
        {activeTab === 'dlp' && (
          <ProactiveDlpTab
            isAdmin={isAdmin}
            profiles={profiles}
            loadError={dlpError}
            policies={dlpPolicies}
            loadingPolicies={loadingDlpPolicies}
            onRefreshPolicies={loadDlpPolicies}
          />
        )}
        {activeTab === 'sbom' && <SbomVulnTab />}
        {activeTab === 'feeds' && <ThreatFeedsIntelTab isAdmin={isAdmin} />}
      </div>
    </div>
  );
}
