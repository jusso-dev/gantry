import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Edit3,
  Eye,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Save,
  Send,
  ShieldCheck,
  ShieldOff,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { classificationChoices } from '../lib/classification';
import { bytesToSize, formatRelativeTime, formatTimestamp, truncateHash } from '../lib/format';
import { CheckField, Field } from '../components/Field';
import { ReviewContent } from '../components/ReviewContent';
import type { SeenContent } from '../components/ReviewContent';
import { SecretInput } from '../components/SecretInput';
import { TransferPolicyDialog } from '../components/TransferPolicyDialog';
import { useConfirm } from '../hooks/useConfirm';
import {
  asBoolean,
  asNullableString,
  asNumber,
  asRecord,
  asString,
  asStringArray,
} from '../lib/records';
import { readTransferPolicy } from '../lib/transferPolicy';
import type { TransferPolicy } from '../lib/transferPolicy';

// ============================================================================
// Local Types (Self-contained, strict TypeScript, zero `any`)
// ============================================================================

type TransfersWorkbenchTab = 'quarantine' | 'directional' | 'shares' | 'identity';

type QuarantineStatus =
  | 'pending_review'
  | 'approved_released'
  | 'rejected'
  | 'remediated'
  | 'expired';
type QuarantineFilter = 'all' | QuarantineStatus;
type TransferDirection =
  | 'low_to_high'
  | 'high_to_low'
  | 'lateral'
  | 'one_way_low_to_high'
  | 'bi_directional'
  | 'external_ingress'
  | 'external_egress';
type QuarantineReviewAction = 'approve' | 'remediate' | 'reject';

interface ApprovalDecisionRecord {
  reviewer: string;
  action: string;
  justification: string;
  urgent_override: boolean;
  decided_at: string | null;
  /** When the reviewer looked at the content of the file. */
  looked_at: string | null;
}

interface TransferQuarantineItem {
  id: string;
  filename: string;
  /** Its name when it leaves. Cleaning can make another kind of file of it. */
  released_name: string;
  /** Whether the file that leaves is a cleaned copy. */
  is_cleaned: boolean;
  sha256: string;
  size_bytes: number;
  status: QuarantineStatus;
  direction: TransferDirection;
  source_domain: string;
  target_domain: string;
  classification: string;
  target_classification: string;
  policy_name: string;
  profile_name: string;
  submitter: string;
  sponsor: string | null;
  reasons: string[];
  reason_details: string[];
  urgent: boolean;
  retention_purpose: string;
  expires_at: string | null;
  created_at: string | null;
  approvals: ApprovalDecisionRecord[];
  required_approvals: number;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_justification: string | null;
  urgent_override: boolean;
}

interface TransferStageOutcome {
  stage: string;
  status: string;
  detail: string;
}

interface TransferSubmitOutcome {
  outcome: 'released' | 'quarantined' | 'blocked' | string;
  transfer_id: string;
  quarantine_id: string | null;
  filename: string;
  released_name: string;
  sha256: string;
  direction: TransferDirection;
  source_domain: string;
  target_domain: string;
  classification: string;
  target_classification: string;
  policy_name: string;
  profile_name: string;
  idempotent_replay: boolean;
  reasons: string[];
  stages: TransferStageOutcome[];
  sanitized: boolean;
  redacted: boolean;
  threat_score: number;
  dlp_matches: number;
  cve_count: number;
  output_base64: string | null;
}

type ShareMode = 'write_only' | 'read_only' | 'read_write';

interface ShareUploadedFile {
  filename: string;
  sha256: string;
  size_bytes: number;
  uploaded_at: string | null;
  gatekeeper_action: string;
  quarantine_id: string | null;
}

interface ExternalShare {
  id: string;
  entity_name: string;
  folder_label: string;
  mode: ShareMode;
  profile_name: string;
  file_sha256: string | null;
  use_count: number;
  max_uses: number | null;
  has_passphrase: boolean;
  revoked: boolean;
  expires_at: string | null;
  created_at: string | null;
  created_by: string;
  retention_days: number;
  retention_purpose: string;
  uploaded_files: ShareUploadedFile[];
}

interface CreatedShareBanner {
  id: string;
  entity_name: string;
  folder_label: string;
  mode: ShareMode;
  token: string;
  public_url: string;
  expires_at: string | null;
}

interface GatekeeperProfileOption {
  name: string;
  description?: string;
}

interface MfaStatus {
  enabled: boolean;
  enrolled: boolean;
  verified: boolean;
  remaining_recovery_codes: number;
  enrolled_at: string | null;
  last_verified_at: string | null;
  signed_in_with_mfa: boolean;
  single_sign_on: boolean;
}

interface MfaEnrollResponse {
  secret: string;
  otpauth_uri: string;
  recovery_codes: string[];
}

const CONNECTOR_KINDS = {
  watched_folder: 'Local folder',
  scheduled_pull: 'Local folder',
  sftp: 'SFTP',
  smb: 'SMB',
  s3: 'S3',
  azure_blob: 'Azure Blob',
  sharepoint: 'SharePoint',
} as const;

type ConnectorKind = keyof typeof CONNECTOR_KINDS;

interface WatchedFolderConnector {
  id: string;
  name: string;
  kind: ConnectorKind;
  enabled: boolean;
  watch_subdir: string;
  output_subdir: string;
  quarantine_subdir: string;
  profile_name: string;
  directional_policy_name: string;
  poll_interval_secs: number;
  classification: string;
  target_classification: string;
  delete_source_after_ingest: boolean;
  last_run: string | null;
  files_processed: number;
  files_quarantined: number;
  last_error: string | null;
  /** Remote server settings. Not editable here, but kept so that saving does not erase them. */
  mft_config: unknown;
  /** Kept as they are: this page does not show them. */
  retention_days: number | null;
  retention_purpose: string | null;
}

interface ConnectorRunResult {
  connector_id: string;
  processed: number;
  released: number;
  quarantined: number;
  results: Array<{ filename: string; status: string; reason?: string }>;
  message: string;
}

interface OidcProviderConfig {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  /** Not returned by the server. Left empty, the saved name is kept. */
  client_secret_env: string;
  redirect_uri: string;
  scopes: string[];
  group_claim: string;
  allow_jit_provisioning: boolean;
  enforces_mfa: boolean;
  allowed_tenant_ids: string[];
  authorization_endpoint: string | null;
  token_endpoint: string | null;
  jwks_uri: string | null;
  userinfo_endpoint: string | null;
  role_mappings: Record<string, string[]>;
  clearance_mappings: Record<string, string>;
}

interface KeyValueMappingRow {
  group: string;
  value: string;
}

// ============================================================================
// Constants & Fallback Presets
// ============================================================================

const FALLBACK_GATEKEEPER_PROFILES: GatekeeperProfileOption[] = [
  { name: 'default', description: 'Balanced 5-stage Gatekeeper pipeline' },
  { name: 'zero-trust', description: 'Strict CDR + DLP + quarantine' },
  { name: 'email-gateway', description: 'Email & attachment screening' },
  { name: 'kiosk', description: 'Media / external intake sanitization' },
];

const SYNTHETIC_TRANSFER_SAMPLES: Array<{ label: string; filename: string; content: string }> = [
  {
    label: 'Clean Briefing',
    filename: 'briefing-summary.txt',
    content:
      'Quarterly cross-domain readiness report.\nAll CDR and signature checks nominal.\n',
  },
  {
    label: 'DLP Sensitive Draft',
    filename: 'entity-export.csv',
    content:
      'entity,contact,reference\nACME Corp,compliance@acme.internal,AKIAIOSFODNN7EXAMPLE\nTaxRef,ops@acme.internal,123-45-6789\n',
  },
  {
    label: 'Spoofed PDF Payload',
    filename: 'clearance-form.pdf',
    content: '<html><body><script>alert("spoofed")</script>Embedded active content</body></html>',
  },
];

function makeEmptyConnectorDraft(defaultCls: string): WatchedFolderConnector {
  return {
    id: '',
    name: '',
    kind: 'watched_folder',
    enabled: true,
    watch_subdir: 'inbox',
    output_subdir: 'released',
    quarantine_subdir: 'quarantine',
    profile_name: 'default',
    directional_policy_name: 'one-way-low-to-high',
    poll_interval_secs: 30,
    classification: defaultCls,
    target_classification: defaultCls,
    delete_source_after_ingest: true,
    last_run: null,
    files_processed: 0,
    files_quarantined: 0,
    last_error: null,
    mft_config: null,
    retention_days: null,
    retention_purpose: null,
  };
}

/** Entra ID rejects a sign-in that asks for `groups`, which other providers may need. */
const DEFAULT_OIDC_SCOPES = ['openid', 'profile', 'email'];

function makeEmptyOidcDraft(): OidcProviderConfig {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: '',
    name: '',
    kind: 'oidc',
    enabled: true,
    issuer_url: '',
    client_id: '',
    client_secret_env: '',
    redirect_uri: `${origin}/api/v4/auth/oidc/callback`,
    scopes: DEFAULT_OIDC_SCOPES,
    group_claim: 'groups',
    allow_jit_provisioning: false,
    enforces_mfa: false,
    allowed_tenant_ids: [],
    authorization_endpoint: null,
    token_endpoint: null,
    jwks_uri: null,
    userinfo_endpoint: null,
    role_mappings: {},
    clearance_mappings: {},
  };
}

// ============================================================================
// Pure Helpers & Resilient Response Normalizers
// ============================================================================

function extractRawList(raw: unknown): unknown[] {
  if (Array.isArray(raw)) return raw;
  const obj = asRecord(raw);
  if (Array.isArray(obj.items)) return obj.items;
  if (Array.isArray(obj.providers)) return obj.providers;
  if (Array.isArray(obj.connectors)) return obj.connectors;
  if (Array.isArray(obj.policies)) return obj.policies;
  if (Array.isArray(obj.shares)) return obj.shares;
  if (Array.isArray(obj.profiles)) return obj.profiles;
  return [];
}

function normalizeDirection(raw: unknown): TransferDirection {
  const s = asString(raw, 'low_to_high').toLowerCase();
  if (s === 'high_to_low' || s === 'high-to-low') return 'high_to_low';
  if (s === 'lateral') return 'lateral';
  if (s === 'one_way_low_to_high') return 'one_way_low_to_high';
  if (s === 'bi_directional') return 'bi_directional';
  if (s === 'external_ingress') return 'external_ingress';
  if (s === 'external_egress') return 'external_egress';
  return 'low_to_high';
}

function normalizeQuarantineStatus(raw: unknown): QuarantineStatus {
  const s = asString(raw, 'pending_review').toLowerCase();
  if (s === 'approved_released' || s === 'released' || s === 'approved') return 'approved_released';
  if (s === 'rejected') return 'rejected';
  if (s === 'remediated') return 'remediated';
  if (s === 'expired') return 'expired';
  return 'pending_review';
}

function normalizeQuarantineItem(raw: unknown): TransferQuarantineItem {
  const o = asRecord(raw);
  const rawApprovals = Array.isArray(o.approvals) ? o.approvals : [];
  const approvals: ApprovalDecisionRecord[] = rawApprovals.map((a) => {
    const ao = asRecord(a);
    return {
      reviewer: asString(ao.reviewer, 'unknown'),
      action: asString(ao.action, ''),
      justification: asString(ao.justification, ''),
      urgent_override: asBoolean(ao.urgent_override, false),
      decided_at: asNullableString(ao.decided_at),
      looked_at: asNullableString(ao.looked_at),
    };
  });
  const latestApproval = approvals.length > 0 ? approvals[approvals.length - 1] : null;
  return {
    id: asString(o.id, asString(o.quarantine_id, 'unknown')),
    filename: asString(o.filename, asString(o.name, 'unnamed.bin')),
    released_name: asString(o.clean_filename, asString(o.filename, 'unnamed.bin')),
    is_cleaned:
      Boolean(asNullableString(o.clean_sha256)) &&
      asRecord(o.gatekeeper_summary).clean_sha256_is_raw_plaintext !== true,
    sha256: asString(o.sha256, asString(o.file_sha256, '')),
    size_bytes: asNumber(o.size, asNumber(o.size_bytes, 0)),
    status: normalizeQuarantineStatus(o.status),
    direction: normalizeDirection(o.direction),
    source_domain: asString(o.source_domain, 'source'),
    target_domain: asString(o.target_domain, 'target'),
    classification: asString(o.classification, 'TLP:CLEAR'),
    target_classification: asString(o.target_classification, asString(o.classification, 'TLP:CLEAR')),
    policy_name: asString(o.policy_name, 'default'),
    profile_name: asString(o.profile_name, asString(o.gatekeeper_profile, 'default')),
    submitter: asString(o.submitter, 'unknown'),
    sponsor: asNullableString(o.sponsor),
    reasons: asStringArray(o.reasons),
    reason_details: asStringArray(o.reason_details),
    urgent: asBoolean(o.urgent, false),
    retention_purpose: asString(o.retention_purpose, ''),
    expires_at: asNullableString(o.expires_at),
    created_at: asNullableString(o.created_at),
    approvals,
    required_approvals: Math.max(1, asNumber(o.required_approvals, 1)),
    reviewed_by: latestApproval?.reviewer ?? asNullableString(o.reviewed_by),
    reviewed_at: latestApproval?.decided_at ?? asNullableString(o.reviewed_at),
    review_justification: latestApproval?.justification ?? asNullableString(o.review_justification),
    urgent_override: latestApproval?.urgent_override ?? asBoolean(o.urgent_override, false),
  };
}

function normalizeTransferSubmitOutcome(
  raw: unknown,
  fallback: {
    filename: string;
    source_domain: string;
    target_domain: string;
    classification: string;
    target_classification: string;
    policy_name: string;
    profile_name: string;
  }
): TransferSubmitOutcome {
  const o = asRecord(raw);
  const tx = asRecord(o.transfer);
  const dir = asRecord(o.directional);
  const gk = asRecord(o.gatekeeper ?? o.gatekeeper_decision);

  const rawStages = Array.isArray(gk.stages)
    ? gk.stages
    : Array.isArray(o.stages)
      ? o.stages
      : [];
  const stages: TransferStageOutcome[] = rawStages.map((s) => {
    const so = asRecord(s);
    return {
      stage: asString(so.stage, 'stage'),
      status: asString(so.status, 'pass'),
      detail: asString(so.detail, ''),
    };
  });

  const reasons = [
    ...asStringArray(tx.reason_details),
    ...asStringArray(tx.reasons),
    ...asStringArray(dir.reasons),
    ...asStringArray(gk.blocked_reasons),
  ];
  const uniqueReasons = Array.from(new Set(reasons));

  const released = o.released === true;
  const txStatus = asString(tx.status, '').toLowerCase();
  const transferId = asString(tx.id, asString(o.transfer_id, ''));
  const outcome = released ? 'released' : txStatus === 'pending_review' ? 'quarantined' : 'blocked';
  const quarantineId = released ? null : transferId || asNullableString(o.quarantine_id);

  return {
    outcome,
    transfer_id: transferId,
    quarantine_id: quarantineId,
    filename: asString(tx.filename, fallback.filename),
    released_name: asString(tx.clean_filename, asString(tx.filename, fallback.filename)),
    sha256: asString(tx.sha256, ''),
    direction: normalizeDirection(tx.direction ?? dir.direction),
    source_domain: asString(tx.source_domain, fallback.source_domain),
    target_domain: asString(tx.target_domain, fallback.target_domain),
    classification: asString(tx.classification, fallback.classification),
    target_classification: asString(tx.target_classification, fallback.target_classification),
    policy_name: asString(tx.policy_name, fallback.policy_name),
    profile_name: asString(tx.profile_name, asString(gk.profile_name, fallback.profile_name)),
    idempotent_replay: asBoolean(o.idempotent_replay, false),
    reasons: uniqueReasons,
    stages,
    sanitized: asBoolean(gk.sanitized, false),
    redacted: asBoolean(gk.redacted, false),
    threat_score: asNumber(gk.threat_score, 0),
    dlp_matches: asNumber(gk.dlp_matches, 0),
    cve_count: asNumber(gk.cve_count, 0),
    output_base64: asNullableString(o.clean_base64 ?? o.output_base64),
  };
}

function normalizeExternalShare(raw: unknown): ExternalShare {
  const o = asRecord(raw);
  const rawMode = asString(o.mode, 'write_only').toLowerCase();
  const mode: ShareMode =
    rawMode === 'read_only' || rawMode === 'read_write' ? rawMode : 'write_only';

  const rawFiles = Array.isArray(o.uploaded_files) ? o.uploaded_files : [];

  const uploaded_files: ShareUploadedFile[] = rawFiles.map((f) => {
    const fo = asRecord(f);
    return {
      filename: asString(fo.filename, 'upload.bin'),
      sha256: asString(fo.sha256, ''),
      size_bytes: asNumber(fo.size, asNumber(fo.size_bytes, 0)),
      uploaded_at: asNullableString(fo.uploaded_at),
      gatekeeper_action: asString(fo.gatekeeper_action, asString(fo.status, 'unknown')),
      quarantine_id: asNullableString(fo.quarantine_id),
    };
  });

  const maxUses =
    o.max_uses === null || o.max_uses === undefined ? null : asNumber(o.max_uses, 0) || null;

  return {
    id: asString(o.id, 'unknown'),
    entity_name: asString(o.entity_name, 'External Entity'),
    folder_label: asString(o.folder_label, 'Dropbox'),
    mode,
    profile_name: asString(o.profile_name, asString(o.gatekeeper_profile, 'default')),
    file_sha256: asNullableString(o.file_sha256),
    use_count: asNumber(o.use_count, 0),
    max_uses: maxUses,
    has_passphrase: asBoolean(o.has_passphrase, false),
    revoked: asBoolean(o.revoked, false),
    expires_at: asNullableString(o.expires_at),
    created_at: asNullableString(o.created_at),
    created_by: asString(o.created_by, 'operator'),
    retention_days: asNumber(o.retention_days, 30),
    retention_purpose: asString(o.retention_purpose, ''),
    uploaded_files,
  };
}

function normalizeMfaStatus(raw: unknown): MfaStatus {
  const o = asRecord(raw);
  const enabled = asBoolean(o.enabled, false);
  // `pending` is true when a secret was issued by /mfa/enroll but not yet verified.
  const pending = !enabled && asBoolean(o.pending, false);
  return {
    enabled,
    enrolled: enabled || pending,
    verified: enabled,
    remaining_recovery_codes: asNumber(
      o.recovery_codes_remaining,
      asNumber(o.remaining_recovery_codes, 0)
    ),
    enrolled_at: asNullableString(o.enrolled_at),
    last_verified_at: asNullableString(o.last_verified_at),
    signed_in_with_mfa: asBoolean(o.signed_in_with_mfa, false),
    single_sign_on: asBoolean(o.single_sign_on, false),
  };
}

function normalizeConnector(raw: unknown, defaultCls = 'TLP:CLEAR'): WatchedFolderConnector {
  const o = asRecord(raw);
  const rawKind = asString(o.kind, 'watched_folder');
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, 'Unnamed Connector')),
    kind: rawKind in CONNECTOR_KINDS ? (rawKind as ConnectorKind) : 'watched_folder',
    enabled: asBoolean(o.enabled, true),
    watch_subdir: asString(o.watch_subdir, 'inbox'),
    output_subdir: asString(o.output_subdir, 'released'),
    quarantine_subdir: asString(o.quarantine_subdir, 'quarantine'),
    profile_name: asString(o.profile_name, 'default'),
    directional_policy_name: asString(o.directional_policy_name, 'one-way-low-to-high'),
    poll_interval_secs: asNumber(o.poll_interval_secs, 30),
    classification: asString(o.classification, defaultCls),
    target_classification: asString(o.target_classification, defaultCls),
    delete_source_after_ingest: asBoolean(o.delete_source_after_ingest, true),
    last_run: asNullableString(o.last_run),
    files_processed: asNumber(o.files_processed, 0),
    files_quarantined: asNumber(o.files_quarantined, 0),
    last_error: asNullableString(o.last_error),
    mft_config: o.mft_config ?? null,
    retention_days: typeof o.retention_days === 'number' ? o.retention_days : null,
    retention_purpose: asNullableString(o.retention_purpose),
  };
}

function normalizeRoleMappings(raw: unknown): Record<string, string[]> {
  const obj = asRecord(raw);
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v)) {
      out[k] = v.map(String).filter(Boolean);
    } else if (typeof v === 'string' && v.trim()) {
      out[k] = v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }
  }
  return out;
}

function normalizeClearanceMappings(raw: unknown): Record<string, string> {
  const obj = asRecord(raw);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && v.trim()) {
      out[k] = v.trim();
    }
  }
  return out;
}

/** Combine lists of transfers, newest first, with each only once. */
function mergeQuarantineItems(
  lists: unknown[],
  shown: TransferQuarantineItem[] = []
): TransferQuarantineItem[] {
  const byId = new Map(shown.map((item) => [item.id, item]));
  for (const raw of lists) {
    for (const item of extractRawList(raw).map(normalizeQuarantineItem)) byId.set(item.id, item);
  }
  // What is waiting comes first. Otherwise a page of older transfers would land in the middle.
  const isDone = (item: TransferQuarantineItem) => Number(item.status !== 'pending_review');
  return [...byId.values()].sort(
    (a, b) =>
      isDone(a) - isDone(b) || (b.created_at ?? '').localeCompare(a.created_at ?? '')
  );
}

function normalizeOidcProvider(raw: unknown): OidcProviderConfig {
  const o = asRecord(raw);
  const scopes = asStringArray(o.scopes);
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, 'OIDC Provider')),
    kind: asString(o.kind, 'oidc').toLowerCase(),
    enabled: asBoolean(o.enabled, true),
    issuer_url: asString(o.issuer_url, ''),
    client_id: asString(o.client_id, ''),
    client_secret_env: asString(o.client_secret_env, ''),
    redirect_uri: asString(o.redirect_uri, `${origin}/api/v4/auth/oidc/callback`),
    scopes: scopes.length > 0 ? scopes : DEFAULT_OIDC_SCOPES,
    group_claim: asString(o.group_claim, 'groups'),
    allow_jit_provisioning: asBoolean(o.allow_jit_provisioning, false),
    enforces_mfa: asBoolean(o.enforces_mfa, false),
    allowed_tenant_ids: asStringArray(o.allowed_tenant_ids),
    authorization_endpoint: asNullableString(o.authorization_endpoint),
    token_endpoint: asNullableString(o.token_endpoint),
    jwks_uri: asNullableString(o.jwks_uri),
    userinfo_endpoint: asNullableString(o.userinfo_endpoint),
    role_mappings: normalizeRoleMappings(o.role_mappings),
    clearance_mappings: normalizeClearanceMappings(o.clearance_mappings),
  };
}

function roleMappingsToRows(map: Record<string, string[]>): KeyValueMappingRow[] {
  return Object.entries(map).map(([group, roles]) => ({
    group,
    value: roles.join(', '),
  }));
}

function rowsToRoleMappings(rows: KeyValueMappingRow[]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const row of rows) {
    const g = row.group.trim();
    if (!g) continue;
    const roles = row.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (roles.length > 0) {
      out[g] = roles;
    }
  }
  return out;
}

function clearanceMappingsToRows(map: Record<string, string>): KeyValueMappingRow[] {
  return Object.entries(map).map(([group, value]) => ({ group, value }));
}

function rowsToClearanceMappings(rows: KeyValueMappingRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const g = row.group.trim();
    const v = row.value.trim();
    if (g && v) out[g] = v;
  }
  return out;
}

function downloadBase64File(base64: string, filename: string): void {
  try {
    const binary = window.atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'released-output.bin';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // Ignore malformed base64 payload gracefully
  }
}

function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `tx-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function getDirectionMeta(direction: TransferDirection): {
  label: string;
  textClass: string;
} {
  switch (direction) {
    case 'high_to_low':
      return {
        label: 'High → Low',
        textClass: 'text-[var(--verdict-malicious)]',
      };
    case 'lateral':
      return {
        label: 'Lateral',
        textClass: 'text-[var(--verdict-info)]',
      };
    case 'bi_directional':
      return {
        label: 'Bi-directional',
        textClass: 'text-[var(--verdict-suspicious)]',
      };
    case 'external_ingress':
      return {
        label: 'Ext → Internal',
        textClass: 'text-[var(--verdict-suspicious)]',
      };
    case 'external_egress':
      return {
        label: 'Internal → Ext',
        textClass: 'text-[var(--verdict-malicious)]',
      };
    case 'one_way_low_to_high':
    case 'low_to_high':
    default:
      return {
        label: 'Low → High',
        textClass: 'text-[var(--color-teal)]',
      };
  }
}

function getQuarantineStatusMeta(status: QuarantineStatus): {
  label: string;
  dotClass: string;
  textClass: string;
} {
  switch (status) {
    case 'pending_review':
      return {
        label: 'Pending review',
        dotClass: 'bg-[var(--verdict-suspicious)]',
        textClass: 'text-[var(--verdict-suspicious)]',
      };
    case 'approved_released':
      return {
        label: 'Approved & released',
        dotClass: 'bg-[var(--verdict-safe)]',
        textClass: 'text-[var(--verdict-safe)]',
      };
    case 'remediated':
      return {
        label: 'Remediated',
        dotClass: 'bg-[var(--verdict-info)]',
        textClass: 'text-[var(--verdict-info)]',
      };
    case 'expired':
      return {
        label: 'Expired',
        dotClass: 'bg-[var(--color-muted)]',
        textClass: 'text-[var(--color-muted)]',
      };
    case 'rejected':
      return {
        label: 'Rejected',
        dotClass: 'bg-[var(--verdict-critical)]',
        textClass: 'text-[var(--verdict-critical)]',
      };
  }
}

function getShareModeLabel(mode: ShareMode): string {
  switch (mode) {
    case 'write_only':
      return 'Upload dropbox';
    case 'read_only':
      return 'Download share';
    case 'read_write':
      return 'Read / write';
  }
}

function StatusDot({
  label,
  dotClass,
  textClass,
}: {
  label: string;
  dotClass: string;
  textClass: string;
}) {
  return (
    <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium shrink-0 ${textClass}`}>
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotClass}`} aria-hidden="true" />
      {label}
    </span>
  );
}

function isTimestampExpired(iso: string | null): boolean {
  if (!iso) return false;
  const ts = Date.parse(iso);
  return !Number.isNaN(ts) && ts < Date.now();
}

// ============================================================================
// Reusable Mapping Editor (Group -> Roles / Group -> Clearance)
// ============================================================================

function MappingRowsEditor({
  title,
  valuePlaceholder,
  rows,
  onChange,
}: {
  title: string;
  valuePlaceholder: string;
  rows: KeyValueMappingRow[];
  onChange: (next: KeyValueMappingRow[]) => void;
}) {
  const updateRow = (index: number, field: 'group' | 'value', val: string) => {
    const next = rows.map((r, i) => (i === index ? { ...r, [field]: val } : r));
    onChange(next);
  };

  const removeRow = (index: number) => {
    onChange(rows.filter((_, i) => i !== index));
  };

  const addRow = () => {
    onChange([...rows, { group: '', value: '' }]);
  };

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-[var(--color-ink-2)]">{title}</span>
        <button type="button" onClick={addRow} className="g-btn-ghost h-6 px-2 text-[11px]">
          <Plus className="w-3 h-3" strokeWidth={1.75} />
          Add mapping
        </button>
      </div>
      {rows.length === 0 ? (
        <div className="text-[11px] text-[var(--color-muted)] py-1">
          No group mappings configured.
        </div>
      ) : (
        <div className="space-y-1.5">
          {rows.map((row, idx) => (
            <div key={idx} className="grid grid-cols-[1fr_1fr_auto] gap-1.5 items-center">
              <input
                type="text"
                value={row.group}
                onChange={(e) => updateRow(idx, 'group', e.target.value)}
                placeholder="Directory / IdP group"
                className="g-input h-8 text-xs font-mono"
              />
              <input
                type="text"
                value={row.value}
                onChange={(e) => updateRow(idx, 'value', e.target.value)}
                placeholder={valuePlaceholder}
                className="g-input h-8 text-xs font-mono"
              />
              <button
                type="button"
                onClick={() => removeRow(idx)}
                className="g-btn-ghost h-8 w-8 p-0 text-[var(--verdict-critical)]"
                aria-label="Remove mapping row"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// Tab 1: Quarantine & Human Approval Queue (Separation of Duties)
// ============================================================================

function QuarantineQueueTab({
  items,
  policies,
  loading,
  selectedId,
  onSelectId,
  onRefresh,
  onLoadOlder,
}: {
  items: TransferQuarantineItem[];
  policies: TransferPolicy[];
  loading: boolean;
  selectedId: string | null;
  onSelectId: (id: string | null) => void;
  /** `reviewed` is a transfer whose new state must be shown even if it is an old one. */
  onRefresh: (reviewed?: unknown) => Promise<void>;
  /** Missing when there is nothing older. Resolves to how many were added. */
  onLoadOlder?: () => Promise<number>;
}) {
  const { user } = useAuth();
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();

  const [statusFilter, setStatusFilter] = useState<QuarantineFilter>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [justification, setJustification] = useState('');
  const [urgentOverride, setUrgentOverride] = useState(false);
  const [submittingAction, setSubmittingAction] = useState<QuarantineReviewAction | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);
  const [olderNote, setOlderNote] = useState('');
  const [isLooking, setIsLooking] = useState(false);
  /** The transfers whose file was shown to the end since the page was opened, and what was in it. */
  const [seen, setSeen] = useState<ReadonlyMap<string, SeenContent>>(new Map());

  const handleLoadOlder = async () => {
    if (!onLoadOlder) return;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      const added = await onLoadOlder();
      setOlderNote(`${added} older ${added === 1 ? 'transfer' : 'transfers'} added.`);
    } catch (err) {
      const reason = err instanceof Error ? ` (${err.message})` : '';
      setOlderError(`Could not load older transfers${reason}. Try again.`);
    } finally {
      setLoadingOlder(false);
    }
  };

  const counts = useMemo(() => {
    const map: Record<QuarantineFilter, number> = {
      all: items.length,
      pending_review: 0,
      approved_released: 0,
      rejected: 0,
      remediated: 0,
      expired: 0,
    };
    for (const item of items) {
      map[item.status] += 1;
    }
    return map;
  }, [items]);

  const filteredItems = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return items.filter((item) => {
      if (statusFilter !== 'all' && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        item.filename.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.submitter.toLowerCase().includes(q) ||
        item.source_domain.toLowerCase().includes(q) ||
        item.target_domain.toLowerCase().includes(q) ||
        item.reasons.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [items, statusFilter, searchTerm]);

  const selectedItem = useMemo(() => {
    if (selectedId) {
      const exact = items.find((i) => i.id === selectedId);
      if (exact) return exact;
    }
    return filteredItems[0] ?? null;
  }, [items, filteredItems, selectedId]);

  useEffect(() => {
    setJustification('');
    setUrgentOverride(false);
  }, [selectedItem?.id]);

  const currentUsername = user?.username ?? '';
  // Council L1: Match backend user_can_approve() exactly (is_admin or 'approver' role).
  const hasApproverRole = Boolean(
    user &&
      (user.is_admin ||
        (user.roles ?? []).some((role) => role.toLowerCase() === 'approver'))
  );

  const isSelfSubmitter = Boolean(
    selectedItem &&
      currentUsername &&
      (currentUsername.toLowerCase() === selectedItem.submitter.toLowerCase() ||
        (selectedItem.sponsor &&
          currentUsername.toLowerCase() === selectedItem.sponsor.toLowerCase()))
  );

  const seenContent = selectedItem ? seen.get(selectedItem.id) : undefined;
  const mustLook = policies.some(
    (policy) => policy.name === selectedItem?.policy_name && policy.require_look_before_approval
  );

  const canApproveSelected = Boolean(
    selectedItem &&
      selectedItem.status === 'pending_review' &&
      hasApproverRole &&
      !isSelfSubmitter
  );

  const handleReviewAction = async (action: QuarantineReviewAction) => {
    // The list may be refreshed, and the selection change, while the question is open.
    const item = selectedItem;
    if (!item) return;
    if (action === 'approve' && isSelfSubmitter) {
      toast.error('Separation of Duties: Submitter cannot self-approve.');
      return;
    }
    if (!hasApproverRole) {
      toast.error('Approver or Administrator role is required to review quarantined transfers.');
      return;
    }
    if (!justification.trim()) {
      toast.error('Provide an audit justification before recording a review decision.');
      return;
    }

    const approvers = new Set(
      item.approvals.filter((a) => a.action === 'approve').map((a) => a.reviewer.toLowerCase())
    );
    const number = approvers.size + 1;
    const releases = number >= item.required_approvals;
    const file = <strong className="break-all">{item.filename}</strong>;
    const questions: Record<QuarantineReviewAction, Parameters<typeof confirm>[0]> = {
      approve: {
        title: releases ? 'Release this file?' : 'Record your approval?',
        confirmLabel: releases ? 'Approve and release' : 'Record approval',
        variant: 'primary',
        message: (
          <div className="space-y-2">
            <p>
              {file} goes from {item.source_domain} ({item.classification}) to {item.target_domain} (
              {item.target_classification}).{' '}
              {releases
                ? 'Once it is released, it cannot be called back.'
                : `This is approval ${number} of ${item.required_approvals}, so it is not released yet.`}
            </p>
            {seen.get(item.id)?.hasHiddenText && (
              <p className="font-medium text-[var(--verdict-suspicious)]">Hidden text leaves with this file.</p>
            )}
            {urgentOverride && (
              <p className="font-medium text-[var(--verdict-critical)]">
                You are overriding the safety checks. The file can be released even if some of them failed.
              </p>
            )}
          </div>
        ),
      },
      remediate: {
        title: 'Mark this transfer as remediated?',
        confirmLabel: 'Mark remediated',
        message: (
          <>
            {file} is not released, and the copy that is held here is deleted. This cannot be undone.{' '}
            {item.submitter} has to submit the corrected file as a new transfer.
          </>
        ),
      },
      reject: {
        title: 'Reject this transfer?',
        confirmLabel: 'Reject transfer',
        message: (
          <>
            {file} is not released, and the copy that is held here is deleted. This cannot be undone.{' '}
            {item.submitter} would have to submit it again.
          </>
        ),
      },
    };
    if (!(await confirm(questions[action]))) return;

    setSubmittingAction(action);
    try {
      const reviewed = await apiRequest<unknown>(
        `/api/v4/transfer/quarantine/${encodeURIComponent(item.id)}/review`,
        {
          method: 'POST',
          body: {
            action,
            justification: justification.trim(),
            urgent_override: urgentOverride,
          },
        }
      );

      const actionLabel =
        action === 'approve'
          ? normalizeQuarantineItem(reviewed).status === 'approved_released'
            ? 'approved and released'
            : `approved (${number} of ${item.required_approvals}). It is released once all have approved`
          : action === 'remediate'
            ? 'marked remediated'
            : 'rejected';
      toast.success(`Transfer "${item.filename}" ${actionLabel}.`);
      setJustification('');
      setUrgentOverride(false);
      await onRefresh(reviewed);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to submit quarantine review');
    } finally {
      setSubmittingAction(null);
    }
  };

  const handleDownloadReleased = async (item: TransferQuarantineItem) => {
    setDownloadingId(item.id);
    try {
      const res = await fetch(
        `/api/v4/transfer/quarantine/${encodeURIComponent(item.id)}/download`,
        {
          method: 'GET',
          credentials: 'same-origin',
        }
      );
      if (!res.ok) {
        let errMsg = `Download failed (${res.status})`;
        try {
          const parsed = (await res.json()) as { api_error_message?: string };
          if (parsed.api_error_message) errMsg = parsed.api_error_message;
        } catch {
          // ignore non-json error response
        }
        throw new Error(errMsg);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = item.released_name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast.success(`Downloaded released file "${item.released_name}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to download released file');
    } finally {
      setDownloadingId(null);
    }
  };

  const filterButtons: Array<{ id: QuarantineFilter; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'pending_review', label: 'Pending review' },
    { id: 'approved_released', label: 'Approved & released' },
    { id: 'rejected', label: 'Rejected' },
    { id: 'remediated', label: 'Remediated' },
    { id: 'expired', label: 'Expired' },
  ];

  return (
    <div className="space-y-4">
      {isLooking && selectedItem && (
        <ReviewContent
          transferId={selectedItem.id}
          filename={selectedItem.filename}
          onClose={() => setIsLooking(false)}
          route={`${selectedItem.source_domain} → ${selectedItem.target_domain} · ${selectedItem.classification} → ${selectedItem.target_classification} · ${selectedItem.id}`}
          onSeen={(content) => setSeen((before) => new Map(before).set(selectedItem.id, content))}
        />
      )}
      {confirmDialog}
      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1">
          {filterButtons.map((btn) => {
            const active = statusFilter === btn.id;
            return (
              <button
                key={btn.id}
                type="button"
                onClick={() => setStatusFilter(btn.id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--radius-sm)] text-xs transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)] font-medium'
                    : 'text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)]/50'
                }`}
              >
                <span>{btn.label}</span>
                <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                  {counts[btn.id]}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 flex-1 sm:flex-initial min-w-[220px]">
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            aria-label="Filter transfers"
            placeholder="Filter filename, submitter, domain, reason…"
            className="g-input h-8 text-xs"
          />
          <button
            type="button"
            onClick={() => void onRefresh()}
            disabled={loading}
            className="g-btn-secondary h-8 px-2.5 text-xs shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
            Refresh
          </button>
        </div>
      </div>

      {/* Main Split: Queue List + Separation of Duties Review Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Queue List */}
        <section className="xl:col-span-7 g-surface overflow-hidden">
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Quarantine queue
            </h2>
            <span className="text-[11px] font-mono text-[var(--color-muted)] tabular-nums">
              {filteredItems.length} / {items.length}
              {onLoadOlder && ' loaded'}
            </span>
          </div>

          {loading && items.length === 0 ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading quarantine queue…
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="p-8 text-center space-y-1">
              <p className="text-xs font-medium text-[var(--color-ink)]">
                {onLoadOlder
                  ? 'No match in the transfers loaded so far.'
                  : 'No quarantined transfers match this filter.'}
              </p>
              <p className="text-[11px] text-[var(--color-muted)]">
                {onLoadOlder
                  ? 'Load older transfers to keep looking.'
                  : 'Held high-to-low releases, encrypted archives, and DLP holds appear here.'}
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {filteredItems.map((item) => {
                const isSelected = selectedItem?.id === item.id;
                const dirMeta = getDirectionMeta(item.direction);
                const statusMeta = getQuarantineStatusMeta(item.status);
                const selfOwned =
                  Boolean(currentUsername) &&
                  currentUsername.toLowerCase() === item.submitter.toLowerCase();

                return (
                  <div
                    key={item.id}
                    onClick={() => onSelectId(item.id)}
                    className={`px-4 py-3 transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-[var(--color-accent-soft)] border-l-2 border-l-[var(--color-accent)]'
                        : 'hover:bg-[var(--color-paper-inset)] border-l-2 border-l-transparent'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <button
                            type="button"
                            aria-pressed={isSelected}
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectId(item.id);
                            }}
                            className="text-xs font-semibold text-left text-[var(--color-ink)] break-all cursor-pointer hover:underline"
                          >
                            {item.filename}
                          </button>
                          <StatusDot {...statusMeta} />
                          {item.urgent && (
                            <span className="text-[11px] font-medium text-[var(--verdict-critical)]">
                              · Urgent
                            </span>
                          )}
                        </div>

                        {/* Direction, Domain & Classification Flow */}
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-[var(--color-ink-2)]">
                          <span className={`font-medium ${dirMeta.textClass}`}>
                            {dirMeta.label}
                          </span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="font-mono">
                            {item.source_domain} → {item.target_domain}
                          </span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="font-mono">
                            {item.classification} → {item.target_classification}
                          </span>
                        </div>

                        {/* Submitter, Size, Retention & Expiry */}
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-[var(--color-muted)]">
                          <span>
                            Submitter{' '}
                            <span className="font-mono text-[var(--color-ink-2)]">
                              {item.submitter}
                            </span>
                            {selfOwned && (
                              <span className="ml-1 text-[var(--verdict-suspicious)] font-medium">
                                (you)
                              </span>
                            )}
                          </span>
                          {item.size_bytes > 0 && (
                            <>
                              <span className="text-[var(--color-rule-strong)]">·</span>
                              <span className="tabular-nums">{bytesToSize(item.size_bytes)}</span>
                            </>
                          )}
                          {item.retention_purpose && (
                            <>
                              <span className="text-[var(--color-rule-strong)]">·</span>
                              <span>{item.retention_purpose}</span>
                            </>
                          )}
                          {item.expires_at && (
                            <>
                              <span className="text-[var(--color-rule-strong)]">·</span>
                              <span className="tabular-nums">
                                Expires {formatRelativeTime(item.expires_at)}
                              </span>
                            </>
                          )}
                        </div>

                        {/* Reasons */}
                        {item.reasons.length > 0 && (
                          <div className="text-[11px] font-mono text-[var(--color-muted)] pt-0.5">
                            {item.reasons.join(' · ')}
                          </div>
                        )}
                      </div>

                      {item.status === 'approved_released' && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDownloadReleased(item);
                          }}
                          disabled={downloadingId === item.id}
                          className="g-btn-secondary h-7 px-2.5 text-[11px] shrink-0"
                        >
                          {downloadingId === item.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                          ) : (
                            <Download className="w-3 h-3" strokeWidth={1.75} />
                          )}
                          Download
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {onLoadOlder && (
            <div className="p-3 border-t border-[var(--color-rule)] text-center space-y-1.5">
              <button
                type="button"
                onClick={() => void handleLoadOlder()}
                disabled={loading || loadingOlder}
                className="g-btn-secondary h-8 px-3 text-xs"
              >
                {loadingOlder && <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />}
                {loadingOlder ? 'Loading older transfers…' : 'Load older transfers'}
              </button>
              {olderError ? (
                <p role="alert" className="text-[11px] text-[var(--verdict-critical)]">
                  {olderError}
                </p>
              ) : (
                <p className="text-[11px] text-[var(--color-muted)]">
                  Filters and counts cover the transfers loaded so far.
                </p>
              )}
            </div>
          )}
          <p role="status" className="sr-only">
            {olderNote}
          </p>
        </section>

        {/* Separation of Duties Review Panel */}
        <aside className="xl:col-span-5 g-surface overflow-hidden xl:sticky xl:top-4">
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Review decision
            </h2>
            {selectedItem && (
              <StatusDot {...getQuarantineStatusMeta(selectedItem.status)} />
            )}
          </div>

          {!selectedItem ? (
            <div className="p-6 text-center text-xs text-[var(--color-muted)]">
              Select a transfer to inspect metadata and record a decision.
            </div>
          ) : (
            <div className="p-4 space-y-4">
              {/* Metadata Summary */}
              <div className="space-y-3 text-xs">
                <div>
                  <div className="font-semibold text-[var(--color-ink)] break-all">
                    {selectedItem.filename}
                  </div>
                  <div className="text-[11px] font-mono text-[var(--color-muted)] mt-0.5">
                    {selectedItem.id}
                  </div>
                </div>

                <dl className="grid grid-cols-2 gap-x-4 gap-y-2 pt-3 border-t border-[var(--color-rule)] text-[11px]">
                  <div>
                    <dt className="text-[var(--color-muted)]">Submitter</dt>
                    <dd className="font-mono text-[var(--color-ink)]">{selectedItem.submitter}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Direction</dt>
                    <dd className="font-mono text-[var(--color-ink)]">{selectedItem.direction}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Domains</dt>
                    <dd className="font-mono text-[var(--color-ink)]">
                      {selectedItem.source_domain} → {selectedItem.target_domain}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Classification</dt>
                    <dd className="font-mono text-[var(--color-ink)]">
                      {selectedItem.classification} → {selectedItem.target_classification}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Policy / profile</dt>
                    <dd className="font-mono text-[var(--color-ink)]">
                      {selectedItem.policy_name} / {selectedItem.profile_name}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">SHA-256</dt>
                    <dd className="font-mono text-[var(--color-ink)]" title={selectedItem.sha256}>
                      {truncateHash(selectedItem.sha256, 16)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Retention purpose</dt>
                    <dd className="text-[var(--color-ink)]">{selectedItem.retention_purpose || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Retention expiry</dt>
                    <dd className="text-[var(--color-ink)] tabular-nums">
                      {selectedItem.expires_at ? formatTimestamp(selectedItem.expires_at) : '—'}
                    </dd>
                  </div>
                </dl>

                {(selectedItem.reasons.length > 0 || selectedItem.reason_details.length > 0) && (
                  <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5">
                    <div className="text-[11px] font-medium text-[var(--color-muted)]">
                      Hold reasons
                    </div>
                    {selectedItem.reasons.length > 0 && (
                      <div className="font-mono text-[11px] text-[var(--verdict-suspicious)]">
                        {selectedItem.reasons.join(' · ')}
                      </div>
                    )}
                    {selectedItem.reason_details.length > 0 && (
                      <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-[var(--color-ink-2)]">
                        {selectedItem.reason_details.map((detail, idx) => (
                          <li key={idx}>{detail}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>

              {/* Action Section by Status */}
              {selectedItem.status === 'pending_review' ? (
                <div className="pt-3.5 border-t border-[var(--color-rule)] space-y-3">
                  {/* Separation of Duties Enforcement Notice */}
                  {isSelfSubmitter && (
                    <div
                      role="alert"
                      className="flex items-start gap-2.5 p-3 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-xs text-[var(--verdict-critical)]"
                    >
                      <Lock className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={2} />
                      <div className="space-y-0.5">
                        <div className="font-semibold">
                          Separation of duties: submitter cannot self-approve
                        </div>
                        <p className="text-[11px] opacity-90">
                          Signed in as <span className="font-mono font-semibold">{currentUsername}</span>, who submitted this transfer. Another authorized reviewer (<span className="font-mono">approver</span> or <span className="font-mono">admin</span>) must review and release it.
                        </p>
                      </div>
                    </div>
                  )}

                  {!isSelfSubmitter && !hasApproverRole && (
                    <div className="flex items-start gap-2.5 p-3 rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-xs text-[var(--verdict-suspicious)]">
                      <ShieldOff className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
                      <div>
                        <div className="font-semibold">Reviewer authorization required</div>
                        <p className="text-[11px] opacity-90">
                          Only accounts with <span className="font-mono">approver</span> or{' '}
                          <span className="font-mono">admin</span> privileges may approve, remediate, or reject quarantined transfers.
                        </p>
                      </div>
                    </div>
                  )}

                  {hasApproverRole && (
                    <p className="text-[11px] text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
                      {selectedItem.is_cleaned ? (
                        <>
                          If you approve it, the cleaned copy leaves
                          {selectedItem.released_name !== selectedItem.filename &&
                            `, as ${selectedItem.released_name}`}
                          .
                        </>
                      ) : (
                        <span className="font-medium text-[var(--verdict-suspicious)]">
                          It was not cleaned. If you approve it, the file leaves as it was sent.
                        </span>
                      )}
                    </p>
                  )}

                  {hasApproverRole && (
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                      <button type="button" onClick={() => setIsLooking(true)} className="g-btn-secondary">
                        <Eye className="w-3.5 h-3.5" strokeWidth={1.75} />
                        Look at the content
                      </button>
                      <span role="status" className="text-[11px] text-[var(--color-muted)]">
                        {seenContent
                          ? 'You read it to the end.'
                          : mustLook
                            ? 'The policy asks for this before you approve.'
                            : 'The text as it would leave, with what needs a second look.'}
                        {seenContent?.isIncomplete && ' Some of the file could not be shown.'}
                        {seenContent?.hasHiddenText && (
                          <span className="font-medium text-[var(--verdict-suspicious)]">
                            {' '}
                            Hidden text would leave with this file.
                          </span>
                        )}
                      </span>
                    </div>
                  )}

                  {/* Justification */}
                  <div className="space-y-1">
                    <label
                      htmlFor="quarantine-justification"
                      className="block text-xs font-medium text-[var(--color-ink-2)]"
                    >
                      Audit justification <span className="text-[var(--verdict-critical)]">*</span>
                    </label>
                    <textarea
                      id="quarantine-justification"
                      rows={3}
                      value={justification}
                      onChange={(e) => setJustification(e.target.value)}
                      disabled={!hasApproverRole || isSelfSubmitter}
                      placeholder="Document manual inspection verification, declassification authority, or rejection rationale…"
                      className="g-textarea text-xs"
                    />
                  </div>

                  {selectedItem.required_approvals > 1 && (
                    <p className="text-xs text-[var(--color-ink-2)]">
                      Needs {selectedItem.required_approvals} approvals from different people.{' '}
                      {selectedItem.approvals.length > 0
                        ? `So far: ${selectedItem.approvals.map((a) => a.reviewer).join(', ')}.`
                        : 'None so far.'}
                    </p>
                  )}

                  {/* Only an administrator may use it: the server refuses it from others. */}
                  {user?.is_admin && (
                    <CheckField
                      label="Urgent override"
                      hint="Releases the file even if checks failed, if the policy allows that. The audit log is flagged for a security officer."
                      checked={urgentOverride}
                      disabled={isSelfSubmitter}
                      onChange={setUrgentOverride}
                    />
                  )}

                  {/* Review Decision Buttons */}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <button
                      type="button"
                      disabled={!canApproveSelected || submittingAction !== null}
                      onClick={() => void handleReviewAction('approve')}
                      className="g-btn-primary flex-1 min-w-[140px]"
                    >
                      {submittingAction === 'approve' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Approve &amp; release
                    </button>

                    <button
                      type="button"
                      disabled={!canApproveSelected || submittingAction !== null}
                      onClick={() => void handleReviewAction('remediate')}
                      className="g-btn-secondary"
                    >
                      {submittingAction === 'remediate' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Mark remediated
                    </button>

                    <button
                      type="button"
                      disabled={!canApproveSelected || submittingAction !== null}
                      onClick={() => void handleReviewAction('reject')}
                      className="g-btn-danger"
                    >
                      {submittingAction === 'reject' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <Ban className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Reject
                    </button>
                  </div>
                </div>
              ) : (
                <div className="pt-3.5 border-t border-[var(--color-rule)] space-y-3">
                  {/* Completed Review Audit Record */}
                  <div className="space-y-1.5 text-xs">
                    <div className="text-[11px] font-medium text-[var(--color-muted)]">
                      Recorded decision
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span>
                        Reviewer:{' '}
                        <span className="font-mono font-medium text-[var(--color-ink)]">
                          {selectedItem.reviewed_by ?? '—'}
                        </span>
                      </span>
                      <span className="text-[var(--color-muted)] tabular-nums">
                        {selectedItem.reviewed_at ? formatTimestamp(selectedItem.reviewed_at) : '—'}
                      </span>
                    </div>
                    <ul className="text-[11px] text-[var(--color-muted)]">
                      {selectedItem.approvals.map((decision, at) => (
                        <li key={at}>
                          <span className="font-mono text-[var(--color-ink)]">{decision.reviewer}</span>{' '}
                          {decision.looked_at
                            ? `read the content to the end, ${formatTimestamp(decision.looked_at)}`
                            : 'decided without a record of reading the content'}
                        </li>
                      ))}
                    </ul>
                    {selectedItem.urgent_override && (
                      <div className="text-[11px] font-medium text-[var(--verdict-suspicious)]">
                        Urgent / out-of-hours override logged
                      </div>
                    )}
                    <p className="text-[11px] text-[var(--color-ink-2)] whitespace-pre-wrap pt-1">
                      {selectedItem.review_justification || 'No justification recorded.'}
                    </p>
                  </div>

                  {selectedItem.status === 'approved_released' && (
                    <button
                      type="button"
                      onClick={() => void handleDownloadReleased(selectedItem)}
                      disabled={downloadingId === selectedItem.id}
                      className="g-btn-primary w-full"
                    >
                      {downloadingId === selectedItem.id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Download released file
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

// ============================================================================
// Tab 2: Directional Policies & Controlled Transfer Submit
// ============================================================================

function DirectionalTransferTab({
  isAdmin,
  policies,
  loadingPolicies,
  gatekeeperProfiles,
  classificationOptions,
  defaultClassification,
  onRefreshPolicies,
  onTransferSubmitted,
  onOpenQuarantineItem,
}: {
  isAdmin: boolean;
  policies: TransferPolicy[];
  loadingPolicies: boolean;
  gatekeeperProfiles: GatekeeperProfileOption[];
  classificationOptions: string[];
  defaultClassification: string;
  onRefreshPolicies: () => Promise<void>;
  onTransferSubmitted: () => Promise<void>;
  onOpenQuarantineItem: (quarantineId: string) => void;
}) {
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [inputMode, setInputMode] = useState<'upload' | 'paste'>('upload');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [pasteFilename, setPasteFilename] = useState('briefing-summary.txt');
  const [pasteContent, setPasteContent] = useState(SYNTHETIC_TRANSFER_SAMPLES[0].content);

  const [policyName, setPolicyName] = useState('one-way-low-to-high');
  const [gatekeeperProfile, setGatekeeperProfile] = useState('default');
  const [sourceDomain, setSourceDomain] = useState('unclassified-net');
  const [targetDomain, setTargetDomain] = useState('secret-enclave');
  const [classification, setClassification] = useState(defaultClassification);
  const [targetClassification, setTargetClassification] = useState(defaultClassification);
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [callbackUrl, setCallbackUrl] = useState('');
  const [retentionPurpose, setRetentionPurpose] = useState('Cross-domain operational exchange');
  const [filePassword, setFilePassword] = useState('');
  const [showFilePassword, setShowFilePassword] = useState(false);
  const [urgent, setUrgent] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [outcome, setOutcome] = useState<TransferSubmitOutcome | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    if (classificationOptions.length > 0) {
      if (!classificationOptions.includes(classification)) {
        setClassification(defaultClassification);
      }
      if (!classificationOptions.includes(targetClassification)) {
        setTargetClassification(defaultClassification);
      }
    }
  }, [classificationOptions, defaultClassification, classification, targetClassification]);

  useEffect(() => {
    if (policies.length > 0 && !policies.some((p) => p.name === policyName)) {
      setPolicyName(policies[0].name);
    }
  }, [policies, policyName]);

  useEffect(() => {
    if (
      gatekeeperProfiles.length > 0 &&
      !gatekeeperProfiles.some((p) => p.name === gatekeeperProfile)
    ) {
      setGatekeeperProfile(gatekeeperProfiles[0].name);
    }
  }, [gatekeeperProfiles, gatekeeperProfile]);

  const { confirm, confirmDialog } = useConfirm();
  const [editing, setEditing] = useState<TransferPolicy | 'new' | null>(null);

  const removePolicy = async (policy: TransferPolicy) => {
    const isSure = await confirm(
      policy.is_builtin
        ? {
            title: 'Reset this policy?',
            confirmLabel: 'Reset policy',
            message: (
              <>
                All changes that were made to <strong>{policy.name}</strong> are lost, and the settings that
                came with Gantry apply again, also to transfers that are waiting for approval.
              </>
            ),
          }
        : {
            title: 'Delete this policy?',
            confirmLabel: 'Delete policy',
            message: (
              <>
                Transfers under <strong>{policy.name}</strong> that are waiting can no longer be approved, and
                released ones can no longer be downloaded.
              </>
            ),
          }
    );
    if (!isSure) return;
    try {
      await apiRequest<unknown>(`/api/v4/transfer/policy/${encodeURIComponent(policy.name)}`, {
        method: 'DELETE',
      });
      toast.success(`${policy.is_builtin ? 'Reset' : 'Deleted'} ${policy.name}`);
      await onRefreshPolicies();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The policy could not be changed');
    }
  };

  const applyPolicyPreset = (policy: TransferPolicy) => {
    setPolicyName(policy.name);
    if (policy.source_domain) setSourceDomain(policy.source_domain);
    if (policy.target_domain) setTargetDomain(policy.target_domain);
    toast.info(`Applied directional policy "${policy.name}" to transfer form.`);
  };

  const handleSubmitTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    let blob: Blob;
    let filename: string;
    if (inputMode === 'upload') {
      if (!selectedFile) {
        toast.error('Select a file to transfer or switch to text paste mode.');
        return;
      }
      blob = selectedFile;
      filename = selectedFile.name;
    } else {
      if (!pasteContent.trim()) {
        toast.error('Enter text content to submit.');
        return;
      }
      filename = pasteFilename.trim() || 'transfer-payload.txt';
      blob = new Blob([pasteContent], { type: 'application/octet-stream' });
    }

    setSubmitting(true);
    setOutcome(null);
    try {
      const fd = new FormData();
      fd.append('bin', blob, filename);
      fd.append('filename', filename);
      fd.append('policy', policyName);
      fd.append('profile', gatekeeperProfile);
      fd.append('source_domain', sourceDomain.trim() || 'low-domain');
      fd.append('target_domain', targetDomain.trim() || 'high-domain');
      fd.append('classification', classification);
      fd.append('target_classification', targetClassification);
      if (callbackUrl.trim()) {
        fd.append('callback_url', callbackUrl.trim());
      }
      if (retentionPurpose.trim()) {
        fd.append('retention_purpose', retentionPurpose.trim());
      }
      if (filePassword.trim()) {
        fd.append('password', filePassword.trim());
      }
      fd.append('urgent', urgent ? 'true' : 'false');

      const headers: Record<string, string> = {};
      if (idempotencyKey.trim()) {
        headers['Idempotency-Key'] = idempotencyKey.trim();
      }
      if (filePassword.trim()) {
        headers['x-file-password'] = filePassword.trim();
      }

      const raw = await apiRequest<unknown>('/api/v4/transfer/submit', {
        method: 'POST',
        body: fd,
        headers,
      });

      const normalized = normalizeTransferSubmitOutcome(raw, {
        filename,
        source_domain: sourceDomain,
        target_domain: targetDomain,
        classification,
        target_classification: targetClassification,
        policy_name: policyName,
        profile_name: gatekeeperProfile,
      });

      setOutcome(normalized);
      await onTransferSubmitted();

      if (normalized.outcome === 'released') {
        toast.success(`Transfer "${filename}" passed directional & Gatekeeper gates and was released.`);
      } else if (normalized.outcome === 'quarantined') {
        toast.info(
          `Transfer "${filename}" placed in quarantine${normalized.quarantine_id ? ` (${normalized.quarantine_id})` : ''}.`
        );
      } else {
        toast.error(`Transfer "${filename}" was blocked by policy.`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Cross-domain transfer submission failed';
      setSubmitError(msg);
      toast.error(msg);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      {confirmDialog}
      {editing && (
        <TransferPolicyDialog
          policy={editing === 'new' ? null : editing}
          policies={policies}
          markings={classificationOptions}
          onClose={() => setEditing(null)}
          onSaved={() => void onRefreshPolicies()}
        />
      )}

      {/* Directional Policies Grid */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Directional policies
          </h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void onRefreshPolicies()}
              disabled={loadingPolicies}
              className="g-btn-secondary h-8 px-2.5 text-xs"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingPolicies ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
            {isAdmin && (
              <button
                type="button"
                onClick={() => setEditing('new')}
                className="g-btn-primary h-8 px-2.5 text-xs"
              >
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                New policy
              </button>
            )}
          </div>
        </div>

        {loadingPolicies && policies.length === 0 ? (
          <div className="p-6 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
            <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
            Loading directional policies…
          </div>
        ) : policies.length === 0 ? (
          <div className="p-6 text-center text-xs text-[var(--color-muted)]">
            No directional policies returned from <span className="font-mono">/api/v4/transfer/policy</span>.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[var(--color-rule)]">
            {policies.map((policy) => {
              const isSelected = policyName === policy.name;
              const srcLabel = policy.source_domain || 'Source';
              const dstLabel = policy.target_domain || 'Target';
              const ways = [
                policy.allow_low_to_high && 'higher',
                policy.allow_lateral && 'same',
                policy.allow_high_to_low && 'lower',
              ].filter((way) => way !== false);
              const isOneWay = policy.allow_low_to_high && !policy.allow_high_to_low;

              const controls: string[] = [];
              if (policy.allow_high_to_low && policy.require_human_approval_high_to_low)
                controls.push('Approval to go lower');
              if (policy.allow_low_to_high && policy.require_human_approval_low_to_high)
                controls.push('Approval to go higher');
              if (policy.required_approvals > 1) controls.push(`${policy.required_approvals} approvers`);
              if (policy.require_cdr_before_release) controls.push('Cleaned');
              if (policy.require_dlp_clean) controls.push('No sensitive data');
              const missing: string[] = [];
              if (policy.allow_high_to_low && !policy.require_human_approval_high_to_low)
                missing.push('goes lower without approval');
              if (!policy.require_cdr_before_release) missing.push('not cleaned');
              if (!policy.require_dlp_clean) missing.push('sensitive data is not held');
              if (!policy.enforce_content_marking_match) missing.push('markings are not checked');

              return (
                <div
                  key={policy.name}
                  className={`p-4 flex flex-col justify-between gap-3 transition-colors ${
                    isSelected ? 'bg-[var(--color-accent-soft)]' : ''
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-baseline justify-between gap-2">
                      <div className="min-w-0 break-words font-mono text-xs font-semibold text-[var(--color-ink)]">
                        {policy.name}
                      </div>
                      {policy.is_builtin && (
                        <span className="text-[11px] text-[var(--color-muted)] shrink-0">
                          Built-in
                        </span>
                      )}
                    </div>

                    <div
                      className={`font-mono text-[11px] font-medium ${
                        isOneWay ? 'text-[var(--color-teal)]' : 'text-[var(--verdict-suspicious)]'
                      }`}
                    >
                      {srcLabel} → {dstLabel} ·{' '}
                      {ways.length === 0 ? 'Nothing may go' : `To ${ways.join(', ')} classification`}
                    </div>

                    {policy.description && (
                      <p className="text-xs text-[var(--color-ink-2)] leading-relaxed">
                        {policy.description}
                      </p>
                    )}

                    <div className="text-[11px] text-[var(--color-muted)]">
                      Highest destination: {policy.max_target_classification || 'no limit'}
                    </div>
                    {controls.length > 0 && (
                      <div className="text-[11px] text-[var(--color-muted)]">
                        {controls.join(' · ')}
                      </div>
                    )}
                    {missing.length > 0 && (
                      <div className="text-[11px] text-[var(--verdict-critical)]">
                        Weak: {missing.join(', ')}
                      </div>
                    )}
                  </div>

                  <div className="flex items-center justify-end gap-2 pt-2.5 border-t border-[var(--color-rule)]">
                    <div className="flex items-center gap-1.5 shrink-0">
                      {isAdmin && (
                        <>
                          <button
                            type="button"
                            onClick={() => void removePolicy(policy)}
                            aria-label={`${policy.is_builtin ? 'Reset' : 'Delete'} ${policy.name}`}
                            className="g-btn-ghost h-7 px-2 text-[11px]"
                          >
                            {policy.is_builtin ? 'Reset' : 'Delete'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditing(policy)}
                            aria-label={`Edit ${policy.name}`}
                            className="g-btn-secondary h-7 px-2.5 text-[11px]"
                          >
                            Edit
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => applyPolicyPreset(policy)}
                        className="g-btn-secondary h-7 px-2.5 text-[11px]"
                      >
                        {isSelected ? 'Selected' : 'Use policy'}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Controlled Transfer Submit Form & Outcome Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <form onSubmit={(e) => void handleSubmitTransfer(e)} className="xl:col-span-7 g-surface overflow-hidden">
          <div className="g-panel-header">
            <div>
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Submit transfer
              </h2>
              <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
                Evaluates directional policy and Gatekeeper rules with optional idempotency key.
              </p>
            </div>
          </div>

          <div className="p-4 space-y-4">
            {/* Payload Source Mode */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="text-xs font-medium text-[var(--color-ink-2)]">Transfer payload</span>
                <div className="inline-flex rounded-[var(--radius-sm)] border border-[var(--color-rule)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setInputMode('upload')}
                    className={`px-2.5 py-1 text-[11px] font-medium cursor-pointer transition-colors ${
                      inputMode === 'upload'
                        ? 'bg-[var(--color-accent)] text-[var(--color-accent-ink)]'
                        : 'bg-[var(--color-paper-2)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    Upload file
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('paste')}
                    className={`px-2.5 py-1 text-[11px] font-medium cursor-pointer transition-colors ${
                      inputMode === 'paste'
                        ? 'bg-[var(--color-accent)] text-[var(--color-accent-ink)]'
                        : 'bg-[var(--color-paper-2)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    Paste text
                  </button>
                </div>
              </div>

              {inputMode === 'upload' ? (
                <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] px-3 py-2.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2 min-w-0">
                    <Upload className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
                    <span className="text-xs text-[var(--color-ink)] truncate">
                      {selectedFile
                        ? `${selectedFile.name} (${bytesToSize(selectedFile.size)})`
                        : 'No file selected'}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      ref={fileInputRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="g-btn-secondary h-8 text-xs"
                    >
                      Choose file
                    </button>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-[var(--color-muted)]">Samples:</span>
                    {SYNTHETIC_TRANSFER_SAMPLES.map((sample) => (
                      <button
                        key={sample.label}
                        type="button"
                        onClick={() => {
                          setPasteFilename(sample.filename);
                          setPasteContent(sample.content);
                        }}
                        className="g-btn-ghost h-6 px-2 text-[11px] border border-[var(--color-rule)]"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                  <input
                    type="text"
                    aria-label="Filename"
                    value={pasteFilename}
                    onChange={(e) => setPasteFilename(e.target.value)}
                    placeholder="Filename (e.g. briefing.txt)"
                    className="g-input font-mono text-xs"
                  />
                  <textarea
                    rows={4}
                    aria-label="Text to transfer"
                    value={pasteContent}
                    onChange={(e) => setPasteContent(e.target.value)}
                    placeholder="Paste document text payload…"
                    className="g-textarea font-mono text-xs"
                  />
                </div>
              )}
            </div>

            {/* Policy & Profile */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Directional policy">
                <select
                  value={policyName}
                  onChange={(e) => setPolicyName(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {policies.length > 0 ? (
                    policies.map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.name}
                      </option>
                    ))
                  ) : (
                    <>
                      <option value="one-way-low-to-high">one-way-low-to-high</option>
                      <option value="bidirectional-controlled">bidirectional-controlled</option>
                      <option value="external-exchange">external-exchange</option>
                    </>
                  )}
                </select>
              </Field>

              <Field label="Gatekeeper profile">
                <select
                  value={gatekeeperProfile}
                  onChange={(e) => setGatekeeperProfile(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {gatekeeperProfiles.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            {/* Source & Target Domains */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Source domain">
                <input
                  type="text"
                  value={sourceDomain}
                  onChange={(e) => setSourceDomain(e.target.value)}
                  placeholder="e.g. corporate-net"
                  className="g-input font-mono text-xs"
                />
              </Field>
              <Field label="Target domain">
                <input
                  type="text"
                  value={targetDomain}
                  onChange={(e) => setTargetDomain(e.target.value)}
                  placeholder="e.g. secret-enclave"
                  className="g-input font-mono text-xs"
                />
              </Field>
            </div>

            {/* Optional File Decryption Password */}
            <div className="space-y-1">
              <label
                htmlFor="transfer-file-password"
                className="block text-xs font-medium text-[var(--color-ink-2)]"
              >
                File decryption password (optional)
              </label>
              <div className="flex items-center gap-2">
                <input
                  id="transfer-file-password"
                  type={showFilePassword ? 'text' : 'password'}
                  value={filePassword}
                  onChange={(e) => setFilePassword(e.target.value)}
                  autoComplete="off"
                  placeholder="Unlock password-protected ZIP, 7z, or PDF in memory before scanning"
                  className="g-input text-xs flex-1"
                />
                <button
                  type="button"
                  onClick={() => setShowFilePassword((prev) => !prev)}
                  className="g-btn-secondary h-8 px-2.5 text-xs shrink-0"
                >
                  {showFilePassword ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>

            {/* Source & Target Classification */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Source classification">
                <select
                  value={classification}
                  onChange={(e) => setClassification(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {classificationOptions.map((cls) => (
                    <option key={cls} value={cls}>
                      {cls}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Target classification">
                <select
                  value={targetClassification}
                  onChange={(e) => setTargetClassification(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {classificationOptions.map((cls) => (
                    <option key={cls} value={cls}>
                      {cls}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            {/* Idempotency-Key & Callback URL */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label
                  htmlFor="transfer-idempotency-key"
                  className="block text-xs font-medium text-[var(--color-ink-2)]"
                >
                  Idempotency-Key header (optional)
                </label>
                <div className="flex items-center gap-1.5">
                  <input
                    id="transfer-idempotency-key"
                    type="text"
                    value={idempotencyKey}
                    onChange={(e) => setIdempotencyKey(e.target.value)}
                    placeholder="Prevents duplicate transfer submissions"
                    className="g-input font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={() => setIdempotencyKey(generateIdempotencyKey())}
                    className="g-btn-secondary h-9 px-2.5 text-[11px] shrink-0"
                    title="Generate UUID Idempotency-Key"
                  >
                    UUID
                  </button>
                </div>
              </div>

              <Field label="Callback URL (optional)">
                <input
                  type="text"
                  value={callbackUrl}
                  onChange={(e) => setCallbackUrl(e.target.value)}
                  placeholder="https://workflow.agency.gov.au/hooks/transfer"
                  className="g-input font-mono text-xs"
                />
              </Field>
            </div>

            {/* Retention Purpose & Urgent Flag */}
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
              <Field label="Retention purpose" className="sm:col-span-8">
                <input
                  type="text"
                  value={retentionPurpose}
                  onChange={(e) => setRetentionPurpose(e.target.value)}
                  placeholder="Statutory or mission retention justification"
                  className="g-input text-xs"
                />
              </Field>
              <div className="sm:col-span-4 pb-1">
                <label className="flex items-center gap-2 text-xs text-[var(--color-ink)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={urgent}
                    onChange={(e) => setUrgent(e.target.checked)}
                    className="rounded border-[var(--color-rule-strong)] accent-[var(--color-accent)]"
                  />
                  <span className="font-medium">Mark urgent</span>
                </label>
              </div>
            </div>

            {submitError && (
              <div className="p-3 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-xs text-[var(--verdict-critical)]">
                {submitError}
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button type="submit" disabled={submitting} className="g-btn-primary">
                {submitting ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <Send className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Submit transfer
              </button>
            </div>
          </div>
        </form>

        {/* Immediate Outcome Breakdown */}
        <section className="xl:col-span-5 g-surface overflow-hidden">
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Transfer outcome
            </h2>
          </div>

          {!outcome ? (
            <div className="p-6 text-center text-xs text-[var(--color-muted)]">
              Submit a transfer to inspect its release or quarantine verdict.
            </div>
          ) : (
            <div className="p-4 space-y-4">
              {/* Verdict Banner */}
              <div
                className={`p-3 rounded-[var(--radius-sm)] border flex items-start justify-between gap-2 ${
                  outcome.outcome === 'released'
                    ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                    : outcome.outcome === 'quarantined'
                      ? 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
                      : 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="text-xs font-semibold capitalize">
                    Outcome: {outcome.outcome}
                  </div>
                  <div className="text-[11px] font-mono">
                    {outcome.filename} · {outcome.direction}
                  </div>
                  {outcome.idempotent_replay && (
                    <div className="text-[11px] font-medium">
                      Idempotent replay (cached decision)
                    </div>
                  )}
                </div>
                {outcome.quarantine_id && (
                  <button
                    type="button"
                    onClick={() => onOpenQuarantineItem(outcome.quarantine_id ?? '')}
                    className="g-btn-secondary h-7 px-2 text-[11px] shrink-0"
                  >
                    Inspect queue →
                  </button>
                )}
              </div>

              {/* Quarantine ID & Summary */}
              <dl className="pt-3 border-t border-[var(--color-rule)] grid grid-cols-2 gap-x-4 gap-y-2 text-[11px]">
                <div>
                  <dt className="text-[var(--color-muted)]">Quarantine ID</dt>
                  <dd className="font-mono text-[var(--color-ink)]">
                    {outcome.quarantine_id ?? 'None (released)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">SHA-256</dt>
                  <dd className="font-mono text-[var(--color-ink)]" title={outcome.sha256}>
                    {truncateHash(outcome.sha256, 14)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Domains</dt>
                  <dd className="font-mono text-[var(--color-ink)]">
                    {outcome.source_domain} → {outcome.target_domain}
                  </dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Classification</dt>
                  <dd className="font-mono text-[var(--color-ink)]">
                    {outcome.classification} → {outcome.target_classification}
                  </dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Threat / DLP / CVE</dt>
                  <dd className="font-mono text-[var(--color-ink)] tabular-nums">
                    {outcome.threat_score} / {outcome.dlp_matches} / {outcome.cve_count}
                  </dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Sanitized / redacted</dt>
                  <dd className="font-mono text-[var(--color-ink)]">
                    {outcome.sanitized ? 'CDR yes' : 'CDR no'} ·{' '}
                    {outcome.redacted ? 'DLP redacted' : 'No redaction'}
                  </dd>
                </div>
              </dl>

              {outcome.reasons.length > 0 && (
                <div className="pt-3 border-t border-[var(--color-rule)] space-y-1">
                  <div className="text-[11px] font-medium text-[var(--color-muted)]">
                    Reasons
                  </div>
                  <div className="font-mono text-[11px] text-[var(--color-ink-2)]">
                    {outcome.reasons.join(' · ')}
                  </div>
                </div>
              )}

              {/* Stage Breakdown */}
              {outcome.stages.length > 0 && (
                <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5">
                  <div className="text-[11px] font-medium text-[var(--color-muted)]">
                    Stage breakdown
                  </div>
                  <div className="divide-y divide-[var(--color-rule)]">
                    {outcome.stages.map((st, idx) => (
                      <div
                        key={`${st.stage}-${idx}`}
                        className="py-1.5 flex items-center justify-between gap-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <span className="font-mono font-medium text-[var(--color-ink)]">
                            {st.stage}
                          </span>
                          {st.detail && (
                            <span className="ml-2 text-[var(--color-muted)]">{st.detail}</span>
                          )}
                        </div>
                        <span className="font-mono text-[11px] text-[var(--color-ink-2)] shrink-0">
                          {st.status}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {outcome.output_base64 && (
                <button
                  type="button"
                  onClick={() => downloadBase64File(outcome.output_base64 ?? '', outcome.released_name)}
                  className="g-btn-secondary w-full"
                >
                  <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Download sanitized output
                </button>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

// ============================================================================
// Tab 3: External Shares & Entity Dropboxes
// ============================================================================

function ExternalSharesTab({
  shares,
  loadingShares,
  gatekeeperProfiles,
  onRefreshShares,
  onLoadMoreShares,
}: {
  shares: ExternalShare[];
  loadingShares: boolean;
  gatekeeperProfiles: GatekeeperProfileOption[];
  onRefreshShares: () => Promise<void>;
  /** Missing when every share is shown. */
  onLoadMoreShares?: () => Promise<void>;
}) {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();

  const [entityName, setEntityName] = useState('');
  const [folderLabel, setFolderLabel] = useState('');
  const [mode, setMode] = useState<ShareMode>('write_only');
  const [gatekeeperProfile, setGatekeeperProfile] = useState('default');
  const [fileSha256, setFileSha256] = useState('');
  const [expiresInHours, setExpiresInHours] = useState('24');
  const [maxUses, setMaxUses] = useState('1');
  const [passphrase, setPassphrase] = useState('');
  const [retentionDays, setRetentionDays] = useState('30');
  const [retentionPurpose, setRetentionPurpose] = useState('Regulated entity intake');

  const [creating, setCreating] = useState(false);
  const [createdBanner, setCreatedBanner] = useState<CreatedShareBanner | null>(null);
  const [copiedField, setCopiedField] = useState<'token' | 'url' | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'revoked'>('all');

  useEffect(() => {
    if (
      gatekeeperProfiles.length > 0 &&
      !gatekeeperProfiles.some((p) => p.name === gatekeeperProfile)
    ) {
      setGatekeeperProfile(gatekeeperProfiles[0].name);
    }
  }, [gatekeeperProfiles, gatekeeperProfile]);

  const handleCreateShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!entityName.trim()) {
      toast.error('Enter an external entity name (e.g. "ACME Regulated Entity").');
      return;
    }
    if (mode === 'read_only' && !fileSha256.trim()) {
      toast.error('Read-only Download Shares require a target file SHA-256.');
      return;
    }

    const parsedHours = Math.max(1, Number.parseInt(expiresInHours, 10) || 24);
    const parsedMaxUses = Math.max(1, Number.parseInt(maxUses, 10) || 1);
    const parsedRetention = Math.max(1, Number.parseInt(retentionDays, 10) || 30);

    setCreating(true);
    try {
      const payload: Record<string, unknown> = {
        entity_name: entityName.trim(),
        folder_label: folderLabel.trim() || `${entityName.trim()} Dropbox`,
        mode,
        profile_name: gatekeeperProfile,
        expires_in_hours: parsedHours,
        max_uses: parsedMaxUses,
        retention_days: parsedRetention,
        retention_purpose: retentionPurpose.trim() || 'External entity exchange',
      };
      if (fileSha256.trim()) {
        payload.file_sha256 = fileSha256.trim();
      }
      if (passphrase.trim()) {
        payload.passphrase = passphrase.trim();
      }

      const raw = await apiRequest<unknown>('/api/v4/shares', {
        method: 'POST',
        body: payload,
      });

      const obj = asRecord(raw);
      const shareObj = asRecord(obj.share ?? obj);
      const rawToken = asString(obj.token, asString(obj.share_token, asString(shareObj.token, '')));
      const publicPath = asString(
        obj.public_url,
        rawToken ? `/share/${rawToken}` : ''
      );
      const fullPublicUrl =
        publicPath.startsWith('http://') || publicPath.startsWith('https://')
          ? publicPath
          : `${window.location.origin}${publicPath.startsWith('/') ? '' : '/'}${publicPath}`;

      if (rawToken) {
        setCreatedBanner({
          id: asString(shareObj.id, asString(obj.id, '')),
          entity_name: entityName.trim(),
          folder_label: folderLabel.trim() || `${entityName.trim()} Dropbox`,
          mode,
          token: rawToken,
          public_url: fullPublicUrl,
          expires_at: asNullableString(shareObj.expires_at ?? obj.expires_at),
        });
      }

      toast.success(`Created external share for "${entityName.trim()}".`);
      setEntityName('');
      setFolderLabel('');
      setFileSha256('');
      setPassphrase('');
      await onRefreshShares();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create external share');
    } finally {
      setCreating(false);
    }
  };

  const handleRevokeShare = async (share: ExternalShare) => {
    const isSure = await confirm({
      title: 'Revoke this share?',
      confirmLabel: 'Revoke share',
      message: (
        <>
          The link for <strong>{share.entity_name}</strong> stops working at once. It cannot be turned on
          again; they would need a new one.
        </>
      ),
    });
    if (!isSure) return;
    setRevokingId(share.id);
    try {
      await apiRequest<unknown>(`/api/v4/shares/${encodeURIComponent(share.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Revoked external share for "${share.entity_name}".`);
      await onRefreshShares();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke external share');
    } finally {
      setRevokingId(null);
    }
  };

  const handleCopy = async (kind: 'token' | 'url', value: string) => {
    const ok = await copyTextToClipboard(value);
    if (ok) {
      setCopiedField(kind);
      toast.success(kind === 'token' ? 'Copied one-time share token' : 'Copied public share URL');
      window.setTimeout(() => setCopiedField(null), 2000);
    } else {
      toast.error('Clipboard write blocked by browser permissions.');
    }
  };

  const filteredShares = useMemo(() => {
    return shares.filter((s) => {
      if (statusFilter === 'active') return !s.revoked && !isTimestampExpired(s.expires_at);
      if (statusFilter === 'revoked') return s.revoked || isTimestampExpired(s.expires_at);
      return true;
    });
  }, [shares, statusFilter]);

  return (
    <div className="space-y-5">
      {confirmDialog}
      {/* One-Time Share Token Callout Banner */}
      {createdBanner && (
        <div
          role="status"
          className="p-4 rounded-[var(--radius-md)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-3"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-0.5">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Share token created — {createdBanner.entity_name}
              </h3>
              <p className="text-xs text-[var(--color-ink-2)]">
                Stored as a one-way hash and <strong>shown only once</strong>. Copy and send via an approved out-of-band channel.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setCreatedBanner(null)}
              className="g-btn-ghost h-7 w-7 p-0 shrink-0"
              aria-label="Dismiss token banner"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.75} />
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-2.5 border-t border-[var(--color-teal-rule)]">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Share token
                </div>
                <div className="font-mono text-xs text-[var(--color-ink)] break-all">
                  {createdBanner.token}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleCopy('token', createdBanner.token)}
                className="g-btn-secondary h-8 px-2.5 text-xs shrink-0"
              >
                {copiedField === 'token' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--verdict-safe)]" strokeWidth={2} />
                ) : (
                  <Copy className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Copy token
              </button>
            </div>

            <div className="flex items-center justify-between gap-2 lg:border-l lg:border-[var(--color-teal-rule)] lg:pl-3">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Public URL
                </div>
                <div className="font-mono text-xs text-[var(--color-ink)] break-all">
                  {createdBanner.public_url}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleCopy('url', createdBanner.public_url)}
                className="g-btn-secondary h-8 px-2.5 text-xs shrink-0"
              >
                {copiedField === 'url' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--verdict-safe)]" strokeWidth={2} />
                ) : (
                  <Link2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Copy URL
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Create External Share / Dropbox Form */}
        <form onSubmit={(e) => void handleCreateShare(e)} className="xl:col-span-5 g-surface overflow-hidden">
          <div className="g-panel-header">
            <div>
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Create share
              </h2>
              <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
                Time-bounded upload dropboxes or read-only download links.
              </p>
            </div>
          </div>

          <div className="p-4 space-y-3">
            <Field label={<>Entity name <span className="text-[var(--verdict-critical)]">*</span></>}>
              <input
                type="text"
                value={entityName}
                onChange={(e) => setEntityName(e.target.value)}
                placeholder="ACME Regulated Entity"
                className="g-input text-xs"
                required
              />
            </Field>

            <Field label="Folder label">
              <input
                type="text"
                value={folderLabel}
                onChange={(e) => setFolderLabel(e.target.value)}
                placeholder="Q4 Compliance Submissions"
                className="g-input text-xs"
              />
            </Field>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Access mode">
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as ShareMode)}
                  className="g-input text-xs"
                >
                  <option value="write_only">Upload dropbox (write_only)</option>
                  <option value="read_only">Download share (read_only)</option>
                  <option value="read_write">Read / write (read_write)</option>
                </select>
              </Field>

              <Field label="Gatekeeper profile">
                <select
                  value={gatekeeperProfile}
                  onChange={(e) => setGatekeeperProfile(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {gatekeeperProfiles.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            {(mode === 'read_only' || mode === 'read_write') && (
              <Field
                label={<>File SHA-256 {mode === 'read_only' && <span className="text-[var(--verdict-critical)]">*</span>}</>}
              >
                <input
                  type="text"
                  value={fileSha256}
                  onChange={(e) => setFileSha256(e.target.value)}
                  placeholder="64-character hex digest of file to share"
                  className="g-input font-mono text-xs"
                />
              </Field>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Expires in (hours)">
                <input
                  type="number"
                  min={1}
                  max={8760}
                  value={expiresInHours}
                  onChange={(e) => setExpiresInHours(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </Field>

              <Field label="Max uses (1 = one-time)">
                <input
                  type="number"
                  min={1}
                  max={10000}
                  value={maxUses}
                  onChange={(e) => setMaxUses(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </Field>
            </div>

            <Field label="Passphrase (optional)">
              <SecretInput
                name="passphrase"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Leave blank for token-only access"
                className="text-xs"
              />
            </Field>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Field label="Retention (days)">
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </Field>
              <Field label="Retention purpose" className="sm:col-span-2">
                <input
                  type="text"
                  value={retentionPurpose}
                  onChange={(e) => setRetentionPurpose(e.target.value)}
                  placeholder="Audit / regulatory basis"
                  className="g-input text-xs"
                />
              </Field>
            </div>

            <button type="submit" disabled={creating} className="g-btn-primary w-full mt-1">
              {creating ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
              ) : (
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              )}
              Create share &amp; generate token
            </button>
          </div>
        </form>

        {/* Active & Revoked Shares List */}
        <section className="xl:col-span-7 g-surface overflow-hidden">
          <div className="g-panel-header flex-wrap">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              External shares
            </h2>

            <div className="flex items-center gap-1">
              {(['all', 'active', 'revoked'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setStatusFilter(f)}
                  className={`px-2 py-1 rounded-[var(--radius-xs)] text-[11px] capitalize cursor-pointer transition-colors ${
                    statusFilter === f
                      ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)] font-medium'
                      : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                  }`}
                >
                  {f}
                </button>
              ))}
              <button
                type="button"
                onClick={() => void onRefreshShares()}
                disabled={loadingShares}
                className="g-btn-secondary h-7 px-2 text-[11px] ml-1"
                aria-label="Refresh external shares"
              >
                <RefreshCw
                  className={`w-3 h-3 ${loadingShares ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
              </button>
            </div>
          </div>

          {loadingShares && shares.length === 0 ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading external shares…
            </div>
          ) : filteredShares.length === 0 ? (
            <div className="p-8 text-center text-xs text-[var(--color-muted)]">
              {onLoadMoreShares
                ? 'No match in the shares loaded so far. Load more to keep looking.'
                : 'No external shares found for this filter.'}
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {filteredShares.map((share) => {
                const modeLabel = getShareModeLabel(share.mode);
                const expired = isTimestampExpired(share.expires_at);
                const exhausted =
                  share.max_uses !== null && share.max_uses > 0 && share.use_count >= share.max_uses;
                const inactive = share.revoked || expired || exhausted;
                const usagePct =
                  share.max_uses !== null && share.max_uses > 0
                    ? Math.min(100, (share.use_count / share.max_uses) * 100)
                    : 0;

                const statusProps = share.revoked
                  ? {
                      label: 'Revoked',
                      dotClass: 'bg-[var(--verdict-critical)]',
                      textClass: 'text-[var(--verdict-critical)]',
                    }
                  : expired
                    ? {
                        label: 'Expired',
                        dotClass: 'bg-[var(--verdict-suspicious)]',
                        textClass: 'text-[var(--verdict-suspicious)]',
                      }
                    : exhausted
                      ? {
                          label: 'Exhausted',
                          dotClass: 'bg-[var(--color-muted)]',
                          textClass: 'text-[var(--color-muted)]',
                        }
                      : {
                          label: 'Active',
                          dotClass: 'bg-[var(--verdict-safe)]',
                          textClass: 'text-[var(--verdict-safe)]',
                        };

                return (
                  <div key={share.id} className="p-4 space-y-2.5">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                          <span className="text-xs font-semibold text-[var(--color-ink)]">
                            {share.entity_name}
                          </span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="text-xs text-[var(--color-ink-2)]">
                            {share.folder_label}
                          </span>
                          <StatusDot {...statusProps} />
                        </div>

                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-[var(--color-muted)]">
                          <span className="text-[var(--color-ink-2)]">{modeLabel}</span>
                          {share.has_passphrase && (
                            <>
                              <span className="text-[var(--color-rule-strong)]">·</span>
                              <span>Passphrase</span>
                            </>
                          )}
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="font-mono">Profile: {share.profile_name}</span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="font-mono">ID: {share.id}</span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="tabular-nums">
                            Expires {share.expires_at ? formatTimestamp(share.expires_at) : '—'}
                          </span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="tabular-nums">
                            Retention {share.retention_days}d ({share.retention_purpose})
                          </span>
                        </div>
                      </div>

                      {!share.revoked && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeShare(share)}
                          disabled={revokingId === share.id}
                          className="g-btn-danger h-7 px-2.5 text-[11px] shrink-0"
                        >
                          {revokingId === share.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                          ) : (
                            <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                          )}
                          Revoke
                        </button>
                      )}
                    </div>

                    {/* Use Counter Bar */}
                    <div className="flex items-center gap-3 text-[11px]">
                      <span className="font-mono tabular-nums text-[var(--color-ink-2)] shrink-0">
                        Uses: {share.use_count} / {share.max_uses === null ? '∞' : share.max_uses}
                      </span>
                      <div className="flex-1 h-1.5 rounded-full bg-[var(--color-paper-3)] overflow-hidden">
                        <div
                          className={`h-full transition-all ${
                            inactive ? 'bg-[var(--color-muted)]' : 'bg-[var(--color-accent)]'
                          }`}
                          style={{ width: `${usagePct}%` }}
                        />
                      </div>
                      {share.file_sha256 && (
                        <span
                          className="font-mono text-[11px] text-[var(--color-muted)] shrink-0"
                          title={share.file_sha256}
                        >
                          File: {truncateHash(share.file_sha256, 12)}
                        </span>
                      )}
                    </div>

                    {/* Uploaded Files List */}
                    {share.uploaded_files.length > 0 && (
                      <div className="pt-2.5 border-t border-[var(--color-rule)] space-y-1">
                        <div className="text-[11px] font-medium text-[var(--color-muted)]">
                          Uploaded files ({share.uploaded_files.length})
                        </div>
                        <div className="space-y-1">
                          {share.uploaded_files.map((uf, idx) => (
                            <div
                              key={`${uf.sha256}-${idx}`}
                              className="flex flex-wrap items-center justify-between gap-2 text-[11px]"
                            >
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="font-mono text-[var(--color-ink)] truncate">
                                  {uf.filename}
                                </span>
                                <span className="text-[var(--color-muted)] tabular-nums">
                                  ({bytesToSize(uf.size_bytes)})
                                </span>
                              </div>
                              <div className="flex items-center gap-2 font-mono text-[11px] text-[var(--color-muted)]">
                                <span>{truncateHash(uf.sha256, 12)}</span>
                                <span className="text-[var(--color-rule-strong)]">·</span>
                                <span className="text-[var(--color-ink-2)]">
                                  {uf.gatekeeper_action}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {onLoadMoreShares && (
            <div className="p-3 border-t border-[var(--color-rule)] text-center">
              <button
                type="button"
                onClick={() => void onLoadMoreShares()}
                disabled={loadingShares}
                className="g-btn-secondary h-8 px-3 text-xs"
              >
                Load more shares
              </button>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

// ============================================================================
// Tab 4: Watched Folders, TOTP MFA & Single Sign-On
// ============================================================================

function IdentityAndConnectorsTab({
  isAdmin,
  policies,
  gatekeeperProfiles,
  classificationOptions,
  defaultClassification,
}: {
  isAdmin: boolean;
  policies: TransferPolicy[];
  gatekeeperProfiles: GatekeeperProfileOption[];
  classificationOptions: string[];
  defaultClassification: string;
}) {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const { user } = useAuth();
  // With authentication on, the server requires the account password to enrol or disable MFA.
  const passwordRequired = !user?.no_auth;

  // ---- Section A: Self-Service TOTP MFA ----
  const [mfaStatus, setMfaStatus] = useState<MfaStatus | null>(null);
  const [loadingMfa, setLoadingMfa] = useState(false);
  const [enrollingMfa, setEnrollingMfa] = useState(false);
  // Single sign-on never asks for a Gantry code, so having one does not help these people.
  const ssoHandlesMfa = Boolean(mfaStatus?.single_sign_on);
  const showsTotp = Boolean(mfaStatus && (!ssoHandlesMfa || mfaStatus.enrolled));
  const [showEnrollForm, setShowEnrollForm] = useState(false);
  const [enrollPassword, setEnrollPassword] = useState('');
  const [disablePassword, setDisablePassword] = useState('');
  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [verifyCode, setVerifyCode] = useState('');
  const [verifyingMfa, setVerifyingMfa] = useState(false);
  const [disableCode, setDisableCode] = useState('');
  const [disablingMfa, setDisablingMfa] = useState(false);
  const [showDisableForm, setShowDisableForm] = useState(false);

  // ---- Section B: Watched Folder Connectors (Admin) ----
  const [connectors, setConnectors] = useState<WatchedFolderConnector[]>([]);
  const [loadingConnectors, setLoadingConnectors] = useState(false);
  const [connectorDraft, setConnectorDraft] = useState<WatchedFolderConnector>(() =>
    makeEmptyConnectorDraft(defaultClassification)
  );
  const [savingConnector, setSavingConnector] = useState(false);
  const [runningConnectorId, setRunningConnectorId] = useState<string | null>(null);
  const [deletingConnectorId, setDeletingConnectorId] = useState<string | null>(null);
  const [lastSweepResult, setLastSweepResult] = useState<ConnectorRunResult | null>(null);

  // ---- Section C: Single Sign-On Providers (Admin) ----
  const [ssoProviders, setSsoProviders] = useState<OidcProviderConfig[]>([]);
  const [loadingSso, setLoadingSso] = useState(false);
  const [ssoDraft, setSsoDraft] = useState<OidcProviderConfig>(() => makeEmptyOidcDraft());
  const [ssoScopesText, setSsoScopesText] = useState(DEFAULT_OIDC_SCOPES.join(', '))
  const [ssoTenantsText, setSsoTenantsText] = useState('');
  const [ssoRoleRows, setSsoRoleRows] = useState<KeyValueMappingRow[]>([]);
  const [ssoClearanceRows, setSsoClearanceRows] = useState<KeyValueMappingRow[]>([]);
  const [savingSso, setSavingSso] = useState(false);
  const [deletingSsoId, setDeletingSsoId] = useState<string | null>(null);

  const [sectionError, setSectionError] = useState<string | null>(null);

  // Loaders
  const loadMfaStatus = useCallback(async () => {
    setLoadingMfa(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/mfa/status');
      setMfaStatus(normalizeMfaStatus(raw));
      setSectionError(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : 'Failed loading MFA status');
    } finally {
      setLoadingMfa(false);
    }
  }, []);

  const loadConnectors = useCallback(async () => {
    if (!isAdmin) return;
    setLoadingConnectors(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/transfer/connectors');
      setConnectors(
        extractRawList(raw).map((item) => normalizeConnector(item, defaultClassification))
      );
      setSectionError(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : 'Failed loading connectors');
    } finally {
      setLoadingConnectors(false);
    }
  }, [isAdmin, defaultClassification]);

  const loadSsoProviders = useCallback(async () => {
    if (!isAdmin) return;
    setLoadingSso(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/sso/providers');
      setSsoProviders(extractRawList(raw).map(normalizeOidcProvider));
      setSectionError(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : 'Failed loading SSO providers');
    } finally {
      setLoadingSso(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadMfaStatus();
    if (isAdmin) {
      void loadConnectors();
      void loadSsoProviders();
    }
  }, [isAdmin, loadMfaStatus, loadConnectors, loadSsoProviders]);

  // ---- Section A Handlers ----
  const handleEnrollMfa = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (passwordRequired && !enrollPassword) {
      toast.error('Enter your current password to start MFA enrollment.');
      return;
    }
    setEnrollingMfa(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/mfa/enroll', {
        method: 'POST',
        body: passwordRequired ? { current_password: enrollPassword } : {},
      });
      const o = asRecord(raw);
      const enrolled: MfaEnrollResponse = {
        secret: asString(o.secret_b32, asString(o.secret, asString(o.base32_secret, ''))),
        otpauth_uri: asString(o.otpauth_uri, asString(o.uri, '')),
        recovery_codes: asStringArray(o.recovery_codes),
      };
      setEnrollment(enrolled);
      setEnrollPassword('');
      setShowEnrollForm(false);
      toast.success('MFA secret generated. Add it to your authenticator app and verify with a 6-digit code.');
      await loadMfaStatus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to enroll TOTP MFA');
    } finally {
      setEnrollingMfa(false);
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = verifyCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      toast.error('Enter a valid 6-digit TOTP authenticator code.');
      return;
    }
    setVerifyingMfa(true);
    try {
      await apiRequest<unknown>('/api/v4/auth/mfa/verify', {
        method: 'POST',
        body: { totp_code: cleaned },
      });
      toast.success('TOTP MFA verified and activated.');
      setVerifyCode('');
      setEnrollment(null);
      await loadMfaStatus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'MFA verification code rejected');
    } finally {
      setVerifyingMfa(false);
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = disableCode.trim();
    // A pending (unverified) enrollment can be cancelled without a code or password.
    const mfaActive = Boolean(mfaStatus?.enabled);
    if (mfaActive && !trimmed) {
      toast.error('Enter a current 6-digit TOTP code or recovery code to disable MFA.');
      return;
    }
    if (passwordRequired && mfaActive && !disablePassword) {
      toast.error('Enter your current password to disable MFA.');
      return;
    }
    setDisablingMfa(true);
    try {
      const digitsOnly = trimmed.replace(/\s+/g, '');
      const body: Record<string, string> = !trimmed
        ? {}
        : /^\d{6}$/.test(digitsOnly)
          ? { totp_code: digitsOnly }
          : { recovery_code: trimmed };
      if (passwordRequired && mfaActive && disablePassword) {
        body.current_password = disablePassword;
      }
      await apiRequest<unknown>('/api/v4/auth/mfa/disable', {
        method: 'POST',
        body,
      });
      toast.success(
        mfaActive
          ? 'TOTP MFA has been disabled for your account.'
          : 'Pending TOTP enrollment cancelled.'
      );
      setDisableCode('');
      setDisablePassword('');
      setShowDisableForm(false);
      setEnrollment(null);
      await loadMfaStatus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to disable MFA');
    } finally {
      setDisablingMfa(false);
    }
  };

  // ---- Section B Handlers ----
  const handleSaveConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    // One that was made through the API can have capitals. Changing them would make a second one.
    const typedId = connectorDraft.id.trim();
    const isExisting = connectors.some((c) => c.id === typedId);
    const cleanId = isExisting ? typedId : typedId.toLowerCase();
    if (!isExisting && !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleanId)) {
      toast.error('Connector ID must use lowercase letters, digits, hyphens, or underscores.');
      return;
    }
    if (
      connectorDraft.watch_subdir.includes('..') ||
      connectorDraft.output_subdir.includes('..') ||
      connectorDraft.quarantine_subdir.includes('..')
    ) {
      toast.error('Subdirectories must remain confined under the watch root (no ".." traversal).');
      return;
    }

    setSavingConnector(true);
    try {
      const payload = {
        ...connectorDraft,
        id: cleanId,
        name: connectorDraft.name.trim() || cleanId,
        kind: connectorDraft.kind || 'watched_folder',
        poll_interval_secs: Math.max(5, connectorDraft.poll_interval_secs || 30),
      };
      await apiRequest<unknown>(`/api/v4/transfer/connectors/${encodeURIComponent(cleanId)}`, {
        method: 'PUT',
        body: payload,
      });
      toast.success(`Saved watched folder connector "${cleanId}".`);
      setConnectorDraft(makeEmptyConnectorDraft(defaultClassification));
      await loadConnectors();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save watched folder connector');
    } finally {
      setSavingConnector(false);
    }
  };

  const handleRunConnector = async (connector: WatchedFolderConnector) => {
    setRunningConnectorId(connector.id);
    try {
      const raw = await apiRequest<unknown>(
        `/api/v4/transfer/connectors/${encodeURIComponent(connector.id)}/run`,
        { method: 'POST', body: {} }
      );
      const o = asRecord(raw);
      const rawResults = Array.isArray(o.results) ? o.results : [];
      const results = rawResults.map((r) => {
        const ro = asRecord(r);
        return {
          filename: asString(ro.filename, 'file'),
          status: asString(ro.status, 'processed'),
          reason: asNullableString(ro.reason) ?? undefined,
        };
      });
      const res: ConnectorRunResult = {
        connector_id: connector.id,
        processed: asNumber(o.processed, asNumber(o.scanned, 0)),
        released: asNumber(o.released, 0),
        quarantined: asNumber(o.quarantined, 0),
        results,
        message: asString(o.message, 'Connector sweep completed'),
      };
      setLastSweepResult(res);
      toast.success(
        `Sweep "${connector.id}": ${res.processed} processed, ${res.released} released, ${res.quarantined} quarantined.`
      );
      await loadConnectors();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to execute connector sweep');
    } finally {
      setRunningConnectorId(null);
    }
  };

  const handleDeleteConnector = async (connector: WatchedFolderConnector) => {
    const isSure = await confirm({
      title: 'Delete this connector?',
      confirmLabel: 'Delete connector',
      message: (
        <>
          Gantry stops picking up files through <strong>{connector.name || connector.id}</strong>, and its
          settings are deleted. Files that are already in Gantry stay.
        </>
      ),
    });
    if (!isSure) return;
    setDeletingConnectorId(connector.id);
    try {
      await apiRequest<unknown>(`/api/v4/transfer/connectors/${encodeURIComponent(connector.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted watched folder connector "${connector.id}".`);
      if (connectorDraft.id === connector.id) {
        setConnectorDraft(makeEmptyConnectorDraft(defaultClassification));
      }
      await loadConnectors();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete connector');
    } finally {
      setDeletingConnectorId(null);
    }
  };

  // ---- Section C Handlers ----
  const populateSsoDraft = (provider: OidcProviderConfig) => {
    setSsoDraft({ ...provider, kind: provider.kind === 'oauth2' ? 'oauth2' : 'oidc' });
    setSsoScopesText(provider.scopes.join(', '));
    setSsoTenantsText(provider.allowed_tenant_ids.join(', '));
    setSsoRoleRows(roleMappingsToRows(provider.role_mappings));
    setSsoClearanceRows(clearanceMappingsToRows(provider.clearance_mappings));
  };

  const resetSsoDraft = () => {
    setSsoDraft(makeEmptyOidcDraft());
    setSsoScopesText(DEFAULT_OIDC_SCOPES.join(', '));
    setSsoTenantsText('');
    setSsoRoleRows([]);
    setSsoClearanceRows([]);
  };

  const handleSaveSsoProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    const typedId = ssoDraft.id.trim();
    const isExisting = ssoProviders.some((p) => p.id === typedId);
    const cleanId = isExisting ? typedId : typedId.toLowerCase();
    if (!isExisting && !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleanId)) {
      toast.error('Provider ID must use lowercase letters, digits, hyphens, or underscores.');
      return;
    }
    if (!ssoDraft.issuer_url.trim() || !ssoDraft.client_id.trim()) {
      toast.error('Issuer URL and Client ID are required.');
      return;
    }

    setSavingSso(true);
    try {
      const scopes = ssoScopesText
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const { client_secret_env: secretEnv, ...draft } = ssoDraft;
      const payload = {
        ...draft,
        ...(secretEnv.trim() ? { client_secret_env: secretEnv.trim() } : {}),
        id: cleanId,
        name: ssoDraft.name.trim() || cleanId,
        scopes: scopes.length > 0 ? scopes : DEFAULT_OIDC_SCOPES,
        allowed_tenant_ids: ssoTenantsText.split(/[,\s]+/).filter(Boolean),
        role_mappings: rowsToRoleMappings(ssoRoleRows),
        clearance_mappings: rowsToClearanceMappings(ssoClearanceRows),
      };

      await apiRequest<unknown>(`/api/v4/auth/sso/providers/${encodeURIComponent(cleanId)}`, {
        method: 'PUT',
        body: payload,
      });
      toast.success(`Saved OIDC/SSO provider "${cleanId}".`);
      resetSsoDraft();
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save OIDC provider');
    } finally {
      setSavingSso(false);
    }
  };

  const handleDeleteSsoProvider = async (provider: OidcProviderConfig) => {
    const isSure = await confirm({
      title: 'Delete this provider?',
      confirmLabel: 'Delete provider',
      message: (
        <>
          Nobody can sign in through <strong>{provider.name || provider.id}</strong> any more. Make sure
          that an administrator can sign in with a password.
        </>
      ),
    });
    if (!isSure) return;
    setDeletingSsoId(provider.id);
    try {
      await apiRequest<unknown>(`/api/v4/auth/sso/providers/${encodeURIComponent(provider.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted OIDC provider "${provider.id}".`);
      if (ssoDraft.id === provider.id) resetSsoDraft();
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete OIDC provider');
    } finally {
      setDeletingSsoId(null);
    }
  };

  return (
    <div className="space-y-6">
      {confirmDialog}
      {sectionError && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{sectionError}</span>
          </div>
          <button
            type="button"
            onClick={() => {
              void loadMfaStatus();
              if (isAdmin) {
                void loadConnectors();
                void loadSsoProviders();
              }
            }}
            className="g-btn-secondary h-7 px-2 text-[11px]"
          >
            Retry
          </button>
        </div>
      )}
      {/* ================================================================== */}
      {/* Two-factor authentication (TOTP)                                   */}
      {/* ================================================================== */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              {showsTotp && !ssoHandlesMfa
                ? 'Two-factor authentication (TOTP)'
                : 'Two-factor authentication'}
            </h2>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              {showsTotp
                ? 'Authenticator app enrollment and offline recovery codes.'
                : 'A second check of who you are when you sign in.'}
            </p>
          </div>
          {(showsTotp || !mfaStatus) && (
            <button
              type="button"
              onClick={() => void loadMfaStatus()}
              disabled={loadingMfa}
              className="g-btn-secondary h-8 px-2.5 text-xs"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingMfa ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
          )}
        </div>

        {!mfaStatus && (
          <p className="p-4 text-xs text-[var(--color-muted)]">
            {loadingMfa ? 'Checking two-factor status…' : 'Could not load two-factor status.'}
          </p>
        )}

        {ssoHandlesMfa && (
          <div className="p-4 space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="text-xs font-semibold text-[var(--color-ink)]">
                Handled by your identity provider
              </span>
              <StatusDot
                label={
                  mfaStatus?.signed_in_with_mfa
                    ? 'Accepted at this sign-in'
                    : 'Not confirmed at this sign-in'
                }
                dotClass={
                  mfaStatus?.signed_in_with_mfa
                    ? 'bg-[var(--verdict-safe)]'
                    : 'bg-[var(--color-rule-strong)]'
                }
                textClass={
                  mfaStatus?.signed_in_with_mfa
                    ? 'text-[var(--verdict-safe)]'
                    : 'text-[var(--color-muted)]'
                }
              />
            </div>
            <p className="text-[11px] text-[var(--color-muted)] max-w-3xl">
              {mfaStatus?.signed_in_with_mfa
                ? 'You use single sign-on, so there is nothing to set up here.'
                : 'You use single sign-on, and your provider did not confirm that it asked for a second factor. This matters only if Gantry refuses to let you review a transfer. If it does, ask an administrator to check the provider’s second-factor setting, then sign out and sign in again.'}
              {mfaStatus?.enrolled &&
                ' The code below is asked for only when you sign in with a Gantry password.'}
            </p>
          </div>
        )}
        {showsTotp && (
        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 flex-wrap">
                <span className="text-xs font-semibold text-[var(--color-ink)]">
                  {mfaStatus?.enabled
                    ? 'TOTP enabled'
                    : mfaStatus?.enrolled
                      ? 'Verification pending'
                      : 'TOTP not enrolled'}
                </span>
                <StatusDot
                  label={mfaStatus?.enabled ? 'Protected' : 'Not enabled'}
                  dotClass={
                    mfaStatus?.enabled
                      ? 'bg-[var(--verdict-safe)]'
                      : 'bg-[var(--verdict-suspicious)]'
                  }
                  textClass={
                    mfaStatus?.enabled
                      ? 'text-[var(--verdict-safe)]'
                      : 'text-[var(--verdict-suspicious)]'
                  }
                />
              </div>
              <div className="text-[11px] text-[var(--color-muted)] flex flex-wrap gap-x-2 gap-y-0.5">
                <span>
                  Remaining recovery codes:{' '}
                  <span className="font-mono font-medium text-[var(--color-ink)] tabular-nums">
                    {mfaStatus?.remaining_recovery_codes ?? 0}
                  </span>
                </span>
                {mfaStatus?.enrolled_at && (
                  <>
                    <span className="text-[var(--color-rule-strong)]">·</span>
                    <span className="tabular-nums">
                      Enrolled {formatTimestamp(mfaStatus.enrolled_at)}
                    </span>
                  </>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2">
              {!mfaStatus?.enabled && (
                <button
                  type="button"
                  onClick={() =>
                    passwordRequired ? setShowEnrollForm((v) => !v) : void handleEnrollMfa()
                  }
                  disabled={enrollingMfa}
                  className="g-btn-primary h-8 text-xs"
                >
                  {enrollingMfa ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <KeyRound className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  {mfaStatus?.enrolled ? 'Re-enroll TOTP secret' : 'Enroll TOTP MFA'}
                </button>
              )}

              {(mfaStatus?.enabled || mfaStatus?.enrolled) && (
                <button
                  type="button"
                  onClick={() => setShowDisableForm((v) => !v)}
                  className="g-btn-danger h-8 text-xs"
                >
                  <ShieldOff className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Disable MFA
                </button>
              )}
            </div>
          </div>

          {/* Password confirmation before a new TOTP secret is issued */}
          {showEnrollForm && passwordRequired && !mfaStatus?.enabled && (
            <form
              onSubmit={(e) => void handleEnrollMfa(e)}
              className="pt-4 border-t border-[var(--color-rule)] flex flex-wrap items-end gap-3"
            >
              <Field label="Confirm your current password" className="flex-1 min-w-[220px]">
                <input
                  type="password"
                  autoComplete="current-password"
                  value={enrollPassword}
                  onChange={(e) => setEnrollPassword(e.target.value)}
                  className="g-input text-xs max-w-[260px]"
                />
              </Field>
              <div className="flex items-center gap-2">
                <button type="submit" disabled={enrollingMfa} className="g-btn-primary h-9">
                  {enrollingMfa ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <KeyRound className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  Generate secret
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowEnrollForm(false);
                    setEnrollPassword('');
                  }}
                  className="g-btn-secondary h-9"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {/* Enrollment Material (Base32 Secret, otpauth:// URI, Recovery Codes) */}
          {enrollment && (
            <div className="p-4 rounded-[var(--radius-sm)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-3">
              <div className="text-xs font-semibold text-[var(--color-ink)]">
                1. Save secret and recovery codes
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-2.5 border-t border-[var(--color-teal-rule)]">
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium text-[var(--color-muted)]">
                      Base32 secret
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyTextToClipboard(enrollment.secret)) {
                          toast.success('Copied Base32 TOTP secret');
                        }
                      }}
                      className="g-btn-ghost h-6 px-2 text-[11px]"
                    >
                      <Copy className="w-3 h-3" strokeWidth={1.75} />
                      Copy
                    </button>
                  </div>
                  <div className="font-mono text-xs font-semibold text-[var(--color-ink)] break-all">
                    {enrollment.secret || '—'}
                  </div>
                </div>

                <div className="space-y-1 lg:border-l lg:border-[var(--color-teal-rule)] lg:pl-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium text-[var(--color-muted)]">
                      Provisioning URI
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyTextToClipboard(enrollment.otpauth_uri)) {
                          toast.success('Copied otpauth:// URI');
                        }
                      }}
                      className="g-btn-ghost h-6 px-2 text-[11px]"
                    >
                      <Copy className="w-3 h-3" strokeWidth={1.75} />
                      Copy URI
                    </button>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--color-ink-2)] break-all">
                    {enrollment.otpauth_uri || '—'}
                  </div>
                </div>
              </div>

              {enrollment.recovery_codes.length > 0 && (
                <div className="pt-2.5 border-t border-[var(--color-teal-rule)] space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium text-[var(--color-muted)]">
                      Recovery codes (shown once)
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyTextToClipboard(enrollment.recovery_codes.join('\n'))) {
                          toast.success('Copied all recovery codes');
                        }
                      }}
                      className="g-btn-secondary h-7 px-2 text-[11px]"
                    >
                      <Copy className="w-3 h-3" strokeWidth={1.75} />
                      Copy all codes
                    </button>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                    {enrollment.recovery_codes.map((code) => (
                      <div
                        key={code}
                        className="px-2 py-1 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] font-mono text-xs text-center text-[var(--color-ink)]"
                      >
                        {code}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Verify 6-Digit Code Form */}
          {(enrollment || (mfaStatus?.enrolled && !mfaStatus.enabled)) && (
            <form
              onSubmit={(e) => void handleVerifyMfa(e)}
              className="pt-4 border-t border-[var(--color-rule)] flex flex-wrap items-end gap-3"
            >
              <Field label="2. Verify 6-digit authenticator code" className="flex-1 min-w-[200px]">
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value.replace(/[^0-9]/g, ''))}
                  placeholder="000000"
                  className="g-input font-mono text-sm tracking-[0.2em] max-w-[180px]"
                />
              </Field>
              <button type="submit" disabled={verifyingMfa} className="g-btn-primary h-9">
                {verifyingMfa ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Verify &amp; activate
              </button>
            </form>
          )}

          {/* Disable MFA Confirmation Form */}
          {showDisableForm && (
            <form
              onSubmit={(e) => void handleDisableMfa(e)}
              className="p-3.5 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] flex flex-wrap items-end gap-3"
            >
              <Field
                label={
                  mfaStatus?.enabled
                    ? 'Confirm disable MFA (enter current 6-digit code or recovery code)'
                    : 'Cancel pending enrollment (no code required)'
                }
                className="flex-1 min-w-[220px]"
              >
                <input
                  type="text"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                  placeholder="6-digit TOTP or recovery code"
                  className="g-input font-mono text-xs max-w-[260px]"
                />
              </Field>
              {passwordRequired && mfaStatus?.enabled && (
                <Field label="Current password" className="min-w-[200px]">
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={disablePassword}
                    onChange={(e) => setDisablePassword(e.target.value)}
                    className="g-input text-xs max-w-[220px]"
                  />
                </Field>
              )}
              <div className="flex items-center gap-2">
                <button type="submit" disabled={disablingMfa} className="g-btn-danger h-9">
                  {disablingMfa ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <ShieldOff className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  Confirm disable
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowDisableForm(false);
                    setDisablePassword('');
                  }}
                  className="g-btn-secondary h-9"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}
        </div>
        )}
      </section>

      {/* ================================================================== */}
      {/* Watched folders (Admin-Only)                                       */}
      {/* ================================================================== */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Watched folders
            </h2>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              Enabled connectors run automatically on their poll interval. Every file is scanned,
              then released or quarantined.
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={() => void loadConnectors()}
              disabled={loadingConnectors}
              className="g-btn-secondary h-8 px-2.5 text-xs"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingConnectors ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
          )}
        </div>

        {!isAdmin ? (
          <div className="p-5 flex items-center gap-2.5 text-xs text-[var(--color-muted)]">
            <Lock className="w-4 h-4 shrink-0" strokeWidth={1.75} />
            <span>Administrator privileges are required to manage watched folders.</span>
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-12 divide-y xl:divide-y-0 xl:divide-x divide-[var(--color-rule)] items-start">
            {/* Existing Connectors List */}
            <div className="xl:col-span-7">
              {lastSweepResult && (
                <div className="p-4 border-b border-[var(--color-rule)] bg-[var(--color-teal-soft)] space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-[var(--color-ink)]">
                        Last sweep ({lastSweepResult.connector_id}):
                      </span>{' '}
                      <span className="font-mono text-[var(--color-ink-2)] tabular-nums">
                        processed={lastSweepResult.processed} · released={lastSweepResult.released} ·
                        quarantined={lastSweepResult.quarantined}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setLastSweepResult(null)}
                      className="g-btn-ghost h-6 w-6 p-0"
                      aria-label="Dismiss sweep result"
                    >
                      <X className="w-3 h-3" strokeWidth={1.75} />
                    </button>
                  </div>
                  {lastSweepResult.results.length > 0 && (
                    <div className="space-y-0.5 text-[11px] font-mono text-[var(--color-ink-2)]">
                      {lastSweepResult.results.map((r, idx) => (
                        <div key={idx}>
                          {r.filename}: {r.status}
                          {r.reason ? ` (${r.reason})` : ''}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {loadingConnectors && connectors.length === 0 ? (
                <div className="p-6 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
                  <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
                  Loading connectors…
                </div>
              ) : connectors.length === 0 ? (
                <div className="p-6 text-center text-xs text-[var(--color-muted)]">
                  No watched folders configured. Create one using the form.
                </div>
              ) : (
                <div className="divide-y divide-[var(--color-rule)]">
                  {connectors.map((c) => (
                    <div key={c.id} className="p-4 space-y-1.5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-semibold text-[var(--color-ink)]">
                              {c.name}
                            </span>
                            <span className="font-mono text-[11px] text-[var(--color-muted)]">
                              {c.id}
                            </span>
                            <StatusDot
                              label={c.enabled ? 'Enabled' : 'Paused'}
                              dotClass={
                                c.enabled ? 'bg-[var(--verdict-safe)]' : 'bg-[var(--color-muted)]'
                              }
                              textClass={
                                c.enabled
                                  ? 'text-[var(--verdict-safe)]'
                                  : 'text-[var(--color-muted)]'
                              }
                            />
                          </div>
                          <div className="text-[11px] font-mono text-[var(--color-ink-2)] mt-1">
                            /{c.watch_subdir} → /{c.output_subdir} · quarantine: /{c.quarantine_subdir}
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => void handleRunConnector(c)}
                            disabled={runningConnectorId === c.id}
                            className="g-btn-primary h-7 px-2.5 text-[11px]"
                          >
                            {runningConnectorId === c.id ? (
                              <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                            ) : (
                              <Play className="w-3 h-3" strokeWidth={1.75} />
                            )}
                            Sweep now
                          </button>
                          <button
                            type="button"
                            onClick={() => setConnectorDraft({ ...c })}
                            className="g-btn-secondary h-7 px-2 text-[11px]"
                            aria-label={`Edit ${c.id}`}
                          >
                            <Edit3 className="w-3 h-3" strokeWidth={1.75} />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteConnector(c)}
                            disabled={deletingConnectorId === c.id}
                            className="g-btn-danger h-7 px-2 text-[11px]"
                            aria-label={`Delete ${c.id}`}
                          >
                            {deletingConnectorId === c.id ? (
                              <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                            ) : (
                              <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                            )}
                          </button>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-[var(--color-muted)]">
                        <span>{CONNECTOR_KINDS[c.kind]}</span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span className="font-mono">Policy: {c.directional_policy_name}</span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span className="font-mono">Profile: {c.profile_name}</span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span className="tabular-nums">Poll: {c.poll_interval_secs}s</span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span className="tabular-nums">
                          Processed: {c.files_processed} (Quarantined: {c.files_quarantined})
                        </span>
                        {c.last_run && (
                          <>
                            <span className="text-[var(--color-rule-strong)]">·</span>
                            <span className="tabular-nums">
                              Last run {formatRelativeTime(c.last_run)}
                            </span>
                          </>
                        )}
                      </div>
                      {c.last_error && (
                        <p role="alert" className="text-[11px] text-[var(--verdict-critical)] break-words">
                          {c.last_error}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Create / Edit Connector Form */}
            <form
              onSubmit={(e) => void handleSaveConnector(e)}
              className="xl:col-span-5 p-4 space-y-3"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-[var(--color-ink)]">
                  {connectorDraft.id && connectors.some((c) => c.id === connectorDraft.id)
                    ? `Edit connector: ${connectorDraft.id}`
                    : 'Add watched folder'}
                </h3>
                <button
                  type="button"
                  onClick={() => setConnectorDraft(makeEmptyConnectorDraft(defaultClassification))}
                  className="g-btn-ghost h-6 px-2 text-[11px]"
                >
                  Reset
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <Field label="Connector ID *" compact>
                  <input
                    type="text"
                    value={connectorDraft.id}
                    onChange={(e) => setConnectorDraft({ ...connectorDraft, id: e.target.value })}
                    placeholder="diode-inbox-01"
                    className="g-input h-8 font-mono text-xs"
                    required
                  />
                </Field>
                <Field label="Display name" compact>
                  <input
                    type="text"
                    value={connectorDraft.name}
                    onChange={(e) => setConnectorDraft({ ...connectorDraft, name: e.target.value })}
                    placeholder="Low-to-High Dropzone"
                    className="g-input h-8 text-xs"
                  />
                </Field>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <Field label="watch_subdir" compact>
                  <input
                    type="text"
                    value={connectorDraft.watch_subdir}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, watch_subdir: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </Field>
                <Field label="output_subdir" compact>
                  <input
                    type="text"
                    value={connectorDraft.output_subdir}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, output_subdir: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </Field>
                <Field label="quarantine_subdir" compact>
                  <input
                    type="text"
                    value={connectorDraft.quarantine_subdir}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, quarantine_subdir: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </Field>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <Field label="Directional policy" compact>
                  <select
                    value={connectorDraft.directional_policy_name}
                    onChange={(e) =>
                      setConnectorDraft({
                        ...connectorDraft,
                        directional_policy_name: e.target.value,
                      })
                    }
                    className="g-input h-8 font-mono text-xs"
                  >
                    {policies.length > 0 ? (
                      policies.map((p) => (
                        <option key={p.name} value={p.name}>
                          {p.name}
                        </option>
                      ))
                    ) : (
                      <>
                        <option value="one-way-low-to-high">one-way-low-to-high</option>
                        <option value="bidirectional-controlled">bidirectional-controlled</option>
                        <option value="external-exchange">external-exchange</option>
                      </>
                    )}
                  </select>
                </Field>

                <Field label="Gatekeeper profile" compact>
                  <select
                    value={connectorDraft.profile_name}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, profile_name: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  >
                    {gatekeeperProfiles.map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <Field label="Poll interval (s)" compact>
                  <input
                    type="number"
                    min={5}
                    max={86400}
                    value={connectorDraft.poll_interval_secs}
                    onChange={(e) =>
                      setConnectorDraft({
                        ...connectorDraft,
                        poll_interval_secs: Number.parseInt(e.target.value, 10) || 30,
                      })
                    }
                    className="g-input h-8 font-mono text-xs tabular-nums"
                  />
                </Field>
                <Field label="Source classification" compact>
                  <select
                    value={connectorDraft.classification}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, classification: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  >
                    {classificationOptions.map((cls) => (
                      <option key={cls} value={cls}>
                        {cls}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Target classification" compact>
                  <select
                    value={connectorDraft.target_classification}
                    onChange={(e) =>
                      setConnectorDraft({
                        ...connectorDraft,
                        target_classification: e.target.value,
                      })
                    }
                    className="g-input h-8 font-mono text-xs"
                  >
                    {classificationOptions.map((cls) => (
                      <option key={cls} value={cls}>
                        {cls}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>

              <div className="flex flex-wrap items-center gap-4 text-xs text-[var(--color-ink-2)]">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={connectorDraft.enabled}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, enabled: e.target.checked })
                    }
                    className="accent-[var(--color-accent)]"
                  />
                  <span>Enabled</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={connectorDraft.delete_source_after_ingest}
                    onChange={(e) =>
                      setConnectorDraft({
                        ...connectorDraft,
                        delete_source_after_ingest: e.target.checked,
                      })
                    }
                    className="accent-[var(--color-accent)]"
                  />
                  <span>Remove source file after ingest</span>
                </label>
              </div>

              <button type="submit" disabled={savingConnector} className="g-btn-primary w-full h-8 text-xs">
                {savingConnector ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <Save className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Save connector
              </button>
            </form>
          </div>
        )}
      </section>

      {/* ================================================================== */}
      {/* Single sign-on (Admin-Only)                                       */}
      {/* ================================================================== */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Single sign-on
            </h2>
            <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
              Let people sign in with your organisation's identity provider, using OpenID Connect. Enabled providers appear on the sign-in page.
            </p>
          </div>
        </div>

        {!isAdmin ? (
          <div className="p-5 flex items-center gap-2.5 text-xs text-[var(--color-muted)]">
            <Lock className="w-4 h-4 shrink-0" strokeWidth={1.75} />
            <span>
              Only administrators can set up single sign-on.
            </span>
          </div>
        ) : (
          <div className="p-4 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-[var(--color-ink)]">
                  Providers ({ssoProviders.length})
                </h3>
                <button
                  type="button"
                  onClick={() => void loadSsoProviders()}
                  disabled={loadingSso}
                  className="g-btn-ghost h-7 px-2 text-[11px]"
                >
                  <RefreshCw
                    className={`w-3 h-3 ${loadingSso ? 'animate-spin' : ''}`}
                    strokeWidth={1.75}
                  />
                  Refresh
                </button>
              </div>

              {ssoProviders.length > 0 && (
                <div className="divide-y divide-[var(--color-rule)] border-y border-[var(--color-rule)]">
                  {ssoProviders.map((prov) => (
                    <div key={prov.id} className="py-3 space-y-1">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-semibold text-[var(--color-ink)]">
                              {prov.name}
                            </span>
                            <span className="font-mono text-[11px] text-[var(--color-muted)]">
                              {prov.id}
                            </span>
                            <StatusDot
                              label={
                                prov.kind === 'saml'
                                  ? 'SAML is not available'
                                  : prov.enabled
                                    ? 'Enabled'
                                    : 'Disabled'
                              }
                              dotClass={
                                prov.enabled && prov.kind !== 'saml'
                                  ? 'bg-[var(--verdict-safe)]'
                                  : 'bg-[var(--color-muted)]'
                              }
                              textClass={
                                prov.enabled && prov.kind !== 'saml'
                                  ? 'text-[var(--verdict-safe)]'
                                  : 'text-[var(--color-muted)]'
                              }
                            />
                          </div>
                          <div className="font-mono text-[11px] text-[var(--color-ink-2)] break-all mt-0.5">
                            {prov.issuer_url}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => populateSsoDraft(prov)}
                            className="g-btn-secondary h-7 px-2 text-[11px]"
                            aria-label={`Edit ${prov.id}`}
                          >
                            <Edit3 className="w-3 h-3" strokeWidth={1.75} />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteSsoProvider(prov)}
                            disabled={deletingSsoId === prov.id}
                            className="g-btn-danger h-7 px-2 text-[11px]"
                            aria-label={`Delete ${prov.id}`}
                          >
                            {deletingSsoId === prov.id ? (
                              <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                            ) : (
                              <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                            )}
                          </button>
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-x-2 gap-y-0.5 text-[11px] font-mono text-[var(--color-muted)]">
                        <span>Client: {prov.client_id}</span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span>Claim: {prov.group_claim}</span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span>
                          New accounts:{' '}
                          {prov.allow_jit_provisioning ? 'created at first sign-in' : 'not created'}
                        </span>
                        <span className="text-[var(--color-rule-strong)]">·</span>
                        <span>
                          Second factor:{' '}
                          {prov.enforces_mfa
                            ? 'always asked (set by an administrator)'
                            : 'only if the token says so'}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* OIDC Provider Form */}
              <form
                onSubmit={(e) => void handleSaveSsoProvider(e)}
                className="space-y-3 max-w-3xl"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--color-ink-2)]">
                    Configure OIDC provider
                  </span>
                  <button
                    type="button"
                    onClick={resetSsoDraft}
                    className="g-btn-ghost h-6 px-2 text-[11px]"
                  >
                    Reset
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <Field label="Provider ID *" compact>
                    <input
                      type="text"
                      value={ssoDraft.id}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, id: e.target.value })}
                      placeholder="keycloak-gov"
                      className="g-input h-8 font-mono text-xs"
                      required
                    />
                  </Field>
                  <Field label="Display name" compact>
                    <input
                      type="text"
                      value={ssoDraft.name}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, name: e.target.value })}
                      placeholder="Agency OIDC"
                      className="g-input h-8 text-xs"
                    />
                  </Field>
                </div>

                <Field label="Issuer URL *" compact>
                  <input
                    type="text"
                    value={ssoDraft.issuer_url}
                    onChange={(e) => setSsoDraft({ ...ssoDraft, issuer_url: e.target.value })}
                    placeholder="https://login.microsoftonline.com/<tenant ID>/v2.0"
                    className="g-input h-8 font-mono text-xs"
                    required
                  />
                </Field>

                <div className="space-y-1">
                  <label
                    htmlFor="sso-tenants"
                    className="block text-[11px] font-medium text-[var(--color-ink-2)]"
                  >
                    Allowed Entra tenant IDs
                  </label>
                  <input
                    id="sso-tenants"
                    type="text"
                    value={ssoTenantsText}
                    onChange={(e) => setSsoTenantsText(e.target.value)}
                    aria-describedby="sso-tenants-help"
                    className="g-input h-8 font-mono text-xs"
                  />
                  <p id="sso-tenants-help" className="text-[11px] text-[var(--color-muted)]">
                    Required if the issuer URL contains “common”, “organizations” or “{'{tenantid}'}”;
                    otherwise every sign-in fails. Separate IDs with commas.
                  </p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <Field label="Client ID *" compact>
                    <input
                      type="text"
                      value={ssoDraft.client_id}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, client_id: e.target.value })}
                      placeholder="gantry-web"
                      className="g-input h-8 font-mono text-xs"
                      required
                    />
                  </Field>
                  <Field label="Client secret variable (blank keeps the saved one)" compact>
                    <input
                      type="text"
                      value={ssoDraft.client_secret_env}
                      onChange={(e) =>
                        setSsoDraft({ ...ssoDraft, client_secret_env: e.target.value })
                      }
                      placeholder="GANTRY_OIDC_CLIENT_SECRET"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </Field>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <Field label="Group claim" compact>
                    <input
                      type="text"
                      value={ssoDraft.group_claim}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, group_claim: e.target.value })}
                      placeholder="groups"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </Field>
                  <Field label="Scopes" compact>
                    <input
                      type="text"
                      value={ssoScopesText}
                      onChange={(e) => setSsoScopesText(e.target.value)}
                      placeholder="openid, profile, email"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </Field>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <Field label="Provider protocol" compact>
                    <select
                      aria-label="Provider protocol"
                      value={ssoDraft.kind}
                      onChange={(e) =>
                        setSsoDraft({
                          ...ssoDraft,
                          kind: e.target.value as OidcProviderConfig['kind'],
                        })
                      }
                      className="g-input h-8 font-mono text-xs"
                    >
                      <option value="oidc">OIDC (PKCE S256)</option>
                      <option value="oauth2">OAuth 2.0</option>
                    </select>
                  </Field>
                  <Field label="Redirect URI (absolute)" compact>
                    <input
                      type="text"
                      value={ssoDraft.redirect_uri}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, redirect_uri: e.target.value })}
                      placeholder="https://gantry.agency.gov.au/api/v4/auth/oidc/callback"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </Field>
                </div>

                <MappingRowsEditor
                  title="Group → role mappings"
                  valuePlaceholder="approver, admin"
                  rows={ssoRoleRows}
                  onChange={setSsoRoleRows}
                />

                <MappingRowsEditor
                  title="Group → clearance mappings"
                  valuePlaceholder="SECRET"
                  rows={ssoClearanceRows}
                  onChange={setSsoClearanceRows}
                />

                <div className="space-y-0.5">
                  <label className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ssoDraft.allow_jit_provisioning}
                      onChange={(e) =>
                        setSsoDraft({ ...ssoDraft, allow_jit_provisioning: e.target.checked })
                      }
                      aria-describedby="sso-jit-help"
                      className="accent-[var(--color-accent)]"
                    />
                    <span>Create an account when someone first signs in</span>
                  </label>
                  <p id="sso-jit-help" className="pl-5 text-[11px] text-[var(--color-muted)]">
                    New accounts get the lowest clearance unless a group mapping raises it. While this
                    is off, only people who have signed in through this provider before can use it, so
                    nobody can use a new provider. Accounts made in Gantry are not linked to it.
                  </p>
                </div>

                <div className="space-y-0.5">
                  <label className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ssoDraft.enforces_mfa}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, enforces_mfa: e.target.checked })}
                      aria-describedby="sso-mfa-help"
                      className="accent-[var(--color-accent)]"
                    />
                    <span>This provider always asks for a second factor</span>
                  </label>
                  <p id="sso-mfa-help" className="pl-5 text-[11px] text-[var(--color-muted)]">
                    Tick this only if the provider requires a second factor from everyone. Gantry cannot
                    check, and will trust every sign-in. Entra ID needs this, as does any provider that
                    does not put <code>mfa</code> in the token’s <code>amr</code> claim. Used when{' '}
                    <code>GANTRY_REQUIRE_MFA</code> is on, from each person’s next sign-in.
                  </p>
                </div>

                <label className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={ssoDraft.enabled}
                    onChange={(e) => setSsoDraft({ ...ssoDraft, enabled: e.target.checked })}
                    className="accent-[var(--color-accent)]"
                  />
                  <span>Enable OIDC provider</span>
                </label>

                <button type="submit" disabled={savingSso} className="g-btn-primary w-full h-8 text-xs">
                  {savingSso ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <Save className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  Save OIDC provider
                </button>
              </form>
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// Main Unified Workbench Page
// ============================================================================

/** The transfer that a link names, if it is still there and the user may see it. */
async function loadLinkedTransfer(id: string): Promise<unknown[]> {
  try {
    return [await apiRequest<unknown>(`/api/v4/transfer/quarantine/${encodeURIComponent(id)}`)];
  } catch {
    return [];
  }
}

export function TransfersPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);

  const { options: classificationOptions, unrestricted: defaultClassification } = useMemo(
    () => classificationChoices(user?.classification_definition),
    [user?.classification_definition],
  );

  const [searchParams] = useSearchParams();
  const [activeTab, setActiveTab] = useState<TransfersWorkbenchTab>(
    searchParams.get('tab') === 'identity' ? 'identity' : 'quarantine'
  );
  // Another page can link to a transfer, which may be too old for the list.
  const linkedId = searchParams.get('id');
  const [selectedQuarantineId, setSelectedQuarantineId] = useState<string | null>(linkedId);

  const [quarantineItems, setQuarantineItems] = useState<TransferQuarantineItem[]>([]);
  const [loadingQuarantine, setLoadingQuarantine] = useState(false);
  /** Where the next older page starts, or null when everything is shown. */
  const [olderFrom, setOlderFrom] = useState<number | null>(null);
  /** How many of the newest transfers are shown, whatever their status. */
  const newestShown = useRef(100);

  const [policies, setPolicies] = useState<TransferPolicy[]>([]);
  const [loadingPolicies, setLoadingPolicies] = useState(false);

  const [shares, setShares] = useState<ExternalShare[]>([]);
  const [loadingShares, setLoadingShares] = useState(false);
  const [shareTotal, setShareTotal] = useState(0);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [gatekeeperProfiles, setGatekeeperProfiles] = useState<GatekeeperProfileOption[]>(
    FALLBACK_GATEKEEPER_PROFILES
  );

  const loadQuarantine = useCallback(async (reviewed?: unknown) => {
    setLoadingQuarantine(true);
    try {
      // As many as were shown, so that a refresh does not take older ones away.
      const limit = Math.min(500, newestShown.current);
      // Everything still waiting is loaded, however long ago it arrived.
      const [waiting, recent, linked] = await Promise.all([
        apiRequest<unknown>('/api/v4/transfer/quarantine?status=pending_review&limit=500'),
        apiRequest<unknown>(`/api/v4/transfer/quarantine?limit=${limit}`),
        linkedId ? loadLinkedTransfer(linkedId) : [],
      ]);
      setQuarantineItems(mergeQuarantineItems([waiting, recent, linked, reviewed ? [reviewed] : []]));
      const hasMore = asBoolean(asRecord(recent).has_more, false);
      setOlderFrom(hasMore ? extractRawList(recent).length : null);
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading quarantine queue');
    } finally {
      setLoadingQuarantine(false);
    }
  }, [linkedId]);

  const loadOlderQuarantine = useCallback(async () => {
    const shown = new Set(quarantineItems.map((item) => item.id));
    const pages: unknown[] = [];
    let added = 0;
    let next = olderFrom;
    // A page can hold only transfers that are shown already, because they are still waiting.
    while (next !== null && added === 0) {
      const raw = await apiRequest<unknown>(`/api/v4/transfer/quarantine?offset=${next}`);
      const page = extractRawList(raw);
      pages.push(page);
      added = page.filter((item) => !shown.has(asString(asRecord(item).id, ''))).length;
      newestShown.current = Math.max(newestShown.current, next + page.length);
      const hasMore = page.length > 0 && asBoolean(asRecord(raw).has_more, false);
      next = hasMore ? next + page.length : null;
    }
    setQuarantineItems((items) => mergeQuarantineItems(pages, items));
    setOlderFrom(next);
    return added;
  }, [olderFrom, quarantineItems]);

  const loadPolicies = useCallback(async () => {
    setLoadingPolicies(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/transfer/policy');
      setPolicies(extractRawList(raw).map(readTransferPolicy));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading directional policies');
    } finally {
      setLoadingPolicies(false);
    }
  }, []);

  const loadShares = useCallback(async () => {
    setLoadingShares(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/shares');
      setShares(extractRawList(raw).map(normalizeExternalShare));
      setShareTotal(asNumber(asRecord(raw).total_matching, 0));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading external shares');
    } finally {
      setLoadingShares(false);
    }
  }, []);

  const loadMoreShares = useCallback(async () => {
    setLoadingShares(true);
    try {
      const raw = await apiRequest<unknown>(`/api/v4/shares?offset=${shares.length}`);
      const more = extractRawList(raw).map(normalizeExternalShare);
      // A new share moves the rest along by one, so the first of these may be shown already.
      const shown = new Set(shares.map((share) => share.id));
      const added = more.filter((share) => !shown.has(share.id));
      setShares([...shares, ...added]);
      setShareTotal(added.length > 0 ? asNumber(asRecord(raw).total_matching, 0) : shares.length);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading more external shares');
    } finally {
      setLoadingShares(false);
    }
  }, [shares]);

  const loadGatekeeperProfiles = useCallback(async () => {
    try {
      const raw = await apiRequest<unknown>('/api/v4/gatekeeper/profile');
      const list = extractRawList(raw)
        .map((item) => {
          const o = asRecord(item);
          return {
            name: asString(o.name, ''),
            description: asString(o.description, ''),
          };
        })
        .filter((p) => p.name.length > 0);
      if (list.length > 0) {
        setGatekeeperProfiles(list);
      }
    } catch {
      // Keep fallback profiles
    }
  }, []);

  useEffect(() => {
    void loadQuarantine();
    void loadPolicies();
    void loadShares();
    void loadGatekeeperProfiles();
  }, [loadQuarantine, loadPolicies, loadShares, loadGatekeeperProfiles]);

  const pendingReviewCount = useMemo(
    () => quarantineItems.filter((item) => item.status === 'pending_review').length,
    [quarantineItems]
  );

  const activeSharesCount = useMemo(
    () => shares.filter((s) => !s.revoked && !isTimestampExpired(s.expires_at)).length,
    [shares]
  );

  const handleOpenQuarantineItem = (quarantineId: string) => {
    setSelectedQuarantineId(quarantineId);
    setActiveTab('quarantine');
  };

  const tabs: Array<{
    id: TransfersWorkbenchTab;
    label: string;
    count?: number;
  }> = [
    {
      id: 'quarantine',
      label: 'Quarantine',
      count: pendingReviewCount > 0 ? pendingReviewCount : undefined,
    },
    {
      id: 'directional',
      label: 'Policies & submit',
      count: policies.length > 0 ? policies.length : undefined,
    },
    {
      id: 'shares',
      label: 'External shares',
      count: activeSharesCount > 0 ? activeSharesCount : undefined,
    },
    {
      id: 'identity',
      label: 'Folders & identity',
    },
  ];

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
          Transfers
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-0.5">
          Quarantine approvals, directional policies, external shares, and identity.
        </p>
      </div>

      {/* 4-Tab Switcher */}
      <div
        role="tablist"
        aria-label="Transfers workbench tabs"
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

      {/* Load Error Banner (Council M8) */}
      {loadError && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{loadError}</span>
          </div>
          <button
            type="button"
            onClick={() => {
              void loadQuarantine();
              void loadPolicies();
              void loadShares();
            }}
            className="g-btn-secondary h-7 px-2 text-[11px]"
          >
            Retry
          </button>
        </div>
      )}

      {/* Active Tab Panel */}
      <div>
        {activeTab === 'quarantine' && (
          <QuarantineQueueTab
            policies={policies}
            items={quarantineItems}
            loading={loadingQuarantine}
            selectedId={selectedQuarantineId}
            onSelectId={setSelectedQuarantineId}
            onRefresh={loadQuarantine}
            onLoadOlder={olderFrom === null ? undefined : loadOlderQuarantine}
          />
        )}
        {activeTab === 'directional' && (
          <DirectionalTransferTab
            isAdmin={isAdmin}
            policies={policies}
            loadingPolicies={loadingPolicies}
            gatekeeperProfiles={gatekeeperProfiles}
            classificationOptions={classificationOptions}
            defaultClassification={defaultClassification}
            onRefreshPolicies={loadPolicies}
            onTransferSubmitted={loadQuarantine}
            onOpenQuarantineItem={handleOpenQuarantineItem}
          />
        )}
        {activeTab === 'shares' && (
          <ExternalSharesTab
            shares={shares}
            loadingShares={loadingShares}
            gatekeeperProfiles={gatekeeperProfiles}
            onRefreshShares={loadShares}
            onLoadMoreShares={shares.length < shareTotal ? loadMoreShares : undefined}
          />
        )}
        {activeTab === 'identity' && (
          <IdentityAndConnectorsTab
            isAdmin={isAdmin}
            policies={policies}
            gatekeeperProfiles={gatekeeperProfiles}
            classificationOptions={classificationOptions}
            defaultClassification={defaultClassification}
          />
        )}
      </div>
    </div>
  );
}
