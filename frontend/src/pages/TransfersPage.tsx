import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowLeftRight,
  ArrowRight,
  ArrowUpRight,
  Ban,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileCheck2,
  FileText,
  FolderOpen,
  FolderSync,
  Globe,
  Info,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Save,
  Send,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  Upload,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { bytesToSize, formatRelativeTime, formatTimestamp, truncateHash } from '../lib/format';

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
}

interface TransferQuarantineItem {
  id: string;
  filename: string;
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
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_justification: string | null;
  urgent_override: boolean;
}

interface DirectionalPolicy {
  name: string;
  description: string;
  is_builtin: boolean;
  source_domain: string;
  target_domain: string;
  allow_low_to_high: boolean;
  allow_high_to_low: boolean;
  allow_lateral: boolean;
  require_human_approval_high_to_low: boolean;
  require_human_approval_low_to_high: boolean;
  require_cdr_before_release: boolean;
  require_dlp_clean: boolean;
  allow_urgent_override: boolean;
  max_target_classification: string;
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
}

interface MfaEnrollResponse {
  secret: string;
  otpauth_uri: string;
  recovery_codes: string[];
}

interface WatchedFolderConnector {
  id: string;
  name: string;
  kind: 'watched_folder' | 'scheduled_pull';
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
  kind: 'oidc' | 'oauth2' | 'saml';
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  client_secret_env: string;
  redirect_uri: string;
  scopes: string[];
  group_claim: string;
  role_mappings: Record<string, string[]>;
  clearance_mappings: Record<string, string>;
}

interface DirectoryConfig {
  enabled: boolean;
  protocol: 'ldaps' | 'ldap_starttls';
  host: string;
  port: number;
  base_dn: string;
  bind_dn: string;
  bind_password_env: string;
  user_filter: string;
  group_filter: string;
  sync_interval_mins: number;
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

const DEFAULT_TLP_CLASSIFICATIONS: string[] = [
  'TLP:CLEAR',
  'TLP:GREEN',
  'TLP:AMBER',
  'TLP:AMBER+STRICT',
  'TLP:RED',
];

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
  };
}

function makeEmptyOidcDraft(): OidcProviderConfig {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: '',
    name: '',
    kind: 'oidc',
    enabled: true,
    issuer_url: '',
    client_id: '',
    client_secret_env: 'GANTRY_OIDC_CLIENT_SECRET',
    redirect_uri: `${origin}/api/v4/auth/oidc/callback`,
    scopes: ['openid', 'profile', 'email', 'groups'],
    group_claim: 'groups',
    role_mappings: {},
    clearance_mappings: {},
  };
}

const EMPTY_DIRECTORY_CONFIG: DirectoryConfig = {
  enabled: false,
  protocol: 'ldaps',
  host: '',
  port: 636,
  base_dn: 'DC=agency,DC=internal',
  bind_dn: 'CN=svc-gantry,OU=ServiceAccounts,DC=agency,DC=internal',
  bind_password_env: 'GANTRY_LDAP_BIND_PASSWORD',
  user_filter: '(&(objectClass=user)(sAMAccountName={username}))',
  group_filter: '(objectClass=group)',
  sync_interval_mins: 15,
  role_mappings: {},
  clearance_mappings: {},
};

// ============================================================================
// Pure Helpers & Resilient Response Normalizers
// ============================================================================

function asRecord(val: unknown): Record<string, unknown> {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

function asString(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback;
}

function asNullableString(val: unknown): string | null {
  return typeof val === 'string' && val.trim().length > 0 ? val : null;
}

function asNumber(val: unknown, fallback = 0): number {
  return typeof val === 'number' && !Number.isNaN(val) ? val : fallback;
}

function asBoolean(val: unknown, fallback = false): boolean {
  return typeof val === 'boolean' ? val : fallback;
}

function asStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val.map((item) => String(item)).filter((item) => item.length > 0);
}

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
    };
  });
  const latestApproval = approvals.length > 0 ? approvals[approvals.length - 1] : null;
  return {
    id: asString(o.id, asString(o.quarantine_id, 'unknown')),
    filename: asString(o.filename, asString(o.name, 'unnamed.bin')),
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
    reviewed_by: latestApproval?.reviewer ?? asNullableString(o.reviewed_by),
    reviewed_at: latestApproval?.decided_at ?? asNullableString(o.reviewed_at),
    review_justification: latestApproval?.justification ?? asNullableString(o.review_justification),
    urgent_override: latestApproval?.urgent_override ?? asBoolean(o.urgent_override, false),
  };
}

function normalizeDirectionalPolicy(raw: unknown): DirectionalPolicy {
  const o = asRecord(raw);
  return {
    name: asString(o.name, 'unnamed-policy'),
    description: asString(o.description, ''),
    is_builtin: asBoolean(o.is_builtin, false),
    source_domain: asString(o.source_domain, ''),
    target_domain: asString(o.target_domain, ''),
    allow_low_to_high: asBoolean(o.allow_low_to_high, false),
    allow_high_to_low: asBoolean(o.allow_high_to_low, false),
    allow_lateral: asBoolean(o.allow_lateral, false),
    require_human_approval_high_to_low: asBoolean(o.require_human_approval_high_to_low, false),
    require_human_approval_low_to_high: asBoolean(o.require_human_approval_low_to_high, false),
    require_cdr_before_release: asBoolean(o.require_cdr_before_release, false),
    require_dlp_clean: asBoolean(o.require_dlp_clean, false),
    allow_urgent_override: asBoolean(o.allow_urgent_override, false),
    max_target_classification: asString(o.max_target_classification, ''),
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
  return {
    enabled,
    enrolled: enabled,
    verified: enabled,
    remaining_recovery_codes: asNumber(
      o.recovery_codes_remaining,
      asNumber(o.remaining_recovery_codes, 0)
    ),
    enrolled_at: asNullableString(o.enrolled_at),
    last_verified_at: asNullableString(o.last_verified_at),
  };
}

function normalizeConnector(raw: unknown, defaultCls = 'TLP:CLEAR'): WatchedFolderConnector {
  const o = asRecord(raw);
  const rawKind = asString(o.kind, 'watched_folder');
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, 'Unnamed Connector')),
    kind: rawKind === 'scheduled_pull' ? 'scheduled_pull' : 'watched_folder',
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

function normalizeOidcProvider(raw: unknown): OidcProviderConfig {
  const o = asRecord(raw);
  const scopes = asStringArray(o.scopes);
  const rawKind = asString(o.kind, 'oidc').toLowerCase();
  const kind: OidcProviderConfig['kind'] =
    rawKind === 'oauth2' || rawKind === 'saml' ? rawKind : 'oidc';
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, 'OIDC Provider')),
    kind,
    enabled: asBoolean(o.enabled, true),
    issuer_url: asString(o.issuer_url, ''),
    client_id: asString(o.client_id, ''),
    client_secret_env: asString(o.client_secret_env, 'GANTRY_OIDC_CLIENT_SECRET'),
    redirect_uri: asString(o.redirect_uri, `${origin}/api/v4/auth/oidc/callback`),
    scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email', 'groups'],
    group_claim: asString(o.group_claim, 'groups'),
    role_mappings: normalizeRoleMappings(o.role_mappings),
    clearance_mappings: normalizeClearanceMappings(o.clearance_mappings),
  };
}

function normalizeDirectoryConfig(raw: unknown): DirectoryConfig {
  const o = asRecord(raw);
  const proto = asString(o.protocol, 'ldaps').toLowerCase();
  return {
    enabled: asBoolean(o.enabled, false),
    protocol: proto === 'ldap_starttls' ? 'ldap_starttls' : 'ldaps',
    host: asString(o.host, ''),
    port: asNumber(o.port, proto === 'ldap_starttls' ? 389 : 636),
    base_dn: asString(o.base_dn, EMPTY_DIRECTORY_CONFIG.base_dn),
    bind_dn: asString(o.bind_dn, EMPTY_DIRECTORY_CONFIG.bind_dn),
    bind_password_env: asString(o.bind_password_env, EMPTY_DIRECTORY_CONFIG.bind_password_env),
    user_filter: asString(o.user_filter, EMPTY_DIRECTORY_CONFIG.user_filter),
    group_filter: asString(o.group_filter, EMPTY_DIRECTORY_CONFIG.group_filter),
    sync_interval_mins: asNumber(o.sync_interval_mins, 15),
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

function getDirectionBadgeMeta(direction: TransferDirection): {
  label: string;
  className: string;
  Icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
} {
  switch (direction) {
    case 'high_to_low':
      return {
        label: 'HIGH → LOW',
        className:
          'border-[var(--verdict-malicious-rule)] bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)]',
        Icon: ArrowDownRight,
      };
    case 'lateral':
      return {
        label: 'LATERAL',
        className:
          'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]',
        Icon: ArrowLeftRight,
      };
    case 'bi_directional':
      return {
        label: 'BI-DIRECTIONAL',
        className:
          'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
        Icon: ArrowLeftRight,
      };
    case 'external_ingress':
      return {
        label: 'EXT → INTERNAL',
        className:
          'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
        Icon: Globe,
      };
    case 'external_egress':
      return {
        label: 'INTERNAL → EXT',
        className:
          'border-[var(--verdict-malicious-rule)] bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)]',
        Icon: Globe,
      };
    case 'one_way_low_to_high':
    case 'low_to_high':
    default:
      return {
        label: 'LOW → HIGH',
        className:
          'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]',
        Icon: ArrowUpRight,
      };
  }
}

function getQuarantineStatusMeta(status: QuarantineStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case 'pending_review':
      return {
        label: 'Pending Review',
        className:
          'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
      };
    case 'approved_released':
      return {
        label: 'Approved & Released',
        className:
          'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]',
      };
    case 'remediated':
      return {
        label: 'Remediated',
        className:
          'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]',
      };
    case 'expired':
      return {
        label: 'Expired',
        className:
          'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)]',
      };
    case 'rejected':
      return {
        label: 'Rejected',
        className:
          'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]',
      };
  }
}

function getShareModeMeta(mode: ShareMode): { label: string; className: string } {
  switch (mode) {
    case 'write_only':
      return {
        label: 'Entity Upload Dropbox (Write-Only)',
        className:
          'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]',
      };
    case 'read_only':
      return {
        label: 'Download Share (Read-Only)',
        className:
          'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]',
      };
    case 'read_write':
      return {
        label: 'Bi-Directional (Read/Write)',
        className:
          'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
      };
  }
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
        <span className="text-[11px] font-semibold text-[var(--color-ink-2)]">{title}</span>
        <button type="button" onClick={addRow} className="g-btn-ghost h-6 px-2 text-[11px]">
          <Plus className="w-3 h-3" strokeWidth={1.75} />
          Add Mapping
        </button>
      </div>
      {rows.length === 0 ? (
        <div className="text-[11px] text-[var(--color-muted)] g-surface-inset px-2.5 py-2">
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
  loading,
  selectedId,
  onSelectId,
  onRefresh,
}: {
  items: TransferQuarantineItem[];
  loading: boolean;
  selectedId: string | null;
  onSelectId: (id: string | null) => void;
  onRefresh: () => Promise<void>;
}) {
  const { user } = useAuth();
  const toast = useToast();

  const [statusFilter, setStatusFilter] = useState<QuarantineFilter>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [justification, setJustification] = useState('');
  const [urgentOverride, setUrgentOverride] = useState(false);
  const [submittingAction, setSubmittingAction] = useState<QuarantineReviewAction | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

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

  const canApproveSelected = Boolean(
    selectedItem &&
      selectedItem.status === 'pending_review' &&
      hasApproverRole &&
      !isSelfSubmitter
  );

  const handleReviewAction = async (action: QuarantineReviewAction) => {
    if (!selectedItem) return;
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

    setSubmittingAction(action);
    try {
      await apiRequest<unknown>(
        `/api/v4/transfer/quarantine/${encodeURIComponent(selectedItem.id)}/review`,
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
          ? 'approved and released'
          : action === 'remediate'
            ? 'marked remediated'
            : 'rejected';
      toast.success(`Transfer "${selectedItem.filename}" ${actionLabel}.`);
      setJustification('');
      setUrgentOverride(false);
      await onRefresh();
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
      a.download = item.filename || `released-${item.id}.bin`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast.success(`Downloaded released file "${item.filename}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to download released file');
    } finally {
      setDownloadingId(null);
    }
  };

  const filterButtons: Array<{ id: QuarantineFilter; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'pending_review', label: 'Pending Review' },
    { id: 'approved_released', label: 'Approved & Released' },
    { id: 'rejected', label: 'Rejected' },
    { id: 'remediated', label: 'Remediated' },
    { id: 'expired', label: 'Expired' },
  ];

  return (
    <div className="space-y-4">
      {/* Filter & Search Bar */}
      <div className="g-surface p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {filterButtons.map((btn) => {
            const active = statusFilter === btn.id;
            return (
              <button
                key={btn.id}
                type="button"
                onClick={() => setStatusFilter(btn.id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[var(--radius-sm)] border text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-accent)] font-semibold'
                    : 'border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)]'
                }`}
              >
                <span>{btn.label}</span>
                <span className="px-1.5 py-0.25 rounded-[var(--radius-xs)] bg-[var(--color-paper-2)] border border-[var(--color-rule)] text-[10px] tabular-nums text-[var(--color-muted)]">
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
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[var(--verdict-suspicious)]" strokeWidth={1.75} />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                  Held Cross-Domain Transfers
                </h2>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Transfers awaiting two-person Separation of Duties approval, remediation, or release.
                </p>
              </div>
            </div>
            <span className="text-[11px] font-mono text-[var(--color-muted)] tabular-nums">
              {filteredItems.length} / {items.length}
            </span>
          </div>

          {loading && items.length === 0 ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading quarantine queue…
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="p-8 text-center space-y-1.5">
              <ShieldCheck className="w-7 h-7 mx-auto text-[var(--verdict-safe)]" strokeWidth={1.5} />
              <p className="text-xs font-medium text-[var(--color-ink)]">
                No quarantined transfers match this filter.
              </p>
              <p className="text-[11px] text-[var(--color-muted)]">
                Held high-to-low releases, encrypted archives, or DLP violations will appear here for human review.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {filteredItems.map((item) => {
                const isSelected = selectedItem?.id === item.id;
                const dirMeta = getDirectionBadgeMeta(item.direction);
                const DirIcon = dirMeta.Icon;
                const statusMeta = getQuarantineStatusMeta(item.status);
                const selfOwned =
                  Boolean(currentUsername) &&
                  currentUsername.toLowerCase() === item.submitter.toLowerCase();

                return (
                  <div
                    key={item.id}
                    onClick={() => onSelectId(item.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectId(item.id);
                      }
                    }}
                    className={`p-3.5 transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-[var(--color-accent-soft)] border-l-2 border-l-[var(--color-accent)]'
                        : 'hover:bg-[var(--color-paper-3)] border-l-2 border-l-transparent'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <FileText className="w-3.5 h-3.5 text-[var(--color-ink-2)] shrink-0" strokeWidth={1.75} />
                          <span className="text-xs font-semibold text-[var(--color-ink)] break-all">
                            {item.filename}
                          </span>
                          {item.urgent && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[10px] font-bold uppercase tracking-[0.05em] text-[var(--verdict-critical)]">
                              <AlertTriangle className="w-2.5 h-2.5" strokeWidth={2} />
                              Urgent
                            </span>
                          )}
                          <span
                            className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${dirMeta.className}`}
                          >
                            <DirIcon className="w-2.5 h-2.5" strokeWidth={2} />
                            {dirMeta.label}
                          </span>
                          <span
                            className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${statusMeta.className}`}
                          >
                            {statusMeta.label}
                          </span>
                        </div>

                        {/* Domain & Classification Flow */}
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--color-ink-2)]">
                          <span className="inline-flex items-center gap-1 font-mono">
                            <span>{item.source_domain}</span>
                            <ArrowRight className="w-3 h-3 text-[var(--color-muted)]" strokeWidth={1.75} />
                            <span>{item.target_domain}</span>
                          </span>
                          <span className="text-[var(--color-rule-strong)]">·</span>
                          <span className="inline-flex items-center gap-1 font-mono font-medium">
                            <span>{item.classification}</span>
                            <ArrowRight className="w-3 h-3 text-[var(--color-muted)]" strokeWidth={1.75} />
                            <span>{item.target_classification}</span>
                          </span>
                        </div>

                        {/* Submitter, Retention & Expiry */}
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--color-muted)]">
                          <span>
                            Submitter:{' '}
                            <span className="font-mono text-[var(--color-ink-2)]">
                              {item.submitter}
                            </span>
                            {selfOwned && (
                              <span className="ml-1 text-[10px] text-[var(--verdict-suspicious)] font-semibold">
                                (you)
                              </span>
                            )}
                          </span>
                          {item.size_bytes > 0 && <span>{bytesToSize(item.size_bytes)}</span>}
                          {item.retention_purpose && (
                            <span>Retention: {item.retention_purpose}</span>
                          )}
                          {item.expires_at && (
                            <span className="inline-flex items-center gap-1">
                              <Clock className="w-3 h-3" strokeWidth={1.75} />
                              Expires {formatRelativeTime(item.expires_at)}
                            </span>
                          )}
                        </div>

                        {/* Reason Chips */}
                        {item.reasons.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1 pt-1">
                            {item.reasons.map((reason) => (
                              <span
                                key={reason}
                                className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] font-mono text-[10px] text-[var(--color-ink-2)]"
                              >
                                {reason}
                              </span>
                            ))}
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
        </section>

        {/* Separation of Duties Review Panel */}
        <aside className="xl:col-span-5 g-surface overflow-hidden xl:sticky xl:top-4">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <UserCheck className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                  Separation of Duties Review Panel
                </h2>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Two-person cryptographic audit gate for quarantined transfers.
                </p>
              </div>
            </div>
          </div>

          {!selectedItem ? (
            <div className="p-6 text-center text-xs text-[var(--color-muted)]">
              Select a quarantined transfer on the left to inspect provenance and record a review decision.
            </div>
          ) : (
            <div className="p-4 space-y-4">
              {/* Metadata Summary */}
              <div className="g-surface-inset p-3 space-y-2 text-xs">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[var(--color-ink)] break-all">
                      {selectedItem.filename}
                    </div>
                    <div className="text-[11px] font-mono text-[var(--color-muted)] mt-0.5">
                      ID: {selectedItem.id}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold shrink-0 ${
                      getQuarantineStatusMeta(selectedItem.status).className
                    }`}
                  >
                    {getQuarantineStatusMeta(selectedItem.status).label}
                  </span>
                </div>

                <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 pt-2 border-t border-[var(--color-rule)] text-[11px]">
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
                    <dt className="text-[var(--color-muted)]">Policy / Profile</dt>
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
                    <dt className="text-[var(--color-muted)]">Retention Purpose</dt>
                    <dd className="text-[var(--color-ink)]">{selectedItem.retention_purpose || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Retention Expiry</dt>
                    <dd className="text-[var(--color-ink)]">
                      {selectedItem.expires_at ? formatTimestamp(selectedItem.expires_at) : '—'}
                    </dd>
                  </div>
                </dl>

                {(selectedItem.reasons.length > 0 || selectedItem.reason_details.length > 0) && (
                  <div className="pt-2 border-t border-[var(--color-rule)] space-y-1.5">
                    <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                      Hold Reasons
                    </div>
                    {selectedItem.reasons.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {selectedItem.reasons.map((r) => (
                          <span
                            key={r}
                            className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] font-mono text-[10px] text-[var(--verdict-suspicious)]"
                          >
                            {r}
                          </span>
                        ))}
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
                <div className="space-y-3">
                  {/* Separation of Duties Enforcement Notice */}
                  {isSelfSubmitter && (
                    <div
                      role="alert"
                      className="flex items-start gap-2.5 p-3 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-xs text-[var(--verdict-critical)]"
                    >
                      <Lock className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={2} />
                      <div className="space-y-0.5">
                        <div className="font-semibold">
                          Separation of Duties: Submitter cannot self-approve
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
                        <div className="font-semibold">Reviewer Authorization Required</div>
                        <p className="text-[11px] opacity-90">
                          Only accounts with <span className="font-mono">approver</span> or{' '}
                          <span className="font-mono">admin</span> privileges may approve, remediate, or reject quarantined transfers.
                        </p>
                      </div>
                    </div>
                  )}

                  {/* Justification */}
                  <div className="space-y-1">
                    <label
                      htmlFor="quarantine-justification"
                      className="block text-xs font-medium text-[var(--color-ink-2)]"
                    >
                      Audit Justification <span className="text-[var(--verdict-critical)]">*</span>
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

                  {/* Urgent / Out-of-Hours Override */}
                  <label className="flex items-start gap-2 text-xs text-[var(--color-ink-2)] cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={urgentOverride}
                      onChange={(e) => setUrgentOverride(e.target.checked)}
                      disabled={!hasApproverRole || isSelfSubmitter}
                      className="mt-0.5 rounded border-[var(--color-rule-strong)] accent-[var(--color-accent)]"
                    />
                    <span>
                      <span className="font-medium text-[var(--color-ink)]">
                        Urgent / Out-of-Hours Override
                      </span>
                      <span className="block text-[11px] text-[var(--color-muted)]">
                        Flags audit trail for expedited post-release security officer attestation.
                      </span>
                    </span>
                  </label>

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
                      Approve &amp; Release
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
                      Mark Remediated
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
                <div className="space-y-3">
                  {/* Completed Review Audit Record */}
                  <div className="g-surface-inset p-3 space-y-1.5 text-xs">
                    <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                      Recorded Review Decision
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span>
                        Reviewer:{' '}
                        <span className="font-mono font-semibold text-[var(--color-ink)]">
                          {selectedItem.reviewed_by ?? '—'}
                        </span>
                      </span>
                      <span className="text-[var(--color-muted)]">
                        {selectedItem.reviewed_at ? formatTimestamp(selectedItem.reviewed_at) : '—'}
                      </span>
                    </div>
                    {selectedItem.urgent_override && (
                      <div className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[10px] font-semibold text-[var(--verdict-suspicious)]">
                        Urgent / Out-of-Hours Override Logged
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
                      Download Released File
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
  policies,
  loadingPolicies,
  gatekeeperProfiles,
  classificationOptions,
  defaultClassification,
  onRefreshPolicies,
  onTransferSubmitted,
  onOpenQuarantineItem,
}: {
  policies: DirectionalPolicy[];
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

  const applyPolicyPreset = (policy: DirectionalPolicy) => {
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
      fd.append('urgent', urgent ? 'true' : 'false');

      const headers: Record<string, string> = {};
      if (idempotencyKey.trim()) {
        headers['Idempotency-Key'] = idempotencyKey.trim();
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
      {/* Directional Policies Grid */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <ArrowLeftRight className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Directional Transfer Policies
              </h2>
              <p className="text-[11px] text-[var(--color-muted)]">
                Enforce one-way diode semantics, bi-directional human approval gates, Deep CDR, and Proactive DLP.
              </p>
            </div>
          </div>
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
          <div className="p-4 grid grid-cols-1 md:grid-cols-3 gap-3">
            {policies.map((policy) => {
              const isSelected = policyName === policy.name;
              const isOneWay = policy.allow_low_to_high && !policy.allow_high_to_low;
              const srcLabel = policy.source_domain || 'SOURCE';
              const dstLabel = policy.target_domain || 'TARGET';
              const arrowLabel = isOneWay
                ? `${srcLabel} → ${dstLabel} (One-Way)`
                : policy.allow_low_to_high && policy.allow_high_to_low
                  ? `${srcLabel} ⇄ ${dstLabel} (Bi-Directional)`
                  : policy.allow_lateral
                    ? `${srcLabel} ↔ ${dstLabel} (Lateral Only)`
                    : `${srcLabel} × ${dstLabel} (Restricted)`;

              return (
                <div
                  key={policy.name}
                  className={`p-3.5 rounded-[var(--radius-md)] border flex flex-col justify-between gap-3 transition-colors ${
                    isSelected
                      ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)]'
                      : 'border-[var(--color-rule)] bg-[var(--color-paper-inset)]'
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="font-mono text-xs font-semibold text-[var(--color-ink)]">
                        {policy.name}
                      </div>
                      {policy.is_builtin && (
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[10px] font-medium text-[var(--color-muted)]">
                          Built-in
                        </span>
                      )}
                    </div>

                    {/* Visual Directional Arrow Banner */}
                    <div
                      className={`px-2.5 py-1.5 rounded-[var(--radius-sm)] border font-mono text-[11px] font-semibold flex items-center gap-1.5 ${
                        isOneWay
                          ? 'border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[var(--color-teal)]'
                          : 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
                      }`}
                    >
                      {isOneWay ? (
                        <ArrowUpRight className="w-3.5 h-3.5 shrink-0" strokeWidth={2} />
                      ) : (
                        <ArrowLeftRight className="w-3.5 h-3.5 shrink-0" strokeWidth={2} />
                      )}
                      <span className="truncate">{arrowLabel}</span>
                    </div>

                    <p className="text-[11px] text-[var(--color-ink-2)] leading-relaxed">
                      {policy.description}
                    </p>

                    {/* Real Server-Enforced Control Badges */}
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {policy.require_human_approval_high_to_low && (
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[10px] font-semibold text-[var(--verdict-suspicious)]">
                          High→Low Approval
                        </span>
                      )}
                      {policy.require_human_approval_low_to_high && (
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[10px] font-semibold text-[var(--verdict-suspicious)]">
                          Low→High Approval
                        </span>
                      )}
                      {policy.require_cdr_before_release && (
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[10px] font-semibold text-[var(--color-teal)]">
                          Deep CDR
                        </span>
                      )}
                      {policy.require_dlp_clean && (
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[10px] font-semibold text-[var(--verdict-info)]">
                          Proactive DLP
                        </span>
                      )}
                      {!policy.allow_high_to_low && (
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[10px] font-semibold text-[var(--verdict-critical)]">
                          Blocks High→Low
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-[var(--color-rule)]">
                    <span className="text-[10px] font-mono text-[var(--color-muted)]">
                      Max target: {policy.max_target_classification || 'Unbounded'}
                    </span>
                    <button
                      type="button"
                      onClick={() => applyPolicyPreset(policy)}
                      className="g-btn-secondary h-7 px-2.5 text-[11px]"
                    >
                      {isSelected ? 'Selected' : 'Use Policy'}
                    </button>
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
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <Send className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                  Submit Controlled Transfer
                </h2>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Evaluates directional policy rules and the 5-stage Gatekeeper pipeline atomically with idempotency protection.
                </p>
              </div>
            </div>
          </div>

          <div className="p-4 space-y-4">
            {/* Payload Source Mode */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="text-xs font-medium text-[var(--color-ink-2)]">Transfer Payload</span>
                <div className="inline-flex rounded-[var(--radius-sm)] border border-[var(--color-rule)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setInputMode('upload')}
                    className={`px-2.5 py-1 text-[11px] font-medium cursor-pointer ${
                      inputMode === 'upload'
                        ? 'bg-[var(--color-accent)] text-[var(--color-accent-ink)]'
                        : 'bg-[var(--color-paper-inset)] text-[var(--color-ink-2)]'
                    }`}
                  >
                    Upload File
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('paste')}
                    className={`px-2.5 py-1 text-[11px] font-medium cursor-pointer ${
                      inputMode === 'paste'
                        ? 'bg-[var(--color-accent)] text-[var(--color-accent-ink)]'
                        : 'bg-[var(--color-paper-inset)] text-[var(--color-ink-2)]'
                    }`}
                  >
                    Paste Text
                  </button>
                </div>
              </div>

              {inputMode === 'upload' ? (
                <div className="g-surface-inset p-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2 min-w-0">
                    <Upload className="w-4 h-4 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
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
                      Choose File
                    </button>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-[var(--color-muted)]">Quick samples:</span>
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
                    value={pasteFilename}
                    onChange={(e) => setPasteFilename(e.target.value)}
                    placeholder="Filename (e.g. briefing.txt)"
                    className="g-input font-mono text-xs"
                  />
                  <textarea
                    rows={4}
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
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Directional Policy
                </label>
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
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Gatekeeper Profile
                </label>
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
              </div>
            </div>

            {/* Source & Target Domains */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Source Domain
                </label>
                <input
                  type="text"
                  value={sourceDomain}
                  onChange={(e) => setSourceDomain(e.target.value)}
                  placeholder="e.g. corporate-net"
                  className="g-input font-mono text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Target Domain
                </label>
                <input
                  type="text"
                  value={targetDomain}
                  onChange={(e) => setTargetDomain(e.target.value)}
                  placeholder="e.g. secret-enclave"
                  className="g-input font-mono text-xs"
                />
              </div>
            </div>

            {/* Source & Target Classification */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Source Classification
                </label>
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
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Target Classification
                </label>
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
              </div>
            </div>

            {/* Idempotency-Key & Callback URL */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Idempotency-Key Header (Optional)
                </label>
                <div className="flex items-center gap-1.5">
                  <input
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

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Callback URL (Optional)
                </label>
                <input
                  type="text"
                  value={callbackUrl}
                  onChange={(e) => setCallbackUrl(e.target.value)}
                  placeholder="https://workflow.agency.internal/hooks/transfer"
                  className="g-input font-mono text-xs"
                />
              </div>
            </div>

            {/* Retention Purpose & Urgent Flag */}
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
              <div className="sm:col-span-8 space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Retention Purpose
                </label>
                <input
                  type="text"
                  value={retentionPurpose}
                  onChange={(e) => setRetentionPurpose(e.target.value)}
                  placeholder="Statutory or mission retention justification"
                  className="g-input text-xs"
                />
              </div>
              <div className="sm:col-span-4 pb-1">
                <label className="flex items-center gap-2 text-xs text-[var(--color-ink)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={urgent}
                    onChange={(e) => setUrgent(e.target.checked)}
                    className="rounded border-[var(--color-rule-strong)] accent-[var(--color-accent)]"
                  />
                  <span className="font-medium">Mark Urgent Priority</span>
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
                Submit Controlled Transfer
              </button>
            </div>
          </div>
        </form>

        {/* Immediate Outcome Breakdown */}
        <section className="xl:col-span-5 g-surface overflow-hidden">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <FileCheck2 className="w-4 h-4 text-[var(--color-teal)]" strokeWidth={1.75} />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                  Transfer Gate Outcome
                </h2>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Directional check and Gatekeeper stage breakdown.
                </p>
              </div>
            </div>
          </div>

          {!outcome ? (
            <div className="p-6 text-center text-xs text-[var(--color-muted)] space-y-1.5">
              <Shield className="w-7 h-7 mx-auto text-[var(--color-muted)]" strokeWidth={1.5} />
              <p>Submit a controlled transfer to inspect immediate release vs. quarantine verdict.</p>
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
                  <div className="text-xs font-bold uppercase tracking-[0.05em]">
                    Outcome: {outcome.outcome}
                  </div>
                  <div className="text-[11px] font-mono">
                    {outcome.filename} · {outcome.direction}
                  </div>
                  {outcome.idempotent_replay && (
                    <div className="text-[10px] font-semibold">
                      Idempotent Replay (returned cached decision)
                    </div>
                  )}
                </div>
                {outcome.quarantine_id && (
                  <button
                    type="button"
                    onClick={() => onOpenQuarantineItem(outcome.quarantine_id ?? '')}
                    className="g-btn-secondary h-7 px-2 text-[11px] shrink-0"
                  >
                    Inspect Queue →
                  </button>
                )}
              </div>

              {/* Quarantine ID & Summary */}
              <dl className="g-surface-inset p-3 grid grid-cols-2 gap-2 text-[11px]">
                <div>
                  <dt className="text-[var(--color-muted)]">Quarantine ID</dt>
                  <dd className="font-mono text-[var(--color-ink)]">
                    {outcome.quarantine_id ?? 'None (Released)'}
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
                  <dt className="text-[var(--color-muted)]">Sanitized / Redacted</dt>
                  <dd className="font-mono text-[var(--color-ink)]">
                    {outcome.sanitized ? 'CDR Yes' : 'CDR No'} ·{' '}
                    {outcome.redacted ? 'DLP Redacted' : 'No Redaction'}
                  </dd>
                </div>
              </dl>

              {outcome.reasons.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                    Policy &amp; Gatekeeper Reasons
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {outcome.reasons.map((r) => (
                      <span
                        key={r}
                        className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] font-mono text-[10px] text-[var(--color-ink-2)]"
                      >
                        {r}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Stage Breakdown */}
              {outcome.stages.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                    Stage Breakdown
                  </div>
                  <div className="space-y-1">
                    {outcome.stages.map((st, idx) => (
                      <div
                        key={`${st.stage}-${idx}`}
                        className="g-surface-inset px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <span className="font-mono font-semibold text-[var(--color-ink)]">
                            {st.stage}
                          </span>
                          {st.detail && (
                            <span className="ml-2 text-[var(--color-muted)]">{st.detail}</span>
                          )}
                        </div>
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] font-mono text-[10px] uppercase text-[var(--color-ink-2)] shrink-0">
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
                  onClick={() => downloadBase64File(outcome.output_base64 ?? '', outcome.filename)}
                  className="g-btn-secondary w-full"
                >
                  <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Download Sanitized / Released Output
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
}: {
  shares: ExternalShare[];
  loadingShares: boolean;
  gatekeeperProfiles: GatekeeperProfileOption[];
  onRefreshShares: () => Promise<void>;
}) {
  const toast = useToast();

  const [entityName, setEntityName] = useState('');
  const [folderLabel, setFolderLabel] = useState('');
  const [mode, setMode] = useState<ShareMode>('write_only');
  const [gatekeeperProfile, setGatekeeperProfile] = useState('default');
  const [fileSha256, setFileSha256] = useState('');
  const [expiresInHours, setExpiresInHours] = useState('24');
  const [maxUses, setMaxUses] = useState('1');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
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
      {/* One-Time Share Token Callout Banner */}
      {createdBanner && (
        <div
          role="status"
          className="p-4 rounded-[var(--radius-md)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-3"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <KeyRound className="w-4 h-4 text-[var(--color-teal)] shrink-0 mt-0.5" strokeWidth={2} />
              <div>
                <h3 className="text-xs font-bold uppercase tracking-[0.05em] text-[var(--color-ink)]">
                  One-Time External Share Token Generated — {createdBanner.entity_name}
                </h3>
                <p className="text-[11px] text-[var(--color-ink-2)] mt-0.5">
                  This token is stored as a one-way cryptographic hash in SQLite and{' '}
                  <strong>will never be shown again</strong>. Copy and transmit it via an approved out-of-band channel now.
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setCreatedBanner(null)}
              className="g-btn-ghost h-7 w-7 p-0"
              aria-label="Dismiss token banner"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.75} />
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
            <div className="g-surface p-2.5 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                  Share Token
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
                Copy Token
              </button>
            </div>

            <div className="g-surface p-2.5 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                  Public Endpoint URL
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
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                  Create External Share / Dropbox
                </h2>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Issue time-bounded, use-limited upload dropboxes or read-only release links.
                </p>
              </div>
            </div>
          </div>

          <div className="p-4 space-y-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                Entity Name <span className="text-[var(--verdict-critical)]">*</span>
              </label>
              <input
                type="text"
                value={entityName}
                onChange={(e) => setEntityName(e.target.value)}
                placeholder="ACME Regulated Entity"
                className="g-input text-xs"
                required
              />
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                Folder / Exchange Label
              </label>
              <input
                type="text"
                value={folderLabel}
                onChange={(e) => setFolderLabel(e.target.value)}
                placeholder="Q4 Compliance Submissions"
                className="g-input text-xs"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Access Mode
                </label>
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as ShareMode)}
                  className="g-input text-xs"
                >
                  <option value="write_only">Entity Upload Dropbox (write_only)</option>
                  <option value="read_only">Download Share (read_only)</option>
                  <option value="read_write">Bi-Directional Share (read_write)</option>
                </select>
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Gatekeeper Profile
                </label>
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
              </div>
            </div>

            {(mode === 'read_only' || mode === 'read_write') && (
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  File SHA-256 {mode === 'read_only' && <span className="text-[var(--verdict-critical)]">*</span>}
                </label>
                <input
                  type="text"
                  value={fileSha256}
                  onChange={(e) => setFileSha256(e.target.value)}
                  placeholder="64-character hex digest of file to share"
                  className="g-input font-mono text-xs"
                />
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Expires In (Hours)
                </label>
                <input
                  type="number"
                  min={1}
                  max={8760}
                  value={expiresInHours}
                  onChange={(e) => setExpiresInHours(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Max Uses (1 = One-Time)
                </label>
                <input
                  type="number"
                  min={1}
                  max={10000}
                  value={maxUses}
                  onChange={(e) => setMaxUses(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </div>
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                Optional Passphrase
              </label>
              <div className="relative">
                <input
                  type={showPassphrase ? 'text' : 'password'}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Leave blank for token-only access"
                  className="g-input pr-9 text-xs"
                />
                <button
                  type="button"
                  onClick={() => setShowPassphrase((v) => !v)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                >
                  {showPassphrase ? (
                    <EyeOff className="w-3.5 h-3.5" strokeWidth={1.75} />
                  ) : (
                    <Eye className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Retention (Days)
                </label>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </div>
              <div className="col-span-2 space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Retention Purpose
                </label>
                <input
                  type="text"
                  value={retentionPurpose}
                  onChange={(e) => setRetentionPurpose(e.target.value)}
                  placeholder="Audit / regulatory basis"
                  className="g-input text-xs"
                />
              </div>
            </div>

            <button type="submit" disabled={creating} className="g-btn-primary w-full mt-1">
              {creating ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
              ) : (
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              )}
              Create External Share &amp; Generate Token
            </button>
          </div>
        </form>

        {/* Active & Revoked Shares List */}
        <section className="xl:col-span-7 g-surface overflow-hidden">
          <div className="g-panel-header bg-[var(--color-paper-inset)] flex-wrap">
            <div className="flex items-center gap-2">
              <FolderOpen className="w-4 h-4 text-[var(--color-teal)]" strokeWidth={1.75} />
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                  Issued External Shares &amp; Dropboxes
                </h2>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Monitor usage counters, expiry windows, passphrase locks, and entity uploads.
                </p>
              </div>
            </div>

            <div className="flex items-center gap-1.5">
              {(['all', 'active', 'revoked'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setStatusFilter(f)}
                  className={`px-2 py-1 rounded-[var(--radius-xs)] text-[11px] font-medium capitalize cursor-pointer border ${
                    statusFilter === f
                      ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-accent)]'
                      : 'border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[var(--color-ink-2)]'
                  }`}
                >
                  {f}
                </button>
              ))}
              <button
                type="button"
                onClick={() => void onRefreshShares()}
                disabled={loadingShares}
                className="g-btn-secondary h-7 px-2 text-[11px]"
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
              No external shares found for this filter.
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {filteredShares.map((share) => {
                const modeMeta = getShareModeMeta(share.mode);
                const expired = isTimestampExpired(share.expires_at);
                const exhausted =
                  share.max_uses !== null && share.max_uses > 0 && share.use_count >= share.max_uses;
                const inactive = share.revoked || expired || exhausted;
                const usagePct =
                  share.max_uses !== null && share.max_uses > 0
                    ? Math.min(100, (share.use_count / share.max_uses) * 100)
                    : 0;

                return (
                  <div key={share.id} className="p-4 space-y-2.5">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-semibold text-[var(--color-ink)]">
                            {share.entity_name}
                          </span>
                          <span className="text-[11px] text-[var(--color-muted)]">·</span>
                          <span className="text-xs text-[var(--color-ink-2)]">
                            {share.folder_label}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${modeMeta.className}`}
                          >
                            {modeMeta.label}
                          </span>
                          {share.has_passphrase && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[10px] font-medium text-[var(--color-ink-2)]">
                              <Lock className="w-2.5 h-2.5" strokeWidth={2} />
                              Passphrase
                            </span>
                          )}
                          {share.revoked ? (
                            <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[10px] font-semibold text-[var(--verdict-critical)]">
                              Revoked
                            </span>
                          ) : expired ? (
                            <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[10px] font-semibold text-[var(--verdict-suspicious)]">
                              Expired
                            </span>
                          ) : exhausted ? (
                            <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[10px] font-semibold text-[var(--color-muted)]">
                              Exhausted
                            </span>
                          ) : (
                            <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[10px] font-semibold text-[var(--verdict-safe)]">
                              Active
                            </span>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--color-muted)]">
                          <span className="font-mono">ID: {share.id}</span>
                          <span className="font-mono">Profile: {share.profile_name}</span>
                          <span>
                            Expires:{' '}
                            <span className="text-[var(--color-ink-2)]">
                              {share.expires_at ? formatTimestamp(share.expires_at) : '—'}
                            </span>
                          </span>
                          <span>
                            Retention: {share.retention_days}d ({share.retention_purpose})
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
                      <div className="flex-1 h-1.5 rounded-full bg-[var(--color-paper-inset)] border border-[var(--color-rule)] overflow-hidden">
                        <div
                          className={`h-full transition-all ${
                            inactive ? 'bg-[var(--color-muted)]' : 'bg-[var(--color-accent)]'
                          }`}
                          style={{ width: `${usagePct}%` }}
                        />
                      </div>
                      {share.file_sha256 && (
                        <span
                          className="font-mono text-[10px] text-[var(--color-muted)] shrink-0"
                          title={share.file_sha256}
                        >
                          File: {truncateHash(share.file_sha256, 12)}
                        </span>
                      )}
                    </div>

                    {/* Uploaded Files List */}
                    {share.uploaded_files.length > 0 && (
                      <div className="g-surface-inset p-2.5 space-y-1">
                        <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                          Uploaded Files ({share.uploaded_files.length})
                        </div>
                        <div className="space-y-1">
                          {share.uploaded_files.map((uf, idx) => (
                            <div
                              key={`${uf.sha256}-${idx}`}
                              className="flex flex-wrap items-center justify-between gap-2 text-[11px]"
                            >
                              <div className="flex items-center gap-1.5 min-w-0">
                                <FileText className="w-3 h-3 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
                                <span className="font-mono text-[var(--color-ink)] truncate">
                                  {uf.filename}
                                </span>
                                <span className="text-[var(--color-muted)]">
                                  ({bytesToSize(uf.size_bytes)})
                                </span>
                              </div>
                              <div className="flex items-center gap-2 font-mono text-[10px] text-[var(--color-muted)]">
                                <span>{truncateHash(uf.sha256, 12)}</span>
                                <span className="px-1.5 py-0.25 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[var(--color-ink-2)]">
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
        </section>
      </div>
    </div>
  );
}

// ============================================================================
// Tab 4: Watched Folders, TOTP MFA & Enterprise Identity (OIDC/SSO & AD/LDAP)
// ============================================================================

function IdentityAndConnectorsTab({
  isAdmin,
  policies,
  gatekeeperProfiles,
  classificationOptions,
  defaultClassification,
}: {
  isAdmin: boolean;
  policies: DirectionalPolicy[];
  gatekeeperProfiles: GatekeeperProfileOption[];
  classificationOptions: string[];
  defaultClassification: string;
}) {
  const toast = useToast();

  // ---- Section A: Self-Service TOTP MFA ----
  const [mfaStatus, setMfaStatus] = useState<MfaStatus | null>(null);
  const [loadingMfa, setLoadingMfa] = useState(false);
  const [enrollingMfa, setEnrollingMfa] = useState(false);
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

  // ---- Section C: OIDC / SSO Providers & AD/LDAP Directory (Admin) ----
  const [ssoProviders, setSsoProviders] = useState<OidcProviderConfig[]>([]);
  const [loadingSso, setLoadingSso] = useState(false);
  const [ssoDraft, setSsoDraft] = useState<OidcProviderConfig>(() => makeEmptyOidcDraft());
  const [ssoScopesText, setSsoScopesText] = useState('openid, profile, email, groups');
  const [ssoRoleRows, setSsoRoleRows] = useState<KeyValueMappingRow[]>([]);
  const [ssoClearanceRows, setSsoClearanceRows] = useState<KeyValueMappingRow[]>([]);
  const [savingSso, setSavingSso] = useState(false);
  const [deletingSsoId, setDeletingSsoId] = useState<string | null>(null);

  const [directoryConfig, setDirectoryConfig] = useState<DirectoryConfig>({
    ...EMPTY_DIRECTORY_CONFIG,
  });
  const [dirRoleRows, setDirRoleRows] = useState<KeyValueMappingRow[]>([]);
  const [dirClearanceRows, setDirClearanceRows] = useState<KeyValueMappingRow[]>([]);
  const [loadingDirectory, setLoadingDirectory] = useState(false);
  const [savingDirectory, setSavingDirectory] = useState(false);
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

  const loadDirectoryConfig = useCallback(async () => {
    if (!isAdmin) return;
    setLoadingDirectory(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/directory');
      const normalized = normalizeDirectoryConfig(raw);
      setDirectoryConfig(normalized);
      setDirRoleRows(roleMappingsToRows(normalized.role_mappings));
      setDirClearanceRows(clearanceMappingsToRows(normalized.clearance_mappings));
      setSectionError(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : 'Failed loading directory config');
    } finally {
      setLoadingDirectory(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadMfaStatus();
    if (isAdmin) {
      void loadConnectors();
      void loadSsoProviders();
      void loadDirectoryConfig();
    }
  }, [isAdmin, loadMfaStatus, loadConnectors, loadSsoProviders, loadDirectoryConfig]);

  // ---- Section A Handlers ----
  const handleEnrollMfa = async () => {
    setEnrollingMfa(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/mfa/enroll', { method: 'POST', body: {} });
      const o = asRecord(raw);
      const enrolled: MfaEnrollResponse = {
        secret: asString(o.secret_b32, asString(o.secret, asString(o.base32_secret, ''))),
        otpauth_uri: asString(o.otpauth_uri, asString(o.uri, '')),
        recovery_codes: asStringArray(o.recovery_codes),
      };
      setEnrollment(enrolled);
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
    if (!trimmed) {
      toast.error('Enter a current 6-digit TOTP code or recovery code to disable MFA.');
      return;
    }
    setDisablingMfa(true);
    try {
      const digitsOnly = trimmed.replace(/\s+/g, '');
      const body = /^\d{6}$/.test(digitsOnly)
        ? { totp_code: digitsOnly }
        : { recovery_code: trimmed };
      await apiRequest<unknown>('/api/v4/auth/mfa/disable', {
        method: 'POST',
        body,
      });
      toast.success('TOTP MFA has been disabled for your account.');
      setDisableCode('');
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
    const cleanId = connectorDraft.id.trim().toLowerCase();
    if (!cleanId || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleanId)) {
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
    setSsoDraft({ ...provider });
    setSsoScopesText(provider.scopes.join(', '));
    setSsoRoleRows(roleMappingsToRows(provider.role_mappings));
    setSsoClearanceRows(clearanceMappingsToRows(provider.clearance_mappings));
  };

  const resetSsoDraft = () => {
    setSsoDraft(makeEmptyOidcDraft());
    setSsoScopesText('openid, profile, email, groups');
    setSsoRoleRows([]);
    setSsoClearanceRows([]);
  };

  const handleSaveSsoProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanId = ssoDraft.id.trim().toLowerCase();
    if (!cleanId || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cleanId)) {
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

      const payload: OidcProviderConfig = {
        ...ssoDraft,
        id: cleanId,
        name: ssoDraft.name.trim() || cleanId,
        kind: ssoDraft.kind || 'oidc',
        scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email'],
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

  const handleSaveDirectory = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingDirectory(true);
    try {
      const payload: DirectoryConfig = {
        ...directoryConfig,
        role_mappings: rowsToRoleMappings(dirRoleRows),
        clearance_mappings: rowsToClearanceMappings(dirClearanceRows),
      };
      await apiRequest<unknown>('/api/v4/auth/directory', {
        method: 'PUT',
        body: payload,
      });
      toast.success('Saved AD/LDAP directory sync configuration.');
      await loadDirectoryConfig();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save directory configuration');
    } finally {
      setSavingDirectory(false);
    }
  };

  return (
    <div className="space-y-6">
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
                void loadDirectoryConfig();
              }
            }}
            className="g-btn-secondary h-7 px-2 text-[11px]"
          >
            Retry
          </button>
        </div>
      )}
      {/* ================================================================== */}
      {/* Section A: Self-Service TOTP MFA                                   */}
      {/* ================================================================== */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Section A — Self-Service TOTP Multi-Factor Authentication
              </h2>
              <p className="text-[11px] text-[var(--color-muted)]">
                Air-gap RFC 6238 TOTP enrollment with offline recovery codes (zero external QR services).
              </p>
            </div>
          </div>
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
        </div>

        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 g-surface-inset p-3.5">
            <div className="flex items-center gap-3">
              {mfaStatus?.enabled ? (
                <ShieldCheck className="w-6 h-6 text-[var(--verdict-safe)] shrink-0" strokeWidth={1.75} />
              ) : (
                <ShieldAlert className="w-6 h-6 text-[var(--verdict-suspicious)] shrink-0" strokeWidth={1.75} />
              )}
              <div className="space-y-0.5">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-semibold text-[var(--color-ink)]">
                    {mfaStatus?.enabled
                      ? 'TOTP MFA Enabled'
                      : mfaStatus?.enrolled
                        ? 'TOTP Enrolled (Verification Pending)'
                        : 'TOTP MFA Not Enrolled'}
                  </span>
                  <span
                    className={`px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                      mfaStatus?.enabled
                        ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                        : 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
                    }`}
                  >
                    {mfaStatus?.enabled ? 'Protected' : 'Unprotected'}
                  </span>
                </div>
                <div className="text-[11px] text-[var(--color-muted)] flex flex-wrap gap-x-3 gap-y-0.5">
                  <span>
                    Remaining recovery codes:{' '}
                    <span className="font-mono font-semibold text-[var(--color-ink)] tabular-nums">
                      {mfaStatus?.remaining_recovery_codes ?? 0}
                    </span>
                  </span>
                  {mfaStatus?.enrolled_at && (
                    <span>Enrolled: {formatTimestamp(mfaStatus.enrolled_at)}</span>
                  )}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2">
              {!mfaStatus?.enabled && (
                <button
                  type="button"
                  onClick={() => void handleEnrollMfa()}
                  disabled={enrollingMfa}
                  className="g-btn-primary h-8 text-xs"
                >
                  {enrollingMfa ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <KeyRound className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  {mfaStatus?.enrolled ? 'Re-Enroll TOTP Secret' : 'Enroll TOTP MFA'}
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

          {/* Enrollment Material (Base32 Secret, otpauth:// URI, Recovery Codes) */}
          {enrollment && (
            <div className="p-4 rounded-[var(--radius-md)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-bold text-[var(--color-ink)]">
                  Step 1 — Save Secret &amp; One-Time Recovery Codes Offline
                </div>
                <span className="text-[10px] font-mono text-[var(--color-teal)]">
                  Air-Gap Manual Provisioning
                </span>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                <div className="g-surface p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                      Base32 Secret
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

                <div className="g-surface p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                      otpauth:// Provisioning URI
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
                <div className="g-surface p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-muted)]">
                      One-Time Recovery Codes (Shown Once)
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
                      Copy All Codes
                    </button>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                    {enrollment.recovery_codes.map((code) => (
                      <div
                        key={code}
                        className="px-2 py-1 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] font-mono text-xs text-center text-[var(--color-ink)]"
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
              className="g-surface-inset p-3.5 flex flex-wrap items-end gap-3"
            >
              <div className="flex-1 min-w-[200px] space-y-1">
                <label className="block text-xs font-medium text-[var(--color-ink-2)]">
                  Step 2 — Verify 6-Digit Authenticator Code
                </label>
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value.replace(/[^0-9]/g, ''))}
                  placeholder="000000"
                  className="g-input font-mono text-sm tracking-[0.2em] max-w-[180px]"
                />
              </div>
              <button type="submit" disabled={verifyingMfa} className="g-btn-primary h-9">
                {verifyingMfa ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Verify &amp; Activate MFA
              </button>
            </form>
          )}

          {/* Disable MFA Confirmation Form */}
          {showDisableForm && (
            <form
              onSubmit={(e) => void handleDisableMfa(e)}
              className="p-3.5 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] flex flex-wrap items-end gap-3"
            >
              <div className="flex-1 min-w-[220px] space-y-1">
                <label className="block text-xs font-semibold text-[var(--verdict-critical)]">
                  Confirm Disable MFA (Enter current 6-digit code or recovery code)
                </label>
                <input
                  type="text"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                  placeholder="6-digit TOTP or recovery code"
                  className="g-input font-mono text-xs max-w-[260px]"
                />
              </div>
              <div className="flex items-center gap-2">
                <button type="submit" disabled={disablingMfa} className="g-btn-danger h-9">
                  {disablingMfa ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <ShieldOff className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  Confirm Disable
                </button>
                <button
                  type="button"
                  onClick={() => setShowDisableForm(false)}
                  className="g-btn-secondary h-9"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}
        </div>
      </section>

      {/* ================================================================== */}
      {/* Section B: Watched Folder Connectors (Admin-Only)                  */}
      {/* ================================================================== */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <FolderSync className="w-4 h-4 text-[var(--color-teal)]" strokeWidth={1.75} />
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Section B — Watched Folder Connectors
              </h2>
              <p className="text-[11px] text-[var(--color-muted)]">
                Automated confined-root ingestion folders routed through Gatekeeper &amp; directional policies.
              </p>
            </div>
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
            <span>Administrator privileges are required to manage Watched Folder Connectors.</span>
          </div>
        ) : (
          <div className="p-4 grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            {/* Existing Connectors List */}
            <div className="xl:col-span-7 space-y-3">
              {lastSweepResult && (
                <div className="p-3 rounded-[var(--radius-sm)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-[var(--color-ink)]">
                        Last Sweep ({lastSweepResult.connector_id}):
                      </span>{' '}
                      <span className="font-mono text-[var(--color-ink-2)]">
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
                <div className="g-surface-inset p-6 text-center text-xs text-[var(--color-muted)]">
                  No watched folder connectors configured. Create one using the form on the right.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {connectors.map((c) => (
                    <div key={c.id} className="g-surface-inset p-3.5 space-y-2">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-semibold text-[var(--color-ink)]">
                              {c.name}
                            </span>
                            <span className="font-mono text-[11px] text-[var(--color-muted)]">
                              ({c.id})
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                                c.enabled
                                  ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                                  : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] text-[var(--color-muted)]'
                              }`}
                            >
                              {c.enabled ? 'Enabled' : 'Paused'}
                            </span>
                          </div>
                          <div className="text-[11px] font-mono text-[var(--color-ink-2)] mt-1">
                            watch: /{c.watch_subdir} → out: /{c.output_subdir} · quarantine: /
                            {c.quarantine_subdir}
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5">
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
                            Sweep Now
                          </button>
                          <button
                            type="button"
                            onClick={() => setConnectorDraft({ ...c })}
                            className="g-btn-secondary h-7 px-2 text-[11px]"
                          >
                            <Edit3 className="w-3 h-3" strokeWidth={1.75} />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteConnector(c)}
                            disabled={deletingConnectorId === c.id}
                            className="g-btn-danger h-7 px-2 text-[11px]"
                          >
                            {deletingConnectorId === c.id ? (
                              <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                            ) : (
                              <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                            )}
                          </button>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--color-muted)]">
                        <span className="font-mono">Policy: {c.directional_policy_name}</span>
                        <span className="font-mono">Profile: {c.profile_name}</span>
                        <span className="tabular-nums">Poll: {c.poll_interval_secs}s</span>
                        <span className="tabular-nums">
                          Processed: {c.files_processed} (Quarantined: {c.files_quarantined})
                        </span>
                        {c.last_run && <span>Last run {formatRelativeTime(c.last_run)}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Create / Edit Connector Form */}
            <form
              onSubmit={(e) => void handleSaveConnector(e)}
              className="xl:col-span-5 g-surface-inset p-3.5 space-y-3"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-[var(--color-ink)]">
                  {connectorDraft.id && connectors.some((c) => c.id === connectorDraft.id)
                    ? `Edit Connector: ${connectorDraft.id}`
                    : 'Configure Watched Folder Connector'}
                </h3>
                <button
                  type="button"
                  onClick={() => setConnectorDraft(makeEmptyConnectorDraft(defaultClassification))}
                  className="g-btn-ghost h-6 px-2 text-[11px]"
                >
                  Reset
                </button>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Connector ID *
                  </label>
                  <input
                    type="text"
                    value={connectorDraft.id}
                    onChange={(e) => setConnectorDraft({ ...connectorDraft, id: e.target.value })}
                    placeholder="diode-inbox-01"
                    className="g-input h-8 font-mono text-xs"
                    required
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Display Name
                  </label>
                  <input
                    type="text"
                    value={connectorDraft.name}
                    onChange={(e) => setConnectorDraft({ ...connectorDraft, name: e.target.value })}
                    placeholder="Low-to-High Dropzone"
                    className="g-input h-8 text-xs"
                  />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    watch_subdir
                  </label>
                  <input
                    type="text"
                    value={connectorDraft.watch_subdir}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, watch_subdir: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    output_subdir
                  </label>
                  <input
                    type="text"
                    value={connectorDraft.output_subdir}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, output_subdir: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    quarantine_subdir
                  </label>
                  <input
                    type="text"
                    value={connectorDraft.quarantine_subdir}
                    onChange={(e) =>
                      setConnectorDraft({ ...connectorDraft, quarantine_subdir: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Directional Policy
                  </label>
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
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Gatekeeper Profile
                  </label>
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
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Poll Interval (s)
                  </label>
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
                </div>
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Source Classification
                  </label>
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
                </div>
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Target Classification
                  </label>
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
                </div>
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
                Save Connector
              </button>
            </form>
          </div>
        )}
      </section>

      {/* ================================================================== */}
      {/* Section C: OIDC/SSO Providers & AD/LDAP Directory (Admin-Only)     */}
      {/* ================================================================== */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-[var(--color-accent)]" strokeWidth={1.75} />
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Section C — Enterprise Identity: OIDC/SSO Providers &amp; AD/LDAP Directory
              </h2>
              <p className="text-[11px] text-[var(--color-muted)]">
                Federate SSO claims and LDAPS directory groups into Gantry roles and security clearances. Secrets are referenced strictly by environment variable name.
              </p>
            </div>
          </div>
        </div>

        {!isAdmin ? (
          <div className="p-5 flex items-center gap-2.5 text-xs text-[var(--color-muted)]">
            <Lock className="w-4 h-4 shrink-0" strokeWidth={1.75} />
            <span>
              Administrator privileges are required to configure OIDC/SSO providers and AD/LDAP directory sync.
            </span>
          </div>
        ) : (
          <div className="p-4 grid grid-cols-1 xl:grid-cols-2 gap-5 items-start">
            {/* OIDC / SSO Providers Panel */}
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
                  <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[var(--color-ink)]">
                    OIDC / SSO Providers ({ssoProviders.length})
                  </h3>
                </div>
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
                <div className="space-y-2">
                  {ssoProviders.map((prov) => (
                    <div key={prov.id} className="g-surface-inset p-3 space-y-1.5">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="text-xs font-semibold text-[var(--color-ink)]">
                              {prov.name}
                            </span>
                            <span className="font-mono text-[11px] text-[var(--color-muted)]">
                              ({prov.id})
                            </span>
                            <span
                              className={`px-1.5 py-0.25 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                                prov.enabled
                                  ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                                  : 'border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[var(--color-muted)]'
                              }`}
                            >
                              {prov.enabled ? 'Enabled' : 'Disabled'}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-[var(--color-ink-2)] break-all mt-0.5">
                            {prov.issuer_url}
                          </div>
                        </div>
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => populateSsoDraft(prov)}
                            className="g-btn-secondary h-7 px-2 text-[11px]"
                          >
                            <Edit3 className="w-3 h-3" strokeWidth={1.75} />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteSsoProvider(prov)}
                            disabled={deletingSsoId === prov.id}
                            className="g-btn-danger h-7 px-2 text-[11px]"
                          >
                            {deletingSsoId === prov.id ? (
                              <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                            ) : (
                              <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                            )}
                          </button>
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] font-mono text-[var(--color-muted)]">
                        <span>Client: {prov.client_id}</span>
                        <span>Secret Env: ${prov.client_secret_env}</span>
                        <span>Claim: {prov.group_claim}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* OIDC Provider Form */}
              <form
                onSubmit={(e) => void handleSaveSsoProvider(e)}
                className="g-surface-inset p-3.5 space-y-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--color-ink)]">
                    Configure OIDC Provider
                  </span>
                  <button
                    type="button"
                    onClick={resetSsoDraft}
                    className="g-btn-ghost h-6 px-2 text-[11px]"
                  >
                    Reset
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Provider ID *
                    </label>
                    <input
                      type="text"
                      value={ssoDraft.id}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, id: e.target.value })}
                      placeholder="keycloak-gov"
                      className="g-input h-8 font-mono text-xs"
                      required
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Display Name
                    </label>
                    <input
                      type="text"
                      value={ssoDraft.name}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, name: e.target.value })}
                      placeholder="Agency OIDC"
                      className="g-input h-8 text-xs"
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Issuer URL *
                  </label>
                  <input
                    type="text"
                    value={ssoDraft.issuer_url}
                    onChange={(e) => setSsoDraft({ ...ssoDraft, issuer_url: e.target.value })}
                    placeholder="https://idp.agency.internal/realms/gantry"
                    className="g-input h-8 font-mono text-xs"
                    required
                  />
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Client ID *
                    </label>
                    <input
                      type="text"
                      value={ssoDraft.client_id}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, client_id: e.target.value })}
                      placeholder="gantry-web"
                      className="g-input h-8 font-mono text-xs"
                      required
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Client Secret Env Var
                    </label>
                    <input
                      type="text"
                      value={ssoDraft.client_secret_env}
                      onChange={(e) =>
                        setSsoDraft({ ...ssoDraft, client_secret_env: e.target.value })
                      }
                      placeholder="GANTRY_OIDC_CLIENT_SECRET"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Group Claim
                    </label>
                    <input
                      type="text"
                      value={ssoDraft.group_claim}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, group_claim: e.target.value })}
                      placeholder="groups"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Scopes
                    </label>
                    <input
                      type="text"
                      value={ssoScopesText}
                      onChange={(e) => setSsoScopesText(e.target.value)}
                      placeholder="openid, profile, email, groups"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Provider Protocol
                    </label>
                    <select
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
                      <option value="saml">SAML 2.0</option>
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Redirect URI (Absolute)
                    </label>
                    <input
                      type="text"
                      value={ssoDraft.redirect_uri}
                      onChange={(e) => setSsoDraft({ ...ssoDraft, redirect_uri: e.target.value })}
                      placeholder="https://gantry.agency.gov.au/api/v4/auth/oidc/callback"
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                </div>

                <MappingRowsEditor
                  title="Group → Role Mappings"
                  valuePlaceholder="approver, admin"
                  rows={ssoRoleRows}
                  onChange={setSsoRoleRows}
                />

                <MappingRowsEditor
                  title="Group → Clearance Mappings"
                  valuePlaceholder="SECRET"
                  rows={ssoClearanceRows}
                  onChange={setSsoClearanceRows}
                />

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
                  Save OIDC Provider
                </button>
              </form>
            </div>

            {/* AD / LDAPS Directory Sync Panel */}
            <form onSubmit={(e) => void handleSaveDirectory(e)} className="space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-[var(--color-teal)]" strokeWidth={1.75} />
                  <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[var(--color-ink)]">
                    Active Directory / LDAPS Directory Sync
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => void loadDirectoryConfig()}
                  disabled={loadingDirectory}
                  className="g-btn-ghost h-7 px-2 text-[11px]"
                >
                  <RefreshCw
                    className={`w-3 h-3 ${loadingDirectory ? 'animate-spin' : ''}`}
                    strokeWidth={1.75}
                  />
                  Reload
                </button>
              </div>

              <div className="g-surface-inset p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[var(--color-rule)]">
                  <label className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--color-ink)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={directoryConfig.enabled}
                      onChange={(e) =>
                        setDirectoryConfig({ ...directoryConfig, enabled: e.target.checked })
                      }
                      className="accent-[var(--color-accent)]"
                    />
                    <span>Enable LDAPS / AD Directory Integration</span>
                  </label>
                  <span
                    className={`px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                      directoryConfig.enabled
                        ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                        : 'border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[var(--color-muted)]'
                    }`}
                  >
                    {directoryConfig.enabled ? 'Active' : 'Disabled'}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Transport
                    </label>
                    <select
                      value={directoryConfig.protocol}
                      onChange={(e) =>
                        setDirectoryConfig({
                          ...directoryConfig,
                          protocol: e.target.value as 'ldaps' | 'ldap_starttls',
                        })
                      }
                      className="g-input h-8 font-mono text-xs"
                    >
                      <option value="ldaps">LDAPS (TLS 636)</option>
                      <option value="ldap_starttls">LDAP + StartTLS</option>
                    </select>
                  </div>

                  <div className="col-span-2 grid grid-cols-3 gap-2">
                    <div className="col-span-2 space-y-1">
                      <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                        Directory Host
                      </label>
                      <input
                        type="text"
                        value={directoryConfig.host}
                        onChange={(e) =>
                          setDirectoryConfig({ ...directoryConfig, host: e.target.value })
                        }
                        placeholder="ad.agency.internal"
                        className="g-input h-8 font-mono text-xs"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                        Port
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={directoryConfig.port}
                        onChange={(e) =>
                          setDirectoryConfig({
                            ...directoryConfig,
                            port: Number.parseInt(e.target.value, 10) || 636,
                          })
                        }
                        className="g-input h-8 font-mono text-xs tabular-nums"
                      />
                    </div>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                    Base DN
                  </label>
                  <input
                    type="text"
                    value={directoryConfig.base_dn}
                    onChange={(e) =>
                      setDirectoryConfig({ ...directoryConfig, base_dn: e.target.value })
                    }
                    className="g-input h-8 font-mono text-xs"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Bind DN
                    </label>
                    <input
                      type="text"
                      value={directoryConfig.bind_dn}
                      onChange={(e) =>
                        setDirectoryConfig({ ...directoryConfig, bind_dn: e.target.value })
                      }
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Bind Password Env Var
                    </label>
                    <input
                      type="text"
                      value={directoryConfig.bind_password_env}
                      onChange={(e) =>
                        setDirectoryConfig({
                          ...directoryConfig,
                          bind_password_env: e.target.value,
                        })
                      }
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      User Search Filter
                    </label>
                    <input
                      type="text"
                      value={directoryConfig.user_filter}
                      onChange={(e) =>
                        setDirectoryConfig({ ...directoryConfig, user_filter: e.target.value })
                      }
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Group Search Filter
                    </label>
                    <input
                      type="text"
                      value={directoryConfig.group_filter}
                      onChange={(e) =>
                        setDirectoryConfig({ ...directoryConfig, group_filter: e.target.value })
                      }
                      className="g-input h-8 font-mono text-xs"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 items-center">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--color-ink-2)]">
                      Sync Interval (min)
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={directoryConfig.sync_interval_mins}
                      onChange={(e) =>
                        setDirectoryConfig({
                          ...directoryConfig,
                          sync_interval_mins: Number.parseInt(e.target.value, 10) || 15,
                        })
                      }
                      className="g-input h-8 font-mono text-xs tabular-nums"
                    />
                  </div>
                  <div className="text-[11px] text-[var(--color-muted)] pt-4">
                    TLS required (<span className="font-mono">ldaps</span> or{' '}
                    <span className="font-mono">ldap_starttls</span>); plaintext LDAP is rejected by the server.
                  </div>
                </div>

                <MappingRowsEditor
                  title="AD Group DN → Role Mappings"
                  valuePlaceholder="approver, user"
                  rows={dirRoleRows}
                  onChange={setDirRoleRows}
                />

                <MappingRowsEditor
                  title="AD Group DN → Clearance Mappings"
                  valuePlaceholder="PROTECTED"
                  rows={dirClearanceRows}
                  onChange={setDirClearanceRows}
                />

                <div className="flex items-start gap-1.5 text-[11px] text-[var(--color-muted)]">
                  <Info className="w-3.5 h-3.5 shrink-0 mt-0.5" strokeWidth={1.75} />
                  <span>
                    Bind passwords are read strictly from the configured host environment variable at runtime and never persisted to SQLite.
                  </span>
                </div>

                <button
                  type="submit"
                  disabled={savingDirectory}
                  className="g-btn-primary w-full h-8 text-xs"
                >
                  {savingDirectory ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                  ) : (
                    <Save className="w-3.5 h-3.5" strokeWidth={1.75} />
                  )}
                  Save AD/LDAP Directory Configuration
                </button>
              </div>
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

export function TransfersPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);

  // Council H2: Build classification options dynamically from the server's active marking engine.
  const { classificationOptions, defaultClassification } = useMemo(() => {
    const def = user?.classification_definition;
    const rawLevels = def?.levels;
    if (Array.isArray(rawLevels) && rawLevels.length > 0) {
      const sorted = [...rawLevels]
        .sort((a, b) => a.lvl - b.lvl)
        .map((l) => l.name || l.short_name)
        .filter((s): s is string => typeof s === 'string' && s.trim().length > 0);
      if (sorted.length > 0) {
        const unrestricted =
          (typeof def?.unrestricted === 'string' && def.unrestricted.trim()) || sorted[0];
        const unique = Array.from(new Set(sorted));
        return {
          classificationOptions: unique,
          defaultClassification: unique.includes(unrestricted) ? unrestricted : unique[0],
        };
      }
    }
    const fallbackUnrestricted =
      (typeof def?.unrestricted === 'string' && def.unrestricted.trim()) ||
      DEFAULT_TLP_CLASSIFICATIONS[0];
    return {
      classificationOptions: DEFAULT_TLP_CLASSIFICATIONS,
      defaultClassification: fallbackUnrestricted,
    };
  }, [user?.classification_definition]);

  const [activeTab, setActiveTab] = useState<TransfersWorkbenchTab>('quarantine');
  const [selectedQuarantineId, setSelectedQuarantineId] = useState<string | null>(null);

  const [quarantineItems, setQuarantineItems] = useState<TransferQuarantineItem[]>([]);
  const [loadingQuarantine, setLoadingQuarantine] = useState(false);

  const [policies, setPolicies] = useState<DirectionalPolicy[]>([]);
  const [loadingPolicies, setLoadingPolicies] = useState(false);

  const [shares, setShares] = useState<ExternalShare[]>([]);
  const [loadingShares, setLoadingShares] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [gatekeeperProfiles, setGatekeeperProfiles] = useState<GatekeeperProfileOption[]>(
    FALLBACK_GATEKEEPER_PROFILES
  );

  const loadQuarantine = useCallback(async () => {
    setLoadingQuarantine(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/transfer/quarantine');
      setQuarantineItems(extractRawList(raw).map(normalizeQuarantineItem));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading quarantine queue');
    } finally {
      setLoadingQuarantine(false);
    }
  }, []);

  const loadPolicies = useCallback(async () => {
    setLoadingPolicies(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/transfer/policy');
      setPolicies(extractRawList(raw).map(normalizeDirectionalPolicy));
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
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading external shares');
    } finally {
      setLoadingShares(false);
    }
  }, []);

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
    icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
    count?: number;
  }> = [
    {
      id: 'quarantine',
      label: 'Quarantine & Approval Queue',
      icon: ShieldAlert,
      count: pendingReviewCount > 0 ? pendingReviewCount : undefined,
    },
    {
      id: 'directional',
      label: 'Directional Policies & Submit',
      icon: ArrowLeftRight,
      count: policies.length > 0 ? policies.length : undefined,
    },
    {
      id: 'shares',
      label: 'External Shares & Dropboxes',
      icon: Globe,
      count: activeSharesCount > 0 ? activeSharesCount : undefined,
    },
    {
      id: 'identity',
      label: 'Watched Folders, MFA & Identity',
      icon: KeyRound,
    },
  ];

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
              Cross-Domain Transfers, Quarantine &amp; Access
            </h1>
            <span className="px-2 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-teal)]">
              Cross-Domain Guard
            </span>
          </div>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Enforce Separation of Duties approvals, directional transfer policies, regulated entity dropboxes, watched folders, TOTP MFA, and enterprise OIDC/LDAPS identity.
          </p>
        </div>

        <div className="flex items-center gap-2 text-[11px] text-[var(--color-muted)]">
          <ShieldCheck className="w-3.5 h-3.5 text-[var(--color-teal)]" strokeWidth={1.75} />
          <span>Air-Gap Safe · Two-Person Audit</span>
        </div>
      </div>

      {/* 4-Tab Switcher */}
      <div
        role="tablist"
        aria-label="Cross-Domain Transfers, Quarantine and Access workbench tabs"
        className="flex flex-wrap items-center gap-1.5 border-b border-[var(--color-rule)] pb-2"
      >
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3 py-2 rounded-[var(--radius-sm)] border text-xs font-semibold transition-colors duration-[var(--dur-short)] cursor-pointer ${
                isActive
                  ? 'border-[var(--color-accent)] bg-[var(--color-accent)] text-[var(--color-accent-ink)]'
                  : 'border-transparent bg-transparent text-[var(--color-ink-2)] hover:bg-[var(--color-paper-3)] hover:text-[var(--color-ink)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} />
              <span>{tab.label}</span>
              {tab.count !== undefined && (
                <span
                  className={`px-1.5 py-0.25 rounded-[var(--radius-xs)] text-[10px] tabular-nums ${
                    isActive
                      ? 'bg-[var(--color-paper-2)]/20 text-[var(--color-accent-ink)]'
                      : 'bg-[var(--color-paper-inset)] border border-[var(--color-rule)] text-[var(--color-muted)]'
                  }`}
                >
                  {tab.count}
                </span>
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
            items={quarantineItems}
            loading={loadingQuarantine}
            selectedId={selectedQuarantineId}
            onSelectId={setSelectedQuarantineId}
            onRefresh={loadQuarantine}
          />
        )}
        {activeTab === 'directional' && (
          <DirectionalTransferTab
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
