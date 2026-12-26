import { asBoolean, asNumber, asRecord, asString, asStringArray } from './records';

/** The rules for transfers from one system to another. */
export interface TransferPolicy {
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
  required_approvals: number;
  require_cdr_before_release: boolean;
  require_dlp_clean: boolean;
  allow_urgent_override: boolean;
  /** Empty if there is no limit. */
  max_target_classification: string;
  enforce_content_marking_match: boolean;
  require_look_before_approval: boolean;
  /** Only administrators get these three. */
  dirty_words: string[];
  blocked_caveats: string[];
  decryption_passwords: string[];
  /** A Purview or STANAG 4774 label, by name or ID, and the marking that it stands for. */
  mip_label_map: Record<string, string>;
  rms_encrypted_policy: 'hold' | 'block';
}

/** The policy that never lets anything go down. The server does not take changes to that. */
export const ONE_WAY_POLICY = 'one-way-low-to-high';

export function readTransferPolicy(raw: unknown): TransferPolicy {
  const o = asRecord(raw);
  const labels = Object.entries(asRecord(o.mip_label_map));
  return {
    name: asString(o.name, 'unnamed-policy'),
    description: asString(o.description),
    is_builtin: asBoolean(o.is_builtin),
    source_domain: asString(o.source_domain),
    target_domain: asString(o.target_domain),
    allow_low_to_high: asBoolean(o.allow_low_to_high),
    allow_high_to_low: asBoolean(o.allow_high_to_low),
    allow_lateral: asBoolean(o.allow_lateral),
    require_human_approval_high_to_low: asBoolean(o.require_human_approval_high_to_low),
    require_human_approval_low_to_high: asBoolean(o.require_human_approval_low_to_high),
    required_approvals: asNumber(o.required_approvals, 1),
    require_cdr_before_release: asBoolean(o.require_cdr_before_release),
    require_dlp_clean: asBoolean(o.require_dlp_clean),
    allow_urgent_override: asBoolean(o.allow_urgent_override),
    max_target_classification: asString(o.max_target_classification),
    enforce_content_marking_match: asBoolean(o.enforce_content_marking_match, true),
    require_look_before_approval: asBoolean(o.require_look_before_approval, false),
    dirty_words: asStringArray(o.dirty_words),
    blocked_caveats: asStringArray(o.blocked_caveats),
    decryption_passwords: asStringArray(o.decryption_passwords),
    mip_label_map: Object.fromEntries(labels.map(([label, marking]) => [label, asString(marking)])),
    rms_encrypted_policy: o.rms_encrypted_policy === 'block' ? 'block' : 'hold',
  };
}

export interface GatekeeperProfileOption {
  name: string;
  description?: string;
}
