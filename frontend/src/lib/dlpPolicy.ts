export type DlpAction = 'allow' | 'detect' | 'redact' | 'block';
export type DlpSeverity = 'low' | 'medium' | 'high' | 'critical';
export type DlpCategory = 'secret' | 'financial' | 'government_id' | 'pii' | 'custom';

/** A pattern of the organisation's own. */
export interface DlpCustomRule {
  id: string;
  name: string;
  /** A regular expression in the syntax of Rust. */
  pattern: string;
  category: DlpCategory;
  severity: DlpSeverity;
  action: DlpAction;
}

/** What Gantry looks for in files, and what it does when it finds it. */
export interface DlpPolicy {
  name: string;
  description: string;
  enabled: boolean;
  secrets_action: DlpAction;
  financial_action: DlpAction;
  gov_id_action: DlpAction;
  pii_action: DlpAction;
  redaction_marker: string;
  custom_rules: DlpCustomRule[];
}

/** Those that come with Gantry. They can be changed and reset, but not deleted. */
export const BUILTIN_DLP_POLICIES = ['default', 'strict', 'redact'];
