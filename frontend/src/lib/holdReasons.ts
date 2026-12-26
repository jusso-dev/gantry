/** Why a transfer is held, in words. The server gives a code for each, and a sentence with details. */
const REASONS: Record<string, string> = {
  high_to_low_release: 'Goes to a lower marking',
  threat_score_exceeded: 'May be malicious',
  dlp_violation: 'Has sensitive data',
  cdr_disallowed: 'Could not be cleaned',
  encrypted_archive: 'Locked with a password',
  unsupported_file_type: 'Unknown kind of file',
  type_mismatch: 'Not what its name says',
  cve_gate_blocked: 'Has a known vulnerability',
  directional_blocked: 'Direction not allowed',
  manual_hold: 'Needs approval',
  marking_mismatch: 'Marking does not fit',
  mip_label_mismatch: 'Purview label does not fit',
  rms_protected: 'Protected by rights management',
  dirty_word_match: 'Has a word on the list',
  caveat_blocked: 'Has a caveat that is not allowed',
  structured_data_invalid: 'Data does not fit its schema',
};

export const holdReason = (code: string): string =>
  REASONS[code] ?? code.replace(/_/g, ' ').replace(/^./, (first) => first.toUpperCase());
