use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vstd::prelude::*;

use crate::common::default_classification;
use crate::user::User;

verus! {

/// Maximum supported distinct human approvals required for N-of-M quorum release.
pub const MAX_REQUIRED_APPROVALS: u32 = 10;

/// Lowercase a single ASCII byte (`'A'..='Z'` -> `'a'..='z'`), leaving all other bytes unchanged.
pub open spec fn ascii_lower_spec(b: u8) -> u8 {
    if b >= 65u8 && b <= 90u8 {
        (b + 32u8) as u8
    } else {
        b
    }
}

/// Formal specification of ASCII case-insensitive equality over two byte sequences.
pub open spec fn ascii_eq_ignore_case_spec(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len()
        && forall|i: int|
            0 <= i < a.len() ==> ascii_lower_spec(#[trigger] a[i]) == ascii_lower_spec(b[i])
}

/// Formal specification of Separation of Duties (SoD) over trimmed identity byte slices:
/// both submitter and reviewer must be non-empty and must not match ASCII case-insensitively.
pub open spec fn identities_satisfy_sod_spec(submitter: Seq<u8>, reviewer: Seq<u8>) -> bool {
    submitter.len() > 0 && reviewer.len() > 0 && !ascii_eq_ignore_case_spec(submitter, reviewer)
}

/// Formal specification of clamped N-of-M human quorum count (`1..=MAX_REQUIRED_APPROVALS`).
pub open spec fn clamp_required_approvals_spec(raw: u32) -> u32 {
    if raw < 1u32 {
        1u32
    } else if raw > MAX_REQUIRED_APPROVALS {
        MAX_REQUIRED_APPROVALS
    } else {
        raw
    }
}

/// Formal specification of quorum satisfaction: collected distinct approvals meet the clamped target.
pub open spec fn quorum_satisfied_spec(collected: u32, required_raw: u32) -> bool {
    collected >= clamp_required_approvals_spec(required_raw)
}

/// Proof: clamped quorum count always lies strictly within `[1, MAX_REQUIRED_APPROVALS]`, so
/// misconfigured policies (`0` or oversized) can never bypass human review or exceed bounds.
pub proof fn lemma_clamped_quorum_in_bounds(raw: u32)
    ensures
        1u32 <= clamp_required_approvals_spec(raw)
            && clamp_required_approvals_spec(raw) <= MAX_REQUIRED_APPROVALS,
{
}

/// Proof: zero collected approvals can never satisfy any transfer quorum, regardless of `required_raw`.
pub proof fn lemma_zero_approvals_never_satisfies_quorum(required_raw: u32)
    ensures
        !quorum_satisfied_spec(0u32, required_raw),
{
}

/// Proof: Separation of Duties is strictly irreflexive — no identity can ever approve its own transfer.
pub proof fn lemma_sod_irreflexive(id: Seq<u8>)
    ensures
        !identities_satisfy_sod_spec(id, id),
{
}

/// Proof: Separation of Duties is symmetric (`sod(a, b) <==> sod(b, a)`).
pub proof fn lemma_sod_symmetric(a: Seq<u8>, b: Seq<u8>)
    ensures
        identities_satisfy_sod_spec(a, b) <==> identities_satisfy_sod_spec(b, a),
{
    assert(ascii_eq_ignore_case_spec(a, b) <==> ascii_eq_ignore_case_spec(b, a)) by {
        if ascii_eq_ignore_case_spec(a, b) {
            assert forall|i: int| 0 <= i < b.len() implies ascii_lower_spec(#[trigger] b[i])
                == ascii_lower_spec(a[i]) by {
                assert(ascii_lower_spec(a[i]) == ascii_lower_spec(b[i]));
            };
        }
        if ascii_eq_ignore_case_spec(b, a) {
            assert forall|i: int| 0 <= i < a.len() implies ascii_lower_spec(#[trigger] a[i])
                == ascii_lower_spec(b[i]) by {
                assert(ascii_lower_spec(b[i]) == ascii_lower_spec(a[i]));
            };
        }
    };
}

#[allow(clippy::manual_range_contains)]
fn ascii_lower_byte(b: u8) -> (lower: u8)
    ensures
        // Converts ASCII uppercase A..=Z to a..=z and preserves all other bytes.
        lower == ascii_lower_spec(b),
{
    if b >= 65u8 && b <= 90u8 {
        b + 32u8
    } else {
        b
    }
}

/// Compare two byte slices for ASCII case-insensitive equality.
pub fn ascii_eq_ignore_case_bytes(a: &[u8], b: &[u8]) -> (eq: bool)
    ensures
        // Returns true iff a and b have equal length and match byte-for-byte ignoring ASCII case.
        eq == ascii_eq_ignore_case_spec(a@, b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            // Loop index stays within bounds of both slices.
            i <= a.len(),
            a.len() == b.len(),
            // All prior bytes matched case-insensitively.
            forall|k: int|
                0 <= k < i ==> ascii_lower_spec(#[trigger] a@[k]) == ascii_lower_spec(b@[k]),
        decreases a.len() - i,
    {
        if ascii_lower_byte(a[i]) != ascii_lower_byte(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Check whether trimmed submitter and reviewer identities satisfy Separation of Duties.
pub fn identities_satisfy_sod_bytes(submitter: &[u8], reviewer: &[u8]) -> (ok: bool)
    ensures
        // Holds iff both identities are non-empty and distinct ignoring ASCII case.
        ok == identities_satisfy_sod_spec(submitter@, reviewer@),
{
    if submitter.is_empty() || reviewer.is_empty() {
        return false;
    }
    !ascii_eq_ignore_case_bytes(submitter, reviewer)
}

/// Clamp a policy's `required_approvals` into `[1, MAX_REQUIRED_APPROVALS]`.
#[allow(clippy::manual_clamp)]
pub fn clamp_required_approvals(raw: u32) -> (clamped: u32)
    ensures
        // Clamped value equals the specification and always lies in 1..=MAX_REQUIRED_APPROVALS.
        clamped == clamp_required_approvals_spec(raw),
        1u32 <= clamped && clamped <= MAX_REQUIRED_APPROVALS,
{
    if raw < 1u32 {
        1u32
    } else if raw > MAX_REQUIRED_APPROVALS {
        MAX_REQUIRED_APPROVALS
    } else {
        raw
    }
}

/// Returns `true` iff `collected` distinct human approvals meet the clamped quorum target.
pub fn quorum_satisfied(collected: u32, required_raw: u32) -> (met: bool)
    ensures
        // Quorum holds iff collected meets the clamped approval threshold (never satisfied at 0).
        met == quorum_satisfied_spec(collected, required_raw),
        collected == 0u32 ==> !met,
{
    collected >= clamp_required_approvals(required_raw)
}

// =============================================================================
// A6: Archive Member Path Confinement (Zip-Slip Guard)
// =============================================================================

/// Whether `b` is a POSIX or Windows path separator (`/` or `\`).
pub open spec fn is_path_sep_spec(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Whether `b` is an ASCII letter (`A-Z` or `a-z`).
pub open spec fn is_ascii_alpha_spec(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z')
}

/// Whether `b` is an ASCII control character (`0x00..=0x1F` or `0x7F`, including NUL).
pub open spec fn is_control_byte_spec(b: u8) -> bool {
    b < 0x20u8 || b == 0x7Fu8
}

/// Whether `s` contains any ASCII control byte (including NUL).
pub open spec fn has_control_byte_spec(s: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < s.len() && is_control_byte_spec(#[trigger] s[i])
}

/// Whether `s` contains a Windows drive/stream separator sequence (`:\` or `:/`).
pub open spec fn has_colon_sep_spec(s: Seq<u8>) -> bool {
    exists|i: int|
        0 <= i && i + 1 < s.len() && (#[trigger] s[i]) == b':' && is_path_sep_spec(s[i + 1])
}

/// Effective path length after stripping a single trailing `/` (directory entry marker).
pub open spec fn effective_path_len_spec(s: Seq<u8>) -> int {
    if s.len() > 0 && s[s.len() - 1] == b'/' {
        s.len() - 1
    } else {
        s.len() as int
    }
}

/// Whether segment `s[start..end]` is empty, `.`, `..`, or a Windows drive prefix (`C:...`).
pub open spec fn segment_is_unsafe_spec(s: Seq<u8>, start: int, end: int) -> bool {
    let seg_len = end - start;
    seg_len <= 0
        || (seg_len == 1 && s[start] == b'.')
        || (seg_len == 2 && s[start] == b'.' && s[start + 1] == b'.')
        || (seg_len >= 2 && is_ascii_alpha_spec(s[start]) && s[start + 1] == b':')
}

/// Whether `s[0..lim]` contains any unsafe path segment bounded by start/end or path separators.
pub open spec fn has_unsafe_segment_spec(s: Seq<u8>, lim: int) -> bool {
    exists|start: int, end: int|
        0 <= start && start <= end && end <= lim
            && (start == 0 || is_path_sep_spec(s[start - 1]))
            && (end == lim || is_path_sep_spec(s[end]))
            && (forall|k: int| start <= k < end ==> !is_path_sep_spec(#[trigger] s[k]))
            && segment_is_unsafe_spec(s, start, end)
}

/// Formal specification of archive Zip-Slip path rejection.
pub open spec fn is_zip_slip_path_spec(s: Seq<u8>) -> bool {
    s.len() == 0
        || is_path_sep_spec(s[0])
        || has_control_byte_spec(s)
        || has_colon_sep_spec(s)
        || effective_path_len_spec(s) == 0
        || has_unsafe_segment_spec(s, effective_path_len_spec(s))
}

/// Proof: every archive member path accepted by `!is_zip_slip_path_spec(s)` is non-empty,
/// relative (no leading `/` or `\`), contains zero NUL or ASCII control bytes, contains no
/// `:\` or `:/` sequences, and contains no empty, `.`, `..`, or Windows drive-letter segments.
pub proof fn lemma_accepted_archive_path_is_confined(s: Seq<u8>)
    requires
        !is_zip_slip_path_spec(s),
    ensures
        s.len() > 0,
        !is_path_sep_spec(s[0]),
        forall|i: int| 0 <= i < s.len() ==> (#[trigger] s[i]) != 0u8 && !is_control_byte_spec(s[i]),
        !has_colon_sep_spec(s),
        effective_path_len_spec(s) > 0,
        !has_unsafe_segment_spec(s, effective_path_len_spec(s)),
{
}

#[allow(clippy::manual_range_contains)]
fn is_ascii_alpha_byte(b: u8) -> (ok: bool)
    ensures
        ok == is_ascii_alpha_spec(b),
{
    (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z')
}

fn is_path_sep_byte(b: u8) -> (ok: bool)
    ensures
        ok == is_path_sep_spec(b),
{
    b == b'/' || b == b'\\'
}

fn is_control_byte(b: u8) -> (ok: bool)
    ensures
        ok == is_control_byte_spec(b),
{
    b < 0x20u8 || b == 0x7Fu8
}

/// Returns `true` iff `bytes` is a Zip-Slip, absolute, control-character, or drive-prefixed
/// archive member path that must be rejected.
pub fn is_zip_slip_path_bytes(bytes: &[u8]) -> (rejected: bool)
    ensures
        // Returns true iff the archive member path violates confinement rules.
        rejected == is_zip_slip_path_spec(bytes@),
{
    if bytes.is_empty() || is_path_sep_byte(bytes[0]) {
        return true;
    }

    let mut i: usize = 0;
    while i < bytes.len()
        invariant
            i <= bytes.len(),
            forall|k: int| 0 <= k < i ==> !is_control_byte_spec(#[trigger] bytes@[k]),
            forall|k: int|
                0 <= k < i && k + 1 < bytes.len() ==> !((#[trigger] bytes@[k]) == b':'
                    && is_path_sep_spec(bytes@[k + 1])),
        decreases bytes.len() - i,
    {
        if is_control_byte(bytes[i]) {
            proof {
                assert(has_control_byte_spec(bytes@));
            }
            return true;
        }
        if i + 1 < bytes.len() && bytes[i] == b':' && is_path_sep_byte(bytes[i + 1]) {
            proof {
                assert(has_colon_sep_spec(bytes@));
            }
            return true;
        }
        i += 1;
    }
    proof {
        assert(!has_control_byte_spec(bytes@));
        assert(!has_colon_sep_spec(bytes@));
    }

    let lim: usize = if bytes[bytes.len() - 1] == b'/' {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    if lim == 0 {
        return true;
    }

    let mut seg_start: usize = 0;
    while seg_start <= lim
        invariant
            bytes.len() > 0,
            !is_path_sep_spec(bytes@[0]),
            !has_control_byte_spec(bytes@),
            !has_colon_sep_spec(bytes@),
            lim > 0 && lim <= bytes.len(),
            lim as int == effective_path_len_spec(bytes@),
            seg_start <= lim,
            seg_start == 0 || is_path_sep_spec(bytes@[seg_start - 1]),
            forall|st: int, en: int|
                0 <= st && st < seg_start && st <= en && en <= lim
                    && (st == 0 || is_path_sep_spec(bytes@[st - 1]))
                    && (en == lim || is_path_sep_spec(bytes@[en]))
                    && (forall|k: int| st <= k < en ==> !is_path_sep_spec(#[trigger] bytes@[k]))
                    ==> !segment_is_unsafe_spec(bytes@, st, en),
        decreases (lim + 1) - seg_start,
    {
        let mut seg_end: usize = seg_start;
        while seg_end < lim && !is_path_sep_byte(bytes[seg_end])
            invariant
                seg_start <= seg_end && seg_end <= lim,
                lim <= bytes.len(),
                forall|k: int| seg_start <= k < seg_end ==> !is_path_sep_spec(#[trigger] bytes@[k]),
            decreases lim - seg_end,
        {
            seg_end += 1;
        }

        let seg_len = seg_end - seg_start;
        let bad_seg = seg_len == 0
            || (seg_len == 1 && bytes[seg_start] == b'.')
            || (seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.')
            || (seg_len >= 2
                && is_ascii_alpha_byte(bytes[seg_start])
                && bytes[seg_start + 1] == b':');
        if bad_seg {
            proof {
                assert(segment_is_unsafe_spec(bytes@, seg_start as int, seg_end as int));
                assert(has_unsafe_segment_spec(bytes@, lim as int));
            }
            return true;
        }

        if seg_end == lim {
            proof {
                assert(!has_unsafe_segment_spec(bytes@, lim as int)) by {
                    if has_unsafe_segment_spec(bytes@, lim as int) {
                        let (st, en) = choose|st: int, en: int|
                            0 <= st && st <= en && en <= lim
                                && (st == 0 || is_path_sep_spec(bytes@[st - 1]))
                                && (en == lim || is_path_sep_spec(bytes@[en]))
                                && (forall|k: int|
                                    st <= k < en ==> !is_path_sep_spec(#[trigger] bytes@[k]))
                                && segment_is_unsafe_spec(bytes@, st, en);
                        if st < seg_start as int {
                            assert(!segment_is_unsafe_spec(bytes@, st, en));
                        } else if st == seg_start as int {
                            assert(en == seg_end as int);
                            assert(!segment_is_unsafe_spec(bytes@, st, en));
                        } else {
                            // st > seg_start ==> st - 1 >= seg_start, so bytes@[st - 1] cannot be a sep
                            assert(st - 1 >= seg_start as int && st - 1 < lim as int);
                            assert(!is_path_sep_spec(bytes@[st - 1]));
                        }
                    }
                };
            }
            return false;
        }

        // Advance past separator at `seg_end` (`seg_end < lim`, so `seg_end + 1 <= lim`).
        let ghost prev_start: int = seg_start as int;
        let ghost sep_pos: int = seg_end as int;
        seg_start = seg_end + 1;
        proof {
            assert forall|st: int, en: int|
                0 <= st && st < seg_start && st <= en && en <= lim
                    && (st == 0 || is_path_sep_spec(bytes@[st - 1]))
                    && (en == lim || is_path_sep_spec(bytes@[en]))
                    && (forall|k: int| st <= k < en ==> !is_path_sep_spec(#[trigger] bytes@[k]))
                implies !segment_is_unsafe_spec(bytes@, st, en) by {
                if st < prev_start {
                    assert(!segment_is_unsafe_spec(bytes@, st, en));
                } else if st == prev_start {
                    // Since bytes@[sep_pos] is a separator and no byte in [prev_start..sep_pos) is,
                    // any valid segment starting at prev_start must end at sep_pos.
                    assert(en <= sep_pos) by {
                        if en > sep_pos {
                            assert(st <= sep_pos && sep_pos < en);
                            assert(!is_path_sep_spec(bytes@[sep_pos]));
                        }
                    };
                    assert(en == sep_pos) by {
                        if en < sep_pos {
                            assert(en < lim as int);
                            assert(is_path_sep_spec(bytes@[en]));
                            assert(prev_start <= en && en < sep_pos);
                            assert(!is_path_sep_spec(bytes@[en]));
                        }
                    };
                    assert(!segment_is_unsafe_spec(bytes@, st, en));
                } else {
                    // prev_start < st <= sep_pos ==> prev_start <= st - 1 < sep_pos
                    assert(prev_start <= st - 1 && st - 1 < sep_pos);
                    assert(!is_path_sep_spec(bytes@[st - 1]));
                }
            };
        }
    }

    true
}

} // verus!

// =============================================================================
// 1. Separation of Duties & Granular RBAC Helpers
// =============================================================================

/// Full system administrator role (also implied by `User::is_admin`).
pub const ROLE_ADMIN: &str = "administration";
/// Cross-domain quarantine reviewer / release approver role.
pub const ROLE_APPROVER: &str = "approver";
/// Compliance and audit-log reviewer role.
pub const ROLE_AUDITOR: &str = "auditor";
/// File transfer submitter role.
pub const ROLE_SUBMITTER: &str = "submitter";
/// Standard authenticated user role.
pub const ROLE_USER: &str = "user";

/// Returns `true` if the user holds `role` (case-insensitive check on `user.roles`).
///
/// Users with `user.is_admin == true` implicitly hold `ROLE_ADMIN` (`"administration"`).
pub fn user_has_role(user: &User, role: &str) -> bool {
    let target = role.trim();
    if target.is_empty() {
        return false;
    }
    if user.is_admin && target.eq_ignore_ascii_case(ROLE_ADMIN) {
        return true;
    }
    user.roles
        .iter()
        .any(|r| r.trim().eq_ignore_ascii_case(target))
}

/// Returns `true` if the user is authorized to approve, reject, or remediate quarantined transfers.
pub fn user_can_approve(user: &User) -> bool {
    user.is_admin || user_has_role(user, ROLE_APPROVER)
}

/// Returns `true` if the user is authorized to inspect compliance and audit trails.
pub fn user_can_audit(user: &User) -> bool {
    user.is_admin || user_has_role(user, ROLE_AUDITOR)
}

/// Enforce Separation of Duties (SoD): a transfer reviewer must be a non-empty identity
/// distinct from the transfer submitter (case-insensitive).
pub fn check_separation_of_duties(submitter: &str, reviewer: &str) -> Result<(), String> {
    let sub = submitter.trim();
    let rev = reviewer.trim();
    if sub.is_empty() {
        return Err("Separation of duties violation: submitter identity is required".to_string());
    }
    if rev.is_empty() {
        return Err("Separation of duties violation: reviewer identity is required".to_string());
    }
    if !identities_satisfy_sod_bytes(sub.as_bytes(), rev.as_bytes()) {
        return Err(format!(
            "Separation of duties violation: reviewer '{rev}' cannot approve or review their own transfer"
        ));
    }
    Ok(())
}

// =============================================================================
// 2. Directional Cross-Domain Models
// =============================================================================

/// Direction of a cross-domain or external boundary transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    OneWayLowToHigh,
    BiDirectional,
    #[default]
    LowToHigh,
    HighToLow,
    Lateral,
    ExternalIngress,
    ExternalEgress,
}

impl TransferDirection {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferDirection::OneWayLowToHigh => "one_way_low_to_high",
            TransferDirection::BiDirectional => "bi_directional",
            TransferDirection::LowToHigh => "low_to_high",
            TransferDirection::HighToLow => "high_to_low",
            TransferDirection::Lateral => "lateral",
            TransferDirection::ExternalIngress => "external_ingress",
            TransferDirection::ExternalEgress => "external_egress",
        }
    }
}

impl fmt::Display for TransferDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_required_approvals() -> u32 {
    1
}

/// Policy governing permitted cross-domain transfer directions, security gates,
/// and mandatory human approval requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionalPolicy {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub source_domain: String,
    #[serde(default)]
    pub target_domain: String,
    #[serde(default = "default_true")]
    pub allow_low_to_high: bool,
    #[serde(default)]
    pub allow_high_to_low: bool,
    #[serde(default = "default_true")]
    pub allow_lateral: bool,
    #[serde(default = "default_true")]
    pub require_human_approval_high_to_low: bool,
    #[serde(default)]
    pub require_human_approval_low_to_high: bool,
    /// Number of distinct human approvers required to release a quarantined transfer (1..=10).
    /// Setting `required_approvals >= 2` enforces multi-person dual-control quorum release
    /// (Owl ReCon / Defence SECRET & TOP SECRET release pattern).
    #[serde(default = "default_required_approvals")]
    pub required_approvals: u32,
    #[serde(default = "default_true")]
    pub require_cdr_before_release: bool,
    #[serde(default = "default_true")]
    pub require_dlp_clean: bool,
    #[serde(default = "default_true")]
    pub allow_urgent_override: bool,
    #[serde(default = "default_max_target_classification")]
    pub max_target_classification: String,
    /// When true (default), inspect file banners, headers/footers, properties, and MIP labels
    /// and hold transfers whose embedded marking exceeds the declared or target classification.
    #[serde(default = "default_true")]
    pub enforce_content_marking_match: bool,
    /// Whether reviewers have to look at the content of a file before they can approve it.
    #[serde(default)]
    pub require_look_before_approval: bool,
    /// Agency-defined dirty-word / keyword list checked case-insensitively across all extracted text.
    #[serde(default)]
    pub dirty_words: Vec<String>,
    /// Caveat tokens (e.g. `AUSTEO`, `AGAO`, `REL`) blocked or held on transfers under this policy.
    #[serde(default)]
    pub blocked_caveats: Vec<String>,
    /// Map of Microsoft Purview (MIP) sensitivity label GUIDs or label names to PSPF/TLP levels.
    #[serde(default)]
    pub mip_label_map: BTreeMap<String, String>,
    /// Policy for RMS / Purview rights-protected encrypted files: `"hold"` (default) or `"block"`.
    #[serde(default = "default_rms_policy")]
    pub rms_encrypted_policy: String,
    /// Optional policy-scoped decryption password list for password-protected ZIPs and PDFs.
    #[serde(default)]
    pub decryption_passwords: Vec<String>,
    /// Optional structured data schema name (XML/JSON/CSV) enforced on transfers under this policy.
    #[serde(default)]
    pub structured_schema_name: Option<String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn default_rms_policy() -> String {
    "hold".to_string()
}

impl Default for DirectionalPolicy {
    fn default() -> Self {
        Self::preset_one_way_low_to_high()
    }
}

impl DirectionalPolicy {
    /// Built-in unidirectional low-to-high policy (e.g. PROTECTED -> SECRET) that strictly
    /// blocks high-to-low return flows.
    pub fn preset_one_way_low_to_high() -> Self {
        Self {
            name: "one-way-low-to-high".to_string(),
            description: "Unidirectional low-to-high cross-domain policy allowing sanitized ingress from PROTECTED to SECRET while blocking all high-to-low releases.".to_string(),
            is_builtin: true,
            source_domain: "PROTECTED".to_string(),
            target_domain: "SECRET".to_string(),
            allow_low_to_high: true,
            allow_high_to_low: false,
            allow_lateral: true,
            require_human_approval_high_to_low: true,
            require_human_approval_low_to_high: false,
            required_approvals: 1,
            require_cdr_before_release: true,
            require_dlp_clean: true,
            allow_urgent_override: false,
            max_target_classification: default_max_target_classification(),
            enforce_content_marking_match: true,
            require_look_before_approval: false,
            dirty_words: Vec::new(),
            blocked_caveats: Vec::new(),
            mip_label_map: BTreeMap::new(),
            rms_encrypted_policy: default_rms_policy(),
            decryption_passwords: Vec::new(),
            structured_schema_name: None,
            updated_at: Utc::now(),
        }
    }

    /// Built-in controlled bidirectional policy requiring CDR + DLP in both directions
    /// and mandatory human approval with separation of duties on high-to-low release.
    pub fn preset_bidirectional_controlled() -> Self {
        Self {
            name: "bidirectional-controlled".to_string(),
            description: "Controlled bidirectional cross-domain transfer policy requiring CDR sanitization, DLP verification, and mandatory human approval on high-to-low release.".to_string(),
            is_builtin: true,
            source_domain: "PROTECTED".to_string(),
            target_domain: "SECRET".to_string(),
            allow_low_to_high: true,
            allow_high_to_low: true,
            allow_lateral: true,
            require_human_approval_high_to_low: true,
            require_human_approval_low_to_high: false,
            required_approvals: 1,
            require_cdr_before_release: true,
            require_dlp_clean: true,
            allow_urgent_override: true,
            max_target_classification: default_max_target_classification(),
            enforce_content_marking_match: true,
            require_look_before_approval: false,
            dirty_words: Vec::new(),
            blocked_caveats: vec![
                "AUSTEO".to_string(),
                "AGAO".to_string(),
                "REL TO".to_string(),
            ],
            mip_label_map: BTreeMap::new(),
            rms_encrypted_policy: default_rms_policy(),
            decryption_passwords: Vec::new(),
            structured_schema_name: None,
            updated_at: Utc::now(),
        }
    }

    /// Built-in policy governing external entity dropbox / partner exchange between
    /// `EXTERNAL` and `INTERNAL` domains.
    pub fn preset_external_exchange() -> Self {
        Self {
            name: "external-exchange".to_string(),
            description: "External entity exchange policy governing transfers between EXTERNAL partners and INTERNAL domains with mandatory CDR, DLP inspection, and human review on downgrades.".to_string(),
            is_builtin: true,
            source_domain: "EXTERNAL".to_string(),
            target_domain: "INTERNAL".to_string(),
            allow_low_to_high: true,
            allow_high_to_low: true,
            allow_lateral: true,
            require_human_approval_high_to_low: true,
            require_human_approval_low_to_high: false,
            required_approvals: 1,
            require_cdr_before_release: true,
            require_dlp_clean: true,
            allow_urgent_override: true,
            max_target_classification: default_max_target_classification(),
            enforce_content_marking_match: true,
            require_look_before_approval: false,
            dirty_words: Vec::new(),
            blocked_caveats: vec![
                "AUSTEO".to_string(),
                "AGAO".to_string(),
                "REL TO".to_string(),
            ],
            mip_label_map: BTreeMap::new(),
            rms_encrypted_policy: default_rms_policy(),
            decryption_passwords: Vec::new(),
            structured_schema_name: None,
            updated_at: Utc::now(),
        }
    }

    /// Returns all built-in directional transfer policy presets.
    pub fn builtins() -> Vec<Self> {
        vec![
            Self::preset_one_way_low_to_high(),
            Self::preset_bidirectional_controlled(),
            Self::preset_external_exchange(),
        ]
    }
}

/// Evaluation outcome produced by the directional cross-domain policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionalEvalResult {
    pub allowed: bool,
    pub requires_human_approval: bool,
    pub direction: TransferDirection,
    pub source_level: i32,
    pub target_level: i32,
    #[serde(default)]
    pub reasons: Vec<String>,
}

// =============================================================================
// 3. Quarantine & Human Approval Models
// =============================================================================

/// Lifecycle status of a quarantined cross-domain transfer item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    #[default]
    PendingReview,
    ApprovedReleased,
    Rejected,
    Remediated,
    Expired,
}

impl QuarantineStatus {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            QuarantineStatus::PendingReview => "pending_review",
            QuarantineStatus::ApprovedReleased => "approved_released",
            QuarantineStatus::Rejected => "rejected",
            QuarantineStatus::Remediated => "remediated",
            QuarantineStatus::Expired => "expired",
        }
    }
}

impl fmt::Display for QuarantineStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured reason explaining why a transfer was held in quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    HighToLowRelease,
    ThreatScoreExceeded,
    DlpViolation,
    CdrDisallowed,
    EncryptedArchive,
    UnsupportedFileType,
    TypeMismatch,
    CveGateBlocked,
    DirectionalBlocked,
    ManualHold,
    MarkingMismatch,
    MipLabelMismatch,
    RmsProtected,
    DirtyWordMatch,
    CaveatBlocked,
    StructuredDataInvalid,
}

impl QuarantineReason {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            QuarantineReason::HighToLowRelease => "high_to_low_release",
            QuarantineReason::ThreatScoreExceeded => "threat_score_exceeded",
            QuarantineReason::DlpViolation => "dlp_violation",
            QuarantineReason::CdrDisallowed => "cdr_disallowed",
            QuarantineReason::EncryptedArchive => "encrypted_archive",
            QuarantineReason::UnsupportedFileType => "unsupported_file_type",
            QuarantineReason::TypeMismatch => "type_mismatch",
            QuarantineReason::CveGateBlocked => "cve_gate_blocked",
            QuarantineReason::DirectionalBlocked => "directional_blocked",
            QuarantineReason::ManualHold => "manual_hold",
            QuarantineReason::MarkingMismatch => "marking_mismatch",
            QuarantineReason::MipLabelMismatch => "mip_label_mismatch",
            QuarantineReason::RmsProtected => "rms_protected",
            QuarantineReason::DirtyWordMatch => "dirty_word_match",
            QuarantineReason::CaveatBlocked => "caveat_blocked",
            QuarantineReason::StructuredDataInvalid => "structured_data_invalid",
        }
    }
}

impl fmt::Display for QuarantineReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Recorded human review decision on a quarantined transfer item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub reviewer: String,
    /// Action taken by the reviewer: `"approve"`, `"reject"`, or `"remediate"`.
    pub action: String,
    #[serde(default)]
    pub justification: String,
    #[serde(default)]
    pub urgent_override: bool,
    #[serde(default = "Utc::now")]
    pub decided_at: DateTime<Utc>,
    /// When the reviewer last looked at the content of the file, as it would leave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub looked_at: Option<DateTime<Utc>>,
}

/// A cross-domain transfer held in quarantine pending human approval, remediation, or release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferQuarantineItem {
    pub id: String,
    /// The name that the file was sent with.
    pub filename: String,
    /// Its name after cleaning, if that made another kind of file of it, such as a document without
    /// macros.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_filename: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub clean_sha256: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub file_type: String,
    #[serde(default)]
    pub source_domain: String,
    #[serde(default)]
    pub target_domain: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_classification")]
    pub target_classification: String,
    #[serde(default)]
    pub direction: TransferDirection,
    #[serde(default)]
    pub policy_name: String,
    #[serde(default)]
    pub profile_name: String,
    pub submitter: String,
    #[serde(default)]
    pub sponsor: Option<String>,
    #[serde(default)]
    pub status: QuarantineStatus,
    #[serde(default)]
    pub reasons: Vec<QuarantineReason>,
    #[serde(default)]
    pub reason_details: Vec<String>,
    #[serde(default)]
    pub urgent: bool,
    #[serde(default)]
    pub urgent_justification: Option<String>,
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    #[serde(default = "default_required_approvals")]
    pub required_approvals: u32,
    #[serde(default)]
    pub approvals: Vec<ApprovalDecision>,
    #[serde(default)]
    pub gatekeeper_summary: serde_json::Value,
    #[serde(default)]
    pub quarantine_file_rel: Option<String>,
    /// Highest protective marking or MIP label detected inside the file content (if any).
    #[serde(default)]
    pub highest_detected_marking: Option<String>,
}

impl TransferQuarantineItem {
    /// The name of the file that leaves.
    pub fn released_filename(&self) -> &str {
        self.clean_filename.as_deref().unwrap_or(&self.filename)
    }

    /// Clamped quorum count (`1..=MAX_REQUIRED_APPROVALS`).
    pub fn effective_required_approvals(&self) -> u32 {
        clamp_required_approvals(self.required_approvals)
    }

    /// Distinct reviewer usernames (preserving first-seen casing, deduplicated case-insensitively)
    /// who have recorded an `"approve"` decision on this transfer.
    pub fn distinct_approvers(&self) -> Vec<String> {
        let mut seen = Vec::new();
        for decision in &self.approvals {
            if !decision.action.eq_ignore_ascii_case("approve") {
                continue;
            }
            let rev = decision.reviewer.trim();
            if rev.is_empty() {
                continue;
            }
            if !seen
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(rev))
            {
                seen.push(rev.to_string());
            }
        }
        seen
    }

    /// Count of distinct human approvals collected so far.
    pub fn approvals_collected(&self) -> u32 {
        self.distinct_approvers().len() as u32
    }

    /// Returns `true` if `reviewer` has already recorded an `"approve"` decision on this transfer.
    pub fn has_reviewer_approved(&self, reviewer: &str) -> bool {
        let target = reviewer.trim();
        !target.is_empty()
            && self.approvals.iter().any(|d| {
                d.action.eq_ignore_ascii_case("approve")
                    && d.reviewer.trim().eq_ignore_ascii_case(target)
            })
    }
}

// =============================================================================
// 4. Watched Folder / Scheduled Transfer Connector Models
// =============================================================================

/// Execution mode for an automated cross-domain transfer connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorKind {
    #[default]
    WatchedFolder,
    ScheduledPull,
    Sftp,
    Smb,
    S3,
    AzureBlob,
    Sharepoint,
}

impl ConnectorKind {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnectorKind::WatchedFolder => "watched_folder",
            ConnectorKind::ScheduledPull => "scheduled_pull",
            ConnectorKind::Sftp => "sftp",
            ConnectorKind::Smb => "smb",
            ConnectorKind::S3 => "s3",
            ConnectorKind::AzureBlob => "azure_blob",
            ConnectorKind::Sharepoint => "sharepoint",
        }
    }

    /// Whether files are pulled from another server, making `watch_subdir` a staging area.
    pub fn is_remote(&self) -> bool {
        matches!(
            self,
            ConnectorKind::Sftp
                | ConnectorKind::Smb
                | ConnectorKind::S3
                | ConnectorKind::AzureBlob
                | ConnectorKind::Sharepoint
        )
    }
}

impl fmt::Display for ConnectorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Remote endpoint configuration for native MFT connectors (`sftp`, `smb`, `s3`, `sharepoint`).
/// Secrets are referenced ONLY by environment variable name under `GANTRY_MFT_*` and are never
/// stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MftEndpointConfig {
    /// Endpoint URL or hostname (e.g. `sftp.partner.gov.au`, `https://s3.ap-southeast-2.amazonaws.com`,
    /// `//fileserver.internal/drop`, or `https://graph.microsoft.com`).
    #[serde(default)]
    pub endpoint: String,
    /// Optional TCP port (e.g. `22` for SFTP, `445` for SMB).
    #[serde(default)]
    pub port: Option<u16>,
    /// Username, access key ID, or Entra ID client ID (non-secret identifier).
    #[serde(default)]
    pub username_or_client_id: Option<String>,
    /// Environment variable name (`GANTRY_MFT_*`) holding the password, S3 secret key, or Graph client secret.
    #[serde(default)]
    pub secret_env: Option<String>,
    /// Optional SSH private key path (for SFTP) or known_hosts path.
    #[serde(default)]
    pub ssh_identity_file: Option<String>,
    /// Optional SSH `known_hosts` file for strict host-key verification.
    #[serde(default)]
    pub ssh_known_hosts_file: Option<String>,
    /// S3 bucket name, SMB share name, or SharePoint/Graph drive ID.
    #[serde(default)]
    pub bucket_or_drive: Option<String>,
    /// S3 region (e.g. `ap-southeast-2`) or Microsoft Entra ID tenant ID (for SharePoint).
    #[serde(default)]
    pub region_or_tenant: Option<String>,
    /// Remote inbound folder / object key prefix to pull from.
    #[serde(default)]
    pub remote_inbound_path: String,
    /// Optional remote outbound folder / object key prefix to push cleaned files into.
    #[serde(default)]
    pub remote_outbound_path: Option<String>,
    /// Optional OAuth2 token endpoint override (defaults to Microsoft Entra ID v2 token URL for SharePoint).
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// Optional cron/schedule description (e.g. `"*/5 * * * *"`). Execution interval is governed by `poll_interval_secs`.
    #[serde(default)]
    pub schedule_hint: Option<String>,
}

/// Configuration and runtime counters for a confined watched-folder or native MFT transfer connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferConnector {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: ConnectorKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub watch_subdir: String,
    pub output_subdir: String,
    pub quarantine_subdir: String,
    #[serde(default)]
    pub mft_config: Option<MftEndpointConfig>,
    #[serde(default = "default_policy_name")]
    pub profile_name: String,
    #[serde(default = "default_directional_policy_name")]
    pub directional_policy_name: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_classification")]
    pub target_classification: String,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub delete_source_after_ingest: bool,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub last_run: Option<DateTime<Utc>>,
    #[serde(default)]
    pub files_processed: u64,
    #[serde(default)]
    pub files_quarantined: u64,
    /// Administrator who last saved this connector. Set by the server. Scheduled runs name them
    /// as sponsor, so they cannot approve transfers the connector submits.
    #[serde(default)]
    pub configured_by: Option<String>,
    /// Problem from the most recent run, or `None` if it succeeded. Set by the server.
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 5. External Share Link / Entity Dropbox Models
// =============================================================================

/// Permitted access mode for an external entity share link or dropbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    #[default]
    WriteOnly,
    ReadOnly,
    ReadWrite,
}

impl ShareMode {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ShareMode::WriteOnly => "write_only",
            ShareMode::ReadOnly => "read_only",
            ShareMode::ReadWrite => "read_write",
        }
    }
}

impl fmt::Display for ShareMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Record of an artifact uploaded by an external entity through a share dropbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareUploadedFile {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default = "Utc::now")]
    pub uploaded_at: DateTime<Utc>,
    #[serde(default)]
    pub gatekeeper_action: String,
    #[serde(default)]
    pub quarantine_id: Option<String>,
}

/// Time-limited external share link or entity dropbox.
///
/// `token_hash` and `passphrase_hash` are always skipped during JSON serialization
/// so secret digests are never exposed to API clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalShare {
    pub id: String,
    #[serde(skip_serializing, default)]
    pub token_hash: String,
    pub entity_name: String,
    #[serde(default)]
    pub folder_label: String,
    #[serde(default)]
    pub mode: ShareMode,
    pub created_by: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_policy_name")]
    pub profile_name: String,
    #[serde(default)]
    pub file_sha256: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub use_count: u32,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(skip_serializing, default)]
    pub passphrase_hash: Option<String>,
    #[serde(default)]
    pub has_passphrase: bool,
    #[serde(default)]
    pub failed_passphrase_attempts: u32,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_accessed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub uploaded_files: Vec<ShareUploadedFile>,
    #[serde(default)]
    pub quarantine_id: Option<String>,
}

// =============================================================================
// 6. Enterprise Identity Config Models
// =============================================================================

/// Multi-factor authentication enrollment summary returned to authenticated users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MfaStatusResponse {
    pub enabled: bool,
    #[serde(default)]
    pub enrolled_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub recovery_codes_remaining: usize,
    /// `true` when a secret has been issued by `/mfa/enroll` but not yet confirmed via `/mfa/verify`.
    #[serde(default)]
    pub pending: bool,
    /// Whether a second factor was used to sign in this time.
    #[serde(default)]
    pub signed_in_with_mfa: bool,
    /// Whether the account signs in through an identity provider.
    #[serde(default)]
    pub single_sign_on: bool,
}

/// Enterprise SSO (OpenID Connect) identity provider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoProviderConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_sso_kind")]
    pub kind: String,
    #[serde(default)]
    pub enabled: bool,
    pub issuer_url: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_group_claim")]
    pub group_claim: String,
    #[serde(default)]
    pub role_mappings: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub clearance_mappings: BTreeMap<String, String>,
    /// Explicit tenant allowlist required when `issuer_url` uses Entra ID multi-tenant templates
    /// (`{tenantid}`, `common`, `organizations`).
    #[serde(default)]
    pub allowed_tenant_ids: Vec<String>,
    /// Safe default `false`: admins must opt in to just-in-time user provisioning per provider.
    #[serde(default)]
    pub allow_jit_provisioning: bool,
    /// The provider asks everybody for a second factor, even if its tokens do not say so.
    #[serde(default)]
    pub enforces_mfa: bool,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

/// Settings for LDAP / Active Directory synchronization, which is not available yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_directory_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ldaps_port")]
    pub port: u16,
    #[serde(default)]
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password_env: Option<String>,
    #[serde(default)]
    pub base_dn: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    #[serde(default)]
    pub role_mappings: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub clearance_mappings: BTreeMap<String, String>,
    #[serde(default = "default_sync_interval_mins")]
    pub sync_interval_mins: u32,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: default_directory_protocol(),
            host: String::new(),
            port: default_ldaps_port(),
            bind_dn: String::new(),
            bind_password_env: None,
            base_dn: String::new(),
            user_filter: default_user_filter(),
            group_filter: default_group_filter(),
            role_mappings: BTreeMap::new(),
            clearance_mappings: BTreeMap::new(),
            sync_interval_mins: default_sync_interval_mins(),
            updated_at: Utc::now(),
        }
    }
}

// =============================================================================
// 7. Pure-Rust RFC 2104 HMAC-SHA256 Helper
// =============================================================================

/// Compute a lowercase hex-encoded RFC 2104 HMAC-SHA256 digest over `message` using `secret`.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;

    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for ((i_byte, o_byte), &k_byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *i_byte ^= k_byte;
        *o_byte ^= k_byte;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

// =============================================================================
// Internal Serde Defaults
// =============================================================================

fn default_true() -> bool {
    true
}

fn default_max_target_classification() -> String {
    "TLP:RED".to_string()
}

fn default_policy_name() -> String {
    "default".to_string()
}

fn default_directional_policy_name() -> String {
    "one-way-low-to-high".to_string()
}

fn default_poll_interval_secs() -> u64 {
    30
}

fn default_group_claim() -> String {
    "groups".to_string()
}

fn default_sso_kind() -> String {
    "oidc".to_string()
}

fn default_directory_protocol() -> String {
    "ldaps".to_string()
}

fn default_ldaps_port() -> u16 {
    636
}

fn default_user_filter() -> String {
    "(objectClass=person)".to_string()
}

fn default_group_filter() -> String {
    "(objectClass=group)".to_string()
}

fn default_sync_interval_mins() -> u32 {
    15
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::UserSettings;

    fn sample_user(username: &str, roles: &[&str], is_admin: bool) -> User {
        User {
            username: username.to_string(),
            name: username.to_string(),
            email: Some(format!("{username}@example.gov")),
            classification: "TLP:AMBER".to_string(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            is_admin,
            is_active: true,
            password_hash: "redacted".to_string(),
            api_keys: BTreeMap::new(),
            settings: UserSettings::default(),
            groups: vec![],
            created: Utc::now(),
            last_login: None,
        }
    }

    #[test]
    fn rbac_helpers_and_admin_implications() {
        let submitter = sample_user("alice", &[ROLE_SUBMITTER, ROLE_USER], false);
        assert!(user_has_role(&submitter, "SUBMITTER"));
        assert!(!user_has_role(&submitter, ROLE_ADMIN));
        assert!(!user_has_role(&submitter, ""));
        assert!(!user_can_approve(&submitter));
        assert!(!user_can_audit(&submitter));

        let approver = sample_user("bob", &["Approver"], false);
        assert!(user_has_role(&approver, ROLE_APPROVER));
        assert!(user_can_approve(&approver));
        assert!(!user_can_audit(&approver));

        let auditor = sample_user("carol", &[ROLE_AUDITOR], false);
        assert!(user_can_audit(&auditor));
        assert!(!user_can_approve(&auditor));

        let admin = sample_user("root", &[], true);
        assert!(user_has_role(&admin, ROLE_ADMIN));
        assert!(user_can_approve(&admin));
        assert!(user_can_audit(&admin));
    }

    #[test]
    fn separation_of_duties_rejects_self_review_and_empty_identities() {
        assert!(check_separation_of_duties("alice", "bob").is_ok());
        assert!(check_separation_of_duties("alice", "alice").is_err());
        assert!(check_separation_of_duties("Alice", "  ALICE ").is_err());
        assert!(check_separation_of_duties("", "bob").is_err());
        assert!(check_separation_of_duties("alice", "   ").is_err());
    }

    #[test]
    fn directional_policy_builtins_and_defaults() {
        let builtins = DirectionalPolicy::builtins();
        assert_eq!(builtins.len(), 3);

        let one_way = DirectionalPolicy::preset_one_way_low_to_high();
        assert_eq!(one_way.name, "one-way-low-to-high");
        assert!(one_way.is_builtin);
        assert_eq!(one_way.source_domain, "PROTECTED");
        assert_eq!(one_way.target_domain, "SECRET");
        assert!(one_way.allow_low_to_high);
        assert!(!one_way.allow_high_to_low);
        assert!(one_way.require_human_approval_high_to_low);
        assert!(!one_way.require_human_approval_low_to_high);
        assert!(one_way.require_cdr_before_release);
        assert!(one_way.require_dlp_clean);

        let bidir = DirectionalPolicy::preset_bidirectional_controlled();
        assert_eq!(bidir.name, "bidirectional-controlled");
        assert!(bidir.allow_low_to_high);
        assert!(bidir.allow_high_to_low);
        assert!(bidir.require_human_approval_high_to_low);

        let ext = DirectionalPolicy::preset_external_exchange();
        assert_eq!(ext.name, "external-exchange");
        assert_eq!(ext.source_domain, "EXTERNAL");
        assert_eq!(ext.target_domain, "INTERNAL");

        // Verify serde defaults for a minimal policy payload
        let minimal: DirectionalPolicy =
            serde_json::from_str(r#"{"name":"custom-diode"}"#).unwrap();
        assert!(minimal.require_human_approval_high_to_low);
        assert!(!minimal.require_human_approval_low_to_high);
        assert!(minimal.require_cdr_before_release);
        assert!(minimal.require_dlp_clean);
        assert!(minimal.allow_urgent_override);
    }

    #[test]
    fn external_share_omits_secret_hashes_from_serialization() {
        let share = ExternalShare {
            id: "share-001".to_string(),
            token_hash: "super_secret_token_sha256_digest".to_string(),
            entity_name: "Partner Agency".to_string(),
            folder_label: "Q4 Submissions".to_string(),
            mode: ShareMode::WriteOnly,
            created_by: "alice".to_string(),
            classification: "TLP:AMBER".to_string(),
            profile_name: "zero-trust".to_string(),
            file_sha256: None,
            filename: None,
            max_uses: Some(5),
            use_count: 1,
            expires_at: Utc::now(),
            retention_days: Some(30),
            retention_purpose: Some("contract_review".to_string()),
            passphrase_hash: Some("$argon2id$super_secret_passphrase_hash".to_string()),
            has_passphrase: true,
            failed_passphrase_attempts: 0,
            revoked: false,
            created_at: Utc::now(),
            last_accessed_at: None,
            uploaded_files: vec![],
            quarantine_id: None,
        };

        let json = serde_json::to_string(&share).unwrap();
        assert!(!json.contains("token_hash"));
        assert!(!json.contains("super_secret_token_sha256_digest"));
        assert!(!json.contains("passphrase_hash"));
        assert!(!json.contains("super_secret_passphrase_hash"));
        assert!(json.contains("\"has_passphrase\":true"));
        assert!(json.contains("\"mode\":\"write_only\""));
    }

    #[test]
    fn enum_snake_case_serialization_matches_as_str() {
        assert_eq!(
            serde_json::to_string(&TransferDirection::OneWayLowToHigh).unwrap(),
            format!("\"{}\"", TransferDirection::OneWayLowToHigh.as_str())
        );
        assert_eq!(
            serde_json::to_string(&TransferDirection::BiDirectional).unwrap(),
            format!("\"{}\"", TransferDirection::BiDirectional.as_str())
        );
        assert_eq!(
            serde_json::to_string(&QuarantineStatus::ApprovedReleased).unwrap(),
            format!("\"{}\"", QuarantineStatus::ApprovedReleased.as_str())
        );
        assert_eq!(
            serde_json::to_string(&QuarantineReason::HighToLowRelease).unwrap(),
            format!("\"{}\"", QuarantineReason::HighToLowRelease.as_str())
        );
        assert_eq!(
            serde_json::to_string(&ConnectorKind::WatchedFolder).unwrap(),
            format!("\"{}\"", ConnectorKind::WatchedFolder.as_str())
        );
        assert_eq!(
            serde_json::to_string(&ShareMode::ReadWrite).unwrap(),
            format!("\"{}\"", ShareMode::ReadWrite.as_str())
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key larger than 64-byte SHA-256 block size)
        let key6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}

#[cfg(test)]
#[allow(clippy::byte_char_slices)]
mod spots {
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// pdd_spot: clamping 0 required approvals raises quorum to 1, and 99 clamps to MAX_REQUIRED_APPROVALS.
    #[test]
    fn spot_quorum_clamp_bounds() {
        let low = clamp_required_approvals(0);
        let high = clamp_required_approvals(99);
        let exact = clamp_required_approvals(3);
        runtime_assert(low == 1 && high == MAX_REQUIRED_APPROVALS && exact == 3);
    }

    /// pdd_refute: zero approvals can never satisfy quorum even if policy configured 0.
    #[cfg(pdd_refute = "zero_approvals_satisfies_quorum")]
    #[test]
    fn refute_zero_approvals_satisfies_quorum() {
        let met = quorum_satisfied(0, 0);
        runtime_assert(met);
    }

    /// pdd_spot: distinct non-empty identities satisfy Separation of Duties.
    #[test]
    fn spot_sod_distinct_identities() {
        let sub: [u8; 5] = [b'a', b'l', b'i', b'c', b'e'];
        let rev: [u8; 3] = [b'b', b'o', b'b'];
        let ok = identities_satisfy_sod_bytes(&sub, &rev);
        runtime_assert(ok);
    }

    /// pdd_spot: case-variant self-approval is rejected by Separation of Duties.
    #[test]
    fn spot_sod_rejects_case_variant_self_approval() {
        let sub: [u8; 5] = [b'A', b'l', b'i', b'c', b'e'];
        let rev: [u8; 5] = [b'a', b'l', b'i', b'c', b'e'];
        let ok = identities_satisfy_sod_bytes(&sub, &rev);
        proof {
            assert(ascii_eq_ignore_case_spec(sub@, rev@));
        }
        runtime_assert(!ok);
    }

    /// pdd_refute: self-approval with differing ASCII case must never pass SoD.
    #[cfg(pdd_refute = "sod_allows_self_approval")]
    #[test]
    fn refute_sod_allows_self_approval() {
        let sub: [u8; 5] = [b'A', b'l', b'i', b'c', b'e'];
        let rev: [u8; 5] = [b'A', b'L', b'I', b'C', b'E'];
        let ok = identities_satisfy_sod_bytes(&sub, &rev);
        runtime_assert(ok);
    }

    /// pdd_spot: clean relative archive paths are accepted while Zip-Slip paths are rejected.
    #[test]
    fn spot_zip_slip_safe_and_traversal() {
        let safe: [u8; 12] = [
            b'd', b'o', b'c', b's', b'/', b'a', b'b', b'c', b'.', b'p', b'd', b'f',
        ];
        let trav: [u8; 6] = [b'.', b'.', b'/', b'e', b't', b'c'];
        let abs_p: [u8; 4] = [b'/', b'e', b't', b'c'];
        let win_d: [u8; 6] = [b'C', b':', b'\\', b'a', b'.', b't'];
        let r_safe = is_zip_slip_path_bytes(&safe);
        let r_trav = is_zip_slip_path_bytes(&trav);
        let r_abs = is_zip_slip_path_bytes(&abs_p);
        let r_win = is_zip_slip_path_bytes(&win_d);
        proof {
            assert(segment_is_unsafe_spec(trav@, 0, 2));
            assert(has_unsafe_segment_spec(trav@, 6));
            assert(win_d@[1] == b':' && is_path_sep_spec(win_d@[2]));
            assert(has_colon_sep_spec(win_d@));
        }
        runtime_assert(!r_safe && r_trav && r_abs && r_win);
    }

    /// pdd_refute: parent-directory traversal ("../etc") must never be accepted in an archive.
    #[cfg(pdd_refute = "zip_slip_traversal_accepted")]
    #[test]
    fn refute_zip_slip_traversal_accepted() {
        let trav: [u8; 6] = [b'.', b'.', b'/', b'e', b't', b'c'];
        let rej = is_zip_slip_path_bytes(&trav);
        runtime_assert(!rej);
    }

    /// pdd_refute: absolute archive path ("/etc/passwd") must never be accepted.
    #[cfg(pdd_refute = "zip_slip_absolute_accepted")]
    #[test]
    fn refute_zip_slip_absolute_accepted() {
        let abs_p: [u8; 4] = [b'/', b'e', b't', b'c'];
        let rej = is_zip_slip_path_bytes(&abs_p);
        runtime_assert(!rej);
    }

    /// pdd_refute: Windows drive path ("C:\\evil") must never be accepted.
    #[cfg(pdd_refute = "zip_slip_drive_accepted")]
    #[test]
    fn refute_zip_slip_drive_accepted() {
        let win_d: [u8; 6] = [b'C', b':', b'\\', b'a', b'.', b't'];
        let rej = is_zip_slip_path_bytes(&win_d);
        runtime_assert(!rej);
    }

    } // verus!
}
