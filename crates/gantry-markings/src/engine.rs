use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use vstd::prelude::*;

use crate::config::{
    ClassificationDefinition, Color, CssStyle, GroupDef, LevelDef, RequiredDef, SubgroupDef,
};
use crate::error::MarkingsError;

verus! {

/// Minimum allowed classification level numeric value.
pub const MIN_LVL: i32 = 1;
/// Maximum allowed classification level numeric value.
pub const MAX_LVL: i32 = 10_000;
/// Sentinel level for null/empty internal state.
pub const NULL_LVL: i32 = 0;
/// Sentinel level reserved for invalid classifications.
pub const INVALID_LVL: i32 = 10_001;
/// Reserved sentinel name rejected in definitions.
pub const INVALID_CLASSIFICATION: &str = "INVALID";
/// Reserved sentinel short name rejected in definitions.
pub const INVALID_SHORT_CLASSIFICATION: &str = "INV";
/// Sentinel stored in access control group lists when no group/subgroup applies.
pub const EMPTY_GROUP: &str = "__EMPTY__";

/// Parsed structured representation of a classification string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassificationParts {
    /// Effective numeric level.
    pub level: i32,
    /// Canonical short names of conjunctive required markings.
    pub required: Vec<String>,
    /// Canonical short names of disjunctive groups (empty = unrestricted by group).
    pub groups: Vec<String>,
    /// Canonical short names of disjunctive subgroups (empty = unrestricted by subgroup).
    pub subgroups: Vec<String>,
}

/// Row-level security access control fields for datastore / search index filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessControlParts {
    pub access_lvl: i32,
    pub access_req: Vec<String>,
    pub access_grp1: Vec<String>,
    pub access_grp2: Vec<String>,
}

/// A classification level number is valid iff it lies within `[MIN_LVL, MAX_LVL]`.
pub open spec fn is_valid_level_spec(lvl: i32) -> bool {
    MIN_LVL <= lvl && lvl <= MAX_LVL
}

/// Whether a sequence of strings contains an element with character sequence `needle`.
pub open spec fn seq_contains_str(xs: Seq<String>, needle: Seq<char>) -> bool {
    exists|i: int| 0 <= i < xs.len() && (#[trigger] xs[i])@ == needle
}

/// Whether every string in `needles` appears in `haystack` (subset inclusion on string views).
pub open spec fn all_in_spec(needles: Seq<String>, haystack: Seq<String>) -> bool {
    forall|i: int| 0 <= i < needles.len() ==> seq_contains_str(haystack, (#[trigger] needles[i])@)
}

/// Whether at least one string in `needles` appears in `haystack` (non-empty intersection).
pub open spec fn any_in_spec(needles: Seq<String>, haystack: Seq<String>) -> bool {
    exists|i: int| 0 <= i < needles.len() && seq_contains_str(haystack, (#[trigger] needles[i])@)
}

/// Formal specification of user-clearance-to-document access control over parsed parts.
///
/// Access is granted iff:
/// 1. User level is at least target level.
/// 2. User holds every conjunctive required marking of the target.
/// 3. Target has no group restriction, or shares at least one group with the user.
/// 4. Target has no subgroup restriction, or shares at least one subgroup with the user.
pub open spec fn parts_is_accessible_spec(
    user: &ClassificationParts,
    target: &ClassificationParts,
) -> bool {
    user.level >= target.level
        && all_in_spec(target.required@, user.required@)
        && (target.groups@.len() == 0 || any_in_spec(target.groups@, user.groups@))
        && (target.subgroups@.len() == 0 || any_in_spec(target.subgroups@, user.subgroups@))
}

/// Formal specification of document-to-document security lattice dominance (`dom >= sub`).
///
/// `dom` dominates `sub` iff:
/// 1. `dom.level >= sub.level`.
/// 2. Every conjunctive required marking of `sub` is also required by `dom`.
/// 3. If `sub` restricts groups, `dom` also restricts groups to a non-empty subset of `sub.groups`.
/// 4. If `sub` restricts subgroups, `dom` also restricts subgroups to a non-empty subset of `sub.subgroups`.
pub open spec fn parts_dominates_spec(
    dom: &ClassificationParts,
    sub: &ClassificationParts,
) -> bool {
    dom.level >= sub.level
        && all_in_spec(sub.required@, dom.required@)
        && (sub.groups@.len() == 0
            || (dom.groups@.len() > 0 && all_in_spec(dom.groups@, sub.groups@)))
        && (sub.subgroups@.len() == 0
            || (dom.subgroups@.len() > 0 && all_in_spec(dom.subgroups@, sub.subgroups@)))
}

/// Formal specification of row-level datastore access control between two `AccessControlParts`.
pub open spec fn grants_access_to_spec(
    user: &AccessControlParts,
    target: &AccessControlParts,
) -> bool {
    user.access_lvl >= target.access_lvl
        && all_in_spec(target.access_req@, user.access_req@)
        && (seq_contains_str(target.access_grp1@, EMPTY_GROUP@)
            || any_in_spec(target.access_grp1@, user.access_grp1@))
        && (seq_contains_str(target.access_grp2@, EMPTY_GROUP@)
            || any_in_spec(target.access_grp2@, user.access_grp2@))
}

/// Formal specification of outbound egress restriction under a level threshold.
///
/// A classification is blocked from leaving the host whenever its level meets or exceeds
/// `threshold` (e.g., `TLP:AMBER+STRICT` = 125 under FIRST TLP 2.0 or `PROTECTED` = 120 under
/// AU PSPF/ISM), OR it carries any conjunctive required caveat, OR any dissemination group.
pub open spec fn parts_restricted_for_egress_spec(
    parts: &ClassificationParts,
    threshold: i32,
) -> bool {
    parts.level >= threshold
        || parts.required@.len() > 0
        || parts.groups@.len() > 0
}

/// Proof: sentinel levels `NULL_LVL` and `INVALID_LVL` lie strictly outside the valid level range.
pub proof fn lemma_level_sentinels_outside_valid_range()
    ensures
        !is_valid_level_spec(NULL_LVL),
        !is_valid_level_spec(INVALID_LVL),
{
}

/// Proof: document dominance is reflexive — every classification dominates itself.
pub proof fn lemma_dominates_reflexive(p: &ClassificationParts)
    ensures
        parts_dominates_spec(p, p),
{
    assert forall|i: int| 0 <= i < p.required@.len() implies seq_contains_str(
        p.required@,
        (#[trigger] p.required@[i])@,
    ) by {
        assert(p.required@[i]@ == p.required@[i]@);
    };
    assert forall|i: int| 0 <= i < p.groups@.len() implies seq_contains_str(
        p.groups@,
        (#[trigger] p.groups@[i])@,
    ) by {
        assert(p.groups@[i]@ == p.groups@[i]@);
    };
    assert forall|i: int| 0 <= i < p.subgroups@.len() implies seq_contains_str(
        p.subgroups@,
        (#[trigger] p.subgroups@[i])@,
    ) by {
        assert(p.subgroups@[i]@ == p.subgroups@[i]@);
    };
}

/// Proof: document dominance is transitive (`a >= b` and `b >= c` implies `a >= c`).
pub proof fn lemma_dominates_transitive(
    a: &ClassificationParts,
    b: &ClassificationParts,
    c: &ClassificationParts,
)
    requires
        parts_dominates_spec(a, b),
        parts_dominates_spec(b, c),
    ensures
        parts_dominates_spec(a, c),
{
    assert forall|i: int| 0 <= i < c.required@.len() implies seq_contains_str(
        a.required@,
        (#[trigger] c.required@[i])@,
    ) by {
        let j = choose|j: int|
            0 <= j < b.required@.len() && (#[trigger] b.required@[j])@ == c.required@[i]@;
        assert(seq_contains_str(a.required@, b.required@[j]@));
    };
    if c.groups@.len() > 0 {
        assert(b.groups@.len() > 0);
        assert(a.groups@.len() > 0);
        assert forall|i: int| 0 <= i < a.groups@.len() implies seq_contains_str(
            c.groups@,
            (#[trigger] a.groups@[i])@,
        ) by {
            let j = choose|j: int|
                0 <= j < b.groups@.len() && (#[trigger] b.groups@[j])@ == a.groups@[i]@;
            assert(seq_contains_str(c.groups@, b.groups@[j]@));
        };
    }
    if c.subgroups@.len() > 0 {
        assert(b.subgroups@.len() > 0);
        assert(a.subgroups@.len() > 0);
        assert forall|i: int| 0 <= i < a.subgroups@.len() implies seq_contains_str(
            c.subgroups@,
            (#[trigger] a.subgroups@[i])@,
        ) by {
            let j = choose|j: int|
                0 <= j < b.subgroups@.len() && (#[trigger] b.subgroups@[j])@ == a.subgroups@[i]@;
            assert(seq_contains_str(c.subgroups@, b.subgroups@[j]@));
        };
    }
}

/// Proof (Bell-LaPadula / cross-domain release soundness):
/// If document `dom` dominates `sub`, then every user permitted to read `dom` is also permitted to
/// read `sub`. Consequently, upgrading from `sub` to `dom` never widens access.
pub proof fn lemma_dominates_implies_access_monotonicity(
    dom: &ClassificationParts,
    sub: &ClassificationParts,
    user: &ClassificationParts,
)
    requires
        parts_dominates_spec(dom, sub),
        parts_is_accessible_spec(user, dom),
    ensures
        parts_is_accessible_spec(user, sub),
{
    assert forall|i: int| 0 <= i < sub.required@.len() implies seq_contains_str(
        user.required@,
        (#[trigger] sub.required@[i])@,
    ) by {
        let j = choose|j: int|
            0 <= j < dom.required@.len() && (#[trigger] dom.required@[j])@ == sub.required@[i]@;
        assert(seq_contains_str(user.required@, dom.required@[j]@));
    };
    if sub.groups@.len() > 0 {
        assert(dom.groups@.len() > 0);
        let d_idx = choose|i: int|
            0 <= i < dom.groups@.len()
                && seq_contains_str(user.groups@, (#[trigger] dom.groups@[i])@);
        assert(seq_contains_str(sub.groups@, dom.groups@[d_idx]@));
        let s_idx = choose|k: int|
            0 <= k < sub.groups@.len() && (#[trigger] sub.groups@[k])@ == dom.groups@[d_idx]@;
        assert(seq_contains_str(user.groups@, sub.groups@[s_idx]@));
    }
    if sub.subgroups@.len() > 0 {
        assert(dom.subgroups@.len() > 0);
        let d_idx = choose|i: int|
            0 <= i < dom.subgroups@.len()
                && seq_contains_str(user.subgroups@, (#[trigger] dom.subgroups@[i])@);
        assert(seq_contains_str(sub.subgroups@, dom.subgroups@[d_idx]@));
        let s_idx = choose|k: int|
            0 <= k < sub.subgroups@.len()
                && (#[trigger] sub.subgroups@[k])@ == dom.subgroups@[d_idx]@;
        assert(seq_contains_str(user.subgroups@, sub.subgroups@[s_idx]@));
    }
}

/// Proof: row-level `AccessControlParts::grants_access_to` is mathematically equivalent to
/// `parts_is_accessible` when empty group/subgroup lists are encoded as `[EMPTY_GROUP]` and
/// real group/subgroup names never equal `EMPTY_GROUP`.
pub proof fn lemma_access_control_matches_parts(
    user: &ClassificationParts,
    target: &ClassificationParts,
    user_acl: &AccessControlParts,
    target_acl: &AccessControlParts,
)
    requires
        user_acl.access_lvl == user.level,
        target_acl.access_lvl == target.level,
        user_acl.access_req@ == user.required@,
        target_acl.access_req@ == target.required@,
        !seq_contains_str(user.groups@, EMPTY_GROUP@),
        !seq_contains_str(target.groups@, EMPTY_GROUP@),
        !seq_contains_str(user.subgroups@, EMPTY_GROUP@),
        !seq_contains_str(target.subgroups@, EMPTY_GROUP@),
        user.groups@.len() == 0 ==> (user_acl.access_grp1@.len() == 1
            && user_acl.access_grp1@[0]@ == EMPTY_GROUP@),
        user.groups@.len() > 0 ==> user_acl.access_grp1@ == user.groups@,
        target.groups@.len() == 0 ==> (target_acl.access_grp1@.len() == 1
            && target_acl.access_grp1@[0]@ == EMPTY_GROUP@),
        target.groups@.len() > 0 ==> target_acl.access_grp1@ == target.groups@,
        user.subgroups@.len() == 0 ==> (user_acl.access_grp2@.len() == 1
            && user_acl.access_grp2@[0]@ == EMPTY_GROUP@),
        user.subgroups@.len() > 0 ==> user_acl.access_grp2@ == user.subgroups@,
        target.subgroups@.len() == 0 ==> (target_acl.access_grp2@.len() == 1
            && target_acl.access_grp2@[0]@ == EMPTY_GROUP@),
        target.subgroups@.len() > 0 ==> target_acl.access_grp2@ == target.subgroups@,
    ensures
        grants_access_to_spec(user_acl, target_acl) <==> parts_is_accessible_spec(user, target),
{
    if target.groups@.len() == 0 {
        assert(target_acl.access_grp1@[0]@ == EMPTY_GROUP@);
        assert(seq_contains_str(target_acl.access_grp1@, EMPTY_GROUP@));
    } else if user.groups@.len() == 0 {
        assert(!seq_contains_str(target_acl.access_grp1@, EMPTY_GROUP@));
        assert(!any_in_spec(target_acl.access_grp1@, user_acl.access_grp1@)) by {
            if any_in_spec(target_acl.access_grp1@, user_acl.access_grp1@) {
                let i = choose|i: int|
                    0 <= i < target_acl.access_grp1@.len()
                        && seq_contains_str(
                            user_acl.access_grp1@,
                            (#[trigger] target_acl.access_grp1@[i])@,
                        );
                let j = choose|j: int|
                    0 <= j < user_acl.access_grp1@.len()
                        && (#[trigger] user_acl.access_grp1@[j])@ == target_acl.access_grp1@[i]@;
                assert(j == 0);
                assert(target.groups@[i]@ == EMPTY_GROUP@);
                assert(seq_contains_str(target.groups@, EMPTY_GROUP@));
            }
        };
    }

    if target.subgroups@.len() == 0 {
        assert(target_acl.access_grp2@[0]@ == EMPTY_GROUP@);
        assert(seq_contains_str(target_acl.access_grp2@, EMPTY_GROUP@));
    } else if user.subgroups@.len() == 0 {
        assert(!seq_contains_str(target_acl.access_grp2@, EMPTY_GROUP@));
        assert(!any_in_spec(target_acl.access_grp2@, user_acl.access_grp2@)) by {
            if any_in_spec(target_acl.access_grp2@, user_acl.access_grp2@) {
                let i = choose|i: int|
                    0 <= i < target_acl.access_grp2@.len()
                        && seq_contains_str(
                            user_acl.access_grp2@,
                            (#[trigger] target_acl.access_grp2@[i])@,
                        );
                let j = choose|j: int|
                    0 <= j < user_acl.access_grp2@.len()
                        && (#[trigger] user_acl.access_grp2@[j])@ == target_acl.access_grp2@[i]@;
                assert(j == 0);
                assert(target.subgroups@[i]@ == EMPTY_GROUP@);
                assert(seq_contains_str(target.subgroups@, EMPTY_GROUP@));
            }
        };
    }
}

/// Proof: outbound egress restriction is monotone under document dominance.
/// If `dom` dominates `sub` and `sub` is blocked from outbound egress at `threshold`,
/// then `dom` is guaranteed to also be blocked — raising level, adding caveats, or narrowing
/// dissemination groups can never escape the egress block.
pub proof fn lemma_egress_block_monotone_under_dominance(
    dom: &ClassificationParts,
    sub: &ClassificationParts,
    threshold: i32,
)
    requires
        parts_dominates_spec(dom, sub),
        parts_restricted_for_egress_spec(sub, threshold),
    ensures
        parts_restricted_for_egress_spec(dom, threshold),
{
    if sub.level >= threshold {
        assert(dom.level >= threshold);
    } else if sub.required@.len() > 0 {
        assert(seq_contains_str(dom.required@, sub.required@[0]@));
        assert(dom.required@.len() > 0);
    } else {
        assert(sub.groups@.len() > 0);
        assert(dom.groups@.len() > 0);
    }
}

/// Checks whether a numeric classification level falls in the permitted `[MIN_LVL, MAX_LVL]` range.
#[allow(clippy::manual_range_contains)]
pub fn is_valid_level_number(lvl: i32) -> (valid: bool)
    ensures
        // Returns true iff lvl is within [MIN_LVL, MAX_LVL].
        valid == is_valid_level_spec(lvl),
{
    lvl >= MIN_LVL && lvl <= MAX_LVL
}

/// Returns `true` iff `haystack` contains a string equal to `needle`.
fn slice_contains_str(haystack: &[String], needle: &str) -> (found: bool)
    ensures
        // Returns true iff some element of haystack matches needle.
        found == seq_contains_str(haystack@, needle@),
{
    let mut i: usize = 0;
    while i < haystack.len()
        invariant
            // Index stays within bounds of haystack.
            i <= haystack.len(),
            // No earlier element matched needle.
            forall|k: int| 0 <= k < i ==> (#[trigger] haystack@[k])@ != needle@,
        decreases haystack.len() - i,
    {
        if haystack[i].as_str() == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` iff every element in `needles` is present in `haystack`.
fn slice_all_in(needles: &[String], haystack: &[String]) -> (ok: bool)
    ensures
        // Returns true iff every string in needles appears in haystack.
        ok == all_in_spec(needles@, haystack@),
{
    let mut i: usize = 0;
    while i < needles.len()
        invariant
            // Index stays within bounds of needles.
            i <= needles.len(),
            // Every needle checked so far is present in haystack.
            forall|k: int| 0 <= k < i ==> seq_contains_str(haystack@, (#[trigger] needles@[k])@),
        decreases needles.len() - i,
    {
        if !slice_contains_str(haystack, needles[i].as_str()) {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` iff at least one element in `needles` is present in `haystack`.
fn slice_any_in(needles: &[String], haystack: &[String]) -> (ok: bool)
    ensures
        // Returns true iff needles and haystack share at least one string.
        ok == any_in_spec(needles@, haystack@),
{
    let mut i: usize = 0;
    while i < needles.len()
        invariant
            // Index stays within bounds of needles.
            i <= needles.len(),
            // No needle checked so far appeared in haystack.
            forall|k: int| 0 <= k < i ==> !seq_contains_str(haystack@, (#[trigger] needles@[k])@),
        decreases needles.len() - i,
    {
        if slice_contains_str(haystack, needles[i].as_str()) {
            return true;
        }
        i += 1;
    }
    false
}

/// Evaluate user-to-document access control over already-parsed `ClassificationParts`.
pub fn parts_is_accessible(user: &ClassificationParts, target: &ClassificationParts) -> (allowed: bool)
    ensures
        // Grants access iff level, conjunctive required markings, and disjunctive group/subgroup rules hold.
        allowed == parts_is_accessible_spec(user, target),
{
    // 1. Hierarchical level check: user.level >= target.level
    if user.level < target.level {
        return false;
    }
    // 2. Conjunctive required markings: target.required subset of user.required
    if !slice_all_in(target.required.as_slice(), user.required.as_slice()) {
        return false;
    }
    // 3. Disjunctive groups: target has no group restriction OR shares >= 1 group with user
    if !target.groups.is_empty()
        && !slice_any_in(target.groups.as_slice(), user.groups.as_slice())
    {
        return false;
    }
    // 4. Disjunctive subgroups: target has no subgroup restriction OR shares >= 1 subgroup with user
    if !target.subgroups.is_empty()
        && !slice_any_in(target.subgroups.as_slice(), user.subgroups.as_slice())
    {
        return false;
    }
    true
}

/// Evaluate true document-to-document lattice dominance (`dom >= sub`) over parsed parts.
pub fn parts_dominates(dom: &ClassificationParts, sub: &ClassificationParts) -> (dominates: bool)
    ensures
        // Returns true iff dom is at least as restrictive as sub across level, required, groups, and subgroups.
        dominates == parts_dominates_spec(dom, sub),
{
    // 1. Hierarchical level dominance: dom.level >= sub.level
    if dom.level < sub.level {
        return false;
    }
    // 2. Conjunctive required markings: sub.required subset of dom.required
    if !slice_all_in(sub.required.as_slice(), dom.required.as_slice()) {
        return false;
    }
    // 3. Disjunctive groups: narrower dissemination set dominates broader set
    if !sub.groups.is_empty()
        && (dom.groups.is_empty() || !slice_all_in(dom.groups.as_slice(), sub.groups.as_slice()))
    {
        return false;
    }
    // 4. Disjunctive subgroups: narrower subgroup set dominates broader set
    if !sub.subgroups.is_empty()
        && (dom.subgroups.is_empty()
            || !slice_all_in(dom.subgroups.as_slice(), sub.subgroups.as_slice()))
    {
        return false;
    }
    true
}

/// Evaluate whether parsed `ClassificationParts` must be blocked from outbound external egress
/// at or above `threshold` (or whenever any required caveat or dissemination group is present).
pub fn parts_restricted_for_egress(parts: &ClassificationParts, threshold: i32) -> (blocked: bool)
    ensures
        // Blocks outbound egress iff level >= threshold, or any required caveat or group is present.
        blocked == parts_restricted_for_egress_spec(parts, threshold),
{
    parts.level >= threshold || !parts.required.is_empty() || !parts.groups.is_empty()
}

impl AccessControlParts {
    /// Evaluate row-level access control directly between a user's `AccessControlParts`
    /// and a target document's `AccessControlParts`.
    pub fn grants_access_to(&self, target: &AccessControlParts) -> (allowed: bool)
        ensures
            // Grants row-level access iff level, required markings, and disjunctive group/subgroup rules hold.
            allowed == grants_access_to_spec(self, target),
    {
        if self.access_lvl < target.access_lvl {
            return false;
        }
        // User must hold every required marking of target
        if !slice_all_in(target.access_req.as_slice(), self.access_req.as_slice()) {
            return false;
        }
        // Group 1 (disjunctive): accessible if target has __EMPTY__ or shares at least one group
        let grp1_ok = slice_contains_str(target.access_grp1.as_slice(), EMPTY_GROUP)
            || slice_any_in(target.access_grp1.as_slice(), self.access_grp1.as_slice());
        if !grp1_ok {
            return false;
        }
        // Group 2 / subgroups (disjunctive)
        let grp2_ok = slice_contains_str(target.access_grp2.as_slice(), EMPTY_GROUP)
            || slice_any_in(target.access_grp2.as_slice(), self.access_grp2.as_slice());
        grp2_ok
    }
}

} // verus!

#[derive(Serialize)]
struct ClassificationPartsSer<'a> {
    level: i32,
    required: &'a [String],
    groups: &'a [String],
    subgroups: &'a [String],
}

#[derive(Deserialize)]
struct ClassificationPartsDe {
    level: i32,
    required: Vec<String>,
    groups: Vec<String>,
    subgroups: Vec<String>,
}

impl Serialize for ClassificationParts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ClassificationPartsSer {
            level: self.level,
            required: &self.required,
            groups: &self.groups,
            subgroups: &self.subgroups,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ClassificationParts {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ClassificationPartsDe::deserialize(deserializer)?;
        Ok(Self {
            level: wire.level,
            required: wire.required,
            groups: wire.groups,
            subgroups: wire.subgroups,
        })
    }
}

#[derive(Serialize)]
struct AccessControlPartsSer<'a> {
    #[serde(rename = "__access_lvl__")]
    access_lvl: i32,
    #[serde(rename = "__access_req__")]
    access_req: &'a [String],
    #[serde(rename = "__access_grp1__")]
    access_grp1: &'a [String],
    #[serde(rename = "__access_grp2__")]
    access_grp2: &'a [String],
}

#[derive(Deserialize)]
struct AccessControlPartsDe {
    #[serde(rename = "__access_lvl__")]
    access_lvl: i32,
    #[serde(rename = "__access_req__")]
    access_req: Vec<String>,
    #[serde(rename = "__access_grp1__")]
    access_grp1: Vec<String>,
    #[serde(rename = "__access_grp2__")]
    access_grp2: Vec<String>,
}

impl Serialize for AccessControlParts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AccessControlPartsSer {
            access_lvl: self.access_lvl,
            access_req: &self.access_req,
            access_grp1: &self.access_grp1,
            access_grp2: &self.access_grp2,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AccessControlParts {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = AccessControlPartsDe::deserialize(deserializer)?;
        Ok(Self {
            access_lvl: wire.access_lvl,
            access_req: wire.access_req,
            access_grp1: wire.access_grp1,
            access_grp2: wire.access_grp2,
        })
    }
}

/// Pure-Rust hierarchical classification and markings engine faithful to
/// `assemblyline-markings` and `assemblyline/common/classification.py`.
#[derive(Debug, Clone)]
pub struct ClassificationEngine {
    definition: ClassificationDefinition,
    /// Map from level number -> LevelDef (normalized uppercase names)
    levels_by_lvl: BTreeMap<i32, LevelDef>,
    /// Map from any uppercase token (name, short_name, alias) -> level number
    level_lookup: HashMap<String, i32>,

    /// Map from canonical uppercase short_name -> RequiredDef
    required_by_short: BTreeMap<String, RequiredDef>,
    /// Map from any uppercase token (name, short_name, alias) -> canonical short_name
    required_lookup: HashMap<String, String>,

    /// Map from canonical uppercase short_name -> GroupDef
    groups_by_short: BTreeMap<String, GroupDef>,
    /// Map from any uppercase token (name, short_name, solitary_display_name) -> canonical short_name
    group_lookup: HashMap<String, String>,
    /// Multi-group or single-group alias -> set of canonical short_names
    group_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Groups marked `auto_select: true`
    groups_auto_select: Vec<String>,

    /// Map from canonical uppercase short_name -> SubgroupDef
    subgroups_by_short: BTreeMap<String, SubgroupDef>,
    /// Map from any uppercase token (name, short_name) -> canonical short_name
    subgroup_lookup: HashMap<String, String>,
    /// Multi-subgroup or single-subgroup alias -> set of canonical short_names
    subgroup_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Subgroups marked `auto_select: true`
    subgroups_auto_select: Vec<String>,

    unrestricted_long: String,
    unrestricted_short: String,
    restricted_long: String,
    restricted_short: String,
}

impl Default for ClassificationEngine {
    fn default() -> Self {
        Self::new(ClassificationDefinition::default_tlp())
            .expect("default TLP 2.0 classification definition must be valid")
    }
}

impl ClassificationEngine {
    /// Construct and validate a `ClassificationEngine` from a `ClassificationDefinition`.
    pub fn new(mut def: ClassificationDefinition) -> Result<Self, MarkingsError> {
        if def.levels.is_empty() {
            return Err(MarkingsError::InvalidDefinition(
                "at least one classification level must be defined".to_string(),
            ));
        }

        let mut levels_by_lvl = BTreeMap::new();
        let mut level_lookup = HashMap::new();

        for lvl in &mut def.levels {
            if !is_valid_level_number(lvl.lvl) {
                return Err(MarkingsError::InvalidDefinition(format!(
                    "level {} ({}) must be in {}..={}",
                    lvl.name, lvl.lvl, MIN_LVL, MAX_LVL
                )));
            }
            lvl.name = lvl.name.trim().to_uppercase();
            lvl.short_name = lvl.short_name.trim().to_uppercase();
            lvl.aliases = lvl
                .aliases
                .iter()
                .map(|a| a.trim().to_uppercase())
                .collect();

            if lvl.name == INVALID_CLASSIFICATION
                || lvl.short_name == INVALID_CLASSIFICATION
                || lvl.short_name == INVALID_SHORT_CLASSIFICATION
            {
                return Err(MarkingsError::InvalidDefinition(format!(
                    "reserved classification name used in level {}",
                    lvl.name
                )));
            }
            if levels_by_lvl.contains_key(&lvl.lvl) {
                return Err(MarkingsError::InvalidDefinition(format!(
                    "duplicate level number {}",
                    lvl.lvl
                )));
            }

            levels_by_lvl.insert(lvl.lvl, lvl.clone());
            level_lookup.insert(lvl.name.clone(), lvl.lvl);
            level_lookup.insert(lvl.short_name.clone(), lvl.lvl);
            for alias in &lvl.aliases {
                if !alias.is_empty() {
                    level_lookup.insert(alias.clone(), lvl.lvl);
                }
            }
        }

        let mut required_by_short = BTreeMap::new();
        let mut required_lookup = HashMap::new();

        for req in &mut def.required {
            req.name = req.name.trim().to_uppercase();
            req.short_name = req.short_name.trim().to_uppercase();
            req.aliases = req
                .aliases
                .iter()
                .map(|a| a.trim().to_uppercase())
                .collect();

            if let Some(rlvl) = req.require_lvl {
                if !levels_by_lvl.contains_key(&rlvl) {
                    return Err(MarkingsError::InvalidDefinition(format!(
                        "required marking {} references unknown require_lvl {}",
                        req.short_name, rlvl
                    )));
                }
            }
            required_by_short.insert(req.short_name.clone(), req.clone());
            required_lookup.insert(req.name.clone(), req.short_name.clone());
            required_lookup.insert(req.short_name.clone(), req.short_name.clone());
            for alias in &req.aliases {
                if !alias.is_empty() {
                    required_lookup.insert(alias.clone(), req.short_name.clone());
                }
            }
        }

        let mut groups_by_short = BTreeMap::new();
        let mut group_lookup = HashMap::new();
        let mut group_aliases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut groups_auto_select = Vec::new();

        for grp in &mut def.groups {
            grp.name = grp.name.trim().to_uppercase();
            grp.short_name = grp.short_name.trim().to_uppercase();
            grp.aliases = grp
                .aliases
                .iter()
                .map(|a| a.trim().to_uppercase())
                .collect();
            grp.solitary_display_name = grp
                .solitary_display_name
                .as_ref()
                .map(|s| s.trim().to_uppercase())
                .filter(|s| !s.is_empty());

            if grp.auto_select {
                groups_auto_select.push(grp.short_name.clone());
            }
            groups_by_short.insert(grp.short_name.clone(), grp.clone());
            group_lookup.insert(grp.name.clone(), grp.short_name.clone());
            group_lookup.insert(grp.short_name.clone(), grp.short_name.clone());
            if let Some(ref sol) = grp.solitary_display_name {
                group_lookup.insert(sol.clone(), grp.short_name.clone());
            }
            for alias in &grp.aliases {
                if !alias.is_empty() {
                    group_aliases
                        .entry(alias.clone())
                        .or_default()
                        .insert(grp.short_name.clone());
                }
            }
        }
        groups_auto_select.sort();
        groups_auto_select.dedup();

        let mut subgroups_by_short = BTreeMap::new();
        let mut subgroup_lookup = HashMap::new();
        let mut subgroup_aliases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut subgroups_auto_select = Vec::new();

        for sub in &mut def.subgroups {
            sub.name = sub.name.trim().to_uppercase();
            sub.short_name = sub.short_name.trim().to_uppercase();
            sub.aliases = sub
                .aliases
                .iter()
                .map(|a| a.trim().to_uppercase())
                .collect();
            sub.require_group = sub
                .require_group
                .as_ref()
                .map(|s| s.trim().to_uppercase())
                .filter(|s| !s.is_empty());
            sub.limited_to_group = sub
                .limited_to_group
                .as_ref()
                .map(|s| s.trim().to_uppercase())
                .filter(|s| !s.is_empty());

            if let Some(ref rg) = sub.require_group {
                if let Some(canon) = group_lookup.get(rg) {
                    sub.require_group = Some(canon.clone());
                } else {
                    return Err(MarkingsError::InvalidDefinition(format!(
                        "subgroup {} require_group {} does not exist",
                        sub.short_name, rg
                    )));
                }
            }
            if let Some(ref lg) = sub.limited_to_group {
                if let Some(canon) = group_lookup.get(lg) {
                    sub.limited_to_group = Some(canon.clone());
                } else {
                    return Err(MarkingsError::InvalidDefinition(format!(
                        "subgroup {} limited_to_group {} does not exist",
                        sub.short_name, lg
                    )));
                }
            }
            if sub.auto_select {
                subgroups_auto_select.push(sub.short_name.clone());
            }
            subgroups_by_short.insert(sub.short_name.clone(), sub.clone());
            subgroup_lookup.insert(sub.name.clone(), sub.short_name.clone());
            subgroup_lookup.insert(sub.short_name.clone(), sub.short_name.clone());
            for alias in &sub.aliases {
                if !alias.is_empty() {
                    subgroup_aliases
                        .entry(alias.clone())
                        .or_default()
                        .insert(sub.short_name.clone());
                }
            }
        }
        subgroups_auto_select.sort();
        subgroups_auto_select.dedup();

        let mut engine = Self {
            definition: def.clone(),
            levels_by_lvl,
            level_lookup,
            required_by_short,
            required_lookup,
            groups_by_short,
            group_lookup,
            group_aliases,
            groups_auto_select,
            subgroups_by_short,
            subgroup_lookup,
            subgroup_aliases,
            subgroups_auto_select,
            unrestricted_long: String::new(),
            unrestricted_short: String::new(),
            restricted_long: String::new(),
            restricted_short: String::new(),
        };

        // Validate unrestricted and restricted classifications against the rules
        let u_parts = engine.parse_parts_inner(&def.unrestricted, false)?;
        let r_parts = engine.parse_parts_inner(&def.restricted, false)?;
        engine.unrestricted_long = engine.format_parts(&u_parts, true, false)?;
        engine.unrestricted_short = engine.format_parts(&u_parts, false, false)?;
        engine.restricted_long = engine.format_parts(&r_parts, true, false)?;
        engine.restricted_short = engine.format_parts(&r_parts, false, false)?;
        engine.definition.unrestricted = engine.unrestricted_long.clone();
        engine.definition.restricted = engine.restricted_long.clone();

        Ok(engine)
    }

    /// Construct a `ClassificationEngine` directly from YAML.
    pub fn from_yaml(yaml: &str) -> Result<Self, MarkingsError> {
        let def = ClassificationDefinition::from_yaml(yaml)?;
        Self::new(def)
    }

    /// Access the underlying `ClassificationDefinition`.
    pub fn definition(&self) -> &ClassificationDefinition {
        &self.definition
    }

    /// Whether enforcement is active.
    pub fn enforce(&self) -> bool {
        self.definition.enforce
    }

    /// Canonical long unrestricted classification string (e.g., `"TLP:CLEAR"`).
    pub fn unrestricted(&self) -> &str {
        &self.unrestricted_long
    }

    /// Canonical short unrestricted classification string (e.g., `"TLP:C"`).
    pub fn unrestricted_short(&self) -> &str {
        &self.unrestricted_short
    }

    /// Canonical long restricted classification string (e.g., `"TLP:RED"`).
    pub fn restricted(&self) -> &str {
        &self.restricted_long
    }

    /// Canonical short restricted classification string (e.g., `"TLP:R"`).
    pub fn restricted_short(&self) -> &str {
        &self.restricted_short
    }

    /// Check whether a classification string is syntactically and semantically valid.
    pub fn is_valid(&self, c12n: &str) -> bool {
        self.parse_parts_inner(c12n, false).is_ok()
    }

    /// Parse a classification string into its canonical parts (level, required, groups, subgroups).
    pub fn parts(&self, c12n: &str) -> Result<ClassificationParts, MarkingsError> {
        self.parts_with_options(c12n, false)
    }

    /// Parse a classification string with control over `skip_auto_select` (pass `true` for user clearances).
    pub fn parts_with_options(
        &self,
        c12n: &str,
        skip_auto_select: bool,
    ) -> Result<ClassificationParts, MarkingsError> {
        if !self.definition.enforce {
            return self.parse_parts_inner(&self.unrestricted_long, skip_auto_select);
        }
        self.parse_parts_inner(c12n, skip_auto_select)
    }

    /// Compute index/datastore row-level access control parts for a document classification.
    pub fn get_access_control_parts(
        &self,
        c12n: &str,
    ) -> Result<AccessControlParts, MarkingsError> {
        self.get_access_control_parts_for(c12n, false)
    }

    /// Compute index/datastore row-level access control parts for a user clearance (`skip_auto_select = true`).
    pub fn get_user_access_control_parts(
        &self,
        c12n: &str,
    ) -> Result<AccessControlParts, MarkingsError> {
        self.get_access_control_parts_for(c12n, true)
    }

    fn get_access_control_parts_for(
        &self,
        c12n: &str,
        is_user: bool,
    ) -> Result<AccessControlParts, MarkingsError> {
        let p = self.parts_with_options(c12n, is_user)?;
        let access_grp1 = if p.groups.is_empty() {
            vec![EMPTY_GROUP.to_string()]
        } else {
            p.groups
        };
        let access_grp2 = if p.subgroups.is_empty() {
            vec![EMPTY_GROUP.to_string()]
        } else {
            p.subgroups
        };
        Ok(AccessControlParts {
            access_lvl: p.level,
            access_req: p.required,
            access_grp1,
            access_grp2,
        })
    }

    /// Normalize a classification string into canonical long (`long_format = true`) or short form.
    pub fn normalize_classification(
        &self,
        c12n: &str,
        long_format: bool,
    ) -> Result<String, MarkingsError> {
        self.normalize_classification_with_options(c12n, long_format, false)
    }

    /// Normalize a classification string with explicit `skip_auto_select`.
    pub fn normalize_classification_with_options(
        &self,
        c12n: &str,
        long_format: bool,
        skip_auto_select: bool,
    ) -> Result<String, MarkingsError> {
        if !self.definition.enforce {
            return Ok(if long_format {
                self.unrestricted_long.clone()
            } else {
                self.unrestricted_short.clone()
            });
        }
        let parts = self.parse_parts_inner(c12n, skip_auto_select)?;
        self.format_parts(&parts, long_format, skip_auto_select)
    }

    /// Determine whether a user with clearance `user_c` is permitted to access data classified `target_c`.
    pub fn is_accessible(&self, user_c: &str, target_c: &str) -> Result<bool, MarkingsError> {
        if !self.definition.enforce {
            return Ok(true);
        }
        let user = self.parse_parts_inner(user_c, true)?;
        let target = self.parse_parts_inner(target_c, false)?;

        Ok(parts_is_accessible(&user, &target))
    }

    /// Enforce true document-to-document lattice dominance (`dominant >= subordinate`).
    ///
    /// Returns `Ok(true)` iff every user permitted to read `dominant` is also permitted to read
    /// `subordinate` (i.e. `dominant` is at least as restrictive as `subordinate` across level,
    /// conjunctive required markings, disjunctive groups, and disjunctive subgroups).
    /// Both classifications are always parsed strictly and never fail open.
    pub fn document_dominates(
        &self,
        dominant: &str,
        subordinate: &str,
    ) -> Result<bool, MarkingsError> {
        let dom = self.parse_parts_inner(dominant, false)?;
        let sub = self.parse_parts_inner(subordinate, false)?;

        Ok(parts_dominates(&dom, &sub))
    }

    /// Compute the least restrictive (minimum) classification covering both `c1` and `c2` (long format).
    pub fn min_classification(&self, c1: &str, c2: &str) -> Result<String, MarkingsError> {
        self.min_classification_fmt(c1, c2, true)
    }

    /// Compute the least restrictive classification in either long or short format.
    pub fn min_classification_fmt(
        &self,
        c1: &str,
        c2: &str,
        long_format: bool,
    ) -> Result<String, MarkingsError> {
        if !self.definition.enforce {
            return Ok(if long_format {
                self.unrestricted_long.clone()
            } else {
                self.unrestricted_short.clone()
            });
        }
        let p1 = self.parse_parts_inner(c1, false)?;
        let p2 = self.parse_parts_inner(c2, false)?;

        let level = p1.level.min(p2.level);
        let req2: BTreeSet<&String> = p2.required.iter().collect();
        let required: Vec<String> = p1
            .required
            .into_iter()
            .filter(|r| req2.contains(r))
            .collect();

        // For disjunctive groups, least restrictive is empty if either is unrestricted, else union
        let groups = if p1.groups.is_empty() || p2.groups.is_empty() {
            Vec::new()
        } else {
            let mut set: BTreeSet<String> = p1.groups.into_iter().collect();
            set.extend(p2.groups);
            set.into_iter().collect()
        };

        let subgroups = if p1.subgroups.is_empty() || p2.subgroups.is_empty() {
            Vec::new()
        } else {
            let mut set: BTreeSet<String> = p1.subgroups.into_iter().collect();
            set.extend(p2.subgroups);
            set.into_iter().collect()
        };

        let combined = ClassificationParts {
            level,
            required,
            groups,
            subgroups,
        };
        self.format_parts(&combined, long_format, false)
    }

    /// Compute the most restrictive (maximum) classification covering both `c1` and `c2` (long format).
    /// Returns `Err(MarkingsError::DisjointGroups)` if both classifications restrict groups/subgroups
    /// with an empty intersection.
    pub fn max_classification(&self, c1: &str, c2: &str) -> Result<String, MarkingsError> {
        self.max_classification_fmt(c1, c2, true)
    }

    /// Compute the most restrictive classification in either long or short format.
    pub fn max_classification_fmt(
        &self,
        c1: &str,
        c2: &str,
        long_format: bool,
    ) -> Result<String, MarkingsError> {
        if !self.definition.enforce {
            return Ok(if long_format {
                self.unrestricted_long.clone()
            } else {
                self.unrestricted_short.clone()
            });
        }
        let p1 = self.parse_parts_inner(c1, false)?;
        let p2 = self.parse_parts_inner(c2, false)?;

        let level = p1.level.max(p2.level);

        let mut req_set: BTreeSet<String> = p1.required.into_iter().collect();
        req_set.extend(p2.required);
        let required: Vec<String> = req_set.into_iter().collect();

        let groups = intersect_or_combine_disjunctive(&p1.groups, &p2.groups)?;
        let subgroups = intersect_or_combine_disjunctive(&p1.subgroups, &p2.subgroups)?;

        // Fail closed if any retained subgroup (or auto-selected subgroup) would force
        // `format_parts` to re-insert a `require_group` outside the intersected `groups` set,
        // which would widen disjunctive access beyond one of the input operands.
        if !groups.is_empty() && !subgroups.is_empty() {
            let mut effective_subgroups: BTreeSet<String> = subgroups.iter().cloned().collect();
            for s in &self.subgroups_auto_select {
                effective_subgroups.insert(s.clone());
            }
            for sub_short in &effective_subgroups {
                if let Some(sub_def) = self.subgroups_by_short.get(sub_short) {
                    if let Some(ref req_grp) = sub_def.require_group {
                        if !groups.contains(req_grp) {
                            return Err(MarkingsError::DisjointGroups);
                        }
                    }
                }
            }
        }

        let combined = ClassificationParts {
            level,
            required,
            groups,
            subgroups,
        };
        self.format_parts(&combined, long_format, false)
    }

    /// Compute the maximum clearance shared by two users (`u1` and `u2`), skipping auto-select.
    pub fn intersect_user_classification(
        &self,
        c1: &str,
        c2: &str,
    ) -> Result<String, MarkingsError> {
        self.intersect_user_classification_fmt(c1, c2, true)
    }

    /// Compute the intersection of two user clearances in either long or short format.
    pub fn intersect_user_classification_fmt(
        &self,
        c1: &str,
        c2: &str,
        long_format: bool,
    ) -> Result<String, MarkingsError> {
        if !self.definition.enforce {
            return Ok(if long_format {
                self.unrestricted_long.clone()
            } else {
                self.unrestricted_short.clone()
            });
        }
        let p1 = self.parse_parts_inner(c1, true)?;
        let p2 = self.parse_parts_inner(c2, true)?;

        let level = p1.level.min(p2.level);
        let required = intersect_sorted(&p1.required, &p2.required);
        let groups = intersect_sorted(&p1.groups, &p2.groups);
        let subgroups = intersect_sorted(&p1.subgroups, &p2.subgroups);

        let combined = ClassificationParts {
            level,
            required,
            groups,
            subgroups,
        };
        self.format_parts(&combined, long_format, true)
    }

    /// Compute the union of privileges of two user clearances (`build_user_classification`).
    pub fn build_user_classification(&self, c1: &str, c2: &str) -> Result<String, MarkingsError> {
        self.build_user_classification_fmt(c1, c2, true)
    }

    /// Compute the union of two user clearances in either long or short format.
    pub fn build_user_classification_fmt(
        &self,
        c1: &str,
        c2: &str,
        long_format: bool,
    ) -> Result<String, MarkingsError> {
        if !self.definition.enforce {
            return Ok(if long_format {
                self.unrestricted_long.clone()
            } else {
                self.unrestricted_short.clone()
            });
        }
        let p1 = self.parse_parts_inner(c1, true)?;
        let p2 = self.parse_parts_inner(c2, true)?;

        let level = p1.level.max(p2.level);
        let required = union_sorted(&p1.required, &p2.required);
        let groups = union_sorted(&p1.groups, &p2.groups);
        let subgroups = union_sorted(&p1.subgroups, &p2.subgroups);

        let combined = ClassificationParts {
            level,
            required,
            groups,
            subgroups,
        };
        self.format_parts(&combined, long_format, true)
    }

    /// Return the UI `Color` theme for a classification string (defaults to `Color::Default` on error).
    pub fn color_for(&self, c12n: &str) -> Color {
        self.level_info(c12n)
            .map(|l| l.css.color)
            .unwrap_or(Color::Default)
    }

    /// Return full `CssStyle` for a classification string.
    pub fn style_for(&self, c12n: &str) -> CssStyle {
        self.level_info(c12n)
            .map(|l| l.css.clone())
            .unwrap_or_default()
    }

    /// Look up the `LevelDef` for a classification string.
    pub fn level_info(&self, c12n: &str) -> Result<&LevelDef, MarkingsError> {
        let p = self.parts(c12n)?;
        self.levels_by_lvl
            .get(&p.level)
            .ok_or_else(|| MarkingsError::InvalidLevel(p.level.to_string()))
    }

    /// Export a UI-friendly JSON definition matching `/api/v4/system/classification/`.
    pub fn to_ui_definition(&self) -> serde_json::Value {
        serde_json::json!({
            "enforce": self.definition.enforce,
            "dynamic_groups": self.definition.dynamic_groups,
            "dynamic_groups_type": self.definition.dynamic_groups_type,
            "UNRESTRICTED": self.unrestricted_long,
            "RESTRICTED": self.restricted_long,
            "unrestricted": self.unrestricted_long,
            "restricted": self.restricted_long,
            "levels": self.definition.levels,
            "required": self.definition.required,
            "groups": self.definition.groups,
            "subgroups": self.definition.subgroups,
            "levels_styles_map": self.levels_by_lvl.values().map(|l| {
                (l.name.clone(), serde_json::json!({
                    "color": l.css.color.as_str(),
                    "hex": l.css.color.hex_color(),
                    "banner": l.css.banner,
                    "text": l.css.text,
                }))
            }).collect::<BTreeMap<_, _>>(),
        })
    }

    // ---- Internal parsing & 7-step formatter ----

    fn parse_parts_inner(
        &self,
        raw: &str,
        skip_auto_select: bool,
    ) -> Result<ClassificationParts, MarkingsError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MarkingsError::InvalidClassification(
                "classification string is empty".to_string(),
            ));
        }

        let upper = trimmed.to_uppercase();
        let (lvl_token, remainder) = match upper.split_once("//") {
            Some((l, r)) => (l.trim(), Some(r.trim())),
            None => (upper.as_str(), None),
        };

        let mut level = *self
            .level_lookup
            .get(lvl_token)
            .ok_or_else(|| MarkingsError::InvalidLevel(lvl_token.to_string()))?;

        let mut required_set: BTreeSet<String> = BTreeSet::new();
        let mut group_set: BTreeSet<String> = BTreeSet::new();
        let mut subgroup_set: BTreeSet<String> = BTreeSet::new();

        if let Some(rem) = remainder {
            // Split remaining segments on '/' (note '//' produces an empty segment which we skip)
            let tokens: Vec<&str> = rem
                .split('/')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();

            for token in tokens {
                // 1. Check required markings first
                if let Some(req_short) = self.required_lookup.get(token) {
                    required_set.insert(req_short.clone());
                    continue;
                }

                // 2. Check REL TO / REL group list (fail closed on empty clause)
                if let Some(rel_rest) = strip_rel_prefix(token) {
                    let group_tokens: Vec<&str> = rel_rest
                        .split(',')
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if group_tokens.is_empty() {
                        return Err(MarkingsError::InvalidClassification(format!(
                            "empty REL group clause '{}' in '{}'",
                            token, raw
                        )));
                    }
                    for g_tok in group_tokens {
                        self.resolve_group_token(g_tok, &mut group_set)?;
                    }
                    continue;
                }

                // 3. Check subgroups / subgroup aliases
                if let Some(sub_short) = self.subgroup_lookup.get(token) {
                    subgroup_set.insert(sub_short.clone());
                    continue;
                }
                if let Some(sub_set) = self.subgroup_aliases.get(token) {
                    subgroup_set.extend(sub_set.iter().cloned());
                    continue;
                }

                // 4. Check solitary group name / short_name / solitary_display_name / group alias
                if let Some(grp_short) = self.group_lookup.get(token) {
                    group_set.insert(grp_short.clone());
                    continue;
                }
                if let Some(grp_set) = self.group_aliases.get(token) {
                    group_set.extend(grp_set.iter().cloned());
                    continue;
                }

                // 5. Dynamic group fallback when enabled (reject reserved sentinels & delimiters)
                if self.definition.dynamic_groups {
                    if !is_valid_dynamic_group_token(token) {
                        return Err(MarkingsError::InvalidClassification(format!(
                            "reserved or invalid dynamic group token '{}' in '{}'",
                            token, raw
                        )));
                    }
                    group_set.insert(token.to_string());
                    continue;
                }

                return Err(MarkingsError::InvalidClassification(format!(
                    "unrecognized marking token '{}' in '{}'",
                    token, raw
                )));
            }
        }

        // Apply required marking require_lvl floor
        for req_short in &required_set {
            if let Some(req_def) = self.required_by_short.get(req_short) {
                if let Some(rlvl) = req_def.require_lvl {
                    if rlvl > level {
                        level = rlvl;
                    }
                }
            }
        }

        // Apply subgroup auto_select (if subgroups present and not skipped)
        if !skip_auto_select && !subgroup_set.is_empty() {
            for s in &self.subgroups_auto_select {
                subgroup_set.insert(s.clone());
            }
        }

        // Apply subgroup require_group constraints
        for sub_short in &subgroup_set {
            if let Some(sub_def) = self.subgroups_by_short.get(sub_short) {
                if let Some(ref req_grp) = sub_def.require_group {
                    group_set.insert(req_grp.clone());
                }
            }
        }

        // Apply group auto_select (if groups present and not skipped)
        if !skip_auto_select && !group_set.is_empty() {
            for g in &self.groups_auto_select {
                group_set.insert(g.clone());
            }
        }

        // Enforce subgroup limited_to_group constraints (empty group_set = unrestricted, not allowed!)
        for sub_short in &subgroup_set {
            if let Some(sub_def) = self.subgroups_by_short.get(sub_short) {
                if let Some(ref limit_grp) = sub_def.limited_to_group {
                    if group_set.is_empty() || group_set.iter().any(|g| g != limit_grp) {
                        return Err(MarkingsError::InvalidSubgroup(format!(
                            "subgroup {} is limited to group {}, incompatible with {:?}",
                            sub_short, limit_grp, group_set
                        )));
                    }
                }
            }
        }

        Ok(ClassificationParts {
            level,
            required: required_set.into_iter().collect(),
            groups: group_set.into_iter().collect(),
            subgroups: subgroup_set.into_iter().collect(),
        })
    }

    fn resolve_group_token(
        &self,
        token: &str,
        group_set: &mut BTreeSet<String>,
    ) -> Result<(), MarkingsError> {
        if let Some(grp_short) = self.group_lookup.get(token) {
            group_set.insert(grp_short.clone());
            return Ok(());
        }
        if let Some(alias_set) = self.group_aliases.get(token) {
            group_set.extend(alias_set.iter().cloned());
            return Ok(());
        }
        if self.definition.dynamic_groups {
            if !is_valid_dynamic_group_token(token) {
                return Err(MarkingsError::InvalidGroup(token.to_string()));
            }
            group_set.insert(token.to_string());
            return Ok(());
        }
        Err(MarkingsError::InvalidGroup(token.to_string()))
    }

    /// 7-step canonical Assemblyline classification formatter.
    fn format_parts(
        &self,
        parts: &ClassificationParts,
        long_format: bool,
        skip_auto_select: bool,
    ) -> Result<String, MarkingsError> {
        // Step 1: Effective level considering require_lvl
        let mut eff_level = parts.level;
        for req_short in &parts.required {
            if let Some(req_def) = self.required_by_short.get(req_short) {
                if let Some(rlvl) = req_def.require_lvl {
                    if rlvl > eff_level {
                        eff_level = rlvl;
                    }
                }
            }
        }
        let lvl_def = self
            .levels_by_lvl
            .get(&eff_level)
            .ok_or_else(|| MarkingsError::InvalidLevel(eff_level.to_string()))?;

        let mut out = if long_format {
            lvl_def.name.clone()
        } else {
            lvl_def.short_name.clone()
        };

        // Step 2: Partition required into normal required vs required groups (is_required_group)
        let mut req_normal: Vec<String> = Vec::new();
        let mut req_group: Vec<String> = Vec::new();
        for r_short in &parts.required {
            if let Some(r_def) = self.required_by_short.get(r_short) {
                let label = if long_format {
                    r_def.name.clone()
                } else {
                    r_def.short_name.clone()
                };
                if r_def.is_required_group {
                    req_group.push(label);
                } else {
                    req_normal.push(label);
                }
            }
        }
        req_normal.sort();
        req_normal.dedup();
        req_group.sort();
        req_group.dedup();

        if !req_normal.is_empty() {
            out.push_str("//");
            out.push_str(&req_normal.join("/"));
        }
        if !req_group.is_empty() {
            out.push_str("//");
            out.push_str(&req_group.join("/"));
        }

        // Step 3-5: Recompute subgroup/group auto-select and require_group/limited_to_group invariants
        let mut subgroup_set: BTreeSet<String> = parts.subgroups.iter().cloned().collect();
        if !skip_auto_select && !subgroup_set.is_empty() {
            for s in &self.subgroups_auto_select {
                subgroup_set.insert(s.clone());
            }
        }

        let mut group_set: BTreeSet<String> = parts.groups.iter().cloned().collect();
        for sub_short in &subgroup_set {
            if let Some(sub_def) = self.subgroups_by_short.get(sub_short) {
                if let Some(ref rg) = sub_def.require_group {
                    group_set.insert(rg.clone());
                }
            }
        }
        if !skip_auto_select && !group_set.is_empty() {
            for g in &self.groups_auto_select {
                group_set.insert(g.clone());
            }
        }
        for sub_short in &subgroup_set {
            if let Some(sub_def) = self.subgroups_by_short.get(sub_short) {
                if let Some(ref lg) = sub_def.limited_to_group {
                    if group_set.is_empty() || group_set.iter().any(|g| g != lg) {
                        return Err(MarkingsError::InvalidSubgroup(format!(
                            "subgroup {} is limited to group {}",
                            sub_short, lg
                        )));
                    }
                }
            }
        }

        // Step 6: Format groups segment
        let has_req_group = !req_group.is_empty();
        let has_groups = !group_set.is_empty();

        if has_groups {
            out.push_str(if has_req_group { "/" } else { "//" });

            if group_set.len() == 1 {
                let sole = group_set.iter().next().unwrap();
                if let Some(g_def) = self.groups_by_short.get(sole) {
                    if let Some(ref solitary) = g_def.solitary_display_name {
                        out.push_str(solitary);
                    } else {
                        let delim = if long_format { "REL TO " } else { "REL " };
                        let label = if long_format {
                            &g_def.name
                        } else {
                            &g_def.short_name
                        };
                        out.push_str(delim);
                        out.push_str(label);
                    }
                } else {
                    // Dynamic group
                    let delim = if long_format { "REL TO " } else { "REL " };
                    out.push_str(delim);
                    out.push_str(sole);
                }
            } else {
                // Multi-group: check short-format alias contraction
                let contracted_alias = if !long_format {
                    self.group_aliases
                        .iter()
                        .find(|(_, set)| *set == &group_set)
                        .map(|(alias, _)| alias.clone())
                } else {
                    None
                };

                let delim = if long_format { "REL TO " } else { "REL " };
                out.push_str(delim);

                if let Some(alias) = contracted_alias {
                    out.push_str(&alias);
                } else {
                    let mut display_groups: Vec<String> = group_set
                        .iter()
                        .map(|g| {
                            self.groups_by_short
                                .get(g)
                                .map(|def| {
                                    if long_format {
                                        def.name.clone()
                                    } else {
                                        def.short_name.clone()
                                    }
                                })
                                .unwrap_or_else(|| g.clone())
                        })
                        .collect();
                    display_groups.sort();
                    out.push_str(&display_groups.join(", "));
                }
            }
        }

        // Step 7: Format subgroups segment
        if !subgroup_set.is_empty() {
            out.push_str(if has_groups || has_req_group {
                "/"
            } else {
                "//"
            });
            let mut display_subgroups: Vec<String> = subgroup_set
                .iter()
                .map(|s| {
                    self.subgroups_by_short
                        .get(s)
                        .map(|def| {
                            if long_format {
                                def.name.clone()
                            } else {
                                def.short_name.clone()
                            }
                        })
                        .unwrap_or_else(|| s.clone())
                })
                .collect();
            display_subgroups.sort();
            out.push_str(&display_subgroups.join("/"));
        }

        Ok(out)
    }
}

fn strip_rel_prefix(token: &str) -> Option<&str> {
    if let Some(rest) = token.strip_prefix("REL TO ") {
        Some(rest.trim())
    } else if token == "REL TO" {
        Some("")
    } else if let Some(rest) = token.strip_prefix("REL ") {
        Some(rest.trim())
    } else if token == "REL" {
        Some("")
    } else {
        None
    }
}

fn is_valid_dynamic_group_token(token: &str) -> bool {
    !token.is_empty()
        && token != EMPTY_GROUP
        && token != INVALID_CLASSIFICATION
        && token != INVALID_SHORT_CLASSIFICATION
        && token != "REL"
        && token != "REL TO"
        && !token.starts_with("REL ")
        && !token.starts_with("REL TO ")
        && !token.contains(',')
        && !token.contains('/')
        && !token.chars().any(|c| c.is_control())
}

fn intersect_sorted(a: &[String], b: &[String]) -> Vec<String> {
    let b_set: BTreeSet<&String> = b.iter().collect();
    let mut out: Vec<String> = a.iter().filter(|x| b_set.contains(x)).cloned().collect();
    out.sort();
    out.dedup();
    out
}

fn union_sorted(a: &[String], b: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = a.iter().cloned().collect();
    set.extend(b.iter().cloned());
    set.into_iter().collect()
}

fn intersect_or_combine_disjunctive(
    a: &[String],
    b: &[String],
) -> Result<Vec<String>, MarkingsError> {
    if a.is_empty() && b.is_empty() {
        return Ok(Vec::new());
    }
    if a.is_empty() {
        return Ok(b.to_vec());
    }
    if b.is_empty() {
        return Ok(a.to_vec());
    }
    let inter = intersect_sorted(a, b);
    if inter.is_empty() {
        return Err(MarkingsError::DisjointGroups);
    }
    Ok(inter)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RICH_YAML: &str = r#"
enforce: true
dynamic_groups: false
levels:
  - lvl: 100
    name: TLP:CLEAR
    short_name: TLP:C
    aliases: [UNRESTRICTED, TLP:WHITE, TLP:W, U]
    css: { color: default }
    description: Clear
  - lvl: 110
    name: TLP:GREEN
    short_name: TLP:G
    css: { color: success }
  - lvl: 120
    name: TLP:AMBER
    short_name: TLP:A
    css: { color: warning }
  - lvl: 130
    name: TLP:RED
    short_name: TLP:R
    aliases: [RESTRICTED]
    css: { color: error }
required:
  - name: COMMERCIAL
    short_name: CMR
    aliases: [COMM]
    require_lvl: 110
  - name: LEGAL
    short_name: LGL
    is_required_group: true
groups:
  - name: ALPHA
    short_name: ALP
    aliases: [ALLIES]
    auto_select: true
    solitary_display_name: ALPHA ONLY
  - name: BRAVO
    short_name: BRV
    aliases: [ALLIES]
  - name: CHARLIE
    short_name: CHL
subgroups:
  - name: CYBER
    short_name: CYB
    require_group: ALP
  - name: FORENSICS
    short_name: FOR
    limited_to_group: ALP
unrestricted: TLP:CLEAR
restricted: TLP:RED//CMR
"#;

    #[test]
    fn default_tlp_engine_normalizes_and_orders() {
        let engine = ClassificationEngine::default();
        assert_eq!(engine.unrestricted(), "TLP:CLEAR");
        assert_eq!(engine.restricted(), "TLP:RED");

        // Long & short normalization + aliases
        assert_eq!(
            engine.normalize_classification("tlp:white", true).unwrap(),
            "TLP:CLEAR"
        );
        assert_eq!(
            engine
                .normalize_classification("UNRESTRICTED", false)
                .unwrap(),
            "TLP:C"
        );
        assert_eq!(
            engine.normalize_classification("TLP:A+S", true).unwrap(),
            "TLP:AMBER+STRICT"
        );
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER+STRICT", false)
                .unwrap(),
            "TLP:A+S"
        );
        assert_eq!(
            engine.normalize_classification("RESTRICTED", true).unwrap(),
            "TLP:RED"
        );

        // Colors
        assert_eq!(engine.color_for("TLP:CLEAR"), Color::Default);
        assert_eq!(engine.color_for("TLP:GREEN"), Color::Success);
        assert_eq!(engine.color_for("TLP:AMBER"), Color::Warning);
        assert_eq!(engine.color_for("TLP:AMBER+STRICT"), Color::Warning);
        assert_eq!(engine.color_for("TLP:RED"), Color::Error);

        // Lattice min/max
        assert_eq!(
            engine
                .max_classification("TLP:GREEN", "TLP:AMBER+STRICT")
                .unwrap(),
            "TLP:AMBER+STRICT"
        );
        assert_eq!(
            engine.min_classification("TLP:RED", "TLP:AMBER").unwrap(),
            "TLP:AMBER"
        );

        // Access checks
        assert!(engine.is_accessible("TLP:RED", "TLP:AMBER+STRICT").unwrap());
        assert!(engine
            .is_accessible("TLP:AMBER+STRICT", "TLP:AMBER")
            .unwrap());
        assert!(!engine
            .is_accessible("TLP:AMBER", "TLP:AMBER+STRICT")
            .unwrap());
        assert!(!engine.is_accessible("TLP:CLEAR", "TLP:GREEN").unwrap());
    }

    #[test]
    fn required_markings_and_require_lvl() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();

        // COMM alias -> CMR, which has require_lvl: 110 (TLP:GREEN), promoting TLP:CLEAR -> TLP:GREEN!
        assert_eq!(
            engine
                .normalize_classification("TLP:CLEAR//COMM", true)
                .unwrap(),
            "TLP:GREEN//COMMERCIAL"
        );
        assert_eq!(
            engine
                .normalize_classification("TLP:CLEAR//COMM", false)
                .unwrap(),
            "TLP:G//CMR"
        );

        // Required is conjunctive (AND): user without CMR cannot read CMR data even at TLP:RED
        assert!(!engine.is_accessible("TLP:RED", "TLP:GREEN//CMR").unwrap());
        assert!(engine
            .is_accessible("TLP:RED//CMR", "TLP:GREEN//CMR")
            .unwrap());
        assert!(engine
            .is_accessible("TLP:GREEN//CMR/LGL", "TLP:GREEN//CMR")
            .unwrap());
        assert!(!engine
            .is_accessible("TLP:GREEN//CMR", "TLP:GREEN//CMR/LGL")
            .unwrap());

        // Min intersects required; Max unions required
        assert_eq!(
            engine
                .min_classification("TLP:AMBER//CMR/LGL", "TLP:GREEN//CMR")
                .unwrap(),
            "TLP:GREEN//COMMERCIAL"
        );
        assert_eq!(
            engine
                .max_classification("TLP:GREEN//CMR", "TLP:AMBER//LGL")
                .unwrap(),
            "TLP:AMBER//COMMERCIAL//LEGAL"
        );
    }

    #[test]
    fn groups_auto_select_solitary_and_multi_aliases() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();

        // Solitary display name for ALP
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER//REL TO ALP", true)
                .unwrap(),
            "TLP:AMBER//ALPHA ONLY"
        );
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER//ALPHA ONLY", false)
                .unwrap(),
            "TLP:A//ALPHA ONLY"
        );

        // Auto-select ALP when BRV is specified
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER//REL BRV", true)
                .unwrap(),
            "TLP:AMBER//REL TO ALPHA, BRAVO"
        );
        // Short format contracts {ALP, BRV} to multi-group alias ALLIES!
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER//REL BRV", false)
                .unwrap(),
            "TLP:A//REL ALLIES"
        );
        // Expanding alias ALLIES
        assert_eq!(
            engine
                .normalize_classification("TLP:AMBER//REL ALLIES", true)
                .unwrap(),
            "TLP:AMBER//REL TO ALPHA, BRAVO"
        );

        // Disjunctive group access checks
        assert!(engine
            .is_accessible("TLP:AMBER//REL BRV", "TLP:AMBER//REL TO ALP, BRV")
            .unwrap());
        assert!(!engine
            .is_accessible("TLP:AMBER//REL CHL", "TLP:AMBER//REL TO ALP, BRV")
            .unwrap());
        // Unrestricted target is accessible by group-scoped user
        assert!(engine
            .is_accessible("TLP:AMBER//REL CHL", "TLP:AMBER")
            .unwrap());

        // Max of groups with overlap (both include auto-selected ALP)
        assert_eq!(
            engine
                .max_classification("TLP:AMBER//REL BRV", "TLP:AMBER//REL CHL")
                .unwrap(),
            "TLP:AMBER//ALPHA ONLY"
        );
    }

    #[test]
    fn disjoint_groups_error_on_max() {
        let yaml = r#"
enforce: true
levels:
  - lvl: 100
    name: TLP:CLEAR
    short_name: TLP:C
groups:
  - name: TEAM_A
    short_name: A
  - name: TEAM_B
    short_name: B
unrestricted: TLP:CLEAR
restricted: TLP:CLEAR
"#;
        let engine = ClassificationEngine::from_yaml(yaml).unwrap();
        let err = engine
            .max_classification("TLP:C//REL A", "TLP:C//REL B")
            .unwrap_err();
        assert_eq!(err, MarkingsError::DisjointGroups);

        // Min of two group-restricted items unions their groups (more people can access)
        assert_eq!(
            engine
                .min_classification("TLP:C//REL A", "TLP:C//REL B")
                .unwrap(),
            "TLP:CLEAR//REL TO TEAM_A, TEAM_B"
        );
        // Min of restricted + unrestricted is unrestricted
        assert_eq!(
            engine.min_classification("TLP:C//REL A", "TLP:C").unwrap(),
            "TLP:CLEAR"
        );
    }

    #[test]
    fn subgroups_require_group_and_limited_to_group() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();

        // CYB has require_group: ALP -> auto-adds ALP
        assert_eq!(
            engine
                .normalize_classification("TLP:GREEN//CYB", true)
                .unwrap(),
            "TLP:GREEN//ALPHA ONLY/CYBER"
        );

        // FOR has limited_to_group: ALP -> valid with ALP alone, invalid with BRV
        assert_eq!(
            engine
                .normalize_classification("TLP:GREEN//ALP/FOR", true)
                .unwrap(),
            "TLP:GREEN//ALPHA ONLY/FORENSICS"
        );
        assert!(engine
            .normalize_classification("TLP:GREEN//REL BRV/FOR", true)
            .is_err());

        // Access check requires subgroup match
        assert!(engine
            .is_accessible("TLP:GREEN//ALP/CYB", "TLP:GREEN//CYB")
            .unwrap());
        assert!(!engine
            .is_accessible("TLP:GREEN//ALP", "TLP:GREEN//CYB")
            .unwrap());
    }

    #[test]
    fn intersect_and_build_user_classifications() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();

        // User clearances skip auto-select!
        let inter = engine
            .intersect_user_classification(
                "TLP:RED//CMR//REL TO ALP, BRV",
                "TLP:AMBER//CMR//REL TO BRV, CHL",
            )
            .unwrap();
        assert_eq!(inter, "TLP:AMBER//COMMERCIAL//REL TO BRAVO");

        let union = engine
            .build_user_classification("TLP:GREEN//REL BRV", "TLP:AMBER//CMR//REL CHL")
            .unwrap();
        assert_eq!(union, "TLP:AMBER//COMMERCIAL//REL TO BRAVO, CHARLIE");
    }

    #[test]
    fn access_control_parts_and_rls_matching() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();

        let doc_open = engine.get_access_control_parts("TLP:GREEN").unwrap();
        assert_eq!(doc_open.access_lvl, 110);
        assert!(doc_open.access_req.is_empty());
        assert_eq!(doc_open.access_grp1, vec![EMPTY_GROUP]);
        assert_eq!(doc_open.access_grp2, vec![EMPTY_GROUP]);

        let doc_restricted = engine
            .get_access_control_parts("TLP:AMBER//CMR//REL BRV/CYB")
            .unwrap();
        assert_eq!(doc_restricted.access_lvl, 120);
        assert_eq!(doc_restricted.access_req, vec!["CMR"]);
        assert_eq!(doc_restricted.access_grp1, vec!["ALP", "BRV"]);
        assert_eq!(doc_restricted.access_grp2, vec!["CYB"]);

        let user_ok = engine
            .get_user_access_control_parts("TLP:RED//CMR//REL BRV/CYB")
            .unwrap();
        let user_no_sub = engine
            .get_user_access_control_parts("TLP:RED//CMR//REL BRV")
            .unwrap();

        assert!(user_ok.grants_access_to(&doc_open));
        assert!(user_ok.grants_access_to(&doc_restricted));
        assert!(!user_no_sub.grants_access_to(&doc_restricted));
    }

    #[test]
    fn dynamic_groups_and_enforce_false_and_invalid_inputs() {
        let dyn_yaml = r#"
enforce: true
dynamic_groups: true
levels:
  - lvl: 100
    name: TLP:CLEAR
    short_name: TLP:C
unrestricted: TLP:CLEAR
restricted: TLP:CLEAR
"#;
        let dyn_engine = ClassificationEngine::from_yaml(dyn_yaml).unwrap();
        assert_eq!(
            dyn_engine
                .normalize_classification("TLP:C//REL TO ORG_X, ORG_Y", true)
                .unwrap(),
            "TLP:CLEAR//REL TO ORG_X, ORG_Y"
        );
        assert!(dyn_engine
            .is_accessible("TLP:C//REL ORG_X", "TLP:C//REL TO ORG_X, ORG_Y")
            .unwrap());
        assert!(!dyn_engine
            .is_accessible("TLP:C//REL ORG_Z", "TLP:C//REL TO ORG_X, ORG_Y")
            .unwrap());

        // enforce: false always allows access and normalizes to unrestricted
        let mut def = ClassificationDefinition::default_tlp();
        def.enforce = false;
        let lax = ClassificationEngine::new(def).unwrap();
        assert!(lax.is_accessible("TLP:CLEAR", "TLP:RED").unwrap());
        assert_eq!(
            lax.normalize_classification("TLP:RED", true).unwrap(),
            "TLP:CLEAR"
        );
        assert_eq!(
            lax.max_classification("TLP:GREEN", "TLP:RED").unwrap(),
            "TLP:CLEAR"
        );

        // Invalid inputs
        let strict = ClassificationEngine::default();
        assert!(!strict.is_valid(""));
        assert!(!strict.is_valid("NONEXISTENT_LEVEL"));
        assert!(!strict.is_valid("TLP:CLEAR//UNKNOWN_GROUP"));
        assert!(strict.parts("BOGUS").is_err());
    }

    #[test]
    fn limited_to_group_rejects_unrestricted_empty_groups() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();

        // FOR has limited_to_group: ALP -> empty groups (unrestricted) MUST be rejected!
        assert!(matches!(
            engine.normalize_classification("TLP:GREEN//FOR", true),
            Err(MarkingsError::InvalidSubgroup(_))
        ));
        assert!(matches!(
            engine.parts("TLP:GREEN//FOR"),
            Err(MarkingsError::InvalidSubgroup(_))
        ));
        // Valid only when exclusively limited to ALP
        assert_eq!(
            engine
                .normalize_classification("TLP:GREEN//ALP/FOR", true)
                .unwrap(),
            "TLP:GREEN//ALPHA ONLY/FORENSICS"
        );
    }

    #[test]
    fn empty_rel_clauses_fail_closed() {
        let engine = ClassificationEngine::from_yaml(RICH_YAML).unwrap();
        for bad in [
            "TLP:AMBER//REL",
            "TLP:AMBER//REL ",
            "TLP:AMBER//REL TO",
            "TLP:AMBER//REL TO ",
            "TLP:AMBER//REL TO ,",
            "TLP:AMBER//REL TO , , ",
        ] {
            assert!(
                engine.parts(bad).is_err(),
                "expected empty REL clause '{bad}' to fail closed"
            );
        }
    }

    #[test]
    fn dynamic_group_rejects_commas_and_reserved_tokens() {
        let dyn_yaml = r#"
enforce: true
dynamic_groups: true
levels:
  - lvl: 100
    name: TLP:CLEAR
    short_name: TLP:C
unrestricted: TLP:CLEAR
restricted: TLP:CLEAR
"#;
        let engine = ClassificationEngine::from_yaml(dyn_yaml).unwrap();

        for bad in [
            "TLP:CLEAR//ORG_A, ORG_B",
            "TLP:CLEAR//,",
            "TLP:CLEAR//ORG_A, __EMPTY__",
            "TLP:CLEAR//REL TO ORG_A, __EMPTY__",
            "TLP:CLEAR//INV",
            "TLP:CLEAR//REL TO INV",
            "TLP:CLEAR//INVALID",
            "TLP:CLEAR//__EMPTY__",
            "TLP:CLEAR//REL",
            "TLP:CLEAR//REL TO",
        ] {
            assert!(
                engine.normalize_classification(bad, true).is_err(),
                "expected dynamic group payload '{bad}' to be rejected"
            );
        }

        // Valid dynamic groups remain idempotent across parse/format round-trips
        let norm = engine
            .normalize_classification("TLP:CLEAR//ORG_A", true)
            .unwrap();
        assert_eq!(norm, "TLP:CLEAR//REL TO ORG_A");
        assert_eq!(engine.normalize_classification(&norm, true).unwrap(), norm);
    }

    #[test]
    fn max_classification_rejects_subgroup_require_group_widening() {
        let yaml = r#"
enforce: true
levels:
  - lvl: 120
    name: TLP:AMBER
    short_name: TLP:A
groups:
  - name: GROUP1
    short_name: G1
  - name: GROUP2
    short_name: G2
subgroups:
  - name: SUB1
    short_name: S1
    require_group: G1
unrestricted: TLP:AMBER
restricted: TLP:AMBER
"#;
        let engine = ClassificationEngine::from_yaml(yaml).unwrap();

        // Intersecting groups {G2} with {G1, G2} yields {G2}, excluding S1's require_group G1.
        // max_classification must fail closed with DisjointGroups instead of re-adding G1.
        let err = engine
            .max_classification("TLP:AMBER//REL G2", "TLP:AMBER//REL TO G1, G2/S1")
            .unwrap_err();
        assert_eq!(err, MarkingsError::DisjointGroups);

        // When G1 IS in the intersection, combining succeeds and preserves dominance.
        let ok = engine
            .max_classification("TLP:AMBER//REL G1", "TLP:AMBER//REL TO G1, G2/S1")
            .unwrap();
        assert_eq!(ok, "TLP:AMBER//REL TO GROUP1/SUB1");
        assert!(engine.document_dominates(&ok, "TLP:AMBER//REL G1").unwrap());
        assert!(engine
            .document_dominates(&ok, "TLP:AMBER//REL TO G1, G2/S1")
            .unwrap());
    }

    #[test]
    fn document_dominates_enforces_true_lattice_order() {
        let yaml = r#"
enforce: true
levels:
  - lvl: 100
    name: TLP:CLEAR
    short_name: TLP:C
  - lvl: 120
    name: TLP:AMBER
    short_name: TLP:A
  - lvl: 130
    name: TLP:RED
    short_name: TLP:R
required:
  - name: COMMERCIAL
    short_name: CMR
  - name: LEGAL
    short_name: LGL
groups:
  - name: ALPHA
    short_name: ALP
  - name: BRAVO
    short_name: BRV
subgroups:
  - name: CYBER
    short_name: CYB
  - name: INTEL
    short_name: INT
unrestricted: TLP:CLEAR
restricted: TLP:RED
"#;
        let engine = ClassificationEngine::from_yaml(yaml).unwrap();

        // Level dominance
        assert!(engine.document_dominates("TLP:RED", "TLP:AMBER").unwrap());
        assert!(engine.document_dominates("TLP:AMBER", "TLP:AMBER").unwrap());
        assert!(!engine.document_dominates("TLP:CLEAR", "TLP:AMBER").unwrap());

        // Conjunctive required markings
        assert!(engine
            .document_dominates("TLP:RED//CMR/LGL", "TLP:AMBER//CMR")
            .unwrap());
        assert!(!engine
            .document_dominates("TLP:RED//CMR", "TLP:AMBER//CMR/LGL")
            .unwrap());

        // Disjunctive groups: narrower dissemination dominates broader dissemination
        assert!(engine
            .document_dominates("TLP:AMBER//REL ALP", "TLP:AMBER//REL TO ALP, BRV")
            .unwrap());
        assert!(!engine
            .document_dominates("TLP:AMBER//REL TO ALP, BRV", "TLP:AMBER//REL ALP")
            .unwrap());
        // Unrestricted groups do NOT dominate group-restricted documents
        assert!(!engine
            .document_dominates("TLP:RED", "TLP:AMBER//REL ALP")
            .unwrap());
        // Group-restricted dominates unrestricted at >= level
        assert!(engine
            .document_dominates("TLP:AMBER//REL ALP", "TLP:CLEAR")
            .unwrap());

        // Disjunctive subgroups: narrower dominates broader; unrestricted does not dominate restricted
        assert!(engine
            .document_dominates("TLP:AMBER//CYB", "TLP:AMBER//CYB/INT")
            .unwrap());
        assert!(!engine
            .document_dominates("TLP:AMBER//CYB/INT", "TLP:AMBER//CYB")
            .unwrap());
        assert!(!engine
            .document_dominates("TLP:RED", "TLP:AMBER//CYB")
            .unwrap());

        // Strict parse failure (never fails open)
        assert!(engine.document_dominates("BOGUS", "TLP:CLEAR").is_err());
        assert!(engine.document_dominates("TLP:RED", "BOGUS").is_err());
    }
}

#[cfg(test)]
mod spots {
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// pdd_spot: level 100 (TLP:CLEAR) is a valid classification level.
    #[test]
    fn spot_valid_level_100() {
        let ok = is_valid_level_number(100);
        runtime_assert(ok);
    }

    /// pdd_spot: sentinel levels NULL_LVL (0) and INVALID_LVL (10_001) are rejected.
    #[test]
    fn spot_invalid_sentinel_levels() {
        let null_ok = is_valid_level_number(NULL_LVL);
        let inv_ok = is_valid_level_number(INVALID_LVL);
        runtime_assert(!null_ok && !inv_ok);
    }

    /// pdd_refute: NULL_LVL (0) cannot be accepted as a valid classification level.
    #[cfg(pdd_refute = "null_level_accepted")]
    #[test]
    fn refute_null_level_accepted() {
        let ok = is_valid_level_number(NULL_LVL);
        runtime_assert(ok);
    }

    /// pdd_spot: higher-level user with required caveat can read an unrestricted-group document.
    #[test]
    fn spot_parts_accessible_higher_level() {
        let user = ClassificationParts {
            level: 130,
            required: vec!["CMR".to_owned()],
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let target = ClassificationParts {
            level: 110,
            required: vec!["CMR".to_owned()],
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let allowed = parts_is_accessible(&user, &target);
        runtime_assert(allowed);
    }

    /// pdd_spot: lower-level user is denied access to a higher-level document.
    #[test]
    fn spot_parts_denied_lower_level() {
        let user = ClassificationParts {
            level: 100,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let target = ClassificationParts {
            level: 130,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let allowed = parts_is_accessible(&user, &target);
        runtime_assert(!allowed);
    }

    /// pdd_refute: a lower-level user must never be granted access to a higher-level document.
    #[cfg(pdd_refute = "lower_level_granted_access")]
    #[test]
    fn refute_lower_level_granted_access() {
        let user = ClassificationParts {
            level: 100,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let target = ClassificationParts {
            level: 130,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let allowed = parts_is_accessible(&user, &target);
        runtime_assert(allowed);
    }

    /// pdd_spot: narrower disjunctive group set dominates broader group set at equal level.
    #[test]
    fn spot_dominates_narrower_group() {
        let dom = ClassificationParts {
            level: 120,
            required: Vec::new(),
            groups: vec!["ALP".to_owned()],
            subgroups: Vec::new(),
        };
        let sub = ClassificationParts {
            level: 120,
            required: Vec::new(),
            groups: vec!["ALP".to_owned(), "BRV".to_owned()],
            subgroups: Vec::new(),
        };
        let ok = parts_dominates(&dom, &sub);
        runtime_assert(ok);
    }

    /// pdd_refute: unrestricted group document cannot dominate a group-restricted document.
    #[cfg(pdd_refute = "unrestricted_dominates_restricted")]
    #[test]
    fn refute_unrestricted_dominates_restricted() {
        let dom = ClassificationParts {
            level: 130,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let sub = ClassificationParts {
            level: 120,
            required: Vec::new(),
            groups: vec!["ALP".to_owned()],
            subgroups: Vec::new(),
        };
        let ok = parts_dominates(&dom, &sub);
        runtime_assert(ok);
    }

    /// pdd_spot: row-level AccessControlParts grants access when target uses EMPTY_GROUP sentinel.
    #[test]
    fn spot_acl_grants_with_empty_sentinel() {
        let user = AccessControlParts {
            access_lvl: 130,
            access_req: Vec::new(),
            access_grp1: vec![EMPTY_GROUP.to_owned()],
            access_grp2: vec![EMPTY_GROUP.to_owned()],
        };
        let target = AccessControlParts {
            access_lvl: 100,
            access_req: Vec::new(),
            access_grp1: vec![EMPTY_GROUP.to_owned()],
            access_grp2: vec![EMPTY_GROUP.to_owned()],
        };
        let allowed = user.grants_access_to(&target);
        runtime_assert(allowed);
    }

    /// pdd_refute: row-level AccessControlParts must not grant access when user level is too low.
    #[cfg(pdd_refute = "acl_grants_below_level")]
    #[test]
    fn refute_acl_grants_below_level() {
        let user = AccessControlParts {
            access_lvl: 100,
            access_req: Vec::new(),
            access_grp1: vec![EMPTY_GROUP.to_owned()],
            access_grp2: vec![EMPTY_GROUP.to_owned()],
        };
        let target = AccessControlParts {
            access_lvl: 130,
            access_req: Vec::new(),
            access_grp1: vec![EMPTY_GROUP.to_owned()],
            access_grp2: vec![EMPTY_GROUP.to_owned()],
        };
        let allowed = user.grants_access_to(&target);
        runtime_assert(allowed);
    }

    /// pdd_spot: TLP:AMBER+STRICT (125) and caveat-bearing markings are blocked for outbound egress.
    #[test]
    fn spot_egress_blocks_threshold_and_caveat() {
        let amber_strict = ClassificationParts {
            level: 125,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let clear_with_caveat = ClassificationParts {
            level: 100,
            required: vec!["CABINET".to_owned()],
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let plain_clear = ClassificationParts {
            level: 100,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let b1 = parts_restricted_for_egress(&amber_strict, 125);
        let b2 = parts_restricted_for_egress(&clear_with_caveat, 125);
        let b3 = parts_restricted_for_egress(&plain_clear, 125);
        runtime_assert(b1 && b2 && !b3);
    }

    /// pdd_refute: TLP:RED (130) must never be allowed for outbound egress at threshold 125.
    #[cfg(pdd_refute = "tlp_red_allowed_egress")]
    #[test]
    fn refute_tlp_red_allowed_egress() {
        let red = ClassificationParts {
            level: 130,
            required: Vec::new(),
            groups: Vec::new(),
            subgroups: Vec::new(),
        };
        let blocked = parts_restricted_for_egress(&red, 125);
        runtime_assert(!blocked);
    }

    } // verus!
}
