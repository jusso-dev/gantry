use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use gantry_markings::ClassificationEngine;
use gantry_models::transfer::{DirectionalEvalResult, DirectionalPolicy, TransferDirection};
use gantry_services::net_guard::{is_metadata_host, is_never_a_server, pinned_http_client};
use gantry_services::outbound_proxy::leads_through_proxy;
use reqwest::redirect::Policy as RedirectPolicy;
use tracing::{debug, warn};
use vstd::prelude::*;

use crate::sinks::validate_sink_url;

verus! {

/// Verified lattice-derived direction classification for cross-domain transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedTransferDirection {
    Lateral,
    LowToHigh,
    HighToLow,
}

/// Verified policy decision computed by the fail-closed directional transfer gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectionalGateDecision {
    pub direction: VerifiedTransferDirection,
    pub incomparable_markings: bool,
    pub allowed: bool,
    pub requires_human_approval: bool,
    pub blocked_by_direction: bool,
    pub blocked_by_ceiling: bool,
    pub blocked_by_cdr: bool,
    pub blocked_by_dlp: bool,
}

/// Specification of lattice direction classification from document dominance results.
///
/// Incomparable markings (`!src_dominates_dst && !dst_dominates_src`) always fail safe to
/// `HighToLow` so cross-caveat or downgrade releases are never treated as lateral or low-to-high.
pub open spec fn classify_direction_spec(
    src_dominates_dst: bool,
    dst_dominates_src: bool,
) -> (VerifiedTransferDirection, bool) {
    if src_dominates_dst && dst_dominates_src {
        (VerifiedTransferDirection::Lateral, false)
    } else if !src_dominates_dst && dst_dominates_src {
        (VerifiedTransferDirection::LowToHigh, false)
    } else if src_dominates_dst && !dst_dominates_src {
        (VerifiedTransferDirection::HighToLow, false)
    } else {
        (VerifiedTransferDirection::HighToLow, true)
    }
}

/// Specification of the fail-closed cross-domain directional transfer decision gate.
pub open spec fn evaluate_directional_gate_spec(
    src_dominates_dst: bool,
    dst_dominates_src: bool,
    allow_high_to_low: bool,
    allow_low_to_high: bool,
    allow_lateral: bool,
    has_max_ceiling: bool,
    target_within_ceiling: bool,
    require_cdr_before_release: bool,
    cdr_clean_or_sanitized: bool,
    require_dlp_clean: bool,
    dlp_blocked: bool,
    require_human_approval_high_to_low: bool,
    require_human_approval_low_to_high: bool,
) -> DirectionalGateDecision {
    let (direction, incomparable_markings) =
        classify_direction_spec(src_dominates_dst, dst_dominates_src);
    let blocked_by_direction = match direction {
        VerifiedTransferDirection::HighToLow => !allow_high_to_low,
        VerifiedTransferDirection::LowToHigh => !allow_low_to_high,
        VerifiedTransferDirection::Lateral => !allow_lateral,
    };
    let blocked_by_ceiling = has_max_ceiling && !target_within_ceiling;
    let blocked_by_cdr = require_cdr_before_release && !cdr_clean_or_sanitized;
    let blocked_by_dlp = require_dlp_clean && dlp_blocked;
    let allowed =
        !blocked_by_direction && !blocked_by_ceiling && !blocked_by_cdr && !blocked_by_dlp;
    let is_h2l = match direction {
        VerifiedTransferDirection::HighToLow => true,
        _ => false,
    };
    let is_l2h = match direction {
        VerifiedTransferDirection::LowToHigh => true,
        _ => false,
    };
    let requires_human_approval =
        (is_h2l && require_human_approval_high_to_low) || (is_l2h && require_human_approval_low_to_high);
    DirectionalGateDecision {
        direction,
        incomparable_markings,
        allowed,
        requires_human_approval,
        blocked_by_direction,
        blocked_by_ceiling,
        blocked_by_cdr,
        blocked_by_dlp,
    }
}

/// Proof: incomparable security markings always classify as High-to-Low and are subject to
/// high-to-low block and human-approval controls.
pub proof fn lemma_incomparable_markings_governed_as_high_to_low(
    allow_high_to_low: bool,
    allow_low_to_high: bool,
    allow_lateral: bool,
    has_max_ceiling: bool,
    target_within_ceiling: bool,
    require_cdr_before_release: bool,
    cdr_clean_or_sanitized: bool,
    require_dlp_clean: bool,
    dlp_blocked: bool,
    require_human_approval_high_to_low: bool,
    require_human_approval_low_to_high: bool,
)
    ensures
        ({
            let d = evaluate_directional_gate_spec(
                false,
                false,
                allow_high_to_low,
                allow_low_to_high,
                allow_lateral,
                has_max_ceiling,
                target_within_ceiling,
                require_cdr_before_release,
                cdr_clean_or_sanitized,
                require_dlp_clean,
                dlp_blocked,
                require_human_approval_high_to_low,
                require_human_approval_low_to_high,
            );
            d.direction == VerifiedTransferDirection::HighToLow
                && d.incomparable_markings
                && (!allow_high_to_low ==> !d.allowed)
                && (require_human_approval_high_to_low ==> d.requires_human_approval)
        }),
{
}

/// Proof: any violated mandatory gate (direction, ceiling, CDR, or DLP) unconditionally forces
/// `allowed == false` (fail-closed transfer enforcement).
pub proof fn lemma_directional_gate_fail_closed(
    src_dominates_dst: bool,
    dst_dominates_src: bool,
    allow_high_to_low: bool,
    allow_low_to_high: bool,
    allow_lateral: bool,
    has_max_ceiling: bool,
    target_within_ceiling: bool,
    require_cdr_before_release: bool,
    cdr_clean_or_sanitized: bool,
    require_dlp_clean: bool,
    dlp_blocked: bool,
    require_human_approval_high_to_low: bool,
    require_human_approval_low_to_high: bool,
)
    ensures
        ({
            let d = evaluate_directional_gate_spec(
                src_dominates_dst,
                dst_dominates_src,
                allow_high_to_low,
                allow_low_to_high,
                allow_lateral,
                has_max_ceiling,
                target_within_ceiling,
                require_cdr_before_release,
                cdr_clean_or_sanitized,
                require_dlp_clean,
                dlp_blocked,
                require_human_approval_high_to_low,
                require_human_approval_low_to_high,
            );
            ((has_max_ceiling && !target_within_ceiling) ==> !d.allowed)
                && ((require_cdr_before_release && !cdr_clean_or_sanitized) ==> !d.allowed)
                && ((require_dlp_clean && dlp_blocked) ==> !d.allowed)
        }),
{
}

/// Classify transfer direction from source/target lattice dominance flags.
pub fn classify_transfer_direction(
    src_dominates_dst: bool,
    dst_dominates_src: bool,
) -> (res: (VerifiedTransferDirection, bool))
    ensures
        // Maps lattice dominance to Lateral, LowToHigh, HighToLow, or incomparable HighToLow.
        res == classify_direction_spec(src_dominates_dst, dst_dominates_src),
{
    match (src_dominates_dst, dst_dominates_src) {
        (true, true) => (VerifiedTransferDirection::Lateral, false),
        (false, true) => (VerifiedTransferDirection::LowToHigh, false),
        (true, false) => (VerifiedTransferDirection::HighToLow, false),
        (false, false) => (VerifiedTransferDirection::HighToLow, true),
    }
}

/// Evaluate the fail-closed cross-domain directional policy gate.
#[allow(clippy::too_many_arguments, clippy::match_like_matches_macro)]
pub fn evaluate_directional_gate(
    src_dominates_dst: bool,
    dst_dominates_src: bool,
    allow_high_to_low: bool,
    allow_low_to_high: bool,
    allow_lateral: bool,
    has_max_ceiling: bool,
    target_within_ceiling: bool,
    require_cdr_before_release: bool,
    cdr_clean_or_sanitized: bool,
    require_dlp_clean: bool,
    dlp_blocked: bool,
    require_human_approval_high_to_low: bool,
    require_human_approval_low_to_high: bool,
) -> (decision: DirectionalGateDecision)
    ensures
        // Matches the formal fail-closed directional gate specification.
        decision == evaluate_directional_gate_spec(
            src_dominates_dst,
            dst_dominates_src,
            allow_high_to_low,
            allow_low_to_high,
            allow_lateral,
            has_max_ceiling,
            target_within_ceiling,
            require_cdr_before_release,
            cdr_clean_or_sanitized,
            require_dlp_clean,
            dlp_blocked,
            require_human_approval_high_to_low,
            require_human_approval_low_to_high,
        ),
{
    let (direction, incomparable_markings) =
        classify_transfer_direction(src_dominates_dst, dst_dominates_src);
    let blocked_by_direction = match direction {
        VerifiedTransferDirection::HighToLow => !allow_high_to_low,
        VerifiedTransferDirection::LowToHigh => !allow_low_to_high,
        VerifiedTransferDirection::Lateral => !allow_lateral,
    };
    let blocked_by_ceiling = has_max_ceiling && !target_within_ceiling;
    let blocked_by_cdr = require_cdr_before_release && !cdr_clean_or_sanitized;
    let blocked_by_dlp = require_dlp_clean && dlp_blocked;
    let allowed =
        !blocked_by_direction && !blocked_by_ceiling && !blocked_by_cdr && !blocked_by_dlp;
    let is_h2l = match direction {
        VerifiedTransferDirection::HighToLow => true,
        _ => false,
    };
    let is_l2h = match direction {
        VerifiedTransferDirection::LowToHigh => true,
        _ => false,
    };
    let requires_human_approval =
        (is_h2l && require_human_approval_high_to_low) || (is_l2h && require_human_approval_low_to_high);
    DirectionalGateDecision {
        direction,
        incomparable_markings,
        allowed,
        requires_human_approval,
        blocked_by_direction,
        blocked_by_ceiling,
        blocked_by_cdr,
        blocked_by_dlp,
    }
}

/// Formal specification of RFC 6890 non-global IPv4 special-purpose SSRF blocklist.
///
/// Covers unspecified (`0/8`), RFC 1918 private (`10/8`, `172.16/12`, `192.168/16`), CGNAT and
/// Alibaba metadata (`100.64/10`), loopback (`127/8`), link-local and AWS/GCP/Azure metadata
/// (`169.254/16`), IETF protocol assignments (`192.0.0/24`), documentation (`192.0.2/24`,
/// `198.51.100/24`, `203.0.113/24`), 6to4 relay (`192.88.99/24`), benchmarking (`198.18/15`),
/// multicast (`224/4`), and reserved/broadcast (`240/4`).
pub open spec fn is_forbidden_ipv4_spec(a: u8, b: u8, c: u8, _d: u8) -> bool {
    a == 0u8
        || a == 10u8
        || (a == 100u8 && b >= 64u8 && b <= 127u8)
        || a == 127u8
        || (a == 169u8 && b == 254u8)
        || (a == 172u8 && b >= 16u8 && b <= 31u8)
        || (a == 192u8 && b == 0u8 && (c == 0u8 || c == 2u8))
        || (a == 192u8 && b == 88u8 && c == 99u8)
        || (a == 192u8 && b == 168u8)
        || (a == 198u8 && (b == 18u8 || b == 19u8))
        || (a == 198u8 && b == 51u8 && c == 100u8)
        || (a == 203u8 && b == 0u8 && c == 113u8)
        || a >= 224u8
}

/// Formal specification of RFC 6890 non-global IPv6 special-purpose SSRF blocklist.
///
/// Covers unspecified (`::`), loopback (`::1`), IPv4-compatible (`::/96`), IPv4-mapped
/// (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`,
/// `64:ff9b:1::/48`), discard (`100::/64`), Teredo (`2001::/32`), benchmarking (`2001:2::/48`),
/// documentation (`2001:db8::/32`), 6to4 (`2002::/16`), ULA / AWS IPv6 metadata (`fc00::/7`),
/// link-local (`fe80::/10`), site-local (`fec0::/10`), and multicast (`ff00::/8`).
#[allow(clippy::too_many_arguments)]
pub open spec fn is_forbidden_ipv6_spec(
    s0: u16,
    s1: u16,
    s2: u16,
    s3: u16,
    s4: u16,
    s5: u16,
    _s6: u16,
    _s7: u16,
) -> bool {
    // ::/96 (includes :: unspecified, ::1 loopback, and deprecated IPv4-compatible)
    (s0 == 0u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16 && s4 == 0u16 && s5 == 0u16)
        // IPv4-mapped ::ffff:0:0/96
        || (s0 == 0u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16 && s4 == 0u16 && s5 == 0xffffu16)
        // IPv4-translated ::ffff:0:0:0/96
        || (s0 == 0u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16 && s4 == 0xffffu16 && s5 == 0u16)
        // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
        || (s0 == 0x0064u16
            && s1 == 0xff9bu16
            && (s2 == 0x0001u16 || (s2 == 0u16 && s3 == 0u16 && s4 == 0u16 && s5 == 0u16)))
        // Discard-only 100::/64
        || (s0 == 0x0100u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16)
        // Teredo 2001::/32, Documentation 2001:db8::/32, Benchmarking 2001:2::/48
        || (s0 == 0x2001u16
            && (s1 == 0x0000u16 || s1 == 0x0db8u16 || (s1 == 0x0002u16 && s2 == 0u16)))
        // 6to4 2002::/16
        || s0 == 0x2002u16
        // ULA fc00::/7 (includes AWS IPv6 IMDS fd00:ec2::254)
        || (s0 >= 0xfc00u16 && s0 <= 0xfdffu16)
        // Link-local fe80::/10
        || (s0 >= 0xfe80u16 && s0 <= 0xfebfu16)
        // Deprecated site-local fec0::/10
        || (s0 >= 0xfec0u16 && s0 <= 0xfeffu16)
        // Multicast ff00::/8
        || s0 >= 0xff00u16
}

/// Proof: cloud metadata endpoints (AWS/GCP/Azure `169.254.169.254`, Alibaba `100.100.100.200`,
/// AWS IPv6 `fd00:ec2::254`), all RFC 1918 private addresses, and loopback (`127/8`, `::1`) are
/// unconditionally blocked.
pub proof fn lemma_ssrf_blocks_cloud_metadata_private_and_loopback(a: u8, b: u8, c: u8, d: u8)
    ensures
        is_forbidden_ipv4_spec(169u8, 254u8, 169u8, 254u8),
        is_forbidden_ipv4_spec(100u8, 100u8, 100u8, 200u8),
        is_forbidden_ipv6_spec(0xfd00u16, 0x0ec2u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0x0254u16),
        is_forbidden_ipv6_spec(0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 0u16, 1u16),
        a == 10u8 ==> is_forbidden_ipv4_spec(a, b, c, d),
        (a == 172u8 && 16u8 <= b && b <= 31u8) ==> is_forbidden_ipv4_spec(a, b, c, d),
        (a == 192u8 && b == 168u8) ==> is_forbidden_ipv4_spec(a, b, c, d),
        a == 127u8 ==> is_forbidden_ipv4_spec(a, b, c, d),
        (a == 169u8 && b == 254u8) ==> is_forbidden_ipv4_spec(a, b, c, d),
        a >= 224u8 ==> is_forbidden_ipv4_spec(a, b, c, d),
{
}

/// Returns `true` iff IPv4 octets `[a, b, c, d]` fall inside any RFC 6890 non-global range.
#[allow(clippy::manual_range_contains)]
pub fn is_forbidden_ipv4_octets(a: u8, b: u8, c: u8, _d: u8) -> (forbidden: bool)
    ensures
        // True iff the IPv4 address lies in any RFC 6890 non-global special-purpose range.
        forbidden == is_forbidden_ipv4_spec(a, b, c, _d),
{
    a == 0u8
        || a == 10u8
        || (a == 100u8 && b >= 64u8 && b <= 127u8)
        || a == 127u8
        || (a == 169u8 && b == 254u8)
        || (a == 172u8 && b >= 16u8 && b <= 31u8)
        || (a == 192u8 && b == 0u8 && (c == 0u8 || c == 2u8))
        || (a == 192u8 && b == 88u8 && c == 99u8)
        || (a == 192u8 && b == 168u8)
        || (a == 198u8 && (b == 18u8 || b == 19u8))
        || (a == 198u8 && b == 51u8 && c == 100u8)
        || (a == 203u8 && b == 0u8 && c == 113u8)
        || a >= 224u8
}

/// Returns `true` iff IPv6 segments `[s0..s7]` fall inside any RFC 6890 non-global range.
#[allow(clippy::too_many_arguments, clippy::manual_range_contains)]
pub fn is_forbidden_ipv6_segments(
    s0: u16,
    s1: u16,
    s2: u16,
    s3: u16,
    s4: u16,
    s5: u16,
    _s6: u16,
    _s7: u16,
) -> (forbidden: bool)
    ensures
        // True iff the IPv6 address lies in any RFC 6890 non-global special-purpose range.
        forbidden == is_forbidden_ipv6_spec(s0, s1, s2, s3, s4, s5, _s6, _s7),
{
    (s0 == 0u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16 && s4 == 0u16 && s5 == 0u16)
        || (s0 == 0u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16 && s4 == 0u16 && s5 == 0xffffu16)
        || (s0 == 0u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16 && s4 == 0xffffu16 && s5 == 0u16)
        || (s0 == 0x0064u16
            && s1 == 0xff9bu16
            && (s2 == 0x0001u16 || (s2 == 0u16 && s3 == 0u16 && s4 == 0u16 && s5 == 0u16)))
        || (s0 == 0x0100u16 && s1 == 0u16 && s2 == 0u16 && s3 == 0u16)
        || (s0 == 0x2001u16
            && (s1 == 0x0000u16 || s1 == 0x0db8u16 || (s1 == 0x0002u16 && s2 == 0u16)))
        || s0 == 0x2002u16
        || (s0 >= 0xfc00u16 && s0 <= 0xfdffu16)
        || (s0 >= 0xfe80u16 && s0 <= 0xfebfu16)
        || (s0 >= 0xfec0u16 && s0 <= 0xfeffu16)
        || s0 >= 0xff00u16
}

// =============================================================================
// A8: One-Way Data-Diode UDP/FEC Frame & Index Bounds
// =============================================================================

/// Fixed GNTF FEC UDP wire header size in bytes.
pub const VERIFIED_DIODE_FEC_HEADER_LEN: usize = 32;
/// Maximum payload bytes per UDP diode datagram.
pub const VERIFIED_DIODE_CHUNK_BYTES: u16 = 1200;
/// Maximum single UDP diode bundle size in bytes (8 MiB).
pub const VERIFIED_DIODE_MAX_UDP_BYTES: u32 = 8 * 1024 * 1024;
/// Maximum data chunks per UDP diode bundle.
pub const VERIFIED_DIODE_MAX_CHUNKS: u32 = 8192;
/// Maximum FEC parity group size.
pub const VERIFIED_DIODE_MAX_GROUP_SIZE: u32 = 64;
/// Wire flag for a data chunk datagram.
pub const VERIFIED_DIODE_FLAG_DATA: u8 = 0;
/// Wire flag for an XOR parity datagram.
pub const VERIFIED_DIODE_FLAG_PARITY: u8 = 1;

/// Ceiling division `ceil(total_chunks / group_size)` over positive integers.
pub open spec fn diode_fec_total_groups_spec(total_chunks: u32, group_size: u32) -> int {
    ((total_chunks as int) + (group_size as int) - 1) / (group_size as int)
}

/// Formal specification of a safe, in-bounds GNTF UDP/FEC diode datagram header.
pub open spec fn diode_fec_frame_valid_spec(
    packet_len: usize,
    total_bytes: u32,
    total_chunks: u32,
    group_size: u32,
    idx: u32,
    flags: u8,
    payload_len: u16,
) -> bool {
    packet_len >= VERIFIED_DIODE_FEC_HEADER_LEN
        && total_bytes >= 1u32
        && total_bytes <= VERIFIED_DIODE_MAX_UDP_BYTES
        && total_chunks >= 1u32
        && total_chunks <= VERIFIED_DIODE_MAX_CHUNKS
        && group_size >= 1u32
        && group_size <= VERIFIED_DIODE_MAX_GROUP_SIZE
        && payload_len <= VERIFIED_DIODE_CHUNK_BYTES
        && (VERIFIED_DIODE_FEC_HEADER_LEN + (payload_len as usize)) <= packet_len
        && ((flags == VERIFIED_DIODE_FLAG_DATA && idx < total_chunks)
            || (flags == VERIFIED_DIODE_FLAG_PARITY
                && (idx as int) < diode_fec_total_groups_spec(total_chunks, group_size)))
}

/// Proof: every accepted GNTF diode frame guarantees safe slice extraction `[32..32 + payload_len]`
/// with zero arithmetic overflow and zero out-of-bounds panic.
pub proof fn lemma_valid_diode_fec_frame_slice_in_bounds(
    packet_len: usize,
    total_bytes: u32,
    total_chunks: u32,
    group_size: u32,
    idx: u32,
    flags: u8,
    payload_len: u16,
)
    requires
        diode_fec_frame_valid_spec(
            packet_len,
            total_bytes,
            total_chunks,
            group_size,
            idx,
            flags,
            payload_len,
        ),
    ensures
        (VERIFIED_DIODE_FEC_HEADER_LEN as int) + (payload_len as int) <= (packet_len as int),
        payload_len <= VERIFIED_DIODE_CHUNK_BYTES,
{
}

/// Proof: every accepted GNTF diode frame has strictly positive group/chunk counts, a valid flag
/// (`DATA` or `PARITY`), and a bounded chunk or parity-group index (`< VERIFIED_DIODE_MAX_CHUNKS`).
pub proof fn lemma_valid_diode_fec_frame_index_bounded(
    packet_len: usize,
    total_bytes: u32,
    total_chunks: u32,
    group_size: u32,
    idx: u32,
    flags: u8,
    payload_len: u16,
)
    requires
        diode_fec_frame_valid_spec(
            packet_len,
            total_bytes,
            total_chunks,
            group_size,
            idx,
            flags,
            payload_len,
        ),
    ensures
        group_size >= 1u32,
        total_chunks >= 1u32,
        flags == VERIFIED_DIODE_FLAG_DATA || flags == VERIFIED_DIODE_FLAG_PARITY,
        idx < VERIFIED_DIODE_MAX_CHUNKS,
{
    if flags == VERIFIED_DIODE_FLAG_PARITY {
        assert(diode_fec_total_groups_spec(total_chunks, group_size) <= (total_chunks as int))
            by (nonlinear_arith)
            requires
                total_chunks >= 1u32,
                group_size >= 1u32,
        ;
    }
}

/// Validate a GNTF one-way UDP/FEC diode datagram header before extracting its payload slice.
#[allow(clippy::too_many_arguments)]
pub fn validate_diode_fec_frame_header(
    packet_len: usize,
    total_bytes: u32,
    total_chunks: u32,
    group_size: u32,
    idx: u32,
    flags: u8,
    payload_len: u16,
) -> (valid: bool)
    ensures
        valid == diode_fec_frame_valid_spec(
            packet_len,
            total_bytes,
            total_chunks,
            group_size,
            idx,
            flags,
            payload_len,
        ),
{
    if packet_len < VERIFIED_DIODE_FEC_HEADER_LEN {
        return false;
    }
    if total_bytes == 0u32
        || total_bytes > VERIFIED_DIODE_MAX_UDP_BYTES
        || total_chunks == 0u32
        || total_chunks > VERIFIED_DIODE_MAX_CHUNKS
        || group_size == 0u32
        || group_size > VERIFIED_DIODE_MAX_GROUP_SIZE
        || payload_len > VERIFIED_DIODE_CHUNK_BYTES
    {
        return false;
    }
    let end = VERIFIED_DIODE_FEC_HEADER_LEN + (payload_len as usize);
    if end > packet_len {
        return false;
    }
    if flags == VERIFIED_DIODE_FLAG_DATA {
        idx < total_chunks
    } else if flags == VERIFIED_DIODE_FLAG_PARITY {
        let total_groups: u32 = (total_chunks - 1u32) / group_size + 1u32;
        proof {
            assert((total_groups as int) == diode_fec_total_groups_spec(total_chunks, group_size))
                by (nonlinear_arith)
                requires
                    total_chunks >= 1u32,
                    group_size >= 1u32,
                    total_chunks <= VERIFIED_DIODE_MAX_CHUNKS,
                    group_size <= VERIFIED_DIODE_MAX_GROUP_SIZE,
                    (total_groups as int) == (((total_chunks as int) - 1) / (group_size as int)) + 1,
            ;
        }
        idx < total_groups
    } else {
        false
    }
}

} // verus!

const CALLBACK_TIMEOUT_SECS: u64 = 10;
const CALLBACK_MAX_ATTEMPTS: usize = 3;

/// Evaluate a transfer by the marking that its sender stated, and by the one that it has if the file
/// itself says more. The policy has to allow both, and approval is needed if either asks for it.
/// Otherwise a file could avoid the approval for going to a higher system by naming its level.
pub fn evaluate_stated_and_found(
    engine: &ClassificationEngine,
    policy: &DirectionalPolicy,
    (stated, found): (&str, &str),
    target_classification: &str,
    cdr_clean_or_sanitized: bool,
    dlp_blocked: bool,
) -> DirectionalEvalResult {
    let evaluate = |source: &str| {
        evaluate_directional_transfer(
            engine,
            policy,
            source,
            target_classification,
            cdr_clean_or_sanitized,
            dlp_blocked,
        )
    };
    let mut result = evaluate(found);
    if stated == found {
        return result;
    }
    let by_statement = evaluate(stated);
    result.allowed &= by_statement.allowed;
    result.requires_human_approval |= by_statement.requires_human_approval;
    let directions = [result.direction, by_statement.direction];
    for direction in [TransferDirection::LowToHigh, TransferDirection::HighToLow] {
        if directions.contains(&direction) {
            result.direction = direction;
        }
    }
    for reason in by_statement.reasons {
        if !result.reasons.contains(&reason) {
            result.reasons.push(reason);
        }
    }
    result
}

/// Evaluate a cross-domain transfer against a `DirectionalPolicy` and the active
/// `ClassificationEngine`.
///
/// Enforces fail-closed semantics:
/// - Unparseable source or target classifications immediately return `allowed = false`.
/// - High-to-low, low-to-high, and lateral flows are governed by policy flags.
/// - CDR sanitization and DLP cleanliness gates fail closed when required by policy.
/// - High-to-low (and optionally low-to-high) transfers set `requires_human_approval = true`
///   so callers hold the artifact in quarantine pending Separation-of-Duties approval.
pub fn evaluate_directional_transfer(
    engine: &ClassificationEngine,
    policy: &DirectionalPolicy,
    source_classification: &str,
    target_classification: &str,
    cdr_clean_or_sanitized: bool,
    dlp_blocked: bool,
) -> DirectionalEvalResult {
    let source_parsed = engine.parts(source_classification);
    let target_parsed = engine.parts(target_classification);

    let (source_parts, target_parts) = match (source_parsed, target_parsed) {
        (Ok(src), Ok(dst)) => (src, dst),
        (src_res, dst_res) => {
            let mut reasons = Vec::new();
            let source_level = match src_res {
                Ok(p) => p.level,
                Err(err) => {
                    reasons.push(format!(
                        "Unparseable source classification '{source_classification}': {err}"
                    ));
                    0
                }
            };
            let target_level = match dst_res {
                Ok(p) => p.level,
                Err(err) => {
                    reasons.push(format!(
                        "Unparseable target classification '{target_classification}': {err}"
                    ));
                    0
                }
            };
            return DirectionalEvalResult {
                allowed: false,
                requires_human_approval: false,
                direction: TransferDirection::Lateral,
                source_level,
                target_level,
                reasons,
            };
        }
    };

    let source_level = source_parts.level;
    let target_level = target_parts.level;

    // Council C1 & F-0dcac7538a: Decide direction by true document-to-document security-lattice
    // dominance (level + conjunctive required markings + disjunctive groups + disjunctive
    // subgroups), NOT user-clearance `is_accessible`. Expanding releasability (e.g.
    // SECRET//AUSTEO -> SECRET//REL TO AUSTEO, REL FVEY), dropping a required marking (e.g.
    // PROTECTED//CABINET -> PROTECTED), or switching incomparable caveats (e.g. SECRET//AUSTEO ->
    // SECRET//REL FVEY) is a downgrade / cross-caveat release and MUST be governed as HighToLow.
    let src_dominates_dst = engine
        .document_dominates(source_classification, target_classification)
        .unwrap_or(false);
    let dst_dominates_src = engine
        .document_dominates(target_classification, source_classification)
        .unwrap_or(false);

    let max_cls = policy.max_target_classification.trim();
    let has_max_ceiling = !max_cls.is_empty();
    let mut ceiling_reason: Option<String> = None;
    let target_within_ceiling = if has_max_ceiling {
        match engine.parts(max_cls) {
            Ok(max_parts) => {
                let within = engine
                    .document_dominates(max_cls, target_classification)
                    .unwrap_or(false);
                if !within {
                    ceiling_reason = Some(format!(
                        "Target classification '{target_classification}' (level {target_level}) exceeds policy maximum '{}' (level {})",
                        policy.max_target_classification, max_parts.level
                    ));
                }
                within
            }
            Err(err) => {
                ceiling_reason = Some(format!(
                    "Policy '{}' has unparseable max_target_classification '{}': {err}",
                    policy.name, policy.max_target_classification
                ));
                false
            }
        }
    } else {
        true
    };

    let gate = evaluate_directional_gate(
        src_dominates_dst,
        dst_dominates_src,
        policy.allow_high_to_low,
        policy.allow_low_to_high,
        policy.allow_lateral,
        has_max_ceiling,
        target_within_ceiling,
        policy.require_cdr_before_release,
        cdr_clean_or_sanitized,
        policy.require_dlp_clean,
        dlp_blocked,
        policy.require_human_approval_high_to_low,
        policy.require_human_approval_low_to_high,
    );

    let direction = match gate.direction {
        VerifiedTransferDirection::Lateral => TransferDirection::Lateral,
        VerifiedTransferDirection::LowToHigh => TransferDirection::LowToHigh,
        VerifiedTransferDirection::HighToLow => TransferDirection::HighToLow,
    };

    let mut reasons = Vec::new();
    if gate.incomparable_markings {
        reasons.push(format!(
            "Incomparable security markings ({source_classification} -> {target_classification}); governed as high-to-low release"
        ));
    }

    if gate.blocked_by_direction {
        match direction {
            TransferDirection::HighToLow => reasons.push(format!(
                "Policy '{}' blocks high-to-low release ({source_classification} -> {target_classification})",
                policy.name
            )),
            TransferDirection::LowToHigh => reasons.push(format!(
                "Policy '{}' blocks low-to-high transfer ({source_classification} -> {target_classification})",
                policy.name
            )),
            TransferDirection::Lateral => reasons.push(format!(
                "Policy '{}' blocks lateral transfer ({source_classification} -> {target_classification})",
                policy.name
            )),
            _ => {}
        }
    }

    if let Some(reason) = ceiling_reason {
        reasons.push(reason);
    }

    if gate.blocked_by_cdr {
        reasons.push(format!(
            "Policy '{}' requires CDR sanitization or clean verification before release",
            policy.name
        ));
    }

    if gate.blocked_by_dlp {
        reasons.push(format!(
            "Policy '{}' requires DLP-clean content before release",
            policy.name
        ));
    }

    if gate.requires_human_approval && direction == TransferDirection::HighToLow {
        reasons.push(format!(
            "Policy '{}' requires human approval with separation of duties before high-to-low release",
            policy.name
        ));
    }

    if gate.requires_human_approval && direction == TransferDirection::LowToHigh {
        reasons.push(format!(
            "Policy '{}' requires human approval before low-to-high transfer",
            policy.name
        ));
    }

    DirectionalEvalResult {
        allowed: gate.allowed,
        requires_human_approval: gate.requires_human_approval,
        direction,
        source_level,
        target_level,
        reasons,
    }
}

/// Compute a lowercase hex-encoded RFC 2104 HMAC-SHA256 digest over `message` using `secret`.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    gantry_models::transfer::hmac_sha256_hex(secret, message)
}

/// Returns `true` if `ip` is NOT a globally routable public unicast IP (blocks the full RFC 6890
/// non-global IPv4/IPv6 special-purpose ranges: loopback, private, link-local, cloud metadata,
/// CGNAT, ULA, IPv4-mapped/compatible/translated IPv6, NAT64, 6to4, Teredo, site-local, discard,
/// benchmarking, documentation, multicast, unspecified, broadcast, and reserved ranges).
pub fn is_forbidden_callback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            is_forbidden_ipv4_octets(a, b, c, d)
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
            is_forbidden_ipv6_segments(s0, s1, s2, s3, s4, s5, s6, s7)
        }
    }
}

fn redact_callback_url(parsed: &reqwest::Url) -> String {
    let mut clean = parsed.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    let had_query = clean.query().is_some();
    clean.set_query(None);
    clean.set_fragment(None);
    if had_query {
        format!("{clean}?<redacted>")
    } else {
        clean.to_string()
    }
}

/// Whether nothing is ever posted to `ip`: this machine, cloud metadata services, and addresses that
/// are no servers. Private addresses are fine, because an administrator has to list each host.
fn is_no_callback_address(ip: IpAddr) -> bool {
    let is_this_machine = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    is_this_machine || is_never_a_server(ip)
}

/// Validate a transfer callback URL against strict HTTPS-only, SSRF, trailing-dot rejection,
/// and mandatory `GANTRY_CALLBACK_ALLOWED_HOSTS` allowlist rules (Council C2 & F-0ae7ec4120).
pub fn validate_callback_url(callback_url: &str) -> Result<(reqwest::Url, String, u16)> {
    let trimmed = callback_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        bail!("invalid callback URL: must not be empty or contain control/whitespace characters");
    }
    validate_sink_url(trimmed)?;
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| anyhow!("invalid callback URL: {e}"))?;
    if parsed.scheme() != "https" {
        bail!("transfer callback URL must use https://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("transfer callback URL must not embed credentials");
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("transfer callback URL missing host"))?;
    // Reject trailing dots so reqwest's host lookup key always matches our DNS-pinned host.
    if raw_host.ends_with('.') {
        bail!("transfer callback host '{raw_host}' must not have a trailing dot");
    }
    let host = raw_host.to_ascii_lowercase();
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    let is_this_machine = bare_host == "localhost"
        || bare_host.ends_with(".localhost")
        || bare_host.parse().is_ok_and(is_no_callback_address);
    if host.is_empty() || is_this_machine || is_metadata_host(bare_host) {
        bail!("transfer callback host '{host}' is forbidden");
    }
    // Enforce admin-managed callback host allowlist (fail closed unless configured).
    let allowlist = std::env::var("GANTRY_CALLBACK_ALLOWED_HOSTS").unwrap_or_default();
    let allowed_hosts: Vec<String> = allowlist
        .split(',')
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed_hosts.is_empty() {
        bail!(
            "transfer callbacks require GANTRY_CALLBACK_ALLOWED_HOSTS to be configured by an administrator"
        );
    }
    if !allowed_hosts.iter().any(|allowed| allowed == &host) {
        bail!("transfer callback host '{host}' is not in GANTRY_CALLBACK_ALLOWED_HOSTS");
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    Ok((parsed, host, port))
}

/// The addresses of `host`, if all of them may get callbacks. The client then connects to these and
/// to no others, so that a changed name cannot lead elsewhere.
async fn callback_addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let lookup = tokio::net::lookup_host((host.trim_matches(['[', ']']), port));
    let found: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(5), lookup)
        .await
        .map_err(|_| anyhow!("DNS lookup timed out for callback host '{host}'"))?
        .with_context(|| format!("failed resolving callback host '{host}'"))?
        .collect();
    if found.is_empty() {
        bail!("callback host '{host}' resolved to no IP addresses");
    }
    if let Some(addr) = found.iter().find(|a| is_no_callback_address(a.ip())) {
        bail!(
            "callback host '{host}' leads to {}, which gets no callbacks",
            addr.ip()
        );
    }
    Ok(found)
}

/// Deliver a transfer status webhook callback with strict SSRF + DNS-pinning validation,
/// no redirects, timestamped RFC 2104 HMAC-SHA256 signing (`X-Gantry-Timestamp` +
/// `X-Gantry-Signature-256` over `{timestamp}.{body}`), non-2xx failure detection, and
/// bounded exponential-backoff retries (Council C2, M6, F-0ae7ec4120).
pub async fn deliver_status_callback(
    callback_url: &str,
    signing_secret: Option<&str>,
    payload: &serde_json::Value,
) -> Result<u16> {
    let (parsed, host, port) = validate_callback_url(callback_url)?;
    let safe_url = redact_callback_url(&parsed);

    let mut client = pinned_http_client()
        .timeout(Duration::from_secs(CALLBACK_TIMEOUT_SECS))
        .redirect(RedirectPolicy::none());
    if !leads_through_proxy(&host) {
        client = client.resolve_to_addrs(&host, &callback_addresses(&host, port).await?);
    }
    let client = client
        .build()
        .context("failed to construct callback HTTP client")?;

    let body =
        serde_json::to_vec(payload).context("failed to serialize status callback payload")?;

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=CALLBACK_MAX_ATTEMPTS {
        let timestamp = Utc::now().timestamp().to_string();
        let mut request = client
            .post(parsed.as_str())
            .header("Content-Type", "application/json")
            .header("X-Gantry-Event", "transfer.status")
            .header("X-Gantry-Timestamp", &timestamp);

        if let Some(secret) = signing_secret.map(str::trim).filter(|s| !s.is_empty()) {
            let mut signed_msg = Vec::with_capacity(timestamp.len() + 1 + body.len());
            signed_msg.extend_from_slice(timestamp.as_bytes());
            signed_msg.push(b'.');
            signed_msg.extend_from_slice(&body);
            let signature = hmac_sha256_hex(secret.as_bytes(), &signed_msg);
            request = request.header("X-Gantry-Signature-256", format!("sha256={signature}"));
        }

        match request.body(body.clone()).send().await {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    debug!(
                        callback_url = %safe_url,
                        status = status.as_u16(),
                        attempt,
                        "delivered transfer status callback"
                    );
                    return Ok(status.as_u16());
                }
                last_err = Some(anyhow!(
                    "callback endpoint '{safe_url}' returned non-2xx HTTP status {}",
                    status.as_u16()
                ));
            }
            Err(err) => {
                last_err = Some(anyhow!(
                    "failed to deliver transfer status callback to '{safe_url}': {}",
                    err.without_url()
                ));
            }
        }

        if attempt < CALLBACK_MAX_ATTEMPTS {
            let backoff_ms = 250u64 * (1u64 << (attempt - 1));
            warn!(
                callback_url = %safe_url,
                attempt,
                backoff_ms,
                "retrying transfer status callback delivery"
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("transfer status callback delivery failed")))
}

/// Resolve a connector transfer subdirectory strictly confined within `{data_dir}/transfers/{subdir}`.
///
/// Rejects empty paths, null bytes, leading slashes or backslashes, parent-directory traversal (`..`),
/// current-directory segments (`.`), and any existing symlink component along `{data_dir}/transfers`
/// or the resolved subdirectory.
pub fn resolve_confined_transfer_dir(data_dir: &Path, subdir: &str) -> Result<PathBuf> {
    let trimmed = subdir.trim();
    if trimmed.is_empty() {
        bail!("transfer subdirectory must not be empty");
    }
    if trimmed.contains('\0') {
        bail!("transfer subdirectory must not contain null bytes");
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains('\\') {
        bail!("transfer subdirectory '{trimmed}' must be a relative POSIX path");
    }

    let mut segments = Vec::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("transfer subdirectory contains non-UTF-8 component"))?;
                if s.is_empty() || s == "." || s == ".." {
                    bail!("transfer subdirectory '{trimmed}' contains invalid path component");
                }
                segments.push(seg.to_os_string());
            }
            Component::ParentDir => {
                bail!("transfer subdirectory '{trimmed}' must not contain '..' traversal");
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("transfer subdirectory '{trimmed}' must be relative");
            }
            Component::CurDir => {
                bail!("transfer subdirectory '{trimmed}' must not contain '.' segments");
            }
        }
    }

    if segments.is_empty() {
        bail!("transfer subdirectory '{trimmed}' resolved to no path components");
    }

    let transfers_root = data_dir.join("transfers");
    if std::fs::symlink_metadata(&transfers_root).is_ok_and(|meta| meta.file_type().is_symlink()) {
        bail!(
            "transfers root '{}' must not be a symlink",
            transfers_root.display()
        );
    }

    let mut resolved = transfers_root.clone();
    for seg in &segments {
        resolved.push(seg);
        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "transfer path '{}' must not traverse a symlink",
                        resolved.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(anyhow!(
                    "failed to inspect transfer path '{}': {err}",
                    resolved.display()
                ));
            }
        }
    }

    if let (Ok(root_canon), Ok(target_canon)) = (
        std::fs::canonicalize(&transfers_root),
        std::fs::canonicalize(&resolved),
    ) {
        anyhow::ensure!(
            target_canon.starts_with(&root_canon),
            "transfer path '{}' escapes confined transfers root '{}'",
            resolved.display(),
            transfers_root.display()
        );
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_cannot_change_its_direction_by_what_it_says() {
        let engine = ClassificationEngine::default();
        let evaluate = |policy: &DirectionalPolicy, stated, found, target| {
            evaluate_stated_and_found(&engine, policy, (stated, found), target, true, false)
        };
        let mut policy = DirectionalPolicy::preset_one_way_low_to_high();
        policy.require_human_approval_low_to_high = true;
        // It says that it is as high as where it goes.
        let up = evaluate(&policy, "TLP:CLEAR", "TLP:AMBER", "TLP:AMBER");
        assert!(up.allowed && up.requires_human_approval);
        assert_eq!(up.direction, TransferDirection::LowToHigh);
        assert_eq!(up.reasons.len(), 1, "{:?}", up.reasons);
        // It says that it is higher.
        let down = evaluate(&policy, "TLP:CLEAR", "TLP:RED", "TLP:AMBER");
        assert!(!down.allowed && down.requires_human_approval);
        assert_eq!(down.direction, TransferDirection::HighToLow);

        policy.allow_low_to_high = false;
        assert!(!evaluate(&policy, "TLP:CLEAR", "TLP:AMBER", "TLP:AMBER").allowed);
        let level = evaluate(&policy, "TLP:AMBER", "TLP:AMBER", "TLP:AMBER");
        assert!(level.allowed && !level.requires_human_approval);
        assert_eq!(level.direction, TransferDirection::Lateral);
    }

    #[test]
    fn one_way_low_to_high_allows_ingress_and_blocks_high_to_low_return() {
        let engine = ClassificationEngine::default();
        let policy = DirectionalPolicy::preset_one_way_low_to_high();

        // Low -> High with clean CDR and clean DLP is allowed automatically
        let low_to_high =
            evaluate_directional_transfer(&engine, &policy, "TLP:CLEAR", "TLP:AMBER", true, false);
        assert!(low_to_high.allowed);
        assert!(!low_to_high.requires_human_approval);
        assert_eq!(low_to_high.direction, TransferDirection::LowToHigh);
        assert!(low_to_high.source_level < low_to_high.target_level);
        assert!(low_to_high.reasons.is_empty());

        // High -> Low return flow is strictly blocked by one-way policy
        let high_to_low =
            evaluate_directional_transfer(&engine, &policy, "TLP:RED", "TLP:CLEAR", true, false);
        assert!(!high_to_low.allowed);
        assert_eq!(high_to_low.direction, TransferDirection::HighToLow);
        assert!(high_to_low.source_level > high_to_low.target_level);
        assert!(high_to_low
            .reasons
            .iter()
            .any(|r| r.contains("blocks high-to-low")));
    }

    #[test]
    fn bidirectional_requires_human_approval_on_high_to_low_and_enforces_cdr_dlp() {
        let engine = ClassificationEngine::default();
        let policy = DirectionalPolicy::preset_bidirectional_controlled();

        // High -> Low permitted by policy, but MUST require human approval
        let release =
            evaluate_directional_transfer(&engine, &policy, "TLP:RED", "TLP:GREEN", true, false);
        assert!(release.allowed);
        assert!(release.requires_human_approval);
        assert_eq!(release.direction, TransferDirection::HighToLow);

        // Missing CDR verification fails closed
        let no_cdr =
            evaluate_directional_transfer(&engine, &policy, "TLP:CLEAR", "TLP:GREEN", false, false);
        assert!(!no_cdr.allowed);
        assert!(no_cdr.reasons.iter().any(|r| r.contains("CDR")));

        // DLP violation fails closed
        let dlp_hit =
            evaluate_directional_transfer(&engine, &policy, "TLP:CLEAR", "TLP:GREEN", true, true);
        assert!(!dlp_hit.allowed);
        assert!(dlp_hit.reasons.iter().any(|r| r.contains("DLP")));

        // Unparseable classification fails closed
        let invalid = evaluate_directional_transfer(
            &engine,
            &policy,
            "UNKNOWN:LEVEL",
            "TLP:GREEN",
            true,
            false,
        );
        assert!(!invalid.allowed);
        assert!(invalid.reasons.iter().any(|r| r.contains("Unparseable")));
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[tokio::test]
    async fn deliver_status_callback_blocks_ssrf_and_invalid_schemes() {
        let payload = serde_json::json!({"transfer_id": "tx-1", "status": "approved_released"});

        let imds = deliver_status_callback(
            "http://169.254.169.254/latest/meta-data/",
            Some("secret"),
            &payload,
        )
        .await;
        assert!(imds.is_err());

        let gcp_meta = deliver_status_callback(
            "http://metadata.google.internal/computeMetadata/v1/",
            None,
            &payload,
        )
        .await;
        assert!(gcp_meta.is_err());

        let file_scheme =
            deliver_status_callback("file:///etc/passwd", Some("secret"), &payload).await;
        assert!(file_scheme.is_err());

        // Council C2: Loopback, private RFC1918, IPv4-mapped IPv6, and plaintext http:// blocked
        for bad in [
            "https://127.0.0.1/hook",
            "https://localhost/hook",
            "https://[::1]/hook",
            "https://10.0.0.5/hook",
            "https://192.168.1.10/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "http://example.com/hook",
        ] {
            assert!(
                deliver_status_callback(bad, Some("secret"), &payload)
                    .await
                    .is_err(),
                "expected callback URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn pspf_caveat_dropping_and_incomparable_groups_governed_as_high_to_low() {
        let pspf = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
        let mut one_way = DirectionalPolicy::preset_one_way_low_to_high();
        one_way.max_target_classification = "TOP SECRET".to_string();
        let mut bidir = DirectionalPolicy::preset_bidirectional_controlled();
        bidir.max_target_classification = "TOP SECRET".to_string();

        // Council C1: Dropping CABINET at the same level (PROTECTED//CABINET -> PROTECTED)
        // MUST be HighToLow (blocked by one-way, requires human approval under bidirectional)
        let cab_strip_ow = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "PROTECTED//CABINET",
            "PROTECTED",
            true,
            false,
        );
        assert_eq!(cab_strip_ow.direction, TransferDirection::HighToLow);
        assert!(!cab_strip_ow.allowed);

        let cab_strip_bi = evaluate_directional_transfer(
            &pspf,
            &bidir,
            "PROTECTED//CABINET",
            "PROTECTED",
            true,
            false,
        );
        assert_eq!(cab_strip_bi.direction, TransferDirection::HighToLow);
        assert!(cab_strip_bi.requires_human_approval);

        // Council C1: Incomparable groups (SECRET//AUSTEO -> SECRET//REL FVEY) MUST be HighToLow
        let austeo_to_fvey = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "SECRET//AUSTEO",
            "SECRET//REL FVEY",
            true,
            false,
        );
        assert_eq!(austeo_to_fvey.direction, TransferDirection::HighToLow);
        assert!(!austeo_to_fvey.allowed);

        // Adding CABINET (PROTECTED -> PROTECTED//CABINET) is strictly LowToHigh,
        // and MUST be blocked if max_target_classification does not permit CABINET.
        let cab_add_capped = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "PROTECTED",
            "PROTECTED//CABINET",
            true,
            false,
        );
        assert_eq!(cab_add_capped.direction, TransferDirection::LowToHigh);
        assert!(
            !cab_add_capped.allowed,
            "PROTECTED//CABINET must be rejected when max_target_classification='TOP SECRET' lacks CABINET"
        );

        let mut one_way_cab = one_way.clone();
        one_way_cab.max_target_classification = "TOP SECRET//CABINET".to_string();
        let cab_add = evaluate_directional_transfer(
            &pspf,
            &one_way_cab,
            "PROTECTED",
            "PROTECTED//CABINET",
            true,
            false,
        );
        assert_eq!(cab_add.direction, TransferDirection::LowToHigh);
        assert!(cab_add.allowed);

        // F-0dcac7538a: Expanding disjunctive releasability (SECRET//AUSTEO -> SECRET//REL TO AUSTEO, REL FVEY)
        // is a declassification (HighToLow), NOT Lateral!
        let expand_ow = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "SECRET//AUSTEO",
            "SECRET//REL TO AUSTEO, REL FVEY",
            true,
            false,
        );
        assert_eq!(expand_ow.direction, TransferDirection::HighToLow);
        assert!(!expand_ow.allowed);

        let mut bidir_fvey = bidir.clone();
        bidir_fvey.max_target_classification = "TOP SECRET//AUSTEO".to_string();
        let expand_bi = evaluate_directional_transfer(
            &pspf,
            &bidir_fvey,
            "SECRET//AUSTEO",
            "SECRET//REL TO AUSTEO, REL FVEY",
            true,
            false,
        );
        assert_eq!(expand_bi.direction, TransferDirection::HighToLow);
        assert!(expand_bi.requires_human_approval);

        // F-730e550347 & X-f78980594d: max_target_classification ceiling enforces required caveats
        // and strictly narrower disjunctive groups via document_dominates.
        let mut cap_prot = bidir.clone();
        cap_prot.max_target_classification = "PROTECTED".to_string();
        let over_req = evaluate_directional_transfer(
            &pspf,
            &cap_prot,
            "PROTECTED//CABINET",
            "PROTECTED//CABINET",
            true,
            false,
        );
        assert!(!over_req.allowed);
        let over_grp = evaluate_directional_transfer(
            &pspf,
            &cap_prot,
            "PROTECTED//AUSTEO",
            "PROTECTED//AUSTEO",
            true,
            false,
        );
        assert!(!over_grp.allowed);

        let mut cap_multi_grp = bidir.clone();
        cap_multi_grp.max_target_classification = "SECRET//REL TO AUSTEO, REL FVEY".to_string();
        let narrower_grp = evaluate_directional_transfer(
            &pspf,
            &cap_multi_grp,
            "SECRET//AUSTEO",
            "SECRET//AUSTEO",
            true,
            false,
        );
        assert!(!narrower_grp.allowed);

        // F-aa1608eed3: Expanded RFC 6890 non-global IP blocklist
        for forbidden_ip in [
            "0.0.0.1",
            "100.100.100.200",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2001::1",
            "2001:db8::1",
            "fec0::1",
            "100::1",
        ] {
            let ip: IpAddr = forbidden_ip.parse().unwrap();
            assert!(
                is_forbidden_callback_ip(ip),
                "expected IP {forbidden_ip} to be forbidden"
            );
        }
        assert!(!is_forbidden_callback_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_callback_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));

        // F-0ae7ec4120: Trailing dot host rejected
        assert!(validate_callback_url("https://allowed.example./hook").is_err());

        // Council M4: Unparseable max_target_classification fails closed
        let mut bad_max = bidir.clone();
        bad_max.max_target_classification = "NOT_A_REAL_LEVEL".to_string();
        let res =
            evaluate_directional_transfer(&pspf, &bad_max, "OFFICIAL", "OFFICIAL", true, false);
        assert!(!res.allowed);
        assert!(res
            .reasons
            .iter()
            .any(|r| r.contains("max_target_classification")));
    }

    #[test]
    fn resolve_confined_transfer_dir_allows_valid_and_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();

        let ok = resolve_confined_transfer_dir(data_dir, "partner-a/inbox").unwrap();
        assert_eq!(
            ok,
            data_dir.join("transfers").join("partner-a").join("inbox")
        );

        assert!(resolve_confined_transfer_dir(data_dir, "../escape").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "inbox/../../escape").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "/etc/passwd").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "inbox\0evil").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "   ").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "./inbox").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, r"inbox\sub").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_confined_transfer_dir_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let transfers_root = tmp.path().join("transfers");
        std::fs::create_dir_all(&transfers_root).unwrap();

        let link_path = transfers_root.join("linked");
        symlink(outside.path(), &link_path).unwrap();

        assert!(resolve_confined_transfer_dir(tmp.path(), "linked").is_err());
        assert!(resolve_confined_transfer_dir(tmp.path(), "linked/nested").is_err());
    }
}

#[cfg(test)]
mod spots {
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// pdd_spot: incomparable security markings classify as HighToLow and require human approval.
    #[test]
    #[allow(clippy::match_like_matches_macro)]
    fn spot_incomparable_markings_high_to_low() {
        let d = evaluate_directional_gate(
            false, false, true, true, true, false, true, true, true, true, false, true, false,
        );
        let is_h2l = match d.direction {
            VerifiedTransferDirection::HighToLow => true,
            _ => false,
        };
        runtime_assert(is_h2l && d.incomparable_markings && d.allowed && d.requires_human_approval);
    }

    /// pdd_refute: incomparable markings blocked by one-way policy must never be allowed.
    #[cfg(pdd_refute = "incomparable_allowed_when_h2l_blocked")]
    #[test]
    fn refute_incomparable_allowed_when_h2l_blocked() {
        let d = evaluate_directional_gate(
            false, false, false, true, true, false, true, true, true, true, false, true, false,
        );
        runtime_assert(d.allowed);
    }

    /// pdd_refute: uncleaned CDR content must never be allowed when CDR is required.
    #[cfg(pdd_refute = "cdr_bypass_allowed")]
    #[test]
    fn refute_cdr_bypass_allowed() {
        let d = evaluate_directional_gate(
            false, true, true, true, true, false, true, true, false, true, false, false, false,
        );
        runtime_assert(d.allowed);
    }

    /// pdd_spot: cloud metadata IPs are blocked while public unicast 1.1.1.1 is permitted.
    #[test]
    fn spot_ssrf_ipv4_metadata_and_public() {
        let imds = is_forbidden_ipv4_octets(169, 254, 169, 254);
        let alibaba = is_forbidden_ipv4_octets(100, 100, 100, 200);
        let public = is_forbidden_ipv4_octets(1, 1, 1, 1);
        runtime_assert(imds && alibaba && !public);
    }

    /// pdd_refute: AWS/GCP/Azure IMDS 169.254.169.254 must never be permitted.
    #[cfg(pdd_refute = "imds_ipv4_permitted")]
    #[test]
    fn refute_imds_ipv4_permitted() {
        let blocked = is_forbidden_ipv4_octets(169, 254, 169, 254);
        runtime_assert(!blocked);
    }

    /// pdd_spot: IPv6 loopback and AWS IPv6 IMDS are blocked while public 2606:4700:4700::1111 is permitted.
    #[test]
    fn spot_ssrf_ipv6_imds_and_public() {
        let loopback = is_forbidden_ipv6_segments(0, 0, 0, 0, 0, 0, 0, 1);
        let aws_imds = is_forbidden_ipv6_segments(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
        let public = is_forbidden_ipv6_segments(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        runtime_assert(loopback && aws_imds && !public);
    }

    /// pdd_refute: IPv4-mapped loopback ::ffff:127.0.0.1 must never be permitted.
    #[cfg(pdd_refute = "ipv4_mapped_loopback_permitted")]
    #[test]
    fn refute_ipv4_mapped_loopback_permitted() {
        let blocked = is_forbidden_ipv6_segments(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
        runtime_assert(!blocked);
    }

    /// pdd_spot: valid GNTF DATA and PARITY diode frames are accepted while truncated/OOB frames fail.
    #[test]
    fn spot_diode_fec_frame_bounds() {
        let ok_data = validate_diode_fec_frame_header(1232, 4800, 4, 4, 3, 0, 1200);
        let ok_parity = validate_diode_fec_frame_header(1232, 4800, 4, 4, 0, 1, 1200);
        let bad_trunc = validate_diode_fec_frame_header(100, 4800, 4, 4, 0, 0, 1200);
        let bad_idx = validate_diode_fec_frame_header(1232, 4800, 4, 4, 4, 0, 1200);
        runtime_assert(ok_data && ok_parity && !bad_trunc && !bad_idx);
    }

    /// pdd_refute: truncated UDP datagram whose payload_len exceeds packet_len must never verify.
    #[cfg(pdd_refute = "diode_truncated_frame_accepted")]
    #[test]
    fn refute_diode_truncated_frame_accepted() {
        let ok = validate_diode_fec_frame_header(40, 4800, 4, 4, 0, 0, 1200);
        runtime_assert(ok);
    }

    /// pdd_refute: out-of-range parity group index must never verify.
    #[cfg(pdd_refute = "diode_oob_parity_idx_accepted")]
    #[test]
    fn refute_diode_oob_parity_idx_accepted() {
        let ok = validate_diode_fec_frame_header(1232, 4800, 4, 4, 1, 1, 1200);
        runtime_assert(ok);
    }

    } // verus!
}
