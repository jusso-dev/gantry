use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use flate2::read::MultiGzDecoder;
use flate2::{Compression, GzBuilder};
use gantry_identify::{identify_bytes_with_name, open_zip_validated};
use gantry_models::{
    ArchiveManifest, ArchiveManifestEntry, ArchiveMemberReport, CdrAnalysisReport, CdrOutcome,
    CdrPolicy, PolicyAction, ProcessingResultCode,
};
use tar::{
    Archive as TarArchive, Builder as TarBuilder, EntryType as TarEntryType, Header as TarHeader,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::{
    is_timed_out, is_zip_slip_path, make_item, protect_bytes_with_budget, sha256_hex,
    zip_has_trailing_after_eocd, ReportCollector, MIN_EXPANSION_FLOOR_BYTES,
};

fn has_executable_magic(bytes: &[u8]) -> bool {
    if bytes.len() >= 2
        && &bytes[..2] == b"MZ"
        && bytes
            .iter()
            .take(64)
            .any(|&b| b == 0 || !(0x09..0x80).contains(&b))
    {
        return true;
    }
    if bytes.len() >= 4 && &bytes[..4] == b"\x7FELF" {
        return true;
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0x00, b'a', b's', b'm']
        )
    {
        return true;
    }
    if bytes.len() >= 20
        && bytes[..4] == [0x4C, 0x00, 0x00, 0x00]
        && bytes[4..20]
            == [
                0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x46,
            ]
    {
        return true;
    }
    if bytes.starts_with(b"#!") {
        return true;
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed_start = slice
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &slice[i..])
        .unwrap_or(&[]);
    trimmed_start.len() >= 18 && trimmed_start[..18].eq_ignore_ascii_case(b"[internetshortcut]")
}

fn is_executable_member(file_type: &str, member_path: &str, member_bytes: &[u8]) -> bool {
    if file_type.starts_with("executable/")
        || matches!(
            file_type,
            "shortcut/windows"
                | "java/class"
                | "android/dex"
                | "code/powershell"
                | "code/batch"
                | "code/vbs"
                | "code/shell"
                | "code/javascript"
        )
    {
        return true;
    }
    if has_executable_magic(member_bytes) {
        return true;
    }
    // Trim trailing dots, spaces, and control characters that Windows silently discards on extraction
    let trimmed = member_path
        .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace() || c.is_control())
        .to_ascii_lowercase();
    const EXEC_EXTS: &[&str] = &[
        ".exe",
        ".dll",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".hta",
        ".msi",
        ".pif",
        ".lnk",
        ".url",
        ".website",
        ".scf",
        ".library-ms",
        ".search-ms",
        ".searchconnector-ms",
        ".settingcontent-ms",
        ".appref-ms",
        ".chm",
        ".iqy",
        ".slk",
        ".elf",
        ".so",
        ".dylib",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".cpl",
        ".jar",
        ".apk",
        ".sh",
        ".chm",
        ".iso",
        ".img",
        ".vhd",
        ".reg",
        ".url",
        ".scf",
        ".xll",
        ".wll",
        ".msc",
        ".msp",
        ".mst",
        ".app",
        ".command",
        ".dmg",
        ".pkg",
    ];
    EXEC_EXTS.iter().any(|ext| trimmed.ends_with(ext))
}

fn has_unsafe_trailing_chars(raw: &str) -> bool {
    let check_path = raw.strip_suffix('/').unwrap_or(raw);
    check_path
        .split(['/', '\\'])
        .any(|seg| !seg.is_empty() && seg.ends_with(|c: char| c == '.' || c.is_ascii_whitespace()))
}

/// Strictly plain UTF-8 `.txt` files (including Gantry CDR `.txt` placeholders) with no NUL
/// or binary control bytes are safe plain-text members; all other `CdrOutcome::Unsupported`
/// members (compressed archives `.gz`/`.7z`/`.rar`/`.tar`, OLE2 `.doc`/`.xls`, scripts,
/// opaque binaries, etc.) are never laundered into `Clean`.
fn is_safe_plain_text_member(file_type: &str, member_path: &str, bytes: &[u8]) -> bool {
    if file_type != "text/plain" {
        return false;
    }
    let trimmed = member_path
        .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace() || c.is_control())
        .to_ascii_lowercase();
    if !trimmed.ends_with(".txt") {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
    {
        return false;
    }
    std::str::from_utf8(bytes).is_ok()
}

/// Strictly parse `manifest.json`, rejecting unknown JSON keys and non-canonical formatting
/// so an attacker cannot smuggle arbitrary data or spoof metadata fields.
fn parse_strict_archive_manifest(raw: &[u8]) -> Option<ArchiveManifest> {
    let val: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let obj = val.as_object()?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "rebuilt" | "failed") {
            return None;
        }
    }
    for arr_key in ["rebuilt", "failed"] {
        if let Some(arr_val) = obj.get(arr_key) {
            let arr = arr_val.as_array()?;
            for item in arr {
                let item_obj = item.as_object()?;
                for k in item_obj.keys() {
                    if !matches!(
                        k.as_str(),
                        "filename" | "original_filename" | "outcome" | "reason"
                    ) {
                        return None;
                    }
                }
            }
        }
    }
    let parsed: ArchiveManifest = serde_json::from_value(val).ok()?;
    let canonical = serde_json::to_vec_pretty(&parsed).ok()?;
    if canonical != raw {
        return None;
    }
    Some(parsed)
}

fn manifest_matches_archive(
    existing: &ArchiveManifest,
    computed: &ArchiveManifest,
    rebuilt_entries: &[(String, Vec<u8>)],
    write_placeholders: bool,
) -> bool {
    let actual_map: BTreeMap<String, &[u8]> = rebuilt_entries
        .iter()
        .map(|(p, b)| (p.to_ascii_lowercase(), b.as_slice()))
        .collect();
    let computed_rebuilt_set: BTreeSet<String> = computed
        .rebuilt
        .iter()
        .map(|e| e.filename.to_ascii_lowercase())
        .collect();

    let mut seen_manifest_files: BTreeSet<String> = BTreeSet::new();
    for entry in &existing.rebuilt {
        let lower = entry.filename.to_ascii_lowercase();
        if !seen_manifest_files.insert(lower.clone()) {
            return false;
        }
        if !computed_rebuilt_set.contains(&lower) {
            return false;
        }
        // Reject forged Disallowed/Unsupported outcomes or fabricated reasons on clean members
        if !matches!(entry.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised)
            || entry.reason.is_some()
        {
            return false;
        }
    }

    if write_placeholders {
        for entry in &existing.failed {
            let lower = entry.filename.to_ascii_lowercase();
            if !seen_manifest_files.insert(lower.clone()) {
                return false;
            }
            let Some(&actual_bytes) = actual_map.get(&lower) else {
                return false;
            };
            let Some(ref reason) = entry.reason else {
                return false;
            };
            let expected_ph =
                make_placeholder_content(&entry.original_filename, entry.outcome, reason);
            if actual_bytes != expected_ph.as_slice() {
                return false;
            }
        }
        let actual_keys: BTreeSet<String> = actual_map.keys().cloned().collect();
        seen_manifest_files == actual_keys
    } else {
        if existing.failed != computed.failed {
            return false;
        }
        let actual_keys: BTreeSet<String> = actual_map.keys().cloned().collect();
        seen_manifest_files == actual_keys
    }
}

fn replace_member_basename(member_path: &str, new_basename: &str) -> String {
    if let Some((dir, _)) = member_path.rsplit_once('/') {
        format!("{dir}/{new_basename}")
    } else {
        new_basename.to_string()
    }
}

/// Normalise an unsafe archive entry path (Zip Slip / Windows drive prefix / trailing dots/spaces)
/// into a guaranteed-safe relative path, deterministically deduplicating collisions.
fn normalise_unsafe_path(raw: &str, seen_lower: &BTreeSet<String>) -> String {
    let cleaned_slashes: String = raw
        .chars()
        .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7F)
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();

    let mut segments: Vec<String> = Vec::new();
    for raw_seg in cleaned_slashes.split('/') {
        let mut s = raw_seg;
        // Repeatedly strip Windows drive prefixes (e.g. "C:", "C:foo") from EVERY segment
        while s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
            s = &s[2..];
        }
        // Strip any remaining ':' characters and trim Windows-ignored trailing dots/spaces
        let cleaned = s.replace(':', "");
        let trimmed = cleaned.trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace());
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            continue;
        }
        segments.push(trimmed.to_string());
    }

    let base = if segments.is_empty() {
        "unnamed".to_string()
    } else {
        let joined = segments.join("/");
        if is_zip_slip_path(&joined) || has_unsafe_trailing_chars(&joined) {
            "unnamed".to_string()
        } else {
            joined
        }
    };

    dedup_archive_path(&base, seen_lower)
}

/// Output path for a sanitised member. Keep the archive's own (already safe) name unless sanitising
/// really changed it, for example to a new extension.
pub(super) fn output_member_path(
    member_path: &str,
    sanitized_filename: &str,
    taken_lower: &BTreeSet<String>,
) -> String {
    let base = member_path.rsplit('/').next().unwrap_or(member_path);
    let candidate = if sanitized_filename.is_empty()
        || sanitized_filename == super::sanitize_filename_component(base)
    {
        member_path.to_string()
    } else {
        replace_member_basename(member_path, sanitized_filename)
    };
    dedup_archive_path(&candidate, taken_lower)
}

pub(super) fn dedup_archive_path(candidate: &str, seen_lower: &BTreeSet<String>) -> String {
    if !seen_lower.contains(&candidate.to_ascii_lowercase()) {
        return candidate.to_string();
    }
    let (dir_prefix, file_name) = match candidate.rsplit_once('/') {
        Some((d, f)) => (format!("{d}/"), f),
        None => (String::new(), candidate),
    };
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (file_name, String::new()),
    };
    for idx in 1..=10_000usize {
        let trial = format!("{dir_prefix}{stem} ({idx}){ext}");
        if !seen_lower.contains(&trial.to_ascii_lowercase()) {
            return trial;
        }
    }
    format!("{dir_prefix}{stem} (dup){ext}")
}

fn make_placeholder_content(original_path: &str, outcome: CdrOutcome, reason: &str) -> Vec<u8> {
    format!(
        "Gantry CDR Placeholder\nOriginal file: {original_path}\nOutcome: {}\nReason: {reason}\n",
        outcome.as_str()
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_archive(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    if !policy.archive.recursive_cdr {
        let mut collector = ReportCollector::new();
        collector.apply(
            PolicyAction::Allow,
            5005,
            "ARCH-DISABLED",
            "archive.recursive_cdr",
            safe_name,
            "Recursive archive CDR disabled by policy; archive passed through unmodified",
            "low",
        );
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/zip".to_string(),
                bytes.len(),
                bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            Some(bytes.to_vec()),
        );
    }

    if depth >= policy.archive.max_depth {
        let mut collector = ReportCollector::new();
        collector.record_issue(
            5005,
            "ARCH-MAXDEPTH",
            "archive.max_depth",
            safe_name,
            format!(
                "Nested archive exceeded maximum recursion depth ({depth} >= {})",
                policy.archive.max_depth
            ),
            "medium",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/zip".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    if depth > 0 {
        *nested_archives = nested_archives.saturating_add(1);
        if *nested_archives > policy.archive.max_nested_archives {
            let mut collector = ReportCollector::new();
            collector.record_issue(
                5005,
                "ARCH-LIMIT",
                "archive.max_nested_archives",
                safe_name,
                format!(
                    "Exceeded maximum nested archive count ({} > {})",
                    *nested_archives, policy.archive.max_nested_archives
                ),
                "high",
                ProcessingResultCode::ExceededArchiveFileNumber,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    "application/zip".to_string(),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    }

    let mut archive = match open_zip_validated(bytes) {
        Ok(a) => a,
        Err(reason) => {
            let mut collector = ReportCollector::new();
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                format!("Unable to parse or validate ZIP archive for recursive CDR: {reason}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    "application/zip".to_string(),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    let max_entries = policy
        .archive
        .max_files
        .saturating_mul(4)
        .saturating_add(256)
        .max(policy.archive.max_files.saturating_add(1))
        .min(policy.sys.max_object_count);
    if archive.len() > max_entries {
        let mut collector = ReportCollector::new();
        collector.object_count = archive.len();
        collector.record_issue(
            5005,
            "ARCH-MAXFILES",
            "archive.max_files",
            safe_name,
            format!(
                "Archive entry count ({}) exceeds safety limit ({max_entries})",
                archive.len()
            ),
            "high",
            ProcessingResultCode::ExceededArchiveFileNumber,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/zip".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    let mut collector = ReportCollector::new();
    collector.object_count = archive.len().max(1);
    if !bytes.starts_with(b"PK\x03\x04") {
        collector.record_remedy(
            5001,
            "ARCH-POLYGLOT",
            "archive.structure",
            safe_name,
            "Stripped leading polyglot/SFX stub before ZIP archive",
            "high",
        );
    }
    if !archive.comment().is_empty() || zip_has_trailing_after_eocd(bytes) {
        collector.record_remedy(
            5001,
            "ARCH-POLYGLOT",
            "archive.structure",
            safe_name,
            "Stripped ZIP archive comment or trailing polyglot bytes from archive",
            "high",
        );
    }
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_output_lower: BTreeSet<String> = BTreeSet::new();
    let mut rebuilt_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mut manifest = ArchiveManifest::default();
    let mut existing_manifest_entry: Option<(ArchiveManifest, Vec<u8>)> = None;
    let mut total_this_archive: u64 = 0;
    let mut total_rebuilt_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut has_retained_disallowed = false;
    let mut has_retained_unsupported = false;

    let max_stream_bytes = policy.sys.max_stream_bytes;
    let max_total_bytes = policy.archive.max_uncompressed_bytes;
    let max_ratio = policy.sys.max_expansion_ratio;

    for i in 0..archive.len() {
        if collector.disallowed {
            break;
        }
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("Archive CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }

        // Inspect raw ZIP header metadata FIRST without decompressing
        let (orig_name, is_dir, encrypted, unix_mode, declared_size, compressed_size) = {
            match archive.by_index_raw(i) {
                Ok(raw) => match raw.name() {
                    Ok(n) => (
                        n.into_owned(),
                        raw.is_dir(),
                        raw.encrypted(),
                        raw.unix_mode(),
                        raw.size(),
                        raw.compressed_size(),
                    ),
                    Err(err) => {
                        collector.record_issue(
                            5005,
                            "ARCH-CORRUPT",
                            "archive.structure",
                            safe_name,
                            format!("Corrupt ZIP entry filename at index {i}: {err}"),
                            "high",
                            ProcessingResultCode::Rejected,
                        );
                        break;
                    }
                },
                Err(err) => {
                    collector.record_issue(
                        5005,
                        "ARCH-CORRUPT",
                        "archive.structure",
                        safe_name,
                        format!("Corrupt ZIP entry header at index {i}: {err}"),
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                }
            }
        };

        if encrypted && policy.decryption_passwords.is_empty() {
            collector.record_issue(
                5005,
                "ARCH-ENCRYPTED",
                "archive.structure",
                &orig_name,
                format!("Encrypted archive entry '{orig_name}' blocked"),
                "high",
                ProcessingResultCode::EncryptedArchive,
            );
            break;
        }

        // Reject / strip Unix symlink entries (S_IFLNK = 0o120000)
        if (unix_mode.unwrap_or(0) & 0o170000) == 0o120000 {
            match policy.archive.unsafe_entry_paths {
                PolicyAction::Sanitise => {
                    collector.record_remedy(
                        5001,
                        "ARCH-SYMLINK",
                        "archive.unsafe_entry_paths",
                        &orig_name,
                        format!("Stripped Unix symlink entry '{orig_name}' from archive"),
                        "high",
                    );
                    continue;
                }
                PolicyAction::Disallow => {
                    collector.record_issue(
                        5002,
                        "ARCH-SYMLINK",
                        "archive.unsafe_entry_paths",
                        &orig_name,
                        format!("Disallowed Unix symlink entry '{orig_name}'"),
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    break;
                }
                PolicyAction::Allow => {
                    collector.apply(
                        PolicyAction::Allow,
                        5001,
                        "ARCH-SYMLINK",
                        "archive.unsafe_entry_paths",
                        &orig_name,
                        format!("Skipped Unix symlink entry '{orig_name}' (allowed by policy)"),
                        "high",
                    );
                    continue;
                }
            }
        }

        // Evaluate Zip Slip / unsafe entry paths BEFORE skipping directory entries
        let path_is_unsafe = is_zip_slip_path(&orig_name) || has_unsafe_trailing_chars(&orig_name);
        if is_dir {
            if path_is_unsafe {
                match policy.archive.unsafe_entry_paths {
                    PolicyAction::Sanitise => {
                        collector.record_remedy(
                            5001,
                            "ARCH-ZIPSLIP-NORM",
                            "archive.unsafe_entry_paths",
                            &orig_name,
                            format!("Stripped unsafe directory entry '{orig_name}' from archive"),
                            "high",
                        );
                    }
                    PolicyAction::Disallow => {
                        collector.record_issue(
                            5002,
                            "ARCH-ZIPSLIP-DENY",
                            "archive.unsafe_entry_paths",
                            &orig_name,
                            format!("Disallowed unsafe archive directory entry '{orig_name}'"),
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        break;
                    }
                    PolicyAction::Allow => {
                        collector.apply(
                            PolicyAction::Allow,
                            5001,
                            "ARCH-ZIPSLIP-NORM",
                            "archive.unsafe_entry_paths",
                            &orig_name,
                            format!("Skipped unsafe directory entry '{orig_name}' per policy"),
                            "high",
                        );
                    }
                }
            }
            continue;
        }

        // Handle Zip Slip / unsafe entry path per `policy.archive.unsafe_entry_paths`
        let effective_name = if path_is_unsafe {
            match policy.archive.unsafe_entry_paths {
                PolicyAction::Sanitise => {
                    let norm = normalise_unsafe_path(&orig_name, &seen_output_lower);
                    collector.record_remedy(
                        5001,
                        "ARCH-ZIPSLIP-NORM",
                        "archive.unsafe_entry_paths",
                        &orig_name,
                        format!("Normalised unsafe archive path '{orig_name}' -> '{norm}'"),
                        "high",
                    );
                    norm
                }
                PolicyAction::Disallow => {
                    collector.record_issue(
                        5002,
                        "ARCH-ZIPSLIP-DENY",
                        "archive.unsafe_entry_paths",
                        &orig_name,
                        format!("Disallowed unsafe archive entry path '{orig_name}'"),
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    break;
                }
                PolicyAction::Allow => {
                    collector.apply(
                        PolicyAction::Allow,
                        5001,
                        "ARCH-ZIPSLIP-NORM",
                        "archive.unsafe_entry_paths",
                        &orig_name,
                        format!("Allowed unsafe archive entry path '{orig_name}' per policy"),
                        "high",
                    );
                    orig_name.clone()
                }
            }
        } else {
            orig_name.clone()
        };

        let effective_lower = effective_name.to_ascii_lowercase();
        if !seen_names_lower.insert(effective_lower.clone()) {
            collector.record_remedy(
                5001,
                "ARCH-DUPENTRY",
                "archive.structure",
                &effective_name,
                "Dropped duplicate archive member name",
                "medium",
            );
            continue;
        }

        // Enforce `max_files` BEFORE decompressing
        if effective_lower != "manifest.json" {
            file_count += 1;
            if file_count > policy.archive.max_files {
                collector.record_issue(
                    5005,
                    "ARCH-MAXFILES",
                    "archive.max_files",
                    &effective_name,
                    format!(
                        "Archive exceeded maximum file count ({file_count} > {})",
                        policy.archive.max_files
                    ),
                    "high",
                    ProcessingResultCode::ExceededArchiveFileNumber,
                );
                break;
            }
        }

        if declared_size > max_stream_bytes {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                format!(
                    "Aborted recursive archive CDR: stream limit exceeded ({declared_size} > {max_stream_bytes})"
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            break;
        }
        if declared_size > MIN_EXPANSION_FLOOR_BYTES
            && (declared_size as f64 / compressed_size.max(1) as f64) > max_ratio
        {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                "Aborted recursive archive CDR: decompression expansion ratio exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            break;
        }
        if shared_uncompressed.saturating_add(declared_size) > max_total_bytes {
            collector.record_issue(
                5005,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                "Aborted recursive archive CDR: cumulative uncompressed byte limit exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            break;
        }

        let remaining_total = max_total_bytes.saturating_sub(*shared_uncompressed);
        let effective_cap = max_stream_bytes.min(remaining_total);
        let read_limit = effective_cap.saturating_add(1);
        let mut member_bytes = Vec::new();
        if encrypted {
            let mut decrypted_ok = false;
            for candidate in policy
                .decryption_passwords
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .take(8)
            {
                if let Ok(mut entry) = archive.by_index_decrypt(i, candidate.as_bytes()) {
                    let mut buf = Vec::new();
                    if entry
                        .by_ref()
                        .take(read_limit)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        member_bytes = buf;
                        decrypted_ok = true;
                        break;
                    }
                }
            }
            if !decrypted_ok {
                collector.record_issue(
                    5005,
                    "ARCH-ENCRYPTED",
                    "archive.structure",
                    &effective_name,
                    format!(
                        "Encrypted archive entry '{effective_name}' blocked (supplied password did not match)"
                    ),
                    "high",
                    ProcessingResultCode::EncryptedArchive,
                );
                break;
            }
            collector.record_remedy(
                5005,
                "ARCH-DECRYPTED",
                "archive.structure",
                &effective_name,
                format!(
                    "Decrypted password-protected ZIP entry '{effective_name}' using caller-supplied password for deep CDR"
                ),
                "medium",
            );
        } else {
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(err) => {
                    collector.record_issue(
                        5005,
                        "ARCH-CORRUPT",
                        "archive.structure",
                        &effective_name,
                        format!("Corrupt or unsupported archive entry '{effective_name}': {err}"),
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                }
            };
            if let Err(err) = entry
                .by_ref()
                .take(read_limit)
                .read_to_end(&mut member_bytes)
            {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    &effective_name,
                    format!("Failed to decompress archive entry '{effective_name}': {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                break;
            }
        }
        let actual_size = member_bytes.len() as u64;
        if actual_size > max_stream_bytes
            || shared_uncompressed.saturating_add(actual_size) > max_total_bytes
        {
            let rc = if actual_size > max_stream_bytes {
                ProcessingResultCode::StructuralLimitExceeded
            } else {
                ProcessingResultCode::ExceededArchiveSize
            };
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                "Aborted recursive archive CDR: uncompressed stream limit exceeded",
                "high",
                rc,
            );
            break;
        }
        if actual_size > MIN_EXPANSION_FLOOR_BYTES
            && (actual_size as f64 / compressed_size.max(1) as f64) > max_ratio
        {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                "Aborted recursive archive CDR: actual decompression expansion ratio exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            break;
        }
        *shared_uncompressed = shared_uncompressed.saturating_add(actual_size);
        total_this_archive = total_this_archive.saturating_add(actual_size);
        if total_this_archive > MIN_EXPANSION_FLOOR_BYTES
            && (total_this_archive as f64 / bytes.len().max(1) as f64) > max_ratio
        {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                "Aborted recursive archive CDR: aggregate decompression expansion ratio exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            break;
        }

        // Strictly validate root `manifest.json` (rejecting unknown JSON fields and non-canonical
        // formatting) and verify it after the member loop against actual archive contents.
        if effective_lower == "manifest.json" {
            if let Some(parsed_manifest) = parse_strict_archive_manifest(&member_bytes) {
                existing_manifest_entry = Some((parsed_manifest, member_bytes));
                continue;
            }
            // Forged/malformed/non-canonical `manifest.json`: replace with freshly computed manifest.
            collector.record_remedy(
                5006,
                "ARCH-MANIFEST",
                "archive.structure",
                "manifest.json",
                "Replaced untrusted or non-canonical manifest.json with freshly computed manifest",
                "medium",
            );
            continue;
        }

        let ident = identify_bytes_with_name(&member_bytes, Some(&effective_name));

        if is_executable_member(&ident.file_type, &effective_name, &member_bytes) {
            match policy.archive.strip_executables {
                PolicyAction::Sanitise => {
                    collector.modified = true;
                    let reason = format!(
                        "Executable archive member stripped by policy ({})",
                        ident.file_type
                    );
                    collector.push_sanitisation_item(make_item(
                        5003,
                        "ARCH-EXEC",
                        "archive.strip_executables",
                        &effective_name,
                        format!(
                            "Stripped executable archive member '{}' ({})",
                            effective_name, ident.file_type
                        ),
                        "high",
                        "sanitised",
                        1,
                    ));
                    archive_members.push(ArchiveMemberReport {
                        path: effective_name.clone(),
                        file_type: ident.file_type,
                        engine: "archive-cdr".to_string(),
                        outcome: CdrOutcome::Sanitised,
                        sanitised_count: 1,
                        issue_count: 0,
                        original_size: member_bytes.len(),
                        sanitized_size: 0,
                    });
                    if policy.archive.write_placeholders {
                        let ph_name = dedup_archive_path(
                            &format!("{effective_name}.txt"),
                            &seen_output_lower,
                        );
                        seen_output_lower.insert(ph_name.to_ascii_lowercase());
                        let ph_bytes =
                            make_placeholder_content(&orig_name, CdrOutcome::Sanitised, &reason);
                        total_rebuilt_bytes =
                            total_rebuilt_bytes.saturating_add(ph_bytes.len() as u64);
                        if total_rebuilt_bytes > max_total_bytes {
                            collector.record_issue(
                                9003,
                                "ARCH-ZIPBOMB",
                                "archive.structure",
                                &ph_name,
                                "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                                "high",
                                ProcessingResultCode::ExceededArchiveSize,
                            );
                            break;
                        }
                        rebuilt_entries.push((ph_name.clone(), ph_bytes));
                        collector.record_remedy(
                            5004,
                            "ARCH-PLACEHOLDER",
                            "archive.strip_executables",
                            &ph_name,
                            format!(
                                "Replaced stripped executable '{orig_name}' with placeholder '{ph_name}'"
                            ),
                            "medium",
                        );
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: ph_name,
                            original_filename: orig_name,
                            outcome: CdrOutcome::Sanitised,
                            reason: Some(reason),
                        });
                    } else {
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: effective_name,
                            original_filename: orig_name,
                            outcome: CdrOutcome::Sanitised,
                            reason: Some(reason),
                        });
                    }
                    continue;
                }
                PolicyAction::Disallow => {
                    let reason = format!(
                        "Executable archive member disallowed by policy ({})",
                        ident.file_type
                    );
                    collector.push_issue_item(make_item(
                        5003,
                        "ARCH-EXEC",
                        "archive.strip_executables",
                        &effective_name,
                        format!(
                            "Disallowed executable archive member '{}' ({})",
                            effective_name, ident.file_type
                        ),
                        "high",
                        "disallowed",
                        1,
                    ));
                    archive_members.push(ArchiveMemberReport {
                        path: effective_name.clone(),
                        file_type: ident.file_type,
                        engine: "archive-cdr".to_string(),
                        outcome: CdrOutcome::Disallowed,
                        sanitised_count: 0,
                        issue_count: 1,
                        original_size: member_bytes.len(),
                        sanitized_size: 0,
                    });
                    match policy.archive.on_disallowed_member {
                        PolicyAction::Disallow => {
                            collector.disallowed = true;
                            if collector.result_code_override.is_none() {
                                collector.result_code_override =
                                    Some(ProcessingResultCode::BlockedByCdr);
                            }
                            break;
                        }
                        PolicyAction::Sanitise => {
                            collector.modified = true;
                            collector.push_sanitisation_item(make_item(
                                5004,
                                "ARCH-MEMBER-DROPPED",
                                "archive.on_disallowed_member",
                                &effective_name,
                                format!("Dropped disallowed executable member '{effective_name}'"),
                                "high",
                                "sanitised",
                                1,
                            ));
                            if policy.archive.write_placeholders {
                                let ph_name = dedup_archive_path(
                                    &format!("{effective_name}.txt"),
                                    &seen_output_lower,
                                );
                                seen_output_lower.insert(ph_name.to_ascii_lowercase());
                                let ph_bytes = make_placeholder_content(
                                    &orig_name,
                                    CdrOutcome::Disallowed,
                                    &reason,
                                );
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(ph_bytes.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    collector.record_issue(
                                        9003,
                                        "ARCH-ZIPBOMB",
                                        "archive.structure",
                                        &ph_name,
                                        "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                                        "high",
                                        ProcessingResultCode::ExceededArchiveSize,
                                    );
                                    break;
                                }
                                rebuilt_entries.push((ph_name.clone(), ph_bytes));
                                manifest.failed.push(ArchiveManifestEntry {
                                    filename: ph_name,
                                    original_filename: orig_name,
                                    outcome: CdrOutcome::Disallowed,
                                    reason: Some(reason),
                                });
                            } else {
                                manifest.failed.push(ArchiveManifestEntry {
                                    filename: effective_name,
                                    original_filename: orig_name,
                                    outcome: CdrOutcome::Disallowed,
                                    reason: Some(reason),
                                });
                            }
                        }
                        PolicyAction::Allow => {
                            has_retained_disallowed = true;
                            collector.apply(
                                PolicyAction::Allow,
                                5004,
                                "ARCH-MEMBER-ALLOWED",
                                "archive.on_disallowed_member",
                                &effective_name,
                                format!(
                                    "Retained disallowed executable member '{effective_name}' unmodified per policy"
                                ),
                                "high",
                            );
                            let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                            seen_output_lower.insert(out_name.to_ascii_lowercase());
                            total_rebuilt_bytes =
                                total_rebuilt_bytes.saturating_add(member_bytes.len() as u64);
                            if total_rebuilt_bytes > max_total_bytes {
                                collector.record_issue(
                                    9003,
                                    "ARCH-ZIPBOMB",
                                    "archive.structure",
                                    &out_name,
                                    "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                                    "high",
                                    ProcessingResultCode::ExceededArchiveSize,
                                );
                                break;
                            }
                            rebuilt_entries.push((out_name.clone(), member_bytes));
                            manifest.rebuilt.push(ArchiveManifestEntry {
                                filename: out_name,
                                original_filename: orig_name,
                                outcome: CdrOutcome::Disallowed,
                                reason: Some("Retained per on_disallowed_member=allow".to_string()),
                            });
                        }
                    }
                    continue;
                }
                PolicyAction::Allow => {
                    collector.apply(
                        PolicyAction::Allow,
                        5003,
                        "ARCH-EXEC",
                        "archive.strip_executables",
                        &effective_name,
                        format!(
                            "Allowed executable archive member '{}' ({}) per policy",
                            effective_name, ident.file_type
                        ),
                        "medium",
                    );
                    archive_members.push(ArchiveMemberReport {
                        path: effective_name.clone(),
                        file_type: ident.file_type,
                        engine: "archive-cdr".to_string(),
                        outcome: CdrOutcome::Clean,
                        sanitised_count: 0,
                        issue_count: 0,
                        original_size: member_bytes.len(),
                        sanitized_size: member_bytes.len(),
                    });
                    let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                    seen_output_lower.insert(out_name.to_ascii_lowercase());
                    total_rebuilt_bytes =
                        total_rebuilt_bytes.saturating_add(member_bytes.len() as u64);
                    if total_rebuilt_bytes > max_total_bytes {
                        collector.record_issue(
                            9003,
                            "ARCH-ZIPBOMB",
                            "archive.structure",
                            &out_name,
                            "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                            "high",
                            ProcessingResultCode::ExceededArchiveSize,
                        );
                        break;
                    }
                    rebuilt_entries.push((out_name.clone(), member_bytes));
                    manifest.rebuilt.push(ArchiveManifestEntry {
                        filename: out_name,
                        original_filename: orig_name,
                        outcome: CdrOutcome::Clean,
                        reason: None,
                    });
                    continue;
                }
            }
        }

        let (child_report, child_bytes_opt) = protect_bytes_with_budget(
            &member_bytes,
            &ident.file_type,
            &effective_name,
            policy,
            depth + 1,
            nested_archives,
            shared_uncompressed,
            started,
        );

        archive_members.push(ArchiveMemberReport {
            path: effective_name.clone(),
            file_type: ident.file_type.clone(),
            engine: child_report.engine.clone(),
            outcome: child_report.outcome,
            sanitised_count: child_report.sanitisation_items.len(),
            issue_count: child_report.issue_items.len(),
            original_size: child_report.original_size,
            sanitized_size: child_report.sanitized_size,
        });

        for nested in child_report.archive_members {
            archive_members.push(ArchiveMemberReport {
                path: format!("{effective_name}/{}", nested.path),
                file_type: nested.file_type,
                engine: nested.engine,
                outcome: nested.outcome,
                sanitised_count: nested.sanitised_count,
                issue_count: nested.issue_count,
                original_size: nested.original_size,
                sanitized_size: nested.sanitized_size,
            });
        }

        for mut item in child_report.sanitisation_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.push_sanitisation_item(item);
        }
        for mut item in child_report.allowed_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.push_allowed_item(item);
        }
        for mut item in child_report.remedy_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.push_remedy_item(item);
        }
        for mut item in child_report.issue_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.push_issue_item(item);
        }

        match child_report.outcome {
            CdrOutcome::Disallowed => match policy.archive.on_disallowed_member {
                PolicyAction::Disallow => {
                    collector.record_issue(
                        5004,
                        "ARCH-DISALLOWED",
                        "archive.on_disallowed_member",
                        &effective_name,
                        format!("Archive blocked because member '{effective_name}' was disallowed"),
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    break;
                }
                PolicyAction::Sanitise => {
                    collector.modified = true;
                    let reason = if !child_report.result_label.is_empty() {
                        format!("Member disallowed ({})", child_report.result_label)
                    } else {
                        "Member disallowed by CDR policy".to_string()
                    };
                    collector.push_sanitisation_item(make_item(
                        5004,
                        "ARCH-MEMBER-DROPPED",
                        "archive.on_disallowed_member",
                        &effective_name,
                        format!(
                            "Dropped disallowed member '{effective_name}' and kept remaining archive"
                        ),
                        "high",
                        "sanitised",
                        1,
                    ));
                    if policy.archive.write_placeholders {
                        let ph_name = dedup_archive_path(
                            &format!("{effective_name}.txt"),
                            &seen_output_lower,
                        );
                        seen_output_lower.insert(ph_name.to_ascii_lowercase());
                        let ph_bytes =
                            make_placeholder_content(&orig_name, CdrOutcome::Disallowed, &reason);
                        total_rebuilt_bytes =
                            total_rebuilt_bytes.saturating_add(ph_bytes.len() as u64);
                        if total_rebuilt_bytes > max_total_bytes {
                            collector.record_issue(
                                9003,
                                "ARCH-ZIPBOMB",
                                "archive.structure",
                                &ph_name,
                                "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                                "high",
                                ProcessingResultCode::ExceededArchiveSize,
                            );
                            break;
                        }
                        rebuilt_entries.push((ph_name.clone(), ph_bytes));
                        collector.record_remedy(
                            5004,
                            "ARCH-PLACEHOLDER",
                            "archive.on_disallowed_member",
                            &ph_name,
                            format!(
                                "Replaced disallowed member '{orig_name}' with placeholder '{ph_name}'"
                            ),
                            "medium",
                        );
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: ph_name,
                            original_filename: orig_name,
                            outcome: CdrOutcome::Disallowed,
                            reason: Some(reason),
                        });
                    } else {
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: effective_name,
                            original_filename: orig_name,
                            outcome: CdrOutcome::Disallowed,
                            reason: Some(reason),
                        });
                    }
                }
                PolicyAction::Allow => {
                    has_retained_disallowed = true;
                    collector.apply(
                        PolicyAction::Allow,
                        5004,
                        "ARCH-MEMBER-ALLOWED",
                        "archive.on_disallowed_member",
                        &effective_name,
                        format!(
                            "Retained disallowed member '{effective_name}' unmodified per policy"
                        ),
                        "medium",
                    );
                    let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                    seen_output_lower.insert(out_name.to_ascii_lowercase());
                    total_rebuilt_bytes =
                        total_rebuilt_bytes.saturating_add(member_bytes.len() as u64);
                    if total_rebuilt_bytes > max_total_bytes {
                        collector.record_issue(
                            9003,
                            "ARCH-ZIPBOMB",
                            "archive.structure",
                            &out_name,
                            "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                            "high",
                            ProcessingResultCode::ExceededArchiveSize,
                        );
                        break;
                    }
                    rebuilt_entries.push((out_name.clone(), member_bytes));
                    manifest.rebuilt.push(ArchiveManifestEntry {
                        filename: out_name,
                        original_filename: orig_name,
                        outcome: CdrOutcome::Disallowed,
                        reason: Some("Retained per on_disallowed_member=allow".to_string()),
                    });
                }
            },
            CdrOutcome::Sanitised => {
                collector.modified = true;
                let candidate_path =
                    replace_member_basename(&effective_name, &child_report.sanitized_filename);
                let updated_path = dedup_archive_path(&candidate_path, &seen_output_lower);
                seen_output_lower.insert(updated_path.to_ascii_lowercase());
                let out_member = child_bytes_opt.unwrap_or(member_bytes);
                total_rebuilt_bytes = total_rebuilt_bytes.saturating_add(out_member.len() as u64);
                if total_rebuilt_bytes > max_total_bytes {
                    collector.record_issue(
                        9003,
                        "ARCH-ZIPBOMB",
                        "archive.structure",
                        &updated_path,
                        "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                        "high",
                        ProcessingResultCode::ExceededArchiveSize,
                    );
                    break;
                }
                rebuilt_entries.push((updated_path.clone(), out_member));
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: updated_path,
                    original_filename: orig_name,
                    outcome: CdrOutcome::Sanitised,
                    reason: None,
                });
            }
            CdrOutcome::Clean => {
                let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                seen_output_lower.insert(out_name.to_ascii_lowercase());
                let out_member = child_bytes_opt.unwrap_or(member_bytes);
                total_rebuilt_bytes = total_rebuilt_bytes.saturating_add(out_member.len() as u64);
                if total_rebuilt_bytes > max_total_bytes {
                    collector.record_issue(
                        9003,
                        "ARCH-ZIPBOMB",
                        "archive.structure",
                        &out_name,
                        "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                        "high",
                        ProcessingResultCode::ExceededArchiveSize,
                    );
                    break;
                }
                rebuilt_entries.push((out_name.clone(), out_member));
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: out_name,
                    original_filename: orig_name,
                    outcome: CdrOutcome::Clean,
                    reason: None,
                });
            }
            CdrOutcome::Unsupported => {
                if is_safe_plain_text_member(&ident.file_type, &effective_name, &member_bytes) {
                    let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                    seen_output_lower.insert(out_name.to_ascii_lowercase());
                    total_rebuilt_bytes =
                        total_rebuilt_bytes.saturating_add(member_bytes.len() as u64);
                    if total_rebuilt_bytes > max_total_bytes {
                        collector.record_issue(
                            9003,
                            "ARCH-ZIPBOMB",
                            "archive.structure",
                            &out_name,
                            "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                            "high",
                            ProcessingResultCode::ExceededArchiveSize,
                        );
                        break;
                    }
                    rebuilt_entries.push((out_name.clone(), member_bytes));
                    manifest.rebuilt.push(ArchiveManifestEntry {
                        filename: out_name,
                        original_filename: orig_name,
                        outcome: CdrOutcome::Clean,
                        reason: None,
                    });
                } else {
                    // Never launder unsupported compressed/binary/OLE2/script members into Clean!
                    let reason = format!(
                        "Unsupported archive member type '{}' cannot be sanitized by CDR",
                        ident.file_type
                    );
                    match policy.archive.on_disallowed_member {
                        PolicyAction::Disallow => {
                            collector.record_issue(
                                5004,
                                "ARCH-UNSUPPORTED",
                                "archive.on_disallowed_member",
                                &effective_name,
                                format!(
                                    "Archive blocked because member '{effective_name}' ({}) is unsupported by CDR",
                                    ident.file_type
                                ),
                                "high",
                                ProcessingResultCode::UnsupportedFileType,
                            );
                            break;
                        }
                        PolicyAction::Sanitise => {
                            collector.modified = true;
                            collector.push_sanitisation_item(make_item(
                                5004,
                                "ARCH-UNSUPPORTED-DROPPED",
                                "archive.on_disallowed_member",
                                &effective_name,
                                format!(
                                    "Dropped unsupported archive member '{effective_name}' ({})",
                                    ident.file_type
                                ),
                                "high",
                                "sanitised",
                                1,
                            ));
                            if policy.archive.write_placeholders {
                                let ph_name = dedup_archive_path(
                                    &format!("{effective_name}.txt"),
                                    &seen_output_lower,
                                );
                                seen_output_lower.insert(ph_name.to_ascii_lowercase());
                                let ph_bytes = make_placeholder_content(
                                    &orig_name,
                                    CdrOutcome::Unsupported,
                                    &reason,
                                );
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(ph_bytes.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    collector.record_issue(
                                        9003,
                                        "ARCH-ZIPBOMB",
                                        "archive.structure",
                                        &ph_name,
                                        "Aborted recursive archive CDR: rebuilt output size budget exceeded",
                                        "high",
                                        ProcessingResultCode::ExceededArchiveSize,
                                    );
                                    break;
                                }
                                rebuilt_entries.push((ph_name.clone(), ph_bytes));
                                collector.record_remedy(
                                    5004,
                                    "ARCH-PLACEHOLDER",
                                    "archive.on_disallowed_member",
                                    &ph_name,
                                    format!(
                                        "Replaced unsupported member '{orig_name}' with placeholder '{ph_name}'"
                                    ),
                                    "medium",
                                );
                                manifest.failed.push(ArchiveManifestEntry {
                                    filename: ph_name,
                                    original_filename: orig_name,
                                    outcome: CdrOutcome::Unsupported,
                                    reason: Some(reason),
                                });
                            } else {
                                manifest.failed.push(ArchiveManifestEntry {
                                    filename: effective_name,
                                    original_filename: orig_name,
                                    outcome: CdrOutcome::Unsupported,
                                    reason: Some(reason),
                                });
                            }
                        }
                        PolicyAction::Allow => {
                            has_retained_unsupported = true;
                            collector.apply(
                                PolicyAction::Allow,
                                5004,
                                "ARCH-UNSUPPORTED-ALLOWED",
                                "archive.on_disallowed_member",
                                &effective_name,
                                format!(
                                    "Unsupported member '{effective_name}' ({}) present; parent archive marked Unsupported",
                                    ident.file_type
                                ),
                                "medium",
                            );
                            manifest.rebuilt.push(ArchiveManifestEntry {
                                filename: effective_name,
                                original_filename: orig_name,
                                outcome: CdrOutcome::Unsupported,
                                reason: Some(reason),
                            });
                        }
                    }
                }
            }
        }
    }

    collector.push_content_item(make_item(
        5006,
        "ARCH-SUMMARY",
        "archive.structure",
        safe_name,
        format!(
            "Recursively inspected {} archive member(s) at depth {depth}",
            archive_members.len()
        ),
        "low",
        "inspected",
        archive_members.len() as u32,
    ));

    let manifest_valid = match existing_manifest_entry {
        Some((ref existing, _)) => {
            collector.disallowed
                || manifest_matches_archive(
                    existing,
                    &manifest,
                    &rebuilt_entries,
                    policy.archive.write_placeholders,
                )
        }
        None => true,
    };
    if !manifest_valid {
        collector.record_remedy(
            5006,
            "ARCH-MANIFEST",
            "archive.structure",
            "manifest.json",
            "Replaced untrusted or mismatched manifest.json with freshly computed manifest",
            "medium",
        );
        existing_manifest_entry = None;
    }

    if collector.disallowed || has_retained_disallowed {
        if collector.result_code_override.is_none() {
            collector.result_code_override = Some(ProcessingResultCode::BlockedByCdr);
        }
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/zip".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                archive_members,
                Some(manifest),
            ),
            None,
        );
    }

    if has_retained_unsupported {
        return (
            collector.into_report(
                CdrOutcome::Unsupported,
                policy,
                "archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/zip".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                archive_members,
                Some(manifest),
            ),
            None,
        );
    }

    // Decide manifest inclusion for the canonically rebuilt ZIP
    let report_manifest = if !collector.modified {
        if let Some((existing, raw_manifest)) = existing_manifest_entry {
            rebuilt_entries.push(("manifest.json".to_string(), raw_manifest));
            existing
        } else {
            manifest
        }
    } else {
        if policy.archive.write_manifest {
            if let Ok(manifest_json) = serde_json::to_vec_pretty(&manifest) {
                rebuilt_entries.push(("manifest.json".to_string(), manifest_json));
                collector.push_content_item(make_item(
                    5006,
                    "ARCH-MANIFEST",
                    "archive.structure",
                    "manifest.json",
                    format!(
                        "Wrote archive rebuild manifest.json ({} rebuilt, {} failed)",
                        manifest.rebuilt.len(),
                        manifest.failed.len()
                    ),
                    "low",
                    "inspected",
                    1,
                ));
            }
        }
        manifest
    };

    // Always repack clean reconstructed ZIP container via `ZipWriter` — never return raw input
    // bytes verbatim (eliminates unreferenced local entries, comments, and trailing polyglots).
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (member_path, data) in &rebuilt_entries {
            if zw.start_file(member_path, opts).is_err() || zw.write_all(data).is_err() {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    member_path,
                    format!("Failed to write rebuilt archive member '{member_path}'"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "archive-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "application/zip".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        archive_members,
                        Some(report_manifest),
                    ),
                    None,
                );
            }
        }
        if zw.finish().is_err() {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                "Failed to finalize rebuilt ZIP container",
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    "application/zip".to_string(),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    archive_members,
                    Some(report_manifest),
                ),
                None,
            );
        }
    }
    let out_zip = out_cursor.into_inner();
    if out_zip.len() as u64 > max_total_bytes {
        collector.record_issue(
            9003,
            "ARCH-ZIPBOMB",
            "archive.structure",
            safe_name,
            "Rebuilt ZIP archive exceeded maximum byte budget",
            "high",
            ProcessingResultCode::ExceededArchiveSize,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/zip".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                archive_members,
                Some(report_manifest),
            ),
            None,
        );
    }

    let sanitized_sha256 = sha256_hex(&out_zip);
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let report = collector.into_report(
        outcome,
        policy,
        "archive-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        "application/zip".to_string(),
        bytes.len(),
        out_zip.len(),
        original_sha256,
        sanitized_sha256,
        "signature match",
        started,
        archive_members,
        Some(report_manifest),
    );
    (report, Some(out_zip))
}

/// Detect whether `bytes` represent a POSIX USTAR/GNU TAR archive or a GZIP-compressed TAR
/// (`.tar`, `.tar.gz`, `.tgz`), returning `Some(is_gzipped)` if so.
pub(crate) fn detect_tar_archive_kind(
    bytes: &[u8],
    file_type: &str,
    lower_name: &str,
) -> Option<bool> {
    let is_gzip_magic = bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B;
    let ext_is_tgz = lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz");
    let ext_is_tar = lower_name.ends_with(".tar");

    if is_gzip_magic {
        if ext_is_tgz {
            return Some(true);
        }
        // Probe first 512 bytes of gzip stream to see if it decompresses to a POSIX USTAR TAR header.
        let mut dec = MultiGzDecoder::new(Cursor::new(bytes));
        let mut hdr = [0u8; 512];
        if dec.read_exact(&mut hdr).is_ok() && &hdr[257..262] == b"ustar" {
            return Some(true);
        }
        return None;
    }

    let has_ustar_magic = bytes.len() >= 512 && &bytes[257..262] == b"ustar";
    if has_ustar_magic || file_type == "archive/tar" || ext_is_tar {
        return Some(false);
    }

    None
}

fn build_canonical_tar_bytes(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, std::io::Error> {
    let mut builder = TarBuilder::new(Vec::new());
    for (member_path, data) in entries {
        let mut header = TarHeader::new_ustar();
        header.set_entry_type(TarEntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, member_path, Cursor::new(data))?;
    }
    builder.into_inner()
}

/// Pure-Rust recursive Deep CDR for TAR and GZIP-compressed TAR (`.tar`, `.tar.gz`, `.tgz`).
///
/// Enforces:
/// - Bounded GZIP decompression + expansion ratio bomb guard
/// - Depth, nested-archive count, entry count, and uncompressed byte limits
/// - Symlink / hardlink / device / FIFO stripping (anti-symlink-escape)
/// - Tar-Slip / path-traversal enforcement (`policy.archive.unsafe_entry_paths`)
/// - Executable stripping (`policy.archive.strip_executables`)
/// - Recursive CDR of every regular member (PDF, OOXML, HTML/SVG, images, nested archives)
/// - Canonical USTAR rebuild (mode 0644, uid/gid/mtime zeroed) + deterministic GZIP header
/// - Strict Pass-1 -> Pass-2 idempotency
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_tar_archive(
    bytes: &[u8],
    is_gzipped: bool,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mime = if is_gzipped {
        "application/gzip".to_string()
    } else {
        "application/x-tar".to_string()
    };

    if !policy.archive.recursive_cdr {
        let mut collector = ReportCollector::new();
        collector.apply(
            PolicyAction::Allow,
            5005,
            "ARCH-DISABLED",
            "archive.recursive_cdr",
            safe_name,
            "Recursive archive CDR disabled by policy; TAR archive passed through unmodified",
            "low",
        );
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "tar-archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            Some(bytes.to_vec()),
        );
    }

    if depth >= policy.archive.max_depth {
        let mut collector = ReportCollector::new();
        collector.record_issue(
            5005,
            "ARCH-MAXDEPTH",
            "archive.max_depth",
            safe_name,
            format!(
                "Nested TAR archive exceeded maximum recursion depth ({depth} >= {})",
                policy.archive.max_depth
            ),
            "medium",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "tar-archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    if depth > 0 {
        *nested_archives = nested_archives.saturating_add(1);
        if *nested_archives > policy.archive.max_nested_archives {
            let mut collector = ReportCollector::new();
            collector.record_issue(
                5005,
                "ARCH-MAXNESTED",
                "archive.max_nested_archives",
                safe_name,
                format!(
                    "Nested archive count ({}) exceeded policy limit ({})",
                    *nested_archives, policy.archive.max_nested_archives
                ),
                "high",
                ProcessingResultCode::ExceededArchiveDepth,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    }

    let max_stream_bytes = policy.sys.max_stream_bytes;
    let max_total_bytes = policy.archive.max_uncompressed_bytes;
    let max_ratio = policy.sys.max_expansion_ratio;

    let mut collector = ReportCollector::new();

    // Bounded GZIP gunzipping when compressed
    let tar_buf: Vec<u8> = if is_gzipped {
        let mut dec = MultiGzDecoder::new(Cursor::new(bytes));
        let mut raw = Vec::new();
        let cap = max_total_bytes.saturating_add(1);
        if let Err(err) = dec.by_ref().take(cap).read_to_end(&mut raw) {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                format!("Corrupt or unreadable GZIP stream in TAR archive: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        if (raw.len() as u64) > max_total_bytes {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                safe_name,
                format!(
                    "GZIP TAR decompressed size exceeds maximum uncompressed budget ({max_total_bytes} bytes)"
                ),
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        if (raw.len() as u64) >= MIN_EXPANSION_FLOOR_BYTES
            && (raw.len() as u64) > (bytes.len() as u64).max(1).saturating_mul(max_ratio as u64)
        {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                safe_name,
                format!(
                    "GZIP TAR decompression expansion ratio exceeded policy limit ({max_ratio}x)"
                ),
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        raw
    } else {
        bytes.to_vec()
    };

    if tar_buf.len() < 512 {
        collector.record_issue(
            5005,
            "ARCH-CORRUPT",
            "archive.structure",
            safe_name,
            "TAR archive is truncated (< 512 byte header)",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "tar-archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    let mut archive = TarArchive::new(Cursor::new(&tar_buf));
    let entries_iter = match archive.entries() {
        Ok(it) => it,
        Err(err) => {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                format!("Failed reading TAR entries: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_output_lower: BTreeSet<String> = BTreeSet::new();
    // Names already written. Gantry adds its own `manifest.json`, so a member of that name (every
    // `docker save` archive has one) must be renamed rather than collide with it.
    let mut written_tar_paths: BTreeSet<String> = BTreeSet::new();
    if policy.archive.write_manifest {
        written_tar_paths.insert("manifest.json".to_string());
    }
    let mut rebuilt_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mut manifest = ArchiveManifest::default();
    let mut existing_manifest_entry: Option<(ArchiveManifest, Vec<u8>)> = None;
    let mut total_this_archive: u64 = 0;
    let mut file_count: usize = 0;
    let mut raw_entry_count: usize = 0;

    for entry_res in entries_iter {
        if collector.disallowed {
            break;
        }
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!(
                    "TAR archive CDR exceeded {}s timeout",
                    policy.sys.timeout_secs
                ),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }

        raw_entry_count += 1;
        if raw_entry_count > policy.sys.max_object_count {
            collector.record_issue(
                5005,
                "ARCH-MAXFILES",
                "archive.max_files",
                safe_name,
                format!(
                    "TAR entry count exceeded safety limit ({})",
                    policy.sys.max_object_count
                ),
                "high",
                ProcessingResultCode::ExceededArchiveFileNumber,
            );
            break;
        }

        let mut entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    safe_name,
                    format!("Corrupt TAR entry encountered: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                break;
            }
        };

        let entry_type = entry.header().entry_type();
        let orig_name = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    safe_name,
                    "TAR entry has unreadable path",
                    "high",
                    ProcessingResultCode::Rejected,
                );
                break;
            }
        };

        // Skip benign directory entries (files carry their full paths)
        if entry_type.is_dir() {
            continue;
        }

        // `git archive` writes a comment in a PAX global header. It is metadata, not a file.
        if entry_type.is_pax_global_extensions() {
            continue;
        }

        // Reject or strip symlinks, hardlinks, FIFOs, character/block devices
        if !entry_type.is_file() {
            let reason = format!(
                "Non-regular TAR entry '{orig_name}' (type {:?}) stripped for symlink/device safety",
                entry_type
            );
            let strip = collector.apply(
                policy.archive.unsafe_entry_paths,
                5002,
                "ARCH-SYMLINK",
                "archive.unsafe_entry_paths",
                &orig_name,
                reason.clone(),
                "high",
            );
            if strip || policy.archive.unsafe_entry_paths == PolicyAction::Disallow {
                if !collector.disallowed {
                    let safe_ph_base = normalise_unsafe_path(&orig_name, &seen_output_lower);
                    if policy.archive.write_placeholders {
                        let ph_path = format!("{safe_ph_base}.txt");
                        let ph_bytes =
                            make_placeholder_content(&orig_name, CdrOutcome::Disallowed, &reason);
                        seen_output_lower.insert(ph_path.to_ascii_lowercase());
                        rebuilt_entries.push((ph_path.clone(), ph_bytes));
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: ph_path,
                            original_filename: orig_name.clone(),
                            outcome: CdrOutcome::Disallowed,
                            reason: Some(reason.clone()),
                        });
                    } else {
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: safe_ph_base,
                            original_filename: orig_name.clone(),
                            outcome: CdrOutcome::Disallowed,
                            reason: Some(reason.clone()),
                        });
                    }
                    archive_members.push(ArchiveMemberReport {
                        path: orig_name,
                        file_type: "archive/special".to_string(),
                        outcome: CdrOutcome::Disallowed,
                        engine: "tar-archive-cdr".to_string(),
                        sanitised_count: 0,
                        issue_count: 1,
                        original_size: 0,
                        sanitized_size: 0,
                    });
                }
                continue;
            }
            // Never allow symlinks or devices even under Allow policy
            collector.record_issue(
                5002,
                "ARCH-SYMLINK",
                "archive.unsafe_entry_paths",
                &orig_name,
                reason,
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            break;
        }

        // Check for non-canonical metadata on Pass 1 (mode/uid/gid/mtime)
        let hdr = entry.header();
        let meta_non_canonical = hdr.mode().ok() != Some(0o644)
            || hdr.uid().ok() != Some(0)
            || hdr.gid().ok() != Some(0)
            || hdr.mtime().ok() != Some(0)
            || hdr.username().ok().flatten().is_some_and(|u| !u.is_empty())
            || hdr
                .groupname()
                .ok()
                .flatten()
                .is_some_and(|g| !g.is_empty());

        file_count += 1;
        if file_count > policy.archive.max_files {
            collector.record_issue(
                5005,
                "ARCH-MAXFILES",
                "archive.max_files",
                &orig_name,
                format!(
                    "TAR file count ({file_count}) exceeds policy limit ({})",
                    policy.archive.max_files
                ),
                "high",
                ProcessingResultCode::ExceededArchiveFileNumber,
            );
            break;
        }

        let lower_orig = orig_name.to_ascii_lowercase();
        if !seen_names_lower.insert(lower_orig.clone()) {
            collector.record_issue(
                5005,
                "ARCH-DUPENTRY",
                "archive.structure",
                &orig_name,
                format!("Duplicate TAR entry path '{orig_name}' rejected"),
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        // Tar-Slip / unsafe path check
        let mut target_path = orig_name.clone();
        if is_zip_slip_path(&orig_name) || has_unsafe_trailing_chars(&orig_name) {
            let strip = collector.apply(
                policy.archive.unsafe_entry_paths,
                5001,
                "ARCH-ZIPSLIP",
                "archive.unsafe_entry_paths",
                &orig_name,
                format!("Unsafe TAR entry path '{orig_name}' (Tar-Slip / traversal)"),
                "high",
            );
            if collector.disallowed {
                break;
            }
            if strip {
                target_path = normalise_unsafe_path(&orig_name, &seen_output_lower);
            } else {
                collector.record_issue(
                    5001,
                    "ARCH-ZIPSLIP",
                    "archive.unsafe_entry_paths",
                    &orig_name,
                    format!("Refusing unsafe TAR entry path '{orig_name}'"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                break;
            }
        }

        let declared_size = entry.size();
        if declared_size > max_stream_bytes {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &orig_name,
                format!(
                    "TAR member '{orig_name}' size ({declared_size}) exceeds max_stream_bytes ({max_stream_bytes})"
                ),
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            break;
        }

        let mut member_bytes = Vec::new();
        if let Err(err) = entry
            .by_ref()
            .take(max_stream_bytes.saturating_add(1))
            .read_to_end(&mut member_bytes)
        {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                &orig_name,
                format!("Failed reading TAR member '{orig_name}': {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }
        if (member_bytes.len() as u64) > max_stream_bytes {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &orig_name,
                format!("TAR member '{orig_name}' exceeded max_stream_bytes"),
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            break;
        }

        total_this_archive = total_this_archive.saturating_add(member_bytes.len() as u64);
        *shared_uncompressed = shared_uncompressed.saturating_add(member_bytes.len() as u64);
        if total_this_archive > max_total_bytes || *shared_uncompressed > max_total_bytes {
            collector.record_issue(
                9003,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &orig_name,
                format!("TAR archive aggregate uncompressed size exceeded limit ({max_total_bytes} bytes)"),
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            break;
        }

        // Detect idempotent manifest.json produced by a prior Gantry TAR CDR pass
        if target_path.eq_ignore_ascii_case("manifest.json") && policy.archive.write_manifest {
            if let Some(parsed) = parse_strict_archive_manifest(&member_bytes) {
                existing_manifest_entry = Some((parsed, member_bytes));
                continue;
            }
        }

        if meta_non_canonical {
            collector.record_remedy(
                5006,
                "ARCH-TARMETA",
                "archive.structure",
                &target_path,
                "Normalized TAR entry metadata (uid/gid/mtime/mode) to eliminate covert channels",
                "low",
            );
        }

        let ident = identify_bytes_with_name(&member_bytes, Some(&target_path));

        // Executable member check
        if is_executable_member(&ident.file_type, &target_path, &member_bytes) {
            let reason = format!(
                "Executable member '{target_path}' ({}) stripped by TAR archive CDR",
                ident.file_type
            );
            let strip = collector.apply(
                policy.archive.strip_executables,
                5003,
                "ARCH-EXEC",
                "archive.strip_executables",
                &target_path,
                reason.clone(),
                "high",
            );
            if collector.disallowed {
                break;
            }
            if strip {
                if policy.archive.write_placeholders {
                    let ph_path = format!("{target_path}.txt");
                    let ph_bytes =
                        make_placeholder_content(&orig_name, CdrOutcome::Disallowed, &reason);
                    seen_output_lower.insert(ph_path.to_ascii_lowercase());
                    rebuilt_entries.push((ph_path.clone(), ph_bytes));
                    manifest.failed.push(ArchiveManifestEntry {
                        filename: ph_path,
                        original_filename: orig_name.clone(),
                        outcome: CdrOutcome::Disallowed,
                        reason: Some(reason.clone()),
                    });
                } else {
                    manifest.failed.push(ArchiveManifestEntry {
                        filename: target_path.clone(),
                        original_filename: orig_name.clone(),
                        outcome: CdrOutcome::Disallowed,
                        reason: Some(reason.clone()),
                    });
                }
                archive_members.push(ArchiveMemberReport {
                    path: target_path,
                    file_type: ident.file_type,
                    outcome: CdrOutcome::Disallowed,
                    engine: "tar-archive-cdr".to_string(),
                    sanitised_count: 0,
                    issue_count: 1,
                    original_size: member_bytes.len(),
                    sanitized_size: 0,
                });
                continue;
            }
        }

        // Recursively sanitize member through Gantry's pure-Rust CDR pipeline
        let (child_report, child_out) = protect_bytes_with_budget(
            &member_bytes,
            &ident.file_type,
            &target_path,
            policy,
            depth.saturating_add(1),
            nested_archives,
            shared_uncompressed,
            started,
        );

        match (child_report.outcome, child_out) {
            (CdrOutcome::Clean | CdrOutcome::Sanitised, Some(clean_bytes)) => {
                if child_report.outcome == CdrOutcome::Sanitised {
                    collector.modified = true;
                    for item in &child_report.sanitisation_items {
                        collector.push_sanitisation_item(make_item(
                            item.item_id,
                            &item.code,
                            &item.category,
                            format!("{target_path} -> {}", item.location),
                            &item.description,
                            &item.risk_level,
                            &item.action_taken,
                            item.instance_count,
                        ));
                    }
                }
                let final_path = output_member_path(
                    &target_path,
                    &child_report.sanitized_filename,
                    &written_tar_paths,
                );
                written_tar_paths.insert(final_path.to_ascii_lowercase());
                seen_output_lower.insert(final_path.to_ascii_lowercase());
                rebuilt_entries.push((final_path.clone(), clean_bytes));
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: final_path.clone(),
                    original_filename: orig_name.clone(),
                    outcome: child_report.outcome,
                    reason: None,
                });
                archive_members.push(ArchiveMemberReport {
                    path: final_path,
                    file_type: ident.file_type,
                    outcome: child_report.outcome,
                    engine: child_report.engine,
                    sanitised_count: child_report.sanitisation_items.len(),
                    issue_count: child_report.issue_items.len(),
                    original_size: child_report.original_size,
                    sanitized_size: child_report.sanitized_size,
                });
            }
            (CdrOutcome::Unsupported, _)
                if is_safe_plain_text_member(&ident.file_type, &target_path, &member_bytes) =>
            {
                seen_output_lower.insert(target_path.to_ascii_lowercase());
                let size = member_bytes.len();
                rebuilt_entries.push((target_path.clone(), member_bytes));
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: target_path.clone(),
                    original_filename: orig_name.clone(),
                    outcome: CdrOutcome::Clean,
                    reason: None,
                });
                archive_members.push(ArchiveMemberReport {
                    path: target_path,
                    file_type: ident.file_type,
                    outcome: CdrOutcome::Clean,
                    engine: "tar-archive-cdr".to_string(),
                    sanitised_count: 0,
                    issue_count: 0,
                    original_size: size,
                    sanitized_size: size,
                });
            }
            (outcome, _) => {
                let reason = child_report
                    .issue_items
                    .first()
                    .map(|i| i.description.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "Member '{target_path}' ({}) {} by CDR",
                            ident.file_type,
                            outcome.as_str()
                        )
                    });
                let strip = collector.apply(
                    policy.archive.on_disallowed_member,
                    5004,
                    "ARCH-MEMBER-BLOCKED",
                    "archive.on_disallowed_member",
                    &target_path,
                    reason.clone(),
                    "high",
                );
                if collector.disallowed {
                    break;
                }
                if strip {
                    if policy.archive.write_placeholders {
                        let ph_path = format!("{target_path}.txt");
                        let ph_bytes = make_placeholder_content(&orig_name, outcome, &reason);
                        seen_output_lower.insert(ph_path.to_ascii_lowercase());
                        rebuilt_entries.push((ph_path.clone(), ph_bytes));
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: ph_path,
                            original_filename: orig_name.clone(),
                            outcome,
                            reason: Some(reason.clone()),
                        });
                    } else {
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: target_path.clone(),
                            original_filename: orig_name.clone(),
                            outcome,
                            reason: Some(reason.clone()),
                        });
                    }
                    archive_members.push(ArchiveMemberReport {
                        path: target_path,
                        file_type: ident.file_type,
                        outcome,
                        engine: child_report.engine,
                        sanitised_count: child_report.sanitisation_items.len(),
                        issue_count: child_report.issue_items.len().max(1),
                        original_size: member_bytes.len(),
                        sanitized_size: 0,
                    });
                }
            }
        }
    }

    collector.object_count = raw_entry_count.max(1);

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "tar-archive-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                archive_members,
                Some(manifest),
            ),
            None,
        );
    }

    let report_manifest = if policy.archive.write_manifest {
        if let Some((existing, existing_bytes)) = existing_manifest_entry {
            if manifest_matches_archive(
                &existing,
                &manifest,
                &rebuilt_entries,
                policy.archive.write_placeholders,
            ) {
                rebuilt_entries.push(("manifest.json".to_string(), existing_bytes));
                existing
            } else {
                collector.modified = true;
                if let Ok(m_bytes) = serde_json::to_vec_pretty(&manifest) {
                    rebuilt_entries.push(("manifest.json".to_string(), m_bytes));
                }
                manifest
            }
        } else {
            collector.modified = true;
            if let Ok(m_bytes) = serde_json::to_vec_pretty(&manifest) {
                rebuilt_entries.push(("manifest.json".to_string(), m_bytes));
            }
            manifest
        }
    } else {
        manifest
    };

    let rebuilt_tar = match build_canonical_tar_bytes(&rebuilt_entries) {
        Ok(b) => b,
        Err(err) => {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                format!("Failed building canonical TAR archive: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    archive_members,
                    Some(report_manifest),
                ),
                None,
            );
        }
    };

    let out_bytes = if is_gzipped {
        let mut gz = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::default());
        if gz.write_all(&rebuilt_tar).is_err() {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                "Failed re-compressing canonical TAR archive with GZIP",
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "tar-archive-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    archive_members,
                    Some(report_manifest),
                ),
                None,
            );
        }
        match gz.finish() {
            Ok(b) => b,
            Err(_) => {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    safe_name,
                    "Failed finalizing GZIP TAR archive",
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "tar-archive-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime,
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        archive_members,
                        Some(report_manifest),
                    ),
                    None,
                );
            }
        }
    } else {
        rebuilt_tar
    };

    let sanitized_sha256 = sha256_hex(&out_bytes);
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let report = collector.into_report(
        outcome,
        policy,
        "tar-archive-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        out_bytes.len(),
        original_sha256,
        sanitized_sha256,
        "signature match",
        started,
        archive_members,
        Some(report_manifest),
    );
    (report, Some(out_bytes))
}
