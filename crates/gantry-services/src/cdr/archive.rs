use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    ArchiveManifest, ArchiveManifestEntry, ArchiveMemberReport, CdrAnalysisReport, CdrOutcome,
    CdrPolicy, PolicyAction, ProcessingResultCode,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::{
    is_timed_out, is_zip_slip_path, make_item, protect_bytes_with_depth, sha256_hex,
    ReportCollector,
};

fn is_executable_member(file_type: &str, member_path: &str) -> bool {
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
    let lower = member_path.to_ascii_lowercase();
    const EXEC_EXTS: &[&str] = &[
        ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".hta", ".msi",
        ".pif", ".lnk", ".elf", ".so", ".dylib", ".js", ".jse", ".wsf", ".wsh", ".cpl", ".jar",
        ".apk", ".sh", ".chm", ".iso", ".img", ".vhd", ".reg", ".url", ".scf", ".xll", ".wll",
        ".msc", ".msp", ".mst", ".app", ".command", ".dmg", ".pkg",
    ];
    EXEC_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn manifest_matches_archive(
    existing: &ArchiveManifest,
    rebuilt_entries: &[(String, Vec<u8>)],
    write_placeholders: bool,
) -> bool {
    let actual_set: BTreeSet<String> = rebuilt_entries
        .iter()
        .map(|(p, _)| p.to_ascii_lowercase())
        .collect();
    let mut rebuilt_set: BTreeSet<String> = BTreeSet::new();
    for entry in &existing.rebuilt {
        let lower = entry.filename.to_ascii_lowercase();
        if !rebuilt_set.insert(lower) {
            return false;
        }
    }
    if write_placeholders {
        let mut combined = rebuilt_set;
        for entry in &existing.failed {
            let lower = entry.filename.to_ascii_lowercase();
            if !combined.insert(lower) {
                return false;
            }
        }
        combined == actual_set
    } else {
        rebuilt_set == actual_set
    }
}

fn replace_member_basename(member_path: &str, new_basename: &str) -> String {
    if let Some((dir, _)) = member_path.rsplit_once('/') {
        format!("{dir}/{new_basename}")
    } else {
        new_basename.to_string()
    }
}

/// Normalise an unsafe archive entry path (Zip Slip) into a safe relative path,
/// deterministically deduplicating collisions with `" (1)"`, `" (2)"`, etc.
fn normalise_unsafe_path(raw: &str, seen_lower: &BTreeSet<String>) -> String {
    let cleaned_slashes = raw.replace('\\', "/").replace('\0', "");
    // Strip Windows drive prefix like "C:" or "//server/share"
    let without_drive = if cleaned_slashes.len() >= 2
        && cleaned_slashes.as_bytes()[0].is_ascii_alphabetic()
        && cleaned_slashes.as_bytes()[1] == b':'
    {
        &cleaned_slashes[2..]
    } else {
        &cleaned_slashes
    };

    let segments: Vec<&str> = without_drive
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .collect();

    let base = if segments.is_empty() {
        "unnamed".to_string()
    } else {
        segments.join("/")
    };

    dedup_archive_path(&base, seen_lower)
}

fn dedup_archive_path(candidate: &str, seen_lower: &BTreeSet<String>) -> String {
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

    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        let mut collector = ReportCollector::new();
        collector.record_issue(
            5005,
            "ARCH-CORRUPT",
            "archive.structure",
            safe_name,
            "Unable to parse ZIP archive for recursive CDR",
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
    };

    let max_entries = policy
        .sys
        .max_object_count
        .min(
            policy
                .archive
                .max_files
                .saturating_mul(4)
                .saturating_add(256),
        )
        .max(policy.archive.max_files.saturating_add(1));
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
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_output_lower: BTreeSet<String> = BTreeSet::new();
    let mut rebuilt_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mut manifest = ArchiveManifest::default();
    let mut existing_manifest_entry: Option<(ArchiveManifest, Vec<u8>)> = None;
    let mut total_uncompressed: u64 = 0;
    let mut file_count: usize = 0;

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

        if encrypted {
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

        if is_dir {
            continue;
        }

        // Handle Zip Slip / unsafe entry path per `policy.archive.unsafe_entry_paths`
        let effective_name = if is_zip_slip_path(&orig_name) {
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
        if declared_size > 1_048_576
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
        if total_uncompressed.saturating_add(declared_size) > max_total_bytes {
            collector.record_issue(
                5005,
                "ARCH-ZIPBOMB",
                "archive.structure",
                &effective_name,
                "Aborted recursive archive CDR: total uncompressed byte limit exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            break;
        }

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

        let mut member_bytes = Vec::new();
        let remaining_total = max_total_bytes.saturating_sub(total_uncompressed);
        let effective_cap = max_stream_bytes.min(remaining_total);
        let read_limit = effective_cap.saturating_add(1);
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
        let actual_size = member_bytes.len() as u64;
        if actual_size > max_stream_bytes
            || total_uncompressed.saturating_add(actual_size) > max_total_bytes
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
        if actual_size > 1_048_576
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
        total_uncompressed = total_uncompressed.saturating_add(actual_size);

        // Tentatively capture root `manifest.json` from a prior Gantry CDR run; validated after loop
        // against actual archive entries so attacker-forged manifests are never blindly trusted.
        if effective_lower == "manifest.json" {
            if let Ok(parsed_manifest) = serde_json::from_slice::<ArchiveManifest>(&member_bytes) {
                existing_manifest_entry = Some((parsed_manifest, member_bytes));
                continue;
            }
            // Non-ArchiveManifest `manifest.json`: count toward `max_files` and process normally.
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

        let ident = identify_bytes_with_name(&member_bytes, Some(&effective_name));

        if is_executable_member(&ident.file_type, &effective_name) {
            match policy.archive.strip_executables {
                PolicyAction::Sanitise => {
                    collector.modified = true;
                    let reason = format!(
                        "Executable archive member stripped by policy ({})",
                        ident.file_type
                    );
                    collector.sanitisation_items.push(make_item(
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
                    });
                    if policy.archive.write_placeholders {
                        let ph_name = dedup_archive_path(
                            &format!("{effective_name}.txt"),
                            &seen_output_lower,
                        );
                        seen_output_lower.insert(ph_name.to_ascii_lowercase());
                        let ph_bytes =
                            make_placeholder_content(&orig_name, CdrOutcome::Sanitised, &reason);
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
                    collector.issue_items.push(make_item(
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
                            collector.sanitisation_items.push(make_item(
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
                                rebuilt_entries.push((ph_name.clone(), ph_bytes));
                                manifest.failed.push(ArchiveManifestEntry {
                                    filename: ph_name,
                                    original_filename: orig_name,
                                    outcome: CdrOutcome::Disallowed,
                                    reason: Some(reason),
                                });
                            }
                        }
                        PolicyAction::Allow => {
                            let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                            seen_output_lower.insert(out_name.to_ascii_lowercase());
                            rebuilt_entries.push((out_name.clone(), member_bytes));
                            manifest.rebuilt.push(ArchiveManifestEntry {
                                filename: out_name,
                                original_filename: orig_name,
                                outcome: CdrOutcome::Clean,
                                reason: None,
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
                    });
                    let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                    seen_output_lower.insert(out_name.to_ascii_lowercase());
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

        let (child_report, child_bytes_opt) = protect_bytes_with_depth(
            &member_bytes,
            &ident.file_type,
            &effective_name,
            policy,
            depth + 1,
            nested_archives,
            started,
        );

        archive_members.push(ArchiveMemberReport {
            path: effective_name.clone(),
            file_type: ident.file_type.clone(),
            engine: child_report.engine.clone(),
            outcome: child_report.outcome,
            sanitised_count: child_report.sanitisation_items.len(),
            issue_count: child_report.issue_items.len(),
        });

        for nested in child_report.archive_members {
            archive_members.push(ArchiveMemberReport {
                path: format!("{effective_name}/{}", nested.path),
                file_type: nested.file_type,
                engine: nested.engine,
                outcome: nested.outcome,
                sanitised_count: nested.sanitised_count,
                issue_count: nested.issue_count,
            });
        }

        for mut item in child_report.sanitisation_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.sanitisation_items.push(item);
        }
        for mut item in child_report.allowed_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.allowed_items.push(item);
        }
        for mut item in child_report.remedy_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.remedy_items.push(item);
        }
        for mut item in child_report.issue_items {
            item.location = format!("{effective_name}::{}", item.location);
            collector.issue_items.push(item);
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
                    collector.sanitisation_items.push(make_item(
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
                rebuilt_entries.push((updated_path.clone(), out_member));
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: updated_path,
                    original_filename: orig_name,
                    outcome: CdrOutcome::Sanitised,
                    reason: None,
                });
            }
            CdrOutcome::Clean | CdrOutcome::Unsupported => {
                let out_name = dedup_archive_path(&effective_name, &seen_output_lower);
                seen_output_lower.insert(out_name.to_ascii_lowercase());
                rebuilt_entries.push((out_name.clone(), member_bytes));
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: out_name,
                    original_filename: orig_name,
                    outcome: child_report.outcome,
                    reason: None,
                });
            }
        }
    }

    collector.content_items.push(make_item(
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

    if let Some((ref existing, _)) = existing_manifest_entry {
        if !collector.disallowed
            && !manifest_matches_archive(
                existing,
                &rebuilt_entries,
                policy.archive.write_placeholders,
            )
        {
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
    }

    if collector.disallowed {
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

    if !collector.modified {
        let report_manifest = if let Some((existing, _)) = existing_manifest_entry {
            Some(existing)
        } else {
            Some(manifest)
        };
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
                archive_members,
                report_manifest,
            ),
            Some(bytes.to_vec()),
        );
    }

    // Write `manifest.json` into rebuilt archive when enabled
    if policy.archive.write_manifest {
        if let Ok(manifest_json) = serde_json::to_vec_pretty(&manifest) {
            rebuilt_entries.push(("manifest.json".to_string(), manifest_json));
            collector.content_items.push(make_item(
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

    // Repack clean reconstructed ZIP container
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (member_path, data) in &rebuilt_entries {
            if zw.start_file(member_path, opts).is_ok() {
                let _ = zw.write_all(data);
            }
        }
        let _ = zw.finish();
    }
    let out_zip = out_cursor.into_inner();
    let sanitized_sha256 = sha256_hex(&out_zip);

    let report = collector.into_report(
        CdrOutcome::Sanitised,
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
        Some(manifest),
    );
    (report, Some(out_zip))
}
