//! Pure-Rust OLE2 / Compound File Binary (`[MS-CFB]`) Content Disarm & Reconstruction engine
//! (`ole2-cdr`) covering legacy Microsoft Office `.doc`, `.xls`, `.ppt` and Outlook `.msg` files.
//!
//! Security guarantees:
//! - Parses the CFB directory/FAT via pure-Rust `cfb` (fails closed on malformed/truncated CFB).
//! - Blocks encrypted Office CFB containers (`EncryptedPackage`, `EncryptionInfo`, Word FIB
//!   `fEncrypted` bit) fail-closed with `ProcessingResultCode::PasswordProtectedDocument` (15).
//! - Strips VBA macro storages/streams (`Macros`, `_VBA_PROJECT_CUR`, `VBA`), embedded OLE
//!   objects (`ObjectPool`, `MBD*`, `\x01Ole10Native`, `Package`), and PII metadata streams
//!   (`\x05SummaryInformation`, `\x05DocumentSummaryInformation`).
//! - For Outlook `.msg` files (`__substg1.0_*`), sanitizes HTML body streams via `html_svg` CDR
//!   and recursively runs Gantry CDR on every embedded attachment stream (`__attach_version1.0_*`).
//! - Rebuilds a brand-new `cfb::CompoundFile` from scratch copying ONLY surviving streams,
//!   destroying all deleted-sector slack space, unallocated FAT chains, and trailing polyglots.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use cfb::CompoundFile;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::html_svg::protect_html_svg;
use super::{is_timed_out, make_item, protect_bytes_with_budget, sha256_hex, ReportCollector};

pub(crate) const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

pub(crate) fn is_ole2_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == OLE2_MAGIC
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ole2Kind {
    Word,
    Excel,
    PowerPoint,
    OutlookMsg,
    Generic,
}

impl Ole2Kind {
    const fn mime(self) -> &'static str {
        match self {
            Self::Word => "application/msword",
            Self::Excel => "application/vnd.ms-excel",
            Self::PowerPoint => "application/vnd.ms-powerpoint",
            Self::OutlookMsg => "application/vnd.ms-outlook",
            Self::Generic => "application/x-ole-storage",
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fail_ole2(
    collector: ReportCollector,
    policy: &CdrPolicy,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    mime: &str,
    orig_len: usize,
    original_sha256: &str,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    (
        collector.into_report(
            CdrOutcome::Disallowed,
            policy,
            "ole2-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            mime.to_string(),
            orig_len,
            0,
            original_sha256,
            String::new(),
            "signature match",
            started,
            Vec::new(),
            None,
        ),
        None,
    )
}

fn is_vba_path(path_lower: &str) -> bool {
    let segs: Vec<&str> = path_lower.split('/').filter(|s| !s.is_empty()).collect();
    segs.iter().any(|&s| {
        matches!(
            s,
            "macros"
                | "_vba_project_cur"
                | "vba"
                | "_vba_project"
                | "project"
                | "projectwm"
                | "vba_project"
        ) || s.starts_with("_vba_")
    })
}

fn is_embedded_ole_path(path_lower: &str) -> bool {
    let segs: Vec<&str> = path_lower.split('/').filter(|s| !s.is_empty()).collect();
    segs.iter().any(|&s| {
        s == "objectpool"
            || s.starts_with("mbd")
            || s.contains("ole10native")
            || s == "package"
            || s == "ocxname"
            || s == "ctls"
    })
}

/// Walk `(type, payload range)` records of a BIFF workbook stream.
fn biff_records(stream: &[u8]) -> impl Iterator<Item = (u16, std::ops::Range<usize>)> + '_ {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        let head = stream.get(pos..pos + 4)?;
        let kind = u16::from_le_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let start = pos + 4;
        let end = start.checked_add(len).filter(|&e| e <= stream.len())?;
        pos = end;
        Some((kind, start..end))
    })
}

const BIFF_FILEPASS: u16 = 0x002F;
const BIFF_BOUNDSHEET: u16 = 0x0085;

/// Excel 4.0 macro sheets live inside the workbook stream, not in a VBA storage. `BOUNDSHEET`
/// byte 5 gives the sheet type: 1 is a macro sheet, 6 a VBA module.
fn has_excel4_macro_sheet(workbook: &[u8]) -> bool {
    biff_records(workbook).any(|(kind, range)| {
        kind == BIFF_BOUNDSHEET && matches!(workbook[range].get(5), Some(1 | 6))
    })
}

const PPT_EX_OLE_OBJ_STG: u16 = 0x1011;

/// Zero the payload of every top-level `ExOleObjStg` record. PowerPoint keeps VBA projects and
/// embedded objects there, inside its main stream. Lengths stay the same, so the offsets in the
/// persist directory remain valid. Returns how many were cleared.
fn blank_ppt_object_storages(stream: &mut [u8]) -> u32 {
    let mut pos = 0usize;
    let mut blanked = 0u32;
    while let Some(head) = stream.get(pos..pos + 8) {
        let kind = u16::from_le_bytes([head[2], head[3]]);
        let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let start = pos + 8;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        let end = end.min(stream.len());
        if kind == PPT_EX_OLE_OBJ_STG && stream[start..end].iter().any(|&b| b != 0) {
            stream[start..end].fill(0);
            blanked += 1;
        }
        pos = end;
    }
    blanked
}

const LZFU_DICTIONARY: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
const LZFU_COMPRESSED: u32 = 0x7546_5A4C;
const LZFU_UNCOMPRESSED: u32 = 0x414C_454D;

/// Decode an Outlook `PidTagRtfCompressed` stream (MS-OXRTFCP).
pub(crate) fn decode_compressed_rtf(data: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let word = |at: usize| {
        data.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let raw_size = word(4)? as usize;
    let kind = word(8)?;
    let body = data.get(16..)?;
    if raw_size > max_bytes {
        return None;
    }
    if kind == LZFU_UNCOMPRESSED {
        return body.get(..raw_size).map(<[u8]>::to_vec);
    }
    if kind != LZFU_COMPRESSED {
        return None;
    }
    let mut dict = [b' '; 4096];
    dict[..LZFU_DICTIONARY.len()].copy_from_slice(LZFU_DICTIONARY);
    let mut write_at = LZFU_DICTIONARY.len();
    let mut out = Vec::with_capacity(raw_size);
    let mut input = body.iter().copied();
    'runs: while let Some(control) = input.next() {
        for bit in 0..8 {
            if control >> bit & 1 == 0 {
                let Some(b) = input.next() else {
                    break 'runs;
                };
                out.push(b);
                dict[write_at] = b;
                write_at = (write_at + 1) % 4096;
            } else {
                let (Some(hi), Some(lo)) = (input.next(), input.next()) else {
                    break 'runs;
                };
                let reference = u16::from_be_bytes([hi, lo]);
                let mut read_at = usize::from(reference >> 4);
                if read_at == write_at {
                    break 'runs;
                }
                for _ in 0..usize::from(reference & 0x0F) + 2 {
                    let b = dict[read_at];
                    out.push(b);
                    dict[write_at] = b;
                    read_at = (read_at + 1) % 4096;
                    write_at = (write_at + 1) % 4096;
                }
            }
            if out.len() > raw_size {
                break 'runs;
            }
        }
    }
    out.truncate(raw_size);
    Some(out)
}

fn encode_uncompressed_rtf(rtf: &[u8]) -> Vec<u8> {
    let raw = rtf.len() as u32;
    let mut out = Vec::with_capacity(rtf.len() + 16);
    out.extend_from_slice(&(raw + 12).to_le_bytes());
    out.extend_from_slice(&raw.to_le_bytes());
    out.extend_from_slice(&LZFU_UNCOMPRESSED.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(rtf);
    out
}

/// Every attachment storage in a `.msg`, including those of messages attached to it, as path
/// prefixes in the archive's own spelling.
fn msg_attachment_prefixes<'a>(paths: impl Iterator<Item = &'a String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for path in paths {
        let mut prefix = String::new();
        for seg in path.trim_start_matches('/').split('/') {
            prefix.push('/');
            prefix.push_str(seg);
            if seg.to_ascii_lowercase().starts_with("__attach_version1.0_") {
                out.insert(prefix.clone());
            }
        }
    }
    out
}

fn is_metadata_stream(path_lower: &str) -> bool {
    let leaf = path_lower.rsplit('/').next().unwrap_or(path_lower);
    leaf.ends_with("summaryinformation") || leaf.ends_with("documentsummaryinformation")
}

fn decode_utf16le_lossy(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Check Word Binary Format FIB (`WordDocument` stream bytes 10..12) `fEncrypted` flag (bit 0x0100).
fn word_stream_is_encrypted(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    let w_ident = u16::from_le_bytes([data[0], data[1]]);
    if w_ident != 0xA5EC && w_ident != 0xA5DC {
        return false;
    }
    let flags = u16::from_le_bytes([data[10], data[11]]);
    (flags & 0x0100) != 0
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_ole2_with_budget(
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
    let mut collector = ReportCollector::new();

    let mut comp = match CompoundFile::open(Cursor::new(bytes)) {
        Ok(c) => c,
        Err(err) => {
            collector.record_issue(
                2011,
                "OLE2-MALFORMED",
                "ooxml.structure",
                safe_name,
                format!("Failed to parse OLE2/CFB compound document (fail-closed): {err}"),
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                "application/x-ole-storage",
                bytes.len(),
                original_sha256,
                started,
            );
        }
    };

    // Detect OLE2 kind and walk all entries (bounded by max_object_count)
    let mut storage_paths: BTreeSet<String> = BTreeSet::new();
    let mut stream_paths: Vec<String> = Vec::new();
    let mut has_encrypted_pkg = false;
    let mut is_word = false;
    let mut is_excel = false;
    let mut is_ppt = false;
    let mut is_msg = false;

    for entry in comp.walk() {
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                "OLE2 CDR timed out",
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                "application/x-ole-storage",
                bytes.len(),
                original_sha256,
                started,
            );
        }
        let path_str = entry.path().to_string_lossy().replace('\\', "/");
        if path_str == "/" || path_str.is_empty() {
            continue;
        }
        let lower = path_str.to_ascii_lowercase();
        let leaf = lower.rsplit('/').next().unwrap_or(&lower);
        if leaf == "encryptedpackage" || leaf == "encryptioninfo" {
            has_encrypted_pkg = true;
        }
        if leaf == "worddocument" {
            is_word = true;
        } else if leaf == "workbook" || leaf == "book" {
            is_excel = true;
        } else if leaf == "powerpoint document" {
            is_ppt = true;
        } else if leaf.starts_with("__substg1.0_") || leaf.starts_with("__properties_version1.0") {
            is_msg = true;
        }

        if entry.is_storage() {
            storage_paths.insert(path_str);
        } else if entry.is_stream() {
            stream_paths.push(path_str);
        }
        if storage_paths.len() + stream_paths.len() > policy.sys.max_object_count {
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                safe_name,
                format!(
                    "OLE2 entry count exceeded policy limit ({})",
                    policy.sys.max_object_count
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                "application/x-ole-storage",
                bytes.len(),
                original_sha256,
                started,
            );
        }
    }

    let kind = if is_msg {
        Ole2Kind::OutlookMsg
    } else if is_word {
        Ole2Kind::Word
    } else if is_excel {
        Ole2Kind::Excel
    } else if is_ppt {
        Ole2Kind::PowerPoint
    } else {
        Ole2Kind::Generic
    };

    if has_encrypted_pkg {
        collector.record_issue(
            1011,
            "OLE2-ENCRYPTED",
            "ooxml.structure",
            safe_name,
            "Encrypted OLE2 / password-protected Office document blocked",
            "high",
            ProcessingResultCode::PasswordProtectedDocument,
        );
        return fail_ole2(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            kind.mime(),
            bytes.len(),
            original_sha256,
            started,
        );
    }

    // Read all streams into bounded memory map
    let max_total = policy.archive.max_uncompressed_bytes;
    let mut raw_streams: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for path in &stream_paths {
        let mut s = match comp.open_stream(path) {
            Ok(s) => s,
            Err(err) => {
                collector.record_issue(
                    2011,
                    "OLE2-MALFORMED",
                    "ooxml.structure",
                    path,
                    format!("Failed to open OLE2 stream '{path}': {err}"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_ole2(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    kind.mime(),
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
        };
        let remaining = max_total.saturating_sub(*shared_uncompressed);
        let read_cap = remaining.min(policy.sys.max_stream_bytes).saturating_add(1);
        let mut buf = Vec::new();
        if s.by_ref().take(read_cap).read_to_end(&mut buf).is_err() {
            collector.record_issue(
                2011,
                "OLE2-MALFORMED",
                "ooxml.structure",
                path,
                format!("Failed to read OLE2 stream '{path}'"),
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                kind.mime(),
                bytes.len(),
                original_sha256,
                started,
            );
        }
        *shared_uncompressed = shared_uncompressed.saturating_add(buf.len() as u64);
        if *shared_uncompressed > max_total || buf.len() as u64 > policy.sys.max_stream_bytes {
            collector.record_issue(
                9003,
                "SYS-STREAMBOMB",
                "sys.limits",
                path,
                "OLE2 stream bytes exceeded policy safety limit",
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                kind.mime(),
                bytes.len(),
                original_sha256,
                started,
            );
        }
        if path.eq_ignore_ascii_case("/WordDocument") && word_stream_is_encrypted(&buf) {
            collector.record_issue(
                1011,
                "OLE2-ENCRYPTED",
                "ooxml.structure",
                path,
                "Encrypted Word binary document (FIB fEncrypted=1) blocked",
                "high",
                ProcessingResultCode::PasswordProtectedDocument,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                kind.mime(),
                bytes.len(),
                original_sha256,
                started,
            );
        }
        raw_streams.insert(path.clone(), buf);
    }

    collector.object_count = raw_streams.len().max(1);

    // Filter & sanitize streams
    let mut kept_streams: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut dropped_attach_prefixes: BTreeSet<String> = BTreeSet::new();

    // First pass for `.msg` attachments: identify `__attach_version1.0_*` storages and run recursive CDR
    if kind == Ole2Kind::OutlookMsg {
        let attach_prefixes = msg_attachment_prefixes(raw_streams.keys());
        for prefix in attach_prefixes {
            // Stream names are matched without regard to case, as OLE2 itself does.
            let find = |leaf: &str| {
                let wanted = format!("{prefix}/{leaf}");
                raw_streams
                    .keys()
                    .find(|p| p.eq_ignore_ascii_case(&wanted))
                    .cloned()
            };
            let text = |leaf: &str| {
                find(leaf).and_then(|p| raw_streams.get(&p)).map(|b| {
                    if leaf.ends_with("001F") {
                        decode_utf16le_lossy(b)
                    } else {
                        String::from_utf8_lossy(b)
                            .trim_end_matches('\0')
                            .to_string()
                    }
                })
            };
            let att_name = [
                "__substg1.0_3707001F",
                "__substg1.0_3707001E",
                "__substg1.0_3704001F",
                "__substg1.0_3704001E",
            ]
            .into_iter()
            .filter_map(text)
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| "attachment.bin".to_string());
            let data_path = find("__substg1.0_37010102").unwrap_or_default();

            if let Some(att_bytes) = raw_streams.get(&data_path).cloned() {
                let ident = identify_bytes_with_name(&att_bytes, Some(&att_name));
                if ident.file_type.starts_with("executable/")
                    || matches!(
                        ident.file_type.as_str(),
                        "shortcut/windows" | "code/powershell" | "code/vbs" | "code/batch"
                    )
                {
                    let strip = collector.apply(
                        policy.archive.strip_executables,
                        5003,
                        "MSG-ATTACH-EXEC",
                        "archive.strip_executables",
                        &att_name,
                        format!(
                            "Stripped executable attachment '{att_name}' ({}) from Outlook .msg",
                            ident.file_type
                        ),
                        "high",
                    );
                    if collector.disallowed {
                        return fail_ole2(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            kind.mime(),
                            bytes.len(),
                            original_sha256,
                            started,
                        );
                    }
                    if strip {
                        dropped_attach_prefixes.insert(prefix);
                        continue;
                    }
                }

                let (sub_rep, sub_out) = protect_bytes_with_budget(
                    &att_bytes,
                    &ident.file_type,
                    &att_name,
                    policy,
                    depth + 1,
                    nested_archives,
                    shared_uncompressed,
                    started,
                );
                match sub_rep.outcome {
                    CdrOutcome::Sanitised => {
                        collector.modified = true;
                        for item in sub_rep.sanitisation_items {
                            collector.push_sanitisation_item(item);
                        }
                        if let Some(rebuilt) = sub_out {
                            raw_streams.insert(data_path, rebuilt);
                        }
                    }
                    CdrOutcome::Clean => {}
                    CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
                        let drop_att = collector.apply(
                            policy.archive.on_disallowed_member,
                            5004,
                            "MSG-ATTACH-DROPPED",
                            "archive.on_disallowed_member",
                            &att_name,
                            format!(
                                "Dropped disallowed/unsupported attachment '{att_name}' from Outlook .msg"
                            ),
                            "high",
                        );
                        if collector.disallowed {
                            return fail_ole2(
                                collector,
                                policy,
                                file_type,
                                original_filename,
                                safe_name,
                                kind.mime(),
                                bytes.len(),
                                original_sha256,
                                started,
                            );
                        }
                        if drop_att {
                            dropped_attach_prefixes.insert(prefix);
                        }
                    }
                }
            }
        }
    }

    for (path, mut data) in raw_streams {
        let lower = path.to_ascii_lowercase();

        if dropped_attach_prefixes
            .iter()
            .any(|pref| path.starts_with(pref))
        {
            continue;
        }

        // 1. Strip VBA macros
        if is_vba_path(&lower) {
            let strip = collector.apply(
                policy.ooxml.macros,
                2001,
                "OLE2-VBA",
                "ooxml.macros",
                &path,
                format!("Stripped VBA macro stream '{path}' from OLE2 container"),
                "high",
            );
            if collector.disallowed {
                return fail_ole2(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    kind.mime(),
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if strip {
                continue;
            }
        }

        // 2. Strip embedded OLE objects / ActiveX controls
        if is_embedded_ole_path(&lower) {
            let strip = collector.apply(
                policy.ooxml.embedded_files,
                2003,
                "OLE2-EMBEDDED",
                "ooxml.embedded_files",
                &path,
                format!("Stripped embedded OLE/ActiveX stream '{path}' from OLE2 container"),
                "high",
            );
            if collector.disallowed {
                return fail_ole2(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    kind.mime(),
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if strip {
                continue;
            }
        }

        // 3. Strip PII SummaryInformation streams
        if is_metadata_stream(&lower) {
            let strip = collector.apply(
                policy.ooxml.metadata,
                2007,
                "OLE2-META",
                "ooxml.metadata",
                &path,
                format!("Stripped OLE2 metadata stream '{path}'"),
                "medium",
            );
            if collector.disallowed {
                return fail_ole2(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    kind.mime(),
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if strip {
                continue;
            }
        }

        // Excel 4.0 macro sheets and PowerPoint object storages sit inside the main stream, so
        // the storage-name checks above cannot see them.
        if kind == Ole2Kind::Excel && matches!(lower.as_str(), "/workbook" | "/book") {
            if biff_records(&data).any(|(k, _)| k == BIFF_FILEPASS) {
                collector.record_issue(
                    1011,
                    "OLE2-ENCRYPTED",
                    "ooxml.structure",
                    &path,
                    "Encrypted Excel binary workbook (FILEPASS record) blocked",
                    "high",
                    ProcessingResultCode::PasswordProtectedDocument,
                );
            } else if policy.ooxml.macros != PolicyAction::Allow && has_excel4_macro_sheet(&data) {
                collector.record_issue(
                    2001,
                    "OLE2-XLM",
                    "ooxml.macros",
                    &path,
                    "Excel 4.0 macro sheet or VBA module sheet cannot be removed from a binary workbook; blocked",
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
            }
        }
        if kind == Ole2Kind::PowerPoint && lower == "/powerpoint document" {
            let mut blanked = data.clone();
            let found = blank_ppt_object_storages(&mut blanked);
            if found > 0 {
                let action = if policy.ooxml.macros == PolicyAction::Allow {
                    policy.ooxml.embedded_files
                } else {
                    policy.ooxml.macros
                };
                if collector.apply(
                    action,
                    2003,
                    "OLE2-EMBEDDED",
                    "ooxml.embedded_files",
                    &path,
                    format!(
                        "Cleared {found} VBA/OLE object storage record(s) from PowerPoint stream"
                    ),
                    "high",
                ) {
                    data = blanked;
                }
            }
        }
        // Outlook RTF body
        if kind == Ole2Kind::OutlookMsg && lower.ends_with("__substg1.0_10090102") {
            let max = usize::try_from(policy.sys.max_stream_bytes).unwrap_or(usize::MAX);
            let sanitized = decode_compressed_rtf(&data, max).and_then(|rtf| {
                let sha = sha256_hex(&rtf);
                let (rep, out) = super::csv_rtf::protect_rtf(
                    &rtf,
                    "document/rtf",
                    "body.rtf",
                    "body.rtf",
                    &sha,
                    policy,
                    started,
                );
                out.map(|o| (rep, o))
            });
            match sanitized {
                Some((rep, _)) if rep.outcome == CdrOutcome::Clean => {}
                Some((rep, clean)) => {
                    collector.modified = true;
                    for item in rep.sanitisation_items {
                        collector.push_sanitisation_item(item);
                    }
                    data = encode_uncompressed_rtf(&clean);
                }
                None => {
                    let drop_body = collector.apply(
                        policy.archive.on_disallowed_member,
                        5004,
                        "MSG-RTF-DROPPED",
                        "archive.on_disallowed_member",
                        &path,
                        "Dropped Outlook RTF body that could not be sanitised",
                        "high",
                    );
                    if drop_body && !collector.disallowed {
                        continue;
                    }
                }
            }
        }
        if collector.disallowed {
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                kind.mime(),
                bytes.len(),
                original_sha256,
                started,
            );
        }

        // 4. Outlook .msg HTML body stream (`__substg1.0_10130102` UTF-8/ANSI or `1013001F` UTF-16LE)
        if kind == Ole2Kind::OutlookMsg
            && ["10130102", "1013001f", "1013001e"]
                .iter()
                .any(|id| lower.ends_with(&format!("__substg1.0_{id}")))
        {
            let is_utf16 = lower.ends_with("001f");
            let html_bytes = if is_utf16 {
                decode_utf16le_lossy(&data).into_bytes()
            } else {
                data.clone()
            };
            let sub_sha = sha256_hex(&html_bytes);
            let (html_rep, html_out) = protect_html_svg(
                &html_bytes,
                "code/html",
                "body.html",
                "body.html",
                &sub_sha,
                false,
                "msg html body",
                policy,
                started,
            );
            if html_rep.outcome == CdrOutcome::Disallowed {
                collector.record_issue(
                    3001,
                    "MSG-HTML-BLOCKED",
                    "html.scripts",
                    &path,
                    "Outlook .msg HTML body blocked by HTML CDR policy",
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_ole2(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    kind.mime(),
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if html_rep.outcome == CdrOutcome::Sanitised {
                collector.modified = true;
                for item in html_rep.sanitisation_items {
                    collector.push_sanitisation_item(item);
                }
                if let Some(clean_html) = html_out {
                    data = if is_utf16 {
                        encode_utf16le(&String::from_utf8_lossy(&clean_html))
                    } else {
                        clean_html
                    };
                }
            }
        }

        kept_streams.insert(path, data);
    }

    // Rebuild a fresh CFB container from scratch (eliminating deleted sectors, FAT slack, and trailing polyglots)
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut out_cfb = match CompoundFile::create(&mut out_cursor) {
            Ok(c) => c,
            Err(err) => {
                collector.record_issue(
                    2011,
                    "OLE2-REBUILD-FAIL",
                    "ooxml.structure",
                    safe_name,
                    format!("Failed to initialize rebuilt OLE2 container: {err}"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_ole2(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    kind.mime(),
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
        };

        let epoch = std::time::UNIX_EPOCH;
        let _ = out_cfb.set_created_time("/", epoch);
        let _ = out_cfb.set_modified_time("/", epoch);

        let mut created_storages: BTreeSet<String> = BTreeSet::new();
        for (path, data) in &kept_streams {
            // Ensure parent storages exist with deterministic zeroed timestamps
            let pb = PathBuf::from(path);
            if let Some(parent) = pb.parent() {
                let p_str = parent.to_string_lossy().replace('\\', "/");
                if p_str != "/" && !p_str.is_empty() && created_storages.insert(p_str.clone()) {
                    let _ = out_cfb.create_storage_all(&p_str);
                    let mut cur_path = String::new();
                    for seg in p_str.trim_start_matches('/').split('/') {
                        cur_path.push('/');
                        cur_path.push_str(seg);
                        let _ = out_cfb.set_created_time(&cur_path, epoch);
                        let _ = out_cfb.set_modified_time(&cur_path, epoch);
                    }
                }
            }
            match out_cfb.create_stream(path) {
                Ok(mut s) => {
                    if s.write_all(data).is_err() {
                        collector.record_issue(
                            2011,
                            "OLE2-REBUILD-FAIL",
                            "ooxml.structure",
                            path,
                            "Failed writing stream to rebuilt OLE2 container",
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        return fail_ole2(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            kind.mime(),
                            bytes.len(),
                            original_sha256,
                            started,
                        );
                    }
                }
                Err(err) => {
                    collector.record_issue(
                        2011,
                        "OLE2-REBUILD-FAIL",
                        "ooxml.structure",
                        path,
                        format!("Failed creating stream '{path}' in rebuilt OLE2: {err}"),
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    return fail_ole2(
                        collector,
                        policy,
                        file_type,
                        original_filename,
                        safe_name,
                        kind.mime(),
                        bytes.len(),
                        original_sha256,
                        started,
                    );
                }
            }
        }
        if out_cfb.flush().is_err() {
            collector.record_issue(
                2011,
                "OLE2-REBUILD-FAIL",
                "ooxml.structure",
                safe_name,
                "Failed flushing rebuilt OLE2 container",
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_ole2(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                kind.mime(),
                bytes.len(),
                original_sha256,
                started,
            );
        }
    }

    if kind == Ole2Kind::Generic {
        // An installer (`.msi`), a Visio drawing or any other OLE2 format: nothing here knows
        // where its active content is, so it cannot be called clean.
        return (
            collector.into_report(
                CdrOutcome::Unsupported,
                policy,
                "ole2-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                kind.mime().to_string(),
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

    let out_bytes = out_cursor.into_inner();
    let outcome = if collector.modified {
        collector.push_remedy_item(make_item(
            2015,
            "OLE2-REBUILT",
            "ooxml.structure",
            safe_name,
            "Rebuilt clean OLE2/CFB compound document with zero orphaned sectors",
            "low",
            "remedied",
            1,
        ));
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let out_sha = sha256_hex(&out_bytes);
    (
        collector.into_report(
            outcome,
            policy,
            "ole2-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            kind.mime().to_string(),
            bytes.len(),
            out_bytes.len(),
            original_sha256,
            out_sha,
            "signature match",
            started,
            Vec::new(),
            None,
        ),
        Some(out_bytes),
    )
}
