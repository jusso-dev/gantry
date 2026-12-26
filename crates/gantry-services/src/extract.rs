use std::collections::{BTreeMap, HashSet};
use std::io::{Cursor, Read};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use base64::Engine as _;
use bzip2::bufread::BzDecoder;
use flate2::bufread::GzDecoder;
use gantry_identify::{identify_bytes_with_name, identify_closed_container, open_zip_validated};
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cdr::{extract_mime_parts, largest_file, preceded_document, MimePartKind};
use crate::disk_image::{iso_files, onenote_files};
use crate::pdf_extras::{open_pdf, pdf_scripts, readable_attachments, unlock_pdf, OpenedPdf};
use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};
use crate::shortcuts::{read_lnk, MIN_APPENDED};

const SERVICE_NAME: &str = "Extract";
const SERVICE_VERSION: &str = "0.1.0";

/// Default maximum number of children extracted from a single container.
const DEFAULT_MAX_EXTRACTED: usize = 50;
/// Files that are taken out of one file at most, whatever the settings say.
const MOST_INSIDE: usize = gantry_models::MOST_EXTRACTED as usize;
/// Maximum total archive entries inspected per container to prevent O(entries) CPU/memory DoS.
const MAX_INSPECTED_ENTRIES: usize = 10_000;
/// The XML of a document is passed on in files of about this size.
const JOINED_SIZE: usize = 16 << 20;
/// Maximum summary rows and `file.name.extracted` tags recorded per container.
const MAX_SUMMARY_ROWS: usize = 200;
/// Maximum number of candidate passwords tried against encrypted archives.
const MAX_PASSWORDS: usize = 32;
/// Maximum byte length of a single candidate password.
const MAX_PASSWORD_BYTES: usize = 256;
/// Maximum cumulative decryption attempts across all encrypted entries in a single archive.
const MAX_DECRYPT_ATTEMPTS: usize = 128;
/// Compression ratio threshold above which large expansions are treated as archive bombs.
const MAX_COMPRESSION_RATIO: f64 = 100.0;
/// Expanded size from which the ratio counts. Ordinary logs and tables that repeat themselves reach
/// high ratios too, and what is smaller than this can simply be unpacked and scanned.
const BOMB_MIN_EXPANDED_BYTES: usize = 25 << 20;
/// Most bytes read from a compressed TAR, including members that are passed over.
const MAX_TAR_STREAM: u64 = 512 * 1024 * 1024;

const DEFAULT_PASSWORDS: &[&str] = &[
    "infected",
    "malware",
    "password",
    "virus",
    "1234",
    "123456",
    "infected123",
    "pass",
];

#[derive(Debug, Serialize)]
struct MemberRow {
    name: String,
    size: usize,
    file_type: String,
    sha256: String,
    status: String,
}

/// The largest file that is taken out of another one, which is also the largest that Gantry takes.
fn largest_member() -> usize {
    largest_file().max(25 << 20)
}

/// The most that is taken out of one file.
fn most_extracted() -> usize {
    2 * largest_member()
}

#[derive(Default)]
struct ExtractState {
    rows: Vec<MemberRow>,
    total_extracted_bytes: usize,
    total_decompressed_bytes: usize,
    extracted_count: usize,
    encrypted_detected: bool,
    password_used: Option<String>,
    bomb_detected: bool,
    bomb_details: Vec<String>,
    malformed_warnings: Vec<String>,
    executables_found: Vec<String>,
    path_traversals: Vec<String>,
    container_format: String,
    /// Why some content was not extracted. It then reached no scanner, so the scan is incomplete.
    not_inspected: Option<String>,
}

impl ExtractState {
    fn note_not_inspected(&mut self, reason: impl Into<String>) {
        if self.not_inspected.is_none() {
            self.not_inspected = Some(reason.into());
        }
    }

    /// Pass over a member that is too large to inspect. That is no sign of an attack in itself.
    fn pass_over_large(&mut self, name: String, size: usize) {
        self.note_not_inspected(format!(
            "'{name}' is larger than the {} MiB that can be inspected",
            largest_member() / (1024 * 1024)
        ));
        self.push_row(MemberRow {
            name,
            size,
            file_type: "unknown".to_string(),
            sha256: String::new(),
            status: "skipped (size limit)".to_string(),
        });
    }

    /// True once a limit stops extraction, recording that members remain.
    fn limit_reached(&mut self, max_extracted: usize) -> bool {
        if self.extracted_count >= max_extracted {
            self.note_not_inspected(format!(
                "archive holds more than the {max_extracted} files that may be extracted"
            ));
            true
        } else if self.remaining_decompression_budget() == 0 {
            self.note_not_inspected("archive exceeded the decompression budget");
            true
        } else {
            false
        }
    }

    fn push_row(&mut self, row: MemberRow) {
        if self.rows.len() < MAX_SUMMARY_ROWS {
            self.rows.push(row);
        }
    }

    fn remaining_decompression_budget(&self) -> usize {
        most_extracted().saturating_sub(self.total_decompressed_bytes)
    }

    fn charge_decompressed(&mut self, bytes: usize) {
        self.total_decompressed_bytes = self.total_decompressed_bytes.saturating_add(bytes);
    }
}

struct ExtractParams {
    file_name: String,
    file_type: String,
    max_extracted: usize,
    can_extract_more: bool,
    passwords: Vec<String>,
    /// Between the folders in the name of a file. An analysis puts each file in the same folder.
    between_folders: &'static str,
}

/// Extract-stage service unpacking ZIP, GZIP, TAR, TAR.GZ archives and embedded Base64/PE payloads.
#[derive(Debug, Default, Clone)]
pub struct ExtractService;

impl ExtractService {
    pub fn new() -> Self {
        Self
    }
}

fn sanitize_member_name(raw: &str, params: &ExtractParams) -> (String, bool) {
    let normalized = raw.replace('\\', "/");
    let mut traversal = normalized.starts_with('/');
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            traversal = true;
            continue;
        }
        parts.push(seg);
    }
    let clean = if parts.is_empty() {
        "extracted_member.bin".to_string()
    } else {
        parts.join(params.between_folders)
    };
    (clean, traversal)
}

fn is_executable_member(name: &str, file_type: &str) -> bool {
    if file_type.starts_with("executable/") {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    [
        ".exe", ".dll", ".scr", ".com", ".cpl", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".hta", ".wsf", ".elf", ".so", ".sh", ".jar", ".apk",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn collect_passwords(req: &ServiceRequest) -> Vec<String> {
    let mut pwds = Vec::with_capacity(MAX_PASSWORDS);
    let mut seen: HashSet<String> = HashSet::with_capacity(MAX_PASSWORDS);

    let mut push_pwd = |s: &str| -> bool {
        if pwds.len() >= MAX_PASSWORDS {
            return false;
        }
        if s.is_empty() || s.len() > MAX_PASSWORD_BYTES {
            return true;
        }
        if seen.insert(s.to_string()) {
            pwds.push(s.to_string());
        }
        pwds.len() < MAX_PASSWORDS
    };

    if let Some(p) = req.param_str("password") {
        let _ = push_pwd(p);
    }
    if let Some(arr) = req.temp_data.get("passwords").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(s) = v.as_str() {
                if !push_pwd(s) {
                    break;
                }
            }
        }
    }
    for &p in DEFAULT_PASSWORDS {
        if !push_pwd(p) {
            break;
        }
    }
    pwds
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let limit = (max_bytes + 1) as u64;
    reader.by_ref().take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

fn record_extracted_member(
    state: &mut ExtractState,
    out: &mut ResultBuilder,
    params: &ExtractParams,
    name: String,
    data: Vec<u8>,
    description: String,
) {
    let file_type = record_part(state, out, params, name.clone(), data, description);
    if let Some(file_type) = file_type.filter(|kind| is_executable_member(&name, kind)) {
        state
            .executables_found
            .push(format!("{name} ({file_type})"));
    }
}

/// Hand something on to be analysed as a file of its own. Returns its type, unless a limit stopped
/// it.
fn record_part(
    state: &mut ExtractState,
    out: &mut ResultBuilder,
    params: &ExtractParams,
    name: String,
    data: Vec<u8>,
    description: String,
) -> Option<String> {
    if data.is_empty() {
        state.push_row(MemberRow {
            name,
            size: 0,
            file_type: "empty".to_string(),
            sha256: sha256_hex(&[]),
            status: "skipped (empty)".to_string(),
        });
        return None;
    }

    if state.extracted_count >= params.max_extracted {
        state.push_row(MemberRow {
            name,
            size: data.len(),
            file_type: "unknown".to_string(),
            sha256: String::new(),
            status: "skipped (max_extracted)".to_string(),
        });
        state.limit_reached(params.max_extracted);
        return None;
    }

    if state.total_extracted_bytes.saturating_add(data.len()) > most_extracted() {
        state.note_not_inspected("archive exceeded the decompression budget");
        state.push_row(MemberRow {
            name,
            size: data.len(),
            file_type: "unknown".to_string(),
            sha256: String::new(),
            status: "skipped (total size limit)".to_string(),
        });
        return None;
    }

    let ident = identify_bytes_with_name(&data, Some(&name));

    state.total_extracted_bytes = state.total_extracted_bytes.saturating_add(data.len());
    state.extracted_count += 1;

    let status = if params.can_extract_more {
        out.add_extracted(name.clone(), data, description);
        "extracted".to_string()
    } else {
        state.note_not_inspected("archive nesting exceeds the depth limit");
        "inspected (max_depth)".to_string()
    };

    state.push_row(MemberRow {
        name,
        size: ident.size as usize,
        file_type: ident.file_type.clone(),
        sha256: ident.sha256,
        status,
    });
    Some(ident.file_type)
}

/// Unpack the files attached to a PDF and its scripts. If it needs a password, pass on a copy that
/// needs none, and leave the rest to when that is analysed.
fn extract_pdf(
    pdf: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let doc = match open_pdf(pdf) {
        OpenedPdf::Readable(doc) => doc,
        OpenedPdf::Encrypted => {
            state.container_format = "PDF".to_string();
            state.encrypted_detected = true;
            let unlocked = params
                .passwords
                .iter()
                .find_map(|password| Some((password, unlock_pdf(pdf, password)?)));
            let Some((password, copy)) = unlocked else {
                state.note_not_inspected("the PDF is encrypted, and no known password opens it");
                return;
            };
            state.password_used = Some(password.clone());
            let description = format!("Copy of {} without its password", params.file_name);
            record_part(
                state,
                out,
                params,
                params.file_name.clone(),
                copy,
                description,
            );
            return;
        }
        OpenedPdf::Damaged => {
            // Other types of files can mention the start of a PDF.
            if params.file_type == "document/pdf" {
                state.note_not_inspected("the PDF is damaged and could not be opened");
            }
            return;
        }
    };

    let (files, problem) = readable_attachments(&doc, most_extracted());
    if let Some(problem) = problem {
        state.note_not_inspected(problem);
    }
    let scripts = pdf_scripts(&doc, largest_member()).unwrap_or_else(|problem| {
        state.note_not_inspected(problem);
        String::new()
    });
    if files.is_empty() && scripts.is_empty() {
        return;
    }
    state.container_format = "PDF".to_string();
    if !scripts.is_empty() {
        let description = format!("Scripts in {}", params.file_name);
        let (name, scripts) = ("scripts.js".to_string(), scripts.into_bytes());
        record_part(state, out, params, name, scripts, description);
    }
    for file in files {
        if state.limit_reached(params.max_extracted) {
            break;
        }
        let (name, _) = sanitize_member_name(&file.name, params);
        let description = format!("Attached to {}", params.file_name);
        record_extracted_member(state, out, params, name, file.bytes, description);
    }
}

fn extract_zip(
    data: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let mut archive = match open_zip_validated(data) {
        Ok(a) => a,
        Err(reason) => {
            state.container_format = "ZIP".to_string();
            state
                .malformed_warnings
                .push(format!("ZIP validation rejected archive: {reason}"));
            state.note_not_inspected("the archive could not be opened");
            return;
        }
    };
    state.container_format = "ZIP".to_string();
    let total_entries = archive.len();
    let count = total_entries.min(MAX_INSPECTED_ENTRIES);
    if total_entries > MAX_INSPECTED_ENTRIES {
        state.note_not_inspected(format!(
            "archive holds {total_entries} files, and only {MAX_INSPECTED_ENTRIES} can be inspected"
        ));
    }
    let mut decrypt_attempts: usize = 0;
    // A document has a part of XML for each page, sheet, and list, often thousands. They say little
    // on their own, and looking at each as a file takes minutes, so they are passed on together.
    let is_document = ["[Content_Types].xml", "mimetype"]
        .iter()
        .any(|name| archive.index_for_name(name).is_some());
    let mut joined = Vec::new();

    for i in 0..count {
        if state.bomb_detected || state.limit_reached(params.max_extracted) {
            break;
        }

        // Inspect header metadata first without decompressing
        let (
            raw_name,
            invalid_utf8_name,
            is_dir,
            encrypted,
            unix_mode,
            declared_size,
            compressed_size,
        ) = {
            let Ok(raw) = archive.by_index_raw(i) else {
                state
                    .malformed_warnings
                    .push(format!("ZIP entry #{i} header could not be read"));
                continue;
            };
            let (name, invalid_name) = match raw.name() {
                Ok(n) => (n.into_owned(), false),
                Err(_) => (String::from_utf8_lossy(raw.name_raw()).into_owned(), true),
            };
            (
                name,
                invalid_name,
                raw.is_dir(),
                raw.encrypted(),
                raw.unix_mode(),
                raw.size() as usize,
                raw.compressed_size().max(1) as usize,
            )
        };

        if (unix_mode.unwrap_or(0) & 0o170000) == 0o120000 {
            let (safe_name, _) = sanitize_member_name(&raw_name, params);
            state.path_traversals.push(format!("symlink:{raw_name}"));
            state.push_row(MemberRow {
                name: safe_name,
                size: declared_size,
                file_type: "unknown".to_string(),
                sha256: String::new(),
                status: "skipped (symlink)".to_string(),
            });
            continue;
        }

        if is_dir {
            continue;
        }

        let (safe_name, traversal) = sanitize_member_name(&raw_name, params);
        if traversal {
            state.path_traversals.push(raw_name.clone());
        }
        if invalid_utf8_name {
            state
                .path_traversals
                .push(format!("non_utf8_name:{safe_name}"));
            state.malformed_warnings.push(format!(
                "ZIP entry #{i} had invalid/non-UTF-8 filename; decoded lossily as '{safe_name}'"
            ));
        }

        // Zip-bomb pre-check on declared header sizes
        let declared_ratio = declared_size as f64 / compressed_size as f64;
        if declared_size >= BOMB_MIN_EXPANDED_BYTES && declared_ratio > MAX_COMPRESSION_RATIO {
            state.bomb_detected = true;
            state.bomb_details.push(format!(
                "{safe_name}: declared {declared_size} bytes from {compressed_size} compressed ({declared_ratio:.1}x)"
            ));
            state.push_row(MemberRow {
                name: safe_name,
                size: declared_size,
                file_type: "unknown".to_string(),
                sha256: String::new(),
                status: "blocked (archive bomb)".to_string(),
            });
            break;
        }

        if declared_size > largest_member() {
            state.pass_over_large(safe_name, declared_size);
            continue;
        }

        let remaining_budget = state.remaining_decompression_budget();
        if remaining_budget == 0 {
            state.note_not_inspected("archive exceeded the decompression budget");
            break;
        }
        let read_limit = largest_member().min(remaining_budget);

        let read_result: Option<Result<(Vec<u8>, bool), String>> = if encrypted {
            state.encrypted_detected = true;
            let mut decrypted = None;
            for pwd in &params.passwords {
                if decrypt_attempts >= MAX_DECRYPT_ATTEMPTS
                    || state.remaining_decompression_budget() == 0
                {
                    break;
                }
                decrypt_attempts += 1;
                let attempt_limit = largest_member().min(state.remaining_decompression_budget());
                if attempt_limit == 0 {
                    break;
                }
                match archive.by_index_decrypt(i, pwd.as_bytes()) {
                    Ok(mut file) => match read_bounded(&mut file, attempt_limit) {
                        Ok((buf, exceeded)) => {
                            state.charge_decompressed(buf.len());
                            state.password_used = Some(pwd.clone());
                            decrypted = Some(Ok((buf, exceeded)));
                            break;
                        }
                        Err(_) => {
                            // Wrong ZipCrypto password often surfaces during deflate CRC/read;
                            // charge nominal attempt overhead to bound total work.
                            continue;
                        }
                    },
                    Err(_) => continue,
                }
            }
            decrypted.or_else(|| Some(Err("encrypted (password unknown)".to_string())))
        } else {
            match archive.by_index(i) {
                Ok(mut file) => match read_bounded(&mut file, read_limit) {
                    Ok((buf, exceeded)) => {
                        state.charge_decompressed(buf.len());
                        Some(Ok((buf, exceeded)))
                    }
                    Err(e) => Some(Err(format!("decompression error: {e}"))),
                },
                Err(e) => {
                    let msg = e.to_string();
                    if msg.to_ascii_lowercase().contains("password") {
                        state.encrypted_detected = true;
                        Some(Err("encrypted (password required)".to_string()))
                    } else {
                        Some(Err(format!("unsupported entry: {msg}")))
                    }
                }
            }
        };

        match read_result {
            Some(Ok((member_bytes, exceeded))) => {
                let actual_ratio = member_bytes.len() as f64 / compressed_size as f64;
                // The header gives a size that would have fitted in what is left.
                let is_honest = declared_size > read_limit;
                if exceeded && is_honest && actual_ratio <= MAX_COMPRESSION_RATIO {
                    state.note_not_inspected("archive exceeded the decompression budget");
                    break;
                }
                if exceeded
                    || (member_bytes.len() >= BOMB_MIN_EXPANDED_BYTES
                        && actual_ratio > MAX_COMPRESSION_RATIO)
                {
                    state.bomb_detected = true;
                    state.bomb_details.push(format!(
                        "{safe_name}: expanded >= {} bytes ({actual_ratio:.1}x ratio)",
                        member_bytes.len()
                    ));
                    state.push_row(MemberRow {
                        name: safe_name,
                        size: member_bytes.len(),
                        file_type: "unknown".to_string(),
                        sha256: String::new(),
                        status: "blocked (archive bomb)".to_string(),
                    });
                    break;
                }
                if is_document && is_plain_xml(&raw_name, &member_bytes) {
                    if joined.len() + member_bytes.len() > JOINED_SIZE {
                        record_joined(state, out, params, std::mem::take(&mut joined));
                    }
                    joined.extend(&member_bytes);
                    joined.extend(format!("\n<!-- {safe_name} -->\n").as_bytes());
                    continue;
                }
                let desc = format!("Extracted from ZIP archive ({})", params.file_name);
                record_extracted_member(state, out, params, safe_name, member_bytes, desc);
                if state.bomb_detected {
                    break;
                }
            }
            Some(Err(err_status)) => {
                state.note_not_inspected(format!("'{safe_name}' could not be read: {err_status}"));
                state.push_row(MemberRow {
                    name: safe_name,
                    size: declared_size,
                    file_type: "unknown".to_string(),
                    sha256: String::new(),
                    status: err_status,
                });
            }
            None => {}
        }
    }
    record_joined(state, out, params, joined);
}

/// Whether a part of a document is XML that can be put together with others.
fn is_plain_xml(name: &str, bytes: &[u8]) -> bool {
    let name = name.to_ascii_lowercase();
    let is_named_so = [".xml", ".rels", ".vml", ".rdf"]
        .iter()
        .any(|end| name.ends_with(end));
    is_named_so
        && std::str::from_utf8(bytes).is_ok()
        && identify_bytes_with_name(bytes, Some(&name)).file_type == "code/xml"
}

/// Pass on the XML parts of a document as one file.
fn record_joined(
    state: &mut ExtractState,
    out: &mut ResultBuilder,
    params: &ExtractParams,
    joined: Vec<u8>,
) {
    if joined.is_empty() {
        return;
    }
    let (name, _) = sanitize_member_name(&format!("{}.parts.xml", params.file_name), params);
    let description = format!("The XML parts of {}", params.file_name);
    record_part(state, out, params, name, joined, description);
}

/// Where a TAR says what it is.
const TAR_HEADER_BYTES: usize = 512;

fn is_tar_buffer(data: &[u8]) -> bool {
    data.len() >= 265 && &data[257..262] == b"ustar"
}

fn extract_tar(
    data: impl Read,
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let mut archive = tar::Archive::new(data);
    let Ok(entries) = archive.entries() else {
        return;
    };
    if state.container_format.is_empty() {
        state.container_format = "TAR".to_string();
    }
    for (inspected, entry_res) in entries.enumerate() {
        if inspected >= MAX_INSPECTED_ENTRIES
            || state.bomb_detected
            || state.limit_reached(params.max_extracted)
        {
            if inspected >= MAX_INSPECTED_ENTRIES {
                state.note_not_inspected(format!(
                    "archive holds more than the {MAX_INSPECTED_ENTRIES} files that can be inspected"
                ));
            }
            break;
        }

        let Ok(mut entry) = entry_res else {
            state.malformed_warnings.push(format!(
                "TAR header #{inspected} is corrupt; later entries could not be read"
            ));
            state.note_not_inspected("the TAR archive is damaged and could not be read to the end");
            break;
        };
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let raw_name = entry
                .path()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "tar_symlink".to_string());
            let (safe_name, _) = sanitize_member_name(&raw_name, params);
            state.path_traversals.push(format!("symlink:{raw_name}"));
            state.push_row(MemberRow {
                name: safe_name,
                size: 0,
                file_type: "unknown".to_string(),
                sha256: String::new(),
                status: "skipped (symlink)".to_string(),
            });
            continue;
        }
        if !entry_type.is_file() {
            continue;
        }
        let raw_name = entry
            .path()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "tar_member.bin".to_string());
        let (safe_name, traversal) = sanitize_member_name(&raw_name, params);
        if traversal {
            state.path_traversals.push(raw_name);
        }

        let declared_size = entry.header().size().unwrap_or(0) as usize;
        if declared_size > largest_member() {
            state.pass_over_large(safe_name, declared_size);
            continue;
        }

        let remaining_budget = state.remaining_decompression_budget();
        if remaining_budget == 0 {
            state.note_not_inspected("archive exceeded the decompression budget");
            break;
        }
        let read_limit = largest_member().min(remaining_budget);

        match read_bounded(&mut entry, read_limit) {
            Ok((member_bytes, exceeded)) => {
                state.charge_decompressed(member_bytes.len());
                if exceeded {
                    state.note_not_inspected("archive exceeded the decompression budget");
                    break;
                }
                let desc = format!("Extracted from TAR archive ({})", params.file_name);
                record_extracted_member(state, out, params, safe_name, member_bytes, desc);
                if state.bomb_detected {
                    break;
                }
            }
            Err(e) => {
                state.note_not_inspected(format!("'{safe_name}' could not be read: {e}"));
                state.push_row(MemberRow {
                    name: safe_name,
                    size: declared_size,
                    file_type: "unknown".to_string(),
                    sha256: String::new(),
                    status: format!("read error: {e}"),
                });
            }
        }
    }
}

/// Unpack the files attached to an Outlook message or embedded in a legacy Office document.
fn extract_ole2(
    streams: Result<Vec<crate::Ole2Stream>, String>,
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let streams = match streams {
        Ok(streams) => streams,
        Err(reason) => {
            state.note_not_inspected(reason);
            return;
        }
    };
    state.container_format = "OLE2".to_string();
    for stream in streams {
        // `3701` holds the content of an Outlook attachment. Other streams are parts of the document
        // itself, unless their content is recognisably a file.
        let is_attachment = stream.path.contains("__substg1.0_3701");
        let file_type = identify_bytes_with_name(&stream.bytes, None).file_type;
        let is_file = ["executable/", "archive/", "document/", "code/html"]
            .iter()
            .any(|kind| file_type.starts_with(kind));
        if !is_attachment && !is_file && stream.embedded.is_none() {
            continue;
        }
        if state.limit_reached(params.max_extracted) {
            break;
        }
        let (name, _) =
            sanitize_member_name(stream.embedded.as_ref().unwrap_or(&stream.path), params);
        let description = format!("Embedded in {}", params.file_name);
        record_extracted_member(state, out, params, name, stream.bytes, description);
    }
}

/// Unpack the files on a disk image.
fn extract_iso(
    image: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    state.container_format = "ISO".to_string();
    let files = match iso_files(image) {
        Ok(files) => files,
        Err(reason) => return state.note_not_inspected(reason),
    };
    for file in files {
        if state.limit_reached(params.max_extracted) {
            break;
        }
        let (name, traversal) = sanitize_member_name(&file.path, params);
        if traversal {
            state.path_traversals.push(file.path);
        }
        match file.bytes {
            Ok(bytes) if bytes.len() > largest_member() => state.pass_over_large(name, bytes.len()),
            Ok(bytes) => {
                let description = format!("On the disk image {}", params.file_name);
                record_extracted_member(state, out, params, name, bytes.to_vec(), description);
            }
            Err(reason) => state.note_not_inspected(reason),
        }
    }
}

/// Unpack the files embedded in an RTF document.
fn extract_rtf_objects(
    objects: Result<Vec<crate::EmbeddedFile>, String>,
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let files = match objects {
        Ok(files) => files,
        Err(reason) => return state.note_not_inspected(reason),
    };
    state.container_format = "RTF".to_string();
    for file in files {
        if state.limit_reached(params.max_extracted) {
            break;
        }
        let (name, _) = sanitize_member_name(&file.name, params);
        let description = format!("Embedded in {}", params.file_name);
        record_extracted_member(state, out, params, name, file.bytes, description);
    }
}

/// Unpack an email into its decoded text, attachments, and the parts of forwarded messages.
fn extract_email(
    data: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let Ok(parts) = extract_mime_parts(data) else {
        state.note_not_inspected("an email could not be decoded");
        return;
    };
    state.container_format = "EMAIL".to_string();
    for part in parts {
        // A forwarded message is covered by its own parts, which follow it.
        if part.kind == MimePartKind::Message || part.bytes.is_empty() {
            continue;
        }
        if state.limit_reached(params.max_extracted) {
            break;
        }
        let description = format!("Extracted from email ({})", params.file_name);
        record_extracted_member(state, out, params, part.name, part.bytes, description);
        if state.bomb_detected {
            break;
        }
    }
}

/// Compressed single-stream formats. Each may hold several members one after another.
#[derive(Clone, Copy)]
enum StreamFormat {
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

impl StreamFormat {
    fn detect(data: &[u8]) -> Option<Self> {
        if data.starts_with(&[0x1F, 0x8B]) {
            Some(Self::Gzip)
        } else if data.starts_with(b"BZh") {
            Some(Self::Bzip2)
        } else if data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
            Some(Self::Xz)
        } else if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
            Some(Self::Zstd)
        } else {
            None
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Gzip => "GZIP",
            Self::Bzip2 => "BZIP2",
            Self::Xz => "XZ",
            Self::Zstd => "ZSTD",
        }
    }

    fn suffixes(self) -> &'static [&'static str] {
        match self {
            Self::Gzip => &[".gz", ".gzip"],
            Self::Bzip2 => &[".bz2"],
            Self::Xz => &[".xz"],
            Self::Zstd => &[".zst"],
        }
    }

    /// The name a file has once unpacked: `report.csv.gz` becomes `report.csv`.
    fn inner_name(self, name: &str) -> String {
        self.suffixes()
            .iter()
            .find_map(|suffix| name.strip_suffix(suffix))
            .filter(|inner| !inner.is_empty())
            .map_or_else(|| format!("{name}.unpacked"), str::to_string)
    }

    fn reader(self, data: &[u8]) -> std::io::Result<Box<dyn Read + '_>> {
        Ok(match self {
            Self::Gzip => Box::new(Members {
                open: GzDecoder::new,
                rest: GzDecoder::into_inner,
                current: Some(GzDecoder::new(data)),
            }),
            Self::Bzip2 => Box::new(Members {
                open: BzDecoder::new,
                rest: BzDecoder::into_inner,
                current: Some(BzDecoder::new(data)),
            }),
            Self::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
                Cursor::new(data),
                true,
                128 * 1024,
            )),
            Self::Zstd => Box::new(zstd::stream::read::Decoder::new(Cursor::new(data))?),
        })
    }

    /// Returns at most `max_bytes`, and whether there was more.
    fn decompress(self, data: &[u8], max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)> {
        read_bounded(self.reader(data)?, max_bytes)
    }
}

/// Reads the parts of a compressed file one after another. Like the programs for these formats, it
/// takes no notice of zeros at the end, which fill up a block on a tape or a disk.
struct Members<'a, D> {
    open: fn(&'a [u8]) -> D,
    /// What follows the part that was read.
    rest: fn(D) -> &'a [u8],
    current: Option<D>,
}

impl<D: Read> Read for Members<'_, D> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while let Some(member) = &mut self.current {
            let read = member.read(buf)?;
            if read > 0 || buf.is_empty() {
                return Ok(read);
            }
            let rest = self.current.take().map(self.rest).unwrap_or_default();
            if rest.iter().any(|byte| *byte != 0) {
                self.current = Some((self.open)(rest));
            }
        }
        Ok(0)
    }
}

fn extract_7z(
    data: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, Password};
    const MEM_LIMIT_KIB: usize = 128 * 1024;
    state.container_format = "7Z".to_string();
    let candidates = std::iter::once(Password::empty()).chain(
        params
            .passwords
            .iter()
            .filter(|p| !p.is_empty())
            .take(8)
            .map(|p| Password::from(p.as_str())),
    );
    let mut last_error = String::new();
    for password in candidates {
        let archive =
            match Archive::read_with_memory_limit(&mut Cursor::new(data), &password, MEM_LIMIT_KIB)
            {
                Ok(a) => a,
                Err(e) => {
                    last_error = e.to_string();
                    continue;
                }
            };
        let mut members: Vec<(String, Vec<u8>)> = Vec::new();
        let mut stopped = false;
        let mut failed = None;
        let mut cursor = Cursor::new(data);
        for block in 0..archive.blocks.len() {
            let result = BlockDecoder::new_with_memory_limit(
                1,
                MEM_LIMIT_KIB,
                block,
                &archive,
                &password,
                &mut cursor,
            )
            .for_each_entries(&mut |entry: &ArchiveEntry, r: &mut dyn Read| {
                if entry.is_directory {
                    return Ok(true);
                }
                let budget = state.remaining_decompression_budget().min(largest_member());
                if members.len() >= params.max_extracted || budget == 0 {
                    stopped = true;
                    return Ok(false);
                }
                let (bytes, exceeded) = read_bounded(r, budget)?;
                state.charge_decompressed(bytes.len());
                if exceeded {
                    state.bomb_detected = true;
                    state.bomb_details.push(format!(
                        "{}: 7z member expanded past {budget} bytes",
                        entry.name
                    ));
                    return Ok(false);
                }
                members.push((entry.name.clone(), bytes));
                Ok(true)
            });
            match result {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    failed = Some(e.to_string());
                    break;
                }
            }
        }
        if let Some(e) = failed {
            last_error = e;
            continue;
        }
        if stopped {
            state.note_not_inspected(format!(
                "7z archive holds more than the {} files that may be extracted",
                params.max_extracted
            ));
        }
        for (raw_name, bytes) in members {
            let (safe_name, _) = sanitize_member_name(&raw_name, params);
            let desc = format!("Extracted from 7z archive ({})", params.file_name);
            record_extracted_member(state, out, params, safe_name, bytes, desc);
        }
        return;
    }
    if last_error.to_ascii_lowercase().contains("password") {
        state.encrypted_detected = true;
    }
    state.note_not_inspected(format!("7z archive could not be read: {last_error}"));
}

fn extract_stream(
    format: StreamFormat,
    data: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let compressed_len = data.len().max(1) as f64;
    let label = format.label();
    state.container_format = label.to_string();

    let start = format.decompress(data, TAR_HEADER_BYTES);
    if start.is_ok_and(|(start, _)| is_tar_buffer(&start)) {
        state.container_format = if label == "GZIP" {
            "TAR.GZ".to_string()
        } else {
            format!("TAR.{label}")
        };
        if let Ok(tar) = format.reader(data) {
            let mut tar = tar.take(MAX_TAR_STREAM);
            extract_tar(&mut tar, params, state, out);
            if tar.limit() == 0 {
                state.malformed_warnings.clear();
                state.note_not_inspected("archive exceeded the decompression budget");
                if MAX_TAR_STREAM as f64 / compressed_len > MAX_COMPRESSION_RATIO {
                    state.bomb_detected = true;
                    state.bomb_details.push(format!(
                        "{}: {label} expanded to >= {MAX_TAR_STREAM} bytes",
                        params.file_name
                    ));
                }
            }
        }
        return;
    }

    // What grows this much is not unpacked any further.
    let suspicious = data
        .len()
        .saturating_mul(MAX_COMPRESSION_RATIO as usize + 1);
    let most = largest_member().min(suspicious.max(BOMB_MIN_EXPANDED_BYTES));
    let (decompressed, exceeded) = match format.decompress(data, most) {
        Ok(v) => v,
        Err(e) => {
            state
                .malformed_warnings
                .push(format!("{label} stream is corrupt: {e}"));
            state.note_not_inspected(format!("the {label} file could not be unpacked"));
            return;
        }
    };
    state.charge_decompressed(decompressed.len());

    let ratio = decompressed.len() as f64 / compressed_len;
    if exceeded && ratio <= MAX_COMPRESSION_RATIO {
        state.pass_over_large(format.inner_name(&params.file_name), decompressed.len());
        return;
    }
    if exceeded {
        state.bomb_detected = true;
        state.bomb_details.push(format!(
            "{}: {label} expanded to >= {} bytes ({ratio:.1}x ratio)",
            params.file_name,
            decompressed.len()
        ));
        state.push_row(MemberRow {
            name: params.file_name.clone(),
            size: decompressed.len(),
            file_type: "unknown".to_string(),
            sha256: String::new(),
            status: format!("blocked ({} bomb)", label.to_ascii_lowercase()),
        });
        return;
    }

    let base_name = format.inner_name(&params.file_name);

    let desc = format!("Decompressed from {label} stream ({})", params.file_name);
    record_extracted_member(state, out, params, base_name, decompressed, desc);
}

/// The files inside a compressed file, or why they cannot be read.
pub type Unpacked = Result<Vec<(String, Vec<u8>)>, String>;

/// Limits for unpacking are there for what grows. A photo or a video has the same size packed as
/// unpacked, so reading it is no more work than the archive was. This says how much of each part
/// need not count, and never more in total than the archive has.
pub struct Packed(usize);

impl Packed {
    pub fn new(archive: &[u8]) -> Self {
        Self(archive.len())
    }

    /// For the next part, which says that it takes `size` bytes in the archive.
    pub fn free(&mut self, size: u64) -> usize {
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(self.0);
        self.0 -= size;
        size + size / 8
    }
}

/// Open a gzip, bzip2, xz, Zstandard, 7z or tar file, unpacking at most `max_bytes`.
///
/// Returns `None` for anything else, including ZIP and email, which callers handle themselves. Other
/// archives, disk images, and encrypted files are recognised but always fail, because nothing here
/// can open them.
pub fn unpack_compressed(data: &[u8], name: &str, max_bytes: usize) -> Option<Unpacked> {
    if let Some(format) = StreamFormat::detect(data) {
        return Some(match format.decompress(data, max_bytes) {
            Ok((_, true)) => Err(format!("it unpacks to more than {max_bytes} bytes")),
            Ok((bytes, false)) => Ok(vec![(format.inner_name(name), bytes)]),
            Err(err) => Err(format!("the {} data is damaged: {err}", format.label())),
        });
    }
    if data.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return Some(unpack_7z(data, max_bytes));
    }
    if let Some(found) = identify_closed_container(data) {
        return Some(Err(format!("{} cannot be opened", found.kind)));
    }
    is_tar_buffer(data).then(|| unpack_tar(data, max_bytes))
}

/// Whether text holds an encrypted message, as mail programs write one into the body of an email.
/// Text that only mentions one, such as a guide, does not count.
pub fn holds_encrypted_text(text: &str) -> bool {
    use base64::Engine as _;

    static MESSAGE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    // The first line of the message itself, after any that describe it.
    let message = MESSAGE.get_or_init(|| {
        regex::Regex::new(concat!(
            r"-----BEGIN (?:PGP MESSAGE|AGE ENCRYPTED FILE|(PKCS7|CMS))-----",
            r"(?s:.{0,1000}?)([A-Za-z0-9+/]{40,})",
            r"|\$ANSIBLE_VAULT;[0-9.]+;",
            r"|(?m:^|>)\s*U2FsdGVkX1[A-Za-z0-9+/]{20}",
        ))
        .expect("static regex")
    });
    message.captures_iter(text).any(|found| {
        // This kind can also hold a certificate, which anyone can read.
        let (Some(_), Some(data)) = (found.get(1), found.get(2)) else {
            return true;
        };
        let data = data.as_str();
        base64::engine::general_purpose::STANDARD
            .decode(&data[..data.len() / 4 * 4])
            .is_ok_and(|data| identify_closed_container(&data).is_some())
    })
}

fn unpack_7z(data: &[u8], max_bytes: usize) -> Unpacked {
    use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, Password};
    const MEM_LIMIT_KIB: usize = 128 * 1024;
    let password = Password::empty();
    let describe = |err: sevenz_rust2::Error| format!("the 7z data could not be read: {err}");
    let archive = Archive::read_with_memory_limit(&mut Cursor::new(data), &password, MEM_LIMIT_KIB)
        .map_err(describe)?;
    if archive.files.len() > MAX_INSPECTED_ENTRIES {
        return Err(format!("it holds more than {MAX_INSPECTED_ENTRIES} files"));
    }
    // Folders and empty files are not part of any block, but their names still leave with the file.
    let mut files: Vec<(String, Vec<u8>)> = archive
        .files
        .iter()
        .filter(|entry| !entry.has_stream)
        .map(|entry| (entry.name.clone(), Vec::new()))
        .collect();
    let mut remaining = max_bytes;
    let mut too_big = false;
    let mut cursor = Cursor::new(data);
    for block in 0..archive.blocks.len() {
        BlockDecoder::new_with_memory_limit(
            1,
            MEM_LIMIT_KIB,
            block,
            &archive,
            &password,
            &mut cursor,
        )
        .for_each_entries(&mut |entry: &ArchiveEntry, reader: &mut dyn Read| {
            let (bytes, exceeded) = read_bounded(reader, remaining)?;
            too_big |= exceeded;
            remaining -= bytes.len();
            files.push((entry.name.clone(), bytes));
            Ok(!too_big)
        })
        .map_err(describe)?;
        if too_big {
            return Err(format!("it unpacks to more than {max_bytes} bytes"));
        }
    }
    Ok(files)
}

fn unpack_tar(data: &[u8], max_bytes: usize) -> Unpacked {
    let describe = |err: std::io::Error| format!("the tar data could not be read: {err}");
    let mut archive = tar::Archive::new(Cursor::new(data));
    let mut files = Vec::new();
    let mut remaining = max_bytes;
    for entry in archive.entries().map_err(describe)? {
        let entry = entry.map_err(describe)?;
        if files.len() >= MAX_INSPECTED_ENTRIES {
            return Err(format!("it holds more than {MAX_INSPECTED_ENTRIES} files"));
        }
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let (bytes, exceeded) = read_bounded(entry, remaining).map_err(describe)?;
        if exceeded {
            return Err(format!("it unpacks to more than {max_bytes} bytes"));
        }
        remaining -= bytes.len();
        files.push((name, bytes));
    }
    Ok(files)
}

fn b64_payload_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:[A-Za-z0-9+/]{48,}={0,2})").expect("valid base64 regex"))
}

fn extract_embedded_script_payloads(
    data: &[u8],
    params: &ExtractParams,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let text = String::from_utf8_lossy(data);
    let mut idx = 0usize;
    let mut seen_hashes: HashSet<String> = HashSet::new();

    for m in b64_payload_re().find_iter(&text) {
        if state.extracted_count >= params.max_extracted || state.bomb_detected {
            break;
        }
        let candidate = m.as_str();
        if candidate.len() % 4 != 0 {
            continue;
        }
        // Reject pure hex strings
        if candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(candidate) else {
            continue;
        };
        if decoded.len() < 16 {
            continue;
        }

        // Check if decoded bytes represent a binary (PE/ELF/ZIP/PDF) or UTF-16LE/UTF-8 script
        let ident = identify_bytes_with_name(&decoded, None);
        let is_interesting_binary = ident.file_type.starts_with("executable/")
            || ident.file_type.starts_with("archive/")
            || ident.file_type == "document/pdf";

        let utf16_script = decode_utf16le_if_printable(&decoded);
        let is_interesting_text = if let Some(ref s) = utf16_script {
            looks_like_script_payload(s)
        } else if let Ok(s) = std::str::from_utf8(&decoded) {
            looks_like_script_payload(s)
        } else {
            false
        };

        if !is_interesting_binary && !is_interesting_text {
            continue;
        }

        let (payload_bytes, ext) = if is_interesting_binary {
            let ext = if ident.file_type.starts_with("executable/windows") {
                "exe"
            } else if ident.file_type.starts_with("executable/linux") {
                "elf"
            } else if ident.file_type == "archive/zip" {
                "zip"
            } else {
                "bin"
            };
            (decoded, ext)
        } else if let Some(s) = utf16_script {
            (s.into_bytes(), "ps1")
        } else {
            (decoded, "txt")
        };

        let hash = sha256_hex(&payload_bytes);
        if !seen_hashes.insert(hash) {
            continue;
        }

        idx += 1;
        state.container_format = "Embedded Base64 Payload".to_string();
        let name = format!("decoded_payload_{idx}.{ext}");
        let desc = format!("Base64-decoded payload extracted from {}", params.file_name);
        record_extracted_member(state, out, params, name, payload_bytes, desc);
    }
}

fn decode_utf16le_if_printable(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut chars = Vec::with_capacity(bytes.len() / 2);
    let mut printable = 0usize;
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            continue;
        }
        if code < 128 {
            let b = code as u8;
            if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
                printable += 1;
                chars.push(b as char);
            } else {
                return None;
            }
        } else {
            return None;
        }
    }
    if printable >= 8 && printable * 10 >= (bytes.len() / 2) * 8 {
        Some(chars.into_iter().collect())
    } else {
        None
    }
}

fn looks_like_script_payload(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "powershell",
        "invoke-",
        "iex",
        "downloadstring",
        "cmd.exe",
        "/bin/sh",
        "/bin/bash",
        "wscript.shell",
        "eval(",
        "frombase64string",
        "webclient",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

impl ExtractService {
    /// Execute extraction synchronously on the calling thread (used by the seccomp-isolated
    /// `--parser-worker` subprocess without spawning a Tokio thread pool).
    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }
        let params = ExtractParams {
            file_name: req.file_name.clone(),
            file_type: req.file_info.file_type.clone(),
            max_extracted: req
                .param_usize("max_extracted", DEFAULT_MAX_EXTRACTED)
                .clamp(1, MOST_INSIDE),
            can_extract_more: req.can_extract_more(),
            passwords: collect_passwords(req),
            between_folders: "_",
        };
        Ok(run_extract_blocking(&req.file_bytes, &params))
    }
}

#[async_trait]
impl GantryService for ExtractService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Opens archives, disk images, emails, and PDF attachments. What is inside goes through the same checks.",
            "Extraction",
            ServiceStage::Extract,
            "archive/.*|document/.*|code/.*|text/.*|shortcut/.*",
            Some("empty|metadata/.*"),
            60,
            false,
            vec![
                param_def("password", ServiceParamType::Str, serde_json::json!("")),
                param_def(
                    "max_extracted",
                    ServiceParamType::Int,
                    serde_json::json!(DEFAULT_MAX_EXTRACTED),
                ),
            ],
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "EXT-1",
                    "Encrypted / Password-Protected Archive",
                    "Archive contains password-protected or encrypted members, or a PDF needs a password.",
                    "archive/.*|document/pdf",
                    100,
                    Some(100),
                    &["T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "EXT-2",
                    "Archive Bomb / Excessive Compression Ratio",
                    "Archive unpacks to more than 100 times its size, or to more than it declares.",
                    "archive/.*",
                    500,
                    Some(500),
                    &["T1499"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "EXT-3",
                    "Executable Inside Archive",
                    "Archive or container holds one or more executable or script binaries.",
                    "*",
                    250,
                    Some(500),
                    &["T1027.009"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "EXT-4",
                    "Malformed or Evasive Archive Structure",
                    "Archive contains duplicate central directory names, header inconsistencies, overlapping entries, multi-EOCD cloaking, or non-UTF-8 entry names.",
                    "archive/.*",
                    500,
                    Some(500),
                    &["T1027"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let file_bytes = Arc::clone(&req.file_bytes);
        let params = ExtractParams {
            file_name: req.file_name.clone(),
            file_type: req.file_info.file_type.clone(),
            max_extracted: req
                .param_usize("max_extracted", DEFAULT_MAX_EXTRACTED)
                .clamp(1, MOST_INSIDE),
            can_extract_more: req.can_extract_more(),
            passwords: collect_passwords(req),
            between_folders: "_",
        };

        tokio::task::spawn_blocking(move || run_extract_blocking(&file_bytes, &params))
            .await
            .map_err(|e| anyhow::anyhow!("Extract worker task failed: {e}"))
    }
}

/// The files in an archive, document, or mail with their names, and whether those are all. What is in
/// them is not taken out.
pub fn files_inside(name: &str, bytes: &[u8]) -> (Vec<(String, Vec<u8>)>, bool) {
    let params = ExtractParams {
        file_name: name.to_string(),
        file_type: identify_bytes_with_name(bytes, Some(name)).file_type,
        max_extracted: MOST_INSIDE,
        can_extract_more: true,
        passwords: DEFAULT_PASSWORDS.iter().map(|p| p.to_string()).collect(),
        between_folders: "/",
    };
    let out = run_extract_blocking(bytes, &params);
    let mut heuristics = out.sections.iter().filter_map(|s| s.heuristic.as_ref());
    let is_bomb = heuristics.any(|h| h.heur_id == "EXT-2");
    let is_complete = !is_bomb
        && !out
            .temp_data_updates
            .contains_key(crate::SCAN_INCOMPLETE_KEY);
    let files = out.extracted.into_iter().map(|file| (file.name, file.data));
    (files.collect(), is_complete)
}

fn run_extract_blocking(data: &[u8], params: &ExtractParams) -> ServiceOutput {
    let ftype = params.file_type.as_str();
    let mut state = ExtractState::default();
    let mut out = ResultBuilder::new();
    if !params.can_extract_more && StreamFormat::detect(data).is_some() {
        state.note_not_inspected("archive nesting exceeds the depth limit");
    }

    // A file can be a PDF and an archive at the same time.
    if data.starts_with(b"%PDF-") {
        extract_pdf(data, params, &mut state, &mut out);
    } else if let Some(pdf) = preceded_document(data).pdf.filter(|_| !is_tar_buffer(data)) {
        extract_pdf(pdf, params, &mut state, &mut out);
    }

    if crate::cdr::looks_like_zip(data)
        || matches!(ftype, "archive/zip" | "archive/apk" | "archive/jar")
    {
        extract_zip(data, params, &mut state, &mut out);
    } else if let Some(format) = StreamFormat::detect(data) {
        extract_stream(format, data, params, &mut state, &mut out);
    } else if data.starts_with(b"7z\xBC\xAF\x27\x1C") {
        extract_7z(data, params, &mut state, &mut out);
    } else if is_tar_buffer(data) || ftype == "archive/tar" {
        extract_tar(data, params, &mut state, &mut out);
    } else if let Some(streams) = crate::read_ole2(data, most_extracted()) {
        extract_ole2(streams, params, &mut state, &mut out);
    } else if let Some(objects) = crate::rtf_objects(data) {
        extract_rtf_objects(objects, params, &mut state, &mut out);
    } else if crate::cdr::looks_like_eml(data)
        || params.file_name.to_ascii_lowercase().ends_with(".eml")
    {
        extract_email(data, params, &mut state, &mut out);
    } else if ftype.starts_with("code/") || ftype.starts_with("text/") {
        extract_embedded_script_payloads(data, params, &mut state, &mut out);
        // Detection rules look for ASCII, so also scan a UTF-8 copy of UTF-16 text.
        if let Some(text) = crate::dlp::utf16_to_utf8(data) {
            record_extracted_member(
                &mut state,
                &mut out,
                params,
                params.file_name.clone(),
                text.into_bytes(),
                format!("UTF-8 copy of UTF-16 text ({})", params.file_name),
            );
        }
    } else if ftype == "archive/iso" {
        extract_iso(data, params, &mut state, &mut out);
    } else if ftype == "document/onenote" {
        state.container_format = "ONENOTE".to_string();
        for (n, file) in onenote_files(data).into_iter().enumerate() {
            if state.limit_reached(params.max_extracted) {
                break;
            }
            let name = format!("embedded {}", n + 1);
            if file.len() > largest_member() {
                state.pass_over_large(name, file.len());
                continue;
            }
            let description = format!("Embedded in {}", params.file_name);
            record_extracted_member(
                &mut state,
                &mut out,
                params,
                name,
                file.to_vec(),
                description,
            );
        }
    } else if ftype == "shortcut/windows" {
        // Programs are appended to a shortcut that then cuts them out of itself.
        let end = read_lnk(data).map_or(data.len(), |link| link.end);
        if data.len() - end >= MIN_APPENDED {
            state.container_format = "SHORTCUT".to_string();
            let description = format!("What follows the end of {}", params.file_name);
            let appended = data[end..].to_vec();
            let name = "appended.bin".to_string();
            record_extracted_member(&mut state, &mut out, params, name, appended, description);
        }
    } else if let Some(found) = identify_closed_container(data) {
        state.note_not_inspected(format!("{} cannot be opened for scanning", found.kind));
    } else if ftype.starts_with("archive/") {
        state.note_not_inspected("this archive format cannot be opened");
    }

    if let Some(ref reason) = state.not_inspected {
        // The dispatcher turns this into a scan error, so the file is not treated as fully scanned.
        out.add_temp_data(crate::SCAN_INCOMPLETE_KEY, serde_json::json!(reason));
    }

    if state.rows.is_empty()
        && !state.encrypted_detected
        && !state.bomb_detected
        && state.malformed_warnings.is_empty()
    {
        return out.build();
    }

    // Main TABLE section of extracted / inspected members
    if !state.rows.is_empty() || !state.path_traversals.is_empty() {
        let mut table_sec = SectionBuilder::new(format!(
            "{} Extraction Summary ({} extracted, {} total inspected)",
            if state.container_format.is_empty() {
                "Container"
            } else {
                &state.container_format
            },
            state.extracted_count,
            state.rows.len()
        ))
        .table(&state.rows);

        for row in &state.rows {
            table_sec = table_sec.tag("file.name.extracted", row.name.clone());
        }
        for trav in &state.path_traversals {
            table_sec = table_sec.tag("file.name.anomaly", trav.clone());
        }
        out.add_section(table_sec);
    }

    if !state.malformed_warnings.is_empty() {
        let mut sigs = BTreeMap::new();
        sigs.insert(
            "malformed_evasive_archive".to_string(),
            state.malformed_warnings.len().max(1) as u32,
        );
        out.add_section(
            SectionBuilder::new("Malformed or Evasive Archive Structure Detected")
                .text(state.malformed_warnings.join("\n"))
                .heuristic(section_heuristic(
                    "EXT-4",
                    "Malformed or Evasive Archive Structure",
                    500,
                    &["T1027"],
                    sigs,
                    "Archive failed structural validation (e.g., duplicate central directory entries, header mismatch, overlapping entries, or malformed filenames).",
                ))
                .tag("file.behavior", "archive_evasion"),
        );
    }

    if state.encrypted_detected {
        let mut sigs = BTreeMap::new();
        sigs.insert("encrypted_archive".to_string(), 1);
        let what = if state.container_format == "PDF" {
            "PDF"
        } else {
            "Archive"
        };
        let msg = match &state.password_used {
            Some(pwd) => {
                out.add_temp_data("last_archive_password", serde_json::json!(pwd));
                format!(
                    "{what} was password-protected and unlocked with a supplied or common password."
                )
            }
            None => {
                format!("{what} is encrypted and could not be unlocked with known passwords.")
            }
        };
        out.add_section(
            SectionBuilder::new(format!("Password-Protected {what} Detected"))
                .text(msg)
                .heuristic(section_heuristic(
                    "EXT-1",
                    "Encrypted / Password-Protected Archive",
                    100,
                    &["T1027"],
                    sigs,
                    format!("{what} is encrypted, or has encrypted entries."),
                ))
                .tag("technique.obfuscation", "password_protected_archive"),
        );
    }

    if state.bomb_detected {
        let mut sigs = BTreeMap::new();
        sigs.insert(
            "archive_bomb".to_string(),
            state.bomb_details.len().max(1) as u32,
        );
        out.add_section(
            SectionBuilder::new("Archive Bomb / Excessive Expansion Blocked")
                .text(state.bomb_details.join("\n"))
                .heuristic(section_heuristic(
                    "EXT-2",
                    "Archive Bomb / Excessive Compression Ratio",
                    500,
                    &["T1499"],
                    sigs,
                    "Archive expansion exceeded safety compression ratio or size threshold.",
                ))
                .tag("file.behavior", "archive_bomb"),
        );
    }

    if !state.executables_found.is_empty() {
        let mut sigs = BTreeMap::new();
        sigs.insert(
            "executable_in_archive".to_string(),
            state.executables_found.len() as u32,
        );
        let mut sec = SectionBuilder::new(format!(
            "Executable Payload(s) Found in Archive ({})",
            state.executables_found.len()
        ))
        .text(state.executables_found.join("\n"))
        .heuristic(section_heuristic(
            "EXT-3",
            "Executable Inside Archive",
            250,
            &["T1027.009"],
            sigs,
            "Container held executable or active script file(s).",
        ))
        .tag("file.behavior", "embedded_executable");
        for exe in &state.executables_found {
            sec = sec.tag("file.name.extracted", exe.clone());
        }
        out.add_section(sec);
    }

    out.build()
}
