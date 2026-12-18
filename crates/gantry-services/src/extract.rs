use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::OnceLock;

use async_trait::async_trait;
use base64::Engine as _;
use flate2::read::GzDecoder;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "Extract";
const SERVICE_VERSION: &str = "0.1.0";

/// Default maximum number of children extracted from a single container.
const DEFAULT_MAX_EXTRACTED: usize = 50;
/// Maximum individual extracted file size (25 MiB) to guard against archive bombs.
const MAX_MEMBER_SIZE: usize = 25 * 1024 * 1024;
/// Maximum aggregate extracted bytes per container (100 MiB).
const MAX_TOTAL_EXTRACTED: usize = 100 * 1024 * 1024;
/// Compression ratio threshold above which large expansions are treated as archive bombs.
const MAX_COMPRESSION_RATIO: f64 = 100.0;
/// Minimum expanded size before ratio check triggers an archive bomb heuristic (1 MiB).
const BOMB_MIN_EXPANDED_BYTES: usize = 1024 * 1024;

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

#[derive(Default)]
struct ExtractState {
    rows: Vec<MemberRow>,
    total_extracted_bytes: usize,
    extracted_count: usize,
    encrypted_detected: bool,
    password_used: Option<String>,
    bomb_detected: bool,
    bomb_details: Vec<String>,
    executables_found: Vec<String>,
    path_traversals: Vec<String>,
    container_format: String,
}

/// Extract-stage service unpacking ZIP, GZIP, TAR, TAR.GZ archives and embedded Base64/PE payloads.
#[derive(Debug, Default, Clone)]
pub struct ExtractService;

impl ExtractService {
    pub fn new() -> Self {
        Self
    }
}

fn sanitize_member_name(raw: &str) -> (String, bool) {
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
        parts.join("_")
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
    let mut pwds = Vec::new();
    if let Some(p) = req.param_str("password").filter(|s| !s.is_empty()) {
        pwds.push(p.to_string());
    }
    if let Some(arr) = req.temp_data.get("passwords").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                if !pwds.iter().any(|x| x == s) {
                    pwds.push(s.to_string());
                }
            }
        }
    }
    for &p in DEFAULT_PASSWORDS {
        if !pwds.iter().any(|x| x == p) {
            pwds.push(p.to_string());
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
    req: &ServiceRequest,
    max_extracted: usize,
    name: String,
    data: Vec<u8>,
    description: String,
) {
    if data.is_empty() {
        state.rows.push(MemberRow {
            name,
            size: 0,
            file_type: "empty".to_string(),
            sha256: sha256_hex(&[]),
            status: "skipped (empty)".to_string(),
        });
        return;
    }

    if state.extracted_count >= max_extracted {
        state.rows.push(MemberRow {
            name,
            size: data.len(),
            file_type: "unknown".to_string(),
            sha256: sha256_hex(&data),
            status: "skipped (max_extracted)".to_string(),
        });
        return;
    }

    if state.total_extracted_bytes.saturating_add(data.len()) > MAX_TOTAL_EXTRACTED {
        state.bomb_detected = true;
        state.bomb_details.push(format!(
            "{name}: aggregate extracted size exceeds {} MiB safety limit",
            MAX_TOTAL_EXTRACTED / (1024 * 1024)
        ));
        state.rows.push(MemberRow {
            name,
            size: data.len(),
            file_type: "unknown".to_string(),
            sha256: sha256_hex(&data),
            status: "blocked (total size limit)".to_string(),
        });
        return;
    }

    let ident = identify_bytes_with_name(&data, Some(&name));
    if is_executable_member(&name, &ident.file_type) {
        state
            .executables_found
            .push(format!("{name} ({})", ident.file_type));
    }

    state.total_extracted_bytes += data.len();
    state.extracted_count += 1;

    let status = if req.can_extract_more() {
        out.add_extracted(name.clone(), data, description);
        "extracted".to_string()
    } else {
        "inspected (max_depth)".to_string()
    };

    state.rows.push(MemberRow {
        name,
        size: ident.size as usize,
        file_type: ident.file_type,
        sha256: ident.sha256,
        status,
    });
}

fn extract_zip(
    data: &[u8],
    req: &ServiceRequest,
    max_extracted: usize,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let cursor = Cursor::new(data);
    let Ok(mut archive) = zip::ZipArchive::new(cursor) else {
        return;
    };
    state.container_format = "ZIP".to_string();
    let passwords = collect_passwords(req);
    let count = archive.len();

    for i in 0..count {
        // Inspect header metadata first without decompressing
        let (raw_name, is_dir, encrypted, unix_mode, declared_size, compressed_size) = {
            let Ok(raw) = archive.by_index_raw(i) else {
                continue;
            };
            let Ok(name) = raw.name() else {
                continue;
            };
            (
                name.into_owned(),
                raw.is_dir(),
                raw.encrypted(),
                raw.unix_mode(),
                raw.size() as usize,
                raw.compressed_size().max(1) as usize,
            )
        };

        if (unix_mode.unwrap_or(0) & 0o170000) == 0o120000 {
            let (safe_name, _) = sanitize_member_name(&raw_name);
            state.path_traversals.push(format!("symlink:{raw_name}"));
            state.rows.push(MemberRow {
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

        let (safe_name, traversal) = sanitize_member_name(&raw_name);
        if traversal {
            state.path_traversals.push(raw_name.clone());
        }

        // Zip-bomb pre-check on declared header sizes
        let declared_ratio = declared_size as f64 / compressed_size as f64;
        if declared_size > MAX_MEMBER_SIZE
            || (declared_size >= BOMB_MIN_EXPANDED_BYTES && declared_ratio > MAX_COMPRESSION_RATIO)
        {
            state.bomb_detected = true;
            state.bomb_details.push(format!(
                "{safe_name}: declared {declared_size} bytes from {compressed_size} compressed ({declared_ratio:.1}x)"
            ));
            state.rows.push(MemberRow {
                name: safe_name,
                size: declared_size,
                file_type: "unknown".to_string(),
                sha256: String::new(),
                status: "blocked (archive bomb)".to_string(),
            });
            continue;
        }

        if state.extracted_count >= max_extracted {
            state.rows.push(MemberRow {
                name: safe_name,
                size: declared_size,
                file_type: "unknown".to_string(),
                sha256: String::new(),
                status: "skipped (max_extracted)".to_string(),
            });
            continue;
        }

        let read_result: Option<Result<(Vec<u8>, bool), String>> = if encrypted {
            state.encrypted_detected = true;
            let mut decrypted = None;
            for pwd in &passwords {
                match archive.by_index_decrypt(i, pwd.as_bytes()) {
                    Ok(mut file) => {
                        match read_bounded(&mut file, MAX_MEMBER_SIZE) {
                            Ok(pair) => {
                                state.password_used = Some(pwd.clone());
                                decrypted = Some(Ok(pair));
                                break;
                            }
                            Err(_) => {
                                // Wrong ZipCrypto password often surfaces during deflate CRC/read
                                continue;
                            }
                        }
                    }
                    Err(_) => continue,
                }
            }
            decrypted.or_else(|| Some(Err("encrypted (password unknown)".to_string())))
        } else {
            match archive.by_index(i) {
                Ok(mut file) => match read_bounded(&mut file, MAX_MEMBER_SIZE) {
                    Ok(pair) => Some(Ok(pair)),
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
                if exceeded
                    || (member_bytes.len() >= BOMB_MIN_EXPANDED_BYTES
                        && actual_ratio > MAX_COMPRESSION_RATIO)
                {
                    state.bomb_detected = true;
                    state.bomb_details.push(format!(
                        "{safe_name}: expanded >= {} bytes ({actual_ratio:.1}x ratio)",
                        member_bytes.len()
                    ));
                    state.rows.push(MemberRow {
                        name: safe_name,
                        size: member_bytes.len(),
                        file_type: "unknown".to_string(),
                        sha256: String::new(),
                        status: "blocked (archive bomb)".to_string(),
                    });
                    continue;
                }
                let desc = format!("Extracted from ZIP archive ({})", req.file_name);
                record_extracted_member(
                    state,
                    out,
                    req,
                    max_extracted,
                    safe_name,
                    member_bytes,
                    desc,
                );
            }
            Some(Err(err_status)) => {
                state.rows.push(MemberRow {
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
}

fn is_tar_buffer(data: &[u8]) -> bool {
    data.len() >= 265 && &data[257..262] == b"ustar"
}

fn extract_tar(
    data: &[u8],
    req: &ServiceRequest,
    max_extracted: usize,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let mut archive = tar::Archive::new(Cursor::new(data));
    let Ok(entries) = archive.entries() else {
        return;
    };
    if state.container_format.is_empty() {
        state.container_format = "TAR".to_string();
    }
    for entry_res in entries {
        let Ok(mut entry) = entry_res else {
            break;
        };
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let raw_name = entry
                .path()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "tar_symlink".to_string());
            let (safe_name, _) = sanitize_member_name(&raw_name);
            state.path_traversals.push(format!("symlink:{raw_name}"));
            state.rows.push(MemberRow {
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
        let (safe_name, traversal) = sanitize_member_name(&raw_name);
        if traversal {
            state.path_traversals.push(raw_name);
        }

        let declared_size = entry.header().size().unwrap_or(0) as usize;
        if declared_size > MAX_MEMBER_SIZE {
            state.bomb_detected = true;
            state.bomb_details.push(format!(
                "{safe_name}: TAR member size {declared_size} exceeds 25 MiB limit"
            ));
            state.rows.push(MemberRow {
                name: safe_name,
                size: declared_size,
                file_type: "unknown".to_string(),
                sha256: String::new(),
                status: "blocked (size limit)".to_string(),
            });
            continue;
        }

        match read_bounded(&mut entry, MAX_MEMBER_SIZE) {
            Ok((member_bytes, exceeded)) => {
                if exceeded {
                    state.bomb_detected = true;
                    state
                        .bomb_details
                        .push(format!("{safe_name}: exceeded 25 MiB limit"));
                    continue;
                }
                let desc = format!("Extracted from TAR archive ({})", req.file_name);
                record_extracted_member(
                    state,
                    out,
                    req,
                    max_extracted,
                    safe_name,
                    member_bytes,
                    desc,
                );
            }
            Err(e) => {
                state.rows.push(MemberRow {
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

fn extract_gzip(
    data: &[u8],
    req: &ServiceRequest,
    max_extracted: usize,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let decoder = GzDecoder::new(Cursor::new(data));
    let compressed_len = data.len().max(1);
    let Ok((decompressed, exceeded)) = read_bounded(decoder, MAX_MEMBER_SIZE) else {
        return;
    };

    let ratio = decompressed.len() as f64 / compressed_len as f64;
    if exceeded || (decompressed.len() >= BOMB_MIN_EXPANDED_BYTES && ratio > MAX_COMPRESSION_RATIO)
    {
        state.container_format = "GZIP".to_string();
        state.bomb_detected = true;
        state.bomb_details.push(format!(
            "{}: GZIP expanded to >= {} bytes ({ratio:.1}x ratio)",
            req.file_name,
            decompressed.len()
        ));
        state.rows.push(MemberRow {
            name: req.file_name.clone(),
            size: decompressed.len(),
            file_type: "unknown".to_string(),
            sha256: String::new(),
            status: "blocked (gzip bomb)".to_string(),
        });
        return;
    }

    if is_tar_buffer(&decompressed) {
        state.container_format = "TAR.GZ".to_string();
        extract_tar(&decompressed, req, max_extracted, state, out);
        return;
    }

    state.container_format = "GZIP".to_string();
    let base_name = req
        .file_name
        .strip_suffix(".gz")
        .or_else(|| req.file_name.strip_suffix(".gzip"))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}.unpacked", req.file_name));

    let desc = format!("Decompressed from GZIP stream ({})", req.file_name);
    record_extracted_member(
        state,
        out,
        req,
        max_extracted,
        base_name,
        decompressed,
        desc,
    );
}

fn b64_payload_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:[A-Za-z0-9+/]{48,}={0,2})").expect("valid base64 regex"))
}

fn extract_embedded_script_payloads(
    data: &[u8],
    req: &ServiceRequest,
    max_extracted: usize,
    state: &mut ExtractState,
    out: &mut ResultBuilder,
) {
    let text = String::from_utf8_lossy(data);
    let mut idx = 0usize;
    let mut seen_hashes = Vec::new();

    for m in b64_payload_re().find_iter(&text) {
        if state.extracted_count >= max_extracted {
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
        if seen_hashes.contains(&hash) {
            continue;
        }
        seen_hashes.push(hash);

        idx += 1;
        state.container_format = "Embedded Base64 Payload".to_string();
        let name = format!("decoded_payload_{idx}.{ext}");
        let desc = format!("Base64-decoded payload extracted from {}", req.file_name);
        record_extracted_member(state, out, req, max_extracted, name, payload_bytes, desc);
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

#[async_trait]
impl GantryService for ExtractService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Unpacks ZIP (including password-protected malware archives), GZIP, TAR, TAR.GZ containers and decodes embedded Base64/PE payloads in scripts.",
            "Extraction",
            ServiceStage::Extract,
            "archive/.*|document/office/.*|code/.*|text/.*",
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
                    "Archive contains password-protected or encrypted members.",
                    "archive/.*",
                    100,
                    Some(100),
                    &["T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "EXT-2",
                    "Archive Bomb / Excessive Compression Ratio",
                    "Archive expansion exceeded compression ratio or safe member size ceiling.",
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
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let data = req.file_bytes.as_slice();
        if data.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let max_extracted = req
            .param_usize("max_extracted", DEFAULT_MAX_EXTRACTED)
            .clamp(1, 200);
        let ftype = req.file_info.file_type.as_str();

        let mut state = ExtractState::default();
        let mut out = ResultBuilder::new();

        if crate::cdr::looks_like_zip(data)
            || matches!(ftype, "archive/zip" | "archive/apk" | "archive/jar")
        {
            extract_zip(data, req, max_extracted, &mut state, &mut out);
        } else if data.starts_with(&[0x1F, 0x8B]) || ftype == "archive/gzip" {
            extract_gzip(data, req, max_extracted, &mut state, &mut out);
        } else if is_tar_buffer(data) || ftype == "archive/tar" {
            extract_tar(data, req, max_extracted, &mut state, &mut out);
        } else if ftype.starts_with("code/") || ftype.starts_with("text/") {
            extract_embedded_script_payloads(data, req, max_extracted, &mut state, &mut out);
        }

        if state.rows.is_empty() && !state.encrypted_detected && !state.bomb_detected {
            return Ok(out.build());
        }

        // Main TABLE section of extracted / inspected members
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

        if state.encrypted_detected {
            let mut sigs = BTreeMap::new();
            sigs.insert("encrypted_archive".to_string(), 1);
            let msg = match &state.password_used {
                Some(pwd) => {
                    out.add_temp_data("last_archive_password", serde_json::json!(pwd));
                    format!("Archive was password-protected and unlocked with password '{pwd}'.")
                }
                None => "Archive is encrypted and could not be unlocked with known passwords."
                    .to_string(),
            };
            out.add_section(
                SectionBuilder::new("Password-Protected Archive Detected")
                    .text(msg)
                    .heuristic(section_heuristic(
                        "EXT-1",
                        "Encrypted / Password-Protected Archive",
                        100,
                        &["T1027"],
                        sigs,
                        "Archive contains encrypted entries.",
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

        Ok(out.build())
    }
}
