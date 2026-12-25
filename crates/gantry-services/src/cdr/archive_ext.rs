//! Pure-Rust CDR engines for modern archives and compressed streams:
//! - 7-Zip (`.7z`) via `sevenz-rust2`
//! - Bzip2 (`.bz2`, `.tar.bz2`, `.tbz2`, `.tbz`) via pure-Rust `bzip2` (`libbz2-rs-sys`)
//! - XZ (`.xz`, `.tar.xz`, `.txz`) via pure-Rust `lzma-rs`
//! - Zstandard (`.zst`, `.tar.zst`, `.tzst`) via `zstd`
//! - Single-file GZIP (`.gz` wrapping non-TAR files like `.pdf.gz`, `.json.gz`, `.xml.gz`)

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use bzip2::read::MultiBzDecoder;
use bzip2::write::BzEncoder;
use bzip2::Compression as BzCompression;
use flate2::read::MultiGzDecoder;
use flate2::{Compression as GzCompression, GzBuilder};
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    ArchiveManifest, ArchiveManifestEntry, ArchiveMemberReport, CdrAnalysisReport, CdrOutcome,
    CdrPolicy, PolicyAction, ProcessingResultCode,
};
use sevenz_rust2::{Archive, ArchiveEntry, ArchiveWriter, BlockDecoder, Password};

use super::archive::{dedup_archive_path, output_member_path, protect_tar_archive};
use super::{
    is_timed_out, is_zip_slip_path, make_item, protect_bytes_with_budget, sha256_hex,
    ReportCollector, MIN_EXPANSION_FLOOR_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamCodec {
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

impl StreamCodec {
    pub(crate) const fn mime(self) -> &'static str {
        match self {
            Self::Gzip => "application/gzip",
            Self::Bzip2 => "application/x-bzip2",
            Self::Xz => "application/x-xz",
            Self::Zstd => "application/zstd",
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }
}

pub(crate) fn is_7z_bytes(bytes: &[u8], file_type: &str, lower_name: &str) -> bool {
    (bytes.len() >= 6 && bytes[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || file_type == "archive/7-zip"
        || lower_name.ends_with(".7z")
}

pub(crate) fn detect_stream_codec(
    bytes: &[u8],
    file_type: &str,
    lower_name: &str,
) -> Option<StreamCodec> {
    if (bytes.len() >= 3 && &bytes[..3] == b"BZh")
        || file_type == "archive/bzip2"
        || lower_name.ends_with(".bz2")
        || lower_name.ends_with(".tbz2")
        || lower_name.ends_with(".tbz")
    {
        return Some(StreamCodec::Bzip2);
    }
    if (bytes.len() >= 6 && bytes[..6] == [0xFD, b'7', b'z', b'X', b'Z', 0x00])
        || file_type == "archive/xz"
        || lower_name.ends_with(".xz")
        || lower_name.ends_with(".txz")
    {
        return Some(StreamCodec::Xz);
    }
    if (bytes.len() >= 4 && bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD])
        || file_type == "archive/zstd"
        || lower_name.ends_with(".zst")
        || lower_name.ends_with(".tzst")
    {
        return Some(StreamCodec::Zstd);
    }
    if (bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B)
        || file_type == "archive/gzip"
        || lower_name.ends_with(".gz")
    {
        return Some(StreamCodec::Gzip);
    }
    None
}

/// Largest XZ dictionary accepted, in KiB. `xz -9` needs 64 MiB.
const MAX_XZ_DECODER_KIB: u32 = 128 * 1024;

fn decompress_bounded(
    bytes: &[u8],
    codec: StreamCodec,
    max_bytes: u64,
    max_ratio: f64,
) -> Result<Vec<u8>, (u32, &'static str, String, ProcessingResultCode)> {
    let cap = max_bytes.saturating_add(1);
    let mut out = Vec::new();
    let res: Result<(), String> = match codec {
        StreamCodec::Gzip => {
            let mut dec = MultiGzDecoder::new(Cursor::new(bytes));
            dec.by_ref()
                .take(cap)
                .read_to_end(&mut out)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        StreamCodec::Bzip2 => {
            let mut dec = MultiBzDecoder::new(Cursor::new(bytes));
            dec.by_ref()
                .take(cap)
                .read_to_end(&mut out)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        // Streams block by block with a dictionary limit. `lzma_rs` buffers a whole block in memory
        // before any size check can run.
        StreamCodec::Xz => {
            lzma_rust2::XzReader::new_mem_limit(Cursor::new(bytes), true, MAX_XZ_DECODER_KIB)
                .take(cap)
                .read_to_end(&mut out)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        StreamCodec::Zstd => match zstd::stream::read::Decoder::new(Cursor::new(bytes)) {
            Ok(mut dec) => dec
                .by_ref()
                .take(cap)
                .read_to_end(&mut out)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        },
    };

    if let Err(err) = res {
        return Err((
            5005,
            "ARCH-CORRUPT",
            format!(
                "Corrupt or invalid {} compressed stream: {err}",
                codec.label()
            ),
            ProcessingResultCode::Rejected,
        ));
    }

    if out.len() as u64 > max_bytes {
        return Err((
            9003,
            "ARCH-BOMB",
            format!(
                "{} decompressed stream exceeded policy byte limit ({max_bytes} bytes)",
                codec.label()
            ),
            ProcessingResultCode::ExceededArchiveSize,
        ));
    }
    if out.len() as u64 > MIN_EXPANSION_FLOOR_BYTES {
        let ratio = (out.len() as f64) / (bytes.len().max(1) as f64);
        if ratio > max_ratio {
            return Err((
                9003,
                "ARCH-BOMB",
                format!(
                    "{} expansion ratio ({ratio:.1}x) exceeded policy limit ({max_ratio:.1}x)",
                    codec.label()
                ),
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            ));
        }
    }
    Ok(out)
}

fn compress_canonical(data: &[u8], codec: StreamCodec) -> Result<Vec<u8>, String> {
    match codec {
        StreamCodec::Gzip => {
            let mut enc = GzBuilder::new()
                .mtime(0)
                .write(Vec::new(), GzCompression::default());
            enc.write_all(data).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        StreamCodec::Bzip2 => {
            let mut enc = BzEncoder::new(Vec::new(), BzCompression::default());
            enc.write_all(data).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        StreamCodec::Xz => {
            let mut out = Vec::new();
            let mut cur = Cursor::new(data);
            lzma_rs::xz_compress(&mut cur, &mut out).map_err(|e| e.to_string())?;
            Ok(out)
        }
        StreamCodec::Zstd => {
            zstd::stream::encode_all(Cursor::new(data), 3).map_err(|e| e.to_string())
        }
    }
}

fn inner_filename_for_compressed(safe_name: &str, codec: StreamCodec) -> (String, bool) {
    let lower = safe_name.to_ascii_lowercase();
    match codec {
        StreamCodec::Bzip2 => {
            if lower.ends_with(".tbz2") {
                return (format!("{}.tar", &safe_name[..safe_name.len() - 5]), true);
            }
            if lower.ends_with(".tbz") {
                return (format!("{}.tar", &safe_name[..safe_name.len() - 4]), true);
            }
            if lower.ends_with(".tar.bz2") {
                return (safe_name[..safe_name.len() - 4].to_string(), true);
            }
            if lower.ends_with(".bz2") {
                return (safe_name[..safe_name.len() - 4].to_string(), false);
            }
        }
        StreamCodec::Xz => {
            if lower.ends_with(".txz") {
                return (format!("{}.tar", &safe_name[..safe_name.len() - 4]), true);
            }
            if lower.ends_with(".tar.xz") {
                return (safe_name[..safe_name.len() - 3].to_string(), true);
            }
            if lower.ends_with(".xz") {
                return (safe_name[..safe_name.len() - 3].to_string(), false);
            }
        }
        StreamCodec::Zstd => {
            if lower.ends_with(".tzst") {
                return (format!("{}.tar", &safe_name[..safe_name.len() - 5]), true);
            }
            if lower.ends_with(".tar.zst") {
                return (safe_name[..safe_name.len() - 4].to_string(), true);
            }
            if lower.ends_with(".zst") {
                return (safe_name[..safe_name.len() - 4].to_string(), false);
            }
        }
        StreamCodec::Gzip => {
            if lower.ends_with(".gz") {
                return (safe_name[..safe_name.len() - 3].to_string(), false);
            }
        }
    }
    ("inner.bin".to_string(), false)
}

/// Pure-Rust CDR for `.bz2`/`.tar.bz2`, `.xz`/`.tar.xz`, `.zst`/`.tar.zst`, and single-file `.gz`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_compressed_stream(
    bytes: &[u8],
    codec: StreamCodec,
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
    let engine_name = format!("{}-cdr", codec.label());

    if depth >= policy.archive.max_depth {
        collector.record_issue(
            5005,
            "ARCH-DEPTH",
            "archive.max_depth",
            safe_name,
            format!(
                "Archive nesting depth ({depth}) reached policy limit ({})",
                policy.archive.max_depth
            ),
            "high",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                &engine_name,
                file_type,
                original_filename,
                safe_name.to_string(),
                codec.mime().to_string(),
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

    let remaining = policy
        .archive
        .max_uncompressed_bytes
        .saturating_sub(*shared_uncompressed);
    let inner_bytes = match decompress_bounded(
        bytes,
        codec,
        remaining.min(policy.sys.max_stream_bytes),
        policy.sys.max_expansion_ratio,
    ) {
        Ok(b) => b,
        Err((id, code, msg, rc)) => {
            collector.record_issue(id, code, "archive.structure", safe_name, msg, "high", rc);
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    &engine_name,
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    codec.mime().to_string(),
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

    *shared_uncompressed = shared_uncompressed.saturating_add(inner_bytes.len() as u64);

    let (inner_name, ext_implies_tar) = inner_filename_for_compressed(safe_name, codec);
    let has_ustar = inner_bytes.len() >= 512 && &inner_bytes[257..262] == b"ustar";

    let (mut inner_rep, inner_out_opt) = if has_ustar || ext_implies_tar {
        let inner_sha = sha256_hex(&inner_bytes);
        protect_tar_archive(
            &inner_bytes,
            false,
            "archive/tar",
            &inner_name,
            &inner_name,
            &inner_sha,
            policy,
            depth,
            nested_archives,
            shared_uncompressed,
            started,
        )
    } else {
        let ident = identify_bytes_with_name(&inner_bytes, Some(&inner_name));
        protect_bytes_with_budget(
            &inner_bytes,
            &ident.file_type,
            &inner_name,
            policy,
            depth + 1,
            nested_archives,
            shared_uncompressed,
            started,
        )
    };

    if matches!(
        inner_rep.outcome,
        CdrOutcome::Disallowed | CdrOutcome::Unsupported
    ) {
        inner_rep.engine = engine_name;
        inner_rep.file_type = file_type.to_string();
        inner_rep.original_filename = original_filename.to_string();
        inner_rep.sanitized_filename = safe_name.to_string();
        inner_rep.mime = codec.mime().to_string();
        inner_rep.original_size = bytes.len();
        inner_rep.sanitized_size = 0;
        inner_rep.original_sha256 = original_sha256.to_string();
        inner_rep.sanitized_sha256 = String::new();
        return (inner_rep, None);
    }

    let rebuilt_inner = inner_out_opt.unwrap_or(inner_bytes);
    let recompressed = match compress_canonical(&rebuilt_inner, codec) {
        Ok(b) => b,
        Err(err) => {
            collector.record_issue(
                5005,
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                format!("Failed to recompress {} archive: {err}", codec.label()),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    &engine_name,
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    codec.mime().to_string(),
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

    let out_sha = sha256_hex(&recompressed);
    inner_rep.engine = engine_name;
    inner_rep.file_type = file_type.to_string();
    inner_rep.original_filename = original_filename.to_string();
    inner_rep.sanitized_filename = safe_name.to_string();
    inner_rep.mime = codec.mime().to_string();
    inner_rep.original_size = bytes.len();
    inner_rep.sanitized_size = recompressed.len();
    inner_rep.original_sha256 = original_sha256.to_string();
    inner_rep.sanitized_sha256 = out_sha;
    (inner_rep, Some(recompressed))
}

fn sanitize_member_path(raw: &str) -> String {
    let norm = raw.replace('\\', "/");
    let parts: Vec<&str> = norm
        .split('/')
        .filter(|seg| {
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !(seg.len() >= 2
                    && seg.as_bytes()[0].is_ascii_alphabetic()
                    && seg.as_bytes()[1] == b':')
        })
        .collect();
    if parts.is_empty() {
        "member.bin".to_string()
    } else {
        parts.join("/")
    }
}

fn is_exec_member_7z(file_type: &str, path: &str, bytes: &[u8]) -> bool {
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
    if (bytes.len() >= 2 && &bytes[..2] == b"MZ")
        || (bytes.len() >= 4 && &bytes[..4] == b"\x7FELF")
        || bytes.starts_with(b"#!")
    {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    const BAD: &[&str] = &[
        ".exe",
        ".dll",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".hta",
        ".msi",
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
        ".sh",
        ".jar",
        ".apk",
        ".js",
    ];
    BAD.iter().any(|ext| lower.ends_with(ext))
}

/// Pure-Rust recursive Deep CDR for 7-Zip (`.7z`) archives via `sevenz-rust2`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_7z_archive(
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
    let mime = "application/x-7z-compressed";

    if depth >= policy.archive.max_depth {
        collector.record_issue(
            5005,
            "ARCH-DEPTH",
            "archive.max_depth",
            safe_name,
            format!(
                "7z archive nesting depth ({depth}) reached policy limit ({})",
                policy.archive.max_depth
            ),
            "high",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "7z-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime.to_string(),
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

    *nested_archives += 1;
    let mem_limit_kb = (policy.archive.max_uncompressed_bytes / 1024).max(16 * 1024) as usize;
    let mut decrypted_7z_with_user_password = false;
    // Parse with `Archive::read_with_memory_limit` + single-threaded `BlockDecoder` (`thread_count = 1`)
    // rather than `ArchiveReader::new_with_memory_limit`, which calls `std::thread::available_parallelism()`
    // and triggers `openat("/proc/self/cgroup")` inside strict Linux `seccomp-bpf` CDR workers.
    let mut active_password = Password::empty();
    let archive = match Archive::read_with_memory_limit(
        &mut Cursor::new(bytes),
        &active_password,
        mem_limit_kb,
    ) {
        Ok(a) => a,
        Err(initial_err) => {
            let mut opened = None;
            for candidate in policy
                .decryption_passwords
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .take(8)
            {
                let pw = Password::from(candidate);
                if let Ok(a) =
                    Archive::read_with_memory_limit(&mut Cursor::new(bytes), &pw, mem_limit_kb)
                {
                    decrypted_7z_with_user_password = true;
                    active_password = pw;
                    opened = Some(a);
                    break;
                }
            }
            match opened {
                Some(a) => a,
                None => {
                    let msg = initial_err.to_string();
                    let is_encrypted = msg.to_ascii_lowercase().contains("password")
                        || msg.to_ascii_lowercase().contains("encrypt");
                    let (id, code, rc) = if is_encrypted {
                        (
                            1011,
                            "ARCH-ENCRYPTED",
                            ProcessingResultCode::PasswordProtectedDocument,
                        )
                    } else {
                        (5005, "ARCH-CORRUPT", ProcessingResultCode::Rejected)
                    };
                    collector.record_issue(
                        id,
                        code,
                        "archive.structure",
                        safe_name,
                        format!("Failed to open 7z archive (fail-closed): {msg}"),
                        "high",
                        rc,
                    );
                    return (
                        collector.into_report(
                            CdrOutcome::Disallowed,
                            policy,
                            "7z-cdr",
                            file_type,
                            original_filename,
                            safe_name.to_string(),
                            mime.to_string(),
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
        }
    };
    if decrypted_7z_with_user_password {
        collector.record_remedy(
            1011,
            "ARCH-DECRYPTED",
            "archive.structure",
            safe_name,
            "Decrypted password-protected 7z archive using caller-supplied password for deep CDR",
            "medium",
        );
    }

    let entry_count = archive.files.len();
    if entry_count > policy.archive.max_files || entry_count > policy.sys.max_object_count {
        collector.record_issue(
            9004,
            "ARCH-ENTRIES",
            "archive.max_entries",
            safe_name,
            format!("7z entry count ({entry_count}) exceeds policy safety limit"),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "7z-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime.to_string(),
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

    let max_total = policy.archive.max_uncompressed_bytes;
    let max_ratio = policy.sys.max_expansion_ratio;
    let mut extracted: Vec<(String, Vec<u8>)> = Vec::new();
    let mut abort_err: Option<(u32, &'static str, String, ProcessingResultCode)> = None;

    // `7z a -p` leaves file names readable, so the archive opens without a password and only the
    // first encrypted block shows that one is needed. Find the password that decodes it.
    if !decrypted_7z_with_user_password && !archive.blocks.is_empty() {
        let first_block_opens = |pw: &Password| {
            let mut cursor = Cursor::new(bytes);
            BlockDecoder::new_with_memory_limit(1, mem_limit_kb, 0, &archive, pw, &mut cursor)
                .for_each_entries(&mut |_: &ArchiveEntry, r: &mut dyn Read| {
                    std::io::copy(
                        &mut r.take(policy.sys.max_stream_bytes),
                        &mut std::io::sink(),
                    )?;
                    Ok(false)
                })
                .is_ok()
        };
        let candidates = policy
            .decryption_passwords
            .iter()
            .filter(|p| !p.is_empty())
            .take(8);
        if policy.decryption_passwords.iter().any(|p| !p.is_empty())
            && !first_block_opens(&active_password)
        {
            for candidate in candidates {
                let pw = Password::from(candidate.as_str());
                if first_block_opens(&pw) {
                    active_password = pw;
                    collector.record_remedy(
                        1011,
                        "ARCH-DECRYPTED",
                        "archive.structure",
                        safe_name,
                        "Decrypted password-protected 7z archive using caller-supplied password for deep CDR",
                        "medium",
                    );
                    break;
                }
            }
        }
    }

    let read_res: Result<(), sevenz_rust2::Error> = (|| {
        let mut cursor = Cursor::new(bytes);
        let mut handle_entry = |entry: &ArchiveEntry,
                                r: &mut dyn Read|
         -> Result<bool, sevenz_rust2::Error> {
            if is_timed_out(started, policy) {
                abort_err = Some((
                    9005,
                    "SYS-TIMEOUT",
                    "7z archive CDR timed out".to_string(),
                    ProcessingResultCode::TimeoutExceeded,
                ));
                return Ok(false);
            }
            if entry.is_directory {
                return Ok(true);
            }
            let remaining = max_total.saturating_sub(*shared_uncompressed);
            let cap = remaining.min(policy.sys.max_stream_bytes).saturating_add(1);
            let mut buf = Vec::new();
            if let Err(e) = r.take(cap).read_to_end(&mut buf) {
                abort_err = Some((
                    5005,
                    "ARCH-CORRUPT",
                    format!("Failed to decompress 7z member '{}': {e}", entry.name),
                    ProcessingResultCode::Rejected,
                ));
                return Ok(false);
            }
            *shared_uncompressed = shared_uncompressed.saturating_add(buf.len() as u64);
            if *shared_uncompressed > max_total || buf.len() as u64 > policy.sys.max_stream_bytes {
                abort_err = Some((
                    9003,
                    "ARCH-BOMB",
                    format!("7z uncompressed size exceeded policy limit ({max_total} bytes)"),
                    ProcessingResultCode::ExceededArchiveSize,
                ));
                return Ok(false);
            }
            if *shared_uncompressed > MIN_EXPANSION_FLOOR_BYTES {
                let ratio = (*shared_uncompressed as f64) / (bytes.len().max(1) as f64);
                if ratio > max_ratio {
                    abort_err = Some((
                        9003,
                        "ARCH-BOMB",
                        format!(
                            "7z expansion ratio ({ratio:.1}x) exceeded limit ({max_ratio:.1}x)"
                        ),
                        ProcessingResultCode::ExceededArchiveExpansionFactor,
                    ));
                    return Ok(false);
                }
            }
            extracted.push((entry.name.clone(), buf));
            Ok(true)
        };

        for block_index in 0..archive.blocks.len() {
            let block_dec = BlockDecoder::new_with_memory_limit(
                1,
                mem_limit_kb,
                block_index,
                &archive,
                &active_password,
                &mut cursor,
            );
            let cont = block_dec.for_each_entries(&mut handle_entry)?;
            if !cont {
                return Ok(());
            }
        }
        // Handle zero-stream / empty entries not backed by a compression block.
        for file_index in 0..archive.files.len() {
            if archive.stream_map.file_block_index[file_index].is_none() {
                let file = &archive.files[file_index];
                let empty_reader: &mut dyn Read = &mut ([0u8; 0].as_slice());
                let cont = handle_entry(file, empty_reader)?;
                if !cont {
                    return Ok(());
                }
            }
        }
        Ok(())
    })();

    if let Some((id, code, msg, rc)) = abort_err {
        collector.record_issue(id, code, "archive.structure", safe_name, msg, "high", rc);
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "7z-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime.to_string(),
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
    if let Err(err) = read_res {
        let msg = err.to_string();
        let is_enc = msg.to_ascii_lowercase().contains("password")
            || msg.to_ascii_lowercase().contains("encrypt");
        let (id, code, rc) = if is_enc {
            (
                1011,
                "ARCH-ENCRYPTED",
                ProcessingResultCode::PasswordProtectedDocument,
            )
        } else {
            (5005, "ARCH-CORRUPT", ProcessingResultCode::Rejected)
        };
        collector.record_issue(
            id,
            code,
            "archive.structure",
            safe_name,
            format!("Failed reading 7z archive entries: {msg}"),
            "high",
            rc,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "7z-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime.to_string(),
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

    collector.object_count = extracted.len().max(1);
    let mut rebuilt_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut output_paths: BTreeSet<String> = BTreeSet::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mut manifest = ArchiveManifest::default();

    for (orig_name, member_bytes) in extracted {
        let mut effective_name = orig_name.clone();
        if is_zip_slip_path(&orig_name) {
            let strip = collector.apply(
                policy.archive.unsafe_entry_paths,
                5002,
                "ARCH-ZIPSLIP",
                "archive.unsafe_entry_paths",
                &orig_name,
                format!("Sanitized unsafe path traversal member '{orig_name}' in 7z archive"),
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "7z-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime.to_string(),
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
            if strip {
                effective_name = sanitize_member_path(&orig_name);
            }
        }
        // Keep both files when names collide or differ only in case, under distinct names.
        let unique_name = dedup_archive_path(&effective_name, &seen_paths);
        if unique_name != effective_name {
            collector.record_remedy(
                5006,
                "ARCH-DUPLICATE",
                "archive.structure",
                &effective_name,
                format!("Renamed duplicate 7z member '{effective_name}' to '{unique_name}'"),
                "medium",
            );
            effective_name = unique_name;
        }
        seen_paths.insert(effective_name.to_ascii_lowercase());

        let ident = identify_bytes_with_name(&member_bytes, Some(&effective_name));
        if is_exec_member_7z(&ident.file_type, &effective_name, &member_bytes) {
            let strip = collector.apply(
                policy.archive.strip_executables,
                5003,
                "ARCH-EXEC",
                "archive.strip_executables",
                &effective_name,
                format!(
                    "Stripped executable 7z member '{}' ({})",
                    effective_name, ident.file_type
                ),
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "7z-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime.to_string(),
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
            if strip {
                archive_members.push(ArchiveMemberReport {
                    path: effective_name.clone(),
                    file_type: ident.file_type,
                    engine: "7z-cdr".to_string(),
                    outcome: CdrOutcome::Sanitised,
                    sanitised_count: 1,
                    issue_count: 0,
                    original_size: member_bytes.len(),
                    sanitized_size: 0,
                });
                manifest.failed.push(ArchiveManifestEntry {
                    filename: effective_name,
                    original_filename: orig_name,
                    outcome: CdrOutcome::Sanitised,
                    reason: Some("Executable member stripped by policy".to_string()),
                });
                continue;
            }
        }

        let (sub_rep, sub_out) = protect_bytes_with_budget(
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
            engine: sub_rep.engine.clone(),
            outcome: sub_rep.outcome,
            sanitised_count: sub_rep.sanitisation_items.len(),
            issue_count: sub_rep.issue_items.len(),
            original_size: sub_rep.original_size,
            sanitized_size: sub_rep.sanitized_size,
        });

        match sub_rep.outcome {
            CdrOutcome::Clean | CdrOutcome::Sanitised => {
                if sub_rep.outcome == CdrOutcome::Sanitised {
                    collector.modified = true;
                    for item in sub_rep.sanitisation_items {
                        collector.push_sanitisation_item(item);
                    }
                }
                let final_name =
                    output_member_path(&effective_name, &sub_rep.sanitized_filename, &output_paths);
                output_paths.insert(final_name.to_ascii_lowercase());
                manifest.rebuilt.push(ArchiveManifestEntry {
                    filename: final_name.clone(),
                    original_filename: orig_name,
                    outcome: sub_rep.outcome,
                    reason: None,
                });
                rebuilt_entries.push((final_name, sub_out.unwrap_or(member_bytes)));
            }
            CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
                match policy.archive.on_disallowed_member {
                    PolicyAction::Disallow => {
                        collector.record_issue(
                            5004,
                            "ARCH-MEMBER-DISALLOWED",
                            "archive.on_disallowed_member",
                            &effective_name,
                            format!(
                                "7z member '{effective_name}' disallowed/unsupported under fail-closed policy"
                            ),
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        return (
                            collector.into_report(
                                CdrOutcome::Disallowed,
                                policy,
                                "7z-cdr",
                                file_type,
                                original_filename,
                                safe_name.to_string(),
                                mime.to_string(),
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
                    PolicyAction::Sanitise | PolicyAction::Allow => {
                        collector.modified = true;
                        collector.push_sanitisation_item(make_item(
                            5004,
                            "ARCH-MEMBER-DROPPED",
                            "archive.on_disallowed_member",
                            &effective_name,
                            format!("Dropped disallowed/unsupported 7z member '{effective_name}'"),
                            "medium",
                            "sanitised",
                            1,
                        ));
                        manifest.failed.push(ArchiveManifestEntry {
                            filename: effective_name,
                            original_filename: orig_name,
                            outcome: sub_rep.outcome,
                            reason: Some("Dropped by archive policy".to_string()),
                        });
                    }
                }
            }
        }
    }

    // Rebuild clean deterministic 7z container
    rebuilt_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let out_7z = {
        let mut writer = match ArchiveWriter::new(Cursor::new(Vec::new())) {
            Ok(w) => w,
            Err(err) => {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    safe_name,
                    format!("Failed initializing rebuilt 7z archive: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "7z-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime.to_string(),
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
        };
        for (name, data) in &rebuilt_entries {
            let entry = ArchiveEntry::new_file(name);
            if let Err(err) = writer.push_archive_entry(entry, Some(Cursor::new(data.as_slice()))) {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    name,
                    format!("Failed writing rebuilt 7z member '{name}': {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "7z-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime.to_string(),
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
        }
        match writer.finish() {
            Ok(cur) => cur.into_inner(),
            Err(err) => {
                collector.record_issue(
                    5005,
                    "ARCH-CORRUPT",
                    "archive.structure",
                    safe_name,
                    format!("Failed finalizing rebuilt 7z archive: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "7z-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime.to_string(),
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
        }
    };

    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let out_sha = sha256_hex(&out_7z);
    (
        collector.into_report(
            outcome,
            policy,
            "7z-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            mime.to_string(),
            bytes.len(),
            out_7z.len(),
            original_sha256,
            out_sha,
            "signature match",
            started,
            archive_members,
            Some(manifest),
        ),
        Some(out_7z),
    )
}
