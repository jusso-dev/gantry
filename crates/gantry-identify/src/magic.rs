use std::io::{Cursor, Read};

use goblin::elf::header::{ELFCLASS32, ELFCLASS64, ET_DYN, ET_EXEC, ET_REL};
use goblin::mach::Mach;
use goblin::Object;
use zip::ZipArchive;

/// Minimum byte size of a ZIP End of Central Directory (EOCD) record.
const ZIP_EOCD_MIN_SIZE: usize = 22;
/// Trailing search window covering the maximum 64 KiB ZIP EOCD comment plus fixed EOCD header.
const ZIP_EOCD_SEARCH_WINDOW: usize = 65_558;
/// Maximum allowed ZIP Central Directory size (16 MiB).
pub const MAX_ZIP_CENTRAL_DIRECTORY_SIZE: u64 = 16 * 1024 * 1024;
/// Maximum allowed ZIP64 EOCD extensible data sector size (64 KiB).
pub const MAX_ZIP64_EXTENSIBLE_DATA_SIZE: u64 = 64 * 1024;
/// Fixed size of a ZIP64 EOCD Locator record.
const ZIP64_LOCATOR_SIZE: usize = 20;
/// Fixed header size of a ZIP64 EOCD record (4-byte sig + 8-byte size + 44-byte fixed fields).
const ZIP64_EOCD_FIXED_SIZE: usize = 56;
/// Fixed body size stored in ZIP64 EOCD `size_of_record` field when extensible data is empty.
const ZIP64_EOCD_MIN_RECORD_SIZE: u64 = 44;

/// Pre-validate raw ZIP bytes before handing them to `zip::ZipArchive::new`.
///
/// Guards against multi-EOCD backtracking DoS (scanning the trailing window to reject multiple
/// `PK\x05\x06` EOCD signatures), bounds central directory size (`<= 16 MiB`), bounds ZIP64
/// extensible data sectors (`<= 64 KiB`), and rejects truncated or malformed ZIP64 locators.
pub fn validate_zip_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < ZIP_EOCD_MIN_SIZE {
        return Err("ZIP archive is too small to contain an EOCD record".to_string());
    }

    let tail_len = bytes.len().min(ZIP_EOCD_SEARCH_WINDOW);
    let tail_start = bytes.len() - tail_len;
    let tail = &bytes[tail_start..];

    let mut eocd_rel_pos: Option<usize> = None;
    let mut eocd_count: usize = 0;
    for (idx, w) in tail.windows(4).enumerate() {
        if w == b"PK\x05\x06" {
            eocd_count += 1;
            if eocd_count > 1 {
                return Err(
                    "multiple ZIP EOCD signatures in trailing window (potential backtracking/cloaking archive)"
                        .to_string(),
                );
            }
            eocd_rel_pos = Some(idx);
        }
    }

    let eocd_pos = match eocd_rel_pos {
        Some(rel) => tail_start + rel,
        None => return Err("missing ZIP EOCD signature".to_string()),
    };

    if eocd_pos + ZIP_EOCD_MIN_SIZE > bytes.len() {
        return Err("truncated ZIP EOCD record".to_string());
    }

    let eocd = &bytes[eocd_pos..eocd_pos + ZIP_EOCD_MIN_SIZE];
    let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
    let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
    let entries_disk = u16::from_le_bytes([eocd[8], eocd[9]]);
    let entries_total = u16::from_le_bytes([eocd[10], eocd[11]]);
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]);
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]);
    let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;

    if eocd_pos + ZIP_EOCD_MIN_SIZE + comment_len > bytes.len() {
        return Err("truncated ZIP EOCD comment".to_string());
    }

    let has_zip64_sentinel = disk_num == u16::MAX
        || cd_disk == u16::MAX
        || entries_disk == u16::MAX
        || entries_total == u16::MAX
        || cd_size == u32::MAX
        || cd_offset == u32::MAX;
    let has_zip64_locator_sig = eocd_pos >= ZIP64_LOCATOR_SIZE
        && &bytes[eocd_pos - ZIP64_LOCATOR_SIZE..eocd_pos - ZIP64_LOCATOR_SIZE + 4]
            == b"PK\x06\x07";

    if has_zip64_sentinel || has_zip64_locator_sig {
        if eocd_pos < ZIP64_LOCATOR_SIZE {
            return Err("truncated ZIP64 EOCD locator".to_string());
        }
        let loc_pos = eocd_pos - ZIP64_LOCATOR_SIZE;
        let loc = &bytes[loc_pos..eocd_pos];
        if &loc[0..4] != b"PK\x06\x07" {
            return Err("missing or malformed ZIP64 EOCD locator signature".to_string());
        }
        let loc_cd_disk = u32::from_le_bytes([loc[4], loc[5], loc[6], loc[7]]);
        let eocd64_offset = u64::from_le_bytes([
            loc[8], loc[9], loc[10], loc[11], loc[12], loc[13], loc[14], loc[15],
        ]);
        let total_disks = u32::from_le_bytes([loc[16], loc[17], loc[18], loc[19]]);

        if loc_cd_disk != 0 || total_disks > 1 {
            return Err("multi-disk ZIP64 archives are not supported".to_string());
        }
        if eocd64_offset >= loc_pos as u64 {
            return Err("invalid ZIP64 EOCD offset in locator".to_string());
        }
        let eocd64_pos =
            usize::try_from(eocd64_offset).map_err(|_| "ZIP64 EOCD offset overflow".to_string())?;
        if eocd64_pos + ZIP64_EOCD_FIXED_SIZE > loc_pos {
            return Err("truncated ZIP64 EOCD record".to_string());
        }

        let e64 = &bytes[eocd64_pos..eocd64_pos + ZIP64_EOCD_FIXED_SIZE];
        if &e64[0..4] != b"PK\x06\x06" {
            return Err("invalid ZIP64 EOCD signature".to_string());
        }
        let record_size = u64::from_le_bytes([
            e64[4], e64[5], e64[6], e64[7], e64[8], e64[9], e64[10], e64[11],
        ]);
        let disk_num64 = u32::from_le_bytes([e64[16], e64[17], e64[18], e64[19]]);
        let cd_disk64 = u32::from_le_bytes([e64[20], e64[21], e64[22], e64[23]]);
        let entries_disk64 = u64::from_le_bytes([
            e64[24], e64[25], e64[26], e64[27], e64[28], e64[29], e64[30], e64[31],
        ]);
        let entries_total64 = u64::from_le_bytes([
            e64[32], e64[33], e64[34], e64[35], e64[36], e64[37], e64[38], e64[39],
        ]);
        let cd_size64 = u64::from_le_bytes([
            e64[40], e64[41], e64[42], e64[43], e64[44], e64[45], e64[46], e64[47],
        ]);
        let cd_offset64 = u64::from_le_bytes([
            e64[48], e64[49], e64[50], e64[51], e64[52], e64[53], e64[54], e64[55],
        ]);

        if record_size < ZIP64_EOCD_MIN_RECORD_SIZE {
            return Err("invalid ZIP64 EOCD record size".to_string());
        }
        let expected_len = (loc_pos - eocd64_pos) as u64;
        if record_size.checked_add(12) != Some(expected_len) {
            return Err("inconsistent ZIP64 EOCD record length".to_string());
        }
        let extensible_len = record_size - ZIP64_EOCD_MIN_RECORD_SIZE;
        if extensible_len > MAX_ZIP64_EXTENSIBLE_DATA_SIZE {
            return Err(format!(
                "ZIP64 extensible data sector ({extensible_len} bytes) exceeds limit ({MAX_ZIP64_EXTENSIBLE_DATA_SIZE} bytes)"
            ));
        }
        if disk_num64 != 0 || cd_disk64 != 0 || entries_disk64 != entries_total64 {
            return Err("multi-disk ZIP64 archives are not supported".to_string());
        }
        if cd_size64 > MAX_ZIP_CENTRAL_DIRECTORY_SIZE {
            return Err(format!(
                "ZIP64 central directory size ({cd_size64} bytes) exceeds limit ({MAX_ZIP_CENTRAL_DIRECTORY_SIZE} bytes)"
            ));
        }
        if cd_size64 > eocd64_offset {
            return Err("ZIP64 central directory size exceeds EOCD64 offset".to_string());
        }
        if (entries_total64 == 0 && cd_offset64 > eocd64_offset)
            || (entries_total64 > 0 && cd_offset64 >= eocd64_offset)
        {
            return Err("invalid ZIP64 central directory offset".to_string());
        }
        if entries_total64.saturating_mul(46) > cd_size64 {
            return Err("ZIP64 entry count exceeds central directory bounds".to_string());
        }
    } else {
        if disk_num != 0 || cd_disk != 0 || entries_disk != entries_total {
            return Err("multi-disk ZIP archives are not supported".to_string());
        }
        let cd_size_u64 = u64::from(cd_size);
        let cd_offset_u64 = u64::from(cd_offset);
        if cd_size_u64 > MAX_ZIP_CENTRAL_DIRECTORY_SIZE {
            return Err(format!(
                "ZIP central directory size ({cd_size_u64} bytes) exceeds limit ({MAX_ZIP_CENTRAL_DIRECTORY_SIZE} bytes)"
            ));
        }
        if cd_size_u64 > eocd_pos as u64 {
            return Err("ZIP central directory size exceeds EOCD offset".to_string());
        }
        if (entries_total == 0 && cd_offset_u64 > eocd_pos as u64)
            || (entries_total > 0 && cd_offset_u64 >= eocd_pos as u64)
        {
            return Err("invalid ZIP central directory offset".to_string());
        }
        if u64::from(entries_total).saturating_mul(46) > cd_size_u64 {
            return Err("ZIP entry count exceeds central directory bounds".to_string());
        }
    }

    Ok(())
}

/// Pre-validate raw ZIP bytes, open a `ZipArchive`, reject duplicate entry names, and verify
/// local-vs-central header consistency.
pub fn open_zip_validated(bytes: &[u8]) -> Result<ZipArchive<Cursor<&[u8]>>, String> {
    validate_zip_bytes(bytes)?;
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("invalid ZIP archive: {e}"))?;
    if archive.has_duplicate_names() {
        return Err("ZIP archive contains duplicate entry names".to_string());
    }
    archive
        .validate_header_consistency()
        .map_err(|e| format!("ZIP header consistency check failed: {e}"))?;
    Ok(archive)
}

/// Type classification output: Assemblyline type string, MIME type, and human-readable magic string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeMatch {
    pub file_type: String,
    pub mime: String,
    pub magic: String,
}

impl TypeMatch {
    pub fn new(
        file_type: impl Into<String>,
        mime: impl Into<String>,
        magic: impl Into<String>,
    ) -> Self {
        Self {
            file_type: file_type.into(),
            mime: mime.into(),
            magic: magic.into(),
        }
    }
}

/// Inspect binary magic bytes, headers (PE/ELF/Mach-O via `goblin` + fallback), containers (ZIP/OLE2/PDF),
/// archives, images, network captures, and database formats.
pub fn identify_binary(data: &[u8]) -> Option<TypeMatch> {
    if data.is_empty() {
        return Some(TypeMatch::new("empty", "application/x-empty", "empty"));
    }

    // 1. Executables: PE / DOS (MZ)
    if data.len() >= 2 && &data[..2] == b"MZ" {
        if let Some(pe_match) = inspect_pe(data) {
            return Some(pe_match);
        }
    }

    // 2. ELF (\x7FELF)
    if data.len() >= 16 && &data[..4] == b"\x7FELF" {
        return Some(inspect_elf(data));
    }

    // 3. Mach-O & Java Class
    if data.len() >= 4 {
        let magic4 = &data[..4];
        match magic4 {
            // 32-bit / 64-bit Mach-O (big or little endian)
            [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCF, 0xFA, 0xED, 0xFE] => {
                return Some(inspect_macho(data));
            }
            // Universal / Fat Mach-O OR Java .class (0xCAFEBABE)
            [0xCA, 0xFE, 0xBA, 0xBE] if data.len() >= 8 => {
                let n = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                // Java class files have minor_version (u16) + major_version (u16 >= 45).
                // Fat Mach-O has nfat_arch typically in 1..=20.
                if (1..=20).contains(&n) {
                    return Some(TypeMatch::new(
                        "executable/mach-o",
                        "application/x-mach-binary",
                        format!("Mach-O universal binary with {n} architectures"),
                    ));
                }
                let major = u16::from_be_bytes([data[6], data[7]]);
                if major >= 45 {
                    return Some(TypeMatch::new(
                        "java/class",
                        "application/java-vm",
                        format!("compiled Java class data, version {major}.0"),
                    ));
                }
            }
            // WebAssembly
            [0x00, b'a', b's', b'm'] => {
                return Some(TypeMatch::new(
                    "executable/web/wasm",
                    "application/wasm",
                    "WebAssembly (wasm) binary module",
                ));
            }
            _ => {}
        }
    }

    // 4. Android DEX
    if data.len() >= 8 && &data[..4] == b"dex\n" && data[7] == 0 {
        return Some(TypeMatch::new(
            "android/dex",
            "application/octet-stream",
            "Dalvik dex file",
        ));
    }

    // 5. PDF (%PDF-) — allow small leading whitespace/BOM
    if starts_with_pdf(data) {
        let encrypted = contains_bytes(data, b"/Encrypt");
        let magic = if encrypted {
            "PDF document (encrypted)"
        } else {
            "PDF document"
        };
        return Some(TypeMatch::new("document/pdf", "application/pdf", magic));
    }

    // 6. ZIP and ZIP-based containers (DOCX/XLSX/PPTX/APK/JAR/ODT)
    if data.len() >= 4
        && (&data[..4] == b"PK\x03\x04"
            || &data[..4] == b"PK\x05\x06"
            || &data[..4] == b"PK\x07\x08")
    {
        return Some(inspect_zip(data));
    }

    // 7. OLE2 Compound Document (Word/Excel/PowerPoint/MSI/OLE)
    if data.len() >= 8 && data[..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        return Some(inspect_ole2(data));
    }

    // 8. RTF
    if data.len() >= 5 && (&data[..5] == b"{\\rtf" || &data[..5] == b"{\\RTF") {
        return Some(TypeMatch::new(
            "document/office/rtf",
            "text/rtf",
            "Rich Text Format data",
        ));
    }

    // 9. Archives: GZIP, BZIP2, XZ, ZSTD, 7-Zip, RAR, TAR, CAB, CaRT
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return Some(TypeMatch::new(
            "archive/gzip",
            "application/gzip",
            "gzip compressed data",
        ));
    }
    if data.len() >= 3 && &data[..3] == b"BZh" {
        return Some(TypeMatch::new(
            "archive/bzip2",
            "application/x-bzip2",
            "bzip2 compressed data",
        ));
    }
    if data.len() >= 6 && data[..6] == [0xFD, b'7', b'z', b'X', b'Z', 0x00] {
        return Some(TypeMatch::new(
            "archive/xz",
            "application/x-xz",
            "XZ compressed data",
        ));
    }
    if data.len() >= 4 && data[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return Some(TypeMatch::new(
            "archive/zstd",
            "application/zstd",
            "Zstandard compressed data",
        ));
    }
    if data.len() >= 6 && data[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Some(TypeMatch::new(
            "archive/7-zip",
            "application/x-7z-compressed",
            "7-zip archive data",
        ));
    }
    if data.len() >= 7 && &data[..7] == b"Rar!\x1A\x07\x00"
        || (data.len() >= 8 && &data[..8] == b"Rar!\x1A\x07\x01\x00")
    {
        return Some(TypeMatch::new(
            "archive/rar",
            "application/vnd.rar",
            "RAR archive data",
        ));
    }
    if data.len() >= 4 && &data[..4] == b"MSCF" {
        return Some(TypeMatch::new(
            "archive/cabinet",
            "application/vnd.ms-cab-compressed",
            "Microsoft Cabinet archive data",
        ));
    }
    if data.len() >= 6 && &data[..6] == b"CART\x01\x00" {
        return Some(TypeMatch::new(
            "archive/cart",
            "application/octet-stream",
            "CaRT neutered malware container",
        ));
    }

    // 10. Images: PNG, JPEG, GIF, BMP, WebP, TIFF, ICO
    if data.len() >= 8 && data[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(TypeMatch::new("image/png", "image/png", "PNG image data"));
    }
    if data.len() >= 3 && data[..3] == [0xFF, 0xD8, 0xFF] {
        return Some(TypeMatch::new(
            "image/jpeg",
            "image/jpeg",
            "JPEG image data",
        ));
    }
    if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        return Some(TypeMatch::new("image/gif", "image/gif", "GIF image data"));
    }
    if data.len() >= 14 && &data[..2] == b"BM" {
        let bmp_size = u32::from_le_bytes([data[2], data[3], data[4], data[5]]) as usize;
        let reserved = u32::from_le_bytes([data[6], data[7], data[8], data[9]]);
        if reserved == 0
            && (bmp_size == data.len() || (bmp_size >= 14 && bmp_size <= data.len() + 64))
        {
            return Some(TypeMatch::new(
                "image/bmp",
                "image/bmp",
                "PC bitmap, Windows 3.x format",
            ));
        }
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return Some(TypeMatch::new(
            "image/webp",
            "image/webp",
            "RIFF WebP image",
        ));
    }
    if data.len() >= 4
        && (data[..4] == [b'I', b'I', 0x2A, 0x00] || data[..4] == [b'M', b'M', 0x00, 0x2A])
    {
        return Some(TypeMatch::new(
            "image/tiff",
            "image/tiff",
            "TIFF image data",
        ));
    }
    if data.len() >= 6 && data[..4] == [0x00, 0x00, 0x01, 0x00] {
        let count = u16::from_le_bytes([data[4], data[5]]);
        if count > 0 && count < 64 {
            return Some(TypeMatch::new(
                "image/icon",
                "image/x-icon",
                "MS Windows icon resource",
            ));
        }
    }
    if data.len() >= 14 && &data[..4] == b"qoif" {
        return Some(TypeMatch::new(
            "image/qoi",
            "image/qoi",
            "Quite OK Image (QOI)",
        ));
    }
    if data.len() >= 7
        && data[0] == b'P'
        && (b'1'..=b'7').contains(&data[1])
        && data[2].is_ascii_whitespace()
    {
        let is_pam =
            data[1] == b'7' && data[..data.len().min(64)].windows(5).any(|w| w == b"WIDTH");
        let is_classic = data[1] != b'7' && {
            let mut idx = 3usize;
            while idx < data.len().min(1024) && data[idx].is_ascii_whitespace() {
                idx += 1;
            }
            idx < data.len() && (data[idx] == b'#' || data[idx].is_ascii_digit())
        };
        if is_pam || is_classic {
            return Some(TypeMatch::new(
                "image/pnm",
                "image/x-portable-anymap",
                "Netpbm portable image (PNM/PAM)",
            ));
        }
    }

    // 11. Network captures: PCAP & PCAPNG
    if data.len() >= 4 {
        match &data[..4] {
            [0xD4, 0xC3, 0xB2, 0xA1]
            | [0xA1, 0xB2, 0xC3, 0xD4]
            | [0x4D, 0x3C, 0xB2, 0xA1]
            | [0xA1, 0xB2, 0x3C, 0x4D] => {
                return Some(TypeMatch::new(
                    "network/pcap",
                    "application/vnd.tcpdump.pcap",
                    "tcpdump capture file (pcap)",
                ));
            }
            [0x0A, 0x0D, 0x0D, 0x0A] if data.len() >= 12 => {
                let bom = &data[8..12];
                if bom == [0x4D, 0x3C, 0x2B, 0x1A] || bom == [0x1A, 0x2B, 0x3C, 0x4D] {
                    return Some(TypeMatch::new(
                        "network/pcap",
                        "application/x-pcapng",
                        "pcapng capture file",
                    ));
                }
            }
            _ => {}
        }
    }

    // 12. SQLite, LNK, EVTX, Minidump
    if data.len() >= 16 && &data[..16] == b"SQLite format 3\0" {
        return Some(TypeMatch::new(
            "db/sqlite",
            "application/vnd.sqlite3",
            "SQLite 3.x database",
        ));
    }
    if data.len() >= 20
        && data[..4] == [0x4C, 0x00, 0x00, 0x00]
        && data[4..20]
            == [
                0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x46,
            ]
    {
        return Some(TypeMatch::new(
            "shortcut/windows",
            "application/x-ms-shortcut",
            "MS Windows shortcut (LNK)",
        ));
    }
    if data.len() >= 8 && &data[..8] == b"ElfFile\0" {
        return Some(TypeMatch::new(
            "metadata/sysmon/evt",
            "application/octet-stream",
            "MS Windows Vista Event Log (EVTX)",
        ));
    }
    if data.len() >= 4 && &data[..4] == b"MDMP" {
        return Some(TypeMatch::new(
            "metadata/minidump",
            "application/octet-stream",
            "Windows Minidump crash dump",
        ));
    }

    // 13. Formats that only have a name so far: nothing here looks inside them.
    if let Some(found) = identify_media(data) {
        return Some(found);
    }

    // 14. AI models
    if let Some(found) = crate::models::identify_model(data) {
        return Some(found);
    }

    // 15. POSIX TAR (checked after unambiguous offset-0 binary signatures, with header checksum verification)
    if is_valid_posix_tar_header(data) {
        return Some(TypeMatch::new(
            "archive/tar",
            "application/x-tar",
            "POSIX tar archive",
        ));
    }

    // Encrypted text is still text.
    identify_closed_container(data)
        .filter(|_| !crate::is_likely_text(data))
        .map(|found| TypeMatch::new(found.file_type, "application/octet-stream", found.kind))
}

/// Fonts, sound, video, and pictures of the less common kinds.
/// Recognise video, sound, fonts, and pictures.
pub fn identify_media(data: &[u8]) -> Option<TypeMatch> {
    // Text can start with the same letters.
    if crate::is_likely_text(data) {
        return None;
    }
    const STARTS: &[(&[u8], &str, &str, &str)] = &[
        (b"wOFF", "font/woff", "font/woff", "Web Open Font Format"),
        (
            b"wOF2",
            "font/woff2",
            "font/woff2",
            "Web Open Font Format 2",
        ),
        (b"OTTO", "font/otf", "font/otf", "OpenType font"),
        (
            b"ttcf",
            "font/collection",
            "font/collection",
            "TrueType font collection",
        ),
        (
            b"ID3",
            "audio/mpeg",
            "audio/mpeg",
            "MP3 audio with an ID3 tag",
        ),
        (b"OggS", "audio/ogg", "application/ogg", "Ogg data"),
        (b"fLaC", "audio/flac", "audio/flac", "FLAC audio"),
        (
            b"\x1A\x45\xDF\xA3",
            "video/matroska",
            "video/x-matroska",
            "Matroska or WebM video",
        ),
        (
            b"8BPS\0\x01",
            "image/psd",
            "image/vnd.adobe.photoshop",
            "Photoshop image",
        ),
        (
            b"\0\0\0\x0CjP  \r\n\x87\n",
            "image/jp2",
            "image/jp2",
            "JPEG 2000 image",
        ),
        (
            b"\xD7\xCD\xC6\x9A",
            "image/wmf",
            "image/wmf",
            "Windows metafile",
        ),
        (
            b"FasdUAS ",
            "code/applescript",
            "application/octet-stream",
            "compiled AppleScript",
        ),
    ];
    let named = |&(_, file_type, mime, kind): &(&[u8], &str, &str, &str)| {
        TypeMatch::new(file_type, mime, kind)
    };
    if let Some(found) = STARTS.iter().find(|(start, ..)| data.starts_with(start)) {
        return Some(named(found));
    }
    let at = |from: usize, with: &[u8]| data.get(from..).is_some_and(|d| d.starts_with(with));
    // TrueType: a version, the number of tables, and then the name of the first table.
    if at(0, b"\0\x01\0\0") || at(0, b"true") {
        let tables = data.get(4..6).map(|n| u16::from_be_bytes([n[0], n[1]]));
        let name = data
            .get(12..16)
            .is_some_and(|name| name.iter().all(|b| b.is_ascii_graphic() || *b == b' '));
        if tables.is_some_and(|n| (1..=64).contains(&n)) && name {
            return Some(TypeMatch::new("font/ttf", "font/ttf", "TrueType font"));
        }
    }
    if at(0, b"RIFF") {
        return match data.get(8..12)? {
            b"WAVE" => Some(TypeMatch::new("audio/wav", "audio/wav", "WAVE audio")),
            b"AVI " => Some(TypeMatch::new("video/avi", "video/x-msvideo", "AVI video")),
            b"ACON" => Some(TypeMatch::new(
                "image/ani",
                "application/x-navi-animation",
                "Windows animated cursor",
            )),
            _ => None,
        };
    }
    if at(4, b"ftyp") {
        return Some(match data.get(8..12)? {
            b"avif" | b"avis" => TypeMatch::new("image/avif", "image/avif", "AVIF image"),
            b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" | b"mif1" | b"msf1" => {
                TypeMatch::new("image/heif", "image/heif", "HEIF image")
            }
            b"qt  " => TypeMatch::new("video/quicktime", "video/quicktime", "QuickTime video"),
            b"M4A " | b"M4B " => TypeMatch::new("audio/mp4", "audio/mp4", "MPEG-4 audio"),
            _ => TypeMatch::new("video/mp4", "video/mp4", "MPEG-4 video"),
        });
    }
    // QuickTime files of old cameras have no name for themselves.
    if at(4, b"moov") || at(4, b"mdat") || at(4, b"wide") && at(12, b"mdat") {
        let found = TypeMatch::new("video/quicktime", "video/quicktime", "QuickTime video");
        return Some(found);
    }
    if crate::mp3::starts_with_frames(data) {
        return Some(TypeMatch::new("audio/mpeg", "audio/mpeg", "MP3 audio"));
    }
    (at(0, b"\x01\0\0\0") && at(40, b" EMF"))
        .then(|| TypeMatch::new("image/emf", "image/emf", "Windows enhanced metafile"))
}

const ENCRYPTED: &str = "archive/encrypted";

/// A file that holds others, or hides what it holds, in a way that cannot be read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedContainer {
    pub file_type: &'static str,
    /// What files of this kind are called, in the plural.
    pub kind: &'static str,
}

/// Recognise a [`ClosedContainer`].
pub fn identify_closed_container(data: &[u8]) -> Option<ClosedContainer> {
    const DISK: &str = "disk images";
    const STARTS: &[(usize, &[u8], &str, &str)] = &[
        (0, b"Rar!\x1A\x07", "archive/rar", "RAR archives"),
        (0, b"MSCF\0\0\0\0", "archive/cabinet", "CAB archives"),
        (0, b"\x1F\x9D", "archive/compress", "compress (.Z) files"),
        (0, b"\x1F\xA0", "archive/compress", "compress (.Z) files"),
        (0, b"LZIP", "archive/lzip", "lzip files"),
        (0, b"\x89LZO\0\r\n\x1A\n", "archive/lzop", "lzop files"),
        (0, b"LRZI", "archive/lrzip", "lrzip files"),
        (0, b"xar!", "archive/xar", "XAR archives"),
        (0, b"!<arch>\n", "archive/ar", "ar archives"),
        (0, b"070701", "archive/cpio", "cpio archives"),
        (0, b"070702", "archive/cpio", "cpio archives"),
        (0, b"070707", "archive/cpio", "cpio archives"),
        (0, b"\xC7\x71", "archive/cpio", "cpio archives"),
        (2, b"-lh", "archive/lha", "LHA archives"),
        (7, b"**ACE**", "archive/ace", "ACE archives"),
        (0, b"EGGA", "archive/egg", "EGG archives"),
        (0, b"ALZ\x01", "archive/alz", "ALZ archives"),
        (0, b"SIT!", "archive/stuffit", "StuffIt archives"),
        (0, b"StuffIt (c)", "archive/stuffit", "StuffIt archives"),
        (0, b"ITSF\x03\0\0\0", "archive/chm", "compiled help files"),
        (0, b"!BDN", "archive/pst", "Outlook data files"),
        (
            0,
            b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D",
            "document/onenote",
            "OneNote files",
        ),
        (0, b"MSWIM\0\0\0", "archive/wim", DISK),
        (0, b"vhdxfile", "archive/vhd", DISK),
        (0, b"conectix", "archive/vhd", DISK),
        (0, b"KDMV", "archive/vmdk", DISK),
        (0, b"QFI\xFB", "archive/qcow", DISK),
        (0, b"hsqs", "archive/squashfs", DISK),
        (32769, b"CD001", "archive/iso", DISK),
        (3, b"-FVE-FS-", ENCRYPTED, "encrypted disk images"),
        (0, b"LUKS\xBA\xBE", ENCRYPTED, "encrypted disk images"),
        (0, b"Salted__", ENCRYPTED, "encrypted files"),
        (0, b"age-encryption.org/", ENCRYPTED, "encrypted files"),
        (
            0,
            b"-----BEGIN PGP MESSAGE-----",
            ENCRYPTED,
            "encrypted files",
        ),
        (0, b"\x03\xD9\xA2\x9A", ENCRYPTED, "password databases"),
        (
            0,
            b"\x78\x9F\x3E\x22",
            "archive/tnef",
            "Outlook winmail.dat files",
        ),
        (4, b"Standard ACE DB", "document/access", "Access databases"),
        (4, b"Standard Jet DB", "document/access", "Access databases"),
        (32769, b"BEA01", "archive/udf", DISK),
        (32769, b"NSR0", "archive/udf", DISK),
        (1024, b"H+\0\x04", "archive/hfs", DISK),
        (1024, b"HX\0\x05", "archive/hfs", DISK),
        (0, b"\xED\xAB\xEE\xDB", "archive/rpm", "RPM packages"),
        (0, b"\x60\xEA", "archive/arj", "ARJ archives"),
        (0, b"\x04\x22\x4D\x18", "archive/lz4", "LZ4 files"),
        (0, b"\x02\x21\x4C\x18", "archive/lz4", "LZ4 files"),
        (0, b"\xFF\x06\0\0sNaPpY", "archive/snappy", "Snappy files"),
        (0, b"PACK\0\0\0", "archive/git", "Git packs"),
        (0, b"# v2 git bundle", "archive/git", "Git bundles"),
        (0, b"PAR1", "archive/parquet", "Parquet files"),
    ];
    let of = |file_type, kind| Some(ClosedContainer { file_type, kind });
    let starts = |at: usize, with: &[u8]| data.get(at..).is_some_and(|d| d.starts_with(with));
    let found = STARTS.iter().find(|(at, with, ..)| starts(*at, with));
    if let Some((_, _, file_type, kind)) = found {
        return of(file_type, kind);
    }
    // S/MIME messages say what they are in an object identifier near the start.
    const SECRET: &[&[u8]] = &[
        b"\x2A\x86\x48\x86\xF7\x0D\x01\x07\x03",
        b"\x2A\x86\x48\x86\xF7\x0D\x01\x07\x06",
        b"\x2A\x86\x48\x86\xF7\x0D\x01\x09\x10\x01\x17",
    ];
    if data.starts_with(b"\x30") {
        let head = &data[..data.len().min(32)];
        if SECRET.iter().any(|id| contains_bytes(head, id)) {
            return of(ENCRYPTED, "encrypted files");
        }
        if contains_bytes(head, b"\x2A\x86\x48\x86\xF7\x0D\x01\x09\x10\x01\x09") {
            return of("archive/smime", "compressed messages");
        }
    }
    // These two say what they are at the end.
    let end = data.len().checked_sub(512).map(|at| &data[at..]);
    if end.is_some_and(|end| end.starts_with(b"koly")) {
        return of("archive/dmg", DISK);
    }
    if end.is_some_and(|end| end.starts_with(b"conectix")) {
        return of("archive/vhd", DISK);
    }
    // The settings that nearly every program uses, and then a size or the lack of one.
    let size: Option<[u8; 8]> = data.get(5..13).and_then(|size| size.try_into().ok());
    let is_lzma = data.starts_with(b"\x5D\0\0")
        && size.is_some_and(|size| u64::from_le_bytes(size) == u64::MAX || size[5..] == [0; 3]);
    if is_lzma {
        return of("archive/lzma", "LZMA files");
    }
    None
}

fn inspect_pe(data: &[u8]) -> Option<TypeMatch> {
    // First attempt full goblin PE parse
    if let Ok(Object::PE(pe)) = Object::parse(data) {
        let machine = pe.header.coff_header.machine;
        let is_64 = pe.is_64
            || machine == goblin::pe::header::COFF_MACHINE_X86_64
            || machine == goblin::pe::header::COFF_MACHINE_ARM64
            || machine == 0x0200; // IA64
        let is_dll = pe.is_lib || (pe.header.coff_header.characteristics & 0x2000) != 0;
        let ft = match (is_64, is_dll) {
            (false, false) => "executable/windows/pe32",
            (true, false) => "executable/windows/pe64",
            (false, true) => "executable/windows/dll32",
            (true, true) => "executable/windows/dll64",
        };
        let magic = match (is_64, is_dll) {
            (false, false) => "PE32 executable (GUI/console) Intel 80386, for MS Windows",
            (true, false) => "PE32+ executable (GUI/console) x86-64, for MS Windows",
            (false, true) => "PE32 executable (DLL) Intel 80386, for MS Windows",
            (true, true) => "PE32+ executable (DLL) x86-64, for MS Windows",
        };
        return Some(TypeMatch::new(ft, "application/x-dosexec", magic));
    }

    // Fallback manual PE header parsing (handles minimal/truncated PE headers cleanly!)
    if data.len() >= 0x40 {
        let pe_off = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if pe_off + 24 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
            let machine = u16::from_le_bytes([data[pe_off + 4], data[pe_off + 5]]);
            let characteristics = u16::from_le_bytes([data[pe_off + 22], data[pe_off + 23]]);
            let opt_magic = if pe_off + 26 <= data.len() {
                u16::from_le_bytes([data[pe_off + 24], data[pe_off + 25]])
            } else {
                0
            };
            let is_64 = opt_magic == 0x020B || machine == 0x8664 || machine == 0xAA64;
            let is_dll = (characteristics & 0x2000) != 0;
            let ft = match (is_64, is_dll) {
                (false, false) => "executable/windows/pe32",
                (true, false) => "executable/windows/pe64",
                (false, true) => "executable/windows/dll32",
                (true, true) => "executable/windows/dll64",
            };
            let magic = match (is_64, is_dll) {
                (false, false) => "PE32 executable for MS Windows",
                (true, false) => "PE32+ executable for MS Windows",
                (false, true) => "PE32 DLL for MS Windows",
                (true, true) => "PE32+ DLL for MS Windows",
            };
            return Some(TypeMatch::new(ft, "application/x-dosexec", magic));
        }
    }

    // Plain DOS MZ binary only if it looks non-textual (contains NUL or control bytes)
    if data.len() >= 64 && data[..64].iter().any(|&b| b == 0 || (b < 0x09)) {
        return Some(TypeMatch::new(
            "executable/windows/dos",
            "application/x-dosexec",
            "MS-DOS executable",
        ));
    }

    None
}

fn inspect_elf(data: &[u8]) -> TypeMatch {
    let class = data[4];
    let is_64 = class == ELFCLASS64;
    let is_32 = class == ELFCLASS32;

    if let Ok(Object::Elf(elf)) = Object::parse(data) {
        let kind = match elf.header.e_type {
            ET_EXEC => "executable",
            ET_DYN => "shared object / PIE executable",
            ET_REL => "relocatable object",
            _ => "binary",
        };
        let bits = if elf.is_64 { "64-bit" } else { "32-bit" };
        let ft = if elf.is_64 {
            "executable/linux/elf64"
        } else {
            "executable/linux/elf32"
        };
        return TypeMatch::new(ft, "application/x-executable", format!("ELF {bits} {kind}"));
    }

    let (ft, bits) = if is_64 {
        ("executable/linux/elf64", "64-bit")
    } else if is_32 {
        ("executable/linux/elf32", "32-bit")
    } else {
        ("executable/linux/elf64", "unknown-class")
    };
    TypeMatch::new(
        ft,
        "application/x-executable",
        format!("ELF {bits} executable"),
    )
}

fn inspect_macho(data: &[u8]) -> TypeMatch {
    if let Ok(Object::Mach(mach)) = Object::parse(data) {
        let desc = match mach {
            Mach::Binary(b) => {
                let bits = if b.is_64 { "64-bit" } else { "32-bit" };
                format!("Mach-O {bits} binary")
            }
            Mach::Fat(f) => format!("Mach-O universal binary ({} arches)", f.narches),
        };
        return TypeMatch::new("executable/mach-o", "application/x-mach-binary", desc);
    }
    let bits = if data[..4] == [0xFE, 0xED, 0xFA, 0xCF] || data[..4] == [0xCF, 0xFA, 0xED, 0xFE] {
        "64-bit"
    } else {
        "32-bit"
    };
    TypeMatch::new(
        "executable/mach-o",
        "application/x-mach-binary",
        format!("Mach-O {bits} executable"),
    )
}

fn normalize_zip_entry_name(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for comp in replaced.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        parts.push(comp);
    }
    parts.join("/").to_ascii_lowercase()
}

fn match_canonical_odf_mime(raw_mime: &str) -> Option<TypeMatch> {
    if raw_mime.chars().any(|c| c.is_control()) {
        return None;
    }
    match raw_mime.trim().to_ascii_lowercase().as_str() {
        "application/vnd.oasis.opendocument.text"
        | "application/vnd.oasis.opendocument.text-template" => Some(TypeMatch::new(
            "document/odt/text",
            "application/vnd.oasis.opendocument.text",
            "OpenDocument Text",
        )),
        "application/vnd.oasis.opendocument.spreadsheet"
        | "application/vnd.oasis.opendocument.spreadsheet-template" => Some(TypeMatch::new(
            "document/odt/spreadsheet",
            "application/vnd.oasis.opendocument.spreadsheet",
            "OpenDocument Spreadsheet",
        )),
        "application/vnd.oasis.opendocument.presentation"
        | "application/vnd.oasis.opendocument.presentation-template" => Some(TypeMatch::new(
            "document/odt/presentation",
            "application/vnd.oasis.opendocument.presentation",
            "OpenDocument Presentation",
        )),
        "application/epub+zip" => Some(TypeMatch::new(
            "document/epub",
            "application/epub+zip",
            "EPUB e-book document",
        )),
        _ => None,
    }
}

fn inspect_zip(data: &[u8]) -> TypeMatch {
    if let Ok(mut archive) = open_zip_validated(data) {
        let mut has_android_manifest = false;
        let mut has_word = false;
        let mut has_word_doc = false;
        let mut has_excel = false;
        let mut has_excel_wb = false;
        let mut has_ppt = false;
        let mut has_ppt_pres = false;
        let mut has_visio = false;
        let mut has_jar_manifest = false;
        let mut has_content_types = false;
        let mut mimetype_index: Option<usize> = None;
        let mut names = Vec::new();

        // Inspect ALL central directory entry names (central directory size is already bounded
        // to <= 16 MiB by `validate_zip_bytes`) so markers hidden after 4096 entries are caught.
        let total_entries = archive.len();
        for i in 0..total_entries {
            let Some(Ok(raw_name)) = archive.name_for_index(i) else {
                continue;
            };
            let name = normalize_zip_entry_name(&raw_name);

            if name == "androidmanifest.xml" {
                has_android_manifest = true;
            } else if name == "word/document.xml" {
                has_word_doc = true;
                has_word = true;
            } else if name.starts_with("word/") {
                has_word = true;
            } else if name == "xl/workbook.xml" {
                has_excel_wb = true;
                has_excel = true;
            } else if name.starts_with("xl/") {
                has_excel = true;
            } else if name == "ppt/presentation.xml" {
                has_ppt_pres = true;
                has_ppt = true;
            } else if name.starts_with("ppt/") {
                has_ppt = true;
            } else if name.starts_with("visio/") {
                has_visio = true;
            } else if name == "meta-inf/manifest.mf" {
                has_jar_manifest = true;
            } else if name == "[content_types].xml" {
                has_content_types = true;
            } else if name == "mimetype" && mimetype_index.is_none() {
                mimetype_index = Some(i);
            }
            names.push(raw_name.into_owned());
        }

        // Read ODF `mimetype` using bounded decompression rather than trusting header declared_size.
        let odt_match = mimetype_index.and_then(|idx| {
            let mf = archive.by_index(idx).ok()?;
            let mut limited = Read::take(mf, 257);
            let mut buf = Vec::with_capacity(64);
            limited.read_to_end(&mut buf).ok()?;
            if buf.len() > 256 {
                return None;
            }
            let s = std::str::from_utf8(&buf).ok()?;
            match_canonical_odf_mime(s)
        });

        // Check OOXML signatures BEFORE AndroidManifest.xml / JAR so an attacker cannot
        // disguise a macro-enabled Office document as an APK or JAR.
        if has_content_types && has_word {
            return TypeMatch::new(
                "document/office/word",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "Microsoft Word 2007+ (OOXML)",
            );
        }
        if has_content_types && has_excel {
            return TypeMatch::new(
                "document/office/excel",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "Microsoft Excel 2007+ (OOXML)",
            );
        }
        if has_content_types && has_ppt {
            return TypeMatch::new(
                "document/office/powerpoint",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "Microsoft PowerPoint 2007+ (OOXML)",
            );
        }
        if has_content_types && has_visio {
            return TypeMatch::new(
                "document/office/visio",
                "application/vnd.ms-visio.drawing.main+xml",
                "Microsoft Visio 2013+ (OOXML)",
            );
        }
        // Check ODF mimetype BEFORE APK/JAR markers.
        if let Some(m) = odt_match {
            return m;
        }
        // Check core OOXML document parts before APK/JAR even if [Content_Types].xml is omitted.
        if has_word_doc {
            return TypeMatch::new(
                "document/office/word",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "Microsoft Word 2007+ (OOXML)",
            );
        }
        if has_excel_wb {
            return TypeMatch::new(
                "document/office/excel",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "Microsoft Excel 2007+ (OOXML)",
            );
        }
        if has_ppt_pres {
            return TypeMatch::new(
                "document/office/powerpoint",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "Microsoft PowerPoint 2007+ (OOXML)",
            );
        }
        if has_android_manifest {
            return TypeMatch::new(
                "archive/apk",
                "application/vnd.android.package-archive",
                "Android application package (APK)",
            );
        }
        if has_word {
            return TypeMatch::new(
                "document/office/word",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "Microsoft Word 2007+ (OOXML)",
            );
        }
        if has_excel {
            return TypeMatch::new(
                "document/office/excel",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "Microsoft Excel 2007+ (OOXML)",
            );
        }
        if has_ppt {
            return TypeMatch::new(
                "document/office/powerpoint",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "Microsoft PowerPoint 2007+ (OOXML)",
            );
        }
        if has_jar_manifest {
            return TypeMatch::new(
                "archive/jar",
                "application/java-archive",
                "Java archive data (JAR)",
            );
        }
        if let Some(model) = crate::models::identify_model_archive(&names) {
            return model;
        }
        if has_content_types {
            return TypeMatch::new(
                "document/office/unknown",
                "application/octet-stream",
                "Microsoft OOXML document",
            );
        }
    }

    TypeMatch::new("archive/zip", "application/zip", "Zip archive data")
}

fn inspect_ole2(data: &[u8]) -> TypeMatch {
    // Check UTF-16LE directory stream markers inside OLE2 compound binary files
    if contains_utf16le(data, "EncryptedPackage") || contains_utf16le(data, "EncryptionInfo") {
        return TypeMatch::new(
            "document/office/passwordprotected",
            "application/octet-stream",
            "Composite Document File V2 Document (encrypted)",
        );
    }
    if contains_utf16le(data, "WordDocument") {
        return TypeMatch::new(
            "document/office/word",
            "application/msword",
            "Composite Document File V2 Document, Microsoft Word",
        );
    }
    if contains_utf16le(data, "Workbook") || contains_utf16le(data, "Book") {
        return TypeMatch::new(
            "document/office/excel",
            "application/vnd.ms-excel",
            "Composite Document File V2 Document, Microsoft Excel",
        );
    }
    if contains_utf16le(data, "__substg1.0_") || contains_utf16le(data, "__properties_version1.0") {
        return TypeMatch::new(
            "document/email/msg",
            "application/vnd.ms-outlook",
            "Composite Document File V2 Document, Microsoft Outlook Message (.msg)",
        );
    }
    if contains_utf16le(data, "PowerPoint Document") {
        return TypeMatch::new(
            "document/office/powerpoint",
            "application/vnd.ms-powerpoint",
            "Composite Document File V2 Document, Microsoft PowerPoint",
        );
    }
    TypeMatch::new(
        "document/office/ole",
        "application/x-ole-storage",
        "Composite Document File V2 Document (OLE2)",
    )
}

/// A PDF or ZIP that follows something else. Programs open those all the same: PDF readers look for
/// the start in the first kilobyte, and ZIP programs look for the end.
pub(crate) fn identify_after_other_bytes(data: &[u8]) -> Option<TypeMatch> {
    /// The size of the record at the end, with the longest comment it can have.
    const MAX_ZIP_END: usize = 65_557;
    if contains_bytes(&data[..data.len().min(1024)], b"%PDF-") {
        return Some(TypeMatch::new(
            "document/pdf",
            "application/pdf",
            "PDF document after other data",
        ));
    }
    let end = &data[data.len().saturating_sub(MAX_ZIP_END)..];
    (contains_bytes(end, b"PK\x05\x06") && open_zip_validated(data).is_ok())
        .then(|| inspect_zip(data))
}

fn starts_with_pdf(data: &[u8]) -> bool {
    let mut slice = &data[..data.len().min(1024)];
    if let Some(rest) = slice.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        slice = rest;
    }
    let Some(first_non_ws) = slice
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0x0B))
    else {
        return false;
    };
    slice[first_non_ws..].starts_with(b"%PDF-")
}

fn is_valid_posix_tar_header(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    if &data[257..262] != b"ustar" || (data[262] != 0 && data[262] != b' ') {
        return false;
    }

    // Parse octal POSIX header checksum at bytes 148..156
    let chk_field = &data[148..156];
    let mut idx = 0;
    while idx < chk_field.len() && (chk_field[idx] == b' ' || chk_field[idx] == 0) {
        idx += 1;
    }
    let mut stored_checksum: u64 = 0;
    let mut saw_digit = false;
    while idx < chk_field.len() {
        let b = chk_field[idx];
        if (b'0'..=b'7').contains(&b) {
            saw_digit = true;
            stored_checksum = stored_checksum
                .saturating_mul(8)
                .saturating_add(u64::from(b - b'0'));
            idx += 1;
        } else if b == b' ' || b == 0 {
            break;
        } else {
            return false;
        }
    }
    if !saw_digit {
        return false;
    }
    while idx < chk_field.len() {
        if chk_field[idx] != b' ' && chk_field[idx] != 0 {
            return false;
        }
        idx += 1;
    }

    // Compute unsigned POSIX checksum (treating bytes 148..156 as ASCII space 0x20)
    let mut unsigned_sum: u64 = 0;
    for (i, &b) in data[..512].iter().enumerate() {
        if (148..156).contains(&i) {
            unsigned_sum += u64::from(b' ');
        } else {
            unsigned_sum += u64::from(b);
        }
    }
    unsigned_sum == stored_checksum
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_utf16le(haystack: &[u8], ascii: &str) -> bool {
    let mut needle = Vec::with_capacity(ascii.len() * 2);
    for b in ascii.bytes() {
        needle.push(b);
        needle.push(0);
    }
    contains_bytes(haystack, &needle)
}
