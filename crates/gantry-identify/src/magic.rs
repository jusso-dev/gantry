use std::io::Cursor;

use goblin::elf::header::{ELFCLASS32, ELFCLASS64, ET_DYN, ET_EXEC, ET_REL};
use goblin::mach::Mach;
use goblin::Object;
use zip::ZipArchive;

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
    if data.len() >= 263 && &data[257..262] == b"ustar" {
        return Some(TypeMatch::new(
            "archive/tar",
            "application/x-tar",
            "POSIX tar archive",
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

fn inspect_zip(data: &[u8]) -> TypeMatch {
    let cursor = Cursor::new(data);
    if let Ok(mut archive) = ZipArchive::new(cursor) {
        let mut has_android_manifest = false;
        let mut has_word = false;
        let mut has_excel = false;
        let mut has_ppt = false;
        let mut has_jar_manifest = false;
        let mut has_content_types = false;
        let mut odt_mime: Option<String> = None;

        const MAX_ZIP_INSPECT_ENTRIES: usize = 4096;
        let inspect_count = archive.len().min(MAX_ZIP_INSPECT_ENTRIES);
        for i in 0..inspect_count {
            let Ok(raw_entry) = archive.by_index_raw(i) else {
                continue;
            };
            let Ok(raw_name) = raw_entry.name() else {
                continue;
            };
            let name = raw_name.replace('\\', "/");
            let declared_size = raw_entry.size();
            drop(raw_entry);

            if name == "AndroidManifest.xml" {
                has_android_manifest = true;
            } else if name == "word/document.xml" || name.starts_with("word/") {
                has_word = true;
            } else if name == "xl/workbook.xml" || name.starts_with("xl/") {
                has_excel = true;
            } else if name == "ppt/presentation.xml" || name.starts_with("ppt/") {
                has_ppt = true;
            } else if name == "META-INF/MANIFEST.MF" {
                has_jar_manifest = true;
            } else if name.eq_ignore_ascii_case("[Content_Types].xml") {
                has_content_types = true;
            } else if name == "mimetype" && declared_size < 256 {
                if let Ok(mf) = archive.by_index(i) {
                    let mut limited = std::io::Read::take(mf, 256);
                    let mut s = String::new();
                    if std::io::Read::read_to_string(&mut limited, &mut s).is_ok() {
                        odt_mime = Some(s.trim().to_string());
                    }
                }
            }
        }

        // Check OOXML signatures BEFORE AndroidManifest.xml so an attacker cannot
        // disguise a macro-enabled Office document as an APK by adding AndroidManifest.xml.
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
        if let Some(m) = odt_mime {
            if m.contains("opendocument.text") {
                return TypeMatch::new("document/odt/text", m, "OpenDocument Text");
            } else if m.contains("opendocument.spreadsheet") {
                return TypeMatch::new("document/odt/spreadsheet", m, "OpenDocument Spreadsheet");
            } else if m.contains("opendocument.presentation") {
                return TypeMatch::new("document/odt/presentation", m, "OpenDocument Presentation");
            }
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

fn starts_with_pdf(data: &[u8]) -> bool {
    let slice = &data[..data.len().min(1024)];
    contains_bytes(slice, b"%PDF-")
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
