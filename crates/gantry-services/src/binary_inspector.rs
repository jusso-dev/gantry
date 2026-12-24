use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use gantry_identify::compute_entropy;
use gantry_models::{ServiceSpec, ServiceStage};
use goblin::elf::section_header::{SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use goblin::mach::constants::{VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
use goblin::mach::Mach;
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
use goblin::Object;
use md5::{Digest, Md5};
use serde::Serialize;

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "BinaryInspector";
const SERVICE_VERSION: &str = "0.1.0";

const MAX_INSPECTED_SECTIONS: usize = 256;
const MAX_ENTROPY_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_INSPECTED_IMPORTS: usize = 10_000;
const MAX_SUSPICIOUS_IMPORTS: usize = 500;
const MAX_SECTION_TAGS: usize = 256;
const MAX_EXPORTS: usize = 256;
const MAX_FAT_SLICES: usize = 16;
const MAX_PACKER_REASONS: usize = 128;

const PACKER_SECTION_PREFIXES: &[&str] = &[
    "upx", ".aspack", ".adata", ".themida", ".vmp", ".mpress", ".enigma", ".nsp", ".petite", "mew",
    ".packed", ".fsg",
];

const INJECTION_APIS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "NtWriteVirtualMemory",
    "RtlCreateUserThread",
    "ptrace",
    "process_vm_writev",
    "task_for_pid",
    "mach_vm_write",
];

const PERSIST_EVASION_CRED_APIS: &[&str] = &[
    "RegSetValueEx",
    "RegCreateKeyEx",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "OpenProcessToken",
    "AdjustTokenPrivileges",
    "MiniDumpWriteDump",
    "CredEnumerate",
    "LsaEnumerateLogonSessions",
    "SetWindowsHookEx",
];

const NETWORK_C2_APIS: &[&str] = &[
    "InternetOpen",
    "InternetConnect",
    "URLDownloadToFile",
    "WSAStartup",
    "HttpSendRequest",
    "HttpOpenRequest",
    "WinHttpConnect",
    "WinHttpOpen",
    "WinHttpSendRequest",
];

#[derive(Debug, Serialize)]
struct SectionRow {
    name: String,
    virtual_address: String,
    virtual_size: u64,
    raw_size: u64,
    entropy: f64,
    flags: String,
}

#[derive(Debug, Serialize)]
struct SuspiciousImportRow {
    library: String,
    function: String,
    category: String,
}

struct BinaryFindings {
    header_kv: BTreeMap<String, serde_json::Value>,
    section_rows: Vec<SectionRow>,
    section_names: Vec<String>,
    seen_section_names: HashSet<String>,
    exports: Vec<String>,
    seen_exports: HashSet<String>,
    suspicious_imports: Vec<SuspiciousImportRow>,
    seen_suspicious_imports: HashSet<(String, String)>,
    packer_or_rwx_reasons: Vec<String>,
    injection_hits: Vec<String>,
    seen_injection_hits: HashSet<String>,
    evasion_cred_hits: Vec<String>,
    seen_evasion_cred_hits: HashSet<String>,
    network_hits: Vec<String>,
    seen_network_hits: HashSet<String>,
    imphash: Option<String>,
    entropy_bytes_remaining: usize,
    sections_inspected: usize,
}

impl Default for BinaryFindings {
    fn default() -> Self {
        Self {
            header_kv: BTreeMap::new(),
            section_rows: Vec::new(),
            section_names: Vec::new(),
            seen_section_names: HashSet::new(),
            exports: Vec::new(),
            seen_exports: HashSet::new(),
            suspicious_imports: Vec::new(),
            seen_suspicious_imports: HashSet::new(),
            packer_or_rwx_reasons: Vec::new(),
            injection_hits: Vec::new(),
            seen_injection_hits: HashSet::new(),
            evasion_cred_hits: Vec::new(),
            seen_evasion_cred_hits: HashSet::new(),
            network_hits: Vec::new(),
            seen_network_hits: HashSet::new(),
            imphash: None,
            entropy_bytes_remaining: MAX_ENTROPY_SCAN_BYTES,
            sections_inspected: 0,
        }
    }
}

impl BinaryFindings {
    fn bounded_entropy(&mut self, slice: &[u8]) -> (f64, usize) {
        let take = slice.len().min(self.entropy_bytes_remaining);
        self.entropy_bytes_remaining = self.entropy_bytes_remaining.saturating_sub(take);
        if take == 0 {
            return (0.0, 0);
        }
        (compute_entropy(&slice[..take]), take)
    }

    fn record_packer_reason(&mut self, reason: String) {
        if self.packer_or_rwx_reasons.len() < MAX_PACKER_REASONS {
            self.packer_or_rwx_reasons.push(reason);
        }
    }

    fn record_section_name(&mut self, name: &str) {
        if !name.is_empty()
            && self.section_names.len() < MAX_SECTION_TAGS
            && self.seen_section_names.insert(name.to_string())
        {
            self.section_names.push(name.to_string());
        }
    }

    fn record_export(&mut self, name: &str) {
        if !name.is_empty()
            && self.exports.len() < MAX_EXPORTS
            && self.seen_exports.insert(name.to_string())
        {
            self.exports.push(name.to_string());
        }
    }
}

/// Core static analysis service parsing PE (32/64/DLL), ELF (32/64), and Mach-O executables via `goblin`.
#[derive(Debug, Default, Clone)]
pub struct BinaryInspectorService;

impl BinaryInspectorService {
    pub fn new() -> Self {
        Self
    }
}

fn is_packer_section_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    PACKER_SECTION_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p) || lower == *p)
}

fn classify_api(func: &str) -> Option<&'static str> {
    let lower = func.to_ascii_lowercase();
    for &api in INJECTION_APIS {
        if lower.starts_with(&api.to_ascii_lowercase()) {
            return Some("process_injection");
        }
    }
    for &api in PERSIST_EVASION_CRED_APIS {
        if lower.starts_with(&api.to_ascii_lowercase()) {
            return Some("persistence_evasion_cred");
        }
    }
    for &api in NETWORK_C2_APIS {
        if lower.starts_with(&api.to_ascii_lowercase()) {
            return Some("network_c2");
        }
    }
    None
}

fn record_import(findings: &mut BinaryFindings, lib: &str, func: &str) {
    if let Some(cat) = classify_api(func) {
        let key = (lib.to_string(), func.to_string());
        if findings.suspicious_imports.len() < MAX_SUSPICIOUS_IMPORTS
            && findings.seen_suspicious_imports.insert(key)
        {
            findings.suspicious_imports.push(SuspiciousImportRow {
                library: lib.to_string(),
                function: func.to_string(),
                category: cat.to_string(),
            });
        }
        match cat {
            "process_injection"
                if findings.injection_hits.len() < MAX_SUSPICIOUS_IMPORTS
                    && findings.seen_injection_hits.insert(func.to_string()) =>
            {
                findings.injection_hits.push(func.to_string());
            }
            "persistence_evasion_cred"
                if findings.evasion_cred_hits.len() < MAX_SUSPICIOUS_IMPORTS
                    && findings.seen_evasion_cred_hits.insert(func.to_string()) =>
            {
                findings.evasion_cred_hits.push(func.to_string());
            }
            "network_c2"
                if findings.network_hits.len() < MAX_SUSPICIOUS_IMPORTS
                    && findings.seen_network_hits.insert(func.to_string()) =>
            {
                findings.network_hits.push(func.to_string());
            }
            _ => {}
        }
    }
}

fn compute_pe_imphash(imports: &[(String, String)]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let normalized: Vec<String> = imports
        .iter()
        .map(|(dll, func)| {
            let dll_lower = dll.to_ascii_lowercase();
            let stem = dll_lower
                .strip_suffix(".dll")
                .or_else(|| dll_lower.strip_suffix(".ocx"))
                .or_else(|| dll_lower.strip_suffix(".sys"))
                .unwrap_or(&dll_lower);
            format!("{stem}.{}", func.to_ascii_lowercase())
        })
        .collect();
    let joined = normalized.join(",");
    let mut hasher = Md5::new();
    hasher.update(joined.as_bytes());
    Some(hex::encode(hasher.finalize()))
}

fn pe_machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86 (i386)",
        0x8664 => "x86_64 (AMD64)",
        0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "ARM64 (AArch64)",
        0x0200 => "IA-64",
        _ => "Unknown",
    }
}

fn pe_subsystem_name(sub: u16) -> &'static str {
    match sub {
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        7 => "POSIX_CUI",
        9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        14 => "XBOX",
        _ => "UNKNOWN",
    }
}

fn inspect_pe(pe: &goblin::pe::PE<'_>, data: &[u8], findings: &mut BinaryFindings) {
    let format = match (pe.is_64, pe.is_lib) {
        (true, true) => "DLL64",
        (true, false) => "PE64",
        (false, true) => "DLL32",
        (false, false) => "PE32",
    };
    let machine = pe_machine_name(pe.header.coff_header.machine);
    let ts_raw = pe.header.coff_header.time_date_stamp;
    let timestamp = if ts_raw > 0 {
        Utc.timestamp_opt(i64::from(ts_raw), 0)
            .single()
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| ts_raw.to_string())
    } else {
        "0 (none)".to_string()
    };
    let subsystem = pe
        .header
        .optional_header
        .map(|oh| pe_subsystem_name(oh.windows_fields.subsystem))
        .unwrap_or("UNKNOWN");

    findings
        .header_kv
        .insert("format".into(), serde_json::json!(format));
    findings
        .header_kv
        .insert("architecture".into(), serde_json::json!(machine));
    findings.header_kv.insert(
        "entry_point".into(),
        serde_json::json!(format!("0x{:08X}", pe.entry)),
    );
    findings
        .header_kv
        .insert("subsystem".into(), serde_json::json!(subsystem));
    findings
        .header_kv
        .insert("timestamp".into(), serde_json::json!(timestamp));
    findings.header_kv.insert(
        "sections_count".into(),
        serde_json::json!(pe.sections.len()),
    );
    findings
        .header_kv
        .insert("imports_count".into(), serde_json::json!(pe.imports.len()));
    findings
        .header_kv
        .insert("exports_count".into(), serde_json::json!(pe.exports.len()));

    // Sections (bounded to prevent overlapping-section CPU/RAM DoS)
    for sec in &pe.sections {
        if findings.sections_inspected >= MAX_INSPECTED_SECTIONS {
            break;
        }
        findings.sections_inspected += 1;

        let name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_string();
        let raw_off = sec.pointer_to_raw_data as usize;
        let raw_sz = sec.size_of_raw_data as usize;
        let slice = if raw_off < data.len() && raw_sz > 0 {
            let end = raw_off.saturating_add(raw_sz).min(data.len());
            &data[raw_off..end]
        } else {
            &[]
        };
        let (entropy, scanned_len) = findings.bounded_entropy(slice);
        let ent_rounded = (entropy * 1000.0).round() / 1000.0;

        let chars = sec.characteristics;
        let is_r = chars & IMAGE_SCN_MEM_READ != 0;
        let is_w = chars & IMAGE_SCN_MEM_WRITE != 0;
        let is_x = chars & IMAGE_SCN_MEM_EXECUTE != 0;
        let flags = format!(
            "{}{}{}",
            if is_r { "R" } else { "-" },
            if is_w { "W" } else { "-" },
            if is_x { "X" } else { "-" }
        );

        if is_w && is_x {
            findings.record_packer_reason(format!(
                "Section '{name}' has RWX (writable + executable) permissions"
            ));
        }
        if is_x && entropy > 7.2 && scanned_len >= 128 {
            findings.record_packer_reason(format!(
                "Executable section '{name}' has high entropy ({entropy:.2})"
            ));
        }
        if is_packer_section_name(&name) {
            findings.record_packer_reason(format!("Known packer section name detected: '{name}'"));
        }

        findings.record_section_name(&name);
        findings.section_rows.push(SectionRow {
            name,
            virtual_address: format!("0x{:08X}", sec.virtual_address),
            virtual_size: u64::from(sec.virtual_size),
            raw_size: u64::from(sec.size_of_raw_data),
            entropy: ent_rounded,
            flags,
        });
    }

    // Imports & imphash
    let mut import_pairs = Vec::with_capacity(pe.imports.len().min(MAX_INSPECTED_IMPORTS));
    for imp in pe.imports.iter().take(MAX_INSPECTED_IMPORTS) {
        let dll = imp.dll.to_string();
        // goblin calls a function that is imported by number `ORDINAL 9`.
        let number = imp
            .name
            .strip_prefix("ORDINAL ")
            .and_then(|n| n.parse().ok());
        let func = match number {
            Some(number) => crate::pe_ordinals::name(&dll, number),
            None => imp.name.to_string(),
        };
        record_import(findings, &dll, &func);
        import_pairs.push((dll, func));
    }
    if let Some(imphash) = compute_pe_imphash(&import_pairs) {
        findings
            .header_kv
            .insert("imphash".into(), serde_json::json!(imphash));
        findings.imphash = Some(imphash);
    }

    // Exports
    for exp in pe.exports.iter().take(MAX_EXPORTS) {
        if let Some(name) = exp.name {
            findings.record_export(name);
        }
    }
}

fn elf_machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86 (i386)",
        62 => "x86_64 (AMD64)",
        40 => "ARM",
        183 => "ARM64 (AArch64)",
        243 => "RISC-V",
        8 => "MIPS",
        _ => "Unknown",
    }
}

fn inspect_elf(elf: &goblin::elf::Elf<'_>, data: &[u8], findings: &mut BinaryFindings) {
    let format = if elf.is_64 { "ELF64" } else { "ELF32" };
    let arch = elf_machine_name(elf.header.e_machine);
    let elf_type = match elf.header.e_type {
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        4 => "ET_CORE",
        _ => "UNKNOWN",
    };

    findings
        .header_kv
        .insert("format".into(), serde_json::json!(format));
    findings
        .header_kv
        .insert("architecture".into(), serde_json::json!(arch));
    findings
        .header_kv
        .insert("subsystem".into(), serde_json::json!(elf_type));
    findings.header_kv.insert(
        "entry_point".into(),
        serde_json::json!(format!("0x{:08X}", elf.entry)),
    );
    findings
        .header_kv
        .insert("timestamp".into(), serde_json::json!("N/A (ELF)"));
    findings.header_kv.insert(
        "sections_count".into(),
        serde_json::json!(elf.section_headers.len()),
    );
    findings
        .header_kv
        .insert("imports_count".into(), serde_json::json!(elf.dynsyms.len()));
    if let Some(interp) = elf.interpreter {
        findings
            .header_kv
            .insert("interpreter".into(), serde_json::json!(interp));
    }
    if !elf.libraries.is_empty() {
        findings
            .header_kv
            .insert("libraries".into(), serde_json::json!(elf.libraries));
    }

    for (idx, sh) in elf.section_headers.iter().enumerate() {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        // Skip the standard ELF SHT_NULL sentinel section 0 when it carries no data or flags.
        if name.is_empty() && sh.sh_type == 0 && sh.sh_size == 0 && sh.sh_flags == 0 {
            continue;
        }
        if findings.sections_inspected >= MAX_INSPECTED_SECTIONS {
            break;
        }
        findings.sections_inspected += 1;

        let display_name = if name.is_empty() {
            format!("<unnamed#{idx}>")
        } else {
            name.clone()
        };
        let raw_size = if sh.sh_type == SHT_NOBITS {
            0
        } else {
            sh.sh_size
        };
        let off = sh.sh_offset as usize;
        let slice = if raw_size > 0 && off < data.len() {
            let end = off.saturating_add(raw_size as usize).min(data.len());
            &data[off..end]
        } else {
            &[]
        };
        let (entropy, scanned_len) = findings.bounded_entropy(slice);
        let ent_rounded = (entropy * 1000.0).round() / 1000.0;

        let is_w = (sh.sh_flags as u32) & SHF_WRITE != 0;
        let is_x = (sh.sh_flags as u32) & SHF_EXECINSTR != 0;
        let flags = format!(
            "R{}{}",
            if is_w { "W" } else { "-" },
            if is_x { "X" } else { "-" }
        );

        if is_w && is_x {
            findings.record_packer_reason(format!(
                "ELF section '{display_name}' has RWX (SHF_WRITE | SHF_EXECINSTR)"
            ));
        }
        if is_x && entropy > 7.2 && scanned_len >= 128 {
            findings.record_packer_reason(format!(
                "Executable ELF section '{display_name}' has high entropy ({entropy:.2})"
            ));
        }
        if is_packer_section_name(&name) {
            findings.record_packer_reason(format!("Known packer section name detected: '{name}'"));
        }

        findings.record_section_name(&name);
        findings.section_rows.push(SectionRow {
            name: display_name,
            virtual_address: format!("0x{:08X}", sh.sh_addr),
            virtual_size: sh.sh_size,
            raw_size,
            entropy: ent_rounded,
            flags,
        });
    }

    let mut inspected_syms = 0usize;
    for sym in &elf.dynsyms {
        if inspected_syms >= MAX_INSPECTED_IMPORTS {
            break;
        }
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                inspected_syms += 1;
                if sym.is_import() {
                    record_import(findings, "libc/dynamic", name);
                } else if sym.st_bind() == goblin::elf::sym::STB_GLOBAL && sym.st_value != 0 {
                    findings.record_export(name);
                }
            }
        }
    }
}

fn inspect_macho(
    macho: &goblin::mach::MachO<'_>,
    data: &[u8],
    findings: &mut BinaryFindings,
    is_fat_member: bool,
) -> (String, usize, usize, usize) {
    let format = if macho.is_64 {
        "Mach-O 64"
    } else {
        "Mach-O 32"
    };
    let arch = goblin::mach::cputype::get_arch_name_from_types(
        macho.header.cputype(),
        macho.header.cpusubtype(),
    )
    .unwrap_or("Unknown")
    .to_string();
    let imports = macho.imports().unwrap_or_default();
    let exports = macho.exports().unwrap_or_default();
    let imports_len = imports.len();
    let exports_len = exports.len();

    if !is_fat_member {
        findings
            .header_kv
            .insert("format".into(), serde_json::json!(format));
        findings
            .header_kv
            .insert("architecture".into(), serde_json::json!(arch));
        findings.header_kv.insert(
            "entry_point".into(),
            serde_json::json!(format!("0x{:08X}", macho.entry)),
        );
        findings
            .header_kv
            .insert("subsystem".into(), serde_json::json!(macho.header.filetype));
        findings
            .header_kv
            .insert("timestamp".into(), serde_json::json!("N/A (Mach-O)"));
        findings
            .header_kv
            .insert("imports_count".into(), serde_json::json!(imports_len));
        findings
            .header_kv
            .insert("exports_count".into(), serde_json::json!(exports_len));
    }

    let mut sec_count = 0usize;
    // What a compiler writes for the linker has everything in one segment that allows it all.
    let is_object = macho.header.filetype == goblin::mach::header::MH_OBJECT;
    for seg in &macho.segments {
        if findings.sections_inspected >= MAX_INSPECTED_SECTIONS {
            break;
        }
        let is_r = seg.initprot & VM_PROT_READ != 0;
        let is_w = seg.initprot & VM_PROT_WRITE != 0;
        let is_x = seg.initprot & VM_PROT_EXECUTE != 0;
        let flags = format!(
            "{}{}{}",
            if is_r { "R" } else { "-" },
            if is_w { "W" } else { "-" },
            if is_x { "X" } else { "-" }
        );
        let parsed_sections = seg.sections().ok().filter(|s| !s.is_empty());
        if let Some(sections) = parsed_sections {
            for (sec, sec_data) in sections {
                if findings.sections_inspected >= MAX_INSPECTED_SECTIONS {
                    break;
                }
                findings.sections_inspected += 1;
                sec_count += 1;
                let name = sec.name().unwrap_or("").to_string();
                let (entropy, scanned_len) = findings.bounded_entropy(sec_data);
                let ent_rounded = (entropy * 1000.0).round() / 1000.0;
                if is_w && is_x && !is_object {
                    findings
                        .record_packer_reason(format!("Mach-O section '{name}' in RWX segment"));
                }
                if is_x && entropy > 7.2 && scanned_len >= 128 {
                    findings.record_packer_reason(format!(
                        "Executable Mach-O section '{name}' has high entropy ({entropy:.2})"
                    ));
                }
                if is_packer_section_name(&name) {
                    findings.record_packer_reason(format!(
                        "Known packer section name detected: '{name}'"
                    ));
                }
                findings.record_section_name(&name);
                findings.section_rows.push(SectionRow {
                    name,
                    virtual_address: format!("0x{:08X}", sec.addr),
                    virtual_size: sec.size,
                    raw_size: sec_data.len() as u64,
                    entropy: ent_rounded,
                    flags: flags.clone(),
                });
            }
        } else if seg.fileoff < data.len() as u64 && seg.filesize > 0 {
            findings.sections_inspected += 1;
            sec_count += 1;
            let seg_name = seg.name().unwrap_or("").to_string();
            let start = seg.fileoff as usize;
            let end = start.saturating_add(seg.filesize as usize).min(data.len());
            let slice = &data[start..end];
            let (entropy, scanned_len) = findings.bounded_entropy(slice);
            if is_w && is_x && !is_object {
                findings.record_packer_reason(format!(
                    "Mach-O segment '{seg_name}' has RWX permissions"
                ));
            }
            if is_x && entropy > 7.2 && scanned_len >= 128 {
                findings.record_packer_reason(format!(
                    "Executable Mach-O segment '{seg_name}' has high entropy ({entropy:.2})"
                ));
            }
            if is_packer_section_name(&seg_name) {
                findings.record_packer_reason(format!(
                    "Known packer segment name detected: '{seg_name}'"
                ));
            }
            findings.record_section_name(&seg_name);
            findings.section_rows.push(SectionRow {
                name: seg_name,
                virtual_address: format!("0x{:08X}", seg.vmaddr),
                virtual_size: seg.vmsize,
                raw_size: seg.filesize,
                entropy: (entropy * 1000.0).round() / 1000.0,
                flags,
            });
        }
    }
    if !is_fat_member {
        findings
            .header_kv
            .insert("sections_count".into(), serde_json::json!(sec_count));
    }

    for imp in imports.into_iter().take(MAX_INSPECTED_IMPORTS) {
        let name = imp.name.trim_start_matches('_');
        record_import(findings, imp.dylib, name);
    }
    for exp in exports.into_iter().take(MAX_EXPORTS) {
        findings.record_export(&exp.name);
    }

    (arch, sec_count, imports_len, exports_len)
}

fn inspect_binary_bytes(data: &[u8]) -> Option<BinaryFindings> {
    let mut findings = BinaryFindings::default();
    match Object::parse(data) {
        Ok(Object::PE(pe)) => inspect_pe(&pe, data, &mut findings),
        Ok(Object::Elf(elf)) => inspect_elf(&elf, data, &mut findings),
        Ok(Object::Mach(Mach::Binary(macho))) => {
            inspect_macho(&macho, data, &mut findings, false);
        }
        Ok(Object::Mach(Mach::Fat(fat))) => {
            findings
                .header_kv
                .insert("format".into(), serde_json::json!("Mach-O Fat"));
            findings
                .header_kv
                .insert("architectures_count".into(), serde_json::json!(fat.narches));
            findings
                .header_kv
                .insert("timestamp".into(), serde_json::json!("N/A (Mach-O Fat)"));

            let mut arch_names: Vec<String> = Vec::new();
            let mut total_sections = 0usize;
            let mut total_imports = 0usize;
            let mut total_exports = 0usize;

            for arch_res in fat.iter_arches().take(MAX_FAT_SLICES) {
                let Ok(arch) = arch_res else {
                    continue;
                };
                let start = arch.offset as usize;
                let size = arch.size as usize;
                let Some(slice_bytes) =
                    start.checked_add(size).and_then(|end| data.get(start..end))
                else {
                    continue;
                };
                if let Ok(macho) = goblin::mach::MachO::parse(slice_bytes, 0) {
                    let (arch_name, secs, imps, exps) =
                        inspect_macho(&macho, slice_bytes, &mut findings, true);
                    arch_names.push(arch_name);
                    total_sections = total_sections.saturating_add(secs);
                    total_imports = total_imports.saturating_add(imps);
                    total_exports = total_exports.saturating_add(exps);
                }
            }

            if !arch_names.is_empty() {
                findings.header_kv.insert(
                    "architecture".into(),
                    serde_json::json!(arch_names.join(", ")),
                );
            }
            findings
                .header_kv
                .insert("sections_count".into(), serde_json::json!(total_sections));
            findings
                .header_kv
                .insert("imports_count".into(), serde_json::json!(total_imports));
            findings
                .header_kv
                .insert("exports_count".into(), serde_json::json!(total_exports));
        }
        Ok(_) | Err(_) => {
            return None;
        }
    }
    Some(findings)
}

impl BinaryInspectorService {
    /// Execute PE/ELF/Mach-O inspection synchronously on the calling thread
    /// (used by the seccomp-isolated `--parser-worker` subprocess).
    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }
        Ok(build_binary_inspector_output(inspect_binary_bytes(
            req.file_bytes.as_slice(),
        )))
    }
}

fn build_binary_inspector_output(findings: Option<BinaryFindings>) -> ServiceOutput {
    let Some(findings) = findings else {
        return ServiceOutput::default();
    };

    let mut out = ResultBuilder::new();

    // Header KEY_VALUE section
    let mut hdr_sec = SectionBuilder::new("Binary Header Summary").key_value(&findings.header_kv);
    if let Some(ref imphash) = findings.imphash {
        hdr_sec = hdr_sec.tag("file.pe.imports.md5", imphash.clone());
    }
    for exp in findings.exports.iter().take(50) {
        hdr_sec = hdr_sec.tag("file.pe.exports", exp.clone());
    }
    out.add_section(hdr_sec);

    // Sections TABLE (+ BIN-1)
    if !findings.section_rows.is_empty() {
        let mut sec_table =
            SectionBuilder::new(format!("Binary Sections ({})", findings.section_rows.len()))
                .table(&findings.section_rows);
        for sname in findings.section_names.iter().take(MAX_SECTION_TAGS) {
            sec_table = sec_table.tag("file.pe.sections.name", sname.clone());
        }

        if !findings.packer_or_rwx_reasons.is_empty() {
            let mut sigs = BTreeMap::new();
            sigs.insert(
                "packed_or_rwx_section".to_string(),
                findings.packer_or_rwx_reasons.len() as u32,
            );
            sec_table = sec_table
                .heuristic(section_heuristic(
                    "BIN-1",
                    "Packed / High-Entropy or RWX Binary Section",
                    300,
                    &["T1027.002"],
                    sigs,
                    findings.packer_or_rwx_reasons.join("; "),
                ))
                .tag("file.behavior", "packed_or_rwx_section");
        }
        out.add_section(sec_table);
    } else if !findings.packer_or_rwx_reasons.is_empty() {
        let mut sigs = BTreeMap::new();
        sigs.insert(
            "packed_or_rwx_section".to_string(),
            findings.packer_or_rwx_reasons.len() as u32,
        );
        let sec = SectionBuilder::new("Packed / High-Entropy or RWX Binary Section")
            .text(findings.packer_or_rwx_reasons.join("\n"))
            .heuristic(section_heuristic(
                "BIN-1",
                "Packed / High-Entropy or RWX Binary Section",
                300,
                &["T1027.002"],
                sigs,
                findings.packer_or_rwx_reasons.join("; "),
            ))
            .tag("file.behavior", "packed_or_rwx_section");
        out.add_section(sec);
    }

    // Suspicious Imports TABLE
    if !findings.suspicious_imports.is_empty() {
        let mut imp_table = SectionBuilder::new(format!(
            "Suspicious Imports ({})",
            findings.suspicious_imports.len()
        ))
        .table(&findings.suspicious_imports);

        for row in &findings.suspicious_imports {
            imp_table = imp_table.tag(
                "file.pe.imports.suspicious",
                format!("{}:{}", row.library, row.function),
            );
        }
        out.add_section(imp_table);
    }

    // BIN-2: Process Injection API Cluster
    if !findings.injection_hits.is_empty() {
        let mut sigs = BTreeMap::new();
        for api in &findings.injection_hits {
            sigs.insert(api.clone(), 1);
        }
        let mut sec = SectionBuilder::new(format!(
            "Process Injection APIs Detected ({})",
            findings.injection_hits.len()
        ))
        .text(findings.injection_hits.join(", "))
        .heuristic(section_heuristic(
            "BIN-2",
            "Process Injection API Cluster",
            500,
            &["T1055"],
            sigs,
            "Binary imports APIs commonly used for remote process injection or hollowing.",
        ))
        .tag("file.behavior", "process_injection");
        for api in &findings.injection_hits {
            sec = sec.tag("file.pe.imports.suspicious", api.clone());
        }
        out.add_section(sec);
    }

    // BIN-3: Persistence / Evasion / Credential APIs
    if !findings.evasion_cred_hits.is_empty() {
        let mut sigs = BTreeMap::new();
        for api in &findings.evasion_cred_hits {
            sigs.insert(api.clone(), 1);
        }
        let mut sec = SectionBuilder::new(format!(
            "Persistence / Evasion / Credential APIs ({})",
            findings.evasion_cred_hits.len()
        ))
        .text(findings.evasion_cred_hits.join(", "))
        .heuristic(section_heuristic(
            "BIN-3",
            "Persistence / Evasion / Credential Access APIs",
            250,
            &["T1622", "T1003"],
            sigs,
            "Binary imports anti-debugging, privilege escalation, registry persistence, or credential dumping APIs.",
        ))
        .tag("file.behavior", "evasion_or_credential_access");
        for api in &findings.evasion_cred_hits {
            sec = sec.tag("file.pe.imports.suspicious", api.clone());
        }
        out.add_section(sec);
    }

    // BIN-4: Network / C2 APIs
    if !findings.network_hits.is_empty() {
        let mut sigs = BTreeMap::new();
        for api in &findings.network_hits {
            sigs.insert(api.clone(), 1);
        }
        let mut sec = SectionBuilder::new(format!(
            "Network / C2 APIs Detected ({})",
            findings.network_hits.len()
        ))
        .text(findings.network_hits.join(", "))
        .heuristic(section_heuristic(
            "BIN-4",
            "Network / C2 APIs",
            150,
            &["T1071"],
            sigs,
            "Binary imports network communication or file download APIs.",
        ))
        .tag("file.behavior", "network_communication");
        for api in &findings.network_hits {
            sec = sec.tag("file.pe.imports.suspicious", api.clone());
        }
        out.add_section(sec);
    }

    out.build()
}

#[async_trait]
impl GantryService for BinaryInspectorService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Parses PE (32/64/DLL), ELF (32/64), and Mach-O executables with goblin to inspect headers, section entropy/RWX permissions, packer artifacts, and suspicious API imports.",
            "Static Analysis",
            ServiceStage::Core,
            "executable/.*",
            Some("empty|metadata/.*"),
            45,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "BIN-1",
                    "Packed / High-Entropy or RWX Binary Section",
                    "Executable contains RWX section, high-entropy (>7.2) executable section, or known packer section name.",
                    "executable/.*",
                    300,
                    Some(300),
                    &["T1027.002"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "BIN-2",
                    "Process Injection API Cluster",
                    "Binary imports process injection APIs (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtUnmapViewOfSection, QueueUserAPC, SetThreadContext).",
                    "executable/.*",
                    500,
                    Some(500),
                    &["T1055"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "BIN-3",
                    "Persistence / Evasion / Credential Access APIs",
                    "Binary imports registry persistence, anti-debug, token manipulation, or credential dumping APIs.",
                    "executable/.*",
                    250,
                    Some(250),
                    &["T1622", "T1003"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "BIN-4",
                    "Network / C2 APIs",
                    "Binary imports WinINet/WinHTTP/Winsock network communication or download APIs.",
                    "executable/.*",
                    150,
                    Some(150),
                    &["T1071"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let bytes = Arc::clone(&req.file_bytes);
        let findings = tokio::task::spawn_blocking(move || inspect_binary_bytes(bytes.as_slice()))
            .await
            .map_err(|e| anyhow::anyhow!("BinaryInspector blocking task failed: {e}"))?;

        Ok(build_binary_inspector_output(findings))
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn make_unnamed_rwx_elf64() -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[40..48].copy_from_slice(&0x100u64.to_le_bytes()); // e_shoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&2u16.to_le_bytes()); // 2 section headers
        buf[62..64].copy_from_slice(&0u16.to_le_bytes()); // no shstrtab

        // Section 1: sh_name = 0 (unnamed), SHT_PROGBITS, SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR
        let s1 = 0x140;
        buf[s1..s1 + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[s1 + 8..s1 + 16].copy_from_slice(&0x7u64.to_le_bytes());
        buf[s1 + 16..s1 + 24].copy_from_slice(&0x401000u64.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&0x60u64.to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&64u64.to_le_bytes());
        buf
    }

    #[test]
    fn unnamed_elf_rwx_section_still_emits_section_row_and_packer_reason() {
        let elf = make_unnamed_rwx_elf64();
        let findings = inspect_binary_bytes(&elf).expect("parse ELF");
        assert!(
            !findings.section_rows.is_empty(),
            "unnamed ELF section must still produce a section row"
        );
        assert!(
            !findings.packer_or_rwx_reasons.is_empty(),
            "unnamed RWX ELF section must trigger BIN-1 reason"
        );
    }

    #[test]
    fn entropy_budget_and_import_dedup_caps_are_enforced() {
        let mut f = BinaryFindings::default();
        let big = vec![0xAAu8; 1024];
        f.entropy_bytes_remaining = 512;
        let (_e1, n1) = f.bounded_entropy(&big);
        assert_eq!(n1, 512);
        assert_eq!(f.entropy_bytes_remaining, 0);
        let (_e2, n2) = f.bounded_entropy(&big);
        assert_eq!(n2, 0);

        // O(1) dedup for repeated imports
        for _ in 0..1_000 {
            record_import(&mut f, "kernel32.dll", "VirtualAllocEx");
        }
        assert_eq!(f.suspicious_imports.len(), 1);
        assert_eq!(f.injection_hits.len(), 1);
    }
}
