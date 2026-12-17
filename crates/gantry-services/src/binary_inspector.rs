use std::collections::BTreeMap;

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

#[derive(Default)]
struct BinaryFindings {
    header_kv: BTreeMap<String, serde_json::Value>,
    section_rows: Vec<SectionRow>,
    section_names: Vec<String>,
    exports: Vec<String>,
    suspicious_imports: Vec<SuspiciousImportRow>,
    packer_or_rwx_reasons: Vec<String>,
    injection_hits: Vec<String>,
    evasion_cred_hits: Vec<String>,
    network_hits: Vec<String>,
    imphash: Option<String>,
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
        let already = findings
            .suspicious_imports
            .iter()
            .any(|r| r.library == lib && r.function == func);
        if !already {
            findings.suspicious_imports.push(SuspiciousImportRow {
                library: lib.to_string(),
                function: func.to_string(),
                category: cat.to_string(),
            });
        }
        let f_str = func.to_string();
        match cat {
            "process_injection" if !findings.injection_hits.contains(&f_str) => {
                findings.injection_hits.push(f_str);
            }
            "persistence_evasion_cred" if !findings.evasion_cred_hits.contains(&f_str) => {
                findings.evasion_cred_hits.push(f_str);
            }
            "network_c2" if !findings.network_hits.contains(&f_str) => {
                findings.network_hits.push(f_str);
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

    // Sections
    for sec in &pe.sections {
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
        let entropy = compute_entropy(slice);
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
            findings.packer_or_rwx_reasons.push(format!(
                "Section '{name}' has RWX (writable + executable) permissions"
            ));
        }
        if is_x && entropy > 7.2 && slice.len() >= 128 {
            findings.packer_or_rwx_reasons.push(format!(
                "Executable section '{name}' has high entropy ({entropy:.2})"
            ));
        }
        if is_packer_section_name(&name) {
            findings
                .packer_or_rwx_reasons
                .push(format!("Known packer section name detected: '{name}'"));
        }

        if !name.is_empty() {
            findings.section_names.push(name.clone());
        }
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
    let mut import_pairs = Vec::with_capacity(pe.imports.len());
    for imp in &pe.imports {
        let dll = imp.dll.to_string();
        let func = imp.name.to_string();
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
    for exp in &pe.exports {
        if let Some(name) = exp.name {
            if !name.is_empty() {
                findings.exports.push(name.to_string());
            }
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

    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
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
        let entropy = compute_entropy(slice);
        let ent_rounded = (entropy * 1000.0).round() / 1000.0;

        let is_w = (sh.sh_flags as u32) & SHF_WRITE != 0;
        let is_x = (sh.sh_flags as u32) & SHF_EXECINSTR != 0;
        let flags = format!(
            "R{}{}",
            if is_w { "W" } else { "-" },
            if is_x { "X" } else { "-" }
        );

        if is_w && is_x {
            findings.packer_or_rwx_reasons.push(format!(
                "ELF section '{name}' has RWX (SHF_WRITE | SHF_EXECINSTR)"
            ));
        }
        if is_x && entropy > 7.2 && slice.len() >= 128 {
            findings.packer_or_rwx_reasons.push(format!(
                "Executable ELF section '{name}' has high entropy ({entropy:.2})"
            ));
        }
        if is_packer_section_name(&name) {
            findings
                .packer_or_rwx_reasons
                .push(format!("Known packer section name detected: '{name}'"));
        }

        if !name.is_empty() {
            findings.section_names.push(name.clone());
            findings.section_rows.push(SectionRow {
                name,
                virtual_address: format!("0x{:08X}", sh.sh_addr),
                virtual_size: sh.sh_size,
                raw_size,
                entropy: ent_rounded,
                flags,
            });
        }
    }

    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                if sym.is_import() {
                    record_import(findings, "libc/dynamic", name);
                } else if sym.st_bind() == goblin::elf::sym::STB_GLOBAL && sym.st_value != 0 {
                    findings.exports.push(name.to_string());
                }
            }
        }
    }
}

fn inspect_macho(macho: &goblin::mach::MachO<'_>, data: &[u8], findings: &mut BinaryFindings) {
    let format = if macho.is_64 {
        "Mach-O 64"
    } else {
        "Mach-O 32"
    };
    let arch = goblin::mach::cputype::get_arch_name_from_types(
        macho.header.cputype(),
        macho.header.cpusubtype(),
    )
    .unwrap_or("Unknown");
    let imports = macho.imports().unwrap_or_default();
    let exports = macho.exports().unwrap_or_default();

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
        .insert("imports_count".into(), serde_json::json!(imports.len()));
    findings
        .header_kv
        .insert("exports_count".into(), serde_json::json!(exports.len()));

    let mut sec_count = 0usize;
    for seg in &macho.segments {
        let is_r = seg.initprot & VM_PROT_READ != 0;
        let is_w = seg.initprot & VM_PROT_WRITE != 0;
        let is_x = seg.initprot & VM_PROT_EXECUTE != 0;
        let flags = format!(
            "{}{}{}",
            if is_r { "R" } else { "-" },
            if is_w { "W" } else { "-" },
            if is_x { "X" } else { "-" }
        );
        if let Ok(sections) = seg.sections() {
            for (sec, sec_data) in sections {
                sec_count += 1;
                let name = sec.name().unwrap_or("").to_string();
                let entropy = compute_entropy(sec_data);
                let ent_rounded = (entropy * 1000.0).round() / 1000.0;
                if is_w && is_x {
                    findings
                        .packer_or_rwx_reasons
                        .push(format!("Mach-O section '{name}' in RWX segment"));
                }
                if is_x && entropy > 7.2 && sec_data.len() >= 128 {
                    findings.packer_or_rwx_reasons.push(format!(
                        "Executable Mach-O section '{name}' has high entropy ({entropy:.2})"
                    ));
                }
                if is_packer_section_name(&name) {
                    findings
                        .packer_or_rwx_reasons
                        .push(format!("Known packer section name detected: '{name}'"));
                }
                if !name.is_empty() {
                    findings.section_names.push(name.clone());
                }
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
            sec_count += 1;
            let seg_name = seg.name().unwrap_or("").to_string();
            let start = seg.fileoff as usize;
            let end = start.saturating_add(seg.filesize as usize).min(data.len());
            let entropy = compute_entropy(&data[start..end]);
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
    findings
        .header_kv
        .insert("sections_count".into(), serde_json::json!(sec_count));

    for imp in imports {
        let name = imp.name.trim_start_matches('_');
        record_import(findings, imp.dylib, name);
    }
    for exp in exports {
        if !exp.name.is_empty() {
            findings.exports.push(exp.name);
        }
    }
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
        let data = req.file_bytes.as_slice();
        if data.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let mut findings = BinaryFindings::default();
        match Object::parse(data) {
            Ok(Object::PE(pe)) => inspect_pe(&pe, data, &mut findings),
            Ok(Object::Elf(elf)) => inspect_elf(&elf, data, &mut findings),
            Ok(Object::Mach(Mach::Binary(macho))) => inspect_macho(&macho, data, &mut findings),
            Ok(Object::Mach(Mach::Fat(fat))) => {
                findings
                    .header_kv
                    .insert("format".into(), serde_json::json!("Mach-O Fat"));
                findings
                    .header_kv
                    .insert("architectures_count".into(), serde_json::json!(fat.narches));
                if let Ok(goblin::mach::SingleArch::MachO(macho)) = fat.get(0) {
                    inspect_macho(&macho, data, &mut findings);
                }
            }
            Ok(_) | Err(_) => {
                return Ok(ServiceOutput::default());
            }
        }

        let mut out = ResultBuilder::new();

        // Header KEY_VALUE section
        let mut hdr_sec =
            SectionBuilder::new("Binary Header Summary").key_value(&findings.header_kv);
        if let Some(ref imphash) = findings.imphash {
            hdr_sec = hdr_sec.tag("file.pe.imports.md5", imphash.clone());
        }
        for exp in findings.exports.iter().take(50) {
            hdr_sec = hdr_sec.tag("file.pe.exports", exp.clone());
        }
        out.add_section(hdr_sec);

        // Sections TABLE
        if !findings.section_rows.is_empty() {
            let mut sec_table =
                SectionBuilder::new(format!("Binary Sections ({})", findings.section_rows.len()))
                    .table(&findings.section_rows);
            for sname in &findings.section_names {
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

        Ok(out.build())
    }
}
