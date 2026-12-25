//! The file identifier and the analysers that parse untrusted files must survive any input.
#![no_main]
use std::collections::BTreeMap;
use std::sync::Arc;

use gantry_fuzz::named_file;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{FileInfo, DEFAULT_CLASSIFICATION};
use gantry_services::{
    assess_bytes_sbom_vuln, safe_text, BinaryInspectorService, DefaultSignatureProvider,
    ExtractService, HiddenTextAnalyzerService, NoopListLookup, QrCodeReaderService,
    ScriptDocAnalyzerService, ServiceRequest,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((name, file)) = named_file(data) else {
        return;
    };
    let ident = identify_bytes_with_name(file, Some(name));
    let now = chrono::DateTime::UNIX_EPOCH;
    let request = ServiceRequest {
        sid: "fuzz".to_string(),
        sha256: ident.sha256.clone(),
        file_name: name.to_string(),
        file_bytes: Arc::new(file.to_vec()),
        file_info: FileInfo {
            sha256: ident.sha256.clone(),
            sha1: ident.sha1,
            md5: ident.md5,
            ssdeep: ident.ssdeep,
            tlsh: None,
            size: ident.size,
            file_type: ident.file_type.clone(),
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
        },
        depth: 0,
        max_depth: 5,
        deep_scan: false,
        service_params: BTreeMap::new(),
        temp_data: BTreeMap::new(),
        lists: Arc::new(NoopListLookup),
        signatures: Arc::new(DefaultSignatureProvider),
    };
    let _ = ExtractService::new().execute_sync(&request);
    let _ = ScriptDocAnalyzerService::new().execute_sync(&request);
    let _ = BinaryInspectorService::new().execute_sync(&request);
    let _ = QrCodeReaderService::new().execute_sync(&request);
    let _ = HiddenTextAnalyzerService::new().execute_sync(&request);
    let _ = safe_text(file, name);
    let _ = assess_bytes_sbom_vuln(file, &ident.file_type, name, &ident.sha256, None);
});
