#![no_main]
use gantry_core::{
    sanitize_structured_data, CsvColumnType, StructuredSchemaKind, StructuredSchemaRule,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 128 * 1024 {
        return;
    }
    let xml_rule = StructuredSchemaRule {
        name: "fuzz-xml".to_string(),
        kind: StructuredSchemaKind::Xml,
        max_bytes: 128 * 1024,
        max_depth: 16,
        allowed_elements: vec!["root".to_string(), "item".to_string()],
        allowed_attributes: vec!["id".to_string()],
        forbid_dtd_and_entities: true,
        max_text_node_bytes: 4096,
        json_schema: None,
        csv_expected_headers: Vec::new(),
        csv_column_types: Vec::new(),
        csv_max_rows: 1000,
        csv_max_cell_bytes: 1024,
        csv_forbid_formula_prefixes: true,
    };
    let _ = sanitize_structured_data(data, &xml_rule);

    let csv_rule = StructuredSchemaRule {
        name: "fuzz-csv".to_string(),
        kind: StructuredSchemaKind::Csv,
        csv_expected_headers: vec!["id".to_string(), "name".to_string()],
        csv_column_types: vec![CsvColumnType::Integer, CsvColumnType::String],
        ..xml_rule
    };
    let _ = sanitize_structured_data(data, &csv_rule);
});
