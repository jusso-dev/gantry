#![no_main]
use gantry_core::{
    sanitize_structured_data, CsvColumnType, StructuredSchemaKind, StructuredSchemaRule,
};
use libfuzzer_sys::fuzz_target;

/// What was rebuilt must be valid, and must not change when it is rebuilt again.
fn check(data: &[u8], rule: &StructuredSchemaRule) {
    if let Some(rebuilt) = sanitize_structured_data(data, rule).canonical_bytes {
        let again = sanitize_structured_data(&rebuilt, rule);
        assert_eq!(
            again
                .canonical_bytes
                .as_deref()
                .map(String::from_utf8_lossy),
            Some(String::from_utf8_lossy(&rebuilt)),
            "{:?}",
            again.validation.violations
        );
    }
}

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
    check(data, &xml_rule);

    let json_rule = StructuredSchemaRule {
        name: "fuzz-json".to_string(),
        kind: StructuredSchemaKind::Json,
        ..xml_rule.clone()
    };
    check(data, &json_rule);

    let csv_rule = StructuredSchemaRule {
        name: "fuzz-csv".to_string(),
        kind: StructuredSchemaKind::Csv,
        csv_expected_headers: vec!["id".to_string(), "name".to_string()],
        csv_column_types: vec![CsvColumnType::Integer, CsvColumnType::String],
        ..xml_rule
    };
    check(data, &csv_rule);

    let any_csv_rule = StructuredSchemaRule {
        csv_expected_headers: Vec::new(),
        csv_column_types: Vec::new(),
        csv_forbid_formula_prefixes: false,
        ..csv_rule
    };
    check(data, &any_csv_rule);
});
