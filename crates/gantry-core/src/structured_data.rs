//! Structured Data Guard (Priority 2 Item 12):
//! Schema-driven validation for XML, JSON, and fixed-layout CSV payloads crossing high-assurance
//! domain boundaries (allow-listed elements/properties, depth/size bounds, XXE/DTD blocking,
//! column type validation, and CSV formula-injection blocking).

use std::collections::HashSet;

use quick_xml::events::Event;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported structured data payload formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuredSchemaKind {
    Xml,
    Json,
    Csv,
}

/// Column type constraint for fixed-layout CSV validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvColumnType {
    String,
    Integer,
    Decimal,
    Boolean,
    DateIso,
    Pattern(String),
}

fn default_true() -> bool {
    true
}
fn default_max_bytes() -> usize {
    5 * 1024 * 1024
}
fn default_max_depth() -> usize {
    16
}
fn default_max_text_bytes() -> usize {
    64 * 1024
}
fn default_max_csv_rows() -> usize {
    100_000
}
fn default_max_csv_cell() -> usize {
    4096
}

/// Declarative structured-data guard schema rule for XML, JSON Schema, or fixed-layout CSV.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredSchemaRule {
    pub name: String,
    pub kind: StructuredSchemaKind,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    // --- XML allow-list options ---
    #[serde(default)]
    pub allowed_elements: Vec<String>,
    #[serde(default)]
    pub allowed_attributes: Vec<String>,
    #[serde(default = "default_true")]
    pub forbid_dtd_and_entities: bool,
    #[serde(default = "default_max_text_bytes")]
    pub max_text_node_bytes: usize,
    // --- JSON Schema subset ---
    #[serde(default)]
    pub json_schema: Option<Value>,
    // --- Fixed CSV layout options ---
    #[serde(default)]
    pub csv_expected_headers: Vec<String>,
    #[serde(default)]
    pub csv_column_types: Vec<CsvColumnType>,
    #[serde(default = "default_max_csv_rows")]
    pub csv_max_rows: usize,
    #[serde(default = "default_max_csv_cell")]
    pub csv_max_cell_bytes: usize,
    #[serde(default = "default_true")]
    pub csv_forbid_formula_prefixes: bool,
}

/// Structured-data validation outcome returned by [`validate_structured_data`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredValidationResult {
    pub valid: bool,
    pub schema_name: String,
    pub kind: StructuredSchemaKind,
    pub elements_checked: usize,
    pub rows_checked: usize,
    pub violations: Vec<String>,
}

/// Validate `bytes` against a [`StructuredSchemaRule`], failing closed on any parse error,
/// disallowed element/attribute/property, depth/size excess, XXE DTD, or type mismatch.
pub fn validate_structured_data(
    bytes: &[u8],
    rule: &StructuredSchemaRule,
) -> StructuredValidationResult {
    let mut violations = Vec::new();
    if bytes.is_empty() {
        violations.push("Structured payload must not be empty".to_string());
        return StructuredValidationResult {
            valid: false,
            schema_name: rule.name.clone(),
            kind: rule.kind,
            elements_checked: 0,
            rows_checked: 0,
            violations,
        };
    }
    if bytes.len() > rule.max_bytes {
        violations.push(format!(
            "Payload size ({} bytes) exceeds schema max_bytes ({})",
            bytes.len(),
            rule.max_bytes
        ));
        return StructuredValidationResult {
            valid: false,
            schema_name: rule.name.clone(),
            kind: rule.kind,
            elements_checked: 0,
            rows_checked: 0,
            violations,
        };
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        violations.push("Structured payload is not valid UTF-8".to_string());
        return StructuredValidationResult {
            valid: false,
            schema_name: rule.name.clone(),
            kind: rule.kind,
            elements_checked: 0,
            rows_checked: 0,
            violations,
        };
    };

    match rule.kind {
        StructuredSchemaKind::Xml => validate_xml(text, rule),
        StructuredSchemaKind::Json => validate_json(text, rule),
        StructuredSchemaKind::Csv => validate_csv(text, rule),
    }
}

fn validate_xml(text: &str, rule: &StructuredSchemaRule) -> StructuredValidationResult {
    let mut violations = Vec::new();
    let allowed_elems: HashSet<&str> = rule.allowed_elements.iter().map(String::as_str).collect();
    let allowed_attrs: HashSet<&str> = rule.allowed_attributes.iter().map(String::as_str).collect();

    if rule.forbid_dtd_and_entities {
        let upper = text.to_ascii_uppercase();
        if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
            violations
                .push("XML DOCTYPE/ENTITY declarations are prohibited (XXE guard)".to_string());
        }
    }

    let mut reader = quick_xml::Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut depth = 0usize;
    let mut elements_checked = 0usize;

    loop {
        if violations.len() >= 32 {
            break;
        }
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                depth += 1;
                elements_checked += 1;
                if depth > rule.max_depth {
                    violations.push(format!(
                        "XML nesting depth {depth} exceeds max_depth {}",
                        rule.max_depth
                    ));
                    break;
                }
                check_xml_element(e, &allowed_elems, &allowed_attrs, &mut violations);
            }
            Ok(Event::Empty(ref e)) => {
                let d = depth + 1;
                elements_checked += 1;
                if d > rule.max_depth {
                    violations.push(format!(
                        "XML nesting depth {d} exceeds max_depth {}",
                        rule.max_depth
                    ));
                    break;
                }
                check_xml_element(e, &allowed_elems, &allowed_attrs, &mut violations);
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
            }
            Ok(Event::DocType(_)) if rule.forbid_dtd_and_entities => {
                violations.push("XML DocType event is prohibited".to_string());
            }
            Ok(Event::Text(ref t)) => {
                let content = t.xml_content(quick_xml::XmlVersion::default());
                if content.len() > rule.max_text_node_bytes {
                    violations.push(format!(
                        "XML text node ({} bytes) exceeds max_text_node_bytes ({})",
                        content.len(),
                        rule.max_text_node_bytes
                    ));
                }
            }
            Ok(Event::PI(_)) => {
                violations
                    .push("XML processing instructions are prohibited by strict guard".to_string());
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                violations.push(format!("Malformed XML: {err}"));
                break;
            }
            _ => {}
        }
    }

    if elements_checked == 0 && violations.is_empty() {
        violations.push("XML payload contains no root element".to_string());
    }

    StructuredValidationResult {
        valid: violations.is_empty(),
        schema_name: rule.name.clone(),
        kind: StructuredSchemaKind::Xml,
        elements_checked,
        rows_checked: 0,
        violations,
    }
}

fn check_xml_element(
    e: &quick_xml::events::BytesStart<'_>,
    allowed_elems: &HashSet<&str>,
    allowed_attrs: &HashSet<&str>,
    violations: &mut Vec<String>,
) {
    let elem_name = e.local_name().as_ref().to_string();
    if !allowed_elems.is_empty() && !allowed_elems.contains(elem_name.as_str()) {
        violations.push(format!("Disallowed XML element '<{elem_name}>'"));
    }
    for attr_res in e.attributes() {
        match attr_res {
            Ok(attr) => {
                let aname = attr.key.local_name().as_ref().to_string();
                if !allowed_attrs.is_empty() && !allowed_attrs.contains(aname.as_str()) {
                    violations.push(format!(
                        "Disallowed XML attribute '{aname}' on '<{elem_name}>'"
                    ));
                }
            }
            Err(err) => {
                violations.push(format!("Malformed XML attribute on '<{elem_name}>': {err}"))
            }
        }
    }
}

fn validate_json(text: &str, rule: &StructuredSchemaRule) -> StructuredValidationResult {
    let mut violations = Vec::new();
    let parsed: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("Malformed JSON: {err}"));
            return StructuredValidationResult {
                valid: false,
                schema_name: rule.name.clone(),
                kind: StructuredSchemaKind::Json,
                elements_checked: 0,
                rows_checked: 0,
                violations,
            };
        }
    };

    let mut nodes_checked = 0usize;
    if let Err(depth_err) = check_json_depth(&parsed, 1, rule.max_depth, &mut nodes_checked) {
        violations.push(depth_err);
    }

    if let Some(ref schema) = rule.json_schema {
        validate_json_against_schema(&parsed, schema, "$", &mut violations);
    }

    StructuredValidationResult {
        valid: violations.is_empty(),
        schema_name: rule.name.clone(),
        kind: StructuredSchemaKind::Json,
        elements_checked: nodes_checked,
        rows_checked: 0,
        violations,
    }
}

fn check_json_depth(
    val: &Value,
    depth: usize,
    max_depth: usize,
    nodes_checked: &mut usize,
) -> Result<(), String> {
    *nodes_checked = nodes_checked.saturating_add(1);
    if depth > max_depth {
        return Err(format!(
            "JSON nesting depth {depth} exceeds max_depth {max_depth}"
        ));
    }
    match val {
        Value::Object(map) => {
            for v in map.values() {
                check_json_depth(v, depth + 1, max_depth, nodes_checked)?;
            }
        }
        Value::Array(arr) => {
            for v in arr {
                check_json_depth(v, depth + 1, max_depth, nodes_checked)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn json_matches_type(val: &Value, expected: &str) -> bool {
    match expected {
        "object" => val.is_object(),
        "array" => val.is_array(),
        "string" => val.is_string(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "boolean" => val.is_boolean(),
        "null" => val.is_null(),
        _ => false,
    }
}

fn validate_json_against_schema(
    val: &Value,
    schema: &Value,
    path: &str,
    violations: &mut Vec<String>,
) {
    if violations.len() >= 32 {
        return;
    }
    let Some(schema_obj) = schema.as_object() else {
        return;
    };

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        if !json_matches_type(val, expected_type) {
            violations.push(format!("{path}: expected JSON type '{expected_type}'"));
            return;
        }
    }

    if let Some(enum_vals) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_vals.contains(val) {
            violations.push(format!("{path}: value not in allowed enum"));
        }
    }

    match val {
        Value::String(s) => {
            if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
                if (s.chars().count() as u64) < min_len {
                    violations.push(format!("{path}: string shorter than minLength {min_len}"));
                }
            }
            if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
                if (s.chars().count() as u64) > max_len {
                    violations.push(format!("{path}: string exceeds maxLength {max_len}"));
                }
            }
            if let Some(pat) = schema_obj.get("pattern").and_then(Value::as_str) {
                match Regex::new(pat) {
                    Ok(re) => {
                        if !re.is_match(s) {
                            violations
                                .push(format!("{path}: string does not match pattern '{pat}'"));
                        }
                    }
                    Err(_) => violations.push(format!("{path}: invalid schema regex '{pat}'")),
                }
            }
        }
        Value::Number(num) => {
            if let Some(f) = num.as_f64() {
                if let Some(min_v) = schema_obj.get("minimum").and_then(Value::as_f64) {
                    if f < min_v {
                        violations.push(format!("{path}: number {f} < minimum {min_v}"));
                    }
                }
                if let Some(max_v) = schema_obj.get("maximum").and_then(Value::as_f64) {
                    if f > max_v {
                        violations.push(format!("{path}: number {f} > maximum {max_v}"));
                    }
                }
            }
        }
        Value::Object(map) => {
            if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
                for req_key in required.iter().filter_map(Value::as_str) {
                    if !map.contains_key(req_key) {
                        violations.push(format!("{path}: missing required property '{req_key}'"));
                    }
                }
            }
            let props = schema_obj.get("properties").and_then(Value::as_object);
            let allow_additional = schema_obj
                .get("additionalProperties")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            for (k, v) in map {
                if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                    validate_json_against_schema(
                        v,
                        prop_schema,
                        &format!("{path}.{k}"),
                        violations,
                    );
                } else if !allow_additional {
                    violations.push(format!(
                        "{path}: unexpected additional property '{k}' prohibited by schema"
                    ));
                }
            }
        }
        Value::Array(arr) => {
            if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
                if (arr.len() as u64) > max_items {
                    violations.push(format!(
                        "{path}: array length {} exceeds maxItems {max_items}",
                        arr.len()
                    ));
                }
            }
            if let Some(item_schema) = schema_obj.get("items") {
                for (idx, item) in arr.iter().enumerate() {
                    validate_json_against_schema(
                        item,
                        item_schema,
                        &format!("{path}[{idx}]"),
                        violations,
                    );
                }
            }
        }
        _ => {}
    }
}

fn parse_csv_line(line: &str) -> Result<Vec<String>, String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '"' if cur.is_empty() => in_quotes = true,
                ',' => {
                    cells.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
    }
    if in_quotes {
        return Err("Unclosed quoted CSV cell".to_string());
    }
    cells.push(cur);
    Ok(cells)
}

fn validate_csv(text: &str, rule: &StructuredSchemaRule) -> StructuredValidationResult {
    let mut violations = Vec::new();
    let mut lines = text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.trim().is_empty());

    let Some(header_line) = lines.next() else {
        violations.push("CSV payload has no header line".to_string());
        return StructuredValidationResult {
            valid: false,
            schema_name: rule.name.clone(),
            kind: StructuredSchemaKind::Csv,
            elements_checked: 0,
            rows_checked: 0,
            violations,
        };
    };

    let headers = match parse_csv_line(header_line) {
        Ok(h) => h,
        Err(err) => {
            violations.push(format!("Malformed CSV header: {err}"));
            return StructuredValidationResult {
                valid: false,
                schema_name: rule.name.clone(),
                kind: StructuredSchemaKind::Csv,
                elements_checked: 0,
                rows_checked: 0,
                violations,
            };
        }
    };

    let expected_cols = if !rule.csv_expected_headers.is_empty() {
        let trimmed_got: Vec<&str> = headers.iter().map(|s| s.trim()).collect();
        let trimmed_exp: Vec<&str> = rule.csv_expected_headers.iter().map(|s| s.trim()).collect();
        if trimmed_got != trimmed_exp {
            violations.push(format!(
                "CSV header mismatch: expected {:?}, got {:?}",
                trimmed_exp, trimmed_got
            ));
        }
        rule.csv_expected_headers.len()
    } else {
        headers.len()
    };

    // Pre-compile any column regexes once.
    let compiled_patterns: Vec<Option<Result<Regex, String>>> = rule
        .csv_column_types
        .iter()
        .map(|ct| match ct {
            CsvColumnType::Pattern(p) => Some(Regex::new(p).map_err(|e| e.to_string())),
            _ => None,
        })
        .collect();

    let mut rows_checked = 0usize;
    let mut cells_checked = 0usize;

    for (row_idx, line) in lines.enumerate() {
        if violations.len() >= 32 {
            break;
        }
        rows_checked += 1;
        if rows_checked > rule.csv_max_rows {
            violations.push(format!(
                "CSV row count exceeds csv_max_rows ({})",
                rule.csv_max_rows
            ));
            break;
        }
        let cells = match parse_csv_line(line) {
            Ok(c) => c,
            Err(err) => {
                violations.push(format!("Row {}: {err}", row_idx + 2));
                continue;
            }
        };
        if cells.len() != expected_cols {
            violations.push(format!(
                "Row {}: expected {} columns, got {}",
                row_idx + 2,
                expected_cols,
                cells.len()
            ));
            continue;
        }
        for (col_idx, cell) in cells.iter().enumerate() {
            cells_checked += 1;
            if cell.len() > rule.csv_max_cell_bytes {
                violations.push(format!(
                    "Row {} col {}: cell length ({}) exceeds csv_max_cell_bytes ({})",
                    row_idx + 2,
                    col_idx + 1,
                    cell.len(),
                    rule.csv_max_cell_bytes
                ));
            }
            if rule.csv_forbid_formula_prefixes
                && matches!(cell.chars().next(), Some('=' | '+' | '@' | '\t'))
            {
                violations.push(format!(
                    "Row {} col {}: prohibited spreadsheet formula prefix",
                    row_idx + 2,
                    col_idx + 1
                ));
            }
            if let Some(col_type) = rule.csv_column_types.get(col_idx) {
                let v = cell.trim();
                let ok = match col_type {
                    CsvColumnType::String => true,
                    CsvColumnType::Integer => v.parse::<i64>().is_ok(),
                    CsvColumnType::Decimal => v.parse::<f64>().is_ok_and(|f| f.is_finite()),
                    CsvColumnType::Boolean => matches!(
                        v.to_ascii_lowercase().as_str(),
                        "true" | "false" | "0" | "1"
                    ),
                    CsvColumnType::DateIso => {
                        chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").is_ok()
                            || chrono::DateTime::parse_from_rfc3339(v).is_ok()
                    }
                    CsvColumnType::Pattern(_) => match compiled_patterns.get(col_idx) {
                        Some(Some(Ok(re))) => re.is_match(v),
                        _ => false,
                    },
                };
                if !ok {
                    violations.push(format!(
                        "Row {} col {}: value '{}' failed type check {:?}",
                        row_idx + 2,
                        col_idx + 1,
                        v.chars().take(32).collect::<String>(),
                        col_type
                    ));
                }
            }
        }
    }

    StructuredValidationResult {
        valid: violations.is_empty(),
        schema_name: rule.name.clone(),
        kind: StructuredSchemaKind::Csv,
        elements_checked: cells_checked,
        rows_checked,
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xml_guard_enforces_element_allowlist_and_blocks_xxe_doctype() {
        let rule = StructuredSchemaRule {
            name: "telemetry-xml".to_string(),
            kind: StructuredSchemaKind::Xml,
            max_bytes: 64 * 1024,
            max_depth: 6,
            allowed_elements: vec!["Batch".into(), "Record".into(), "Value".into()],
            allowed_attributes: vec!["id".into()],
            forbid_dtd_and_entities: true,
            max_text_node_bytes: 1024,
            json_schema: None,
            csv_expected_headers: vec![],
            csv_column_types: vec![],
            csv_max_rows: 100,
            csv_max_cell_bytes: 256,
            csv_forbid_formula_prefixes: true,
        };

        let ok_xml = b"<Batch><Record id=\"1\"><Value>42</Value></Record></Batch>";
        let res_ok = validate_structured_data(ok_xml, &rule);
        assert!(res_ok.valid, "violations={:?}", res_ok.violations);

        let xxe_xml = b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><Batch><Record>&xxe;</Record></Batch>";
        let res_xxe = validate_structured_data(xxe_xml, &rule);
        assert!(!res_xxe.valid);

        let bad_elem = b"<Batch><Script>alert(1)</Script></Batch>";
        let res_bad = validate_structured_data(bad_elem, &rule);
        assert!(!res_bad.valid);
    }

    #[test]
    fn json_schema_guard_enforces_strict_properties_and_bounds() {
        let rule = StructuredSchemaRule {
            name: "transfer-telemetry-json".to_string(),
            kind: StructuredSchemaKind::Json,
            max_bytes: 64 * 1024,
            max_depth: 5,
            allowed_elements: vec![],
            allowed_attributes: vec![],
            forbid_dtd_and_entities: true,
            max_text_node_bytes: 1024,
            json_schema: Some(json!({
                "type": "object",
                "required": ["sensor_id", "reading"],
                "additionalProperties": false,
                "properties": {
                    "sensor_id": { "type": "string", "pattern": "^SENS-[0-9]{3}$" },
                    "reading": { "type": "number", "minimum": 0, "maximum": 100 }
                }
            })),
            csv_expected_headers: vec![],
            csv_column_types: vec![],
            csv_max_rows: 100,
            csv_max_cell_bytes: 256,
            csv_forbid_formula_prefixes: true,
        };

        assert!(
            validate_structured_data(br#"{"sensor_id":"SENS-042","reading":88.5}"#, &rule).valid
        );
        assert!(
            !validate_structured_data(
                br#"{"sensor_id":"SENS-042","reading":88.5,"extra":"smuggled"}"#,
                &rule
            )
            .valid
        );
        assert!(!validate_structured_data(br#"{"sensor_id":"BAD","reading":200}"#, &rule).valid);
    }

    #[test]
    fn csv_guard_enforces_fixed_headers_column_types_and_blocks_formulas() {
        let rule = StructuredSchemaRule {
            name: "finance-batch-csv".to_string(),
            kind: StructuredSchemaKind::Csv,
            max_bytes: 64 * 1024,
            max_depth: 4,
            allowed_elements: vec![],
            allowed_attributes: vec![],
            forbid_dtd_and_entities: true,
            max_text_node_bytes: 1024,
            json_schema: None,
            csv_expected_headers: vec!["date".into(), "code".into(), "amount".into()],
            csv_column_types: vec![
                CsvColumnType::DateIso,
                CsvColumnType::Pattern("^[A-Z]{3}[0-9]{2}$".into()),
                CsvColumnType::Decimal,
            ],
            csv_max_rows: 1000,
            csv_max_cell_bytes: 256,
            csv_forbid_formula_prefixes: true,
        };

        let ok_csv = b"date,code,amount\n2026-12-19,AUD01,1250.50\n";
        assert!(validate_structured_data(ok_csv, &rule).valid);

        let formula_csv = b"date,code,amount\n2026-12-19,=CMD|calc,1250.50\n";
        let res_bad = validate_structured_data(formula_csv, &rule);
        assert!(!res_bad.valid);
    }
}
