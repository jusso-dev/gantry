//! Structured Data Guard (Priority 2 Item 12):
//! Schema-driven validation for XML, JSON, and fixed-layout CSV payloads crossing high-assurance
//! domain boundaries (allow-listed elements/properties, depth/size bounds, XXE/DTD blocking,
//! column type validation, and CSV formula-injection blocking).

use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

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

/// Output of canonicalizing structured-data CDR (`sanitize_structured_data`), eliminating
/// covert channels (XML comments, CDATA wrappers, attribute-order/whitespace steganography,
/// JSON key-order/whitespace/escape steganography, CSV formatting anomalies) while strictly
/// failing closed on any schema violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredSanitizeResult {
    pub validation: StructuredValidationResult,
    /// Canonically rebuilt UTF-8 payload when `validation.valid == true`; always `None` if invalid.
    #[serde(skip_serializing, default)]
    pub canonical_bytes: Option<Vec<u8>>,
    /// SHA-256 hex digest of `canonical_bytes` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_sha256: Option<String>,
    /// True when the canonicalized output differs from the raw input bytes.
    #[serde(default)]
    pub modified: bool,
    /// Human-readable tags of covert channels or non-canonical encodings neutralized during rebuild.
    #[serde(default)]
    pub covert_channels_stripped: Vec<String>,
}

/// Validate `bytes` against `rule` and, if valid, canonically reconstruct the XML, JSON, or CSV
/// payload from scratch to destroy covert channels (Owl Cyber Defense XML/JSON Guard pattern).
///
/// Strictly fail-closed: invalid payloads ALWAYS return `canonical_bytes: None`.
pub fn sanitize_structured_data(
    bytes: &[u8],
    rule: &StructuredSchemaRule,
) -> StructuredSanitizeResult {
    let validation = validate_structured_data(bytes, rule);
    if !validation.valid {
        return StructuredSanitizeResult {
            validation,
            canonical_bytes: None,
            canonical_sha256: None,
            modified: false,
            covert_channels_stripped: Vec::new(),
        };
    }

    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            return StructuredSanitizeResult {
                validation,
                canonical_bytes: None,
                canonical_sha256: None,
                modified: false,
                covert_channels_stripped: Vec::new(),
            };
        }
    };

    let rebuild_res = match rule.kind {
        StructuredSchemaKind::Xml => canonicalize_xml(text),
        StructuredSchemaKind::Json => canonicalize_json(text),
        StructuredSchemaKind::Csv => canonicalize_csv(text),
    };

    match rebuild_res {
        Ok((canonical_bytes, mut stripped)) => {
            let modified = canonical_bytes.as_slice() != bytes;
            if modified && stripped.is_empty() {
                stripped.push(match rule.kind {
                    StructuredSchemaKind::Xml => "xml_canonicalized".to_string(),
                    StructuredSchemaKind::Json => "json_canonicalized".to_string(),
                    StructuredSchemaKind::Csv => "csv_canonicalized".to_string(),
                });
            }
            let sha = hex::encode(Sha256::digest(&canonical_bytes));
            StructuredSanitizeResult {
                validation,
                canonical_bytes: Some(canonical_bytes),
                canonical_sha256: Some(sha),
                modified,
                covert_channels_stripped: stripped,
            }
        }
        Err(err) => {
            let mut failed_validation = validation;
            failed_validation.valid = false;
            failed_validation
                .violations
                .push(format!("Canonical reconstruction failed closed: {err}"));
            StructuredSanitizeResult {
                validation: failed_validation,
                canonical_bytes: None,
                canonical_sha256: None,
                modified: false,
                covert_channels_stripped: Vec::new(),
            }
        }
    }
}

fn push_unique_tag(tags: &mut Vec<String>, tag: &str) {
    if !tags.iter().any(|t| t == tag) {
        tags.push(tag.to_string());
    }
}

fn canonicalize_xml(text: &str) -> Result<(Vec<u8>, Vec<String>), String> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut stripped = Vec::new();

    writer
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))
        .map_err(|e| e.to_string())?;

    loop {
        match reader.read_event() {
            Ok(Event::Decl(_)) => {
                // Replaced with canonical declaration above.
            }
            Ok(Event::Comment(_)) => {
                push_unique_tag(&mut stripped, "xml_comments_stripped");
            }
            Ok(Event::CData(cd)) => {
                push_unique_tag(&mut stripped, "xml_cdata_flattened");
                let raw: &str = cd.as_ref();
                let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
                writer
                    .write_event(Event::Text(BytesText::new(&normalized)))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Start(ref e)) => {
                let rebuilt = rebuild_xml_tag(e, &mut stripped)?;
                writer
                    .write_event(Event::Start(rebuilt))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Empty(ref e)) => {
                let rebuilt = rebuild_xml_tag(e, &mut stripped)?;
                writer
                    .write_event(Event::Empty(rebuilt))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::End(ref e)) => {
                let qname = e.name();
                let name: &str = qname.as_ref();
                writer
                    .write_event(Event::End(BytesEnd::new(name)))
                    .map_err(|err| err.to_string())?;
            }
            Ok(Event::Text(ref t)) => {
                let content = t.xml_content(quick_xml::XmlVersion::default());
                let unescaped = quick_xml::escape::unescape(&content)
                    .map_err(|e| format!("XML entity unescape failed: {e}"))?;
                if unescaped.trim().is_empty() {
                    if !unescaped.is_empty() {
                        push_unique_tag(&mut stripped, "xml_whitespace_normalized");
                    }
                    continue;
                }
                let normalized = unescaped.replace("\r\n", "\n").replace('\r', "\n");
                if normalized.as_str() != unescaped.as_ref() {
                    push_unique_tag(&mut stripped, "xml_line_endings_normalized");
                }
                writer
                    .write_event(Event::Text(BytesText::new(&normalized)))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::PI(_)) => {
                return Err("XML processing instructions prohibited".to_string());
            }
            Ok(Event::DocType(_)) => {
                return Err("XML DOCTYPE prohibited".to_string());
            }
            Ok(Event::GeneralRef(ref r)) => {
                let name: &str = r.as_ref();
                let resolved = match name {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => return Err(format!("Disallowed XML entity reference '&{name};'")),
                };
                writer
                    .write_event(Event::Text(BytesText::new(resolved)))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(format!("Malformed XML during canonicalization: {err}")),
        }
    }

    Ok((writer.into_inner().into_inner(), stripped))
}

fn rebuild_xml_tag(
    e: &BytesStart<'_>,
    stripped: &mut Vec<String>,
) -> Result<BytesStart<'static>, String> {
    let name: String = e.name().as_ref().to_string();
    let mut raw_order: Vec<String> = Vec::new();
    let mut sorted_attrs: BTreeMap<String, String> = BTreeMap::new();

    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| format!("Malformed XML attribute: {err}"))?;
        let key: String = attr.key.as_ref().to_string();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map_err(|err| format!("Invalid XML attribute value for '{key}': {err}"))?
            .into_owned();
        raw_order.push(key.clone());
        sorted_attrs.insert(key, val);
    }

    let canonical_order: Vec<String> = sorted_attrs.keys().cloned().collect();
    if raw_order != canonical_order {
        push_unique_tag(stripped, "xml_attributes_canonicalized");
    }

    let mut rebuilt = BytesStart::new(name);
    for (k, v) in sorted_attrs {
        rebuilt.push_attribute((k.as_str(), v.as_str()));
    }
    Ok(rebuilt.into_owned())
}

fn canonicalize_json_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(canonicalize_json_value).collect()),
        other => other,
    }
}

fn canonicalize_json(text: &str) -> Result<(Vec<u8>, Vec<String>), String> {
    let parsed: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let canonical = canonicalize_json_value(parsed);
    let out = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
    let mut stripped = Vec::new();
    if out.as_slice() != text.as_bytes() {
        push_unique_tag(&mut stripped, "json_keys_and_formatting_canonicalized");
    }
    Ok((out, stripped))
}

fn format_canonical_csv_cell(cell: &str) -> String {
    if cell.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

fn canonicalize_csv(text: &str) -> Result<(Vec<u8>, Vec<String>), String> {
    let mut out = String::new();
    let mut first = true;
    for raw_line in text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.trim().is_empty())
    {
        let cells = parse_csv_line(raw_line)?;
        let formatted: Vec<String> = if first {
            first = false;
            cells
                .iter()
                .map(|c| format_canonical_csv_cell(c.trim()))
                .collect()
        } else {
            cells.iter().map(|c| format_canonical_csv_cell(c)).collect()
        };
        out.push_str(&formatted.join(","));
        out.push('\n');
    }
    let out_bytes = out.into_bytes();
    let mut stripped = Vec::new();
    if out_bytes.as_slice() != text.as_bytes() {
        push_unique_tag(&mut stripped, "csv_formatting_canonicalized");
    }
    Ok((out_bytes, stripped))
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

    #[test]
    fn canonicalize_xml_strips_comments_cdata_and_sorts_attributes_idempotently() {
        let rule = StructuredSchemaRule {
            name: "xml-cdr".to_string(),
            kind: StructuredSchemaKind::Xml,
            max_bytes: 64 * 1024,
            max_depth: 6,
            allowed_elements: vec!["Msg".into(), "Item".into()],
            allowed_attributes: vec!["a".into(), "z".into()],
            forbid_dtd_and_entities: true,
            max_text_node_bytes: 1024,
            json_schema: None,
            csv_expected_headers: vec![],
            csv_column_types: vec![],
            csv_max_rows: 100,
            csv_max_cell_bytes: 256,
            csv_forbid_formula_prefixes: true,
        };

        let stego_xml = b"<Msg>\n  <!-- covert-exfil-payload -->\n  <Item z=\"2\" a=\"1\"><![CDATA[hello & world]]></Item>\n</Msg>";
        let pass1 = sanitize_structured_data(stego_xml, &rule);
        assert!(pass1.validation.valid);
        assert!(pass1.modified);
        let rebuilt = String::from_utf8(pass1.canonical_bytes.clone().unwrap()).unwrap();
        assert!(!rebuilt.contains("covert-exfil-payload"));
        assert!(!rebuilt.contains("CDATA"));
        assert!(rebuilt.contains("<Item a=\"1\" z=\"2\">hello &amp; world</Item>"));
        assert!(pass1
            .covert_channels_stripped
            .contains(&"xml_comments_stripped".to_string()));
        assert!(pass1
            .covert_channels_stripped
            .contains(&"xml_cdata_flattened".to_string()));
        assert!(pass1
            .covert_channels_stripped
            .contains(&"xml_attributes_canonicalized".to_string()));

        // Pass 2 must be strictly byte-identical (idempotent CDR invariant)
        let pass2 = sanitize_structured_data(pass1.canonical_bytes.as_ref().unwrap(), &rule);
        assert!(pass2.validation.valid);
        assert!(!pass2.modified);
        assert_eq!(pass2.canonical_bytes, pass1.canonical_bytes);
    }

    #[test]
    fn canonicalize_json_and_csv_destroy_formatting_stego_and_fail_closed_on_invalid() {
        let json_rule = StructuredSchemaRule {
            name: "json-cdr".to_string(),
            kind: StructuredSchemaKind::Json,
            max_bytes: 64 * 1024,
            max_depth: 6,
            allowed_elements: vec![],
            allowed_attributes: vec![],
            forbid_dtd_and_entities: true,
            max_text_node_bytes: 1024,
            json_schema: Some(json!({
                "type": "object",
                "required": ["alpha", "zeta"],
                "additionalProperties": false,
                "properties": {
                    "alpha": { "type": "string" },
                    "zeta": { "type": "integer" }
                }
            })),
            csv_expected_headers: vec![],
            csv_column_types: vec![],
            csv_max_rows: 100,
            csv_max_cell_bytes: 256,
            csv_forbid_formula_prefixes: true,
        };

        let stego_json = b"{\n  \"zeta\" :   42,\n  \"alpha\" : \"\\u006f\\u006b\"  \n}";
        let j1 = sanitize_structured_data(stego_json, &json_rule);
        assert!(j1.validation.valid);
        assert!(j1.modified);
        assert_eq!(
            j1.canonical_bytes.as_deref(),
            Some(br#"{"alpha":"ok","zeta":42}"#.as_slice())
        );
        let j2 = sanitize_structured_data(j1.canonical_bytes.as_ref().unwrap(), &json_rule);
        assert!(!j2.modified);

        // Invalid JSON fails closed with canonical_bytes = None
        let bad = sanitize_structured_data(br#"{"alpha":"ok","zeta":42,"smuggled":1}"#, &json_rule);
        assert!(!bad.validation.valid);
        assert!(bad.canonical_bytes.is_none());

        let csv_rule = StructuredSchemaRule {
            name: "csv-cdr".to_string(),
            kind: StructuredSchemaKind::Csv,
            max_bytes: 64 * 1024,
            max_depth: 4,
            allowed_elements: vec![],
            allowed_attributes: vec![],
            forbid_dtd_and_entities: true,
            max_text_node_bytes: 1024,
            json_schema: None,
            csv_expected_headers: vec!["id".into(), "amount".into()],
            csv_column_types: vec![CsvColumnType::Integer, CsvColumnType::Decimal],
            csv_max_rows: 100,
            csv_max_cell_bytes: 256,
            csv_forbid_formula_prefixes: true,
        };
        let messy_csv = b" id , amount \r\n\r\n\"7\",\"12.50\"\r\n";
        let c1 = sanitize_structured_data(messy_csv, &csv_rule);
        assert!(c1.validation.valid);
        assert!(c1.modified);
        assert_eq!(
            c1.canonical_bytes.as_deref(),
            Some(b"id,amount\n7,12.50\n".as_slice())
        );
        let c2 = sanitize_structured_data(c1.canonical_bytes.as_ref().unwrap(), &csv_rule);
        assert!(!c2.modified);
    }
}
