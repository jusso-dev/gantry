//! Structured Data Guard (Priority 2 Item 12):
//! Schema-driven validation for XML, JSON, and fixed-layout CSV payloads crossing high-assurance
//! domain boundaries (allow-listed elements/properties, depth/size bounds, XXE/DTD blocking,
//! column type validation, and CSV formula-injection blocking).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::Cursor;

use quick_xml::events::{BytesDecl, BytesEnd, BytesRef, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use regex::Regex;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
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

    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut depth = 0usize;
    let mut elements_checked = 0usize;
    let mut root_elements = 0usize;
    // The parser hands over text in pieces, split at references, comments, and CDATA.
    let mut text_bytes = 0usize;

    loop {
        if violations.len() >= 32 {
            break;
        }
        let piece: String = match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                root_elements += usize::from(depth == 0);
                depth += 1;
                elements_checked += 1;
                if depth > rule.max_depth {
                    violations.push(format!(
                        "XML nesting depth {depth} exceeds max_depth {}",
                        rule.max_depth
                    ));
                    break;
                }
                check_xml_element(e, &allowed_elems, &allowed_attrs, rule, &mut violations);
                text_bytes = 0;
                continue;
            }
            Ok(Event::Empty(ref e)) => {
                root_elements += usize::from(depth == 0);
                let d = depth + 1;
                elements_checked += 1;
                if d > rule.max_depth {
                    violations.push(format!(
                        "XML nesting depth {d} exceeds max_depth {}",
                        rule.max_depth
                    ));
                    break;
                }
                check_xml_element(e, &allowed_elems, &allowed_attrs, rule, &mut violations);
                text_bytes = 0;
                continue;
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                text_bytes = 0;
                continue;
            }
            Ok(Event::DocType(_)) if rule.forbid_dtd_and_entities => {
                violations.push("XML DocType event is prohibited".to_string());
                continue;
            }
            Ok(Event::Text(ref t)) => t.xml_content(quick_xml::XmlVersion::default()).into_owned(),
            Ok(Event::CData(ref t)) => {
                let raw: &str = t.as_ref();
                raw.to_string()
            }
            Ok(Event::GeneralRef(ref r)) => match resolve_xml_reference(r) {
                Ok(resolved) => resolved.to_string(),
                Err(err) => {
                    violations.push(err);
                    continue;
                }
            },
            Ok(Event::PI(_)) => {
                violations
                    .push("XML processing instructions are prohibited by strict guard".to_string());
                continue;
            }
            Ok(Event::Eof) => {
                if depth > 0 {
                    violations.push("Malformed XML: an element is not closed".to_string());
                }
                break;
            }
            Err(err) => {
                violations.push(format!("Malformed XML: {err}"));
                break;
            }
            _ => continue,
        };
        let was_within_limit = text_bytes <= rule.max_text_node_bytes;
        text_bytes += piece.len();
        if was_within_limit && text_bytes > rule.max_text_node_bytes {
            violations.push(format!(
                "XML text exceeds max_text_node_bytes ({})",
                rule.max_text_node_bytes
            ));
        }
        if !piece.chars().all(is_xml_char) {
            violations.push("XML text contains a character that XML does not allow".to_string());
        }
        if depth == 0 && !piece.trim().is_empty() {
            violations.push("Malformed XML: text outside the root element".to_string());
        }
    }

    if violations.is_empty() && root_elements != 1 {
        violations.push(format!(
            "XML payload must have one root element, not {root_elements}"
        ));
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

/// Whether `c` may be in an XML 1.0 document at all.
fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{FFFD}' | '\u{10000}'..)
}

/// The character that `&name;` or `&#n;` stands for. Only the five that XML itself defines have
/// names, because the others need a DTD.
fn resolve_xml_reference(reference: &BytesRef<'_>) -> Result<char, String> {
    let name: &str = reference.as_ref();
    let resolved = match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => reference.resolve_char_ref().ok().flatten(),
    };
    resolved
        .filter(|c| is_xml_char(*c))
        .ok_or_else(|| format!("Disallowed XML entity reference '&{name};'"))
}

fn check_xml_element(
    e: &BytesStart<'_>,
    allowed_elems: &HashSet<&str>,
    allowed_attrs: &HashSet<&str>,
    rule: &StructuredSchemaRule,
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
                if attr.value.len() > rule.max_text_node_bytes {
                    violations.push(format!(
                        "XML attribute '{aname}' on '<{elem_name}>' exceeds max_text_node_bytes ({})",
                        rule.max_text_node_bytes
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

    if let Err(err) = check_json_is_unambiguous(text) {
        violations.push(err);
    }
    let mut nodes_checked = 0usize;
    if let Err(depth_err) = check_json_depth(&parsed, 1, rule.max_depth, &mut nodes_checked) {
        violations.push(depth_err);
    }

    if let Some(ref schema) = rule.json_schema {
        let mut patterns = HashMap::new();
        check_schema(schema, "$", &mut patterns, &mut violations);
        if violations.is_empty() {
            JsonChecker { patterns }.check(&parsed, schema, "$", &mut violations);
        }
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

/// Refuse what two programs could read differently: a key given twice, where one takes the first
/// value and another the last, and a number with more digits than are kept.
fn check_json_is_unambiguous(text: &str) -> Result<(), String> {
    struct Unique;

    impl<'de> DeserializeSeed<'de> for Unique {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Unique {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("JSON")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut keys = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                map.next_value_seed(Unique)?;
                if let Some(key) = keys.replace(key) {
                    return Err(A::Error::custom(format!("the key '{key}' is given twice")));
                }
            }
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
            while items.next_element_seed(Unique)?.is_some() {}
            Ok(())
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }

        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }

        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }

        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
    }

    Unique
        .deserialize(&mut serde_json::Deserializer::from_str(text))
        .map_err(|err| format!("Ambiguous JSON: {err}"))?;

    // The parser has accepted the text, so every digit outside a string is part of a number.
    let mut in_string = false;
    let mut is_escaped = false;
    let mut digits = 0usize;
    for c in text.chars() {
        if in_string {
            in_string = is_escaped || c != '"';
            is_escaped = !is_escaped && c == '\\';
        } else if c == '"' {
            in_string = true;
        } else if c.is_ascii_digit() {
            // Leading zeros are not counted.
            digits += usize::from(digits > 0 || c != '0');
            if digits > MAX_JSON_NUMBER_DIGITS {
                return Err(format!(
                    "Ambiguous JSON: a number has more than {MAX_JSON_NUMBER_DIGITS} digits, which many programs round"
                ));
            }
        } else if c != '.' {
            digits = 0;
        }
    }
    Ok(())
}

/// The most digits that make a difference to a double-precision number, which is what most programs
/// read numbers into.
const MAX_JSON_NUMBER_DIGITS: usize = 17;

/// Schema keywords that describe the data and do not restrict it.
const SCHEMA_NOTES: &[&str] = &[
    "$comment",
    "$id",
    "$schema",
    "default",
    "deprecated",
    "description",
    "examples",
    "readOnly",
    "title",
    "writeOnly",
];

/// Refuse a schema with anything in it that [`JsonChecker`] does not check. Ignoring it would pass
/// data that the schema's author meant to stop.
fn check_schema(
    schema: &Value,
    path: &str,
    patterns: &mut HashMap<String, Regex>,
    problems: &mut Vec<String>,
) {
    let keywords = match schema {
        Value::Bool(_) => return,
        Value::Object(keywords) => keywords,
        _ => {
            problems.push(format!(
                "Schema at {path} is neither an object nor a boolean"
            ));
            return;
        }
    };
    for (keyword, value) in keywords {
        let mut sub_schema = |schema: &Value, name: &str| {
            check_schema(schema, &format!("{path}.{name}"), patterns, problems);
        };
        let is_supported = match keyword.as_str() {
            "type" => one_or_more(value).is_some_and(|types| {
                types.iter().all(|t| {
                    let names = [
                        "object", "array", "string", "integer", "number", "boolean", "null",
                    ];
                    t.as_str().is_some_and(|t| names.contains(&t))
                })
            }),
            "enum" => value.is_array(),
            "const" => true,
            "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
            | "maxProperties" => value.is_u64(),
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => value.is_number(),
            "uniqueItems" => value.is_boolean(),
            "pattern" => match value.as_str().map(|p| (p, Regex::new(p))) {
                Some((pattern, Ok(regex))) => {
                    patterns.insert(pattern.to_string(), regex);
                    true
                }
                _ => false,
            },
            "format" => value.as_str().is_some_and(|f| has_format("", f).is_some()),
            "required" => value
                .as_array()
                .is_some_and(|names| names.iter().all(Value::is_string)),
            "properties" => match value.as_object() {
                Some(properties) => {
                    for (name, schema) in properties {
                        sub_schema(schema, name);
                    }
                    true
                }
                None => false,
            },
            "items" | "additionalProperties" | "not" => {
                sub_schema(value, keyword);
                true
            }
            "allOf" | "anyOf" | "oneOf" => match value.as_array() {
                Some(schemas) if !schemas.is_empty() => {
                    for schema in schemas {
                        sub_schema(schema, keyword);
                    }
                    true
                }
                _ => false,
            },
            note => SCHEMA_NOTES.contains(&note),
        };
        if !is_supported {
            problems.push(format!(
                "Schema at {path} has a '{keyword}' that is not supported or not valid, so nothing can pass it"
            ));
        }
    }
}

/// `value` as a list, if it is a string or a list with something in it.
fn one_or_more(value: &Value) -> Option<&[Value]> {
    match value {
        Value::Array(values) if !values.is_empty() => Some(values),
        Value::String(_) => Some(std::slice::from_ref(value)),
        _ => None,
    }
}

/// Whether `text` has the format, or `None` if the format is not known.
fn has_format(text: &str, format: &str) -> Option<bool> {
    Some(match format {
        "date" => chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d").is_ok(),
        "date-time" => chrono::DateTime::parse_from_rfc3339(text).is_ok(),
        "ipv4" => text.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => text.parse::<std::net::Ipv6Addr>().is_ok(),
        "uuid" => uuid::Uuid::parse_str(text)
            .is_ok_and(|id| id.hyphenated().to_string().eq_ignore_ascii_case(text)),
        _ => return None,
    })
}

/// Checks values against a schema that [`check_schema`] found no problem with.
struct JsonChecker {
    patterns: HashMap<String, Regex>,
}

impl JsonChecker {
    fn accepts(&self, val: &Value, schema: &Value) -> bool {
        let mut violations = Vec::new();
        self.check(val, schema, "", &mut violations);
        violations.is_empty()
    }

    fn check(&self, val: &Value, schema: &Value, path: &str, violations: &mut Vec<String>) {
        if violations.len() >= 32 {
            return;
        }
        let Some(schema) = schema.as_object() else {
            if schema != &Value::Bool(true) {
                violations.push(format!("{path}: prohibited by the schema"));
            }
            return;
        };
        let whole = |keyword: &str| schema.get(keyword).and_then(Value::as_u64);
        let number = |keyword: &str| schema.get(keyword).and_then(Value::as_f64);
        let schemas = |keyword: &str| schema.get(keyword).and_then(Value::as_array);

        if let Some(types) = schema.get("type").and_then(one_or_more) {
            let types: Vec<&str> = types.iter().filter_map(Value::as_str).collect();
            if !types.iter().any(|t| json_matches_type(val, t)) {
                let types = types.join("' or '");
                violations.push(format!("{path}: expected JSON type '{types}'"));
                return;
            }
        }
        if schemas("enum").is_some_and(|allowed| !allowed.contains(val)) {
            violations.push(format!("{path}: value not in allowed enum"));
        }
        if schema.get("const").is_some_and(|expected| expected != val) {
            violations.push(format!("{path}: value is not the one allowed"));
        }
        for schema in schemas("allOf").into_iter().flatten() {
            self.check(val, schema, path, violations);
        }
        if let Some(options) = schemas("anyOf") {
            if !options.iter().any(|schema| self.accepts(val, schema)) {
                violations.push(format!("{path}: matches none of the schemas in 'anyOf'"));
            }
        }
        if let Some(options) = schemas("oneOf") {
            let matching = options.iter().filter(|s| self.accepts(val, s)).count();
            if matching != 1 {
                violations.push(format!(
                    "{path}: matches {matching} of the schemas in 'oneOf', not one"
                ));
            }
        }
        if schema.get("not").is_some_and(|s| self.accepts(val, s)) {
            violations.push(format!("{path}: matches the schema in 'not'"));
        }

        match val {
            Value::String(text) => {
                let length = text.chars().count() as u64;
                if let Some(min) = whole("minLength").filter(|min| length < *min) {
                    violations.push(format!("{path}: string shorter than minLength {min}"));
                }
                if let Some(max) = whole("maxLength").filter(|max| length > *max) {
                    violations.push(format!("{path}: string exceeds maxLength {max}"));
                }
                if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
                    if !self
                        .patterns
                        .get(pattern)
                        .is_some_and(|re| re.is_match(text))
                    {
                        violations
                            .push(format!("{path}: string does not match pattern '{pattern}'"));
                    }
                }
                if let Some(format) = schema.get("format").and_then(Value::as_str) {
                    if has_format(text, format) != Some(true) {
                        violations.push(format!("{path}: string is not a valid '{format}'"));
                    }
                }
            }
            Value::Number(num) => {
                let num = num.as_f64().unwrap_or(f64::NAN);
                for (keyword, is_within) in [
                    ("minimum", (|n, limit| n >= limit) as fn(f64, f64) -> bool),
                    ("maximum", |n, limit| n <= limit),
                    ("exclusiveMinimum", |n, limit| n > limit),
                    ("exclusiveMaximum", |n, limit| n < limit),
                ] {
                    if let Some(limit) = number(keyword).filter(|limit| !is_within(num, *limit)) {
                        violations.push(format!("{path}: number {num} breaks {keyword} {limit}"));
                    }
                }
            }
            Value::Object(map) => {
                let count = map.len() as u64;
                if whole("minProperties").is_some_and(|min| count < min)
                    || whole("maxProperties").is_some_and(|max| count > max)
                {
                    violations.push(format!("{path}: {count} properties are not allowed"));
                }
                for name in schemas("required").into_iter().flatten() {
                    if let Some(name) = name.as_str().filter(|name| !map.contains_key(*name)) {
                        violations.push(format!("{path}: missing required property '{name}'"));
                    }
                }
                let properties = schema.get("properties").and_then(Value::as_object);
                for (name, value) in map {
                    let path = format!("{path}.{name}");
                    if let Some(schema) = properties.and_then(|p| p.get(name)) {
                        self.check(value, schema, &path, violations);
                    } else if let Some(schema) = schema.get("additionalProperties") {
                        if schema == &Value::Bool(false) {
                            violations.push(format!(
                                "{path}: unexpected additional property prohibited by schema"
                            ));
                        } else {
                            self.check(value, schema, &path, violations);
                        }
                    }
                }
            }
            Value::Array(items) => {
                let count = items.len() as u64;
                if whole("minItems").is_some_and(|min| count < min) {
                    violations.push(format!("{path}: array length {count} is below minItems"));
                }
                if let Some(max) = whole("maxItems").filter(|max| count > *max) {
                    violations.push(format!(
                        "{path}: array length {count} exceeds maxItems {max}"
                    ));
                }
                if schema.get("uniqueItems") == Some(&Value::Bool(true)) {
                    let mut seen = HashSet::new();
                    if !items.iter().all(|item| seen.insert(item.to_string())) {
                        violations.push(format!("{path}: array items are not unique"));
                    }
                }
                if let Some(schema) = schema.get("items") {
                    for (idx, item) in items.iter().enumerate() {
                        self.check(item, schema, &format!("{path}[{idx}]"), violations);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Split a row into its cells, refusing what programs split differently.
fn parse_csv_line(line: &str) -> Result<Vec<String>, String> {
    // A lone carriage return, among others, starts a new row in some programs.
    let is_line_break = |c: char| matches!(c, '\u{2028}' | '\u{2029}');
    if line
        .chars()
        .any(|c| (c.is_control() && c != '\t') || is_line_break(c))
    {
        return Err("Control character in a CSV row".to_string());
    }
    let mut cells = Vec::new();
    let mut rest = line;
    loop {
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut cell = String::new();
            let mut tail = quoted;
            loop {
                let (text, after) = tail.split_once('"').ok_or("Unclosed quoted CSV cell")?;
                cell.push_str(text);
                match after.strip_prefix('"') {
                    Some(more) => {
                        cell.push('"');
                        tail = more;
                    }
                    None => {
                        tail = after;
                        break;
                    }
                }
            }
            cells.push(cell);
            match tail.strip_prefix(',') {
                Some(more) => rest = more,
                None if tail.is_empty() => return Ok(cells),
                None => return Err("Text after a quoted CSV cell".to_string()),
            }
        } else {
            let (cell, more) = match rest.split_once(',') {
                Some((cell, more)) => (cell, Some(more)),
                None => (rest, None),
            };
            if cell.contains('"') {
                return Err("Quotation mark inside an unquoted CSV cell".to_string());
            }
            cells.push(cell.to_string());
            match more {
                Some(more) => rest = more,
                None => return Ok(cells),
            }
        }
    }
}

/// Whether a spreadsheet might run `cell` as a formula.
fn is_formula(cell: &str) -> bool {
    let cell = cell.trim_start_matches(' ');
    match cell.chars().next() {
        // The wide forms are taken as the plain ones in some languages.
        Some('=' | '+' | '@' | '\t' | '＝' | '＋' | '＠' | '－') => true,
        Some('-') => cell.trim_end().parse::<f64>().is_err(),
        _ => false,
    }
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

    for (col_idx, header) in headers.iter().enumerate() {
        if rule.csv_forbid_formula_prefixes && is_formula(header) {
            violations.push(format!(
                "Header col {}: prohibited spreadsheet formula prefix",
                col_idx + 1
            ));
        }
        if header.len() > rule.csv_max_cell_bytes {
            violations.push(format!(
                "Header col {}: exceeds csv_max_cell_bytes ({})",
                col_idx + 1,
                rule.csv_max_cell_bytes
            ));
        }
    }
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
            if rule.csv_forbid_formula_prefixes && is_formula(cell) {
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

    // The parser splits text at references and CDATA. It is put together before deciding whether
    // it is blank, or `&amp; &lt;` would lose its space.
    let mut text = String::new();
    loop {
        let event = reader
            .read_event()
            .map_err(|err| format!("Malformed XML during canonicalization: {err}"))?;
        match event {
            // Replaced with the canonical declaration above.
            Event::Decl(_) => continue,
            Event::Comment(_) => {
                push_unique_tag(&mut stripped, "xml_comments_stripped");
                continue;
            }
            Event::CData(ref cd) => {
                push_unique_tag(&mut stripped, "xml_cdata_flattened");
                text.push_str(cd.as_ref());
                continue;
            }
            Event::Text(ref t) => {
                let content = t.xml_content(quick_xml::XmlVersion::default());
                let unescaped = quick_xml::escape::unescape(&content)
                    .map_err(|e| format!("XML entity unescape failed: {e}"))?;
                text.push_str(&unescaped);
                continue;
            }
            Event::GeneralRef(ref r) => {
                text.push(resolve_xml_reference(r)?);
                continue;
            }
            _ => {}
        }

        let whole_text = std::mem::take(&mut text);
        if whole_text.trim().is_empty() {
            if !whole_text.is_empty() {
                push_unique_tag(&mut stripped, "xml_whitespace_normalized");
            }
        } else {
            let normalized = whole_text.replace("\r\n", "\n").replace('\r', "\n");
            if normalized != whole_text {
                push_unique_tag(&mut stripped, "xml_line_endings_normalized");
            }
            writer
                .write_event(Event::Text(BytesText::new(&normalized)))
                .map_err(|e| e.to_string())?;
        }

        let rebuilt = match event {
            Event::Start(ref e) => Event::Start(rebuild_xml_tag(e, &mut stripped)?),
            Event::Empty(ref e) => Event::Empty(rebuild_xml_tag(e, &mut stripped)?),
            Event::End(ref e) => {
                let qname = e.name();
                let name: &str = qname.as_ref();
                Event::End(BytesEnd::new(name.to_string()))
            }
            Event::PI(_) => return Err("XML processing instructions prohibited".to_string()),
            Event::DocType(_) => return Err("XML DOCTYPE prohibited".to_string()),
            _ => break,
        };
        writer.write_event(rebuilt).map_err(|e| e.to_string())?;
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
        let row = formatted.join(",");
        if row.trim().is_empty() {
            // The only cell is blank. Without quotation marks this would be read as no row at all.
            out.push_str(&format!("\"{row}\""));
        } else {
            out.push_str(&row);
        }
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

    fn rule(kind: &str, extra: Value) -> StructuredSchemaRule {
        let mut rule = json!({ "name": "r", "kind": kind });
        let extra = extra.as_object().unwrap().clone();
        rule.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(rule).unwrap()
    }

    /// What is wrong with `text`, or `None` if it is valid. What is valid must also rebuild, and
    /// come out the same the second time.
    fn problem(text: &str, rule: &StructuredSchemaRule) -> Option<String> {
        let result = sanitize_structured_data(text.as_bytes(), rule);
        if let Some(rebuilt) = result.canonical_bytes {
            let again = sanitize_structured_data(&rebuilt, rule);
            assert_eq!(again.canonical_bytes, Some(rebuilt), "{text}");
        } else {
            assert!(!result.validation.valid);
        }
        let checked = validate_structured_data(text.as_bytes(), rule);
        assert_eq!(checked.valid, result.validation.valid, "{text}");
        result.validation.violations.into_iter().next()
    }

    #[track_caller]
    fn assert_problem(text: &str, rule: &StructuredSchemaRule, expected: &str) {
        let found = problem(text, rule).unwrap_or_else(|| panic!("{text} was accepted"));
        assert!(found.contains(expected), "{text}: {found}");
    }

    #[test]
    fn json_that_programs_read_differently_is_refused() {
        let any = rule("json", json!({}));
        for text in [
            r#"{"a":1,"b":{"a":1}}"#,
            r#"[{"a":1},{"a":1}]"#,
            r#""1234567890123456789012""#,
            r#"{"\"12345678901234567890":0.1}"#,
            "[0.000000000000000000012345, 12345678901234567, 1e10]",
            "2.1999999999999997e+24",
            "[true, null, -1, \"a\\\\\"]",
        ] {
            assert_eq!(problem(text, &any), None, "{text}");
        }
        assert_problem(r#"{"a":"evil","a":1}"#, &any, "given twice");
        assert_problem(r#"[{"x":{"a":1,"\u0061":2}}]"#, &any, "given twice");
        assert_problem("[123456789012345678901]", &any, "digits");
        assert_problem("[0.10000000000000000555]", &any, "digits");
    }

    #[test]
    fn a_schema_is_checked_in_full_or_not_used() {
        let schema = |schema: Value| rule("json", json!({ "json_schema": schema }));
        for (keywords, good, bad) in [
            (json!({ "type": ["string", "null"] }), "null", "1"),
            (json!({ "const": 5 }), "5", "6"),
            (json!({ "exclusiveMinimum": 5 }), "5.1", "5"),
            (json!({ "exclusiveMaximum": 5 }), "4", "5"),
            (json!({ "minItems": 1 }), "[1]", "[]"),
            (json!({ "uniqueItems": true }), "[1,2]", "[1,1]"),
            (
                json!({ "maxProperties": 1 }),
                r#"{"a":1}"#,
                r#"{"a":1,"b":1}"#,
            ),
            (
                json!({ "additionalProperties": { "type": "integer" } }),
                r#"{"a":1}"#,
                r#"{"a":"b"}"#,
            ),
            (
                json!({ "anyOf": [{ "type": "null" }, { "minimum": 5 }] }),
                "null",
                "4",
            ),
            (
                json!({ "oneOf": [{ "minimum": 5 }, { "maximum": 5 }] }),
                "4",
                "5",
            ),
            (
                json!({ "allOf": [{ "minimum": 1 }, { "maximum": 5 }] }),
                "4",
                "6",
            ),
            (json!({ "not": { "type": "string" } }), "1", r#""a""#),
            (
                json!({ "format": "date" }),
                r#""2026-12-25""#,
                r#""2026-13-25""#,
            ),
            (json!({ "format": "ipv4" }), r#""10.0.0.1""#, r#""10.0.0""#),
            (
                json!({ "format": "uuid" }),
                r#""67e55044-10b1-426f-9247-bb680e5fe0c8""#,
                r#""{67e55044-10b1-426f-9247-bb680e5fe0c8}""#,
            ),
            (
                json!({ "properties": { "a": false } }),
                r#"{"b":1}"#,
                r#"{"a":1}"#,
            ),
            (json!({ "title": "Notes are fine", "maximum": 1 }), "1", "2"),
        ] {
            let rule = schema(keywords.clone());
            assert_eq!(problem(good, &rule), None, "{keywords}");
            assert!(problem(bad, &rule).is_some(), "{keywords} accepted {bad}");
        }
        // Even where the data does not get as far as the part that cannot be checked.
        for unsupported in [
            json!({ "$ref": "#/$defs/x" }),
            json!({ "properties": { "never": { "patternProperties": {} } } }),
            json!({ "items": { "format": "email" } }),
            json!({ "items": [{ "type": "string" }] }),
            json!({ "pattern": "(" }),
            json!({ "maxLength": "5" }),
            json!({ "type": "text" }),
            json!("string"),
        ] {
            assert_problem("1", &schema(unsupported), "Schema at $");
        }
    }

    #[test]
    fn xml_must_be_whole_and_its_limits_cannot_be_split_around() {
        let xml = rule("xml", json!({ "max_text_node_bytes": 8 }));
        for text in [
            "<a>12345678<b/>12345678</a>",
            "<?xml version=\"1.0\"?>\n<a>1 &lt; 2</a>\n",
            "<a b=\"12345678\">&#65;&#x42;</a>",
        ] {
            assert_eq!(problem(text, &xml), None, "{text}");
        }
        let spaced = sanitize_structured_data(b"<a>1&amp; &lt;<![CDATA[ ]]>2</a>", &xml);
        let rebuilt = String::from_utf8(spaced.canonical_bytes.unwrap()).unwrap();
        assert!(rebuilt.ends_with("<a>1&amp; &lt; 2</a>"), "{rebuilt}");
        assert_problem("<a>1234<!-- x -->56789</a>", &xml, "max_text_node_bytes");
        assert_problem("<a>1234&amp;56789</a>", &xml, "max_text_node_bytes");
        assert_problem("<a><![CDATA[123456789]]></a>", &xml, "max_text_node_bytes");
        assert_problem("<a b=\"123456789\"/>", &xml, "max_text_node_bytes");
        assert_problem("<a>&other;</a>", &xml, "entity reference");
        assert_problem("<a>&#1;</a>", &xml, "entity reference");
        assert_problem("<a>\u{1}</a>", &xml, "does not allow");
        assert_problem("<a><b></b>", &xml, "not closed");
        assert_problem("<a/><b/>", &xml, "one root");
        assert_problem("<a/>text", &xml, "outside the root");
        assert_problem("<!-- nothing -->", &xml, "one root");
    }

    #[test]
    fn csv_rows_cannot_hide_cells_or_formulas() {
        let csv = rule("csv", json!({}));
        for text in [
            "a,b\n-5.2,\"x, \"\"y\"\"\"\n",
            "a\n- 5 apples\n".replace("- 5", "5 -").as_str(),
            "a,b\r\n,\r\n",
            "a\n\"\"\n\" \"\n1\n",
        ] {
            assert_eq!(problem(text, &csv), None, "{text}");
        }
        let blank = sanitize_structured_data(b"a\n\"\"\n1\n", &csv).canonical_bytes;
        assert_eq!(blank.unwrap(), b"a\n\"\"\n1\n");
        assert_problem("a\n1\r=cmd\n", &csv, "Control character");
        assert_problem("a\n1\u{2028}2\n", &csv, "Control character");
        assert_problem("a\n\"1\"2\n", &csv, "after a quoted");
        assert_problem("a\n1\"2\n", &csv, "Quotation mark");
        for formula in ["=1", " =1", "-1+cmd", "＝1", "@a", "+1"] {
            assert_problem(&format!("a\n{formula}\n"), &csv, "formula");
        }
        assert_problem("=1\n2\n", &csv, "formula");
    }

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
