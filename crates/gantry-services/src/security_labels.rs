//! Security labels that other systems put into files: those of STANAG 4774, which NATO and its partners
//! use, and those of Microsoft Purview. They say how a file has to be handled, so they are read, and
//! stay in files that are rebuilt.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const LABEL: &str = "urn:nato:stanag:4774:confidentialitymetadatalabel:1:0";
const BINDING: &str = "urn:nato:stanag:4778:bindinginformation:1:0";
const PURVIEW: &str = "http://schemas.microsoft.com/office/2020/mipLabelMetadata";
const PROPERTIES: &str = "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties";
const PROPERTY_TYPES: &str = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes";
/// The set of properties that Office shows as custom ones.
const CUSTOM: &str = "{D5CDD505-2E9C-101B-9397-08002B2CF9AE}";

/// A file has one, or one for each paragraph. The file decides how many there are.
const MAX_LABELS: usize = 100;
const MAX_CATEGORIES: usize = 50;
const MAX_WORDS: usize = 200;
/// The most of a file that one label can take.
const MAX_LABEL: usize = 64 * 1024;

/// A label of STANAG 4774: a policy, one of its levels, and what narrows who may have the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecurityLabel {
    /// Whose rules the level belongs to, such as `NATO`.
    pub policy: String,
    pub classification: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privacy_marks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<Category>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// What the label is about: the data, the description of the data, or the data under other rules.
    pub scope: Scope,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Category {
    /// Such as `Releasable to`.
    pub name: String,
    /// `PERMISSIVE` if one of the values is enough to get the file, `RESTRICTIVE` if all are needed.
    pub kind: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Originator,
    Alternative,
    Metadata,
}

impl Scope {
    fn element(self) -> &'static str {
        match self {
            Self::Originator => "originatorConfidentialityLabel",
            Self::Alternative => "alternativeConfidentialityLabel",
            Self::Metadata => "metadataConfidentialityLabel",
        }
    }
}

impl Category {
    /// Whether it says who may have the file.
    pub fn is_releasability(&self) -> bool {
        let name = self.name.to_ascii_lowercase();
        name.contains("releas") || name == "rel to"
    }

    fn is_note(&self) -> bool {
        self.kind.eq_ignore_ascii_case("INFORMATIVE")
    }

    pub fn title(&self) -> String {
        format!("{}: {}", self.name, self.values.join(", "))
    }
}

impl SecurityLabel {
    /// The policy and the level, such as `NATO SECRET`.
    pub fn level(&self) -> String {
        // Some systems write the policy into the level.
        let has_policy = self
            .classification
            .to_ascii_uppercase()
            .starts_with(&self.policy.to_ascii_uppercase());
        if has_policy {
            self.classification.clone()
        } else {
            format!("{} {}", self.policy, self.classification)
        }
    }

    /// What limits who may have the file, beyond the level.
    pub fn limits(&self) -> impl Iterator<Item = &Category> {
        self.categories.iter().filter(|c| !c.is_note())
    }

    pub fn title(&self) -> String {
        let limits: Vec<String> = self.limits().map(Category::title).collect();
        if limits.is_empty() {
            self.level()
        } else {
            format!("{} ({})", self.level(), limits.join("; "))
        }
    }

    fn is_whole(&self) -> bool {
        !self.policy.is_empty() && !self.classification.is_empty()
    }
}

/// Words without line breaks and characters that nobody sees, and not too many.
fn words(text: &str) -> String {
    let plain = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown = plain.chars().filter(|c| !c.is_control());
    shown.take(MAX_WORDS).collect()
}

/// Every label in `text`, which can be a document, a picture's properties, or a part of either.
pub fn find(text: &str) -> Vec<SecurityLabel> {
    static START: OnceLock<Regex> = OnceLock::new();
    let start = START.get_or_init(|| {
        Regex::new(
            r"<((?:[\w.-]+:)?(originator|alternative|metadata)ConfidentialityLabel)(?:\s[^<>]*)?>",
        )
        .expect("the start of a label")
    });
    fn add(out: &mut Vec<SecurityLabel>, label: SecurityLabel) {
        if label.is_whole() && out.len() < MAX_LABELS && !out.contains(&label) {
            out.push(label);
        }
    }
    let mut out: Vec<SecurityLabel> = Vec::new();
    for found in start.captures_iter(text).take(MAX_LABELS) {
        let from = found.get(0).expect("the whole");
        let end = format!("</{}", &found[1]);
        let rest = &text[from.start()..];
        // One that is cut off is read as far as it goes.
        let cut = rest.floor_char_boundary(MAX_LABEL);
        let to = rest[..cut].find(&end).unwrap_or(cut);
        let scope = match &found[2] {
            "originator" => Scope::Originator,
            "alternative" => Scope::Alternative,
            _ => Scope::Metadata,
        };
        add(&mut out, read_xml(&rest[..to], scope));
    }
    // The properties of pictures and PDFs have it as text in XML.
    if out.is_empty() && text.contains("ConfidentialityLabel") && text.contains("&lt;") {
        let mut plain = text.to_string();
        for (from, to) in [
            ("&lt;", "<"),
            ("&gt;", ">"),
            ("&quot;", "\""),
            ("&apos;", "'"),
            ("&amp;", "&"),
        ] {
            plain = plain.replace(from, to);
        }
        return find(&plain);
    }
    if text.contains("PolicyIdentifier") && text.trim_start().starts_with(['{', '[']) {
        let mut read = serde_json::Deserializer::from_str(text).into_iter::<Value>();
        if let Some(Ok(value)) = read.next() {
            let mut labels = Vec::new();
            read_json(&value, 0, &mut labels);
            labels.into_iter().for_each(|label| add(&mut out, label));
        }
    }
    out
}

/// Read one label. Namespaces do not matter here, because their short names are up to the writer.
fn read_xml(xml: &str, scope: Scope) -> SecurityLabel {
    let mut label = SecurityLabel {
        scope,
        ..SecurityLabel::default()
    };
    let mut reader = Reader::from_str(xml);
    let mut open: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut category: Option<Category> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Category" {
                    let mut new = Category::default();
                    for attr in e.attributes().flatten() {
                        let value = attr.normalized_value(XmlVersion::default());
                        let value = words(&value.unwrap_or_default());
                        match attr.key.local_name().as_ref().to_ascii_lowercase().as_str() {
                            "tagname" => new.name = value,
                            "type" => new.kind = value,
                            _ => {}
                        }
                    }
                    category = Some(new);
                }
                open.push(name);
                text.clear();
            }
            Ok(Event::Text(e)) => text.push_str(&e.xml_content(XmlVersion::default())),
            Ok(Event::CData(e)) => text.push_str(e.as_ref()),
            Ok(Event::GeneralRef(e)) => {
                let named = match e.as_ref() {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => None,
                };
                text.extend(named.or_else(|| e.resolve_char_ref().ok().flatten()));
            }
            Ok(Event::End(_)) => {
                let value = words(&std::mem::take(&mut text));
                match open.pop().as_deref() {
                    Some("PolicyIdentifier") if label.policy.is_empty() => label.policy = value,
                    Some("Classification") if label.classification.is_empty() => {
                        label.classification = value;
                    }
                    Some("PrivacyMark") if label.privacy_marks.len() < MAX_CATEGORIES => {
                        label.privacy_marks.push(value);
                    }
                    Some("CreationDateTime") => label.created = Some(value),
                    Some("Category") => {
                        let done = category
                            .take()
                            .filter(|_| label.categories.len() < MAX_CATEGORIES);
                        label.categories.extend(done);
                    }
                    // The standard has several kinds of values.
                    Some(_) if !value.is_empty() => {
                        if let Some(category) = &mut category {
                            if category.values.len() < MAX_CATEGORIES {
                                category.values.push(value);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) | Err(_) => return label,
            _ => {}
        }
    }
}

/// Labels as they are written in JSON, for example next to data in the Trusted Data Format.
fn read_json(value: &Value, depth: usize, out: &mut Vec<SecurityLabel>) {
    if depth > 16 || out.len() >= MAX_LABELS {
        return;
    }
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(words);
    match value {
        Value::Object(entries) => {
            let get = |name: &str| {
                let mut all = entries.iter();
                all.find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value)
            };
            if let (Some(policy), Some(classification)) =
                (text(get("PolicyIdentifier")), text(get("Classification")))
            {
                let list = |value: Option<&Value>| -> Vec<String> {
                    match value {
                        Some(Value::Array(items)) => {
                            let items = items.iter().take(MAX_CATEGORIES);
                            items.filter_map(|item| text(Some(item))).collect()
                        }
                        one => text(one).into_iter().collect(),
                    }
                };
                let categories = match get("Categories").or(get("Category")) {
                    Some(Value::Array(all)) => all.iter().take(MAX_CATEGORIES).collect(),
                    Some(one) => vec![one],
                    None => Vec::new(),
                };
                let categories = categories.into_iter().map(|category| Category {
                    name: text(category.get("TagName")).unwrap_or_default(),
                    kind: text(category.get("Type")).unwrap_or_default(),
                    values: ["Values", "GenericValues", "GenericValue"]
                        .iter()
                        .flat_map(|key| list(category.get(key)))
                        .collect(),
                });
                out.push(SecurityLabel {
                    policy,
                    classification,
                    privacy_marks: list(get("PrivacyMark").or(get("PrivacyMarks"))),
                    categories: categories.collect(),
                    created: text(get("CreationDateTime").or(get("CreationTime"))),
                    scope: Scope::Originator,
                });
                return;
            }
            for value in entries.values() {
                read_json(value, depth + 1, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                read_json(item, depth + 1, out);
            }
        }
        // A label can be written into a text, as JSON or XML.
        Value::String(text) if text.contains("PolicyIdentifier") => {
            if let Ok(inner) = serde_json::from_str(text) {
                read_json(&inner, depth + 1, out);
            } else if text.contains('<') {
                out.extend(find(text));
            }
        }
        _ => {}
    }
}

/// The label in the `Binding-Data` header of an email, as text that [`find`] reads.
pub fn in_mail_header(value: &str) -> Option<String> {
    static PART: OnceLock<Regex> = OnceLock::new();
    let part = PART.get_or_init(|| {
        Regex::new(r#"(?i)binding-data-object(?:\*(\d{1,4})\*?)?\s*=\s*(?:"([^"]*)"|([^;"]*))"#)
            .expect("a part of the header")
    });
    // The parts can come in any order.
    let mut parts: BTreeMap<u32, &str> = BTreeMap::new();
    for found in part.captures_iter(value) {
        let at = found
            .get(1)
            .map_or(0, |at| at.as_str().parse().unwrap_or(0));
        let text = found.get(2).or(found.get(3)).map_or("", |m| m.as_str());
        parts.entry(at).or_insert(text);
    }
    let encoded: String = parts.into_values().collect();
    let encoded: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    if encoded.is_empty() || encoded.len() > 4 * MAX_LABEL {
        return None;
    }
    let bytes = STANDARD.decode(encoded).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn escaped(text: &str) -> String {
    quick_xml::escape::escape(text).into_owned()
}

/// `labels` for the files `parts`, as STANAG 4778 describes it, with nothing else in it.
fn binding(labels: &[SecurityLabel], parts: &[String]) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<mb:BindingInformation xmlns:mb=\"{BINDING}\"><mb:MetadataBindingContainer>"
    );
    for label in labels {
        let element = label.scope.element();
        out.push_str(&format!(
            "<mb:MetadataBinding><mb:Metadata><slab:{element} xmlns:slab=\"{LABEL}\"><slab:ConfidentialityInformation><slab:PolicyIdentifier>{}</slab:PolicyIdentifier><slab:Classification>{}</slab:Classification>",
            escaped(&label.policy),
            escaped(&label.classification)
        ));
        for mark in &label.privacy_marks {
            let mark = escaped(mark);
            out.push_str(&format!("<slab:PrivacyMark>{mark}</slab:PrivacyMark>"));
        }
        for category in &label.categories {
            let (name, kind) = (escaped(&category.name), escaped(&category.kind));
            out.push_str(&format!(
                "<slab:Category TagName=\"{name}\" Type=\"{kind}\">"
            ));
            for value in &category.values {
                let value = escaped(value);
                out.push_str(&format!("<slab:GenericValue>{value}</slab:GenericValue>"));
            }
            out.push_str("</slab:Category>");
        }
        out.push_str("</slab:ConfidentialityInformation>");
        if let Some(created) = &label.created {
            let created = escaped(created);
            out.push_str(&format!(
                "<slab:CreationDateTime>{created}</slab:CreationDateTime>"
            ));
        }
        out.push_str(&format!("</slab:{element}></mb:Metadata>"));
        for part in parts {
            let part = escaped(part);
            out.push_str(&format!("<mb:DataReference URI=\"{part}\"/>"));
        }
        out.push_str("</mb:MetadataBinding>");
    }
    out.push_str("</mb:MetadataBindingContainer></mb:BindingInformation>");
    out
}

/// The files of the package that a label is for.
fn references(xml: &str) -> Vec<String> {
    static REFERENCE: OnceLock<Regex> = OnceLock::new();
    let reference = REFERENCE.get_or_init(|| {
        Regex::new(
            r#"<(?:[\w.-]+:)?DataReference\s[^<>]*?URI\s*=\s*["'](pack:///[\w./-]{1,200})["']"#,
        )
        .expect("a reference")
    });
    let mut out: Vec<String> = Vec::new();
    for found in reference.captures_iter(xml).take(1_000) {
        let part = found[1].to_string();
        if !out.contains(&part) {
            out.push(part);
        }
    }
    out
}

/// What the part of an Office file called `path` says about labels, written again with nothing else in
/// it. `None` if the part is not one for labels, or has none.
pub(crate) fn only_labels(path: &str, xml: &str) -> Option<String> {
    let path = path.to_ascii_lowercase();
    if path == LABEL_INFO {
        return label_info(xml);
    }
    if path == "docprops/custom.xml" {
        return label_properties(xml);
    }
    if path.starts_with("customxml/") && !path.contains("/_rels/") {
        let labels = find(xml);
        return (!labels.is_empty()).then(|| binding(&labels, &references(xml)));
    }
    None
}

/// `labels` as the properties of a picture or PDF.
pub(crate) fn as_properties(labels: &[SecurityLabel]) -> String {
    // It is bound to the file that it is in, which has no name there.
    let binding = binding(labels, &[String::new()]);
    let binding = escaped(
        binding
            .split_once("?>")
            .map_or(&*binding, |(_, rest)| rest.trim()),
    );
    format!(
        "<?xpacket begin=\"\u{FEFF}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description rdf:about=\"\" xmlns:mbxmp=\"{BINDING}:xmp#\"><mbxmp:bindingInformation>{binding}</mbxmp:bindingInformation></rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>"
    )
}

/// Where newer versions of Office keep Purview labels.
pub(crate) const LABEL_INFO: &str = "docmetadata/labelinfo.xml";

fn is_guid(text: &str) -> bool {
    let text = text
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .unwrap_or(text);
    let mut parts = text.split('-');
    [8, 4, 4, 4, 12].iter().all(|length| {
        let part = parts.next().unwrap_or_default();
        part.len() == *length && part.bytes().all(|b| b.is_ascii_hexdigit())
    }) && parts.next().is_none()
}

fn label_info(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut labels = String::new();
    let mut count = 0;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) if e.local_name().as_ref() == "label" => {
                let mut kept = String::new();
                let mut has_id = false;
                for attr in e.attributes().flatten() {
                    let value = attr.normalized_value(XmlVersion::default());
                    let (key, value) = (attr.key.as_ref(), value.unwrap_or_default());
                    let is_plain = match key {
                        "id" | "siteId" => is_guid(&value),
                        "enabled" | "removed" => ["0", "1", "true", "false"].contains(&&*value),
                        "method" => ["Standard", "Privileged", "Auto"].contains(&&*value),
                        "contentBits" => value.parse::<u32>().is_ok(),
                        _ => false,
                    };
                    has_id |= key == "id" && is_plain;
                    if is_plain {
                        kept.push_str(&format!(" {key}=\"{value}\""));
                    }
                }
                if has_id && count < MAX_LABELS {
                    count += 1;
                    labels.push_str(&format!("<clbl:label{kept}/>"));
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    (count > 0).then(|| {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><clbl:labelList xmlns:clbl=\"{PURVIEW}\">{labels}</clbl:labelList>"
        )
    })
}

/// Whether a property of a document is one of a Purview label, such as `MSIP_Label_<id>_Name`.
pub(crate) fn is_label_property(name: &str) -> bool {
    const FIELDS: [&str; 10] = [
        "Enabled",
        "SetDate",
        "Method",
        "Name",
        "SiteId",
        "ActionId",
        "ContentBits",
        "Tag",
        "Extended_MSFT_Method",
        "Removed",
    ];
    let rest = name
        .strip_prefix("MSIP_Label_")
        .and_then(|rest| rest.split_once('_'));
    rest.is_some_and(|(id, field)| is_guid(id) && FIELDS.contains(&field))
}

/// The value of such a property, if there is nothing unusual about it.
pub(crate) fn label_value(value: &str) -> Option<String> {
    let value = words(value);
    (!value.is_empty() && !value.contains(['<', '>'])).then_some(value)
}

fn label_properties(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut name: Option<String> = None;
    let mut value = String::new();
    let mut kept: BTreeMap<String, String> = BTreeMap::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) if e.local_name().as_ref() == "property" => {
                let mut attrs = e.attributes().flatten();
                let found = attrs.find(|attr| attr.key.as_ref() == "name");
                let found = found.and_then(|a| a.normalized_value(XmlVersion::default()).ok());
                name = found
                    .map(|n| n.into_owned())
                    .filter(|n| is_label_property(n));
                value.clear();
            }
            Ok(Event::Text(e)) => value.push_str(&e.xml_content(XmlVersion::default())),
            Ok(Event::GeneralRef(e)) if e.as_ref() == "amp" => value.push('&'),
            Ok(Event::End(e)) if e.local_name().as_ref() == "property" => {
                let value = label_value(&std::mem::take(&mut value));
                if let Some((name, value)) = name.take().zip(value) {
                    if kept.len() < MAX_LABELS * 10 {
                        kept.insert(name, value);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    if kept.is_empty() {
        return None;
    }
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Properties xmlns=\"{PROPERTIES}\" xmlns:vt=\"{PROPERTY_TYPES}\">"
    );
    // Office numbers them from two on.
    for (at, (name, value)) in kept.iter().enumerate() {
        let (at, value) = (at + 2, escaped(value));
        out.push_str(&format!(
            "<property fmtid=\"{CUSTOM}\" pid=\"{at}\" name=\"{name}\"><vt:lpwstr>{value}</vt:lpwstr></property>"
        ));
    }
    out.push_str("</Properties>");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<mb:BindingInformation xmlns:mb="urn:nato:stanag:4778:bindinginformation:1:0" xmlns:xmime="http://www.w3.org/2005/05/xmlmime"><mb:MetadataBindingContainer><mb:MetadataBinding><mb:Metadata><slab:originatorConfidentialityLabel xmlns:slab="urn:nato:stanag:4774:confidentialitymetadatalabel:1:0"><slab:ConfidentialityInformation><slab:PolicyIdentifier>NATO</slab:PolicyIdentifier><slab:Classification>RESTRICTED</slab:Classification><slab:Category TagName="Releasable to" Type="PERMISSIVE"><slab:GenericValue>AUS</slab:GenericValue><slab:GenericValue>GBR &amp; IRL</slab:GenericValue></slab:Category><slab:Category TagName="Context" Type="INFORMATIVE"><slab:GenericValue>Exercise</slab:GenericValue></slab:Category></slab:ConfidentialityInformation><slab:CreationDateTime>2026-11-10T12:30:00Z</slab:CreationDateTime></slab:originatorConfidentialityLabel></mb:Metadata><mb:DataReference URI="pack:///word/document.xml"/><mb:DataReference URI="https://evil.example/x"/></mb:MetadataBinding></mb:MetadataBindingContainer></mb:BindingInformation>"#;

    #[test]
    fn a_label_is_read_wherever_it_is() {
        let labels = find(XML);
        assert_eq!(labels.len(), 1);
        let label = &labels[0];
        assert_eq!(label.level(), "NATO RESTRICTED");
        assert_eq!(
            label.title(),
            "NATO RESTRICTED (Releasable to: AUS, GBR & IRL)"
        );
        assert_eq!(label.created.as_deref(), Some("2026-11-10T12:30:00Z"));
        // Other short names for the namespaces, and something around it that is no XML.
        let other = XML.replace("slab:", "").replace("mb:", "");
        assert_eq!(find(&format!("\u{FFFD}<x>{other}")), labels);
        // One that is cut off counts as far as it goes.
        let cut = &XML[..XML.find("<slab:Category").unwrap()];
        assert_eq!(find(cut)[0].level(), "NATO RESTRICTED");
        assert!(find("<originatorConfidentialityLabel>").is_empty());
    }

    #[test]
    fn labels_in_json_are_read_too() {
        let label = r#"{"ConfidentialityLabel":{"PolicyIdentifier":"NATO","Classification":"SECRET","Categories":[{"Type":"PERMISSIVE","TagName":"Releasable to","Values":["USA"]}]}}"#;
        let as_text = serde_json::to_string(label).unwrap();
        for value in [label, &as_text] {
            let manifest =
                format!(r#"{{"payload":{{}},"assertions":[{{"statement":{{"value":{value}}}}}]}}"#);
            let labels = find(&manifest);
            assert_eq!(labels.len(), 1, "{manifest}");
            assert_eq!(labels[0].title(), "NATO SECRET (Releasable to: USA)");
        }
    }

    #[test]
    fn the_header_of_a_mail_can_be_folded_and_out_of_order() {
        let encoded = STANDARD.encode(XML);
        let (first, rest) = encoded.split_at(70);
        let (second, third) = rest.split_at(60);
        let header = format!(
            "binding-type=\"{BINDING}\"; binding-data-object*1=\"{second}\";\r\n binding-data-object*0=\"{first}\";\r\n\tbinding-data-object*2=\"{}\r\n  {}\"; marking=\"NATO RESTRICTED\"",
            &third[..40],
            &third[40..]
        );
        let text = in_mail_header(&header).unwrap();
        assert_eq!(find(&text), find(XML));
    }

    #[test]
    fn nothing_but_the_label_stays() {
        let part = only_labels("customXml/item1.xml", XML).unwrap();
        assert_eq!(find(&part), find(XML));
        assert!(part.contains("pack:///word/document.xml"));
        assert!(!part.contains("evil.example") && !part.contains("xmlmime"));
        assert_eq!(only_labels("customXml/item1.xml", &part), Some(part));
        assert_eq!(only_labels("customXml/item1.xml", "<a>text</a>"), None);

        let properties = as_properties(&find(XML));
        assert_eq!(find(&properties), find(XML));
        assert_eq!(as_properties(&find(&properties)), properties);

        const ID: &str = "2096f6a2-d2f7-48be-b329-b73aaa526e5d";
        let info = format!("<clbl:labelList xmlns:clbl=\"{PURVIEW}\"><clbl:label id=\"{{{ID}}}\" enabled=\"1\" method=\"Privileged\" siteId=\"{{{ID}}}\" contentBits=\"3\" removed=\"0\" note=\"x\"/><clbl:label id=\"x\"/></clbl:labelList>");
        let kept = only_labels("docMetadata/LabelInfo.xml", &info).unwrap();
        assert!(kept.contains(ID) && kept.contains("contentBits=\"3\""));
        assert!(!kept.contains("note"), "{kept}");
        assert_eq!(only_labels("docMetadata/LabelInfo.xml", &kept), Some(kept));

        let property = |name: &str, value: &str| {
            format!("<property fmtid=\"{CUSTOM}\" pid=\"2\" name=\"{name}\"><vt:lpwstr>{value}</vt:lpwstr></property>")
        };
        let custom = format!(
            "<Properties xmlns:vt=\"v\">{}{}{}</Properties>",
            property("Client", "Jo Citizen"),
            property(&format!("MSIP_Label_{ID}_Name"), "OFFICIAL: Sensitive"),
            property(&format!("MSIP_Label_{ID}_Enabled"), "true"),
        );
        let kept = only_labels("docProps/custom.xml", &custom).unwrap();
        assert!(kept.contains("OFFICIAL: Sensitive") && !kept.contains("Citizen"));
        assert_eq!(only_labels("docProps/custom.xml", &kept), Some(kept));
        let without = format!("<Properties>{}</Properties>", property("Client", "Jo"));
        assert_eq!(only_labels("docProps/custom.xml", &without), None);
    }
}
