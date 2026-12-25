//! Labels of STANAG 4774 are found wherever a file can carry them, and count as what the policy says they
//! stand for. One that nobody mapped is held.

use std::io::{Cursor, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_core::marking_detector::{inspect_file_markings_and_keywords, ContentInspectionReport};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;

fn label(policy: &str, level: &str, category: &str) -> String {
    format!("<mb:BindingInformation xmlns:mb=\"urn:nato:stanag:4778:bindinginformation:1:0\"><mb:MetadataBindingContainer><mb:MetadataBinding><mb:Metadata><slab:originatorConfidentialityLabel xmlns:slab=\"urn:nato:stanag:4774:confidentialitymetadatalabel:1:0\"><slab:ConfidentialityInformation><slab:PolicyIdentifier>{policy}</slab:PolicyIdentifier><slab:Classification>{level}</slab:Classification>{category}</slab:ConfidentialityInformation></slab:originatorConfidentialityLabel></mb:Metadata></mb:MetadataBinding></mb:MetadataBindingContainer></mb:BindingInformation>")
}

fn zip(parts: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in parts {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn docx(label: &str) -> Vec<u8> {
    zip(&[
        ("[Content_Types].xml", "<Types/>"),
        (
            "word/document.xml",
            "<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>",
        ),
        ("customXml/item1.xml", label),
    ])
}

fn escaped(label: &str) -> String {
    label
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// What the detector says about a file that goes to PROTECTED, and was declared as PROTECTED.
fn inspect(name: &str, bytes: &[u8], map: &[(&str, &str)]) -> ContentInspectionReport {
    let mut policy = DirectionalPolicy::preset_bidirectional_controlled();
    policy.enforce_content_marking_match = true;
    for (from, to) in map {
        policy
            .mip_label_map
            .insert((*from).to_string(), (*to).to_string());
    }
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    inspect_file_markings_and_keywords(bytes, name, "PROTECTED", "PROTECTED", &policy, &markings)
}

#[test]
fn a_label_is_found_in_every_kind_of_file() {
    let xml = label("NATO", "RESTRICTED", "");
    let properties = format!("<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description><mbxmp:bindingInformation>{}</mbxmp:bindingInformation></rdf:Description></rdf:RDF></x:xmpmeta>", escaped(&xml));
    let mut picture = b"\xFF\xD8\xFF\xE1".to_vec();
    picture.extend(((properties.len() + 31) as u16).to_be_bytes());
    picture.extend(b"http://ns.adobe.com/xap/1.0/\0");
    picture.extend(properties.as_bytes());
    picture.extend(b"\xFF\xD9");
    let encoded = STANDARD.encode(&xml);
    let (first, second) = encoded.split_at(encoded.len() / 2);
    let mail = format!("From: a@agency.example\r\nTo: b@agency.example\r\nSubject: Hello\r\nBinding-Data: binding-type=\"urn:nato:stanag:4778:bindinginformation:1:0\";\r\n binding-data-object*1=\"{second}\";\r\n binding-data-object*0=\"{first}\"\r\n\r\nHello\r\n");
    let manifest = r#"{"payload":{"isEncrypted":true},"assertions":[{"statement":{"format":"json-structured","value":{"ConfidentialityLabel":{"PolicyIdentifier":"NATO","Classification":"RESTRICTED"}}}}]}"#;
    let tdf = zip(&[("manifest.json", manifest), ("0.payload", "\u{1}\u{2}")]);
    for (name, bytes) in [
        ("a.docx", docx(&xml)),
        ("a.jpg", picture),
        ("a.eml", mail.into_bytes()),
        ("a.jpg.bdo", xml.clone().into_bytes()),
        ("a.zip", zip(&[("a/b.jpg.bdo", &xml)])),
        ("a.tdf", tdf),
    ] {
        let report = inspect(name, &bytes, &[]);
        let titles: Vec<&str> = report.security_labels.iter().map(|l| &*l.title).collect();
        assert_eq!(titles, ["NATO RESTRICTED"], "{name}");
        // Nobody said what it stands for.
        let held = report
            .hold_reasons
            .iter()
            .any(|why| why.contains("follows the rules of 'NATO'"));
        assert!(held, "{name}: {:?}", report.hold_reasons);

        let map = [("nato restricted", "OFFICIAL: Sensitive")];
        let report = inspect(name, &bytes, &map);
        let mapped = report.security_labels[0].mapped_classification.as_deref();
        assert_eq!(mapped, Some("OFFICIAL: Sensitive"), "{name}");
        let held = report.hold_reasons.iter().any(|why| why.contains("NATO"));
        assert!(!held, "{name}: {:?}", report.hold_reasons);
    }
}

#[test]
fn a_label_counts_as_the_marking_that_it_stands_for() {
    let file = docx(&label("NATO", "SECRET", ""));
    let report = inspect("a.docx", &file, &[("NATO SECRET", "SECRET")]);
    assert_eq!(report.highest_detected_marking.as_deref(), Some("SECRET"));
    assert!(report.exceeds_target_classification);
    // A label of the government that Gantry's markings are from says what it is.
    for (policy, level, expected) in [
        ("AUS", "OFFICIAL: Sensitive", "OFFICIAL: Sensitive"),
        ("AU PSPF", "PROTECTED", "PROTECTED"),
    ] {
        let report = inspect("a.docx", &docx(&label(policy, level, "")), &[]);
        let mapped = report.security_labels[0].mapped_classification.as_deref();
        assert_eq!(mapped, Some(expected));
        assert!(report.hold_reasons.is_empty(), "{:?}", report.hold_reasons);
    }
    // A mapping to something that is no marking is none.
    let file = docx(&label("NATO", "RESTRICTED", ""));
    let report = inspect("a.docx", &file, &[("NATO RESTRICTED", "rubbish")]);
    assert_eq!(report.security_labels[0].mapped_classification, None);
    assert!(!report.hold_reasons.is_empty());
}

#[test]
fn what_limits_who_may_have_the_file_holds_it() {
    let map = [("NATO RESTRICTED", "PROTECTED")];
    let category = |name: &str, kind: &str, value: &str| {
        let category = format!("<slab:Category TagName=\"{name}\" Type=\"{kind}\"><slab:GenericValue>{value}</slab:GenericValue></slab:Category>");
        inspect(
            "a.docx",
            &docx(&label("NATO", "RESTRICTED", &category)),
            &map,
        )
    };
    let report = category("Releasable to", "PERMISSIVE", "NZL");
    assert_eq!(report.detected_caveats, ["REL TO"]);
    assert!(!report.hold_reasons.is_empty());
    let report = category("Special Category Designators", "RESTRICTIVE", "Bohemia");
    let reason = "The security label says 'Special Category Designators: Bohemia', which limits who may have the file";
    assert!(
        report.hold_reasons.iter().any(|why| why == reason),
        "{:?}",
        report.hold_reasons
    );
    // Something to know, and no limit.
    let report = category("Context", "INFORMATIVE", "Exercise");
    assert!(report.hold_reasons.is_empty(), "{:?}", report.hold_reasons);
}
