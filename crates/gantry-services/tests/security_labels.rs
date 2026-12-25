//! Labels of Microsoft Purview and STANAG 4774 stay in files that are rebuilt, and nothing else does that
//! is next to them.

use std::io::{Cursor, Read, Write};

use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::{protect_bytes, security_labels};
use lopdf::{dictionary, Document, Object, Stream};

const ID: &str = "2096f6a2-d2f7-48be-b329-b73aaa526e5d";
const NATO: &str = r#"<mb:BindingInformation xmlns:mb="urn:nato:stanag:4778:bindinginformation:1:0" xmlns:xmime="http://www.w3.org/2005/05/xmlmime"><mb:MetadataBindingContainer><mb:MetadataBinding><mb:Metadata><slab:originatorConfidentialityLabel xmlns:slab="urn:nato:stanag:4774:confidentialitymetadatalabel:1:0"><slab:ConfidentialityInformation><slab:PolicyIdentifier>NATO</slab:PolicyIdentifier><slab:Classification>RESTRICTED</slab:Classification><slab:Category TagName="Releasable to" Type="PERMISSIVE"><slab:GenericValue>AUS</slab:GenericValue></slab:Category></slab:ConfidentialityInformation><slab:CreationDateTime>2026-11-10T12:30:00Z</slab:CreationDateTime></slab:originatorConfidentialityLabel></mb:Metadata><mb:DataReference URI="pack:///word/document.xml"/></mb:MetadataBinding></mb:MetadataBindingContainer><note>http://tracker.example/</note></mb:BindingInformation>"#;

/// A Word document with the parts that say how it has to be handled.
fn docx() -> Vec<u8> {
    let relation = |id: &str, kind: &str, to: &str| {
        format!("<Relationship Id=\"{id}\" Type=\"http://schemas.{kind}\" Target=\"{to}\"/>")
    };
    let office = "openxmlformats.org/officeDocument/2006/relationships";
    let relations = |all: &[String]| {
        format!("<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{}</Relationships>", all.concat())
    };
    let property = |name: &str, value: &str| {
        format!("<property fmtid=\"{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}\" pid=\"2\" name=\"{name}\"><vt:lpwstr>{value}</vt:lpwstr></property>")
    };
    let parts = [
        ("[Content_Types].xml", r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/docProps/custom.xml" ContentType="application/vnd.openxmlformats-officedocument.custom-properties+xml"/><Override PartName="/docMetadata/LabelInfo.xml" ContentType="application/vnd.ms-office.classificationlabels+xml"/></Types>"#.to_string()),
        ("_rels/.rels", relations(&[
            relation("rId1", &format!("{office}/officeDocument"), "word/document.xml"),
            relation("rId2", &format!("{office}/custom-properties"), "docProps/custom.xml"),
            relation("rId3", "microsoft.com/office/2020/02/relationships/classificationlabels", "docMetadata/LabelInfo.xml"),
        ])),
        ("word/document.xml", r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"#.to_string()),
        ("word/_rels/document.xml.rels", relations(&[relation("rId1", &format!("{office}/customXml"), "../customXml/item1.xml")])),
        ("docProps/custom.xml", format!("<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/custom-properties\" xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\">{}{}{}</Properties>", property("Client", "Jo Citizen"), property(&format!("MSIP_Label_{ID}_Enabled"), "true"), property(&format!("MSIP_Label_{ID}_Name"), "OFFICIAL: Sensitive"))),
        ("docMetadata/LabelInfo.xml", format!("<clbl:labelList xmlns:clbl=\"http://schemas.microsoft.com/office/2020/mipLabelMetadata\"><clbl:label id=\"{{{ID}}}\" enabled=\"1\" method=\"Privileged\" siteId=\"{{{ID}}}\" contentBits=\"0\" removed=\"0\" note=\"Jo Citizen\"/></clbl:labelList>")),
        ("customXml/item1.xml", NATO.to_string()),
    ];
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in parts {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn part(file: &[u8], name: &str) -> Option<String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(file)).unwrap();
    let mut text = String::new();
    zip.by_name(name).ok()?.read_to_string(&mut text).unwrap();
    Some(text)
}

fn clean(name: &str, file: &[u8], policy: &CdrPolicy) -> (CdrOutcome, Vec<u8>) {
    let (report, out) = protect_bytes(file, "", name, policy);
    let items = report.sanitisation_items.iter().chain(&report.remedy_items);
    let items: Vec<&str> = items.map(|i| &*i.description).collect();
    println!("{name}: {:?} {items:?}", report.outcome);
    (report.outcome, out.unwrap_or_default())
}

#[test]
fn a_document_keeps_its_labels_and_loses_what_is_next_to_them() {
    for policy in [CdrPolicy::preset_default(), CdrPolicy::preset_strict()] {
        // The strict policy does not accept links and the like, but this has none.
        let (outcome, out) = clean("a.docx", &docx(), &policy);
        assert_eq!(outcome, CdrOutcome::Sanitised, "{}", policy.name);
        let custom = part(&out, "docProps/custom.xml").expect("the properties of the label");
        assert!(custom.contains("OFFICIAL: Sensitive"), "{custom}");
        assert!(!custom.contains("Citizen"), "{custom}");
        let info = part(&out, "docMetadata/LabelInfo.xml").expect("the label");
        assert!(info.contains(ID) && !info.contains("Citizen"), "{info}");
        let nato = part(&out, "customXml/item1.xml").expect("the other label");
        assert_eq!(security_labels::find(&nato), security_labels::find(NATO));
        assert!(!nato.contains("tracker"), "{nato}");
        // Office finds them through these.
        let relations = part(&out, "_rels/.rels").unwrap();
        for target in ["docProps/custom.xml", "docMetadata/LabelInfo.xml"] {
            assert!(relations.contains(target), "{relations}");
        }
        let types = part(&out, "[Content_Types].xml").unwrap();
        assert!(types.contains("classificationlabels+xml"), "{types}");
        assert_eq!(clean("a.docx", &out, &policy).0, CdrOutcome::Clean);
    }
}

#[test]
fn a_policy_can_take_labels_out() {
    let mut policy = CdrPolicy::preset_default();
    policy.text.security_labels = PolicyAction::Sanitise;
    let (outcome, out) = clean("a.docx", &docx(), &policy);
    assert_eq!(outcome, CdrOutcome::Sanitised);
    for name in [
        "docProps/custom.xml",
        "docMetadata/LabelInfo.xml",
        "customXml/item1.xml",
    ] {
        assert_eq!(part(&out, name), None, "{name}");
    }
}

fn pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let content = doc.add_object(Stream::new(dictionary! {}, b"BT ET".to_vec()));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => content,
        "MediaBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
    });
    let kids = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    doc.objects.insert(pages, Object::Dictionary(kids));
    let escaped = NATO
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let properties = format!("<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description><dc:creator>Jo Citizen</dc:creator><mbxmp:bindingInformation>{escaped}</mbxmp:bindingInformation></rdf:Description></rdf:RDF></x:xmpmeta>");
    let mut properties = Stream::new(
        dictionary! { "Type" => "Metadata", "Subtype" => "XML" },
        properties.into_bytes(),
    );
    properties.compress().unwrap();
    let properties = doc.add_object(properties);
    let catalog = doc.add_object(
        dictionary! { "Type" => "Catalog", "Pages" => pages, "Metadata" => properties },
    );
    let mut info = dictionary! { "Author" => Object::string_literal("Jo Citizen") };
    for (field, value) in [("Enabled", "true"), ("Name", "OFFICIAL: Sensitive")] {
        info.set(
            format!("MSIP_Label_{ID}_{field}"),
            Object::string_literal(value),
        );
    }
    let info = doc.add_object(info);
    doc.trailer.set("Root", catalog);
    doc.trailer.set("Info", info);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
fn a_pdf_keeps_its_labels_too() {
    let policy = CdrPolicy::preset_default();
    let (outcome, out) = clean("a.pdf", &pdf(), &policy);
    assert_eq!(outcome, CdrOutcome::Sanitised);
    let doc = Document::load_mem(&out).unwrap();
    let info = doc.trailer.get(b"Info").unwrap().as_reference().unwrap();
    let info = doc.get_dictionary(info).unwrap();
    assert_eq!(info.len(), 2, "{info:?}");
    let name = info
        .get(format!("MSIP_Label_{ID}_Name").as_bytes())
        .unwrap();
    assert_eq!(
        lopdf::decode_text_string(name).unwrap(),
        "OFFICIAL: Sensitive"
    );
    let properties = doc.catalog().unwrap().get(b"Metadata").unwrap();
    let properties = doc.get_object(properties.as_reference().unwrap()).unwrap();
    let properties = String::from_utf8(properties.as_stream().unwrap().content.clone()).unwrap();
    assert_eq!(
        security_labels::find(&properties),
        security_labels::find(NATO)
    );
    assert!(!String::from_utf8_lossy(&out).contains("Citizen"));
    assert_eq!(clean("a.pdf", &out, &policy).0, CdrOutcome::Clean);

    let mut without = policy;
    without.text.security_labels = PolicyAction::Sanitise;
    let (_, out) = clean("a.pdf", &pdf(), &without);
    let doc = Document::load_mem(&out).unwrap();
    assert!(doc.trailer.get(b"Info").is_err());
    assert!(doc.catalog().unwrap().get(b"Metadata").is_err());
}
