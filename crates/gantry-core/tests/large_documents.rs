//! Reports with hundreds of pages, and scans of them, are read to the end.

use gantry_core::inspect_file_markings_and_keywords;
use gantry_markings::ClassificationEngine;
use gantry_models::DirectionalPolicy;
use gantry_services::dlp::{scan_bytes_dlp, DlpPolicy};
use lopdf::{dictionary, Document, Object, Stream};

/// A PDF whose pages draw these texts, each with a comment on it if there is one.
fn pdf(pages: impl Iterator<Item = (String, Option<&'static str>)>) -> Document {
    let mut doc = Document::with_version("1.7");
    let parent = doc.new_object_id();
    let font = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
    });
    let mut kids = Vec::new();
    for (text, comment) in pages {
        let drawn = format!("BT /F1 9 Tf 40 800 Td ({text}) Tj ET");
        let content = doc.add_object(Stream::new(dictionary! {}, drawn.into_bytes()));
        let comments: Vec<Object> = comment
            .map(|text| {
                let comment = dictionary! {
                    "Type" => "Annot", "Subtype" => "Text", "Rect" => vec![0.into(); 4],
                    "Contents" => Object::string_literal(text),
                };
                doc.add_object(comment).into()
            })
            .into_iter()
            .collect();
        let page = dictionary! {
            "Type" => "Page", "Parent" => parent, "Contents" => content, "Annots" => comments,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
        };
        kids.push(doc.add_object(page).into());
    }
    let count = kids.len() as i64;
    let tree = dictionary! { "Type" => "Pages", "Kids" => kids, "Count" => count };
    doc.objects.insert(parent, tree.into());
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => parent });
    doc.trailer.set("Root", catalog);
    doc
}

fn saved(mut doc: Document) -> Vec<u8> {
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

#[test]
fn a_report_with_hundreds_of_pages_is_read_to_the_end() {
    let page = |number: usize| match number {
        // The pages before have thousands of objects.
        1199 => (
            "Nothing else was found".to_string(),
            Some("Password of the store: AKIAIOSFODNN7EXAMPLE"),
        ),
        1200 => ("TLP:RED".to_string(), None),
        _ => (format!("Page {number} of the report"), Some("Looked at")),
    };
    let bytes = saved(pdf((1..=1200).map(page)));
    let found = scan_bytes_dlp(&bytes, "", "report.pdf", &DlpPolicy::preset_default());
    assert!(!found.truncated, "{found:?}");
    assert_eq!(found.findings.len(), 1, "{found:?}");

    let report = inspect_file_markings_and_keywords(
        &bytes,
        "report.pdf",
        "TLP:CLEAR",
        "TLP:AMBER",
        &DirectionalPolicy::preset_one_way_low_to_high(),
        &ClassificationEngine::default(),
    );
    assert_eq!(report.highest_detected_marking.as_deref(), Some("TLP:RED"));
}

#[test]
fn pixels_are_no_text() {
    // Each page is one picture whose pixels look like the start of a string, over and over.
    let mut doc = pdf((0..8).map(|_| ("Scanned".to_string(), None)));
    let pixels = b"(ab) ".repeat(1 << 20);
    for _ in 0..8 {
        doc.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject", "Subtype" => "Image", "Width" => 2560, "Height" => 2048,
                "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8,
            },
            pixels.clone(),
        ));
    }
    let bytes = saved(doc);
    let found = scan_bytes_dlp(&bytes, "", "scan.pdf", &DlpPolicy::preset_default());
    assert!(!found.truncated, "{:?}", found.findings.len());
    let report = inspect_file_markings_and_keywords(
        &bytes,
        "scan.pdf",
        "TLP:CLEAR",
        "TLP:AMBER",
        &DirectionalPolicy::preset_one_way_low_to_high(),
        &ClassificationEngine::default(),
    );
    assert_eq!(report.hold_reasons, Vec::<String>::new());
}
