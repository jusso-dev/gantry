//! Every place in common files where somebody might write a marking, or type a card number. A place
//! that is not read is worse than one that cannot be, because nothing says so.

use std::io::{Cursor, Write};

use base64::{engine::general_purpose::STANDARD, Engine};
use gantry_core::marking_detector::inspect_file_markings_and_keywords;
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpPolicy};
use image::{ImageFormat, Luma};
use lopdf::{dictionary, Dictionary, Document, Object, Stream, StringFormat};
use qrcode::render::{svg, unicode::Dense1x2};
use qrcode::{Color, QrCode};

/// A part of an Office file, where `@` is the word, and `@1` and `@2` are its halves.
const OFFICE: &[(&str, &str, &str, &str)] = &[
    ("body", "a.docx", "word/document.xml", "<w:t>@</w:t>"),
    (
        "split runs",
        "a.docx",
        "word/document.xml",
        "<w:p><w:r><w:t>@1</w:t></w:r><w:r><w:t>@2</w:t></w:r></w:p>",
    ),
    (
        "around hidden text",
        "a.docx",
        "word/document.xml",
        "<w:p><w:r><w:t>@1</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>x</w:t></w:r><w:r><w:t>@2</w:t></w:r></w:p>",
    ),
    (
        "deleted text",
        "a.docx",
        "word/document.xml",
        "<w:del><w:delText>@</w:delText></w:del>",
    ),
    (
        "field",
        "a.docx",
        "word/document.xml",
        "<w:instrText>QUOTE @</w:instrText>",
    ),
    (
        "description of a picture",
        "a.docx",
        "word/document.xml",
        "<wp:docPr id=\"1\" descr=\"@\"/>",
    ),
    ("comment", "a.docx", "word/comments.xml", "<w:t>@</w:t>"),
    // A relationship says which part is the document, and it can have any name.
    (
        "body called styles",
        "a.docx",
        "word/styles.xml",
        "<w:t>@</w:t>",
    ),
    (
        "body called theme",
        "a.docx",
        "word/theme/theme1.xml",
        "<w:t>@</w:t>",
    ),
    (
        "body called settings",
        "a.docx",
        "word/settings.xml",
        "<w:t>@</w:t>",
    ),
    (
        "body called rels",
        "a.docx",
        "word/_rels/a.rels",
        "<w:t>@</w:t>",
    ),
    (
        "body in custom data",
        "a.docx",
        "customXml/item1.xml",
        "<w:t>@</w:t>",
    ),
    (
        "bullet",
        "a.docx",
        "word/numbering.xml",
        "<w:lvl><w:lvlText w:val=\"@\"/></w:lvl>",
    ),
    (
        "number of a list",
        "a.odt",
        "styles.xml",
        "<text:list-level-style-number style:num-prefix=\"@\"/>",
    ),
    (
        "field",
        "a.odt",
        "content.xml",
        "<text:user-field-decl office:string-value=\"@\"/><text:p>-</text:p>",
    ),
    (
        "conditional text",
        "a.odt",
        "content.xml",
        "<text:conditional-text text:string-value-if-true=\"@\">-</text:conditional-text>",
    ),
    ("header", "a.docx", "word/header1.xml", "<w:t>@</w:t>"),
    (
        "watermark",
        "a.docx",
        "word/header1.xml",
        "<v:shape><v:textpath string=\"@\"/></v:shape>",
    ),
    ("footnote", "a.docx", "word/footnotes.xml", "<w:t>@</w:t>"),
    ("chart", "a.docx", "word/charts/chart1.xml", "<a:t>@</a:t>"),
    (
        "SmartArt",
        "a.docx",
        "word/diagrams/data1.xml",
        "<a:t>@</a:t>",
    ),
    (
        "building block",
        "a.docx",
        "word/glossary/document.xml",
        "<w:t>@</w:t>",
    ),
    (
        "inserted web page",
        "a.docx",
        "word/afchunk.htm",
        "<html><body>@</body></html>",
    ),
    (
        "inserted saved page",
        "a.docx",
        "word/afchunk.mht",
        "MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<b>@</b>",
    ),
    (
        "title",
        "a.docx",
        "docProps/core.xml",
        "<dc:title>@</dc:title>",
    ),
    (
        "custom property",
        "a.docx",
        "docProps/custom.xml",
        "<property name=\"x\"><vt:lpwstr>@</vt:lpwstr></property>",
    ),
    (
        "inline string",
        "a.xlsx",
        "xl/worksheets/sheet1.xml",
        "<c t=\"inlineStr\"><is><t>@</t></is></c>",
    ),
    (
        "result of a formula",
        "a.xlsx",
        "xl/worksheets/sheet1.xml",
        "<c t=\"str\"><f>A1</f><v>@</v></c>",
    ),
    (
        "page header",
        "a.xlsx",
        "xl/worksheets/sheet1.xml",
        "<oddHeader>&amp;C&amp;B@</oddHeader>",
    ),
    (
        "page header with a font",
        "a.xlsx",
        "xl/worksheets/sheet1.xml",
        "<oddHeader>&amp;C&amp;14&amp;\"Arial,Bold\"@</oddHeader>",
    ),
    (
        "page footer with a colour",
        "a.xlsx",
        "xl/worksheets/sheet1.xml",
        "<oddFooter>&amp;C&amp;KFF0000@</oddFooter>",
    ),
    (
        "prompt for a cell",
        "a.xlsx",
        "xl/worksheets/sheet1.xml",
        "<dataValidation prompt=\"@\"/>",
    ),
    (
        "shared string",
        "a.xlsx",
        "xl/sharedStrings.xml",
        "<si><r><t>@1</t></r><r><t>@2</t></r></si>",
    ),
    (
        "sheet name",
        "a.xlsx",
        "xl/workbook.xml",
        "<sheets><sheet name=\"@\"/></sheets>",
    ),
    ("comment", "a.xlsx", "xl/comments1.xml", "<t>@</t>"),
    (
        "threaded comment",
        "a.xlsx",
        "xl/threadedComments/threadedComment1.xml",
        "<text>@</text>",
    ),
    (
        "heading of a table",
        "a.xlsx",
        "xl/tables/table1.xml",
        "<tableColumn name=\"@\"/>",
    ),
    (
        "number format",
        "a.xlsx",
        "xl/styles.xml",
        "<numFmt numFmtId=\"164\" formatCode=\"0 &quot;@&quot;\"/>",
    ),
    (
        "pivot table",
        "a.xlsx",
        "xl/pivotCache/pivotCacheDefinition1.xml",
        "<s v=\"@\"/>",
    ),
    (
        "copy of a linked workbook",
        "a.xlsx",
        "xl/externalLinks/externalLink1.xml",
        "<v>@</v>",
    ),
    ("slide", "a.pptx", "ppt/slides/slide1.xml", "<a:t>@</a:t>"),
    (
        "notes",
        "a.pptx",
        "ppt/notesSlides/notesSlide1.xml",
        "<a:t>@</a:t>",
    ),
    (
        "master slide",
        "a.pptx",
        "ppt/slideMasters/slideMaster1.xml",
        "<a:t>@</a:t>",
    ),
    (
        "comment",
        "a.pptx",
        "ppt/comments/comment1.xml",
        "<p:text>@</p:text>",
    ),
    (
        "section",
        "a.pptx",
        "ppt/presentation.xml",
        "<p14:section name=\"@\"/>",
    ),
    (
        "SVG picture",
        "a.pptx",
        "ppt/media/image1.svg",
        "<svg><text>@</text></svg>",
    ),
    (
        "body",
        "a.odt",
        "content.xml",
        "<text:p>@1<text:span>@2</text:span></text:p>",
    ),
    (
        "header",
        "a.odt",
        "styles.xml",
        "<style:header><text:p>@</text:p></style:header>",
    ),
    ("title", "a.odt", "meta.xml", "<dc:title>@</dc:title>"),
    (
        "custom property",
        "a.odt",
        "meta.xml",
        "<meta:user-defined meta:name=\"x\">@</meta:user-defined>",
    ),
    (
        "sheet name",
        "a.ods",
        "content.xml",
        "<table:table table:name=\"@\"/>",
    ),
];

/// The same for files that consist of text.
const TEXT: &[(&str, &str, &str)] = &[
    ("title", "a.html", "<html><title>@</title></html>"),
    ("text for a missing picture", "a.html", "<html><img alt=\"@\"></html>"),
    ("text from a style", "a.html", "<html><style>p::before{content:\"@\"}</style></html>"),
    ("around hidden text", "a.html", "<html>@1<b style=\"font-size:0\">x</b>@2</html>"),
    ("around hidden text", "a.rtf", r"{\rtf1 @1{\v x}@2}"),
    ("split text", "a.svg", "<svg><text>@1<tspan>@2</tspan></text></svg>"),
    ("header", "a.rtf", r"{\rtf1{\header @}x}"),
    ("title", "a.rtf", r"{\rtf1{\info{\title @}}x}"),
    ("split text", "a.rtf", r"{\rtf1 @1{\b @2}}"),
    ("cell", "a.csv", "a,b\n@,1\n"),
    ("cut line", "a.ics", "BEGIN:VCALENDAR\r\nSUMMARY:@1\r\n @2\r\nEND:VCALENDAR\r\n"),
    ("cut line", "a.mht", "MIME-Version: 1.0\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<b>@1=\r\n@2</b>\r\n"),
    ("cut line, with spaces", "a.eml", "Subject: x\r\nFrom: a@example.test\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n@1= \t\r\n@2\r\n"),
    ("subject", "a.eml", "Subject: @\r\nFrom: a@example.test\r\nTo: b@example.test\r\n\r\nx\r\n"),
];

fn zip(comment: &str, parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.set_comment(comment).unwrap();
    for (name, body) in parts {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// A PDF with an empty page, after `edit` has changed the page and the catalog.
fn pdf(edit: impl FnOnce(&mut Document, &mut Dictionary, &mut Dictionary)) -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let content = doc.add_object(Stream::new(Dictionary::new(), b"q Q".to_vec()));
    let mut page = dictionary! { "Type" => "Page", "Parent" => pages, "Contents" => content };
    let mut catalog = dictionary! { "Type" => "Catalog", "Pages" => pages };
    edit(&mut doc, &mut page, &mut catalog);
    let page = doc.add_object(page);
    let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    doc.objects.insert(pages, Object::Dictionary(tree));
    let catalog = doc.add_object(catalog);
    doc.trailer.set("Root", catalog);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn folded(text: &str, between: &str) -> String {
    let lines = text.as_bytes().chunks(60);
    let lines: Vec<_> = lines
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    lines.join(between)
}

fn wide(text: &str) -> Object {
    let mut bytes = vec![0xFE, 0xFF];
    bytes.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
    Object::String(bytes, StringFormat::Hexadecimal)
}

fn places(word: &str) -> Vec<(String, Vec<u8>)> {
    let (start, end) = word.split_at(word.len() / 2);
    let fill = |template: &str| {
        let text = template.replace("@1", start).replace("@2", end);
        // Addresses keep theirs.
        text.replace("@example", "\0")
            .replace('@', word)
            .replace('\0', "@example")
    };
    let docx = zip(
        "",
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", fill("<x><w:t>@</w:t></x>").as_bytes()),
        ],
    );
    let mut all = Vec::new();
    for (what, file, part, template) in OFFICE {
        let body = fill(template);
        let body = if part.ends_with(".xml") {
            format!("<x>{body}</x>")
        } else {
            body
        };
        let kind: (&str, &[u8]) = if file.contains(".od") {
            ("mimetype", b"application/vnd.oasis.opendocument")
        } else {
            ("[Content_Types].xml", b"<Types/>")
        };
        all.push((
            format!("{file}: {what}"),
            zip("", &[kind, (part, body.as_bytes())]),
        ));
    }
    for (what, file, template) in TEXT {
        all.push((format!("{file}: {what}"), fill(template).into_bytes()));
    }

    let svg = STANDARD.encode(fill("<svg><text>@</text></svg>"));
    let codes =
        |write: fn(u32) -> String| word.chars().map(|c| write(c as u32)).collect::<String>();
    let little: Vec<u8> = word.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = word.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for (what, bytes) in [
        (
            "a.html: picture in an address",
            format!("<img src=\"data:image/svg+xml;base64,{svg}\">").into_bytes(),
        ),
        (
            "a.docx: letters by number in a font",
            zip(
                "",
                &[
                    ("[Content_Types].xml", b"<Types/>"),
                    (
                        "word/document.xml",
                        codes(|c| format!("<w:sym w:font=\"Arial\" w:char=\"F0{c:02X}\"/>"))
                            .as_bytes(),
                    ),
                ],
            ),
        ),
        (
            "a.docx: bound field",
            zip(
                "",
                &[
                    ("[Content_Types].xml", b"<Types/>"),
                    ("customXml/item1.xml", fill("<a><b>@</b></a>").as_bytes()),
                    (
                        "word/document.xml",
                        b"<x><w:sdt><w:dataBinding w:xpath=\"/a/b\"/><w:t>-</w:t></w:sdt></x>",
                    ),
                ],
            ),
        ),
        (
            "a.ics: attached document",
            format!(
                "BEGIN:VCALENDAR\r\nATTACH;ENCODING=BASE64;VALUE=BINARY:{}\r\nEND:VCALENDAR\r\n",
                folded(&STANDARD.encode(&docx), "\r\n ")
            )
            .into_bytes(),
        ),
        (
            "a.vcf: picture",
            format!("BEGIN:VCARD\r\nPHOTO;ENCODING=b;TYPE=SVG:{svg}\r\nEND:VCARD\r\n").into_bytes(),
        ),
        (
            "a.vcf: picture in an old contact",
            format!(
                "BEGIN:VCARD\r\nPHOTO;BASE64;TYPE=SVG:\r\n{}\r\n\r\nEND:VCARD\r\n",
                folded(&svg, "\r\n")
            )
            .into_bytes(),
        ),
        (
            "a.html: letters by number",
            format!("<html>{}</html>", codes(|c| format!("&#{c};"))).into_bytes(),
        ),
        (
            "a.rtf: letters by number",
            format!("{{\\rtf1 {}}}", codes(|c| format!("\\'{c:02x}"))).into_bytes(),
        ),
        (
            "a.rtf: letters by code point",
            format!("{{\\rtf1 {}}}", codes(|c| format!("\\u{c}?"))).into_bytes(),
        ),
        (
            "a.txt: UTF-16 with a mark",
            [&[0xFF, 0xFE][..], &little].concat(),
        ),
        ("a.txt: UTF-16", little.clone()),
        ("a.txt: UTF-16, big end first", big),
        ("a.zip: comment", zip(word, &[("a.txt", b"x")])),
        ("a.zip: file in it", zip("", &[("a.docx", &docx)])),
    ] {
        all.push((what.to_string(), bytes));
    }

    let mut add = |what: &str, bytes| all.push((format!("a.pdf: {what}"), bytes));
    add(
        "note",
        pdf(|doc, page, _| {
            let note =
                doc.add_object(dictionary! { "Subtype" => "Text", "Contents" => wide(word) });
            page.set("Annots", vec![note.into()]);
        }),
    );
    add(
        "stamp",
        pdf(|doc, page, _| {
            let font = doc.add_object(
                dictionary! { "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica" },
            );
            let look = Stream::new(
                dictionary! {
                    "Type" => "XObject", "Subtype" => "Form",
                    "BBox" => vec![0.into(), 0.into(), 99.into(), 99.into()],
                    "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
                },
                format!("BT /F1 12 Tf ({word}) Tj ET").into_bytes(),
            );
            let look = doc.add_object(look);
            let stamp = doc.add_object(
                dictionary! { "Subtype" => "Stamp", "AP" => dictionary! { "N" => look } },
            );
            page.set("Annots", vec![stamp.into()]);
        }),
    );
    add(
        "form",
        pdf(|doc, page, catalog| {
            let field = doc.add_object(dictionary! { "Subtype" => "Widget", "FT" => "Tx", "T" => wide("x"), "V" => wide(word) });
            page.set("Annots", vec![field.into()]);
            catalog.set("AcroForm", dictionary! { "Fields" => vec![field.into()] });
        }),
    );
    add(
        "bookmark",
        pdf(|doc, _, catalog| {
            let item = doc.add_object(dictionary! { "Title" => wide(word) });
            let outline = doc
                .add_object(dictionary! { "Type" => "Outlines", "First" => item, "Last" => item });
            catalog.set("Outlines", outline);
        }),
    );
    add(
        "title",
        pdf(|doc, _, _| {
            let info = doc.add_object(dictionary! { "Title" => wide(word) });
            doc.trailer.set("Info", info);
        }),
    );
    add(
        "page number",
        pdf(|_, _, catalog| {
            let label = dictionary! { "P" => wide(word) };
            catalog.set(
                "PageLabels",
                dictionary! { "Nums" => vec![0.into(), label.into()] },
            );
        }),
    );
    add(
        "layer",
        pdf(|doc, _, catalog| {
            let layer = doc.add_object(dictionary! { "Type" => "OCG", "Name" => wide(word) });
            catalog.set("OCProperties", dictionary! { "OCGs" => vec![layer.into()] });
        }),
    );
    add(
        "attached file",
        pdf(|doc, _, catalog| {
            let mut file = Stream::new(dictionary! { "Type" => "EmbeddedFile" }, docx.clone());
            file.compress().unwrap();
            let file = doc.add_object(file);
            let entry = doc.add_object(
                dictionary! { "F" => wide("a.docx"), "EF" => dictionary! { "F" => file } },
            );
            let names = dictionary! { "Names" => vec![wide("a"), entry.into()] };
            catalog.set("Names", dictionary! { "EmbeddedFiles" => names });
        }),
    );
    let zipped = zip("", &[("a.txt", fill("@").as_bytes())]);
    let page = pdf(|doc, page, _| {
        let note = dictionary! { "Subtype" => "Text", "Contents" => wide(word) };
        page.set("Annots", vec![doc.add_object(note).into()]);
    });
    // PDF readers look for the start of the file, and ZIP programs for the end. So does the rebuild
    // step, and it leaves out whatever comes first.
    for (what, before) in [
        ("one letter", &b"x"[..]),
        ("blank line", b"\r\n"),
        ("a sentence", b"See the attached file.\n"),
        ("the start of a picture", b"\xFF\xD8\xFF\xE0\0\x10JFIF\0"),
        ("the start of a program", b"MZ\x90\0\x03\0\0\0"),
    ] {
        for (kind, file) in [("a.docx", &docx), ("a.zip", &zipped), ("a.pdf", &page)] {
            for name in [kind, "a.dat"] {
                let bytes = [before, file.as_slice()].concat();
                all.push((format!("{name}: {kind} after {what}"), bytes));
            }
        }
    }
    all.extend(qr_codes(word));
    all.extend(invisible_characters(word));
    all
}

/// `word` with characters in it that nobody sees, and spelled with such characters.
fn invisible_characters(word: &str) -> Vec<(String, Vec<u8>)> {
    let (start, end) = word.split_at(word.len() / 2);
    let tags: String = word
        .chars()
        .filter_map(|c| char::from_u32(c as u32 + 0xE0000))
        .collect();
    let wide_letters: String = word
        .chars()
        .filter_map(|c| match c {
            '!'..='~' => char::from_u32(c as u32 + 0xFEE0),
            c => Some(c),
        })
        .collect();
    let docx = |text: &str| {
        let body = format!("<x><w:t>{text}</w:t></x>");
        let parts: [(&str, &[u8]); 2] = [
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", body.as_bytes()),
        ];
        zip("", &parts)
    };
    let mut all = Vec::new();
    for (how, text) in [
        ("split by a tag", format!("{start}\u{E0041}{end}")),
        ("split by a selector", format!("{start}\u{E0101}{end}")),
        ("split by a filler", format!("{start}\u{3164}{end}")),
        ("spelled with tags", format!("See you on Friday{tags}.")),
        ("in wide letters", wide_letters),
    ] {
        let page = format!("<html><p>{text}</p></html>");
        all.push((format!("a.txt: {how}"), text.clone().into_bytes()));
        all.push((format!("a.html: {how}"), page.into_bytes()));
        all.push((format!("a.docx: {how}"), docx(&text)));
        let note = pdf(|doc, page, _| {
            let note = dictionary! { "Subtype" => "Text", "Contents" => wide(&text) };
            page.set("Annots", vec![doc.add_object(note).into()]);
        });
        all.push((format!("a.pdf: {how}, in a note"), note));
        let mail = format!(
            "Subject: x\r\nFrom: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            STANDARD.encode(&text)
        );
        all.push((format!("a.eml: {how}"), mail.into_bytes()));
    }
    all
}

/// `word` in a QR code, which a phone reads out as text.
fn qr_codes(word: &str) -> Vec<(String, Vec<u8>)> {
    let code = QrCode::new(format!("{word} - see the attached")).unwrap();
    let mut png = Cursor::new(Vec::new());
    let picture = code.render::<Luma<u8>>().module_dimensions(3, 3).build();
    picture.write_to(&mut png, ImageFormat::Png).unwrap();
    let png = png.into_inner();
    let docx = zip(
        "",
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<x><w:t>Hello</w:t></x>"),
            ("word/media/image1.png", &png),
        ],
    );
    let width = code.width();
    let is_dark = |i: &usize| code[(i % width, i / width)] == Color::Dark;
    let squares: String = (0..width * width)
        .filter(is_dark)
        .map(|i| format!("{} {} 2 2 re f\n", i % width * 2, 400 - i / width * 2))
        .collect();
    let page = pdf(|doc, page, _| {
        let squares = Stream::new(Dictionary::new(), squares.into_bytes());
        page.set("Contents", doc.add_object(squares));
    });
    let cells: String = (0..width * width)
        .map(|i| {
            let row = if i % width == 0 { "<tr>" } else { "" };
            let colour = if is_dark(&i) { "#000" } else { "#fff" };
            format!("{row}<td bgcolor={colour}></td>")
        })
        .collect();
    let drawn = code.render::<Dense1x2>().build();
    let svg = code.render::<svg::Color>().build();
    vec![
        ("a.png: QR code".to_string(), png),
        ("a.docx: QR code in a picture".to_string(), docx),
        ("a.pdf: QR code drawn with squares".to_string(), page),
        ("a.svg: QR code".to_string(), svg.into_bytes()),
        (
            "a.txt: QR code drawn with characters".to_string(),
            drawn.into_bytes(),
        ),
        (
            "a.html: QR code drawn with a table".to_string(),
            format!("<html><table>{cells}</table></html>").into_bytes(),
        ),
    ]
}

fn name_of(place: &str) -> &str {
    place.split(':').next().unwrap()
}

#[test]
fn a_marking_is_found_wherever_it_is() {
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let inspect = |place: &str, bytes: &[u8]| {
        inspect_file_markings_and_keywords(
            bytes,
            name_of(place),
            "OFFICIAL",
            "OFFICIAL",
            &DirectionalPolicy::default(),
            &markings,
        )
    };
    let missed: Vec<String> = places("SECRET")
        .into_iter()
        .filter(|(place, bytes)| {
            inspect(place, bytes).highest_detected_marking.as_deref() != Some("SECRET")
        })
        .map(|(place, _)| place)
        .collect();
    assert!(missed.is_empty(), "missed in: {missed:#?}");
    for (place, bytes) in places("MONDAY") {
        let report = inspect(&place, &bytes);
        assert_eq!(report.highest_detected_marking, None, "{place}");
        assert!(report.hold_reasons.is_empty(), "{place}: {report:?}");
    }
}

#[test]
fn letters_typed_small_but_shown_large_count_and_choices_do_not() {
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let found = |xml: &str| {
        let docx = zip(
            "",
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("word/document.xml", format!("<x>{xml}</x>").as_bytes()),
            ],
        );
        let policy = DirectionalPolicy::default();
        inspect_file_markings_and_keywords(
            &docx, "a.docx", "OFFICIAL", "OFFICIAL", &policy, &markings,
        )
        .highest_detected_marking
    };
    let run = |style: &str| format!("<w:r><w:rPr>{style}</w:rPr><w:t>secret</w:t></w:r>");
    let secret = Some("SECRET".to_string());
    assert_eq!(found(&run("<w:caps/>")), secret);
    assert_eq!(found(&run("<w:smallCaps w:val=\"true\"/>")), secret);
    assert_eq!(
        found("<a:r><a:rPr cap=\"all\"/><a:t>secret</a:t></a:r>"),
        secret
    );
    assert_eq!(found(&run("<w:caps w:val=\"0\"/>")), None);
    let next = run("<w:caps/>").replace("secret", "x") + &run("<w:b/>");
    assert_eq!(found(&next), None);
    // What a list offers, and names that nobody sees.
    assert_eq!(
        found("<w:listItem w:displayText=\"SECRET\" w:value=\"SECRET\"/>"),
        None
    );
    assert_eq!(found("<w:bookmarkStart w:name=\"SECRET\"/>"), None);
}

#[test]
fn a_card_number_is_found_wherever_it_is() {
    let missed: Vec<String> = places("4111 1111 1111 1111")
        .into_iter()
        .filter(|(place, bytes)| {
            let report = scan_bytes_dlp(bytes, "", name_of(place), &DlpPolicy::preset_strict());
            !report.findings.iter().any(|f| f.rule_id == "DLP-CC-LUHN")
        })
        .map(|(place, _)| place)
        .collect();
    assert!(missed.is_empty(), "missed in: {missed:#?}");
}

/// Whatever cannot be taken out is not released as if it had been.
#[test]
fn nothing_that_was_found_is_released_after_redaction() {
    let policy = DlpPolicy::preset_redact();
    for (place, bytes) in places("4111 1111 1111 1111") {
        let (report, output) = redact_bytes_dlp(&bytes, "", name_of(&place), &policy);
        let Some(output) = output else {
            assert!(report.blocked, "{place}");
            continue;
        };
        let again = scan_bytes_dlp(&output, "", name_of(&place), &policy);
        assert!(again.findings.is_empty(), "{place}: {again:?}");
        assert!(report.redacted, "{place}");
    }
    // A symbol somewhere else in the document does not stand in the way.
    let ticked = "<x><w:p><w:sym w:font=\"Wingdings\" w:char=\"F0FE\"/><w:t>4111 1111 1111 1111</w:t></w:p></x>";
    let ticked = zip(
        "",
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", ticked.as_bytes()),
        ],
    );
    let (report, output) = redact_bytes_dlp(&ticked, "", "a.docx", &policy);
    assert!(report.redacted && output.is_some(), "{report:?}");
    for (place, bytes) in places("MONDAY") {
        let (_, output) = redact_bytes_dlp(&bytes, "", name_of(&place), &policy);
        assert_eq!(output, Some(bytes), "{place}");
    }
}

/// What is inside these cannot be read, and saying nothing would look like finding nothing.
#[test]
fn a_file_that_cannot_be_opened_is_held() {
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let reasons = |bytes: &[u8]| {
        let policy = DirectionalPolicy::default();
        let report = inspect_file_markings_and_keywords(
            bytes, "a.dat", "OFFICIAL", "OFFICIAL", &policy, &markings,
        );
        report.hold_reasons.join(" ")
    };
    let filler = [0x5A; 1024];
    let at = |offset: usize, magic: &[u8]| {
        let mut bytes = vec![0x20; offset];
        bytes.extend(magic);
        bytes.extend(filler);
        bytes
    };
    let mut dmg = filler.to_vec();
    dmg[512..516].copy_from_slice(b"koly");
    let lzma = [&b"\x5D\0\0\x80\0"[..], &[0xFF; 8], &filler].concat();
    for (kind, bytes) in [
        ("RAR", at(0, b"Rar!\x1A\x07\x01\0")),
        ("compress", at(0, b"\x1F\x9D\x90")),
        ("LZMA", lzma),
        ("cpio", at(0, b"070701")),
        ("LHA", at(2, b"-lh5-")),
        ("disk image", at(32769, b"CD001")),
        ("disk image", dmg),
        ("OneNote", at(0, b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D")),
        ("encrypted", at(0, b"-----BEGIN PGP MESSAGE-----\n")),
        (
            "encrypted",
            at(
                0,
                b"\x30\x82\x04\0\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07\x03\xA0",
            ),
        ),
        ("winmail.dat", at(0, b"\x78\x9F\x3E\x22\x01\0")),
        ("Access", at(0, b"\0\x01\0\0Standard ACE DB\0")),
        ("disk image", at(32769, b"BEA01")),
        ("RPM", at(0, b"\xED\xAB\xEE\xDB\x03\0")),
        ("LZ4", at(0, b"\x04\x22\x4D\x18")),
        ("ARJ", at(0, b"\x60\xEA\x2C\0")),
        ("Git", at(0, b"PACK\0\0\0\x02")),
        ("Parquet", at(0, b"PAR1")),
    ] {
        let found = reasons(&bytes);
        assert!(
            found.contains(kind) && found.contains("cannot be opened"),
            "{kind}: {found}"
        );
        let report = scan_bytes_dlp(&bytes, "", "a.dat", &DlpPolicy::preset_strict());
        assert!(report.blocked, "{kind}: {report:?}");
    }
    let ebcdic =
        b"\x4C\x6F\xA7\x94\x93\x6F\x6E\x4C\xA7\x6E\xE2\xC5\xC3\xD9\xC5\xE3\x4C\x61\xA7\x6E";
    let odd = zip(
        "",
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", ebcdic),
        ],
    );
    assert!(reasons(&odd).contains("character set"), "{}", reasons(&odd));
    let report = scan_bytes_dlp(&odd, "", "a.docx", &DlpPolicy::preset_strict());
    assert!(report.blocked, "{report:?}");
    let line = "hQEMA5vJ0m1kQm8OAQf/Zk3m2VnqWcJ0b1Yd8sX4rT7uP9eLgH5iK2oN6aQ".repeat(2);
    let enveloped = "MIIBHAYJKoZIhvcNAQcDoIIBDTCCAQkCAQAxgcUwgcICAQAwKzAmMRIwEAYD";
    let certificates = "MIIBHAYJKoZIhvcNAQcCoIIBDTCCAQkCAQExADALBgkqhkiG9w0BBwGgggEA";
    let email = |kind: &str, text: &str| {
        format!("From: a@example.com\r\nTo: b@example.com\r\nSubject: hello\r\nMIME-Version: 1.0\r\nContent-Type: {kind}\r\n\r\n{text}\r\n")
    };
    let pgp = format!(
        "-----BEGIN PGP MESSAGE-----\r\nVersion: 1\r\n\r\n{line}\r\n-----END PGP MESSAGE-----"
    );
    let quoted = pgp.replace("\r\n", "\r\n> ");
    let page = pgp.replace("\r\n", "<br>\r\n");
    for text in [
        email("text/plain", &pgp),
        email("text/plain", &format!("Hello,\r\n\r\n> {quoted}")),
        email("text/html", &format!("<p>Hello</p><pre>{page}</pre>")),
        format!("\n\nSee below.\n{pgp}"),
        format!("-----BEGIN AGE ENCRYPTED FILE-----\n{line}\n"),
        format!("Attached:\n-----BEGIN PKCS7-----\n{enveloped}\n-----END PKCS7-----\n"),
        "# secrets\n$ANSIBLE_VAULT;1.1;AES256\n6338\n".to_string(),
        "Hello\nU2FsdGVkX1+vupppZksvRf5pq5g5XjFRIipRkwB0K1Y=\n".to_string(),
    ] {
        let found = reasons(text.as_bytes());
        assert!(found.contains("encrypted message"), "{text}: {found}");
        let report = scan_bytes_dlp(text.as_bytes(), "", "a.txt", &DlpPolicy::preset_strict());
        assert!(report.blocked, "{text}: {report:?}");
    }
    for text in [
        "A message starts with -----BEGIN PGP MESSAGE----- and ends with -----END PGP MESSAGE-----."
            .to_string(),
        format!("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{line}\n"),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\n\nHello\n-----BEGIN PGP SIGNATURE-----\n\n{line}\n"),
        format!("-----BEGIN PKCS7-----\n{certificates}\n-----END PKCS7-----\n"),
    ] {
        assert_eq!(reasons(text.as_bytes()), "", "{text}");
    }
    for ordinary in [
        &b"Minutes of the meeting\n"[..],
        b"MZ\0\0 a program",
        &filler,
        b"\x5D is a bracket",
    ] {
        assert_eq!(reasons(ordinary), "", "{ordinary:?}");
    }
}
