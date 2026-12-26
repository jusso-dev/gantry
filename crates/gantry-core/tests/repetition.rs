//! A small file must not keep the server busy for long, whatever it repeats.
//!
//! Each of these shapes makes a program that searches from every start to the end of the file take
//! time that grows with the square of its size: minutes for some hundred kilobytes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use gantry_core::marking_detector::inspect_file_markings_and_keywords;
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::{CdrPolicy, DirectionalPolicy};
use gantry_services::cdr::protect_bytes;
use gantry_services::dlp::{scan_bytes_dlp, DlpPolicy};
use gantry_services::safe_text;

const SIZE: usize = 250_000;
/// Every shape takes less than a second on a laptop, without optimisation. Those that this is meant
/// to catch take over fifteen. The machines that check pull requests are four times slower.
const LIMIT: Duration = Duration::from_secs(14);

/// A file name, what comes first, what is repeated, and what comes last.
type Shape = (&'static str, &'static str, &'static str, &'static str);

const SHAPES: &[Shape] = &[
    ("a.txt", "", " ", ""),
    ("a.txt", "", "a-", ""),
    ("a.txt", "", "CAVEAT=C:", ""),
    ("a.txt", "", "SEC=TOP-", ""),
    ("a.txt", "", "S E C R E T ", ""),
    ("a.txt", "", "SECRET//", ""),
    ("a.txt", "", "//REL ", ""),
    ("a.txt", "", "4111 1111 1111 1111 ", ""),
    ("a.txt", "", "123 456 782 ", ""),
    ("a.txt", "", "GB82 WEST 1234 5698 7654 32 ", ""),
    ("a.txt", "", "a@b.co ", ""),
    ("a.txt", "", "http://", ""),
    ("a.txt", "", "data:;base64,QUJD ", ""),
    ("a.txt", "", "begin 644 a\n#0V%T\n`\nend\n", ""),
    ("a.txt", "", "-----BEGIN RSA PRIVATE KEY-----\n", ""),
    ("a.txt", "", "-----BEGIN PGP MESSAGE-----\n", ""),
    ("a.txt", "", "-----BEGIN PKCS7-----\nAAAA\n", ""),
    ("a.txt", "", "U2FsdGVkX1", ""),
    ("a.txt", "", "\u{1b}]", ""),
    ("a.txt", "", "a\u{200b}", ""),
    ("a.txt", "", "e\u{301}", ""),
    ("a.txt", "", "\u{202e}abc", ""),
    ("a.md", "", "[a](b) ", ""),
    ("a.md", "", "[", ""),
    ("a.md", "", "<a onx=1 ", ""),
    ("a.html", "<html>", "<", ""),
    ("a.html", "<html>", "<div>", ""),
    ("a.html", "<html>", "<!--", ""),
    ("a.html", "<html>", "<title><", ""),
    ("a.html", "<html>", "<b style=\"display:none\">x", ""),
    ("a.html", "<html><a ", "a=b ", ">"),
    ("a.html", "<html>", "&#83;", ""),
    ("a.html", "<html>", "<p class=a>", ""),
    ("a.html", "<html>", "<b><i class='a b'>", ""),
    ("a.html", "<html>", "<div></x>", ""),
    ("a.html", "<html>", "<td><tr>", ""),
    (
        "a.html",
        "<html><style>.a .a .a .a .a{color:red} p>p>p .b{top:0}</style>",
        "<p class=a><i class=b>x",
        "",
    ),
    (
        "a.svg",
        "<svg xmlns=\"http://www.w3.org/2000/svg\">",
        "<g/>",
        "</svg>",
    ),
    ("a.xml", "", "<a>", ""),
    ("a.xml", "<a>", "<!--x-->", "</a>"),
    ("a.json", "", "[", ""),
    ("a.json", "[", "151.20929999999999876,", "1]"),
    ("a.csv", "", "=1+1,b\n", ""),
    ("a.csv", "", "\"", ""),
    ("a.ics", "BEGIN:VCALENDAR\r\n", "BEGIN:VEVENT\r\n", ""),
    (
        "a.vcf",
        "",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:a\r\nN:a\r\nEND:VCARD\r\n",
        "",
    ),
    ("a.eml", "Subject: a", "\r\n b", "\r\n\r\nx"),
    ("a.eml", "Subject: ", "=?utf-8?B?QQ==?= ", "\r\n\r\nx"),
    (
        "a.eml",
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n",
        "--B\r\n\r\nx\r\n",
        "",
    ),
    ("a.eml", "", "Content-Type: message/rfc822\r\n\r\n", ""),
    ("a.rtf", "{\\rtf1 ", "{", ""),
    ("a.rtf", "{\\rtf1 ", "{\\*\\a ", ""),
    ("a.rtf", "{\\rtf1 ", "{\\f1\\fcharset204 x;}", ""),
    ("a.rtf", "{\\rtf1\\ansicpg932 ", "\\'82\\'a0", ""),
    ("a.rtf", "{\\rtf1 ", "\\trowd\\clcbpat1\\cellx9 a\\cell", ""),
    ("a.rtf", "{\\rtf1 ", "{\\object{\\*\\objdata 01}}", "}"),
    ("a.pdf", "%PDF-1.4\n", "1 0 obj\n", ""),
    ("a.pdf", "%PDF-1.4\n", "1 0 obj<</Length 1>>stream\n", ""),
    ("a.pdf", "%PDF-1.4\n1 0 obj", "<<", ""),
    ("a.pdf", "%PDF-1.4\n1 0 obj", "(", ""),
    (
        "a.pdf",
        "%PDF-1.4\n",
        "xref\n0 1\ntrailer<<>>\nstartxref\n9\n%%EOF\n",
        "",
    ),
    ("a.dat", "", "PK\u{3}\u{4}", ""),
    ("a.dat", "", "%PDF-1.4\n", ""),
];

#[test]
fn no_repetitive_file_takes_long() {
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let next = AtomicUsize::new(0);
    let slow: Vec<String> = std::thread::scope(|scope| {
        let work = || {
            let mut slow = Vec::new();
            while let Some((name, first, repeated, last)) =
                SHAPES.get(next.fetch_add(1, Ordering::Relaxed))
            {
                let middle = repeated.repeat(SIZE / repeated.len());
                let bytes = format!("{first}{middle}{last}").into_bytes();
                let mut check = |step: &str, run: &dyn Fn()| {
                    let started = Instant::now();
                    run();
                    if started.elapsed() > LIMIT {
                        let took = started.elapsed();
                        slow.push(format!("{step} of {repeated:?} in {name}: {took:?}"));
                    }
                };
                check("rebuilding", &|| {
                    protect_bytes(&bytes, "", name, &CdrPolicy::preset_default());
                });
                check("the text for an assistant", &|| {
                    let _ = safe_text(&bytes, name);
                });
                check("DLP", &|| {
                    scan_bytes_dlp(&bytes, "", name, &DlpPolicy::preset_strict());
                });
                check("marking inspection", &|| {
                    let policy = DirectionalPolicy::default();
                    inspect_file_markings_and_keywords(
                        &bytes, name, "OFFICIAL", "OFFICIAL", &policy, &markings,
                    );
                });
            }
            slow
        };
        let threads: Vec<_> = (0..4).map(|_| scope.spawn(work)).collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    assert!(slow.is_empty(), "{slow:#?}");
}

/// Pages, documents, and sheets that are not large, and would take long if everything in them was
/// compared with everything else.
#[test]
fn no_repetitive_document_takes_long() {
    use std::io::Write;
    let zip = |parts: &[(&str, String)]| {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, content) in parts {
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file(*name, options).unwrap();
            zip.write_all(content.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    };
    let pdf_with = |content: String, function: &str, widths: String| {
        use lopdf::{dictionary, Document, Object, Stream};
        let mut doc = Document::with_version("1.5");
        let font =
            dictionary! { "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica" };
        // A form that draws the next one several times, and so on.
        let form = dictionary! { "Subtype" => "Form" };
        let mut next = doc.add_object(Stream::new(form, b"BT (x) Tj ET".to_vec()));
        // Functions that are made of themselves.
        let circle = doc.new_object_id();
        let functions = vec![Object::Reference(circle); 1000];
        doc.objects
            .insert(circle, dictionary! { "Functions" => functions }.into());
        let widths = widths.split(' ').filter_map(|n| n.parse::<i64>().ok());
        let inner =
            doc.add_object(dictionary! { "W" => widths.map(Object::from).collect::<Vec<_>>() });
        let wide = dictionary! { "Type" => "Font", "Subtype" => "Type0", "DescendantFonts" => vec![inner.into()] };
        for _ in 0..7 {
            let forms = dictionary! { "XObject" => dictionary! { "X" => next } };
            let settings = dictionary! { "Subtype" => "Form", "Resources" => forms };
            next = doc.add_object(Stream::new(settings, b"/X Do ".repeat(40)));
        }
        let resources = dictionary! {
            "Font" => dictionary! { "F" => font, "W" => wide },
            "XObject" => dictionary! { "X" => next },
            "Shading" => dictionary! { "S" => dictionary! { "Function" => circle } },
        };
        let content = format!("{function} {content}");
        let content = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
        let pages = doc.new_object_id();
        let page = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages, "Contents" => content, "Resources" => resources,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        });
        let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
        doc.objects.insert(pages, Object::Dictionary(tree));
        let root = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        doc.trailer.set("Root", root);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    };
    let pdf = |content: String| pdf_with(content, "", String::new());
    let page = |css: String, body: String| format!("<html><style>{css}</style>{body}").into_bytes();
    let classes: String = (0..40_000).map(|n| format!("c{n} ")).collect();
    let rows = |cells: &str| -> String {
        (1..20_000)
            .map(|n| {
                format!(
                    "<row r=\"{n}\">{}</row>",
                    cells.replace('#', &n.to_string())
                )
            })
            .collect()
    };
    let sheet = |rows: String, rest: String| {
        let types = "<Types><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/></Types>";
        zip(&[
            ("[Content_Types].xml", types.into()),
            (
                "xl/workbook.xml",
                "<workbook><sheets><sheet name=\"a\" id=\"r\"/></sheets></workbook>".into(),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                "<R><Relationship Id=\"r\" Target=\"s.xml\"/></R>".into(),
            ),
            (
                "xl/sharedStrings.xml",
                format!(
                    "<sst><si><t>{}</t></si></sst>",
                    if rest == "long" {
                        "words ".repeat(200_000)
                    } else {
                        String::new()
                    }
                ),
            ),
            (
                "xl/s.xml",
                format!("<worksheet><sheetData>{rows}</sheetData>{rest}</worksheet>"),
            ),
        ])
    };
    let word = |body: String| {
        let types = "<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
        let styles: String = (1..20_000)
            .map(|n| {
                format!(
                    "<w:style w:styleId=\"s{n}\"><w:basedOn w:val=\"s{}\"/></w:style>",
                    n - 1
                )
            })
            .collect();
        zip(&[
            ("[Content_Types].xml", types.into()),
            (
                "word/document.xml",
                format!("<w:document xmlns:w=\"w\"><w:body>{body}"),
            ),
            (
                "word/styles.xml",
                format!("<w:styles xmlns:w=\"w\">{styles}</w:styles>"),
            ),
        ])
    };
    let text = "BT /F 9 Tf 9 9 Td (some words) Tj ET ";
    let files: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "many rules for many elements",
            "a.html",
            page(
                ".a{color:red}".repeat(15_000),
                "<p class=a>x".repeat(15_000),
            ),
        ),
        (
            "a long list of classes",
            "a.html",
            page(
                String::new(),
                format!("<div class='{classes}'>{}", "<i>x</i>".repeat(30_000)),
            ),
        ),
        (
            "a long selector",
            "a.html",
            page(
                format!("{} .z{{color:red}}", ".a ".repeat(20_000)),
                "<p class='a z'><b class=z>x".repeat(10_000),
            ),
        ),
        (
            "boxes and words",
            "a.pdf",
            pdf(format!("0 0 500 700 re f {text}").repeat(12_000)),
        ),
        (
            "clips in clips",
            "a.pdf",
            pdf(format!("0 0 500 700.1 re W n 1 1 400 600 re W n {text}").repeat(8_000)),
        ),
        (
            "a drawing over words",
            "a.pdf",
            pdf(format!(
                "{}9 w 0 0 m {}S",
                text.repeat(10_000),
                "9 9 l 300 400 l ".repeat(10_000)
            )),
        ),
        ("forms in forms", "a.pdf", pdf("/X Do ".repeat(100))),
        (
            "functions in functions",
            "a.pdf",
            pdf("/S sh ".repeat(20_000)),
        ),
        (
            "widths again and again",
            "a.pdf",
            pdf_with(
                text.to_string(),
                "BT /W 9 Tf (ab) Tj ET",
                "0 65535 1 ".repeat(20_000),
            ),
        ),
        (
            "the same long text in many cells",
            "a.xlsx",
            sheet(rows("<c r=\"A#\" t=\"s\"><v>0</v></c>"), "long".to_string()),
        ),
        (
            "merged cells",
            "a.xlsx",
            sheet(
                rows("<c r=\"B#\"><v>1</v></c>"),
                format!(
                    "<mergeCells>{}</mergeCells>",
                    "<mergeCell ref=\"A1:C90000\"/>".repeat(9_000)
                ),
            ),
        ),
        (
            "hidden columns",
            "a.xlsx",
            sheet(
                rows("<c r=\"B#\"><v>1</v></c>"),
                "<cols><col min=\"1\" max=\"99999999\" hidden=\"1\"/></cols>".repeat(9_000),
            ),
        ),
        (
            "paragraphs in paragraphs",
            "a.docx",
            word(
                "<w:p><w:pPr><w:pStyle w:val=\"s19999\"/></w:pPr><w:r><w:t>x</w:t></w:r>"
                    .repeat(20_000),
            ),
        ),
        (
            "tables in tables",
            "a.docx",
            word("<w:tbl><w:tr><w:tc>".repeat(20_000)),
        ),
    ];
    for (what, name, bytes) in files {
        let started = Instant::now();
        let _ = safe_text(&bytes, name);
        let took = started.elapsed();
        assert!(took < LIMIT, "{what} in {name}: {took:?}");
        println!("{what}: {took:?}");
    }
}
