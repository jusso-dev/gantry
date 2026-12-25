//! Regression tests for CDR bypasses and file-corruption bugs found by live adversarial review.
//! Each case is the smallest input that got through, or was damaged, before the fix.

use std::io::{Cursor, Read, Write};

use base64::Engine as _;
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::{collect_mime_leaves, protect_bytes, replace_mime_leaves};

fn cdr(name: &str, bytes: &[u8]) -> (CdrOutcome, Vec<u8>) {
    let (rep, out) = protect_bytes(bytes, "", name, &CdrPolicy::preset_default());
    (rep.outcome, out.unwrap_or_default())
}

fn text(name: &str, input: &str) -> String {
    String::from_utf8(cdr(name, input.as_bytes()).1).unwrap()
}

/// `html` without its quoted attribute values, which cannot hold live markup.
fn unquoted(html: &str) -> String {
    html.split('"').step_by(2).collect()
}

#[test]
fn html_that_browsers_parse_differently_cannot_hide_event_handlers() {
    const IMG: &str = "<img src=x onerror=alert(1)>";
    for hidden in [
        format!("<!-->{IMG}-->"),
        format!("<!--->{IMG}-->"),
        format!("<!-- --!>{IMG}-->"),
        format!("<![CDATA[>{IMG}]]>"),
        format!("<?xml >{IMG}?>"),
        format!("<!bogus >{IMG}>"),
        format!("<a\"b='>{IMG}'>"),
        format!("<title><a title=\"</title>{IMG}\"></title>"),
        format!("<textarea><a title=\"</textarea>{IMG}\"></textarea>"),
        format!("</a title='><b title=\"'>{IMG}\">"),
    ] {
        let out = text("a.html", &format!("<p>keep</p>{hidden}"));
        assert!(out.contains("<p>keep</p>"), "{hidden} -> {out}");
        assert!(!unquoted(&out).contains("onerror"), "{hidden} -> {out}");
        // The result must be stable, or a second pass would find something the first missed.
        assert_eq!(cdr("a.html", out.as_bytes()).0, CdrOutcome::Clean, "{out}");
    }
    // `<noscript>` is unwrapped, so its content has one reading whether or not scripting is on: here
    // the image is only text inside an attribute.
    let out = text(
        "a.html",
        &format!("<noscript><a title=\"</noscript>{IMG}\">x</a></noscript>"),
    );
    assert!(
        out.starts_with("<a title=\"") && out.ends_with("\">x</a>"),
        "{out}"
    );
    // An unfinished tag can only survive as visible text.
    let out = text("a.html", "<img src=x onerror=alert(1) <b>x</b>");
    assert!(out.starts_with("&lt;img"), "{out}");
}

#[test]
fn ordinary_html_text_is_not_rewritten() {
    let page = "<html><head><title>T &amp; x</title></head><body><!-- note --><p class=\"a\">JavaScript: The Good Parts, 1 < 2</p><img src=\"cid:logo\"></body></html>";
    assert_eq!(text("a.html", page), page);
}

#[test]
fn csv_handles_any_language_and_every_delimiter() {
    for csv in [
        "Numéro,Nom\n1,x\n",
        "名前,x\n1,2\n",
        "a,b\n\"-1,234.56\",+61 412 345 678\n",
    ] {
        let (outcome, out) = cdr("a.csv", csv.as_bytes());
        assert_eq!(outcome, CdrOutcome::Clean, "{csv}");
        assert_eq!(out, csv.as_bytes());
    }
    let out = text("a.csv", "a,b\n1;=cmd|' /C calc'!A0;,2\n");
    assert!(out.contains(";'=cmd"), "{out}");
    let out = text("a.csv", "a\n＝1+1\n");
    assert!(out.contains("'＝1+1"), "{out}");
    let (outcome, _) = cdr("a.csv", b"{\\rtf1\n=cmd|' /C calc'!A0\n}");
    assert_eq!(outcome, CdrOutcome::Disallowed);
}

#[test]
fn removing_rtf_tokens_cannot_assemble_an_object() {
    let rtf = r"{\rtf1 {\ob\dde ject\ob\dde jemb{\*\ob\dde jclass Package}{\*\ob\dde jdata 0105000002000000}}}";
    let out = text("a.rtf", rtf);
    assert!(!out.contains("\\obj"), "{out}");
}

#[test]
fn office_xml_is_refused_and_data_xml_keeps_its_content() {
    let word = br#"<?xml version="1.0"?><w:wordDocument xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml"><w:body/></w:wordDocument>"#;
    assert_eq!(cdr("invoice.xml", word).0, CdrOutcome::Disallowed);
    let xhtml = br#"<r xmlns:h="http://www.w3.org/1999/xhtml"><h:script>alert(1)</h:script></r>"#;
    assert_eq!(cdr("x.xml", xhtml).0, CdrOutcome::Disallowed);
    let out = text(
        "x.xml",
        "<d><v>caf&#233; &amp; &amp;</v><b>a</b> <i>b</i></d>",
    );
    assert!(out.contains("café &amp; &amp;"), "{out}");
    assert!(out.contains("</b> <i>"), "{out}");
}

#[test]
fn json_numbers_keep_every_digit() {
    let json = r#"{"id":12345678901234567890123,"s":"12345678901234567890123"}"#;
    assert_eq!(text("x.json", json), json);
}

#[test]
fn calendar_and_markdown_script_links_are_removed() {
    let head =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:Hi\r\n";
    let foot = "END:VEVENT\r\nEND:VCALENDAR\r\n";
    for line in [
        "DESCRIPTION;ALTREP=\"javascript:alert(1)\":x\r\n",
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nURL:javascript:alert(1)\r\nEND:VALARM\r\n",
    ] {
        let out = text("a.ics", &format!("{head}{line}{foot}"));
        assert!(
            out.contains("SUMMARY:Hi") && !out.contains("javascript"),
            "{out}"
        );
    }
    let out = text(
        "a.md",
        "# T\n\n<img src=x\nonerror=alert(1)>\n\n[x](javascript&colon;alert(1)) [ok](https://a.test)\n",
    );
    assert!(
        out.contains("&lt;img src=x\nonerror") && !out.contains("&colon;"),
        "{out}"
    );
    assert!(
        out.contains("# T") && out.contains("[ok](https://a.test)"),
        "{out}"
    );
}

fn mixed_mail(part: &[u8]) -> Vec<u8> {
    let mut m = b"From: a@x\r\nTo: b@y\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\n".to_vec();
    m.extend_from_slice(part);
    m.extend_from_slice(b"\r\n--B--\r\n");
    m
}

#[test]
fn email_attachments_cannot_hide_behind_labels_or_filename_forms() {
    let mut exe = b"MZ\x90\x00".to_vec();
    exe.extend_from_slice(&[0x55; 200]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&exe);
    let inline = mixed_mail(
        format!("Content-Type: text/plain; name=\"a.exe\"\r\nContent-Disposition: inline; filename=\"a.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}").as_bytes(),
    );
    let out = String::from_utf8(cdr("m.eml", &inline).1).unwrap();
    assert!(out.contains("hello") && !out.contains(&b64[..40]), "{out}");

    let two_names = mixed_mail(b"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"notes.txt\"; filename*=UTF-8''notes.url\r\n\r\n[InternetShortcut]\r\nURL=file://evil/x.exe");
    let out = String::from_utf8(cdr("m.eml", &two_names).1).unwrap();
    assert!(!out.contains("InternetShortcut"), "{out}");
}

#[test]
fn mime_walker_reaches_nested_parts_and_rebuilds_only_what_changed() {
    let nested = mixed_mail(b"Content-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.bin\r\n\r\nOLD\r\n--I--");
    let leaves = collect_mime_leaves(&nested).unwrap();
    assert_eq!(leaves.len(), 2);
    assert!(leaves[0].is_body_text);
    assert_eq!(leaves[1].name, "résumé.bin");
    assert_eq!(leaves[1].bytes, b"OLD");

    assert_eq!(
        replace_mime_leaves(&nested, &Default::default()).unwrap(),
        nested
    );
    let rebuilt = replace_mime_leaves(&nested, &[(1, b"NEW".to_vec().into())].into()).unwrap();
    let after = collect_mime_leaves(&rebuilt).unwrap();
    assert_eq!(after[0].bytes, leaves[0].bytes);
    assert_eq!(after[1].bytes, b"NEW");
    assert!(
        collect_mime_leaves(b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nx")
            .is_err()
    );
}

#[test]
fn tar_members_with_unicode_or_reserved_names_all_survive() {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, body) in [
        ("報告.txt", "one"),
        ("計画.txt", "two"),
        ("manifest.json", "[1]"),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, name, body.as_bytes()).unwrap();
    }
    let (_, out) = cdr("a.tar", &tar.into_inner().unwrap());
    let mut found = std::collections::BTreeMap::new();
    for e in tar::Archive::new(Cursor::new(&out)).entries().unwrap() {
        let mut e = e.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        let mut body = String::new();
        e.read_to_string(&mut body).unwrap();
        assert!(found.insert(name, body).is_none(), "duplicate output name");
    }
    assert_eq!(found["報告.txt"], "one");
    assert_eq!(found["計画.txt"], "two");
    assert_eq!(found["manifest (1).json"], "[1]");
    assert_eq!(cdr("a.tar", &out).0, CdrOutcome::Clean);
}

#[test]
fn multi_member_gzip_keeps_every_member() {
    let mut gz = Vec::new();
    for part in ["first\n", "second\n"] {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(part.as_bytes()).unwrap();
        gz.extend(e.finish().unwrap());
    }
    let (_, out) = cdr("c.txt.gz", &gz);
    let mut plain = String::new();
    flate2::read::MultiGzDecoder::new(Cursor::new(out))
        .read_to_string(&mut plain)
        .unwrap();
    assert_eq!(plain, "first\nsecond\n");
}

/// A one-image PDF, with `/Width` and `/Height` as given.
fn pdf_with_jpeg(jpeg: Vec<u8>, colour_space: &str, w: i64, h: i64) -> Vec<u8> {
    use lopdf::{dictionary, Document, Object, Stream};
    let mut doc = Document::with_version("1.5");
    let pages = doc.new_object_id();
    let image = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Image", "Width" => w, "Height" => h,
            "ColorSpace" => colour_space, "BitsPerComponent" => 8, "Filter" => "DCTDecode",
        },
        jpeg,
    ));
    let content = doc.add_object(Stream::new(
        dictionary! {},
        b"q 100 0 0 100 0 0 cm /I Do Q".to_vec(),
    ));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => content,
        "MediaBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
        "Resources" => dictionary! { "XObject" => dictionary! { "I" => image } },
    });
    doc.objects.insert(
        pages,
        Object::Dictionary(
            dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 },
        ),
    );
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", catalog);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
fn grayscale_scan_in_pdf_stays_grayscale() {
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new(&mut jpeg)
        .encode_image(&image::GrayImage::from_fn(16, 8, |x, _| {
            image::Luma([x as u8 * 16])
        }))
        .unwrap();
    let (outcome, out) = cdr("scan.pdf", &pdf_with_jpeg(jpeg, "DeviceGray", 16, 8));
    assert_ne!(outcome, CdrOutcome::Disallowed);
    let doc = lopdf::Document::load_mem(&out).unwrap();
    let img = doc
        .objects
        .values()
        .filter_map(|o| o.as_stream().ok())
        .find(|s| {
            s.dict
                .get(b"Subtype")
                .is_ok_and(|v| v.as_name().is_ok_and(|n| n == b"Image"))
        })
        .unwrap();
    let decoded = image::load_from_memory(&img.content).unwrap();
    assert_eq!(decoded.color(), image::ColorType::L8);
    assert_eq!((decoded.width(), decoded.height()), (16, 8));
}

#[test]
fn unknown_ole2_container_is_not_called_clean() {
    let mut cfb = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    cfb.create_stream("/Custom")
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let bytes = cfb.into_inner().into_inner();
    let (outcome, out) = cdr("setup.msi", &bytes);
    assert!(matches!(
        outcome,
        CdrOutcome::Unsupported | CdrOutcome::Disallowed
    ));
    assert!(out.is_empty());
}

#[test]
fn empty_archive_members_are_kept_and_odd_input_does_not_panic() {
    let mut zw = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in [("pkg/empty.txt", ""), ("pkg/readme.txt", "hi")] {
        zw.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(body.as_bytes()).unwrap();
    }
    let (_, out) = cdr("p.zip", &zw.finish().unwrap().into_inner());
    let names: Vec<String> = zip::ZipArchive::new(Cursor::new(out))
        .unwrap()
        .file_names()
        .map(|n| n.unwrap().into_owned())
        .collect();
    assert!(names.contains(&"pkg/empty.txt".to_string()), "{names:?}");

    assert!(text("a.html", "<p>x</p><?é ><b>y</b>").contains("<b>y</b>"));
    let open_alarm =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nEND:VCALENDAR\r\n";
    assert_eq!(
        cdr("a.ics", open_alarm.as_bytes()).0,
        CdrOutcome::Disallowed
    );
}

#[test]
fn a_terminal_gets_no_codes_from_text_tables_or_xml() {
    const CODES: &str =
        "\u{1b}]0;owned\u{7}\u{1b}[2J\u{1b}[31mred\u{1b}[0m \u{202e}abc\u{202c} z\u{200b}z\u{c}";
    for (name, before, after) in [
        ("a.txt", "x ", " y\n"),
        ("a.csv", "name,note\r\nx,", "\r\n"),
        ("a.tsv", "name\tnote\r\nx\t", "\r\n"),
        // It looks like a page, but its name still opens it as text.
        ("a.log", "<body>", "</body>\n"),
        ("b.txt", "<script>x</script>", "<b>y</b>\n"),
    ] {
        let out = text(name, &format!("{before}{CODES}{after}"));
        assert!(out.contains("red abc zz"), "{name} -> {out:?}");
        assert!(!out.contains("owned") && !out.contains("[2J"), "{name}");
        assert_eq!(cdr(name, out.as_bytes()).0, CdrOutcome::Clean, "{name}");
    }
    // The standard forbids them, so no program that keeps to it can read such a file.
    for bad in ["a\u{1b}[2Jb", "a&#27;[2Jb"] {
        let page = format!("<?xml version=\"1.0\"?><a b=\"{bad}\">x</a>");
        assert_eq!(cdr("a.xml", page.as_bytes()).0, CdrOutcome::Disallowed);
        let page = format!("<?xml version=\"1.0\"?><a>{bad}</a>");
        assert_eq!(cdr("a.xml", page.as_bytes()).0, CdrOutcome::Disallowed);
    }
    let tabs = cdr("a.xml", b"<a b=\"1\">x\ty\nz</a>");
    assert_ne!(tabs.0, CdrOutcome::Disallowed);
}

#[test]
fn what_a_control_character_hides_in_a_table_is_found() {
    // Without the character, this is a formula, and the other is a script.
    let out = text("a.csv", "a,b\r\n1,\u{1b}=cmd|' /C calc'!A0\r\n");
    assert!(!out.contains(",=cmd"), "{out:?}");
    let page = "a,b\r\n1,<scr\u{1}ipt>alert(1)</script>\r\n";
    assert_eq!(cdr("a.csv", page.as_bytes()).0, CdrOutcome::Disallowed);
}

#[test]
fn a_terminal_code_without_an_end_takes_nothing_with_it() {
    for name in ["a.txt", "a.csv"] {
        let out = text(
            name,
            "one,two\n1,\u{1b}]0;title\n3,\u{1b}[31\n5,\u{1b}\n7,8\n",
        );
        assert_eq!(out, "one,two\n1,0;title\n3,\n5,\n7,8\n", "{name}");
    }
}

#[test]
fn names_in_archives_do_not_show_as_others() {
    // The second shows as "invoiceexe.txt" in most programs, and the third is written in Hebrew.
    const NAMES: [&str; 3] = [
        "a/plan.txt",
        "a/invoice\u{202e}txt.exe.txt",
        "\u{5d3}\u{5d5}\u{5d7}.txt",
    ];
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut tar = tar::Builder::new(Vec::new());
    let mut seven = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for name in NAMES {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"hello\n").unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(6);
        header.set_mode(0o644);
        tar.append_data(&mut header, name, &b"hello\n"[..]).unwrap();
        let entry = sevenz_rust2::ArchiveEntry::new_file(name);
        seven
            .push_archive_entry(entry, Some(&b"hello\n"[..]))
            .unwrap();
    }
    let zip = cdr("a.zip", &zip.finish().unwrap().into_inner());
    let tar = cdr("a.tar", &tar.into_inner().unwrap());
    let seven = cdr("a.7z", &seven.finish().unwrap().into_inner());

    let in_zip: Vec<String> = zip::ZipArchive::new(Cursor::new(&zip.1))
        .unwrap()
        .file_names()
        .map(|n| n.unwrap().into_owned())
        .collect();
    let in_tar: Vec<String> = tar::Archive::new(&tar.1[..])
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_str().unwrap().to_string())
        .collect();
    let in_seven: Vec<String> = sevenz_rust2::Archive::read(&mut Cursor::new(&seven.1), &"".into())
        .unwrap()
        .files
        .iter()
        .map(|f| f.name().to_string())
        .collect();
    for (names, outcome) in [(in_zip, zip.0), (in_tar, tar.0), (in_seven, seven.0)] {
        assert_eq!(outcome, CdrOutcome::Sanitised, "{names:?}");
        assert!(!names.concat().contains('\u{202e}'), "{names:?}");
        for kept in ["a/plan.txt", "a/invoicetxt.exe.txt", NAMES[2]] {
            assert!(names.iter().any(|n| n == kept), "{names:?}");
        }
    }
}

#[test]
fn names_of_attachments_do_not_show_as_others() {
    let encoded = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let word = format!("=?utf-8?B?{}?=", encoded("b\u{202e}txt.exe.txt"));
    for (name, filename, shown) in [
        (
            "; name=\"a.txt\"".to_string(),
            "; filename*=utf-8''a%E2%80%AEtxt.exe.txt".to_string(),
            "atxt.exe.txt",
        ),
        // The two are the same without the character, and mail programs show either.
        (
            format!("; name=\"{word}\""),
            "; filename=\"btxt.exe.txt\"".to_string(),
            "btxt.exe.txt",
        ),
    ] {
        let mail = format!(
            "From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
             --b\r\nContent-Type: text/plain{name}\r\nContent-Disposition: attachment{filename}\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
            encoded("hello\n")
        );
        let (outcome, out) = cdr("a.eml", mail.as_bytes());
        assert_eq!(outcome, CdrOutcome::Sanitised);
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("%E2%80%AE") && !out.contains(&word), "{out}");
        assert_eq!(out.matches(shown).count(), 2, "{out}");
        assert_eq!(cdr("a.eml", out.as_bytes()).0, CdrOutcome::Clean);
    }
}
