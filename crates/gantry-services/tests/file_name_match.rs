//! A file is only released when the engine that cleaned it suits what the file name opens as.
//!
//! The recipient's computer picks a program from the name, so the content or the declared type must
//! never decide on their own which engine is good enough.

use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::{collect_mime_leaves, protect_bytes};

const EMAIL: &str = "From: a@example.com\r\nSubject: hello\r\nTo: b@example.com\r\n\r\n";

/// Harmless content that each engine accepts, with the type a sender could declare for it.
fn disguises() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let command = "echo gantry-test\r\n";
    vec![
        (
            "email",
            "document/email",
            format!("{EMAIL}{command}").into_bytes(),
        ),
        (
            "rtf",
            "document/rtf",
            format!("{{\\rtf1\\ansi {command}}}").into_bytes(),
        ),
        (
            "calendar",
            "text/calendar",
            format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//EN\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20260101T000000Z\r\nSUMMARY:{command}END:VEVENT\r\nEND:VCALENDAR\r\n").into_bytes(),
        ),
        (
            "contact",
            "text/vcard",
            format!("BEGIN:VCARD\r\nVERSION:3.0\r\nN:x;y;;;\r\nFN:{command}END:VCARD\r\n").into_bytes(),
        ),
        ("web page", "code/html", command.as_bytes().to_vec()),
        ("web page text", "code/html", format!("<html><body>{command}</body></html>").into_bytes()),
        (
            "svg",
            "image/svg",
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\"><text>{command}</text></svg>").into_bytes(),
        ),
        ("csv", "text/csv", command.as_bytes().to_vec()),
        ("markdown", "text/markdown", command.as_bytes().to_vec()),
        ("json", "application/json", b"{\"a\":\"<script>1</script>\"}".to_vec()),
        ("xml", "application/xml", b"<?xml version=\"1.0\"?><a>1</a>".to_vec()),
    ]
}

fn released(bytes: &[u8], file_type: &str, name: &str, policy: &CdrPolicy) -> Option<String> {
    let (report, out) = protect_bytes(bytes, file_type, name, policy);
    let delivered = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
    if !delivered {
        assert!(
            out.is_none(),
            "{name}: refused, but the bytes were still returned"
        );
    }
    delivered.then_some(report.engine)
}

#[test]
fn a_file_that_runs_code_is_never_released_whatever_it_looks_like() {
    let names = [
        "a.bat",
        "a.cmd",
        "a.js",
        "a.jse",
        "a.vbs",
        "a.ps1",
        "a.hta",
        "a.wsf",
        "a.sh",
        "a.py",
        "a.lnk",
        "a.url",
        "a.reg",
        "a.exe",
        "a.iqy",
        "a.slk",
        "a.msc",
        "a.settingcontent-ms",
        "A.BAT",
        "a.bat.",
        "a.bat ",
        "a.bat. .",
        "a.hta\u{200b}",
        "a.txt.bat",
        "a.bat::$DATA",
        "a.unheardof",
    ];
    let mut leaks = Vec::new();
    for policy in [CdrPolicy::preset_default(), CdrPolicy::preset_strict()] {
        for name in names {
            for (disguise, declared, bytes) in disguises() {
                for file_type in [declared, "", "unknown", "text/plain"] {
                    if let Some(engine) = released(&bytes, file_type, name, &policy) {
                        leaks.push(format!(
                            "{name:?} as {disguise} (type {file_type:?}, policy {}) released by {engine}",
                            policy.name
                        ));
                    }
                }
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "{} leaks:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

/// Each page runs a script in a browser unless it is cleaned as HTML. All of them were run in
/// Chromium after cleaning, before and after the fix.
#[test]
fn a_web_page_is_cleaned_as_a_web_page_even_when_it_contains_svg_or_looks_like_an_email() {
    let run = "document.title='x'";
    let pages = [
        format!("{EMAIL}<script>{run}</script>"),
        format!("{{\\rtf1 <script>{run}</script>}}"),
        format!("BEGIN:VCALENDAR\r\n<script>{run}</script>"),
        format!("<html><body><svg></svg><![CDATA[><script>{run}</script>]]></body></html>"),
        format!("<svg></svg><![CDATA[><img src=x onerror=\"{run}\">]]>"),
        format!("<svg onload=<!--&#10;{run}>"),
        format!("<body><svg><circle/></svg><img src=x onerror=<!--&#10;{run}>"),
    ];
    for policy in [CdrPolicy::preset_default(), CdrPolicy::preset_strict()] {
        for name in ["a.html", "a.htm", "a.xhtml", "a.shtml", "A.HTML", "a.html."] {
            for file_type in ["", "code/html", "image/svg", "document/email", "text/plain"] {
                for page in &pages {
                    let (report, out) = protect_bytes(page.as_bytes(), file_type, name, &policy);
                    if report.outcome == CdrOutcome::Disallowed {
                        continue;
                    }
                    assert_eq!(report.mime, "text/html", "{name} {file_type} {page}");
                    let text = String::from_utf8(out.expect("released bytes")).unwrap();
                    assert!(!text.contains(run), "{name} {file_type}: {page} -> {text}");
                }
            }
        }
    }
}

#[test]
fn files_whose_name_and_content_agree_are_still_cleaned() {
    let policy = CdrPolicy::preset_default();
    let samples = disguises();
    let sample = |kind: &str| {
        let (_, file_type, bytes) = samples.iter().find(|(k, _, _)| *k == kind).unwrap();
        (*file_type, bytes.as_slice())
    };
    for (kind, name) in [
        ("email", "a.eml"),
        ("email", "a.txt"),
        ("email", "Re: plan v1.2"),
        ("rtf", "a.rtf"),
        ("rtf", "a.doc"),
        ("calendar", "invite.ics"),
        ("contact", "person.vcf"),
        ("web page text", "a.html"),
        ("web page text", "download.php"),
        ("svg", "a.svg"),
        ("csv", "a.csv"),
        ("csv", "export.xls"),
        ("markdown", "README.md"),
        ("json", "a.json"),
        ("xml", "a.xml"),
    ] {
        let (file_type, bytes) = sample(kind);
        assert!(
            released(bytes, file_type, name, &policy).is_some(),
            "{kind} named {name} should still be released"
        );
    }
}

#[test]
fn a_disguised_attachment_is_not_delivered() {
    let policy = CdrPolicy::preset_default();
    for (name, declared) in [
        ("a.bat", "message/rfc822"),
        ("a.html", "message/rfc822"),
        ("a.html", "image/svg+xml"),
        ("a.sct", "text/csv"),
    ] {
        let message = format!(
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {declared}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n{EMAIL}<script>gantry-test</script>\r\n--B--\r\n"
        );
        let (_, out) = protect_bytes(message.as_bytes(), "document/email", "m.eml", &policy);
        let Some(out) = out else { continue };
        for leaf in collect_mime_leaves(&out).unwrap() {
            let text = String::from_utf8_lossy(&leaf.bytes);
            assert!(
                !text.contains("<script>") || leaf.name.ends_with(".eml") || leaf.is_body_text,
                "{name} as {declared}: {} still holds {text}",
                leaf.name
            );
        }
        let text = String::from_utf8_lossy(&out);
        assert!(
            !text.contains(&format!("filename=\"{name}\"")) || !text.contains("<script>"),
            "{name} as {declared}: {text}"
        );
    }
}

#[test]
fn an_attached_message_named_after_its_subject_opens_as_a_message() {
    let message = format!(
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822; name=\"Fwd plan.xlsx\"\r\n\r\n{EMAIL}hello\r\n--B--\r\n"
    );
    let policy = CdrPolicy::preset_default();
    let (report, out) = protect_bytes(message.as_bytes(), "document/email", "m.eml", &policy);
    let out = out.unwrap_or_else(|| panic!("blocked: {:?}", report.issue_items));
    let text = String::from_utf8(out.clone()).unwrap();
    assert!(text.contains("\"Fwd plan.xlsx.eml\""), "{text}");
    let (_, again) = protect_bytes(&out, "document/email", "m.eml", &policy);
    assert_eq!(again.unwrap(), out, "a second pass changes nothing");
}

#[test]
fn a_disguised_archive_member_is_not_delivered() {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for name in ["a.sct", "a.html", "ok.eml"] {
        zip.start_file(name, options).unwrap();
        zip.write_all(format!("{EMAIL}<script>gantry-test</script>").as_bytes())
            .unwrap();
    }
    let bytes = zip.finish().unwrap().into_inner();
    let policy = CdrPolicy::preset_default();
    let (_, out) = protect_bytes(&bytes, "archive/zip", "a.zip", &policy);
    let Some(out) = out else { return };
    let mut rebuilt = zip::ZipArchive::new(std::io::Cursor::new(out)).unwrap();
    for i in 0..rebuilt.len() {
        let mut member = rebuilt.by_index(i).unwrap();
        let name = member.name().unwrap().to_string();
        let mut text = String::new();
        std::io::Read::read_to_string(&mut member, &mut text).unwrap();
        assert!(
            !text.contains("<script>") || name == "ok.eml",
            "{name} still holds {text}"
        );
    }
}

/// The email gateway inspects these leaves, so a page that claims to be a message must be one.
#[test]
fn the_email_gateway_sees_a_misnamed_message_as_a_file() {
    for (name, seen_as) in [
        ("a.html", "a.html"),
        ("a.bat", "a.bat"),
        ("a.eml", "body.txt"),
    ] {
        let message = format!(
            "From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822; name=\"{name}\"\r\n\r\n{EMAIL}x\r\n--B--\r\n"
        );
        let leaves = collect_mime_leaves(message.as_bytes()).unwrap();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].name, seen_as);
    }
}

#[test]
fn an_unfinished_processing_instruction_does_not_crash_the_svg_engine() {
    let policy = CdrPolicy::preset_default();
    for text in [
        "<?\u{25a};",
        "<svg/><?\u{25a}",
        "<?",
        "<??>",
        "<svg><?a\u{25a}?></svg>",
    ] {
        for name in ["a.svg", "a.xml", "a.html"] {
            protect_bytes(text.as_bytes(), "", name, &policy);
        }
    }
}

#[test]
fn quotes_inside_an_attachment_name_do_not_hide_what_it_is() {
    let policy = CdrPolicy::preset_default();
    for name in ["a.b\"at\"", "\"a.b\\\"at\"", "\"a\".bat"] {
        let message = format!(
            "From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename={name}\r\n\r\n{EMAIL}echo gantry-test\r\n--B--\r\n"
        );
        let (_, out) = protect_bytes(message.as_bytes(), "document/email", "m.eml", &policy);
        let text = String::from_utf8(out.unwrap_or_default()).unwrap();
        assert!(!text.contains("gantry-test"), "{name}: {text}");
    }
}

/// Mail programs that carry on after the end marker would show a part that nobody checked.
#[test]
fn a_message_that_hides_a_part_after_its_end_marker_is_refused() {
    let policy = CdrPolicy::preset_default();
    let part = "Content-Type: text/html\r\n\r\n<script>gantry-test</script>\r\n";
    let plain = "Content-Type: text/plain\r\n\r\nhi\r\n";
    let head = "From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n";
    for body in [
        format!("--B\r\n{plain}--B--\r\n--B\r\n{part}--B--\r\n"),
        format!("--B\r\r\n{part}--B\r\n{plain}--B--\r\n"),
        format!("--B\r\n{plain}--B--\x0b\r\n--B\r\n{part}--B--\r\n"),
        format!("--B\r.\n{part}--B\r\n{plain}--B--\r\n"),
        format!("note\r--B\n{part}--B\r\n{plain}--B--\r\n"),
        format!("--B x\r\n{part}--B\r\n{plain}--B--\r\n"),
        format!("--B\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{plain}--B--\r\n--B\r\n{part}--B--\r\n"),
    ] {
        let message = format!("{head}{body}");
        let (_, out) = protect_bytes(message.as_bytes(), "document/email", "m.eml", &policy);
        assert!(out.is_none(), "{body:?}");
        assert!(collect_mime_leaves(message.as_bytes()).is_err(), "{body:?}");
    }
    // A longer boundary that starts the same way, text after the end, and a doubled end marker are
    // all found in ordinary mail.
    for body in [
        format!("--B\r\nContent-Type: multipart/mixed; boundary=B1\r\n\r\n--B1\r\n{plain}--B1--\r\n\r\n--B--\r\n"),
        format!("--B\r\n{plain}--B--\r\nSent to the list.\r\n"),
        format!("--B\r\n{plain}--B--\r\n--B--\r\n"),
    ] {
        let message = format!("{head}{body}");
        let (_, out) = protect_bytes(message.as_bytes(), "document/email", "m.eml", &policy);
        assert!(out.is_some(), "{body:?}");
    }
}

/// Many files hold plain text under another name, and most mail systems send some of them.
#[test]
fn plain_text_is_released_under_names_that_only_show_it() {
    let policy = CdrPolicy::preset_default();
    let text = b"key: value\n";
    for name in [
        "a.txt",
        "a.LOG",
        "a.yaml",
        "a.yml",
        "a.toml",
        "a.conf",
        "a.cfg",
        "a.srt",
        "a.vtt",
        "a.rst",
        "a.patch",
        "a.asc",
        "README",
        "Notes v1.2",
    ] {
        let engine = released(text, "text/plain", name, &policy);
        assert_eq!(engine.as_deref(), Some("text-cdr"), "{name}");
    }
    for (name, engine) in [
        ("a.txt", "text-cdr"),
        ("a.log", "text-cdr"),
        ("a.json", "json-cdr"),
        ("map.geojson", "json-cdr"),
        ("site.webmanifest", "json-cdr"),
        ("payload.bin", "json-cdr"),
        ("README", "json-cdr"),
    ] {
        let found = released(b"{\"a\":[1,2]}", "code/json", name, &policy);
        assert_eq!(found.as_deref(), Some(engine), "{name}");
    }
    // Windows acts on these, or there is no telling what opens them.
    for name in [
        "a.ini",
        "a.inf",
        "a.reg",
        "a.url",
        "a.scf",
        "a.nfo",
        "a.tex",
        "a.xyz",
        "a.yaml.bat",
        "a.bat:a.txt",
        "desktop.ini",
    ] {
        assert_eq!(released(text, "text/plain", name, &policy), None, "{name}");
    }
    for file_type in [
        "code/shell",
        "executable/windows",
        "application/octet-stream",
    ] {
        assert_eq!(
            released(text, file_type, "README", &policy),
            None,
            "{file_type}"
        );
    }

    let email = |kind: &str, body: &str| {
        format!("From: a@example.com\r\nTo: b@example.com\r\nSubject: hello\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n\r\nHello\r\n--X\r\nContent-Type: {kind}\r\n\r\n{body}\r\n--X--\r\n")
    };
    let status = "Reporting-MTA: dns; mail.example.com\r\n\r\nAction: failed\r\nStatus: 5.1.1";
    let signature = "-----BEGIN PGP SIGNATURE-----\r\n\r\niQEz\r\n-----END PGP SIGNATURE-----";
    for (kind, body, is_released) in [
        ("message/delivery-status", status, true),
        ("message/disposition-notification", status, true),
        ("text/rfc822-headers", "Subject: hello", true),
        ("application/pgp-signature", signature, true),
        (
            "application/pgp-signature; name=\"signature.asc\"",
            signature,
            true,
        ),
        ("text/markdown", "# Hello", true),
        ("text/scriptlet", "hello", false),
        ("text/x-python", "print(1)", false),
        (
            "message/external-body; access-type=URL; URL=\"http://example.com/a\"",
            "Content-Type: text/plain",
            false,
        ),
    ] {
        let message = email(kind, body).into_bytes();
        let engine = released(&message, "document/email", "a.eml", &policy);
        assert_eq!(engine.is_some(), is_released, "{kind}");
    }
}

/// Excel, Notepad and many reporting systems save text in UTF-16 or Windows-1252.
#[test]
fn text_from_windows_programs_is_released_as_utf_8() {
    let policy = CdrPolicy::preset_default();
    let western = |text: &str| -> Vec<u8> { text.chars().map(|c| c as u8).collect() };
    let wide = |text: &str| -> Vec<u8> {
        let text = format!("\u{feff}{text}");
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    };
    // The mark at the start is what makes Excel and browsers read what follows as UTF-8.
    for (name, from, to) in [
        (
            "a.txt",
            "Zo\u{eb} at the caf\u{e9}",
            "\u{feff}Zo\u{eb} at the caf\u{e9}",
        ),
        (
            "a.csv",
            "Name,City\nZo\u{eb},Bonn\nAnna,=1+1\n",
            "\u{feff}Name,City\nZo\u{eb},Bonn\nAnna,'=1+1\n",
        ),
        (
            "a.html",
            "<html><body><p onclick=\"a()\">Zo\u{eb}</p></body></html>",
            "\u{feff}<html><body><p>Zo\u{eb}</p></body></html>",
        ),
        (
            "a.xml",
            "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?><a>Zo\u{eb}</a>",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>Zo\u{eb}</a>",
        ),
        (
            "a.json",
            "{\"name\":\"Zo\u{eb}\"}",
            "{\"name\":\"Zo\u{eb}\"}",
        ),
        (
            "a.svg",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><text onclick=\"a()\">Zo\u{eb}</text></svg>",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>Zo\u{eb}</text></svg>",
        ),
    ] {
        for bytes in [western(from), wide(from)] {
            let (report, out) = protect_bytes(&bytes, "text/plain", name, &policy);
            let out = String::from_utf8(out.unwrap_or_default()).unwrap();
            assert_eq!(out, to, "{name}: {report:?}");
            assert_eq!(report.outcome, CdrOutcome::Sanitised, "{name}");
            assert_eq!(report.original_size, bytes.len(), "{name}");
            assert!(
                report.remedy_items.iter().any(|i| i.code == "TXT-ENCODING"),
                "{name}"
            );
            let (again, second) = protect_bytes(out.as_bytes(), "text/plain", name, &policy);
            assert_eq!(second.as_deref(), Some(out.as_bytes()), "{name}: {again:?}");
        }
    }
    // Cyrillic in Windows-1251 would come out as other letters.
    let (report, out) = protect_bytes(
        b"\xCF\xF0\xE8\xE2\xE5\xF2 hello",
        "text/plain",
        "a.txt",
        &policy,
    );
    assert!(
        out.is_none() && report.outcome == CdrOutcome::Disallowed,
        "{report:?}"
    );
}

/// In ISO-2022-JP, which a browser may guess or be told to use, an escape character makes it read
/// quotes as part of a letter. Here `onerror` is then an attribute, and script runs.
#[test]
fn control_characters_do_not_reach_a_browser() {
    let policy = CdrPolicy::preset_default();
    let trick = "<html><body><img alt=\"\u{1b}$B\">a\u{1b}(B<img alt=\" src=x onerror=x() \">\u{e}\u{f}\u{7f}\t</body></html>";
    let email = format!("From: a@example.com\r\nSubject: a\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{trick}\r\n");
    for (name, kind, bytes) in [
        ("a.html", "code/html", trick.to_string()),
        ("a.txt", "code/html", trick.to_string()),
        ("a.eml", "document/email", email),
    ] {
        let (report, out) = protect_bytes(bytes.as_bytes(), kind, name, &policy);
        let out = String::from_utf8(out.unwrap_or_default()).unwrap();
        assert_eq!(report.outcome, CdrOutcome::Sanitised, "{name}");
        assert!(out.contains("<img alt=\"$B\">a(B<img"), "{name}: {out:?}");
        assert!(
            !out.contains(['\u{1b}', '\u{e}', '\u{f}', '\u{7f}']),
            "{name}: {out:?}"
        );
        assert!(out.contains('\t'), "{name}: {out:?}");
    }
}

/// Taking control characters out of text can leave a web page, which then needs cleaning as one.
#[test]
fn text_that_becomes_a_page_is_cleaned_as_a_page() {
    let policy = CdrPolicy::preset_default();
    for hidden in [
        "a <scr\0ipt>x()</script><b>b</b>",
        "a <scr\u{1b}[0mipt>x()</script><b>b</b>",
        "<ht\u{200b}ml><img src=x onerror=x()></html>",
        "a <sv\0g onload=x()></svg>",
        "a <\0a href='javascript:x()'>b</a>",
    ] {
        let email = format!("From: a@example.com\r\nSubject: a\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=a.txt\r\n\r\n{hidden}\r\n");
        for (name, bytes) in [("a.txt", hidden), ("README", hidden), ("a.eml", &email)] {
            let (report, out) = protect_bytes(bytes.as_bytes(), "text/plain", name, &policy);
            assert_eq!(
                report.outcome,
                CdrOutcome::Sanitised,
                "{name} {hidden:?}: {report:?}"
            );
            assert_eq!(report.original_size, bytes.len());
            let out = out.unwrap();
            for leaf in collect_mime_leaves(&out).unwrap_or_default() {
                let text = String::from_utf8_lossy(&leaf.bytes).into_owned();
                assert!(!text.contains("x()"), "{name} {hidden:?}: {text}");
            }
            let text = String::from_utf8_lossy(&out);
            assert!(!text.contains("x()"), "{name} {hidden:?}: {text}");
            let (again, second) = protect_bytes(&out, "text/plain", name, &policy);
            assert_eq!(second, Some(out), "{name} {hidden:?}: {again:?}");
        }
    }
}
