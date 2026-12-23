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
    assert!(text.contains("Fwd_plan.xlsx.eml"), "{text}");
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
