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

const SIZE: usize = 250_000;
/// Every shape takes less than a second on a laptop, without optimisation. Those that this is meant
/// to catch take over fifteen.
const LIMIT: Duration = Duration::from_secs(8);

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
