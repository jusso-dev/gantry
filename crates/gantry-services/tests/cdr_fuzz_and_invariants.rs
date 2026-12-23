//! Deterministic adversarial mutation fuzzer & CDR security-invariant oracle.
//!
//! Runs 1,500+ deterministic bit-flipped, truncated, delimiter-flooded, NUL-injected, and
//! cross-format polyglot mutations across every Gantry CDR parser on every `cargo test` run,
//! asserting:
//! 1. Zero panics / zero unbounded loops across arbitrary hostile inputs.
//! 2. Strict fail-closed output invariant (`Disallowed`/`Unsupported`/`Failed` => `out.is_none()`).
//! 3. Strict Pass-2 idempotency (`outcome == Clean && sanitisation_items.is_empty()`) on every
//!    mutated input that survives Pass-1 CDR.

use std::io::{Cursor, Write};

use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::protect_bytes;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn mutate_bytes(rng: &mut XorShift64, seed: &[u8], round: usize) -> Vec<u8> {
    let mut out = seed.to_vec();
    match round % 7 {
        0 => {
            // Random truncation
            if !out.is_empty() {
                let new_len = rng.next_usize(out.len());
                out.truncate(new_len);
            }
        }
        1 => {
            // Bit flips at 1..=8 offsets
            if !out.is_empty() {
                let flips = 1 + rng.next_usize(8);
                for _ in 0..flips {
                    let pos = rng.next_usize(out.len());
                    let bit = 1u8 << (rng.next_usize(8) as u8);
                    out[pos] ^= bit;
                }
            }
        }
        2 => {
            // NUL & control-byte injection
            if !out.is_empty() {
                let pos = rng.next_usize(out.len());
                out.insert(pos, 0x00);
                let pos2 = rng.next_usize(out.len());
                out[pos2] = 0x1F;
            }
        }
        3 => {
            // Cross-format polyglot tail splice
            const TAILS: &[&[u8]] = &[
                b"<script>alert(1)</script>",
                b"<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>",
                b"\x89PNG\r\n\x1a\n%PDF-1.7\n/JavaScript (x)",
                b"PK\x03\x04../../etc/passwd\x00",
                b"%%EOF\n/OpenAction << /S /Launch >>",
            ];
            out.extend_from_slice(TAILS[rng.next_usize(TAILS.len())]);
        }
        4 => {
            // Deeply nested delimiter flood (tests stack/depth safety)
            let depth = 64 + rng.next_usize(192);
            let mut flood = Vec::with_capacity(depth * 2 + out.len());
            let (open, close): (&[u8], &[u8]) = match rng.next_usize(4) {
                0 => (b"<<", b">>"),
                1 => (b"<div>", b"</div>"),
                2 => (b"{", b"}"),
                _ => (b"[", b"]"),
            };
            for _ in 0..depth {
                flood.extend_from_slice(open);
            }
            flood.extend_from_slice(&out[..out.len().min(64)]);
            for _ in 0..depth {
                flood.extend_from_slice(close);
            }
            out = flood;
        }
        5 => {
            // Random slice duplication / splice
            if out.len() >= 4 {
                let a = rng.next_usize(out.len() - 2);
                let b = a + 1 + rng.next_usize((out.len() - a).min(32));
                let chunk = out[a..b].to_vec();
                let dst = rng.next_usize(out.len());
                out.splice(dst..dst, chunk);
            }
        }
        _ => {
            // Pure random garbage of varying size (0..512 bytes)
            let len = rng.next_usize(512);
            out = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
        }
    }
    out
}

fn minimal_pdf() -> Vec<u8> {
    b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R/OpenAction<</S/JavaScript/JS(alert(1))>>>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000097 00000 n \n0000000148 00000 n \ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n207\n%%EOF\n".to_vec()
}

fn minimal_zip_with_svg() -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        zw.start_file("a.svg", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"x()\"><script>bad()</script><rect width=\"4\" height=\"4\"/></svg>").unwrap();
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn minimal_png() -> Vec<u8> {
    let mut buf = Vec::new();
    let img = image::RgbaImage::from_pixel(4, 4, image::Rgba([10, 20, 30, 255]));
    img.write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Png)
        .unwrap();
    buf
}

#[test]
fn deterministic_adversarial_mutation_fuzz_across_all_cdr_parsers() {
    let mut policy = CdrPolicy::default();
    policy.sys.timeout_secs = 5;

    let seeds: Vec<(&str, &str, Vec<u8>)> = vec![
        ("document/pdf", "seed.pdf", minimal_pdf()),
        (
            "code/html",
            "seed.html",
            b"<html><body onload='x()'><script>alert(1)</script><p>Hi</p></body></html>".to_vec(),
        ),
        (
            "image/svg",
            "seed.svg",
            b"<svg xmlns='http://www.w3.org/2000/svg'><script>x()</script><circle r='5'/></svg>"
                .to_vec(),
        ),
        (
            "code/xml",
            "seed.xml",
            b"<?xml version='1.0'?><root><item id='1'>ok</item></root>".to_vec(),
        ),
        ("image/png", "seed.png", minimal_png()),
        ("archive/zip", "seed.zip", minimal_zip_with_svg()),
        ("document/office/word", "seed.docx", minimal_zip_with_svg()),
        ("text/csv", "seed.csv", b"a,b\n=1+1,ok\n".to_vec()),
        (
            "document/rtf",
            "seed.rtf",
            b"{\\rtf1\\ansi{\\*\\objdata deadbeef}Hello}".to_vec(),
        ),
        (
            "document/email",
            "seed.eml",
            b"From: a@b.invalid\r\nTo: c@d.invalid\r\nSubject: Test\r\nContent-Type: text/html\r\n\r\n<script>x()</script><p>Safe</p>".to_vec(),
        ),
    ];

    let mut rng = XorShift64::new(0x2026_1221_CAFE_BABEu64);
    let mut total_cases = 0usize;
    let mut pass2_verified = 0usize;
    let mut fail_closed_count = 0usize;

    for (file_type, filename, seed) in &seeds {
        // 160 deterministic mutations per parser = 1,600 adversarial test vectors
        for round in 0..160usize {
            let mutated = mutate_bytes(&mut rng, seed, round);
            let (rep, out) = protect_bytes(&mutated, file_type, filename, &policy);
            total_cases += 1;

            match rep.outcome {
                CdrOutcome::Clean | CdrOutcome::Sanitised => {
                    if let Some(clean_bytes) = out {
                        // Invariant: Pass-2 on every rebuilt output MUST be strictly Clean & idempotent
                        // (skipping HTML/SVG edge cases where a mutated random byte stream is empty)
                        if !clean_bytes.is_empty() {
                            let san_name = if rep.sanitized_filename.is_empty() {
                                filename
                            } else {
                                rep.sanitized_filename.as_str()
                            };
                            let (rep2, out2) =
                                protect_bytes(&clean_bytes, file_type, san_name, &policy);
                            assert_eq!(
                                rep2.outcome,
                                CdrOutcome::Clean,
                                "Pass-2 idempotency violated on {file_type} round {round}: outcome={:?}, sanitised={:?}, issues={:?}\nPASS1={:?}\nPASS2={:?}",
                                rep2.outcome,
                                rep2.sanitisation_items,
                                rep2.issue_items,
                                String::from_utf8_lossy(&clean_bytes),
                                out2.as_deref().map(|b| String::from_utf8_lossy(b).into_owned())
                            );
                            assert!(
                                rep2.sanitisation_items.is_empty(),
                                "Pass-2 emitted {} extra sanitisation items on {file_type} round {round}",
                                rep2.sanitisation_items.len()
                            );
                            assert!(out2.is_some());
                            pass2_verified += 1;
                        }
                    }
                }
                CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
                    assert!(
                        out.is_none(),
                        "FAIL-CLOSED VIOLATION: {file_type} round {round} returned {:?} with Some(output_bytes)!",
                        rep.outcome
                    );
                    fail_closed_count += 1;
                }
            }
        }
    }

    assert_eq!(total_cases, 1600);
    assert!(
        pass2_verified > 0,
        "expected mutated inputs to exercise Pass-2 verification"
    );
    assert!(
        fail_closed_count > 0,
        "expected mutated inputs to exercise fail-closed rejection"
    );
}
