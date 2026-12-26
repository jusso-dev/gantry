//! Pure-Rust EPUB 2/3 (OCF ZIP) Content Disarm & Reconstruction engine (`epub-cdr`).
//!
//! Enforces strict OCF container invariants (`mimetype` stored uncompressed first, Zip Slip &
//! zip-bomb bounds, no encrypted members), strips JavaScript files and dangerous script/XSS
//! constructs inside XHTML/HTML/SVG chapters via `html_svg::protect_html_svg`, re-encodes
//! embedded raster images via `image::protect_image`, removes PII metadata from `.opf` package
//! documents, and strips unsafe XML comments/DOCTYPEs from container/NCX/OPF XML.

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use gantry_identify::open_zip_validated;
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, ProcessingResultCode};
use quick_xml::events::Event;
use quick_xml::{Reader, Writer};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::html_svg::protect_html_svg;
use super::image::{detect_image_format, protect_image};
use super::{
    canonicalize_zip_rel_path, is_timed_out, is_zip_slip_path, largest_part, largest_total,
    make_item, media, sha256_hex, zip_has_trailing_after_eocd, ReportCollector,
    MIN_EXPANSION_FLOOR_BYTES,
};

const EPUB_MIME: &str = "application/epub+zip";

#[allow(clippy::too_many_arguments)]
fn fail_epub(
    collector: ReportCollector,
    policy: &CdrPolicy,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    orig_len: usize,
    original_sha256: &str,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    (
        collector.into_report(
            CdrOutcome::Disallowed,
            policy,
            "epub-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            EPUB_MIME.to_string(),
            orig_len,
            0,
            original_sha256,
            String::new(),
            "signature match",
            started,
            Vec::new(),
            None,
        ),
        None,
    )
}

fn is_dangerous_epub_asset(norm: &str) -> bool {
    const BAD_EXTS: &[&str] = &[
        ".js",
        ".mjs",
        ".cjs",
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".sh",
        ".swf",
        ".jar",
        ".class",
        ".wasm",
        ".msi",
        ".scr",
        ".hta",
        ".lnk",
        ".url",
        ".website",
        ".scf",
        ".library-ms",
        ".search-ms",
        ".searchconnector-ms",
        ".settingcontent-ms",
        ".appref-ms",
        ".chm",
        ".iqy",
        ".slk",
    ];
    BAD_EXTS.iter().any(|ext| norm.ends_with(ext))
}

/// Whether a book is made of files like this one: text, pictures, and fonts. Recordings are cleaned
/// before anybody asks.
fn is_known_epub_asset(norm: &str, data: &[u8]) -> bool {
    const TEXT: [&str; 13] = [
        ".xhtml", ".html", ".htm", ".svg", ".css", ".opf", ".ncx", ".xml", ".smil", ".pls",
        ".xpgt", ".txt", ".plist",
    ];
    const FONTS: [&[u8]; 6] = [b"\0\x01\0\0", b"OTTO", b"true", b"ttcf", b"wOFF", b"wOF2"];
    let is_text = || TEXT.iter().any(|ext| norm.ends_with(ext));
    norm == "mimetype"
        || detect_image_format(data, "").is_some()
        || FONTS.iter().any(|start| data.starts_with(start))
        || is_text() && !data.contains(&0)
}

fn sanitize_opf_xml(
    xml_bytes: &[u8],
    path: &str,
    stripped_assets: &BTreeSet<String>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Result<(Vec<u8>, bool), String> {
    let text = std::str::from_utf8(xml_bytes)
        .map_err(|e| format!("EPUB XML part '{path}' is not valid UTF-8: {e}"))?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(Cursor::new(Vec::with_capacity(xml_bytes.len())));

    let mut changed = false;
    let mut skip_depth = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let qname = e.name();
                let local = qname.local_name().as_ref().to_ascii_lowercase();

                if matches!(local.as_str(), "creator" | "contributor" | "publisher")
                    && collector.apply(
                        policy.ooxml.metadata,
                        2007,
                        "EPUB-META",
                        "ooxml.metadata",
                        format!("{path}/dc:{local}"),
                        format!("Stripped EPUB metadata element <{local}>"),
                        "low",
                    )
                {
                    skip_depth = 1;
                    changed = true;
                    continue;
                }
                if local == "meta" {
                    let is_pii_meta = e.attributes().flatten().any(|a| {
                        let k = a.key.local_name().as_ref().to_ascii_lowercase();
                        let v = a.value.as_ref().to_ascii_lowercase();
                        (k == "name" || k == "property")
                            && (v.contains("author")
                                || v.contains("creator")
                                || v.contains("generator")
                                || v.contains("sigil")
                                || v.contains("calibre"))
                    });
                    if is_pii_meta
                        && collector.apply(
                            policy.ooxml.metadata,
                            2007,
                            "EPUB-META",
                            "ooxml.metadata",
                            format!("{path}/meta"),
                            "Stripped EPUB author/generator <meta> property",
                            "low",
                        )
                    {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                if local == "item" {
                    let href_is_stripped = e.attributes().flatten().any(|a| {
                        let k = a.key.local_name().as_ref().to_ascii_lowercase();
                        let v = a.value.as_ref().to_ascii_lowercase();
                        (k == "href"
                            && (is_dangerous_epub_asset(&v)
                                || stripped_assets
                                    .iter()
                                    .any(|s| s.ends_with(&v) || v.ends_with(s))))
                            || (k == "media-type" && v.contains("javascript"))
                    });
                    if href_is_stripped {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                writer
                    .write_event(Event::Start(e.into_owned()))
                    .map_err(|err| format!("XML write error in '{path}': {err}"))?;
            }
            Ok(Event::Empty(e)) => {
                if skip_depth > 0 {
                    continue;
                }
                let qname = e.name();
                let local = qname.local_name().as_ref().to_ascii_lowercase();
                if local == "meta" {
                    let is_pii_meta = e.attributes().flatten().any(|a| {
                        let k = a.key.local_name().as_ref().to_ascii_lowercase();
                        let v = a.value.as_ref().to_ascii_lowercase();
                        (k == "name" || k == "property")
                            && (v.contains("author")
                                || v.contains("creator")
                                || v.contains("generator")
                                || v.contains("sigil")
                                || v.contains("calibre"))
                    });
                    if is_pii_meta
                        && collector.apply(
                            policy.ooxml.metadata,
                            2007,
                            "EPUB-META",
                            "ooxml.metadata",
                            format!("{path}/meta"),
                            "Stripped EPUB author/generator <meta/> property",
                            "low",
                        )
                    {
                        changed = true;
                        continue;
                    }
                }
                if local == "item" {
                    let href_is_stripped = e.attributes().flatten().any(|a| {
                        let k = a.key.local_name().as_ref().to_ascii_lowercase();
                        let v = a.value.as_ref().to_ascii_lowercase();
                        (k == "href"
                            && (is_dangerous_epub_asset(&v)
                                || stripped_assets
                                    .iter()
                                    .any(|s| s.ends_with(&v) || v.ends_with(s))))
                            || (k == "media-type" && v.contains("javascript"))
                    });
                    if href_is_stripped {
                        changed = true;
                        continue;
                    }
                }
                writer
                    .write_event(Event::Empty(e.into_owned()))
                    .map_err(|err| format!("XML write error in '{path}': {err}"))?;
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                writer
                    .write_event(Event::End(e.into_owned()))
                    .map_err(|err| format!("XML write error in '{path}': {err}"))?;
            }
            Ok(Event::DocType(_)) => {
                let _ = collector.apply(
                    policy.html_svg.xml_entities,
                    3005,
                    "EPUB-DOCTYPE",
                    "html.xml_entities",
                    path,
                    "Stripped XML DOCTYPE declaration inside EPUB metadata/container XML",
                    "high",
                );
                if collector.disallowed {
                    return Ok((Vec::new(), true));
                }
                changed = true;
            }
            Ok(Event::Comment(_)) => {
                changed = true;
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 {
                    writer
                        .write_event(ev.into_owned())
                        .map_err(|err| format!("XML write error in '{path}': {err}"))?;
                }
            }
            Err(err) => return Err(format!("Malformed XML in EPUB '{path}': {err}")),
        }
    }
    Ok((writer.into_inner().into_inner(), changed))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_epub_with_budget(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();

    if zip_has_trailing_after_eocd(bytes) {
        let _ = collector.apply(
            policy.archive.unsafe_entry_paths,
            5002,
            "EPUB-TRAILING",
            "epub.structure",
            safe_name,
            "Trailing polyglot bytes appended after EPUB ZIP EOCD stripped on rebuild",
            "high",
        );
        if collector.disallowed {
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }
    }

    let mut archive = match open_zip_validated(bytes) {
        Ok(a) => a,
        Err(err) => {
            collector.record_issue(
                2011,
                "EPUB-MALFORMED",
                "epub.structure",
                safe_name,
                format!("Invalid EPUB ZIP container: {err}"),
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }
    };

    if archive.len() > policy.sys.max_object_count {
        collector.record_issue(
            9004,
            "SYS-OBJLIMIT",
            "sys.limits",
            safe_name,
            format!(
                "EPUB entry count ({}) exceeds policy limit ({})",
                archive.len(),
                policy.sys.max_object_count
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return fail_epub(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            bytes.len(),
            original_sha256,
            started,
        );
    }

    let max_total = largest_total(policy);
    let max_ratio = policy.sys.max_expansion_ratio;
    let mut raw_entries: Vec<(String, String, Vec<u8>)> = Vec::with_capacity(archive.len());

    for i in 0..archive.len() {
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                "EPUB CDR timed out",
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }

        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(err) => {
                collector.record_issue(
                    2011,
                    "EPUB-MALFORMED",
                    "epub.structure",
                    safe_name,
                    format!("Failed to read EPUB entry #{i}: {err}"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
        };

        if entry.encrypted() {
            collector.record_issue(
                1011,
                "EPUB-ENCRYPTED",
                "epub.structure",
                safe_name,
                "Encrypted/DRM-protected EPUB entry blocked",
                "high",
                ProcessingResultCode::PasswordProtectedDocument,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }

        let name = match entry.name() {
            Ok(n) => n.to_string(),
            Err(err) => {
                collector.record_issue(
                    2011,
                    "EPUB-MALFORMED",
                    "epub.structure",
                    safe_name,
                    format!("Invalid UTF-8 entry name in EPUB: {err}"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
        };
        if entry.is_dir() {
            continue;
        }
        if is_zip_slip_path(&name) {
            collector.record_issue(
                5002,
                "EPUB-ZIPSLIP",
                "epub.structure",
                &name,
                format!("Unsafe path traversal entry '{name}' in EPUB blocked"),
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }

        let remaining = max_total.saturating_sub(*shared_uncompressed);
        let packed = entry.compressed_size().min(bytes.len() as u64);
        let max_part = largest_part(policy, packed);
        let read_cap = remaining.min(max_part).saturating_add(1);
        let mut buf = Vec::new();
        if entry.by_ref().take(read_cap).read_to_end(&mut buf).is_err() {
            collector.record_issue(
                2011,
                "EPUB-MALFORMED",
                "epub.structure",
                &name,
                format!("Failed to decompress EPUB entry '{name}'"),
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }
        *shared_uncompressed = shared_uncompressed.saturating_add(buf.len() as u64);
        if *shared_uncompressed > max_total || buf.len() as u64 > max_part {
            collector.record_issue(
                9003,
                "SYS-STREAMBOMB",
                "sys.limits",
                &name,
                "EPUB uncompressed stream exceeded safety limit",
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }
        if *shared_uncompressed > MIN_EXPANSION_FLOOR_BYTES {
            let ratio = (*shared_uncompressed as f64) / (bytes.len().max(1) as f64);
            if ratio > max_ratio {
                collector.record_issue(
                    9003,
                    "SYS-STREAMBOMB",
                    "sys.limits",
                    &name,
                    format!("EPUB expansion ratio ({ratio:.1}x) exceeded limit ({max_ratio:.1}x)"),
                    "high",
                    ProcessingResultCode::ExceededArchiveExpansionFactor,
                );
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
        }
        let norm = canonicalize_zip_rel_path(&name);
        raw_entries.push((name, norm, buf));
    }

    collector.object_count = raw_entries.len().max(1);
    let mut stripped_assets: BTreeSet<String> = BTreeSet::new();
    let mut unknown: BTreeSet<String> = BTreeSet::new();
    for (name, norm, data) in &mut raw_entries {
        if is_dangerous_epub_asset(norm) {
            stripped_assets.insert(norm.clone());
            continue;
        }
        match media::protect_part(data, name, policy, started, &mut collector) {
            Some(Some(cleaned)) => *data = cleaned,
            None if is_known_epub_asset(norm, data) => {}
            _ => {
                unknown.insert(norm.clone());
            }
        }
    }
    // The list of what is in the book leaves them out too.
    stripped_assets.extend(unknown.iter().cloned());

    let mut rebuilt_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(raw_entries.len());

    for (name, norm, data) in raw_entries {
        if norm == "mimetype" {
            rebuilt_entries.push(("mimetype".to_string(), EPUB_MIME.as_bytes().to_vec()));
            continue;
        }
        if unknown.contains(&norm) {
            collector.record_remedy(
                2011,
                "EPUB-NONSPEC",
                "epub.structure",
                &name,
                format!("Left out '{name}', which is nothing that a book is made of"),
                "medium",
            );
            continue;
        }
        if stripped_assets.contains(&norm) {
            let strip = collector.apply(
                policy.html_svg.scripts,
                3001,
                "EPUB-SCRIPT-ASSET",
                "html.scripts",
                &name,
                format!("Stripped active/executable asset '{name}' from EPUB"),
                "high",
            );
            if collector.disallowed {
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if !strip {
                rebuilt_entries.push((name, data));
            }
            continue;
        }

        // XHTML / HTML / SVG chapters -> delegate to html_svg CDR
        if norm.ends_with(".xhtml")
            || norm.ends_with(".html")
            || norm.ends_with(".htm")
            || norm.ends_with(".svg")
        {
            let is_svg = norm.ends_with(".svg");
            let sub_sha = sha256_hex(&data);
            let sub_ft = if is_svg { "image/svg" } else { "code/html" };
            let (sub_rep, sub_out) = protect_html_svg(
                &data,
                sub_ft,
                &name,
                &name,
                &sub_sha,
                is_svg,
                "epub member",
                policy,
                started,
            );
            if sub_rep.outcome == CdrOutcome::Disallowed {
                collector.record_issue(
                    3001,
                    "EPUB-CHAPTER-BLOCKED",
                    "html.scripts",
                    &name,
                    format!("EPUB chapter '{name}' blocked by HTML/SVG CDR policy"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if sub_rep.outcome == CdrOutcome::Sanitised {
                collector.modified = true;
                for item in sub_rep.sanitisation_items {
                    collector.push_sanitisation_item(item);
                }
                for item in sub_rep.remedy_items {
                    collector.push_remedy_item(item);
                }
            }
            rebuilt_entries.push((name, sub_out.unwrap_or(data)));
            continue;
        }

        // OPF / NCX / Container XML metadata & manifest cleanup
        if norm.ends_with(".opf") || norm.ends_with(".ncx") || norm.ends_with(".xml") {
            match sanitize_opf_xml(&data, &name, &stripped_assets, policy, &mut collector) {
                Ok((cleaned, changed)) => {
                    if collector.disallowed {
                        return fail_epub(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            bytes.len(),
                            original_sha256,
                            started,
                        );
                    }
                    if changed {
                        collector.modified = true;
                    }
                    rebuilt_entries.push((name, cleaned));
                }
                Err(err) => {
                    collector.record_issue(
                        2011,
                        "EPUB-MALFORMED",
                        "epub.structure",
                        &name,
                        err,
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    return fail_epub(
                        collector,
                        policy,
                        file_type,
                        original_filename,
                        safe_name,
                        bytes.len(),
                        original_sha256,
                        started,
                    );
                }
            }
            continue;
        }

        // Embedded raster images -> pixel-reencode via image CDR
        if let Some((img_fmt, det)) = detect_image_format(&data, "") {
            let sub_sha = sha256_hex(&data);
            let (img_rep, img_out) = protect_image(
                &data,
                img_fmt,
                det,
                img_fmt.mime(),
                &name,
                &name,
                &sub_sha,
                policy,
                started,
            );
            collector.note_allowed_qr_codes(&img_rep, &name);
            if img_rep.outcome == CdrOutcome::Disallowed {
                collector.record_issue(
                    4004,
                    "EPUB-IMG-BLOCKED",
                    "image.structure",
                    &name,
                    format!("Corrupt or disallowed image '{name}' inside EPUB"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
            if img_rep.outcome == CdrOutcome::Sanitised {
                collector.modified = true;
                for item in img_rep.sanitisation_items {
                    collector.push_sanitisation_item(item);
                }
                for item in img_rep.remedy_items {
                    collector.push_remedy_item(item);
                }
            }
            rebuilt_entries.push((name, img_out.unwrap_or(data)));
            continue;
        }

        // CSS stylesheets: strip `@import`, `javascript:`, and `expression(`
        if norm.ends_with(".css") {
            let css = String::from_utf8_lossy(&data);
            let lower = css.to_ascii_lowercase();
            if lower.contains("@import")
                || lower.contains("javascript:")
                || lower.contains("expression(")
            {
                let mut clean_lines = Vec::new();
                for line in css.lines() {
                    let ll = line.to_ascii_lowercase();
                    if ll.contains("@import")
                        || ll.contains("javascript:")
                        || ll.contains("expression(")
                    {
                        continue;
                    }
                    clean_lines.push(line);
                }
                let _ = collector.apply(
                    policy.html_svg.scripts,
                    3001,
                    "EPUB-CSS-ACTIVE",
                    "html.scripts",
                    &name,
                    format!("Stripped active/remote CSS directives from '{name}'"),
                    "medium",
                );
                if collector.disallowed {
                    return fail_epub(
                        collector,
                        policy,
                        file_type,
                        original_filename,
                        safe_name,
                        bytes.len(),
                        original_sha256,
                        started,
                    );
                }
                rebuilt_entries.push((name, clean_lines.join("\n").into_bytes()));
                continue;
            }
        }

        rebuilt_entries.push((name, data));
    }

    // Write clean OCF ZIP with `mimetype` stored uncompressed FIRST, then deterministic sorted entries
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let stored_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .last_modified_time(zip::DateTime::default());
        let deflate_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(zip::DateTime::default());

        let _ = zw.start_file("mimetype", stored_opts);
        let _ = zw.write_all(EPUB_MIME.as_bytes());

        rebuilt_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, data) in &rebuilt_entries {
            if canonicalize_zip_rel_path(name) == "mimetype" {
                continue;
            }
            if zw.start_file(name, deflate_opts).is_err() || zw.write_all(data).is_err() {
                collector.record_issue(
                    2011,
                    "EPUB-REBUILD-FAIL",
                    "epub.structure",
                    name,
                    "Failed to write rebuilt EPUB entry",
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return fail_epub(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    started,
                );
            }
        }
        if zw.finish().is_err() {
            collector.record_issue(
                2011,
                "EPUB-REBUILD-FAIL",
                "epub.structure",
                safe_name,
                "Failed to finalize rebuilt EPUB container",
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
            return fail_epub(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                started,
            );
        }
    }

    let out_bytes = out_cursor.into_inner();
    let outcome = if collector.modified {
        collector.push_remedy_item(make_item(
            2015,
            "EPUB-REBUILT",
            "epub.structure",
            safe_name,
            "Rebuilt clean EPUB OCF container",
            "low",
            "remedied",
            1,
        ));
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let out_sha = sha256_hex(&out_bytes);
    let report = collector.into_report(
        outcome,
        policy,
        "epub-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        EPUB_MIME.to_string(),
        bytes.len(),
        out_bytes.len(),
        original_sha256,
        out_sha,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, Some(out_bytes))
}
