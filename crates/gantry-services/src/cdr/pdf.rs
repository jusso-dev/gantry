use std::collections::BTreeSet;
use std::io::Cursor;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use lopdf::{Dictionary, Document, Object, ObjectId};

use super::{is_timed_out, make_item, sha256_hex, ReportCollector};

const MAX_PDF_DICT_OR_ARRAY_LEN: usize = 50_000;
const MAX_PDF_DEPTH: usize = 64;

pub(crate) fn find_pdf_header(bytes: &[u8]) -> Option<usize> {
    let limit = bytes.len().min(1024);
    bytes[..limit].windows(5).position(|w| w == b"%PDF-")
}

fn find_trailing_after_eof(bytes: &[u8]) -> Option<(usize, usize)> {
    let last_eof = bytes.windows(5).rposition(|w| w == b"%%EOF")?;
    let eof_end = last_eof + 5;
    let tail = &bytes[eof_end..];
    if tail
        .iter()
        .any(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C))
    {
        Some((eof_end, tail.len()))
    } else {
        None
    }
}

fn count_pdf_eof(bytes: &[u8]) -> usize {
    bytes.windows(5).filter(|w| *w == b"%%EOF").count()
}

fn raw_contains_encrypt_token(bytes: &[u8]) -> bool {
    for (is_stream, seg) in split_pdf_segments(bytes) {
        if is_stream {
            continue;
        }
        let mut i = 0;
        while i < seg.len() {
            if seg[i] == b'%' {
                while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                    i += 1;
                }
                continue;
            }
            if seg[i] == b'(' {
                i = skip_pdf_literal_string(seg, i);
                continue;
            }
            if seg[i] == b'/' {
                let start = i + 1;
                let mut j = start;
                while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                    j += 1;
                }
                let (decoded, _) = decode_pdf_name_bytes(&seg[start..j]);
                if decoded == b"Encrypt" {
                    return true;
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_pdf(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    detection_method: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();

    let mut working = if let Some(offset) = find_pdf_header(bytes) {
        if offset > 0 {
            collector.record_remedy(
                1012,
                "PDF-POLYGLOT",
                "pdf.structure",
                "pdf/header",
                format!("Stripped {offset} leading polyglot bytes before %PDF- header"),
                "medium",
            );
            &bytes[offset..]
        } else {
            bytes
        }
    } else {
        bytes
    };

    if let Some((eof_end, trailing_len)) = find_trailing_after_eof(working) {
        collector.record_remedy(
            1012,
            "PDF-POLYGLOT",
            "pdf.structure",
            "pdf/eof",
            format!("Stripped {trailing_len} trailing polyglot byte(s) after final %%EOF"),
            "high",
        );
        working = &working[..eof_end];
    }

    if working.starts_with(b"%PDF-") {
        let ver_end = working
            .iter()
            .take(16)
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or_else(|| working.len().min(8));
        let header_line = String::from_utf8_lossy(&working[..ver_end]);
        collector.content_items.push(make_item(
            1010,
            "PDF-HEADER",
            "pdf.structure",
            "pdf/header",
            format!("Detected PDF document header '{header_line}'"),
            "low",
            "inspected",
            1,
        ));
    }

    // Encrypted PDF check (`1011`) before object loading
    if raw_contains_encrypt_token(working) {
        collector.record_issue(
            1011,
            "PDF-ENCRYPTED",
            "pdf.structure",
            "pdf/trailer/Encrypt",
            "Encrypted or password-protected PDF blocked",
            "high",
            ProcessingResultCode::PasswordProtectedDocument,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    // Primary path: True PDF object-graph rebuilder via `lopdf`
    if let Ok(mut doc) = Document::load_mem(working) {
        return protect_pdf_lopdf(
            &mut doc,
            working,
            bytes,
            file_type,
            original_filename,
            safe_name,
            original_sha256,
            detection_method,
            policy,
            started,
            collector,
        );
    }

    // Malformed PDF fallback: lexical structural sanitizer (`1012`)
    protect_pdf_lexical_fallback(
        working,
        bytes,
        file_type,
        original_filename,
        safe_name,
        original_sha256,
        detection_method,
        policy,
        started,
        collector,
    )
}

#[allow(clippy::too_many_arguments)]
fn protect_pdf_lopdf(
    doc: &mut Document,
    working: &[u8],
    original_bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    detection_method: &str,
    policy: &CdrPolicy,
    started: Instant,
    mut collector: ReportCollector,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        collector.record_issue(
            1011,
            "PDF-ENCRYPTED",
            "pdf.structure",
            "pdf/trailer/Encrypt",
            "Encrypted or password-protected PDF blocked",
            "high",
            ProcessingResultCode::PasswordProtectedDocument,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                original_bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    collector.object_count = doc.objects.len().max(1);
    if doc.objects.len() > policy.sys.max_object_count {
        collector.record_issue(
            9004,
            "SYS-OBJLIMIT",
            "sys.limits",
            safe_name,
            format!(
                "PDF object count ({}) exceeds policy limit ({})",
                doc.objects.len(),
                policy.sys.max_object_count
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                original_bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    // 1. Trailer /Info (`1007`)
    if doc.trailer.has(b"Info")
        && collector.apply(
            policy.pdf.metadata,
            1007,
            "PDF-META",
            "pdf.metadata",
            "pdf/trailer/Info",
            "PDF document information metadata dictionary (/Info)",
            "medium",
        )
    {
        doc.trailer.remove(b"Info");
    }

    // Pre-scan for image XObject IDs and FileAttachment annotation IDs so we can clean references cleanly
    let mut image_obj_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut stripped_annot_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut stream_count = 0usize;

    let obj_ids: Vec<ObjectId> = doc.objects.keys().copied().collect();
    for id in &obj_ids {
        if let Some(obj) = doc.objects.get(id) {
            if let Object::Stream(stream) = obj {
                stream_count += 1;
                let stream_len = stream.content.len() as u64;
                if stream_len > policy.sys.max_stream_bytes {
                    let _ = collector.apply(
                        policy.pdf.value_outside_reasonable_limits,
                        1013,
                        "PDF-LIMIT",
                        "pdf.value_outside_reasonable_limits",
                        format!("pdf/obj/{}_{}", id.0, id.1),
                        format!(
                            "PDF stream size ({stream_len} bytes) exceeds limit ({})",
                            policy.sys.max_stream_bytes
                        ),
                        "medium",
                    );
                }
                if is_name_eq(stream.dict.get(b"Subtype").ok(), b"Image") {
                    image_obj_ids.insert(*id);
                }
            }
            if let Some(dict) = object_dict(obj) {
                if is_name_eq(dict.get(b"Subtype").ok(), b"FileAttachment")
                    && policy.pdf.embedded_files == PolicyAction::Sanitise
                {
                    stripped_annot_ids.insert(*id);
                }
                if matches!(
                    dict.get(b"Subtype").ok(),
                    Some(Object::Name(n))
                        if matches!(
                            n.as_slice(),
                            b"RichMedia" | b"Screen" | b"Movie" | b"Sound" | b"3D"
                        )
                ) && policy.pdf.actions == PolicyAction::Sanitise
                {
                    stripped_annot_ids.insert(*id);
                }
            }
        }
    }

    if stream_count > 0 {
        collector.content_items.push(make_item(
            1010,
            "PDF-STREAMS",
            "pdf.structure",
            "pdf/streams",
            format!("Inspected {stream_count} PDF object stream(s)"),
            "low",
            "inspected",
            stream_count as u32,
        ));
    }

    // Evaluate embedded images (`1009`)
    let mut strip_images = false;
    for img_id in &image_obj_ids {
        if collector.apply(
            policy.pdf.embedded_images,
            1009,
            "PDF-IMAGE",
            "pdf.embedded_images",
            format!("pdf/obj/{}_{}", img_id.0, img_id.1),
            "Embedded PDF image XObject (/Subtype /Image)",
            "medium",
        ) {
            strip_images = true;
        }
    }

    // 2. Walk every PDF object dictionary & array and enforce all switches
    for id in obj_ids {
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("PDF CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "pdf-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    "application/pdf".to_string(),
                    original_bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    detection_method,
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }

        if let Some(mut obj) = doc.objects.remove(&id) {
            let loc = format!("pdf/obj/{}_{}", id.0, id.1);
            sanitize_lopdf_object(
                &mut obj,
                &loc,
                policy,
                &image_obj_ids,
                strip_images,
                &stripped_annot_ids,
                0,
                &mut collector,
            );
            doc.objects.insert(id, obj);
            if collector.disallowed {
                break;
            }
        }
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                original_bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    // 3. Prune unreachable objects (transitive reachability from trailer), strip unpacked /ObjStm,
    //    and strip incremental updates (`1010`)
    let has_incremental = count_pdf_eof(working) > 1 || doc.trailer.has(b"Prev");
    let (pruned, ref_depth_overflow) = prune_unreachable_objects(doc);
    if ref_depth_overflow {
        collector.record_issue(
            1013,
            "PDF-DEPTH",
            "pdf.structure",
            "pdf/nesting",
            format!("PDF object nesting depth exceeded safety limit ({MAX_PDF_DEPTH})"),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                original_bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }
    if !pruned.is_empty() || has_incremental {
        collector.record_remedy(
            1010,
            "PDF-PRUNE",
            "pdf.structure",
            "pdf/xref",
            format!(
                "Pruned {} unreachable PDF object(s){} and rebuilt clean xref table",
                pruned.len(),
                if has_incremental {
                    " and stripped incremental updates"
                } else {
                    ""
                }
            ),
            "low",
        );
    }

    if !collector.modified {
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                original_bytes.len(),
                original_bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            Some(original_bytes.to_vec()),
        );
    }

    // Clean stale incremental trailer keys before writing fresh single-xref PDF
    doc.trailer.remove(b"Prev");
    doc.trailer.remove(b"XRefStm");
    doc.renumber_objects();

    let mut out_cursor = Cursor::new(Vec::new());
    if doc.save_to(&mut out_cursor).is_err() {
        // Fallback if lopdf serialization fails on an unusual stream
        return protect_pdf_lexical_fallback(
            working,
            original_bytes,
            file_type,
            original_filename,
            safe_name,
            original_sha256,
            detection_method,
            policy,
            started,
            collector,
        );
    }

    let out_bytes = out_cursor.into_inner();
    let sanitized_sha256 = sha256_hex(&out_bytes);
    let report = collector.into_report(
        CdrOutcome::Sanitised,
        policy,
        "pdf-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        "application/pdf".to_string(),
        original_bytes.len(),
        out_bytes.len(),
        original_sha256,
        sanitized_sha256,
        detection_method,
        started,
        Vec::new(),
        None,
    );
    (report, Some(out_bytes))
}

fn object_dict(obj: &Object) -> Option<&Dictionary> {
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Stream(s) => Some(&s.dict),
        _ => None,
    }
}

fn collect_object_refs(obj: &Object, queue: &mut Vec<ObjectId>, depth: usize, overflow: &mut bool) {
    if depth > MAX_PDF_DEPTH {
        *overflow = true;
        return;
    }
    match obj {
        Object::Reference(id) => queue.push(*id),
        Object::Array(arr) => {
            for item in arr {
                collect_object_refs(item, queue, depth + 1, overflow);
                if *overflow {
                    return;
                }
            }
        }
        Object::Dictionary(dict) => {
            for (_, v) in dict.iter() {
                collect_object_refs(v, queue, depth + 1, overflow);
                if *overflow {
                    return;
                }
            }
        }
        Object::Stream(stream) => {
            for (_, v) in stream.dict.iter() {
                collect_object_refs(v, queue, depth + 1, overflow);
                if *overflow {
                    return;
                }
            }
        }
        _ => {}
    }
}

/// Remove every PDF object not transitively reachable from the document trailer,
/// as well as `/ObjStm` streams already unpacked into `doc.objects`.
fn prune_unreachable_objects(doc: &mut Document) -> (Vec<ObjectId>, bool) {
    let mut visited: BTreeSet<ObjectId> = BTreeSet::new();
    let mut queue: Vec<ObjectId> = Vec::new();
    let mut overflow = false;
    for (_, v) in doc.trailer.iter() {
        collect_object_refs(v, &mut queue, 0, &mut overflow);
    }
    while let Some(id) = queue.pop() {
        if overflow {
            break;
        }
        if visited.insert(id) {
            if let Some(obj) = doc.objects.get(&id) {
                collect_object_refs(obj, &mut queue, 0, &mut overflow);
            }
        }
    }
    let to_remove: Vec<ObjectId> = doc
        .objects
        .iter()
        .filter_map(|(id, obj)| {
            // Always strip unpacked /ObjStm containers so raw compressed objects cannot linger
            if obj
                .type_name()
                .map(|name| name == b"ObjStm")
                .unwrap_or(false)
            {
                return Some(*id);
            }
            if visited.contains(id) {
                return None;
            }
            if obj
                .type_name()
                .map(|name| matches!(name, b"XRef" | b"Linearized"))
                .unwrap_or(false)
            {
                return None;
            }
            Some(*id)
        })
        .collect();
    for id in &to_remove {
        doc.objects.remove(id);
    }
    (to_remove, overflow)
}

fn is_name_eq(obj: Option<&Object>, expected: &[u8]) -> bool {
    matches!(obj, Some(Object::Name(n)) if n.as_slice() == expected)
}

#[allow(clippy::too_many_arguments)]
fn sanitize_lopdf_object(
    obj: &mut Object,
    loc: &str,
    policy: &CdrPolicy,
    image_obj_ids: &BTreeSet<ObjectId>,
    strip_images: bool,
    stripped_annot_ids: &BTreeSet<ObjectId>,
    depth: usize,
    collector: &mut ReportCollector,
) {
    if depth > MAX_PDF_DEPTH {
        collector.record_issue(
            1013,
            "PDF-DEPTH",
            "pdf.structure",
            loc,
            format!("PDF object nesting depth exceeded maximum ({MAX_PDF_DEPTH})"),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return;
    }
    match obj {
        Object::Dictionary(dict) => {
            sanitize_lopdf_dict(
                dict,
                loc,
                policy,
                image_obj_ids,
                strip_images,
                stripped_annot_ids,
                depth + 1,
                collector,
            );
        }
        Object::Stream(stream) => {
            // External stream file references (/F, /FFilter, /FDecodeParms) on stream dicts
            for key in [
                b"F".as_slice(),
                b"FFilter".as_slice(),
                b"FDecodeParms".as_slice(),
            ] {
                if stream.dict.has(key)
                    && collector.apply(
                        policy.pdf.embedded_files,
                        1004,
                        "PDF-EXTSTREAM",
                        "pdf.embedded_files",
                        format!("{loc}/{}", String::from_utf8_lossy(key)),
                        format!(
                            "External PDF stream reference (/{})",
                            String::from_utf8_lossy(key)
                        ),
                        "high",
                    )
                {
                    stream.dict.remove(key);
                }
            }
            sanitize_lopdf_dict(
                &mut stream.dict,
                loc,
                policy,
                image_obj_ids,
                strip_images,
                stripped_annot_ids,
                depth + 1,
                collector,
            );
        }
        Object::Array(arr) => {
            if arr.len() > MAX_PDF_DICT_OR_ARRAY_LEN {
                let _ = collector.apply(
                    policy.pdf.value_outside_reasonable_limits,
                    1013,
                    "PDF-LIMIT",
                    "pdf.value_outside_reasonable_limits",
                    loc,
                    format!("PDF array length ({}) exceeds safety limit", arr.len()),
                    "medium",
                );
            }
            for item in arr.iter_mut() {
                sanitize_lopdf_object(
                    item,
                    loc,
                    policy,
                    image_obj_ids,
                    strip_images,
                    stripped_annot_ids,
                    depth + 1,
                    collector,
                );
                if collector.disallowed {
                    return;
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn sanitize_lopdf_dict(
    dict: &mut Dictionary,
    loc: &str,
    policy: &CdrPolicy,
    image_obj_ids: &BTreeSet<ObjectId>,
    strip_images: bool,
    stripped_annot_ids: &BTreeSet<ObjectId>,
    depth: usize,
    collector: &mut ReportCollector,
) {
    if depth > MAX_PDF_DEPTH {
        collector.record_issue(
            1013,
            "PDF-DEPTH",
            "pdf.structure",
            loc,
            format!("PDF dictionary nesting depth exceeded maximum ({MAX_PDF_DEPTH})"),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return;
    }
    if dict.len() > MAX_PDF_DICT_OR_ARRAY_LEN {
        let _ = collector.apply(
            policy.pdf.value_outside_reasonable_limits,
            1013,
            "PDF-LIMIT",
            "pdf.value_outside_reasonable_limits",
            loc,
            format!("PDF dictionary size ({}) exceeds safety limit", dict.len()),
            "medium",
        );
    }

    // First recurse into all child values so nested constructs (e.g. /OpenAction << /S /JavaScript /JS ... >>)
    // are ALWAYS inspected against their specific policies before any parent key is dropped!
    let keys: Vec<Vec<u8>> = dict.iter().map(|(k, _)| k.clone()).collect();
    for k in &keys {
        if let Ok(val) = dict.get_mut(k) {
            let child_loc = format!("{loc}/{}", String::from_utf8_lossy(k));
            sanitize_lopdf_object(
                val,
                &child_loc,
                policy,
                image_obj_ids,
                strip_images,
                stripped_annot_ids,
                depth + 1,
                collector,
            );
            if collector.disallowed {
                return;
            }
        }
    }

    // Check if this dictionary is a Digital Signature object or signature field (`1008`)
    let is_sig_dict = is_name_eq(dict.get(b"Type").ok(), b"Sig")
        || is_name_eq(dict.get(b"FT").ok(), b"Sig")
        || dict.has(b"ByteRange");
    if is_sig_dict {
        // Honor AcroForm + Signature matrix:
        // - If digital_signatures == Disallow -> Disallow
        // - If digital_signatures == Sanitise -> strip crypto fields (/ByteRange, /Contents, /Cert, /V, /FT, /SubFilter)
        //   while keeping visual appearance (/AP) flattened on page!
        // - If digital_signatures == Allow -> keep signature bytes (logged in allowed_items)
        if collector.apply(
            policy.pdf.digital_signatures,
            1008,
            "PDF-SIG",
            "pdf.digital_signatures",
            loc,
            "PDF digital signature (/Sig or /ByteRange)",
            "low",
        ) {
            dict.remove(b"ByteRange");
            dict.remove(b"Contents");
            dict.remove(b"Cert");
            dict.remove(b"SubFilter");
            dict.remove(b"Filter");
            if is_name_eq(dict.get(b"FT").ok(), b"Sig") {
                dict.remove(b"FT");
                dict.remove(b"V");
            }
            if is_name_eq(dict.get(b"Type").ok(), b"Sig") {
                dict.remove(b"Type");
            }
        }
    }

    // Check /S action subtype on this dictionary
    let action_subtype = match dict.get(b"S") {
        Ok(Object::Name(n)) => Some(n.clone()),
        _ => None,
    };
    let mut neutralized_action_dict = false;
    if let Some(ref s) = action_subtype {
        match s.as_slice() {
            b"JavaScript" => {
                if collector.apply(
                    policy.pdf.javascript,
                    1001,
                    "PDF-JS",
                    "pdf.javascript",
                    format!("{loc}/JavaScript"),
                    "PDF JavaScript action (/S /JavaScript)",
                    "high",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"JS");
                    neutralized_action_dict = true;
                }
            }
            b"URI" => {
                if collector.apply(
                    policy.pdf.external_links,
                    1005,
                    "PDF-URI",
                    "pdf.external_links",
                    format!("{loc}/URI"),
                    "PDF external URI action (/S /URI)",
                    "medium",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"URI");
                    neutralized_action_dict = true;
                }
            }
            b"GoTo" => {
                if collector.apply(
                    policy.pdf.internal_hyperlinks,
                    1006,
                    "PDF-GOTO",
                    "pdf.internal_hyperlinks",
                    format!("{loc}/GoTo"),
                    "PDF internal GoTo hyperlink action (/S /GoTo)",
                    "medium",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"D");
                    neutralized_action_dict = true;
                }
            }
            b"Launch" | b"SubmitForm" | b"ImportData" | b"GoToR" | b"GoToE" | b"RichMedia"
            | b"RichMediaExecute" | b"Hide" | b"Sound" | b"Movie" | b"Rendition" | b"ResetForm"
            | b"SetOCGState" | b"GoTo3DView" | b"Named" => {
                let s_name = String::from_utf8_lossy(s);
                let code = if s.as_slice() == b"Launch" {
                    "PDF-LAUNCH"
                } else if matches!(s.as_slice(), b"RichMedia" | b"RichMediaExecute") {
                    "PDF-RICHMEDIA"
                } else {
                    "PDF-ACTION"
                };
                if collector.apply(
                    policy.pdf.actions,
                    1002,
                    code,
                    "pdf.actions",
                    format!("{loc}/{s_name}"),
                    format!("PDF active action (/S /{s_name})"),
                    "high",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"F");
                    dict.remove(b"Win");
                    dict.remove(b"Unix");
                    dict.remove(b"Mac");
                    dict.remove(b"TA");
                    dict.remove(b"CMD");
                    neutralized_action_dict = true;
                }
            }
            _ => {}
        }
    }

    // Dangerous annotation / media subtypes (/Subtype /RichMedia, /Screen, /Movie, /Sound, /3D)
    let dangerous_subtype = match dict.get(b"Subtype") {
        Ok(Object::Name(n))
            if matches!(
                n.as_slice(),
                b"RichMedia" | b"Screen" | b"Movie" | b"Sound" | b"3D"
            ) =>
        {
            Some(n.clone())
        }
        _ => None,
    };
    if let Some(sub) = dangerous_subtype {
        let sub_name = String::from_utf8_lossy(&sub);
        let code = if matches!(sub.as_slice(), b"RichMedia" | b"3D") {
            "PDF-RICHMEDIA"
        } else {
            "PDF-ACTION"
        };
        if collector.apply(
            policy.pdf.actions,
            1002,
            code,
            "pdf.actions",
            format!("{loc}/Subtype/{sub_name}"),
            format!("PDF active multimedia/3D annotation (/Subtype /{sub_name})"),
            "high",
        ) {
            dict.remove(b"Subtype");
            dict.remove(b"RichMediaContent");
            dict.remove(b"RichMediaSettings");
            dict.remove(b"OnInstantiate");
            dict.remove(b"3DD");
            dict.remove(b"3DA");
            dict.remove(b"A");
            dict.remove(b"Rendition");
            dict.remove(b"Movie");
            dict.remove(b"Sound");
            dict.remove(b"F");
        }
    }

    // If /JS or /JavaScript still present as keys (e.g. /Names << /JavaScript ... >>)
    if dict.has(b"JS")
        && collector.apply(
            policy.pdf.javascript,
            1001,
            "PDF-JS",
            "pdf.javascript",
            format!("{loc}/JS"),
            "Embedded PDF /JS script payload",
            "high",
        )
    {
        dict.remove(b"JS");
    }
    if dict.has(b"JavaScript")
        && collector.apply(
            policy.pdf.javascript,
            1001,
            "PDF-JS",
            "pdf.javascript",
            format!("{loc}/JavaScript"),
            "PDF /JavaScript name tree or action dictionary",
            "high",
        )
    {
        dict.remove(b"JavaScript");
    }

    // Active action dictionary keys (`1002`)
    for &(key, code, desc) in &[
        (
            b"OpenAction".as_slice(),
            "PDF-OPENACTION",
            "Automatic /OpenAction trigger",
        ),
        (
            b"AA".as_slice(),
            "PDF-AA",
            "Additional-Actions (/AA) automatic trigger",
        ),
        (
            b"Launch".as_slice(),
            "PDF-LAUNCH",
            "External /Launch action",
        ),
        (
            b"SubmitForm".as_slice(),
            "PDF-ACTION",
            "Remote /SubmitForm action",
        ),
        (
            b"ImportData".as_slice(),
            "PDF-ACTION",
            "External /ImportData action",
        ),
        (
            b"RichMedia".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /RichMedia annotation",
        ),
        (
            b"RichMediaContent".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /RichMediaContent payload",
        ),
        (
            b"RichMediaSettings".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /RichMediaSettings configuration",
        ),
        (
            b"OnInstantiate".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /OnInstantiate script trigger",
        ),
        (
            b"RichMediaExecute".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /RichMediaExecute action",
        ),
        (
            b"3DD".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /3DD 3D stream",
        ),
        (
            b"3DA".as_slice(),
            "PDF-RICHMEDIA",
            "Embedded /3DA 3D activation dictionary",
        ),
        (b"Screen".as_slice(), "PDF-ACTION", "Embedded /Screen media"),
        (b"Movie".as_slice(), "PDF-ACTION", "Embedded /Movie media"),
        (b"Sound".as_slice(), "PDF-ACTION", "Embedded /Sound media"),
        (b"Hide".as_slice(), "PDF-ACTION", "PDF /Hide action"),
        (
            b"GoToR".as_slice(),
            "PDF-ACTION",
            "Remote /GoToR cross-document action",
        ),
        (b"GoToE".as_slice(), "PDF-ACTION", "Embedded /GoToE action"),
    ] {
        if dict.has(key)
            && collector.apply(
                policy.pdf.actions,
                1002,
                code,
                "pdf.actions",
                format!("{loc}/{}", String::from_utf8_lossy(key)),
                desc,
                "high",
            )
        {
            dict.remove(key);
        }
    }

    // Remove /A if its inner inline action dictionary was just neutralized empty
    if let Ok(Object::Dictionary(a_dict)) = dict.get(b"A") {
        if a_dict.is_empty() {
            dict.remove(b"A");
        }
    }

    // AcroForm & XFA (`1003`)
    if dict.has(b"XFA")
        && collector.apply(
            policy.pdf.acroform,
            1003,
            "PDF-XFA",
            "pdf.acroform",
            format!("{loc}/XFA"),
            "Dynamic /XFA XML form payload",
            "high",
        )
    {
        dict.remove(b"XFA");
    }
    if dict.has(b"AcroForm")
        && collector.apply(
            policy.pdf.acroform,
            1003,
            "PDF-ACROFORM",
            "pdf.acroform",
            format!("{loc}/AcroForm"),
            "Interactive /AcroForm dictionary",
            "high",
        )
    {
        dict.remove(b"AcroForm");
    }

    // Embedded Files, Portfolios (/Collection), Associated Files (/AF), and External Streams (`1004`)
    for key in [
        b"EmbeddedFiles".as_slice(),
        b"EmbeddedFile".as_slice(),
        b"EF".as_slice(),
        b"Collection".as_slice(),
        b"AF".as_slice(),
        b"FFilter".as_slice(),
        b"FDecodeParms".as_slice(),
    ] {
        if dict.has(key)
            && collector.apply(
                policy.pdf.embedded_files,
                1004,
                if matches!(key, b"FFilter" | b"FDecodeParms") {
                    "PDF-EXTSTREAM"
                } else {
                    "PDF-EMBEDDED"
                },
                "pdf.embedded_files",
                format!("{loc}/{}", String::from_utf8_lossy(key)),
                format!(
                    "PDF embedded file / external stream structure (/{})",
                    String::from_utf8_lossy(key)
                ),
                "high",
            )
        {
            dict.remove(key);
        }
    }
    if is_name_eq(dict.get(b"Subtype").ok(), b"FileAttachment")
        && collector.apply(
            policy.pdf.embedded_files,
            1004,
            "PDF-EMBEDDED",
            "pdf.embedded_files",
            format!("{loc}/FileAttachment"),
            "PDF /FileAttachment annotation",
            "high",
        )
    {
        dict.remove(b"FS");
        dict.remove(b"Subtype");
    }

    // External URI key (`1005`) if still present without /S
    if dict.has(b"URI")
        && collector.apply(
            policy.pdf.external_links,
            1005,
            "PDF-URI",
            "pdf.external_links",
            format!("{loc}/URI"),
            "PDF external /URI entry",
            "medium",
        )
    {
        dict.remove(b"URI");
    }

    // Internal Link /Dest (`1006`)
    if is_name_eq(dict.get(b"Subtype").ok(), b"Link")
        && dict.has(b"Dest")
        && collector.apply(
            policy.pdf.internal_hyperlinks,
            1006,
            "PDF-GOTO",
            "pdf.internal_hyperlinks",
            format!("{loc}/Dest"),
            "PDF internal Link /Dest hyperlink",
            "medium",
        )
    {
        dict.remove(b"Dest");
    }

    // XMP /Metadata stream (`1007`)
    if dict.has(b"Metadata")
        && collector.apply(
            policy.pdf.metadata,
            1007,
            "PDF-META",
            "pdf.metadata",
            format!("{loc}/Metadata"),
            "PDF XMP /Metadata stream reference",
            "medium",
        )
    {
        dict.remove(b"Metadata");
    }

    // Strip /XObject references to image streams when `embedded_images == Sanitise`
    if strip_images {
        if let Ok(Object::Dictionary(xobjs)) = dict.get_mut(b"XObject") {
            let rm_keys: Vec<Vec<u8>> = xobjs
                .iter()
                .filter_map(|(k, v)| match v {
                    Object::Reference(rid) if image_obj_ids.contains(rid) => Some(k.clone()),
                    _ => None,
                })
                .collect();
            for k in rm_keys {
                xobjs.remove(&k);
            }
        }
    }

    // Clean references to stripped FileAttachment annotations from /Annots array
    if !stripped_annot_ids.is_empty() {
        if let Ok(Object::Array(annots)) = dict.get_mut(b"Annots") {
            annots.retain(|item| match item {
                Object::Reference(rid) => !stripped_annot_ids.contains(rid),
                _ => true,
            });
        }
    }

    // Clean empty /Names dict left behind after stripping /JavaScript or /EmbeddedFiles
    if let Ok(Object::Dictionary(names_dict)) = dict.get(b"Names") {
        if names_dict.is_empty() {
            dict.remove(b"Names");
        }
    }

    let _ = neutralized_action_dict;
}

// ============================================================================
// Malformed PDF Lexical Structural Fallback (`1012` when `lopdf` cannot parse)
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum PdfRuleKind {
    JavaScript,
    Actions,
    AcroForm,
    EmbeddedFiles,
    ExternalLinks,
    InternalHyperlinks,
    Metadata,
    DigitalSignatures,
}

impl PdfRuleKind {
    fn action(self, policy: &CdrPolicy) -> PolicyAction {
        match self {
            Self::JavaScript => policy.pdf.javascript,
            Self::Actions => policy.pdf.actions,
            Self::AcroForm => policy.pdf.acroform,
            Self::EmbeddedFiles => policy.pdf.embedded_files,
            Self::ExternalLinks => policy.pdf.external_links,
            Self::InternalHyperlinks => policy.pdf.internal_hyperlinks,
            Self::Metadata => policy.pdf.metadata,
            Self::DigitalSignatures => policy.pdf.digital_signatures,
        }
    }

    const fn item_id(self) -> u32 {
        match self {
            Self::JavaScript => 1001,
            Self::Actions => 1002,
            Self::AcroForm => 1003,
            Self::EmbeddedFiles => 1004,
            Self::ExternalLinks => 1005,
            Self::InternalHyperlinks => 1006,
            Self::Metadata => 1007,
            Self::DigitalSignatures => 1008,
        }
    }

    const fn category(self) -> &'static str {
        match self {
            Self::JavaScript => "pdf.javascript",
            Self::Actions => "pdf.actions",
            Self::AcroForm => "pdf.acroform",
            Self::EmbeddedFiles => "pdf.embedded_files",
            Self::ExternalLinks => "pdf.external_links",
            Self::InternalHyperlinks => "pdf.internal_hyperlinks",
            Self::Metadata => "pdf.metadata",
            Self::DigitalSignatures => "pdf.digital_signatures",
        }
    }

    const fn risk_level(self) -> &'static str {
        match self {
            Self::JavaScript | Self::Actions | Self::EmbeddedFiles => "high",
            Self::AcroForm | Self::ExternalLinks | Self::InternalHyperlinks | Self::Metadata => {
                "medium"
            }
            Self::DigitalSignatures => "low",
        }
    }
}

struct PdfTokenDef {
    name: &'static str,
    code: &'static str,
    description: &'static str,
    rule: PdfRuleKind,
}

const TRACKED_PDF_NAMES: &[PdfTokenDef] = &[
    PdfTokenDef {
        name: "JavaScript",
        code: "PDF-JS",
        description: "JavaScript action or dictionary",
        rule: PdfRuleKind::JavaScript,
    },
    PdfTokenDef {
        name: "JS",
        code: "PDF-JS",
        description: "Embedded JavaScript payload",
        rule: PdfRuleKind::JavaScript,
    },
    PdfTokenDef {
        name: "OpenAction",
        code: "PDF-OPENACTION",
        description: "Automatic OpenAction trigger",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "AA",
        code: "PDF-AA",
        description: "Additional-Actions automatic trigger",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "Launch",
        code: "PDF-LAUNCH",
        description: "External command / application Launch action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "SubmitForm",
        code: "PDF-ACTION",
        description: "Remote SubmitForm exfiltration action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "GoToR",
        code: "PDF-ACTION",
        description: "Remote GoToR cross-document action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "GoToE",
        code: "PDF-ACTION",
        description: "Embedded GoToE target action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "ImportData",
        code: "PDF-ACTION",
        description: "External ImportData action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "AcroForm",
        code: "PDF-ACROFORM",
        description: "Interactive AcroForm dictionary",
        rule: PdfRuleKind::AcroForm,
    },
    PdfTokenDef {
        name: "XFA",
        code: "PDF-XFA",
        description: "Dynamic XFA XML form script",
        rule: PdfRuleKind::AcroForm,
    },
    PdfTokenDef {
        name: "RichMedia",
        code: "PDF-RICHMEDIA",
        description: "RichMedia / Flash embedded annotation",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "RichMediaContent",
        code: "PDF-RICHMEDIA",
        description: "RichMediaContent embedded payload",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "RichMediaSettings",
        code: "PDF-RICHMEDIA",
        description: "RichMediaSettings configuration",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "OnInstantiate",
        code: "PDF-RICHMEDIA",
        description: "OnInstantiate 3D/RichMedia trigger",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "RichMediaExecute",
        code: "PDF-RICHMEDIA",
        description: "RichMediaExecute action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "Screen",
        code: "PDF-ACTION",
        description: "Screen multimedia annotation",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "Movie",
        code: "PDF-ACTION",
        description: "Movie multimedia annotation",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "Sound",
        code: "PDF-ACTION",
        description: "Sound multimedia annotation",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "3D",
        code: "PDF-RICHMEDIA",
        description: "3D annotation subtype",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "3DD",
        code: "PDF-RICHMEDIA",
        description: "3DD embedded 3D stream",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "3DA",
        code: "PDF-RICHMEDIA",
        description: "3DA 3D activation dictionary",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "Hide",
        code: "PDF-ACTION",
        description: "PDF Hide action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "EmbeddedFile",
        code: "PDF-EMBEDDED",
        description: "Embedded file stream",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "EmbeddedFiles",
        code: "PDF-EMBEDDED",
        description: "Embedded files name tree",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "Collection",
        code: "PDF-EMBEDDED",
        description: "PDF Portfolio / Collection embedded container",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "AF",
        code: "PDF-EMBEDDED",
        description: "PDF 2.0 Associated Files array",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "FFilter",
        code: "PDF-EXTSTREAM",
        description: "External stream /FFilter specification",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "FDecodeParms",
        code: "PDF-EXTSTREAM",
        description: "External stream /FDecodeParms specification",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "URI",
        code: "PDF-URI",
        description: "External URI hyperlink action",
        rule: PdfRuleKind::ExternalLinks,
    },
    PdfTokenDef {
        name: "GoTo",
        code: "PDF-GOTO",
        description: "Internal GoTo hyperlink action",
        rule: PdfRuleKind::InternalHyperlinks,
    },
    PdfTokenDef {
        name: "Info",
        code: "PDF-META",
        description: "PDF document information metadata dictionary",
        rule: PdfRuleKind::Metadata,
    },
    PdfTokenDef {
        name: "Metadata",
        code: "PDF-META",
        description: "PDF XMP metadata stream reference",
        rule: PdfRuleKind::Metadata,
    },
    PdfTokenDef {
        name: "ByteRange",
        code: "PDF-SIG",
        description: "PDF digital signature ByteRange",
        rule: PdfRuleKind::DigitalSignatures,
    },
];

fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_pdf_name_bytes(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(raw.len());
    let mut decoded_any = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2])) {
                let ch = (hi << 4) | lo;
                if (0x21..=0x7E).contains(&ch) && !is_pdf_delimiter(ch) {
                    out.push(ch);
                    decoded_any = true;
                    i += 3;
                    continue;
                }
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    (out, decoded_any)
}

fn match_tracked_pdf_name(decoded: &[u8]) -> Option<&'static PdfTokenDef> {
    TRACKED_PDF_NAMES
        .iter()
        .find(|&def| decoded == def.name.as_bytes())
}

fn split_pdf_segments(data: &[u8]) -> Vec<(bool, &[u8])> {
    let mut segments = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let mut found_stream = None;
        let mut scan = pos;
        let mut last_non_ws_was_dict_end = false;

        while scan < data.len() {
            let b = data[scan];
            // Skip PDF comments (`%...\n`) so `% stream\n` cannot spoof a binary stream start
            if b == b'%' {
                while scan < data.len() && data[scan] != b'\n' && data[scan] != b'\r' {
                    scan += 1;
                }
                continue;
            }
            // Skip PDF literal strings (`(...)`) so `(stream\n)` cannot spoof a binary stream start
            if b == b'(' {
                scan = skip_pdf_literal_string(data, scan);
                last_non_ws_was_dict_end = false;
                continue;
            }
            if is_pdf_whitespace(b) {
                scan += 1;
                continue;
            }
            if scan + 1 < data.len() && &data[scan..scan + 2] == b">>" {
                last_non_ws_was_dict_end = true;
                scan += 2;
                continue;
            }
            if last_non_ws_was_dict_end
                && scan + 6 <= data.len()
                && &data[scan..scan + 6] == b"stream"
            {
                let after = scan + 6;
                let eol_len = if after + 1 < data.len() && &data[after..after + 2] == b"\r\n" {
                    Some(2)
                } else if after < data.len() && data[after] == b'\n' {
                    Some(1)
                } else {
                    None
                };
                if let Some(el) = eol_len {
                    found_stream = Some((scan, after + el));
                    break;
                }
            }
            last_non_ws_was_dict_end = false;
            scan += 1;
        }

        let Some((_kw_start, stream_body_start)) = found_stream else {
            segments.push((false, &data[pos..]));
            break;
        };

        let endstream_rel = data[stream_body_start..]
            .windows(9)
            .position(|w| w == b"endstream");

        let Some(rel) = endstream_rel else {
            segments.push((false, &data[pos..]));
            break;
        };

        let stream_end = stream_body_start + rel;
        segments.push((false, &data[pos..stream_body_start]));
        segments.push((true, &data[stream_body_start..stream_end]));
        pos = stream_end;
    }

    segments
}

fn normalize_pdf_hex_names(seg: &[u8], collector: &mut ReportCollector) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(seg.len());
    let mut modified = false;
    let mut i = 0;

    while i < seg.len() {
        if seg[i] == b'%' {
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                out.push(seg[i]);
                i += 1;
            }
            continue;
        }
        if seg[i] == b'(' {
            let end = skip_pdf_literal_string(seg, i);
            out.extend_from_slice(&seg[i..end]);
            i = end;
            continue;
        }
        if seg[i] == b'/' {
            let name_start = i + 1;
            let mut j = name_start;
            while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                j += 1;
            }
            let raw_name = &seg[name_start..j];
            let (decoded, had_hex) = decode_pdf_name_bytes(raw_name);
            if had_hex && match_tracked_pdf_name(&decoded).is_some() {
                modified = true;
                let raw_s = String::from_utf8_lossy(raw_name);
                let dec_s = String::from_utf8_lossy(&decoded);
                collector.record_remedy(
                    1012,
                    "PDF-HEXNAME",
                    "pdf.obfuscation",
                    "pdf/name",
                    format!("Normalized hex-obfuscated PDF name /{raw_s} -> /{dec_s}"),
                    "high",
                );
                out.push(b'/');
                out.extend_from_slice(&decoded);
            } else {
                out.extend_from_slice(&seg[i..j]);
            }
            i = j;
            continue;
        }
        out.push(seg[i]);
        i += 1;
    }

    (out, modified)
}

fn skip_pdf_literal_string(data: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < data.len() && depth > 0 {
        match data[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i.min(data.len())
}

fn skip_pdf_ws_and_comments(data: &[u8], mut i: usize) -> usize {
    while i < data.len() {
        if is_pdf_whitespace(data[i]) {
            i += 1;
        } else if data[i] == b'%' {
            while i < data.len() && data[i] != b'\n' && data[i] != b'\r' {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

fn skip_pdf_value(data: &[u8], start: usize) -> usize {
    let i = skip_pdf_ws_and_comments(data, start);
    if i >= data.len() {
        return i;
    }

    if (i + 1 < data.len() && &data[i..i + 2] == b">>") || data[i] == b']' {
        return start;
    }

    if i + 1 < data.len() && &data[i..i + 2] == b"<<" {
        let mut p = i + 2;
        let mut depth = 1usize;
        while p < data.len() && depth > 0 {
            if data[p] == b'(' {
                p = skip_pdf_literal_string(data, p);
            } else if p + 1 < data.len() && &data[p..p + 2] == b"<<" {
                depth += 1;
                p += 2;
            } else if p + 1 < data.len() && &data[p..p + 2] == b">>" {
                depth -= 1;
                p += 2;
            } else {
                p += 1;
            }
        }
        return p;
    }

    if data[i] == b'<' {
        let mut p = i + 1;
        while p < data.len() && data[p] != b'>' {
            p += 1;
        }
        return (p + 1).min(data.len());
    }

    if data[i] == b'(' {
        return skip_pdf_literal_string(data, i);
    }

    if data[i] == b'[' {
        let mut p = i + 1;
        let mut depth = 1usize;
        while p < data.len() && depth > 0 {
            match data[p] {
                b'(' => p = skip_pdf_literal_string(data, p),
                b'[' => {
                    depth += 1;
                    p += 1;
                }
                b']' => {
                    depth -= 1;
                    p += 1;
                }
                _ => p += 1,
            }
        }
        return p;
    }

    if data[i] == b'/' {
        let mut p = i + 1;
        while p < data.len() && !is_pdf_whitespace(data[p]) && !is_pdf_delimiter(data[p]) {
            p += 1;
        }
        return p;
    }

    let mut p1 = i;
    while p1 < data.len() && !is_pdf_whitespace(data[p1]) && !is_pdf_delimiter(data[p1]) {
        p1 += 1;
    }
    let tok1 = &data[i..p1];
    if tok1.iter().all(|b| b.is_ascii_digit()) && !tok1.is_empty() {
        let s2 = skip_pdf_ws_and_comments(data, p1);
        let mut p2 = s2;
        while p2 < data.len() && !is_pdf_whitespace(data[p2]) && !is_pdf_delimiter(data[p2]) {
            p2 += 1;
        }
        let tok2 = &data[s2..p2];
        if tok2.iter().all(|b| b.is_ascii_digit()) && !tok2.is_empty() {
            let s3 = skip_pdf_ws_and_comments(data, p2);
            if s3 < data.len()
                && data[s3] == b'R'
                && (s3 + 1 == data.len()
                    || is_pdf_whitespace(data[s3 + 1])
                    || is_pdf_delimiter(data[s3 + 1]))
            {
                return s3 + 1;
            }
        }
    }

    p1
}

const EXT_STREAM_F_DEF: PdfTokenDef = PdfTokenDef {
    name: "F",
    code: "PDF-EXTSTREAM",
    description: "External file /F stream specification",
    rule: PdfRuleKind::EmbeddedFiles,
};

fn is_external_stream_f_key(seg: &[u8], after_name: usize) -> bool {
    let next = skip_pdf_ws_and_comments(seg, after_name);
    if next >= seg.len() {
        return false;
    }
    matches!(seg[next], b'(' | b'<')
}

fn match_tracked_pdf_name_in_context(
    decoded: &[u8],
    seg: &[u8],
    after_name: usize,
) -> Option<&'static PdfTokenDef> {
    if let Some(def) = match_tracked_pdf_name(decoded) {
        return Some(def);
    }
    if decoded == b"F" && is_external_stream_f_key(seg, after_name) {
        return Some(&EXT_STREAM_F_DEF);
    }
    None
}

fn scan_pdf_disallowed_tokens(seg: &[u8], policy: &CdrPolicy, collector: &mut ReportCollector) {
    let mut i = 0usize;
    while i < seg.len() {
        if seg[i] == b'%' {
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if seg[i] == b'(' {
            i = skip_pdf_literal_string(seg, i);
            continue;
        }
        if seg[i] == b'/' {
            let start = i + 1;
            let mut j = start;
            while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                j += 1;
            }
            let (decoded, _) = decode_pdf_name_bytes(&seg[start..j]);
            if let Some(def) = match_tracked_pdf_name_in_context(&decoded, seg, j) {
                if def.rule.action(policy) == PolicyAction::Disallow {
                    collector.record_issue(
                        def.rule.item_id(),
                        def.code,
                        def.rule.category(),
                        format!("pdf/{}", def.name),
                        format!("Disallowed /{} ({}) per policy", def.name, def.description),
                        def.rule.risk_level(),
                        ProcessingResultCode::BlockedByCdr,
                    );
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
}

fn sanitize_pdf_segment(
    seg: &[u8],
    policy: &CdrPolicy,
    record_non_sanitise: bool,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(seg.len());
    let mut modified = false;
    let mut i = 0usize;
    let mut prev_name: Option<Vec<u8>> = None;

    while i < seg.len() {
        if seg[i] == b'%' {
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                out.push(seg[i]);
                i += 1;
            }
            continue;
        }

        if seg[i] == b'(' {
            let end = skip_pdf_literal_string(seg, i);
            out.extend_from_slice(&seg[i..end]);
            prev_name = None;
            i = end;
            continue;
        }

        if seg[i] == b'/' {
            let name_start = i + 1;
            let mut j = name_start;
            while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                j += 1;
            }
            let raw_name = &seg[name_start..j];
            let (decoded, _) = decode_pdf_name_bytes(raw_name);

            if let Some(def) = match_tracked_pdf_name_in_context(&decoded, seg, j) {
                let action = def.rule.action(policy);
                let is_action_value =
                    matches!(prev_name.as_deref(), Some(b"S" | b"Subtype" | b"Type"));

                match action {
                    PolicyAction::Sanitise => {
                        modified = true;
                        collector.modified = true;
                        if is_action_value {
                            out.extend_from_slice(b"/Disarmed");
                            collector.sanitisation_items.push(make_item(
                                def.rule.item_id(),
                                def.code,
                                def.rule.category(),
                                format!("pdf/action/{}", def.name),
                                format!(
                                    "Neutralized /{} action target ({})",
                                    def.name, def.description
                                ),
                                def.rule.risk_level(),
                                "sanitised",
                                1,
                            ));
                            prev_name = Some(b"Disarmed".to_vec());
                            i = j;
                        } else {
                            let val_end = skip_pdf_value(seg, j);
                            collector.sanitisation_items.push(make_item(
                                def.rule.item_id(),
                                def.code,
                                def.rule.category(),
                                format!("pdf/key/{}", def.name),
                                format!("Removed /{} entry ({})", def.name, def.description),
                                def.rule.risk_level(),
                                "sanitised",
                                1,
                            ));
                            if !out.last().copied().map(is_pdf_whitespace).unwrap_or(true) {
                                out.push(b' ');
                            }
                            prev_name = None;
                            i = val_end;
                        }
                        continue;
                    }
                    PolicyAction::Allow => {
                        if record_non_sanitise {
                            let item = make_item(
                                def.rule.item_id(),
                                def.code,
                                def.rule.category(),
                                format!("pdf/{}", def.name),
                                format!("Allowed /{} ({}) per policy", def.name, def.description),
                                def.rule.risk_level(),
                                "allowed",
                                1,
                            );
                            collector.allowed_items.push(item.clone());
                            collector.content_items.push(item);
                        }
                    }
                    PolicyAction::Disallow => {}
                }
            }

            out.extend_from_slice(&seg[i..j]);
            prev_name = Some(decoded);
            i = j;
            continue;
        }

        if !is_pdf_whitespace(seg[i]) {
            if is_pdf_delimiter(seg[i]) {
                prev_name = None;
                out.push(seg[i]);
                i += 1;
            } else {
                let start = i;
                while i < seg.len() && !is_pdf_whitespace(seg[i]) && !is_pdf_delimiter(seg[i]) {
                    i += 1;
                }
                out.extend_from_slice(&seg[start..i]);
                prev_name = None;
            }
            continue;
        }

        out.push(seg[i]);
        i += 1;
    }

    (out, modified)
}

fn find_remaining_sanitised_pdf_tokens(data: &[u8], policy: &CdrPolicy) -> Vec<String> {
    let mut found = Vec::new();
    for (is_stream, seg) in split_pdf_segments(data) {
        if is_stream {
            continue;
        }
        let mut i = 0;
        while i < seg.len() {
            if seg[i] == b'%' {
                while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                    i += 1;
                }
                continue;
            }
            if seg[i] == b'(' {
                i = skip_pdf_literal_string(seg, i);
                continue;
            }
            if seg[i] == b'/' {
                let start = i + 1;
                let mut j = start;
                while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                    j += 1;
                }
                let (decoded, _) = decode_pdf_name_bytes(&seg[start..j]);
                if let Some(def) = match_tracked_pdf_name_in_context(&decoded, seg, j) {
                    if def.rule.action(policy) == PolicyAction::Sanitise {
                        found.push(format!("/{}", def.name));
                    }
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }
    found
}

#[allow(clippy::too_many_arguments)]
fn protect_pdf_lexical_fallback(
    working: &[u8],
    original_bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    detection_method: &str,
    policy: &CdrPolicy,
    started: Instant,
    mut collector: ReportCollector,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let obj_count = working.windows(6).filter(|w| *w == b"endobj").count();
    collector.object_count = obj_count.max(1);

    let mut rebuilt = Vec::with_capacity(working.len());
    let mut stream_count = 0usize;
    for (is_stream, seg) in split_pdf_segments(working) {
        if is_stream {
            stream_count += 1;
            rebuilt.extend_from_slice(seg);
        } else {
            let (norm, _) = normalize_pdf_hex_names(seg, &mut collector);
            scan_pdf_disallowed_tokens(&norm, policy, &mut collector);
            let (clean, _) = sanitize_pdf_segment(&norm, policy, true, &mut collector);
            rebuilt.extend_from_slice(&clean);
        }
    }

    if stream_count > 0 {
        collector.content_items.push(make_item(
            1010,
            "PDF-STREAMS",
            "pdf.structure",
            "pdf/streams",
            format!("Preserved {stream_count} binary content stream(s)"),
            "low",
            "inspected",
            stream_count as u32,
        ));
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "pdf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/pdf".to_string(),
                original_bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    for _ in 0..3 {
        let remaining = find_remaining_sanitised_pdf_tokens(&rebuilt, policy);
        if remaining.is_empty() {
            break;
        }
        let mut next = Vec::with_capacity(rebuilt.len());
        for (is_stream, seg) in split_pdf_segments(&rebuilt) {
            if is_stream {
                next.extend_from_slice(seg);
            } else {
                let (clean, _) = sanitize_pdf_segment(seg, policy, false, &mut collector);
                next.extend_from_slice(&clean);
            }
        }
        rebuilt = next;
    }

    if collector.modified {
        collector.record_remedy(
            1012,
            "PDF-REPAIR",
            "pdf.structure",
            "pdf/fallback",
            "Malformed PDF repaired via lexical structural fallback",
            "medium",
        );
    }

    let (outcome, out_bytes, sanitized_sha256) = if collector.modified {
        let sha = sha256_hex(&rebuilt);
        (CdrOutcome::Sanitised, rebuilt, sha)
    } else {
        (
            CdrOutcome::Clean,
            original_bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = collector.into_report(
        outcome,
        policy,
        "pdf-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        "application/pdf".to_string(),
        original_bytes.len(),
        out_bytes.len(),
        original_sha256,
        sanitized_sha256,
        detection_method,
        started,
        Vec::new(),
        None,
    );
    (report, Some(out_bytes))
}
