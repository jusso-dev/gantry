use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::time::Instant;

use flate2::read::{DeflateDecoder, ZlibDecoder};
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream};

use crate::pdf_text::pdf_shown_text;
use crate::picture_text::{pdf_picture, read_pdf_pictures};
use crate::qr_codes;
use crate::security_labels::{self, is_label_property, label_value};

use super::image::{protect_image, SupportedImageFormat};
use super::{is_timed_out, make_item, sha256_hex, ReportCollector, MIN_EXPANSION_FLOOR_BYTES};

const MAX_PDF_DICT_OR_ARRAY_LEN: usize = 50_000;
const MAX_PDF_DEPTH: usize = 64;
/// The most of the XML properties of a PDF that is read.
const MAX_PROPERTIES: usize = 4 * 1024 * 1024;
const MAX_PDF_LOC_LEN: usize = 256;
const MAX_PDF_REPORT_ITEMS: usize = 512;
const MAX_PDF_FILTER_CHAIN: usize = 4;
const MAX_PDF_RAW_IMAGE_DIM: i64 = 16_384;
const MAX_PDF_RAW_IMAGE_PIXELS: i64 = super::image::MAX_IMAGE_PIXELS as i64;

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

fn decode_pdf_name_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2])) {
                let ch = (hi << 4) | lo;
                if (0x21..=0x7E).contains(&ch) && !is_pdf_delimiter(ch) {
                    out.push(ch);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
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

fn skip_pdf_hex_string(data: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < data.len() && data[i] != b'>' {
        i += 1;
    }
    (i + 1).min(data.len())
}

/// Pre-parse scan for `/Encrypt` name tokens outside PDF comments, literal strings, hex strings,
/// and genuine `>> stream ... endstream` bodies so encrypted PDFs consistently report
/// `PasswordProtectedDocument (15)` / item `1011` even if `lopdf` fails to load them.
fn raw_contains_encrypt_token(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    let mut last_non_ws_was_dict_end = false;
    // Once there is no `endstream` ahead, there is none for any later stream either.
    let mut may_end = true;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            i = skip_pdf_literal_string(bytes, i);
            last_non_ws_was_dict_end = false;
            continue;
        }
        if b == b'<' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'<' {
                i += 2;
            } else {
                // Properly skip `<...>` hex strings so `<3e3e stream\n>` cannot spoof stream starts
                i = skip_pdf_hex_string(bytes, i);
            }
            last_non_ws_was_dict_end = false;
            continue;
        }
        if b == b'>' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            last_non_ws_was_dict_end = true;
            i += 2;
            continue;
        }
        if is_pdf_whitespace(b) {
            i += 1;
            continue;
        }
        if last_non_ws_was_dict_end && i + 6 <= bytes.len() && &bytes[i..i + 6] == b"stream" {
            let after = i + 6;
            let eol_len = if after + 1 < bytes.len() && &bytes[after..after + 2] == b"\r\n" {
                Some(2)
            } else if after < bytes.len() && bytes[after] == b'\n' {
                Some(1)
            } else {
                None
            };
            if let Some(el) = eol_len.filter(|_| may_end) {
                let body_start = after + el;
                if let Some(rel) = bytes[body_start..]
                    .windows(9)
                    .position(|w| w == b"endstream")
                {
                    i = body_start + rel + 9;
                    last_non_ws_was_dict_end = false;
                    continue;
                }
                may_end = false;
            }
        }
        if b == b'/' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && !is_pdf_whitespace(bytes[j]) && !is_pdf_delimiter(bytes[j]) {
                j += 1;
            }
            let decoded = decode_pdf_name_bytes(&bytes[start..j]);
            if decoded == b"Encrypt" {
                return true;
            }
            i = j;
            last_non_ws_was_dict_end = false;
            continue;
        }
        last_non_ws_was_dict_end = false;
        i += 1;
    }
    false
}

/// Join a child key onto a PDF diagnostic location path while enforcing a strict byte ceiling
/// (`MAX_PDF_LOC_LEN`), preventing quadratic `O(N^2)` memory amplification on deep dicts.
fn join_pdf_loc(parent: &str, key: &[u8]) -> String {
    if parent.len() >= MAX_PDF_LOC_LEN {
        return parent.to_string();
    }
    let key_str = String::from_utf8_lossy(key);
    let remaining = MAX_PDF_LOC_LEN.saturating_sub(parent.len() + 1);
    if key_str.len() <= remaining {
        format!("{parent}/{key_str}")
    } else {
        let mut trunc_end = remaining.saturating_sub(3);
        while trunc_end > 0 && !key_str.is_char_boundary(trunc_end) {
            trunc_end -= 1;
        }
        format!("{parent}/{}...", &key_str[..trunc_end])
    }
}

/// Bounded wrapper around `ReportCollector::apply` that caps retained per-item vectors at
/// `MAX_PDF_REPORT_ITEMS` by aggregating overflow into `instance_count`, preventing heap OOM
/// on PDFs containing tens of thousands of repeated findings.
#[allow(clippy::too_many_arguments)]
fn pdf_apply(
    collector: &mut ReportCollector,
    action: PolicyAction,
    item_id: u32,
    code: &str,
    category: &str,
    location: String,
    description: impl Into<String>,
    risk_level: &str,
) -> bool {
    match action {
        PolicyAction::Sanitise => {
            if collector.sanitisation_items.len() >= MAX_PDF_REPORT_ITEMS {
                collector.modified = true;
                if let Some(existing) = collector
                    .sanitisation_items
                    .iter_mut()
                    .rev()
                    .find(|i| i.item_id == item_id && i.code == code)
                {
                    existing.instance_count = existing.instance_count.saturating_add(1);
                } else if let Some(last) = collector.sanitisation_items.last_mut() {
                    last.instance_count = last.instance_count.saturating_add(1);
                }
                return true;
            }
            collector.apply(
                action,
                item_id,
                code,
                category,
                location,
                description,
                risk_level,
            )
        }
        PolicyAction::Allow => {
            if collector.allowed_items.len() >= MAX_PDF_REPORT_ITEMS {
                if let Some(existing) = collector
                    .allowed_items
                    .iter_mut()
                    .rev()
                    .find(|i| i.item_id == item_id && i.code == code)
                {
                    existing.instance_count = existing.instance_count.saturating_add(1);
                }
                return false;
            }
            collector.apply(
                action,
                item_id,
                code,
                category,
                location,
                description,
                risk_level,
            )
        }
        PolicyAction::Disallow => collector.apply(
            action,
            item_id,
            code,
            category,
            location,
            description,
            risk_level,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn disallowed_pdf_result(
    collector: ReportCollector,
    policy: &CdrPolicy,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_size: usize,
    original_sha256: &str,
    detection_method: &str,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    (
        collector.into_report(
            CdrOutcome::Disallowed,
            policy,
            "pdf-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            "application/pdf".to_string(),
            original_size,
            0,
            original_sha256,
            String::new(),
            detection_method,
            started,
            Vec::new(),
            None,
        ),
        None,
    )
}

/// Visit the marker segments before the first scan: `(marker, start, end)`, `start` at the `0xFF`.
fn jpeg_header_segments(jpeg: &[u8]) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 2usize;
    while let Some(head) = jpeg.get(pos..pos + 4) {
        if head[0] != 0xFF {
            break;
        }
        if head[1] == 0xFF {
            pos += 1;
            continue;
        }
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let end = pos + 2 + len;
        if head[1] == 0xDA || len < 2 || end > jpeg.len() {
            break;
        }
        out.push((head[1], pos, end));
        pos = end;
    }
    out
}

fn jpeg_component_count(jpeg: &[u8]) -> Option<u8> {
    jpeg_header_segments(jpeg)
        .into_iter()
        .find(|(m, _, _)| matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF))
        .and_then(|(_, start, _)| jpeg.get(start + 9).copied())
}

fn jpeg_without_app1(mut jpeg: Vec<u8>) -> Vec<u8> {
    for (marker, start, end) in jpeg_header_segments(&jpeg).into_iter().rev() {
        if marker == 0xE1 {
            jpeg.drain(start..end);
        }
    }
    jpeg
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

    // Fail closed if input has no `%PDF-` header within the first 1024 bytes
    let Some(header_offset) = find_pdf_header(bytes) else {
        collector.record_issue(
            1012,
            "PDF-MALFORMED",
            "pdf.structure",
            "pdf/header",
            "Rejected non-PDF or malformed input missing %PDF- header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            bytes.len(),
            original_sha256,
            detection_method,
            started,
        );
    };

    let mut working = if header_offset > 0 {
        collector.record_remedy(
            1012,
            "PDF-POLYGLOT",
            "pdf.structure",
            "pdf/header",
            format!("Stripped {header_offset} leading polyglot bytes before %PDF- header"),
            "medium",
        );
        &bytes[header_offset..]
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

    // Strict PDF object-graph parsing via `lopdf` — fail closed on any parse failure
    // (never fall back to a lossy lexical scanner that preserves uninspected streams).
    let had_encrypt_token = raw_contains_encrypt_token(working);
    let mut decrypted_with_user_password = false;
    let mut doc = match Document::load_mem(working) {
        Ok(d) => d,
        Err(err) => {
            let mut loaded_doc = None;
            if had_encrypt_token {
                for candidate in policy
                    .decryption_passwords
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|s| !s.is_empty())
                    .take(8)
                {
                    if let Ok(mut d) = Document::load_mem_with_options(
                        working,
                        lopdf::LoadOptions::with_password(candidate),
                    ) {
                        if !d.is_encrypted() || d.decrypt(candidate).is_ok() {
                            decrypted_with_user_password = true;
                            loaded_doc = Some(d);
                            break;
                        }
                    }
                }
            }
            if let Some(d) = loaded_doc {
                d
            } else {
                if had_encrypt_token {
                    collector.record_issue(
                        1011,
                        "PDF-ENCRYPTED",
                        "pdf.structure",
                        "pdf/trailer/Encrypt",
                        "Encrypted or password-protected PDF blocked",
                        "high",
                        ProcessingResultCode::PasswordProtectedDocument,
                    );
                } else {
                    collector.record_issue(
                        1012,
                        "PDF-MALFORMED",
                        "pdf.structure",
                        safe_name,
                        format!("Failed to parse PDF object graph (fail-closed): {err}"),
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                }
                return disallowed_pdf_result(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    bytes.len(),
                    original_sha256,
                    detection_method,
                    started,
                );
            }
        }
    };

    // Encrypted PDF handling (`1011`):
    // - Owner-password-only PDFs (empty user open password `""`, e.g. permissions-only encryption
    //   that opens in every viewer with no prompt) are decrypted in memory, stripped of `/Encrypt`,
    //   and run through full deep structural CDR so threats inside cannot hide behind encryption.
    // - User-password-protected PDFs are decrypted in memory only when a caller-supplied password
    //   matches, stripped of `/Encrypt`, and run through full deep structural CDR.
    // - Otherwise (or on corrupt/unsupported `/Encrypt` dicts), fail closed with
    //   `PasswordProtectedDocument` (15).
    if had_encrypt_token
        || doc.is_encrypted()
        || doc.encryption_state.is_some()
        || decrypted_with_user_password
    {
        // `lopdf` automatically decrypts owner-password-only PDFs (empty user password `""`)
        // during `Document::load_mem`, setting `doc.encryption_state = Some(...)` and removing
        // `/Encrypt` from `doc.trailer`. True user-password-protected PDFs either fail `load_mem`
        // (handled via `LoadOptions::with_password` above) or leave `doc.is_encrypted() == true`.
        let already_decrypted_owner_only =
            !decrypted_with_user_password && doc.encryption_state.is_some() && !doc.is_encrypted();
        let decrypted_owner_now = !decrypted_with_user_password
            && !already_decrypted_owner_only
            && doc.is_encrypted()
            && doc.decrypt("").is_ok();
        if !decrypted_with_user_password
            && !already_decrypted_owner_only
            && !decrypted_owner_now
            && doc.is_encrypted()
        {
            for candidate in policy
                .decryption_passwords
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .take(8)
            {
                if let Ok(mut d) = Document::load_mem_with_options(
                    working,
                    lopdf::LoadOptions::with_password(candidate),
                ) {
                    if !d.is_encrypted() || d.decrypt(candidate).is_ok() {
                        doc = d;
                        decrypted_with_user_password = true;
                        break;
                    }
                }
                if doc.decrypt(candidate).is_ok() {
                    decrypted_with_user_password = true;
                    break;
                }
            }
        }
        if already_decrypted_owner_only || decrypted_owner_now || decrypted_with_user_password {
            if let Ok(Object::Reference(enc_id)) = doc.trailer.get(b"Encrypt") {
                let enc_id = *enc_id;
                doc.objects.remove(&enc_id);
            }
            doc.trailer.remove(b"Encrypt");
            doc.encryption_state = None;
            let (code, desc) = if decrypted_with_user_password {
                (
                    "PDF-USER-ENCRYPT",
                    "Decrypted password-protected PDF using caller-supplied password and removed /Encrypt dictionary for deep CDR",
                )
            } else {
                (
                    "PDF-OWNER-ENCRYPT",
                    "Decrypted owner-password-only PDF (empty user password) and removed /Encrypt dictionary for deep CDR",
                )
            };
            collector.record_remedy(
                1011,
                code,
                "pdf.structure",
                "pdf/trailer/Encrypt",
                desc,
                "medium",
            );
        } else {
            collector.record_issue(
                1011,
                "PDF-ENCRYPTED",
                "pdf.structure",
                "pdf/trailer/Encrypt",
                "Encrypted or password-protected PDF blocked",
                "high",
                ProcessingResultCode::PasswordProtectedDocument,
            );
            return disallowed_pdf_result(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                bytes.len(),
                original_sha256,
                detection_method,
                started,
            );
        }
    }

    protect_pdf_lopdf(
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
    )
}

/// Lightweight read-only resolver for indirect PDF objects (names, references, small name arrays,
/// and object existence) built without cloning stream payloads.
struct PdfRefResolver {
    all_ids: BTreeSet<ObjectId>,
    names: BTreeMap<ObjectId, Vec<u8>>,
    refs: BTreeMap<ObjectId, ObjectId>,
    name_arrays: BTreeMap<ObjectId, Vec<Object>>,
    /// `/OpenAction` does no more than to choose the page that is shown first.
    opens_at_a_page: bool,
}

enum ResolvedName<'a> {
    Name(&'a [u8]),
    NotAName,
    CyclicOrTooDeep,
    Dangling,
}

impl PdfRefResolver {
    fn from_doc(doc: &Document) -> Self {
        let mut all_ids = BTreeSet::new();
        let mut names = BTreeMap::new();
        let mut refs = BTreeMap::new();
        let mut name_arrays = BTreeMap::new();

        for (&id, obj) in &doc.objects {
            all_ids.insert(id);
            match obj {
                Object::Name(n) => {
                    names.insert(id, n.clone());
                }
                Object::Reference(target) => {
                    refs.insert(id, *target);
                }
                Object::Array(arr)
                    if arr.len() <= MAX_PDF_FILTER_CHAIN * 2
                        && arr
                            .iter()
                            .all(|o| matches!(o, Object::Name(_) | Object::Reference(_))) =>
                {
                    name_arrays.insert(id, arr.clone());
                }
                _ => {}
            }
        }

        Self {
            all_ids,
            names,
            refs,
            name_arrays,
            opens_at_a_page: crate::pdf_extras::opens_at_a_page(doc),
        }
    }

    fn resolve_ref_target(&self, mut id: ObjectId) -> Result<ObjectId, &'static str> {
        let mut visited: BTreeSet<ObjectId> = BTreeSet::new();
        for _ in 0..MAX_PDF_DEPTH {
            if !visited.insert(id) {
                return Err("cyclic indirect PDF object reference");
            }
            if let Some(&next) = self.refs.get(&id) {
                id = next;
            } else if self.all_ids.contains(&id) {
                return Ok(id);
            } else {
                return Err("dangling indirect PDF object reference");
            }
        }
        Err("indirect PDF reference chain exceeded maximum depth")
    }

    fn resolve_name<'a>(&'a self, obj: Option<&'a Object>) -> ResolvedName<'a> {
        match obj {
            None => ResolvedName::NotAName,
            Some(Object::Name(n)) => ResolvedName::Name(n.as_slice()),
            Some(Object::Reference(start_id)) => {
                let mut cur = *start_id;
                let mut visited: BTreeSet<ObjectId> = BTreeSet::new();
                for _ in 0..MAX_PDF_DEPTH {
                    if !visited.insert(cur) {
                        return ResolvedName::CyclicOrTooDeep;
                    }
                    if let Some(name) = self.names.get(&cur) {
                        return ResolvedName::Name(name.as_slice());
                    }
                    if let Some(&next) = self.refs.get(&cur) {
                        cur = next;
                        continue;
                    }
                    if !self.all_ids.contains(&cur) {
                        return ResolvedName::Dangling;
                    }
                    return ResolvedName::NotAName;
                }
                ResolvedName::CyclicOrTooDeep
            }
            Some(_) => ResolvedName::NotAName,
        }
    }

    /// Resolve a stream's `/Filter` value (single Name, indirect Name, or Array of Names/References).
    fn resolve_filter_names(&self, obj: Option<&Object>) -> Result<Vec<Vec<u8>>, &'static str> {
        let Some(val) = obj else {
            return Ok(Vec::new());
        };
        match val {
            Object::Name(n) => Ok(vec![n.clone()]),
            Object::Reference(id) => {
                let target = self.resolve_ref_target(*id)?;
                if let Some(n) = self.names.get(&target) {
                    return Ok(vec![n.clone()]);
                }
                if let Some(arr) = self.name_arrays.get(&target) {
                    return self.resolve_filter_array(arr);
                }
                Err("indirect /Filter does not resolve to a Name or Array of Names")
            }
            Object::Array(arr) => self.resolve_filter_array(arr),
            _ => Err("invalid PDF /Filter type"),
        }
    }

    fn resolve_filter_array(&self, arr: &[Object]) -> Result<Vec<Vec<u8>>, &'static str> {
        if arr.len() > MAX_PDF_FILTER_CHAIN {
            return Err("PDF stream /Filter chain exceeds safety limit");
        }
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            match self.resolve_name(Some(item)) {
                ResolvedName::Name(n) => out.push(n.to_vec()),
                ResolvedName::CyclicOrTooDeep => {
                    return Err("cyclic or overly deep indirect /Filter reference");
                }
                ResolvedName::Dangling => {
                    return Err("dangling indirect /Filter reference");
                }
                ResolvedName::NotAName => {
                    return Err("non-Name entry inside PDF /Filter array");
                }
            }
        }
        Ok(out)
    }
}

/// The most that `len` bytes may unpack to by `policy.sys.max_expansion_ratio`.
fn expansion_cap(len: usize, policy: &CdrPolicy) -> u64 {
    let cap = len.max(1) as f64 * policy.sys.max_expansion_ratio.max(1.0);
    // Numbers too large to hold become the largest one.
    (cap.ceil() as u64).max(MIN_EXPANSION_FLOOR_BYTES)
}

/// Bounded decompression check for FlateDecode PDF streams against `policy.sys.max_stream_bytes`,
/// `policy.sys.max_expansion_ratio`, and what is left for the whole file. Returns `Ok(Some(bytes))`
/// only when `capture_output` is true (used for `[/FlateDecode /DCTDecode]` image re-encoding), or
/// `Ok(None)` when verifying size.
fn verify_flate_stream_bounded(
    raw: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    capture_output: bool,
    left: &mut u64,
) -> Result<Option<Vec<u8>>, &'static str> {
    let hard_cap = policy
        .sys
        .max_stream_bytes
        .min(expansion_cap(raw.len(), policy))
        .min(*left);

    // Attempt standard zlib wrapper first, falling back to raw deflate if header differs
    if let Some(res) = read_bounded_flate(
        ZlibDecoder::new(raw),
        hard_cap,
        policy,
        started,
        capture_output,
        left,
    ) {
        return res;
    }
    if let Some(res) = read_bounded_flate(
        DeflateDecoder::new(raw),
        hard_cap,
        policy,
        started,
        capture_output,
        left,
    ) {
        return res;
    }
    // Non-standard or corrupted Flate stream: fail closed if it cannot be verified
    Err("malformed or undecodable FlateDecode PDF stream")
}

fn read_bounded_flate<R: Read>(
    mut reader: R,
    hard_cap: u64,
    policy: &CdrPolicy,
    started: Instant,
    capture_output: bool,
    left: &mut u64,
) -> Option<Result<Option<Vec<u8>>, &'static str>> {
    let mut total = 0u64;
    let mut chunk = [0u8; 16_384];
    let mut captured = Vec::new();
    let mut iters = 0usize;

    loop {
        iters = iters.saturating_add(1);
        if iters.is_multiple_of(64) && is_timed_out(started, policy) {
            return Some(Err("timeout while decompressing PDF stream"));
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                *left = left.saturating_sub(total);
                return Some(Ok(if capture_output { Some(captured) } else { None }));
            }
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > hard_cap {
                    return Some(Err(
                        "decompressed PDF stream exceeds max_stream_bytes or max_expansion_ratio",
                    ));
                }
                if capture_output {
                    captured.extend_from_slice(&chunk[..n]);
                }
            }
            Err(_) => {
                // Signal caller to try fallback decoder if zero bytes decoded
                if total == 0 {
                    return None;
                }
                return Some(Err("corrupt FlateDecode stream payload"));
            }
        }
    }
}

/// Resolve an integer property on a PDF dictionary (handling direct Integer or indirect Integer).
fn resolve_int_prop(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<i64> {
    match dict.get(key).ok()? {
        Object::Integer(v) => Some(*v),
        Object::Reference(id) => match doc.get_object(*id).ok()? {
            Object::Integer(v) => Some(*v),
            _ => None,
        },
        _ => None,
    }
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
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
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
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
        );
    }

    // 0. Validate trailer `/Root` MUST be an indirect `Object::Reference` to a valid Dictionary
    //    (prevents inline `/Root` catalog bypasses in F-7d5c7c5419).
    match doc.trailer.get(b"Root") {
        Ok(Object::Reference(root_id)) => {
            if !matches!(doc.objects.get(root_id), Some(Object::Dictionary(_))) {
                collector.record_issue(
                    1012,
                    "PDF-MALFORMED",
                    "pdf.structure",
                    "pdf/trailer/Root",
                    "PDF trailer /Root reference does not point to a valid Catalog dictionary",
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return disallowed_pdf_result(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    original_bytes.len(),
                    original_sha256,
                    detection_method,
                    started,
                );
            }
        }
        _ => {
            collector.record_issue(
                1012,
                "PDF-MALFORMED",
                "pdf.structure",
                "pdf/trailer/Root",
                "PDF trailer /Root must be an indirect object reference (inline /Root rejected)",
                "high",
                ProcessingResultCode::Rejected,
            );
            return disallowed_pdf_result(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                original_bytes.len(),
                original_sha256,
                detection_method,
                started,
            );
        }
    }

    // How the file has to be handled is written among properties that do not stay. The labels go back
    // when everything else is done.
    let labels = (policy.text.security_labels == PolicyAction::Allow
        && policy.pdf.metadata == PolicyAction::Sanitise)
        .then(|| PdfLabels::take(doc));

    // 1. Trailer `/Info` (`1007`) and trailer allowlist/sanitization
    if doc.trailer.has(b"Info")
        && pdf_apply(
            &mut collector,
            policy.pdf.metadata,
            1007,
            "PDF-META",
            "pdf.metadata",
            "pdf/trailer/Info".to_string(),
            "PDF document information metadata dictionary (/Info)",
            "medium",
        )
    {
        doc.trailer.remove(b"Info");
    }

    // Build lightweight indirect-reference resolver BEFORE mutating objects
    let resolver = PdfRefResolver::from_doc(doc);

    // Pre-scan all objects for:
    // - Stream size & bounded FlateDecode decompression bomb checks (`F-fd314dabf2`)
    // - Image XObject IDs (including indirect `/Subtype 10 0 R`) (`F-43cf609043`, `X-59969f0193`)
    // - Stripped annotation IDs (including indirect `/Subtype`)
    // - Indirect `/XObject` dict IDs, `/Annots` array IDs, and `/Names` dict IDs
    let mut image_obj_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut stripped_annot_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut indirect_xobject_dict_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut indirect_annots_array_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut stream_count = 0usize;
    let mut left_to_unpack = expansion_cap(original_bytes.len(), policy);

    let obj_ids: Vec<ObjectId> = doc.objects.keys().copied().collect();
    for id in &obj_ids {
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
            return disallowed_pdf_result(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                original_bytes.len(),
                original_sha256,
                detection_method,
                started,
            );
        }

        if let Some(obj) = doc.objects.get(id) {
            if let Object::Stream(stream) = obj {
                stream_count += 1;
                let stream_len = stream.content.len() as u64;
                if stream_len > policy.sys.max_stream_bytes {
                    let act_san = pdf_apply(
                        &mut collector,
                        policy.pdf.value_outside_reasonable_limits,
                        1013,
                        "PDF-LIMIT",
                        "pdf.value_outside_reasonable_limits",
                        format!("pdf/obj/{}_{}", id.0, id.1),
                        format!(
                            "PDF stream size ({stream_len} bytes) exceeds limit ({})",
                            policy.sys.max_stream_bytes
                        ),
                        "high",
                    );
                    if act_san || collector.disallowed {
                        // Fail closed when value_outside_reasonable_limits triggers Sanitise or Disallow
                        collector.record_issue(
                            1013,
                            "PDF-LIMIT",
                            "pdf.value_outside_reasonable_limits",
                            format!("pdf/obj/{}_{}", id.0, id.1),
                            format!(
                                "Blocked PDF stream ({stream_len} bytes) exceeding max_stream_bytes ({})",
                                policy.sys.max_stream_bytes
                            ),
                            "high",
                            ProcessingResultCode::StructuralLimitExceeded,
                        );
                        return disallowed_pdf_result(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            original_bytes.len(),
                            original_sha256,
                            detection_method,
                            started,
                        );
                    }
                }

                // Resolve `/Filter` (including indirect references) and verify FlateDecode decompression bounds
                let filters = match resolver.resolve_filter_names(stream.dict.get(b"Filter").ok()) {
                    Ok(f) => f,
                    Err(reason) => {
                        collector.record_issue(
                            9003,
                            "SYS-STREAMBOMB",
                            "sys.limits",
                            format!("pdf/obj/{}_{}/Filter", id.0, id.1),
                            format!("Rejected invalid PDF stream /Filter: {reason}"),
                            "high",
                            ProcessingResultCode::StructuralLimitExceeded,
                        );
                        return disallowed_pdf_result(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            original_bytes.len(),
                            original_sha256,
                            detection_method,
                            started,
                        );
                    }
                };
                // Enforce bounded multi-stage FlateDecode decompression check when leading filter(s) are FlateDecode
                let leading_flate_stages = filters
                    .iter()
                    .take_while(|f| f.as_slice() == b"FlateDecode" || f.as_slice() == b"Fl")
                    .count();
                if leading_flate_stages > 0 {
                    let mut stage_buf: Option<Vec<u8>> = None;
                    for stage in 0..leading_flate_stages {
                        let input_slice: &[u8] = stage_buf.as_deref().unwrap_or(&stream.content);
                        let need_capture = stage + 1 < leading_flate_stages;
                        match verify_flate_stream_bounded(
                            input_slice,
                            policy,
                            started,
                            need_capture,
                            &mut left_to_unpack,
                        ) {
                            Ok(next_bytes) => {
                                stage_buf = next_bytes;
                            }
                            Err(reason) => {
                                let rc = if reason.contains("timeout") {
                                    ProcessingResultCode::TimeoutExceeded
                                } else {
                                    ProcessingResultCode::ExceededArchiveExpansionFactor
                                };
                                collector.record_issue(
                                    9003,
                                    "SYS-STREAMBOMB",
                                    "sys.limits",
                                    format!("pdf/obj/{}_{}", id.0, id.1),
                                    format!("Blocked PDF FlateDecode stream: {reason}"),
                                    "high",
                                    rc,
                                );
                                return disallowed_pdf_result(
                                    collector,
                                    policy,
                                    file_type,
                                    original_filename,
                                    safe_name,
                                    original_bytes.len(),
                                    original_sha256,
                                    detection_method,
                                    started,
                                );
                            }
                        }
                    }
                }

                // Resolve `/Subtype` (including indirect object references)
                match resolver.resolve_name(stream.dict.get(b"Subtype").ok()) {
                    ResolvedName::Name(b"Image") => {
                        image_obj_ids.insert(*id);
                    }
                    ResolvedName::CyclicOrTooDeep | ResolvedName::Dangling => {
                        collector.record_issue(
                            1012,
                            "PDF-MALFORMED",
                            "pdf.structure",
                            format!("pdf/obj/{}_{}/Subtype", id.0, id.1),
                            "Cyclic or dangling indirect /Subtype reference on PDF stream",
                            "high",
                            ProcessingResultCode::Rejected,
                        );
                        return disallowed_pdf_result(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            original_bytes.len(),
                            original_sha256,
                            detection_method,
                            started,
                        );
                    }
                    _ => {}
                }
            }

            if let Some(dict) = object_dict(obj) {
                match resolver.resolve_name(dict.get(b"Subtype").ok()) {
                    ResolvedName::Name(b"FileAttachment")
                        if policy.pdf.embedded_files == PolicyAction::Sanitise =>
                    {
                        stripped_annot_ids.insert(*id);
                    }
                    ResolvedName::Name(b"RichMedia" | b"Screen" | b"Movie" | b"Sound" | b"3D")
                        if policy.pdf.actions == PolicyAction::Sanitise =>
                    {
                        stripped_annot_ids.insert(*id);
                    }
                    ResolvedName::CyclicOrTooDeep | ResolvedName::Dangling => {
                        collector.record_issue(
                            1012,
                            "PDF-MALFORMED",
                            "pdf.structure",
                            format!("pdf/obj/{}_{}/Subtype", id.0, id.1),
                            "Cyclic or dangling indirect /Subtype reference on PDF dictionary",
                            "high",
                            ProcessingResultCode::Rejected,
                        );
                        return disallowed_pdf_result(
                            collector,
                            policy,
                            file_type,
                            original_filename,
                            safe_name,
                            original_bytes.len(),
                            original_sha256,
                            detection_method,
                            started,
                        );
                    }
                    _ => {}
                }

                // Collect indirect `/XObject` dicts and indirect `/Annots` arrays (recursively in nested dicts like `/Resources`)
                collect_indirect_resource_targets(
                    dict,
                    &resolver,
                    &mut indirect_xobject_dict_ids,
                    &mut indirect_annots_array_ids,
                    0,
                );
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

    // Evaluate and sanitize/re-encode embedded image XObjects (`1009`, fixes X-59969f0193)
    let mut strip_images = false;
    for &img_id in &image_obj_ids {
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
            return disallowed_pdf_result(
                collector,
                policy,
                file_type,
                original_filename,
                safe_name,
                original_bytes.len(),
                original_sha256,
                detection_method,
                started,
            );
        }

        let action = policy.pdf.embedded_images;
        if action == PolicyAction::Disallow {
            let _ = pdf_apply(
                &mut collector,
                action,
                1009,
                "PDF-IMAGE",
                "pdf.embedded_images",
                format!("pdf/obj/{}_{}", img_id.0, img_id.1),
                "Embedded PDF image XObject (/Subtype /Image)",
                "medium",
            );
            break;
        } else if action == PolicyAction::Sanitise {
            if pdf_apply(
                &mut collector,
                action,
                1009,
                "PDF-IMAGE",
                "pdf.embedded_images",
                format!("pdf/obj/{}_{}", img_id.0, img_id.1),
                "Embedded PDF image XObject (/Subtype /Image)",
                "medium",
            ) {
                strip_images = true;
            }
        } else {
            // PolicyAction::Allow -> validate filters and cleanly pixel-re-encode embedded images!
            let img_loc = format!("pdf/obj/{}_{}", img_id.0, img_id.1);
            let (filters, width_opt, height_opt, raw_content) = match doc.objects.get(&img_id) {
                Some(Object::Stream(stream)) => {
                    let filters = resolver
                        .resolve_filter_names(stream.dict.get(b"Filter").ok())
                        .unwrap_or_default();
                    let w = resolve_int_prop(doc, &stream.dict, b"Width");
                    let h = resolve_int_prop(doc, &stream.dict, b"Height");
                    (filters, w, h, stream.content.clone())
                }
                _ => continue,
            };

            // Reject high-risk / undecodable PDF image filters (JBIG2Decode, JPXDecode, Crypt)
            if filters
                .iter()
                .any(|f| matches!(f.as_slice(), b"JBIG2Decode" | b"JPXDecode" | b"Crypt"))
            {
                collector.record_issue(
                    1009,
                    "PDF-IMAGE",
                    "pdf.embedded_images",
                    img_loc,
                    "Blocked high-risk embedded PDF image XObject filter (JBIG2Decode/JPXDecode/Crypt)",
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return disallowed_pdf_result(
                    collector,
                    policy,
                    file_type,
                    original_filename,
                    safe_name,
                    original_bytes.len(),
                    original_sha256,
                    detection_method,
                    started,
                );
            }

            // Enforce pixel dimension limits on image XObject dictionary
            if let (Some(w), Some(h)) = (width_opt, height_opt) {
                if w <= 0
                    || h <= 0
                    || w > MAX_PDF_RAW_IMAGE_DIM
                    || h > MAX_PDF_RAW_IMAGE_DIM
                    || w.saturating_mul(h) > MAX_PDF_RAW_IMAGE_PIXELS
                {
                    collector.record_issue(
                        4004,
                        "IMG-DIMLIMIT",
                        "image.structure",
                        img_loc,
                        format!("Embedded PDF image dimensions {w}x{h} exceed safety limits"),
                        "high",
                        ProcessingResultCode::StructuralLimitExceeded,
                    );
                    return disallowed_pdf_result(
                        collector,
                        policy,
                        file_type,
                        original_filename,
                        safe_name,
                        original_bytes.len(),
                        original_sha256,
                        detection_method,
                        started,
                    );
                }
            }

            // Re-encode DCTDecode (JPEG) streams through `image-cdr`
            let is_dct = filters.iter().any(|f| f == b"DCTDecode" || f == b"DCT");
            if is_dct {
                let jpeg_bytes = if filters.len() == 1 {
                    raw_content
                } else if filters.len() == 2
                    && (filters[0] == b"FlateDecode" || filters[0] == b"Fl")
                    && (filters[1] == b"DCTDecode" || filters[1] == b"DCT")
                {
                    // It was counted above.
                    let mut left = u64::MAX;
                    match verify_flate_stream_bounded(
                        &raw_content,
                        policy,
                        started,
                        true,
                        &mut left,
                    ) {
                        Ok(Some(b)) => b,
                        _ => {
                            collector.record_issue(
                                1009,
                                "PDF-IMAGE",
                                "pdf.embedded_images",
                                img_loc,
                                "Failed to decode FlateDecode+DCTDecode embedded PDF image",
                                "high",
                                ProcessingResultCode::BlockedByCdr,
                            );
                            return disallowed_pdf_result(
                                collector,
                                policy,
                                file_type,
                                original_filename,
                                safe_name,
                                original_bytes.len(),
                                original_sha256,
                                detection_method,
                                started,
                            );
                        }
                    }
                } else {
                    collector.record_issue(
                        1009,
                        "PDF-IMAGE",
                        "pdf.embedded_images",
                        img_loc,
                        "Unsupported chained filter on embedded PDF DCTDecode image",
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    return disallowed_pdf_result(
                        collector,
                        policy,
                        file_type,
                        original_filename,
                        safe_name,
                        original_bytes.len(),
                        original_sha256,
                        detection_method,
                        started,
                    );
                };

                // Viewers ignore EXIF orientation inside a PDF, so it must not be applied here:
                // that would swap the sides of an image whose size the PDF declares.
                let had_exif = jpeg_bytes.len();
                let jpeg_bytes = jpeg_without_app1(jpeg_bytes);
                let had_exif = jpeg_bytes.len() != had_exif;
                let is_cmyk = jpeg_component_count(&jpeg_bytes) == Some(4);
                let img_sha = sha256_hex(&jpeg_bytes);
                let (img_rep, img_out) = protect_image(
                    &jpeg_bytes,
                    SupportedImageFormat::Jpeg,
                    "pdf image xobject",
                    "image/jpeg",
                    "pdf_image.jpg",
                    "pdf_image.jpg",
                    &img_sha,
                    policy,
                    started,
                );
                collector.note_allowed_qr_codes(&img_rep, &img_loc);
                for mut item in img_rep
                    .sanitisation_items
                    .into_iter()
                    .filter(|i| i.item_id == 4005)
                {
                    item.location = img_loc.clone();
                    collector.push_sanitisation_item(item);
                }
                if img_rep.outcome == CdrOutcome::Disallowed || img_out.is_none() {
                    collector.record_issue(
                        1009,
                        "PDF-IMAGE",
                        "pdf.embedded_images",
                        img_loc,
                        "Corrupt or disallowed embedded JPEG XObject blocked by image-cdr",
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    return disallowed_pdf_result(
                        collector,
                        policy,
                        file_type,
                        original_filename,
                        safe_name,
                        original_bytes.len(),
                        original_sha256,
                        detection_method,
                        started,
                    );
                }

                let clean_jpeg = img_out.unwrap();
                if let Some(Object::Stream(stream)) = doc.objects.get_mut(&img_id) {
                    stream
                        .dict
                        .set("Filter", Object::Name(b"DCTDecode".to_vec()));
                    stream
                        .dict
                        .set("Length", Object::Integer(clean_jpeg.len() as i64));
                    // These described the old filter chain.
                    stream.dict.remove(b"DecodeParms");
                    stream.dict.remove(b"DP");
                    if is_cmyk {
                        // The pixels are RGB now, so the declared colour space must be too.
                        stream
                            .dict
                            .set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
                        stream.dict.remove(b"CS");
                        stream.dict.remove(b"Decode");
                        stream.dict.remove(b"D");
                    }
                    stream.content = clean_jpeg;
                }

                if img_rep.outcome == CdrOutcome::Sanitised || had_exif {
                    collector.record_remedy(
                        1009,
                        "PDF-IMAGE",
                        "pdf.embedded_images",
                        img_loc,
                        "Re-encoded embedded PDF JPEG XObject via image-cdr (stripped metadata/trailing payload)",
                        "medium",
                    );
                } else {
                    let _ = pdf_apply(
                        &mut collector,
                        PolicyAction::Allow,
                        1009,
                        "PDF-IMAGE",
                        "pdf.embedded_images",
                        img_loc,
                        "Embedded PDF JPEG XObject cleanly pixel-re-encoded",
                        "medium",
                    );
                }
            } else {
                let _ = pdf_apply(
                    &mut collector,
                    PolicyAction::Allow,
                    1009,
                    "PDF-IMAGE",
                    "pdf.embedded_images",
                    img_loc,
                    "Embedded PDF image XObject (/Subtype /Image)",
                    "medium",
                );
            }
        }
    }

    if collector.disallowed {
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
        );
    }

    clean_qr_codes(doc, &image_obj_ids, policy, &mut collector);
    if collector.disallowed {
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
        );
    }

    // 2. Sanitize `doc.trailer` itself and drop any unexpected non-standard trailer keys
    let mut step_counter = 0usize;
    sanitize_lopdf_dict(
        &mut doc.trailer,
        "pdf/trailer",
        policy,
        &resolver,
        &image_obj_ids,
        strip_images,
        &stripped_annot_ids,
        0,
        started,
        &mut step_counter,
        &mut collector,
    );
    if !collector.disallowed {
        let is_xref_stream_trailer = matches!(
            doc.trailer.get(b"Type"),
            Ok(Object::Name(n)) if n.as_slice() == b"XRef"
        );
        let extra_trailer_keys: Vec<Vec<u8>> = doc
            .trailer
            .iter()
            .filter_map(|(k, _)| {
                let allowed_standard = matches!(
                    k.as_slice(),
                    b"Root" | b"Size" | b"ID" | b"Info" | b"Prev" | b"XRefStm"
                );
                let allowed_xref_stream = is_xref_stream_trailer
                    && matches!(
                        k.as_slice(),
                        b"Type" | b"W" | b"Index" | b"Filter" | b"Length" | b"DecodeParms"
                    );
                if allowed_standard || allowed_xref_stream {
                    None
                } else {
                    Some(k.clone())
                }
            })
            .collect();
        for k in extra_trailer_keys {
            doc.trailer.remove(&k);
            collector.record_remedy(
                1010,
                "PDF-TRAILER",
                "pdf.structure",
                join_pdf_loc("pdf/trailer", &k),
                format!(
                    "Removed non-standard PDF trailer key /{}",
                    String::from_utf8_lossy(&k)
                ),
                "low",
            );
        }
    }

    // 3. Walk every PDF object dictionary & array and enforce all switches
    for id in obj_ids {
        if collector.disallowed {
            break;
        }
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
            break;
        }

        if let Some(mut obj) = doc.objects.remove(&id) {
            let loc = format!("pdf/obj/{}_{}", id.0, id.1);
            sanitize_lopdf_object(
                &mut obj,
                &loc,
                policy,
                &resolver,
                &image_obj_ids,
                strip_images,
                &stripped_annot_ids,
                0,
                started,
                &mut step_counter,
                &mut collector,
            );
            doc.objects.insert(id, obj);
            if collector.disallowed {
                break;
            }
        }
    }

    if collector.disallowed {
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
        );
    }

    if let Some(labels) = labels {
        labels.put_back(doc);
    }

    // 4. Clean indirect `/XObject` dictionaries and explicitly remove stripped image objects (`F-43cf609043`)
    if strip_images {
        for xobj_dict_id in &indirect_xobject_dict_ids {
            if let Some(Object::Dictionary(xobjs)) = doc.objects.get_mut(xobj_dict_id) {
                let rm_keys: Vec<Vec<u8>> = xobjs
                    .iter()
                    .filter_map(|(k, v)| match v {
                        Object::Reference(rid) => {
                            let resolved = resolver.resolve_ref_target(*rid).unwrap_or(*rid);
                            if image_obj_ids.contains(rid) || image_obj_ids.contains(&resolved) {
                                Some(k.clone())
                            } else {
                                None
                            }
                        }
                        _ => None,
                    })
                    .collect();
                for k in rm_keys {
                    xobjs.remove(&k);
                }
            }
        }
        for img_id in &image_obj_ids {
            doc.objects.remove(img_id);
        }
    }

    // Clean indirect `/Annots` arrays and explicitly remove stripped annotation objects (`F-43cf609043`)
    if !stripped_annot_ids.is_empty() {
        for annots_arr_id in &indirect_annots_array_ids {
            if let Some(Object::Array(annots)) = doc.objects.get_mut(annots_arr_id) {
                annots.retain(|item| match item {
                    Object::Reference(rid) => {
                        let resolved = resolver.resolve_ref_target(*rid).unwrap_or(*rid);
                        !stripped_annot_ids.contains(rid) && !stripped_annot_ids.contains(&resolved)
                    }
                    _ => true,
                });
            }
        }
        for annot_id in &stripped_annot_ids {
            doc.objects.remove(annot_id);
        }
    }

    // 5. Prune unreachable objects (transitive reachability from trailer), strip unpacked /ObjStm,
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
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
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

    // 6. ALWAYS rebuild, renumber, and cleanly re-serialize via `doc.save_to()` (fixes F-5312d7002e
    //    and F-03122b8c66: never return raw unmodified `original_bytes`, and fail closed on save error).
    doc.trailer.remove(b"Prev");
    doc.trailer.remove(b"XRefStm");
    doc.renumber_objects();

    let mut out_cursor = Cursor::new(Vec::new());
    let has_root = matches!(
        doc.trailer.get(b"Root").and_then(Object::as_reference),
        Ok(root) if matches!(doc.objects.get(&root), Some(Object::Dictionary(_)))
    );
    let saved = if has_root {
        doc.save_to(&mut out_cursor).map_err(|err| err.to_string())
    } else {
        Err("nothing is left of the document".to_string())
    };
    if let Err(err) = saved {
        collector.record_issue(
            1012,
            "PDF-MALFORMED",
            "pdf.structure",
            safe_name,
            format!("Failed to rebuild/serialize sanitized PDF (fail-closed): {err}"),
            "high",
            ProcessingResultCode::BlockedByCdr,
        );
        return disallowed_pdf_result(
            collector,
            policy,
            file_type,
            original_filename,
            safe_name,
            original_bytes.len(),
            original_sha256,
            detection_method,
            started,
        );
    }

    let out_bytes = out_cursor.into_inner();
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let sanitized_sha256 = sha256_hex(&out_bytes);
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

fn collect_indirect_resource_targets(
    dict: &Dictionary,
    resolver: &PdfRefResolver,
    xobject_dict_ids: &mut BTreeSet<ObjectId>,
    annots_array_ids: &mut BTreeSet<ObjectId>,
    depth: usize,
) {
    if depth > MAX_PDF_DEPTH {
        return;
    }
    if let Ok(Object::Reference(rid)) = dict.get(b"XObject") {
        if let Ok(target) = resolver.resolve_ref_target(*rid) {
            xobject_dict_ids.insert(target);
        }
    }
    if let Ok(Object::Reference(rid)) = dict.get(b"Annots") {
        if let Ok(target) = resolver.resolve_ref_target(*rid) {
            annots_array_ids.insert(target);
        }
    }
    for (_, val) in dict.iter() {
        if let Object::Dictionary(sub) = val {
            collect_indirect_resource_targets(
                sub,
                resolver,
                xobject_dict_ids,
                annots_array_ids,
                depth + 1,
            );
        }
    }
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
/// The security labels of a PDF: those of Microsoft Purview among the properties of the document, and those
/// of STANAG 4774 in the XML properties. Where they were is kept if there was nothing else.
struct PdfLabels {
    purview: Option<(Option<ObjectId>, Dictionary)>,
    label: Option<(Option<ObjectId>, String)>,
}

impl PdfLabels {
    /// Find the labels, and take away the properties if they have nothing else in them.
    fn take(doc: &mut Document) -> Self {
        let info = doc.trailer.get(b"Info").ok();
        let info_at = info.and_then(|info| info.as_reference().ok());
        let info = match info_at {
            Some(id) => doc.get_dictionary(id).ok(),
            None => info.and_then(|info| info.as_dict().ok()),
        };
        let mut purview = Dictionary::new();
        let mut is_only_labels = true;
        for (name, value) in info.into_iter().flat_map(Dictionary::iter) {
            let is_label = std::str::from_utf8(name).is_ok_and(is_label_property);
            let text = lopdf::decode_text_string(value).ok();
            let text = text.filter(|_| is_label);
            let kept = text.as_deref().and_then(label_value);
            is_only_labels &= kept.is_some() && kept == text;
            if let Some(kept) = kept {
                purview.set(name.clone(), lopdf::text_string(&kept));
            }
        }
        let info_at = info_at.filter(|_| is_only_labels && !purview.is_empty());
        if let Some(id) = info_at {
            doc.trailer.remove(b"Info");
            doc.objects.remove(&id);
        }

        let catalog = doc.catalog().ok();
        let properties = catalog.and_then(|catalog| catalog.get(b"Metadata").ok());
        let properties_at = properties.and_then(|p| p.as_reference().ok());
        let stream = properties_at.and_then(|id| doc.get_object(id).ok()?.as_stream().ok());
        // Some are compressed, and some are not.
        let text = stream.map(|stream| {
            let unpacked = stream.decompressed_content_with_limit(MAX_PROPERTIES);
            unpacked.unwrap_or_else(|_| stream.content.clone())
        });
        let text = text.unwrap_or_default();
        let labels = security_labels::find(&String::from_utf8_lossy(&text));
        let label = (!labels.is_empty()).then(|| security_labels::as_properties(&labels));
        let is_only_label = label.as_ref().is_some_and(|label| label.as_bytes() == text);
        let properties_at = properties_at.filter(|_| is_only_label);
        if let Some(id) = properties_at {
            doc.objects.remove(&id);
            if let Ok(catalog) = doc.catalog_mut() {
                catalog.remove(b"Metadata");
            }
        }
        Self {
            purview: (!purview.is_empty()).then_some((info_at, purview)),
            label: label.map(|label| (properties_at, label)),
        }
    }

    fn put_back(self, doc: &mut Document) {
        fn put(doc: &mut Document, at: Option<ObjectId>, object: Object) -> ObjectId {
            let at = at.unwrap_or_else(|| doc.new_object_id());
            doc.objects.insert(at, object);
            at
        }
        if let Some((at, purview)) = self.purview {
            let id = put(doc, at, Object::Dictionary(purview));
            doc.trailer.set("Info", id);
        }
        if let Some((at, label)) = self.label {
            let kind = dictionary! { "Type" => "Metadata", "Subtype" => "XML" };
            let stream = Stream::new(kind, label.into_bytes());
            let id = put(doc, at, Object::Stream(stream));
            if let Ok(catalog) = doc.catalog_mut() {
                catalog.set("Metadata", id);
            }
        }
    }
}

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

#[allow(clippy::too_many_arguments)]
fn sanitize_lopdf_object(
    obj: &mut Object,
    loc: &str,
    policy: &CdrPolicy,
    resolver: &PdfRefResolver,
    image_obj_ids: &BTreeSet<ObjectId>,
    strip_images: bool,
    stripped_annot_ids: &BTreeSet<ObjectId>,
    depth: usize,
    started: Instant,
    step_counter: &mut usize,
    collector: &mut ReportCollector,
) {
    *step_counter = step_counter.saturating_add(1);
    if (*step_counter).is_multiple_of(1024) && is_timed_out(started, policy) {
        collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            loc,
            format!("PDF CDR exceeded {}s timeout", policy.sys.timeout_secs),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return;
    }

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
                resolver,
                image_obj_ids,
                strip_images,
                stripped_annot_ids,
                depth + 1,
                started,
                step_counter,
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
                    && pdf_apply(
                        collector,
                        policy.pdf.embedded_files,
                        1004,
                        "PDF-EXTSTREAM",
                        "pdf.embedded_files",
                        join_pdf_loc(loc, key),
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
                resolver,
                image_obj_ids,
                strip_images,
                stripped_annot_ids,
                depth + 1,
                started,
                step_counter,
                collector,
            );
        }
        Object::Array(arr) => {
            if arr.len() > MAX_PDF_DICT_OR_ARRAY_LEN {
                let act_san = pdf_apply(
                    collector,
                    policy.pdf.value_outside_reasonable_limits,
                    1013,
                    "PDF-LIMIT",
                    "pdf.value_outside_reasonable_limits",
                    loc.to_string(),
                    format!("PDF array length ({}) exceeds safety limit", arr.len()),
                    "high",
                );
                if act_san || collector.disallowed {
                    collector.record_issue(
                        1013,
                        "PDF-LIMIT",
                        "pdf.value_outside_reasonable_limits",
                        loc,
                        format!(
                            "Blocked oversized PDF array ({} entries > {MAX_PDF_DICT_OR_ARRAY_LEN})",
                            arr.len()
                        ),
                        "high",
                        ProcessingResultCode::StructuralLimitExceeded,
                    );
                    return;
                }
            }
            for item in arr.iter_mut() {
                sanitize_lopdf_object(
                    item,
                    loc,
                    policy,
                    resolver,
                    image_obj_ids,
                    strip_images,
                    stripped_annot_ids,
                    depth + 1,
                    started,
                    step_counter,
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
    resolver: &PdfRefResolver,
    image_obj_ids: &BTreeSet<ObjectId>,
    strip_images: bool,
    stripped_annot_ids: &BTreeSet<ObjectId>,
    depth: usize,
    started: Instant,
    step_counter: &mut usize,
    collector: &mut ReportCollector,
) {
    *step_counter = step_counter.saturating_add(1);
    if (*step_counter).is_multiple_of(1024) && is_timed_out(started, policy) {
        collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            loc,
            format!("PDF CDR exceeded {}s timeout", policy.sys.timeout_secs),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return;
    }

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
        let act_san = pdf_apply(
            collector,
            policy.pdf.value_outside_reasonable_limits,
            1013,
            "PDF-LIMIT",
            "pdf.value_outside_reasonable_limits",
            loc.to_string(),
            format!("PDF dictionary size ({}) exceeds safety limit", dict.len()),
            "high",
        );
        if act_san || collector.disallowed {
            collector.record_issue(
                1013,
                "PDF-LIMIT",
                "pdf.value_outside_reasonable_limits",
                loc,
                format!(
                    "Blocked oversized PDF dictionary ({} keys > {MAX_PDF_DICT_OR_ARRAY_LEN})",
                    dict.len()
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return;
        }
    }

    // First recurse into all child values using bounded `join_pdf_loc` (fixes F-c724f1e522)
    let keys: Vec<Vec<u8>> = dict.iter().map(|(k, _)| k.clone()).collect();
    for k in &keys {
        if let Ok(val) = dict.get_mut(k) {
            let child_loc = join_pdf_loc(loc, k);
            sanitize_lopdf_object(
                val,
                &child_loc,
                policy,
                resolver,
                image_obj_ids,
                strip_images,
                stripped_annot_ids,
                depth + 1,
                started,
                step_counter,
                collector,
            );
            if collector.disallowed {
                return;
            }
        }
    }

    // Helper: fail closed on cyclic/dangling indirect references on security-relevant keys
    let resolved_type = match resolver.resolve_name(dict.get(b"Type").ok()) {
        ResolvedName::Name(n) => Some(n.to_vec()),
        ResolvedName::NotAName => None,
        ResolvedName::CyclicOrTooDeep | ResolvedName::Dangling => {
            collector.record_issue(
                1012,
                "PDF-MALFORMED",
                "pdf.structure",
                join_pdf_loc(loc, b"Type"),
                "Cyclic or dangling indirect /Type reference in PDF dictionary",
                "high",
                ProcessingResultCode::Rejected,
            );
            return;
        }
    };
    let resolved_ft = match resolver.resolve_name(dict.get(b"FT").ok()) {
        ResolvedName::Name(n) => Some(n.to_vec()),
        ResolvedName::NotAName => None,
        ResolvedName::CyclicOrTooDeep | ResolvedName::Dangling => {
            collector.record_issue(
                1012,
                "PDF-MALFORMED",
                "pdf.structure",
                join_pdf_loc(loc, b"FT"),
                "Cyclic or dangling indirect /FT reference in PDF dictionary",
                "high",
                ProcessingResultCode::Rejected,
            );
            return;
        }
    };

    // Check if this dictionary is a Digital Signature object or signature field (`1008`)
    let is_sig_dict = resolved_type.as_deref() == Some(b"Sig")
        || resolved_ft.as_deref() == Some(b"Sig")
        || dict.has(b"ByteRange");
    if is_sig_dict
        && pdf_apply(
            collector,
            policy.pdf.digital_signatures,
            1008,
            "PDF-SIG",
            "pdf.digital_signatures",
            loc.to_string(),
            "PDF digital signature (/Sig or /ByteRange)",
            "low",
        )
    {
        dict.remove(b"ByteRange");
        dict.remove(b"Contents");
        dict.remove(b"Cert");
        dict.remove(b"SubFilter");
        dict.remove(b"Filter");
        if resolved_ft.as_deref() == Some(b"Sig") {
            dict.remove(b"FT");
            dict.remove(b"V");
        }
        if resolved_type.as_deref() == Some(b"Sig") {
            dict.remove(b"Type");
        }
    }

    // Check /S action subtype on this dictionary (dereferencing indirect references — fixes F-43cf609043)
    let action_subtype = match resolver.resolve_name(dict.get(b"S").ok()) {
        ResolvedName::Name(n) => Some(n.to_vec()),
        ResolvedName::NotAName => None,
        ResolvedName::CyclicOrTooDeep | ResolvedName::Dangling => {
            collector.record_issue(
                1012,
                "PDF-MALFORMED",
                "pdf.structure",
                join_pdf_loc(loc, b"S"),
                "Cyclic or dangling indirect /S action reference in PDF dictionary",
                "high",
                ProcessingResultCode::Rejected,
            );
            return;
        }
    };
    if let Some(ref s) = action_subtype {
        match s.as_slice() {
            b"JavaScript" => {
                if pdf_apply(
                    collector,
                    policy.pdf.javascript,
                    1001,
                    "PDF-JS",
                    "pdf.javascript",
                    join_pdf_loc(loc, b"JavaScript"),
                    "PDF JavaScript action (/S /JavaScript)",
                    "high",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"JS");
                }
            }
            b"URI" => {
                if pdf_apply(
                    collector,
                    policy.pdf.external_links,
                    1005,
                    "PDF-URI",
                    "pdf.external_links",
                    join_pdf_loc(loc, b"URI"),
                    "PDF external URI action (/S /URI)",
                    "medium",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"URI");
                }
            }
            b"GoTo" => {
                if pdf_apply(
                    collector,
                    policy.pdf.internal_hyperlinks,
                    1006,
                    "PDF-GOTO",
                    "pdf.internal_hyperlinks",
                    join_pdf_loc(loc, b"GoTo"),
                    "PDF internal GoTo hyperlink action (/S /GoTo)",
                    "medium",
                ) {
                    dict.remove(b"S");
                    dict.remove(b"D");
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
                if pdf_apply(
                    collector,
                    policy.pdf.actions,
                    1002,
                    code,
                    "pdf.actions",
                    join_pdf_loc(loc, s),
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
                    dict.remove(b"D");
                    dict.remove(b"N");
                    dict.remove(b"T");
                    dict.remove(b"R");
                }
            }
            _ => {}
        }
    }

    // Resolve /Subtype (including indirect object references — fixes F-43cf609043)
    let resolved_subtype = match resolver.resolve_name(dict.get(b"Subtype").ok()) {
        ResolvedName::Name(n) => Some(n.to_vec()),
        ResolvedName::NotAName => None,
        ResolvedName::CyclicOrTooDeep | ResolvedName::Dangling => {
            collector.record_issue(
                1012,
                "PDF-MALFORMED",
                "pdf.structure",
                join_pdf_loc(loc, b"Subtype"),
                "Cyclic or dangling indirect /Subtype reference in PDF dictionary",
                "high",
                ProcessingResultCode::Rejected,
            );
            return;
        }
    };

    if let Some(ref sub) = resolved_subtype {
        if matches!(
            sub.as_slice(),
            b"RichMedia" | b"Screen" | b"Movie" | b"Sound" | b"3D"
        ) {
            let sub_name = String::from_utf8_lossy(sub);
            let code = if matches!(sub.as_slice(), b"RichMedia" | b"3D") {
                "PDF-RICHMEDIA"
            } else {
                "PDF-ACTION"
            };
            if pdf_apply(
                collector,
                policy.pdf.actions,
                1002,
                code,
                "pdf.actions",
                join_pdf_loc(loc, sub),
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
    }

    // If /JS or /JavaScript still present as keys (e.g. /Names << /JavaScript ... >>)
    if dict.has(b"JS")
        && pdf_apply(
            collector,
            policy.pdf.javascript,
            1001,
            "PDF-JS",
            "pdf.javascript",
            join_pdf_loc(loc, b"JS"),
            "Embedded PDF /JS script payload",
            "high",
        )
    {
        dict.remove(b"JS");
    }
    if dict.has(b"JavaScript")
        && pdf_apply(
            collector,
            policy.pdf.javascript,
            1001,
            "PDF-JS",
            "pdf.javascript",
            join_pdf_loc(loc, b"JavaScript"),
            "PDF /JavaScript name tree or action dictionary",
            "high",
        )
    {
        dict.remove(b"JavaScript");
    }

    let opens_at_a_page = resolver.opens_at_a_page && dict.has(b"OpenAction");
    if opens_at_a_page
        && pdf_apply(
            collector,
            policy.pdf.internal_hyperlinks,
            1006,
            "PDF-GOTO",
            "pdf.internal_hyperlinks",
            join_pdf_loc(loc, b"OpenAction"),
            "Page that is shown first (/OpenAction)",
            "medium",
        )
    {
        dict.remove(b"OpenAction");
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
            && !(opens_at_a_page && key == b"OpenAction")
            && pdf_apply(
                collector,
                policy.pdf.actions,
                1002,
                code,
                "pdf.actions",
                join_pdf_loc(loc, key),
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
        && pdf_apply(
            collector,
            policy.pdf.acroform,
            1003,
            "PDF-XFA",
            "pdf.acroform",
            join_pdf_loc(loc, b"XFA"),
            "Dynamic /XFA XML form payload",
            "high",
        )
    {
        dict.remove(b"XFA");
    }
    if dict.has(b"AcroForm")
        && pdf_apply(
            collector,
            policy.pdf.acroform,
            1003,
            "PDF-ACROFORM",
            "pdf.acroform",
            join_pdf_loc(loc, b"AcroForm"),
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
            && pdf_apply(
                collector,
                policy.pdf.embedded_files,
                1004,
                if matches!(key, b"FFilter" | b"FDecodeParms") {
                    "PDF-EXTSTREAM"
                } else {
                    "PDF-EMBEDDED"
                },
                "pdf.embedded_files",
                join_pdf_loc(loc, key),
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
    if resolved_subtype.as_deref() == Some(b"FileAttachment")
        && pdf_apply(
            collector,
            policy.pdf.embedded_files,
            1004,
            "PDF-EMBEDDED",
            "pdf.embedded_files",
            join_pdf_loc(loc, b"FileAttachment"),
            "PDF /FileAttachment annotation",
            "high",
        )
    {
        dict.remove(b"FS");
        dict.remove(b"Subtype");
    }

    // External URI key (`1005`) if still present without /S
    if dict.has(b"URI")
        && pdf_apply(
            collector,
            policy.pdf.external_links,
            1005,
            "PDF-URI",
            "pdf.external_links",
            join_pdf_loc(loc, b"URI"),
            "PDF external /URI entry",
            "medium",
        )
    {
        dict.remove(b"URI");
    }

    // Internal Link /Dest (`1006`)
    if resolved_subtype.as_deref() == Some(b"Link")
        && dict.has(b"Dest")
        && pdf_apply(
            collector,
            policy.pdf.internal_hyperlinks,
            1006,
            "PDF-GOTO",
            "pdf.internal_hyperlinks",
            join_pdf_loc(loc, b"Dest"),
            "PDF internal Link /Dest hyperlink",
            "medium",
        )
    {
        dict.remove(b"Dest");
    }

    // XMP /Metadata stream (`1007`)
    if dict.has(b"Metadata")
        && pdf_apply(
            collector,
            policy.pdf.metadata,
            1007,
            "PDF-META",
            "pdf.metadata",
            join_pdf_loc(loc, b"Metadata"),
            "PDF XMP /Metadata stream reference",
            "medium",
        )
    {
        dict.remove(b"Metadata");
    }

    // Strip inline /XObject references to image streams when `embedded_images == Sanitise`
    if strip_images {
        if let Ok(Object::Dictionary(xobjs)) = dict.get_mut(b"XObject") {
            let rm_keys: Vec<Vec<u8>> = xobjs
                .iter()
                .filter_map(|(k, v)| match v {
                    Object::Reference(rid) => {
                        let resolved = resolver.resolve_ref_target(*rid).unwrap_or(*rid);
                        if image_obj_ids.contains(rid) || image_obj_ids.contains(&resolved) {
                            Some(k.clone())
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .collect();
            for k in rm_keys {
                xobjs.remove(&k);
            }
        }
    }

    // Clean inline references to stripped FileAttachment / RichMedia annotations from /Annots array
    if !stripped_annot_ids.is_empty() {
        if let Ok(Object::Array(annots)) = dict.get_mut(b"Annots") {
            annots.retain(|item| match item {
                Object::Reference(rid) => {
                    let resolved = resolver.resolve_ref_target(*rid).unwrap_or(*rid);
                    !stripped_annot_ids.contains(rid) && !stripped_annot_ids.contains(&resolved)
                }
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
}

/// Paint over QR codes in pictures that are stored as plain pixels. Those in JPEG pictures are gone
/// by now. One that is drawn from within a page cannot be painted over, so the file is refused.
fn clean_qr_codes(
    doc: &mut Document,
    pictures: &BTreeSet<ObjectId>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) {
    let action = policy.image.qr_codes;
    let mut report = |action, place: String, what: String| {
        let code = ("IMG-QRCODE", "image.qr_codes");
        collector.apply(action, 4005, code.0, code.1, place, what, "medium")
    };
    for id in pictures {
        let Ok(stream) = doc.get_object(*id).and_then(Object::as_stream) else {
            continue;
        };
        let filters = stream.dict.get_deref(b"Filter", doc).ok();
        let is_jpeg = filters.is_some_and(|f| format!("{f:?}").contains("DCT"));
        if is_jpeg {
            continue;
        }
        let Ok(Some((picture, _))) = pdf_picture(doc, stream, false) else {
            continue;
        };
        let codes = qr_codes::in_picture(&picture);
        let place = format!("pdf/obj/{}_{}", id.0, id.1);
        if codes.is_empty() || !report(action, place.clone(), codes.describe()) {
            continue;
        }
        let mut picture = image::DynamicImage::ImageLuma8(picture);
        if !qr_codes::cover(&mut picture, &codes) {
            let what = "A QR code could not be painted over".to_string();
            report(PolicyAction::Disallow, place, what);
            return;
        }
        if let Some(Object::Stream(stream)) = doc.objects.get_mut(id) {
            for old in [
                "Filter",
                "DecodeParms",
                "Decode",
                "ImageMask",
                "Mask",
                "Intent",
            ] {
                stream.dict.remove(old.as_bytes());
            }
            stream
                .dict
                .set("ColorSpace", Object::Name(b"DeviceGray".to_vec()));
            stream.dict.set("BitsPerComponent", Object::Integer(8));
            stream.set_plain_content(picture.into_luma8().into_raw());
            let _ = stream.compress();
        }
    }
    if action == PolicyAction::Allow {
        return;
    }
    let shown = pdf_shown_text(
        doc,
        usize::try_from(policy.sys.max_stream_bytes).unwrap_or(usize::MAX),
    );
    if let Some(left) = read_pdf_pictures(doc, &shown.inline_pictures) {
        if !left.codes.is_empty() || left.unreadable_codes > 0 {
            let what = "A QR code that is drawn from within a page cannot be painted over";
            report(
                PolicyAction::Disallow,
                "pdf/page".to_string(),
                what.to_string(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_that_never_end_do_not_slow_the_search_for_encryption() {
        let stream = "1 0 obj<</Length 1>>stream\n";
        let started = Instant::now();
        let many = stream.repeat(200_000);
        assert!(!raw_contains_encrypt_token(many.as_bytes()));
        assert!(raw_contains_encrypt_token(
            format!("{many}<</Encrypt 1 0 R>>").as_bytes()
        ));
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
        // What is inside a stream does not count.
        let inside = format!("{stream}<</Encrypt 1 0 R>>\nendstream\n{stream}");
        assert!(!raw_contains_encrypt_token(inside.as_bytes()));
        let after = format!("{inside}<</Encrypt 1 0 R>>");
        assert!(raw_contains_encrypt_token(after.as_bytes()));
    }
}
