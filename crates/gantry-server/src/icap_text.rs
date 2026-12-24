//! Text that a browser sends to a web site without attaching a file: typed form fields, login
//! forms and JSON requests.
//!
//! Text needs no rebuilding, but it can leak information or carry a file inside it. This module
//! turns a request body into the text to check and any files found inside that text.

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use serde::de::{Deserialize, DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

/// How far to follow text inside text, such as JSON inside a form field.
const MAX_DEPTH: usize = 4;
/// Shorter runs are ordinary words that merely look like Base64.
const MIN_BASE64_CHARS: usize = 16;

/// The contents of a request body, or of one form field, that consists of text.
#[derive(Debug, Default)]
pub(crate) struct RequestText {
    /// Everything readable, decoded, one item per line.
    pub text: String,
    /// Files and web page fragments found inside the text, each with the CDR file type to use, or
    /// an empty type if it still has to be identified.
    pub files: Vec<(Vec<u8>, &'static str)>,
}

impl RequestText {
    /// Read `body`, or return `None` if its type is not text or it cannot be read as declared.
    pub fn parse(content_type: &str, body: &[u8]) -> Option<Self> {
        let mut params = content_type.split(';');
        let mime = params.next()?.trim().to_ascii_lowercase();
        let charset = params.find_map(|p| {
            let (key, value) = p.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case("charset")
                .then(|| value.trim().trim_matches('"').to_ascii_lowercase())
        });
        if !matches!(
            charset.as_deref(),
            None | Some("utf-8" | "utf8" | "us-ascii" | "iso-8859-1" | "windows-1252")
        ) {
            return None;
        }

        let mut found = Self::default();
        match mime.as_str() {
            "text/plain" => found.add(body, 0),
            "application/x-www-form-urlencoded" => {
                for field in body.split(|&b| b == b'&') {
                    let mut sides = field.splitn(2, |&b| b == b'=');
                    for side in sides.by_ref() {
                        found.add(&form_decode(side), 0);
                    }
                }
            }
            "application/json" | "text/json" => found.add_json(body, 0)?,
            other if other.starts_with("application/") && other.ends_with("+json") => {
                found.add_json(body, 0)?
            }
            _ => return None,
        }
        Some(found)
    }

    /// Add text that needs no decoding, such as the name of a form field.
    pub fn push(&mut self, text: &str) {
        self.text.push_str(text);
        self.text.push('\n');
    }

    pub fn append(&mut self, other: Self) {
        self.text.push_str(&other.text);
        self.files.extend(other.files);
    }

    fn add(&mut self, value: &[u8], depth: usize) {
        if value.is_empty() {
            return;
        }
        let text = match std::str::from_utf8(value) {
            Ok(text)
                if !value.contains(&0) && gantry_identify::identify_binary(value).is_none() =>
            {
                text
            }
            _ => return self.files.push((value.to_vec(), "")),
        };
        self.push(text);
        if is_markup(text) {
            self.files.push((value.to_vec(), "code/html"));
        }
        if depth >= MAX_DEPTH {
            return;
        }
        if text.trim_start().starts_with(['{', '[', '"']) {
            // Text that only looks like JSON has already been added as it stands.
            let _ = self.add_json(value, depth + 1);
        }
        if let Some(decoded) = decode_base64(text) {
            let readable = std::str::from_utf8(&decoded)
                .is_ok_and(|s| !s.chars().any(|c| c.is_control() && !c.is_whitespace()));
            // Anything else is a token or an encrypted value, which cannot be read.
            if readable || gantry_identify::identify_binary(&decoded).is_some() {
                self.add(&decoded, depth + 1);
            }
        }
    }

    fn add_json(&mut self, json: &[u8], depth: usize) -> Option<()> {
        let mut strings = Vec::new();
        let mut reader = serde_json::Deserializer::from_slice(json);
        JsonStrings(&mut strings).deserialize(&mut reader).ok()?;
        reader.end().ok()?;
        self.push(std::str::from_utf8(json).ok()?);
        for value in strings {
            self.add(value.as_bytes(), depth);
        }
        Some(())
    }
}

/// Whether text contains something a browser would read as a tag, unlike `a < b` or `<3`.
pub(crate) fn is_markup(text: &str) -> bool {
    text.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'<' && (w[1].is_ascii_alphabetic() || matches!(w[1], b'/' | b'!' | b'?')))
}

fn form_decode(raw: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], hex(raw.get(i + 1)), hex(raw.get(i + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
                continue;
            }
            (b'+', ..) => out.push(b' '),
            (other, ..) => out.push(other),
        }
        i += 1;
    }
    out
}

/// Decode a value that is entirely Base64, with or without a `data:` prefix, padding or line breaks.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    const DECODER: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, CONFIG);

    let text = text.trim();
    let data = match text.get(..5) {
        Some(scheme) if scheme.eq_ignore_ascii_case("data:") => text.split_once(',')?.1,
        _ => text,
    };
    let mut compact = Vec::with_capacity(data.len());
    for b in data.bytes() {
        match b {
            b'-' => compact.push(b'+'),
            b'_' => compact.push(b'/'),
            b if b.is_ascii_whitespace() => {}
            b if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') => compact.push(b),
            _ => return None,
        }
    }
    if compact.len() < MIN_BASE64_CHARS {
        return None;
    }
    DECODER.decode(compact).ok()
}

/// Collects every key and string in a JSON document. Unlike `serde_json::Value` it keeps repeated
/// keys, whose earlier values would otherwise go unchecked.
struct JsonStrings<'a>(&'a mut Vec<String>);

impl<'de> DeserializeSeed<'de> for JsonStrings<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonStrings<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        Deserialize::deserialize(d)
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<(), E> {
        self.0.push(value.to_string());
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(JsonStrings(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key_seed(JsonStrings(self.0))?.is_some() {
            map.next_value_seed(JsonStrings(self.0))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORM: &str = "application/x-www-form-urlencoded";
    const JSON: &str = "application/json; charset=utf-8";

    #[test]
    fn hidden_text_is_decoded() {
        for (content_type, body) in [
            (FORM, "a=1&note=%50ROTECTED+brief"),
            (FORM, "%50ROTECTED=1"),
            (FORM, r#"data={"x":"\u0050ROTECTED"}"#),
            (FORM, "note=UFJPVEVDVEVEIGJyaWVmIGZvciB5b3U%3D"),
            (JSON, r#"{"a":["\u0050ROTECTED"]}"#),
            (JSON, r#"{"\u0050ROTECTED":1}"#),
            // The first of two values under one key.
            (JSON, r#"{"a":"\u0050ROTECTED","a":"x"}"#),
            (JSON, r#"{"a":"{\"b\":\"\\u0050ROTECTED\"}"}"#),
            (JSON, r#"{"a":"UFJPVEVDVEVE\nIGJyaWVmIGZvciB5b3U"}"#),
            ("application/vnd.api+json", r#""\u0050ROTECTED""#),
            ("text/plain", "PROTECTED"),
        ] {
            let found = RequestText::parse(content_type, body.as_bytes()).expect(body);
            assert!(found.text.contains("PROTECTED"), "{body}: {found:?}");
            assert!(found.files.is_empty(), "{body}: {found:?}");
        }
    }

    #[test]
    fn files_inside_text_are_found_and_ordinary_text_is_not_mistaken_for_one() {
        let pdf = base64::engine::general_purpose::STANDARD.encode("%PDF-1.7\n1 0 obj<<>>endobj");
        for (content_type, body) in [
            (JSON, format!(r#"{{"file":"{pdf}"}}"#)),
            (
                JSON,
                format!(r#"{{"file":"data:application/pdf;base64,{pdf}"}}"#),
            ),
            (FORM, "f=%25PDF-1.7".to_string()),
            (FORM, "f=a%00b".to_string()),
            (FORM, "f=%FF%FE".to_string()),
            (JSON, r#"{"html":"<img src=x>"}"#.to_string()),
        ] {
            let found = RequestText::parse(content_type, body.as_bytes()).expect(&body);
            assert_eq!(found.files.len(), 1, "{body}: {found:?}");
        }
        for text in [
            "BMW service",
            "a < b and I <3 you",
            "RIFF raff",
            &"word ".repeat(2000),
        ] {
            let found = RequestText::parse("text/plain", text.as_bytes()).unwrap();
            assert!(found.files.is_empty(), "{text}: {found:?}");
        }
    }

    #[test]
    fn bodies_that_cannot_be_read_as_declared_are_left_to_the_file_checks() {
        for (content_type, body) in [
            (JSON, "{\"a\":"),
            (JSON, "{} trailing"),
            ("text/plain; charset=utf-7", "x"),
            ("application/octet-stream", "x"),
            ("", "x"),
        ] {
            assert!(RequestText::parse(content_type, body.as_bytes()).is_none());
        }
    }
}
