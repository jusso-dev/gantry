//! The XML parts of Office and OpenDocument files. Their standards allow only UTF-8 and UTF-16.

/// Decode an XML part, unless [`check_xml_part`] refuses it.
pub fn decode_xml_part(data: &[u8]) -> Result<String, String> {
    check_xml_part(data)?;
    Ok(crate::cdr::decode_xml_bytes(data).0)
}

/// Fails if an XML part uses another character set, because nothing in it could be found. In EBCDIC,
/// for example, not even the tags look like tags.
pub fn check_xml_part(data: &[u8]) -> Result<(), String> {
    // Everything that matters is at the start.
    let data = &data[..data.len().min(1024)];
    // UTF-32 starts like UTF-16, and then has more zeros than any text in that has.
    if data.starts_with(&[0xFF, 0xFE, 0, 0]) || data.iter().take(8).filter(|b| **b == 0).count() > 4
    {
        return Err("it is written in UTF-32".to_string());
    }
    let (text, is_wide) = crate::cdr::decode_xml_bytes(data);
    let text = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if !text.is_empty() && !text.starts_with('<') {
        return Err("it is not XML in a character set that can be read".to_string());
    }
    if !is_wide {
        if let Some(name) = declared_encoding(text) {
            let known = ["utf-8", "utf8", "us-ascii", "ascii"];
            if !known.iter().any(|k| name.eq_ignore_ascii_case(k)) {
                let name: String = name.chars().take(40).collect();
                return Err(format!("it is written in '{name}'"));
            }
        }
    }
    Ok(())
}

fn declared_encoding(xml: &str) -> Option<&str> {
    let declaration = xml.strip_prefix("<?xml")?;
    let declaration = &declaration[..declaration.find("?>")?];
    let (_, value) = declaration.split_once("encoding")?;
    let value = value.trim_start().strip_prefix('=')?.trim_start();
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    value[1..].split(quote).next().map(str::trim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_character_sets_that_the_standards_allow_are_read() {
        let wide = |text: &str, unit: fn(u16) -> [u8; 2]| -> Vec<u8> {
            text.encode_utf16().flat_map(unit).collect()
        };
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>é</a>";
        for data in [
            b"<a>\xC3\xA9</a>".to_vec(),
            b"\xEF\xBB\xBF\r\n<?xml version='1.0' encoding = 'utf-8'?><a>\xC3\xA9</a>".to_vec(),
            wide(&format!("\u{feff}{xml}"), u16::to_le_bytes),
            wide(&format!("\u{feff}{xml}"), u16::to_be_bytes),
            wide(xml, u16::to_le_bytes),
            wide(xml, u16::to_be_bytes),
        ] {
            assert!(decode_xml_part(&data).unwrap().ends_with("<a>é</a>"));
        }
        assert_eq!(decode_xml_part(b"").unwrap(), "");

        let wider = |text: &str| -> Vec<u8> {
            text.chars()
                .flat_map(|c| (c as u32).to_le_bytes())
                .collect()
        };
        for data in [
            // `<?xml version="1.0"?>` in EBCDIC.
            b"\x4C\x6F\xA7\x94\x93\x40\xA5\x85\x99\xA2\x89\x96\x95\x7E\x7F\xF1\x4B\xF0\x7F\x6F\x6E"
                .to_vec(),
            wider("<a>x</a>"),
            wider("\u{feff}<a>x</a>"),
            b"<?xml version=\"1.0\" encoding=\"UTF-7\"?><a>+AFQ-</a>".to_vec(),
            b"<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?><a>x</a>".to_vec(),
        ] {
            assert!(decode_xml_part(&data).is_err(), "{data:x?}");
        }
    }
}
