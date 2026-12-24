//! Text and numbers in the parts of a binary Excel workbook (`.xlsb`, MS-XLSB).
//!
//! The parts are lists of records. Text is UTF-16, and a number typed into a cell is stored as a
//! number, so neither can be found by searching for letters and digits.

const CELL_RK: u32 = 2;
const CELL_REAL: u32 = 5;
const CELL_TEXT: u32 = 6;
const FORMULA_TEXT: u32 = 8;
const FORMULA_NUMBER: u32 = 9;
const SHORT_RK: u32 = 13;
const SHORT_REAL: u32 = 16;
const SHORT_TEXT: u32 = 17;
const SHARED_TEXT: u32 = 19;
/// How a sheet and the table of shared strings start.
const BEGIN_SHEET: &[u8] = &[0x81, 0x01];
const BEGIN_STRINGS: &[u8] = &[0x9F, 0x01];

/// Whether an archive entry is part of a binary workbook.
pub(crate) fn is_workbook_part(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".bin") && (lower.starts_with("xl/") || lower.contains("/xl/"))
}

/// Whether this part holds cells or their text, and not settings, a picture, or an embedded file.
pub(crate) fn has_cells(name: &str, part: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    part.starts_with(BEGIN_SHEET)
        || part.starts_with(BEGIN_STRINGS)
        || lower.contains("xl/worksheets/")
        || lower.contains("xl/macrosheets/")
        || lower.ends_with("xl/sharedstrings.bin")
}

/// Every text and number in `part`, one to a line, and whether all of it could be read.
pub(crate) fn cell_text(part: &[u8]) -> (String, bool) {
    let mut out = String::new();
    let mut rest = part;
    let mut complete = true;
    while let Some((kind, data, after)) = next_record(rest) {
        rest = after;
        // A cell starts with its column, unless it follows the one before, and its style.
        let value = match kind {
            CELL_RK => field(data, 8).map(|rk| number(rk_value(rk))),
            SHORT_RK => field(data, 4).map(|rk| number(rk_value(rk))),
            CELL_REAL | FORMULA_NUMBER => real(data, 8).map(number),
            SHORT_REAL => real(data, 4).map(number),
            CELL_TEXT | FORMULA_TEXT => data.get(8..).and_then(wide_text),
            SHORT_TEXT => data.get(4..).and_then(wide_text),
            // One byte of flags comes first.
            SHARED_TEXT => data.get(1..).and_then(wide_text),
            _ => continue,
        };
        match value {
            Some(value) => {
                out.push_str(&value);
                out.push('\n');
            }
            None => complete = false,
        }
    }
    (out, complete && rest.is_empty())
}

/// The type and data of the first record, and what follows it.
fn next_record(part: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    let (kind, rest) = variable_number(part, 2)?;
    let (len, rest) = variable_number(rest, 4)?;
    let (data, rest) = rest.split_at_checked(len as usize)?;
    Some((kind, data, rest))
}

/// A number in up to `max` bytes, seven bits in each, with the top bit set on all but the last.
fn variable_number(bytes: &[u8], max: usize) -> Option<(u32, &[u8])> {
    let mut value = 0;
    for (i, &byte) in bytes.iter().take(max).enumerate() {
        value |= u32::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 || i + 1 == max {
            return Some((value, &bytes[i + 1..]));
        }
    }
    None
}

fn field(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn real(data: &[u8], at: usize) -> Option<f64> {
    Some(f64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Text with the number of UTF-16 units in front.
fn wide_text(data: &[u8]) -> Option<String> {
    let len = (field(data, 0)? as usize).checked_mul(2)?;
    let (units, _) = data.get(4..)?.get(..len)?.as_chunks::<2>();
    let units = units.iter().map(|unit| u16::from_le_bytes(*unit));
    Some(
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

/// Excel's short form: a whole number or the top half of a fraction, perhaps times 100.
pub(crate) fn rk_value(rk: u32) -> f64 {
    let value = if rk & 2 != 0 {
        f64::from(rk.cast_signed() >> 2)
    } else {
        f64::from_bits(u64::from(rk & !3) << 32)
    };
    if rk & 1 != 0 {
        value / 100.0
    } else {
        value
    }
}

/// As a person would type it, up to the 19 digits of the longest card numbers. Extreme values get an
/// exponent, because written out in full they have hundreds of digits.
pub(crate) fn number(value: f64) -> String {
    if value == 0.0 || (1e-6..1e19).contains(&value.abs()) {
        format!("{value}")
    } else {
        format!("{value:e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, data: &[u8]) -> Vec<u8> {
        [&[kind, data.len() as u8][..], data].concat()
    }

    fn wide(text: &str) -> Vec<u8> {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        [&(units.len() as u32 / 2).to_le_bytes()[..], &units].concat()
    }

    #[test]
    fn text_and_numbers_are_read_from_every_kind_of_cell() {
        let cell = |value: &[u8]| [&[0; 8][..], value].concat();
        let part = [
            // A record type of two bytes, as at the start of every sheet.
            vec![0x81, 0x01, 0],
            record(19, &[&[0][..], &wide("СЕКРЕТ")].concat()),
            record(6, &cell(&wide("PROTECTED"))),
            record(2, &cell(&(123_456_782_i32 << 2 | 2).to_le_bytes())),
            record(2, &cell(&(1250_i32 << 2 | 3).to_le_bytes())),
            record(5, &cell(&4_111_111_111_111_111_f64.to_le_bytes())),
            record(9, &cell(&0.5_f64.to_le_bytes())),
            record(5, &cell(&1e300_f64.to_le_bytes())),
            // The short forms leave out the column.
            record(
                13,
                &[&[0; 4][..], &(123_456_782_i32 << 2 | 2).to_le_bytes()].concat(),
            ),
            record(
                16,
                &[&[0; 4][..], &4_111_111_111_111_111_f64.to_le_bytes()].concat(),
            ),
            record(17, &[&[0; 4][..], &wide("AUSTEO")].concat()),
        ]
        .concat();
        assert_eq!(
            cell_text(&part),
            (
                "СЕКРЕТ\nPROTECTED\n123456782\n12.5\n4111111111111111\n0.5\n1e300\n\
                 123456782\n4111111111111111\nAUSTEO\n"
                    .to_string(),
                true
            )
        );
    }

    #[test]
    fn damaged_parts_are_reported() {
        assert_eq!(cell_text(&[]), (String::new(), true));
        for part in [
            &[0x81][..],
            &[5, 16, 0],
            &[6, 200],
            &[6, 0x80, 0x80, 0x80, 0xFF, 1],
            &[6, 12, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255],
            &[2, 1, 0],
        ] {
            assert_eq!(cell_text(part), (String::new(), false), "{part:?}");
        }
    }
}
