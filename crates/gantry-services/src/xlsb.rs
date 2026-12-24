//! Text and numbers in the parts of a binary Excel workbook (`.xlsb`, MS-XLSB).
//!
//! The parts are lists of records. Text is UTF-16, and a number typed into a cell is stored as a
//! number, so neither can be found by searching for letters and digits.

const CELL_RK: u32 = 2;
const CELL_REAL: u32 = 5;
const CELL_TEXT: u32 = 6;
const FORMULA_TEXT: u32 = 8;
const FORMULA_NUMBER: u32 = 9;
const SHARED_TEXT: u32 = 19;

/// Whether an archive entry is part of a binary workbook.
pub(crate) fn is_workbook_part(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".bin") && (lower.starts_with("xl/") || lower.contains("/xl/"))
}

/// Every text and number in `part`, one to a line, up to the first record that makes no sense.
pub(crate) fn cell_text(part: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = part;
    while let Some((kind, data, after)) = next_record(rest) {
        rest = after;
        let value = match kind {
            CELL_RK => field(data, 8).map(|rk| number(rk_value(rk))),
            CELL_REAL | FORMULA_NUMBER => data
                .get(8..16)
                .and_then(|d| Some(number(f64::from_le_bytes(d.try_into().ok()?)))),
            CELL_TEXT | FORMULA_TEXT => data.get(8..).and_then(wide_text),
            // One byte of flags comes first.
            SHARED_TEXT => data.get(1..).and_then(wide_text),
            _ => None,
        };
        if let Some(value) = value {
            out.push_str(&value);
            out.push('\n');
        }
    }
    out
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
fn rk_value(rk: u32) -> f64 {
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

/// As a person would type it. Extreme values get an exponent, because written out in full they have
/// hundreds of digits.
fn number(value: f64) -> String {
    if value == 0.0 || (1e-6..1e18).contains(&value.abs()) {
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
        ]
        .concat();
        assert_eq!(
            cell_text(&part),
            "СЕКРЕТ\nPROTECTED\n123456782\n12.5\n4111111111111111\n0.5\n1e300\n"
        );
    }

    #[test]
    fn damaged_parts_are_read_as_far_as_they_go() {
        for part in [
            &[][..],
            &[0x81],
            &[6, 200],
            &[6, 0x80, 0x80, 0x80, 0xFF, 1],
            &[6, 12, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255],
            &[2, 1, 0],
        ] {
            assert_eq!(cell_text(part), "", "{part:?}");
        }
    }
}
