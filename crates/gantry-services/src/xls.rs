//! Numbers and shared text in the main stream of a legacy Excel workbook (`.xls`, MS-XLS).
//!
//! The stream is a list of records of up to 8 KB. A number typed into a cell is stored as a number,
//! and long text goes on in the next record, so searching the stream for letters and digits finds
//! neither the numbers nor a word that was cut in two.

use crate::ole2_text::readable_runs;
use crate::xlsb::{number, rk_value};

const FORMULA: u16 = 0x0006;
const EOF: u16 = 0x000A;
const FILEPASS: u16 = 0x002F;
const CONTINUE: u16 = 0x003C;
const BOUNDSHEET: u16 = 0x0085;
const MULRK: u16 = 0x00BD;
const SST: u16 = 0x00FC;
const NUMBER: u16 = 0x0203;
const RK: u16 = 0x027E;
const BOF: u16 = 0x0809;

/// Every number, every text in the shared table, and all text that takes more than one record. Fails
/// if a sheet or the table cannot be read to its end.
pub(crate) fn workbook_text(stream: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    // Excel finds each sheet by its position, and skips whatever lies between them. Reading straight
    // through as well finds sheets that are not listed. No record is read twice.
    let mut starts = vec![0];
    let mut seen = vec![false; stream.len()];
    while let Some(mut at) = starts.pop() {
        let mut depth = 0u32;
        while at < stream.len() && !seen[at] {
            seen[at] = true;
            let Some((kind, data)) = record(stream, at) else {
                // Padding, or something between sheets that is not a record.
                if depth > 0 && stream[at..].iter().any(|&b| b != 0) {
                    return Err("a sheet could not be read to its end".to_string());
                }
                break;
            };
            at += 4 + data.len();
            let mut pieces = vec![data];
            while let Some((CONTINUE, data)) = record(stream, at) {
                if std::mem::replace(&mut seen[at], true) {
                    return Err("two parts of the workbook overlap".to_string());
                }
                at += 4 + data.len();
                pieces.push(data);
            }
            match kind {
                BOF => depth += 1,
                EOF => depth = depth.saturating_sub(1),
                FILEPASS => return Err("the workbook is password-protected".to_string()),
                BOUNDSHEET => starts.extend(u32_at(data, 0).map(|start| start as usize)),
                SST => shared_text(pieces, &mut out)?,
                // Row, column, and style come first.
                NUMBER => push(&mut out, real_at(data, 6)),
                RK => push(&mut out, u32_at(data, 6).map(rk_value)),
                // The top bits are set when the result is text, an error, or true or false.
                FORMULA if data.get(12..14) != Some(&[0xFF, 0xFF]) => {
                    push(&mut out, real_at(data, 6));
                }
                // Row and first column, then a style and a number for each cell, then last column.
                MULRK => {
                    for cell in data.get(4..).unwrap_or_default().as_chunks::<6>().0 {
                        push(&mut out, u32_at(cell, 2).map(rk_value));
                    }
                }
                // Text boxes, comments, and the text a formula gives. Each further piece starts with
                // a byte that says how its letters are stored.
                _ if pieces.len() > 1 => {
                    let rest = pieces[1..].iter().map(|piece| match piece {
                        [0 | 1, letters @ ..] => letters,
                        _ => piece,
                    });
                    let whole: Vec<_> = [data].into_iter().chain(rest).collect();
                    out.push_str(&readable_runs(&whole.concat()));
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

fn push(out: &mut String, value: Option<f64>) {
    if let Some(value) = value {
        out.push_str(&number(value));
        out.push('\n');
    }
}

/// The type and data of the record at `at`.
fn record(stream: &[u8], at: usize) -> Option<(u16, &[u8])> {
    let head = stream.get(at..at + 4)?;
    let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
    let data = stream.get(at + 4..at + 4 + len)?;
    Some((u16::from_le_bytes([head[0], head[1]]), data))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn real_at(data: &[u8], at: usize) -> Option<f64> {
    Some(f64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Read the table of shared text, which was cut into `pieces`.
fn shared_text(pieces: Vec<&[u8]>, out: &mut String) -> Result<(), String> {
    let mut table = Table { pieces, at: 0 };
    let read = (|| {
        table.skip(4)?;
        let count = table.u32()?;
        for _ in 0..count {
            // Some programs write a count that is too high.
            if table.is_at_end() {
                break;
            }
            table.text(out)?;
            out.push('\n');
        }
        Some(())
    })();
    read.ok_or_else(|| "the text of its cells could not be read".to_string())
}

/// The pieces of a table that was cut up, read as one.
struct Table<'a> {
    /// What is left, with the current piece first.
    pieces: Vec<&'a [u8]>,
    at: usize,
}

impl Table<'_> {
    fn is_at_end(&self) -> bool {
        self.pieces[self.at..].iter().all(|piece| piece.is_empty())
    }

    fn byte(&mut self) -> Option<u8> {
        while self.pieces.get(self.at)?.is_empty() {
            self.at += 1;
        }
        let (&byte, rest) = self.pieces[self.at].split_first()?;
        self.pieces[self.at] = rest;
        Some(byte)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from(self.u16()?) | u32::from(self.u16()?) << 16)
    }

    fn skip(&mut self, mut len: usize) -> Option<()> {
        while len > 0 {
            let piece = self.pieces.get_mut(self.at)?;
            let step = len.min(piece.len());
            *piece = &piece[step..];
            len -= step;
            if len > 0 {
                self.at += 1;
            }
        }
        Some(())
    }

    /// One text: its length, flags, the lengths of its formatting and phonetic guide, its letters,
    /// and then those two.
    fn text(&mut self, out: &mut String) -> Option<()> {
        const WIDE: u8 = 1;
        const PHONETIC: u8 = 4;
        const FORMATTED: u8 = 8;
        let len = self.u16()?;
        let mut flags = self.byte()?;
        let formats = if flags & FORMATTED != 0 {
            usize::from(self.u16()?)
        } else {
            0
        };
        let phonetic = if flags & PHONETIC != 0 {
            self.u32()? as usize
        } else {
            0
        };
        let mut units = Vec::with_capacity(usize::from(len));
        for _ in 0..len {
            // A piece that starts in the middle of a text says again how its letters are stored.
            if self.pieces.get(self.at)?.is_empty() {
                flags = self.byte()?;
            }
            units.push(if flags & WIDE != 0 {
                self.u16()?
            } else {
                u16::from(self.byte()?)
            });
        }
        out.push_str(&String::from_utf16_lossy(&units));
        self.skip(formats * 4)?;
        self.skip(phonetic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_le_bytes().to_vec();
        out.extend((data.len() as u16).to_le_bytes());
        out.extend(data);
        out
    }

    fn sheet(records: &[Vec<u8>]) -> Vec<u8> {
        [rec(BOF, &[0; 16]), records.concat(), rec(EOF, &[])].concat()
    }

    fn rk(value: i32) -> [u8; 4] {
        (value << 2 | 2).to_le_bytes()
    }

    #[test]
    fn numbers_are_read_from_every_kind_of_cell() {
        let card = 4_111_111_111_111_111_f64.to_le_bytes();
        let cell = |value: &[u8]| [&[0; 6][..], value].concat();
        let several = [&[0; 4][..], &[0; 2], &rk(12), &[0; 2], &rk(34), &[1, 0]].concat();
        let stream = sheet(&[
            rec(NUMBER, &cell(&card)),
            rec(RK, &cell(&rk(123_456_782))),
            rec(MULRK, &several),
            rec(FORMULA, &cell(&[&card[..], &[0; 8]].concat())),
            // A formula whose result is text.
            rec(FORMULA, &cell(&[0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0])),
        ]);
        assert_eq!(
            workbook_text(&stream).unwrap(),
            "4111111111111111\n123456782\n12\n34\n4111111111111111\n"
        );
    }

    #[test]
    fn text_cut_in_two_is_put_back_together() {
        let start = |len: u16, flags: u8| [&len.to_le_bytes()[..], &[flags]].concat();
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let table = [
            rec(
                SST,
                &[&[0; 4][..], &[3, 0, 0, 0], &start(9, 0), b"PROT"].concat(),
            ),
            // The rest is stored with two bytes a letter, and the next has formatting to skip.
            rec(
                CONTINUE,
                &[
                    &[1][..],
                    &wide("ECTED"),
                    &start(3, 8 | 4),
                    &[1, 0],
                    &[2, 0, 0, 0],
                    b"RE",
                ]
                .concat(),
            ),
            rec(CONTINUE, &[&[0][..], b"L", &[9; 5]].concat()),
            rec(
                CONTINUE,
                &[&[9][..], &start(6, 1), &wide("СЕКРЕТ")].concat(),
            ),
        ];
        let stream = sheet(&table);
        assert_eq!(workbook_text(&stream).unwrap(), "PROTECTED\nREL\nСЕКРЕТ\n");
        let short = sheet(&[table[0].clone()]);
        assert!(workbook_text(&short).is_err());
    }

    #[test]
    fn a_long_text_box_is_read_as_one() {
        const TEXT_BOX: u16 = 0x01B6;
        let pieces = |first: &[u8], second: &[u8]| {
            sheet(&[
                rec(TEXT_BOX, &[0; 18]),
                rec(CONTINUE, &[&[0], first].concat()),
                rec(CONTINUE, &[&[0], second].concat()),
                rec(CONTINUE, &[0; 16]),
            ])
        };
        let text = workbook_text(&pieces(b"This is PROT", b"ECTED")).unwrap();
        assert!(text.starts_with("This is PROTECTED\n"), "{text}");
    }

    #[test]
    fn records_are_not_read_twice() {
        let long = [rec(SST, &[0; 8]), rec(CONTINUE, &[0; 8])].concat();
        let sheets = rec(BOUNDSHEET, &[&30u32.to_le_bytes()[..], &[0; 5]].concat());
        // The listed sheet starts at a record inside the table that the first walk went through.
        let stream = [sheets, vec![0x34, 0x12, 1, 0, 0], long].concat();
        assert_eq!(stream[30..32], CONTINUE.to_le_bytes());
        assert!(workbook_text(&stream).is_ok());
        let first = [&SST.to_le_bytes()[..], &[4, 0], &SST.to_le_bytes(), &[0, 0]].concat();
        let sheets = rec(BOUNDSHEET, &[&17u32.to_le_bytes()[..], &[0; 5]].concat());
        // Two tables, one inside the other, go on in the same record.
        let stream = [sheets, first, rec(CONTINUE, &[0; 8])].concat();
        assert_eq!(stream[17..19], SST.to_le_bytes());
        assert!(workbook_text(&stream).is_err());
    }

    #[test]
    fn a_sheet_is_found_wherever_it_is() {
        let secret = sheet(&[rec(RK, &[&[0; 6][..], &rk(77)].concat())]);
        // What lies between the sheets looks like a record that covers the next one.
        let gap = [0x34, 0x12, 0xFF, 0x7F];
        let globals = |position: u32| {
            sheet(&[rec(
                BOUNDSHEET,
                &[&position.to_le_bytes()[..], &[0; 5]].concat(),
            )])
        };
        let position = globals(0).len() + gap.len();
        let stream = [globals(position as u32), gap.to_vec(), secret].concat();
        assert_eq!(workbook_text(&stream).unwrap(), "77\n");
        // Sheets that point at each other end all the same.
        let around = globals(0);
        assert_eq!(workbook_text(&around).unwrap(), "");
    }

    #[test]
    fn what_cannot_be_read_is_an_error_and_padding_is_not() {
        let whole = sheet(&[rec(NUMBER, &[1; 14])]);
        assert!(workbook_text(&[whole.clone(), vec![0; 510]].concat()).is_ok());
        assert!(workbook_text(&[whole.clone(), vec![7; 3]].concat()).is_ok());
        assert!(workbook_text(&whole[..whole.len() - 6]).is_err());
        assert!(workbook_text(&sheet(&[rec(FILEPASS, &[0; 6])])).is_err());
        assert_eq!(workbook_text(&[]).unwrap(), "");
    }
}
