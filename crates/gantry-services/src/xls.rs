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
const TXO: u16 = 0x01B6;
const NUMBER: u16 = 0x0203;
const STRING: u16 = 0x0207;
const RK: u16 = 0x027E;
const BOF: u16 = 0x0809;

/// Set if letters are stored with two bytes each, and not one.
const WIDE: u8 = 1;

const CELL: &str = "a cell could not be read";
const TEXT: &str = "some of its text could not be read";
const OVERLAP: &str = "parts of the workbook overlap";

/// Every number, every text in the shared table, and all text that takes more than one record. Fails
/// if any of it cannot be read, or if a sheet is missing or has no end.
pub(crate) fn workbook_text(stream: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    // Excel finds each sheet by its position, and skips whatever lies between them. Reading straight
    // through as well finds sheets that are not listed. No record is read twice.
    let mut starts = vec![0];
    let mut seen = vec![false; stream.len()];
    // Enough to read straight through, and then every sheet. Records that lie inside each other
    // could otherwise take a very long time.
    let mut budget = 2 * stream.len();
    while let Some(mut at) = starts.pop() {
        let mut depth = 0u32;
        while seen.get(at) != Some(&true) {
            let start = at;
            let Some((kind, data)) = record(stream, at) else {
                // The end, padding, or something between sheets that is not a record.
                if depth > 0 {
                    return Err("a sheet could not be read to its end".to_string());
                }
                break;
            };
            seen[at] = true;
            at += 4 + data.len();
            let mut pieces = vec![data];
            while let Some((CONTINUE, data)) = record(stream, at) {
                if std::mem::replace(&mut seen[at], true) {
                    return Err(OVERLAP.to_string());
                }
                at += 4 + data.len();
                pieces.push(data);
            }
            budget = budget.checked_sub(at - start).ok_or(OVERLAP)?;
            match kind {
                BOF => depth += 1,
                EOF => depth = depth.saturating_sub(1),
                FILEPASS => return Err("the workbook is password-protected".to_string()),
                BOUNDSHEET => match u32_at(data, 0).map(|sheet| sheet as usize) {
                    Some(sheet) if matches!(record(stream, sheet), Some((BOF, _))) => {
                        starts.push(sheet);
                    }
                    _ => return Err("one of its sheets is missing".to_string()),
                },
                SST => shared_text(pieces, &mut out).ok_or(TEXT)?,
                // The text of a comment or text box, in the records that follow.
                TXO if pieces.len() > 1 => {
                    let mut text = Table { pieces, at: 1 };
                    let len = data.get(10..12).ok_or(TEXT)?;
                    let flags = text.byte().ok_or(TEXT)?;
                    text.letters(u16::from_le_bytes([len[0], len[1]]), flags, &mut out)
                        .ok_or(TEXT)?;
                }
                // The text a formula gives.
                STRING if pieces.len() > 1 => {
                    let mut text = Table { pieces, at: 0 };
                    let read = text.u16().zip(text.byte());
                    read.and_then(|(len, flags)| text.letters(len, flags, &mut out))
                        .ok_or(TEXT)?;
                }
                // Row, column, and style come first.
                NUMBER => push(&mut out, real_at(data, 6))?,
                RK => push(&mut out, u32_at(data, 6).map(rk_value))?,
                // The top bits are set when the result is text, an error, or true or false.
                FORMULA if data.get(12..14) != Some(&[0xFF, 0xFF]) => {
                    push(&mut out, real_at(data, 6))?;
                }
                // Row and first column, then a style and a number for each cell, then last column.
                MULRK => {
                    let cells = data.get(4..data.len().saturating_sub(2));
                    let (cells, rest) = cells.ok_or(CELL)?.as_chunks::<6>();
                    if !rest.is_empty() {
                        return Err(CELL.to_string());
                    }
                    for cell in cells {
                        push(&mut out, u32_at(cell, 2).map(rk_value))?;
                    }
                }
                // Drawings, and anything else that may hold text.
                _ if pieces.len() > 1 => out.push_str(&readable_runs(&pieces.concat())),
                _ => {}
            }
        }
    }
    Ok(out)
}

fn push(out: &mut String, value: Option<f64>) -> Result<(), String> {
    out.push_str(&number(value.ok_or(CELL)?));
    out.push('\n');
    Ok(())
}

/// The type and data of the record at `at`.
pub(crate) fn record(stream: &[u8], at: usize) -> Option<(u16, &[u8])> {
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
fn shared_text(pieces: Vec<&[u8]>, out: &mut String) -> Option<()> {
    for text in shared_strings(pieces)? {
        out.push_str(&text);
        out.push('\n');
    }
    Some(())
}

/// The shared texts, by their numbers.
pub(crate) fn shared_strings(pieces: Vec<&[u8]>) -> Option<Vec<String>> {
    let mut table = Table { pieces, at: 0 };
    table.skip(4)?;
    let count = table.u32()?;
    let mut all = Vec::new();
    for _ in 0..count {
        // Some programs write a count that is too high.
        if table.is_at_end() {
            break;
        }
        let mut text = String::new();
        table.text(&mut text)?;
        text.pop();
        all.push(text);
    }
    Some(all)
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
        const PHONETIC: u8 = 4;
        const FORMATTED: u8 = 8;
        let len = self.u16()?;
        let flags = self.byte()?;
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
        self.letters(len, flags, out)?;
        self.skip(formats * 4)?;
        self.skip(phonetic)
    }

    /// The `len` letters that come next, as a line of their own.
    fn letters(&mut self, len: u16, mut flags: u8, out: &mut String) -> Option<()> {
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
        out.push('\n');
        Some(())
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
    fn long_comments_and_results_are_read_as_one() {
        let mut head = [0; 18];
        head[10] = 21;
        let wide = b"E\0C\0T\0E\0D\0 \0p\0l\0a\0n\0";
        let comment = |second: &[u8]| {
            sheet(&[
                rec(TXO, &head),
                rec(CONTINUE, b"\0This is PROT"),
                rec(CONTINUE, second),
                rec(CONTINUE, &[0; 16]),
            ])
        };
        let expected = "This is PROTECTED pla\n";
        for second in [&b"\0ECTED plan"[..], &[&[1][..], wide].concat()] {
            assert_eq!(workbook_text(&comment(second)).unwrap(), expected);
        }
        let result = sheet(&[
            rec(STRING, b"\x09\0\0PROT"),
            rec(CONTINUE, &[&[1][..], &wide[..10]].concat()),
        ]);
        assert_eq!(workbook_text(&result).unwrap(), "PROTECTED\n");
        let cut = sheet(&[rec(TXO, &head), rec(CONTINUE, b"\0This is PROT")]);
        assert!(workbook_text(&cut).is_err());
    }

    #[test]
    fn overlapping_records_do_not_take_forever() {
        // Every listed sheet is a record that covers all that follow it.
        let listed = 2000_u32;
        let first = 20 + 8 * listed;
        let sheets = (0..listed).map(|i| rec(BOUNDSHEET, &(first + 4 * i).to_le_bytes()));
        let globals = [
            rec(BOF, &[0; 12]),
            sheets.flatten().collect(),
            rec(EOF, &[]),
        ]
        .concat();
        let covering = [&BOF.to_le_bytes()[..], &[0xFC, 0x7F]]
            .concat()
            .repeat(listed as usize);
        let stream = [globals, covering, rec(EOF, &[]).repeat(0x2000)].concat();
        assert_eq!(workbook_text(&stream), Err(OVERLAP.to_string()));

        // Two tables, one inside the other, go on in the same record.
        let inner = [&BOF.to_le_bytes()[..], &[0, 0]].concat();
        let table = [&SST.to_le_bytes()[..], &[4, 0], &inner].concat();
        let globals = |at: u32| sheet(&[rec(BOUNDSHEET, &at.to_le_bytes())]);
        let at = globals(0).len() as u32 + 4;
        let stream = [globals(at), table, rec(CONTINUE, &[0; 8])].concat();
        assert_eq!(workbook_text(&stream), Err(OVERLAP.to_string()));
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
        for cut in [6, 4] {
            let cut = &whole[..whole.len() - cut];
            assert!(workbook_text(cut).is_err());
            assert!(workbook_text(&[cut, &[0; 510]].concat()).is_err());
        }
        // A listed sheet that was cut off, and one that is not a sheet.
        for at in [29, 400, 20] {
            let globals = sheet(&[rec(BOUNDSHEET, &u32::to_le_bytes(at))]);
            assert!(workbook_text(&globals).is_err(), "{at}");
        }
        for (kind, len) in [(NUMBER, 13), (RK, 9), (FORMULA, 6), (MULRK, 5), (MULRK, 13)] {
            assert!(
                workbook_text(&sheet(&[rec(kind, &vec![0; len])])).is_err(),
                "{kind:x}"
            );
        }
        assert!(workbook_text(&sheet(&[rec(FILEPASS, &[0; 6])])).is_err());
        assert_eq!(workbook_text(&[]).unwrap(), "");
    }
}
