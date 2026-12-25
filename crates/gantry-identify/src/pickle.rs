//! The steps of a Python pickle. A pickle is a small program that Python runs to build an object.

/// One step, and what is written next to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step<'a> {
    pub code: u8,
    pub arg: &'a [u8],
    /// The steps that import something have two lines.
    pub second: &'a [u8],
}

/// Goes through the steps from one place in a file on, up to the first that is not one.
#[derive(Debug, Clone)]
pub struct Steps<'a> {
    bytes: &'a [u8],
    /// Where the next step starts.
    pub at: usize,
}

impl<'a> Steps<'a> {
    pub fn new(bytes: &'a [u8], at: usize) -> Self {
        Self { bytes, at }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn line(&mut self) -> Option<&'a [u8]> {
        let rest = self.bytes.get(self.at..)?;
        let end = rest.iter().position(|b| *b == b'\n')?;
        self.at += end + 1;
        Some(&rest[..end])
    }

    /// As many bytes as the number says that comes first, which has `width` bytes itself.
    fn sized(&mut self, width: usize) -> Option<&'a [u8]> {
        let mut size = [0; 8];
        size[..width].copy_from_slice(self.take(width)?);
        self.take(usize::try_from(u64::from_le_bytes(size)).ok()?)
    }

    fn step(&mut self) -> Option<Step<'a>> {
        let code = self.take(1)?[0];
        let mut second: &[u8] = &[];
        let arg = match code {
            b'I' | b'L' | b'F' | b'S' | b'V' | b'P' | b'g' | b'p' => self.line()?,
            b'c' | b'i' => {
                let first = self.line()?;
                second = self.line()?;
                first
            }
            b'K' | b'h' | b'q' | 0x80 | 0x82 => self.take(1)?,
            b'M' | 0x83 => self.take(2)?,
            b'J' | b'j' | b'r' | 0x84 => self.take(4)?,
            b'G' | 0x95 => self.take(8)?,
            b'U' | b'C' | 0x8A | 0x8C => self.sized(1)?,
            b'T' | b'B' | b'X' | 0x8B => self.sized(4)?,
            0x8D | 0x8E | 0x96 => self.sized(8)?,
            b'('
            | b'.'
            | b'0'
            | b'1'
            | b'2'
            | b'N'
            | b'Q'
            | b'R'
            | b'a'
            | b'b'
            | b'd'
            | b'e'
            | b'l'
            | b'o'
            | b's'
            | b't'
            | b'u'
            | b']'
            | b'}'
            | b')'
            | 0x81
            | 0x85..=0x89
            | 0x8F..=0x94
            | 0x97
            | 0x98 => &[],
            _ => return None,
        };
        Some(Step { code, arg, second })
    }
}

impl<'a> Iterator for Steps<'a> {
    type Item = Step<'a>;

    fn next(&mut self) -> Option<Step<'a>> {
        self.step()
    }
}

/// Whether Python would do something with `bytes` if it took them for a pickle: import something, or
/// build an object. Old pickles are plain text, so those have to import something and have an end.
pub fn is_pickle(bytes: &[u8]) -> bool {
    let is_new = matches!(bytes, [0x80, 0..=5, ..]);
    if !is_new && !matches!(bytes, [b'(' | b'c' | b'i' | b']' | b'}' | b')', ..]) {
        return false;
    }
    let mut imports = false;
    for step in Steps::new(bytes, 0) {
        imports |= matches!(step.code, b'c' | b'i' | 0x93 | 0x82..=0x84);
        if step.code == b'.' {
            return is_new || imports;
        }
    }
    is_new && imports
}

#[cfg(test)]
mod tests {
    use super::is_pickle;

    #[test]
    fn text_and_other_files_are_not_taken_for_pickles() {
        for other in [
            &b"cat\ndog\n"[..],
            b"cat\ndog\nsheep.",
            b"import os\nos.system('x')\n",
            b"(a list)\n",
            b"[1, 2]",
            b"{}",
            b"",
            b"\x80",
            b"\x80\x04",
            b"\x80\x02\xFF\xFF",
        ] {
            assert!(!is_pickle(other), "{other:?}");
        }
        for pickle in [
            &b"cos\nsystem\n(S'id'\ntR."[..],
            b"\x80\x04}.",
            b"\x80\x02cos\nsystem\nX\x02\0\0\0id\x85R and then rubbish",
        ] {
            assert!(is_pickle(pickle), "{pickle:?}");
        }
    }
}
