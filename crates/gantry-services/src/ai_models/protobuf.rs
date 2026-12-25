//! Reads the wire format of protocol buffers, in which ONNX and TensorFlow keep their models.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Fixed(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
    pub id: u32,
    pub content: Content<'a>,
}

impl<'a> Field<'a> {
    pub fn bytes(&self) -> Option<&'a [u8]> {
        match self.content {
            Content::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }
}

/// The fields of one message. An `Err` comes last, if the message is damaged.
pub struct Fields<'a>(&'a [u8]);

pub fn fields(message: &[u8]) -> Fields<'_> {
    Fields(message)
}

impl<'a> Fields<'a> {
    fn number(&mut self) -> Option<u64> {
        let mut out = 0u64;
        for at in 0..10 {
            let (byte, rest) = self.0.split_first()?;
            self.0 = rest;
            out |= u64::from(byte & 0x7F) << (7 * at).min(63);
            if byte & 0x80 == 0 {
                return Some(out);
            }
        }
        None
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn field(&mut self) -> Option<Field<'a>> {
        let tag = self.number()?;
        let id = u32::try_from(tag >> 3).ok().filter(|id| *id > 0)?;
        let content = match tag & 7 {
            0 => Content::Number(self.number()?),
            1 => Content::Fixed(self.take(8)?),
            2 => {
                let size = usize::try_from(self.number()?).ok()?;
                Content::Bytes(self.take(size)?)
            }
            5 => Content::Fixed(self.take(4)?),
            _ => return None,
        };
        Some(Field { id, content })
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let field = self.field();
        if field.is_none() {
            self.0 = &[];
        }
        Some(field.ok_or_else(|| "The model is damaged".to_string()))
    }
}

/// Add a field with `bytes` to a message.
pub fn put_bytes(out: &mut Vec<u8>, id: u32, bytes: &[u8]) {
    put_number(out, u64::from(id) << 3 | 2);
    put_number(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Add a field as it was read.
pub fn put(out: &mut Vec<u8>, field: &Field) {
    let id = u64::from(field.id) << 3;
    match field.content {
        Content::Number(n) => {
            put_number(out, id);
            put_number(out, n);
        }
        Content::Bytes(bytes) => put_bytes(out, field.id, bytes),
        Content::Fixed(bytes) => {
            put_number(out, id | if bytes.len() == 8 { 1 } else { 5 });
            out.extend_from_slice(bytes);
        }
    }
}

fn put_number(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7F) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}
