//! The files that NumPy writes: a line that says what the numbers are, and then the numbers.

use regex::Regex;

const MAGIC: &[u8] = b"\x93NUMPY";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Array {
    /// Such as `<f4` for small numbers with a point.
    pub dtype: String,
    pub columns_first: bool,
    pub shape: Vec<u64>,
    /// Where the numbers start, and where they should end.
    pub start: usize,
    pub end: Option<usize>,
}

impl Array {
    /// Whether it has objects of Python in it, which come as a pickle.
    pub fn has_objects(&self) -> bool {
        self.dtype.contains('O')
    }
}

pub fn read(bytes: &[u8]) -> Result<Array, String> {
    let unreadable = || "The description of the numbers cannot be read".to_string();
    let rest = bytes.strip_prefix(MAGIC).ok_or_else(unreadable)?;
    let (width, size) = match rest {
        [1, _, a, b, ..] => (2, usize::from(u16::from_le_bytes([*a, *b]))),
        [2 | 3, _, a, b, c, d, ..] => (4, u32::from_le_bytes([*a, *b, *c, *d]) as usize),
        _ => return Err(unreadable()),
    };
    let from = MAGIC.len() + 2 + width;
    let start = from + size;
    let line = bytes.get(from..start).ok_or_else(unreadable)?;
    let line = std::str::from_utf8(line).map_err(|_| unreadable())?;
    let form = Regex::new(
        r"^\{'descr': (?:'([^'\\]{1,40})'|(\[.*\])), 'fortran_order': (True|False), 'shape': \(([0-9, ]*)\),? ?\} *\n?$",
    )
    .expect("the form of the line");
    let found = form.captures(line).ok_or_else(unreadable)?;
    let dtype = found.get(1).or(found.get(2)).expect("one of them");
    let sides = found[4].split(',').map(str::trim);
    let shape: Result<Vec<u64>, _> = sides.filter(|s| !s.is_empty()).map(str::parse).collect();
    let shape = shape.map_err(|_| unreadable())?;
    let width = found.get(1).and_then(|dtype| width_of(dtype.as_str()));
    let size = width.and_then(|width| {
        let mut sides = shape.iter();
        sides.try_fold(width, |n, side| n.checked_mul(*side))
    });
    Ok(Array {
        dtype: dtype.as_str().to_string(),
        columns_first: &found[3] == "True",
        end: size.and_then(|size| start.checked_add(usize::try_from(size).ok()?)),
        shape,
        start,
    })
}

/// How many bytes one number takes. `None` if it is not a plain number.
fn width_of(dtype: &str) -> Option<u64> {
    let kind = dtype.trim_start_matches(['<', '>', '|', '=']);
    let (letter, width) = (kind.get(..1)?, kind.get(1..)?.parse().ok()?);
    let is_plain = match letter {
        "b" => width == 1,
        "i" | "u" => [1, 2, 4, 8].contains(&width),
        "f" => [2, 4, 8, 16].contains(&width),
        "c" => [8, 16, 32].contains(&width),
        _ => false,
    };
    is_plain.then_some(width)
}

/// The file again, with nothing but its numbers. `None` if it does not have all of them, or others than
/// plain numbers.
pub fn rebuilt(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let array = read(bytes)?;
    let end = array
        .end
        .ok_or("It has other things than plain numbers in it")?;
    let numbers = bytes
        .get(array.start..end)
        .ok_or("Some of its numbers are missing")?;
    let sides: Vec<String> = array.shape.iter().map(u64::to_string).collect();
    let shape = match &sides[..] {
        [one] => format!("({one},)"),
        _ => format!("({})", sides.join(", ")),
    };
    let order = if array.columns_first { "True" } else { "False" };
    let mut line = format!(
        "{{'descr': '{}', 'fortran_order': {order}, 'shape': {shape}, }}",
        array.dtype
    );
    // Before the numbers comes a multiple of 64 bytes.
    let padded = (MAGIC.len() + 4 + line.len() + 1).next_multiple_of(64);
    line.push_str(&" ".repeat(padded - (MAGIC.len() + 4 + line.len() + 1)));
    line.push('\n');
    let size = u16::try_from(line.len()).map_err(|_| "It has too many dimensions")?;
    let mut out = MAGIC.to_vec();
    out.extend([1, 0]);
    out.extend(size.to_le_bytes());
    out.extend(line.as_bytes());
    out.extend(numbers);
    Ok(out)
}
