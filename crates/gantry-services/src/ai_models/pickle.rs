//! Reads Python pickles without running them.
//!
//! A pickle is a small program. Python follows it to build objects, and it can import and call anything
//! on the way, so opening one that somebody else made means running their code. This module follows
//! the same steps, but only writes down what would be imported, called, and built.

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use gantry_identify::pickle::Steps;

use crate::qr_codes::shortened;

/// More than any model needs, and little enough to stay within the memory of the sandbox.
const MAX_VALUES: usize = 2_000_000;

/// The place of a value in [`Pickle::values`].
pub type Id = usize;

#[derive(Debug, Clone)]
pub enum Value {
    None,
    Bool(bool),
    Int(i64),
    /// Too large to matter here.
    LargeInt,
    Float(f64),
    Str(Rc<str>),
    Bytes(Rc<[u8]>),
    Tuple(Vec<Id>),
    List(Vec<Id>),
    Set(Vec<Id>),
    Dict(Vec<(Id, Id)>),
    /// Something that is imported: its place in [`Pickle::imports`].
    Import(usize),
    /// What calling `what` with `with` returns.
    Made {
        what: Id,
        with: Id,
        state: Option<Id>,
        entries: Vec<(Id, Id)>,
    },
    /// Something that is kept outside of the pickle, and what it is called there.
    Outside(Id),
}

/// What is known about something that a pickle imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    /// It only holds data.
    Harmless,
    /// Nothing is known about it.
    Unknown,
    /// It runs commands, opens files, or talks to the network.
    Dangerous,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub module: String,
    pub name: String,
    pub trust: Trust,
}

impl Import {
    pub fn full_name(&self) -> String {
        format!("{}.{}", self.module, self.name)
    }
}

#[derive(Debug, Default)]
pub struct Pickle {
    pub values: Vec<Value>,
    pub root: Option<Id>,
    pub imports: Vec<Import>,
    /// Steps that could do something that this module does not follow.
    pub surprises: Vec<String>,
    /// Why the pickle could not be followed to its end. What comes before that point runs anyway.
    pub broken: Option<String>,
    /// Where the pickle ends.
    pub end: usize,
}

impl Pickle {
    /// The worst that the pickle can do.
    pub fn trust(&self) -> Trust {
        let worst = self.imports.iter().map(|i| i.trust).max();
        let is_followed = self.surprises.is_empty() && self.broken.is_none();
        let least = if is_followed {
            Trust::Harmless
        } else {
            Trust::Unknown
        };
        worst.unwrap_or(Trust::Harmless).max(least)
    }

    /// What it imports that is trusted this much, and the words that it calls each with.
    pub fn uses(&self, trust: Trust) -> BTreeSet<String> {
        let mut called = vec![false; self.imports.len()];
        let mut out = BTreeSet::new();
        for value in &self.values {
            let Value::Made { what, with, .. } = value else {
                continue;
            };
            let Value::Import(at) = self.values[*what] else {
                continue;
            };
            let args = self.list(*with).unwrap_or_default().iter();
            let words = args.filter_map(|id| match &self.values[*id] {
                Value::Str(text) => Some(format!("{text:?}")),
                Value::Bytes(bytes) => Some(format!("{:?}", String::from_utf8_lossy(bytes))),
                Value::Int(n) => Some(n.to_string()),
                _ => None,
            });
            let words: Vec<String> = words.take(8).collect();
            if self.imports[at].trust == trust && !words.is_empty() && out.len() < 100 {
                called[at] = true;
                let words = shortened(&words.join(", "));
                out.insert(format!("{}({words})", self.imports[at].full_name()));
            }
        }
        let others = self.imports.iter().zip(called);
        let others = others.filter(|(import, called)| import.trust == trust && !called);
        out.extend(others.map(|(import, _)| import.full_name()));
        out
    }

    pub fn str(&self, id: Id) -> Option<Rc<str>> {
        match &self.values[id] {
            Value::Str(text) => Some(Rc::clone(text)),
            _ => None,
        }
    }

    pub fn int(&self, id: Id) -> Option<u64> {
        match self.values[id] {
            Value::Int(n) => u64::try_from(n).ok(),
            _ => None,
        }
    }

    pub fn list(&self, id: Id) -> Option<&[Id]> {
        match &self.values[id] {
            Value::Tuple(items) | Value::List(items) => Some(items),
            _ => None,
        }
    }

    pub fn import(&self, id: Id) -> Option<&Import> {
        match self.values[id] {
            Value::Import(at) => self.imports.get(at),
            _ => None,
        }
    }
}

/// Follow the pickle that starts at `at`.
pub fn read(bytes: &[u8], at: usize) -> Pickle {
    let mut steps = Steps::new(bytes, at);
    let mut reader = Reader {
        stack: Vec::new(),
        marks: Vec::new(),
        memo: HashMap::new(),
        out: Pickle::default(),
    };
    match reader.follow(&mut steps) {
        Ok(root) => reader.out.root = Some(root),
        Err(why) => reader.out.broken = Some(why),
    }
    reader.out.end = steps.at;
    reader.out
}

struct Reader {
    stack: Vec<Id>,
    marks: Vec<usize>,
    memo: HashMap<u64, Id>,
    out: Pickle,
}

type Followed<T> = Result<T, String>;

impl Reader {
    fn follow(&mut self, steps: &mut Steps) -> Followed<Id> {
        loop {
            let step = steps
                .next()
                .ok_or("ends in the middle, or has a step that is not known")?;
            let (code, arg) = (step.code, step.arg);
            match code {
                b'.' => return self.pop(),
                b'(' => self.marks.push(self.stack.len()),
                b'0' => {
                    if self.marks.last() == Some(&self.stack.len()) {
                        self.marks.pop();
                    } else {
                        self.pop()?;
                    }
                }
                b'1' => {
                    self.since_mark()?;
                }
                b'2' => {
                    let top = self.top()?;
                    self.stack.push(top);
                }
                b'N' => self.push(Value::None)?,
                0x88 => self.push(Value::Bool(true))?,
                0x89 => self.push(Value::Bool(false))?,
                b'I' => {
                    let value = match arg {
                        b"00" => Value::Bool(false),
                        b"01" => Value::Bool(true),
                        _ => whole_number(text(arg)?),
                    };
                    self.push(value)?;
                }
                b'L' => {
                    let value = whole_number(text(arg)?.trim_end_matches('L'));
                    self.push(value)?;
                }
                b'J' => {
                    let n = i32::from_le_bytes(fixed(arg));
                    self.push(Value::Int(n.into()))?;
                }
                b'K' => {
                    let [n] = fixed(arg);
                    self.push(Value::Int(n.into()))?;
                }
                b'M' => {
                    let n = u16::from_le_bytes(fixed(arg));
                    self.push(Value::Int(n.into()))?;
                }
                0x8A | 0x8B => self.push(long(arg))?,
                b'F' => {
                    let value = text(arg)?.trim().parse();
                    let value = value.map_or(Value::LargeInt, Value::Float);
                    self.push(value)?;
                }
                b'G' => {
                    let n = f64::from_be_bytes(fixed(arg));
                    self.push(Value::Float(n))?;
                }
                b'S' => {
                    let text = quoted(arg).ok_or("has a text without its quotes")?;
                    self.push(text_or_bytes(&text))?;
                }
                b'V' => {
                    let text = unescaped(arg);
                    self.push(Value::Str(text.into()))?;
                }
                b'U' | b'T' | b'X' | 0x8C | 0x8D => self.push(text_or_bytes(arg))?,
                b'C' | b'B' | 0x8E | 0x96 => self.push(Value::Bytes(arg.into()))?,
                b')' => self.push(Value::Tuple(Vec::new()))?,
                b']' => self.push(Value::List(Vec::new()))?,
                b'}' => self.push(Value::Dict(Vec::new()))?,
                0x8F => self.push(Value::Set(Vec::new()))?,
                0x85..=0x87 => {
                    let from = self.floor(usize::from(code - 0x84))?;
                    let items = self.stack.split_off(from);
                    self.push(Value::Tuple(items))?;
                }
                b't' | b'l' | 0x91 => {
                    let items = self.since_mark()?;
                    self.push(match code {
                        b't' => Value::Tuple(items),
                        b'l' => Value::List(items),
                        _ => Value::Set(items),
                    })?;
                }
                b'd' => {
                    let entries = pairs(self.since_mark()?)?;
                    self.push(Value::Dict(entries))?;
                }
                b'a' => {
                    let item = self.pop()?;
                    self.append(vec![item])?;
                }
                b'e' => {
                    let items = self.since_mark()?;
                    self.append(items)?;
                }
                0x90 => {
                    let items = self.since_mark()?;
                    let to = self.top()?;
                    match &mut self.out.values[to] {
                        Value::Set(known) => known.extend(items),
                        _ => self.surprise("adds to something that is not a set"),
                    }
                }
                b's' => {
                    let (value, key) = (self.pop()?, self.pop()?);
                    self.set(vec![(key, value)])?;
                }
                b'u' => {
                    let entries = pairs(self.since_mark()?)?;
                    self.set(entries)?;
                }
                b'g' | b'h' | b'j' => {
                    let key = memo_key(code, arg)?;
                    let id = *self.memo.get(&key).ok_or("refers to nothing")?;
                    self.stack.push(id);
                }
                b'p' | b'q' | b'r' => {
                    let key = memo_key(code, arg)?;
                    let top = self.top()?;
                    self.memo.insert(key, top);
                }
                0x94 => {
                    let top = self.top()?;
                    self.memo.insert(self.memo.len() as u64, top);
                }
                b'c' => {
                    let import = self.import(text(arg)?, text(step.second)?);
                    self.push(import)?;
                }
                0x93 => {
                    let (name, module) = (self.pop()?, self.pop()?);
                    let import = match (self.out.str(module), self.out.str(name)) {
                        (Some(module), Some(name)) => self.import(&module, &name),
                        _ => {
                            self.surprise("works out what it imports while it runs");
                            self.import("?", "?")
                        }
                    };
                    self.push(import)?;
                }
                b'i' => {
                    let import = self.import(text(arg)?, text(step.second)?);
                    let args = self.since_mark()?;
                    let what = self.new_value(import)?;
                    let with = self.new_value(Value::Tuple(args))?;
                    self.make(what, with)?;
                }
                b'o' => {
                    let mut args = self.since_mark()?;
                    if args.is_empty() {
                        return Err("makes an object of nothing".to_string());
                    }
                    let what = args.remove(0);
                    let with = self.new_value(Value::Tuple(args))?;
                    self.make(what, with)?;
                }
                b'R' | 0x81 => {
                    let (with, what) = (self.pop()?, self.pop()?);
                    self.make(what, with)?;
                }
                0x92 => {
                    let (named, with, what) = (self.pop()?, self.pop()?, self.pop()?);
                    if !matches!(&self.out.values[named], Value::Dict(d) if d.is_empty()) {
                        self.surprise("makes an object with named settings");
                    }
                    self.make(what, with)?;
                }
                b'b' => {
                    let state = self.pop()?;
                    let to = self.top()?;
                    match &mut self.out.values[to] {
                        Value::Made { state: known, .. } => *known = Some(state),
                        _ => self.surprise("changes something that it did not make"),
                    }
                }
                b'P' => {
                    let name = Value::Str(text(arg)?.into());
                    let name = self.new_value(name)?;
                    self.push(Value::Outside(name))?;
                }
                b'Q' => {
                    let name = self.pop()?;
                    self.push(Value::Outside(name))?;
                }
                0x80 => {
                    let [version] = fixed(arg);
                    if version > 5 {
                        return Err(format!("version {version} is not known"));
                    }
                }
                // How much comes next. It only helps programs that read from the network.
                0x95 => {}
                0x82..=0x84 => return Err("uses names that only one computer knows".to_string()),
                0x97 | 0x98 => return Err("uses data that is not in the file".to_string()),
                _ => return Err(format!("has a step that is not known ({code:#04x})")),
            }
        }
    }

    fn new_value(&mut self, value: Value) -> Followed<Id> {
        if self.out.values.len() >= MAX_VALUES {
            return Err(format!("has more than {MAX_VALUES} parts"));
        }
        self.out.values.push(value);
        Ok(self.out.values.len() - 1)
    }

    fn push(&mut self, value: Value) -> Followed<()> {
        let id = self.new_value(value)?;
        self.stack.push(id);
        Ok(())
    }

    /// Where the top `count` values start. What is below a mark is out of reach.
    fn floor(&self, count: usize) -> Followed<usize> {
        let lowest = self.marks.last().copied().unwrap_or(0);
        let from = self.stack.len().checked_sub(count);
        from.filter(|from| *from >= lowest)
            .ok_or_else(|| "takes more than there is".to_string())
    }

    fn pop(&mut self) -> Followed<Id> {
        self.floor(1)?;
        Ok(self.stack.pop().expect("there is one"))
    }

    fn top(&self) -> Followed<Id> {
        Ok(self.stack[self.floor(1)?])
    }

    fn since_mark(&mut self) -> Followed<Vec<Id>> {
        let mark = self.marks.pop().ok_or("takes more than there is")?;
        Ok(self.stack.split_off(mark.min(self.stack.len())))
    }

    fn append(&mut self, items: Vec<Id>) -> Followed<()> {
        let to = self.top()?;
        let is_list = match &self.out.values[to] {
            Value::List(_) => true,
            Value::Made { what, .. } => {
                let class = self.out.import(*what);
                class.is_some_and(|c| c.module == "collections" && c.name == "deque")
            }
            _ => false,
        };
        if !is_list {
            self.surprise("adds to something that is not a list");
        }
        if let Value::List(known) = &mut self.out.values[to] {
            known.extend(items);
        }
        Ok(())
    }

    fn set(&mut self, new: Vec<(Id, Id)>) -> Followed<()> {
        const DICTS: [&str; 3] = ["OrderedDict", "defaultdict", "Counter"];
        let to = self.top()?;
        let is_dict = match &self.out.values[to] {
            Value::Dict(_) => true,
            Value::Made { what, .. } => {
                let class = self.out.import(*what);
                class.is_some_and(|c| c.module == "collections" && DICTS.contains(&&*c.name))
            }
            _ => false,
        };
        if !is_dict {
            self.surprise("sets an entry of something that is not a dictionary");
        }
        if let Value::Dict(entries) | Value::Made { entries, .. } = &mut self.out.values[to] {
            entries.extend(new);
        }
        Ok(())
    }

    fn make(&mut self, what: Id, with: Id) -> Followed<()> {
        match self.out.import(what) {
            None => self.surprise("calls something that it worked out while it ran"),
            // This one looks up a codec by its name, and there are some that nobody expects.
            Some(import) if import.name == "encode" => {
                let codec = self.out.list(with).and_then(|args| args.get(1).copied());
                let codec = codec.and_then(|id| self.out.str(id));
                let is_plain = codec.is_some_and(|name| {
                    ["latin1", "latin-1", "ascii", "utf-8", "utf8"].contains(&&*name)
                });
                if !is_plain {
                    self.surprise("converts text in an unusual way");
                }
            }
            Some(_) => {}
        }
        self.push(Value::Made {
            what,
            with,
            state: None,
            entries: Vec::new(),
        })
    }

    fn import(&mut self, module: &str, name: &str) -> Value {
        // Python 3 reads the names of Python 2 like this.
        let module = match module {
            "__builtin__" => "builtins",
            "copy_reg" => "copyreg",
            other => other,
        };
        let is_known = |i: &Import| i.module == module && i.name == name;
        let at = self.out.imports.iter().position(is_known);
        Value::Import(at.unwrap_or_else(|| {
            self.out.imports.push(Import {
                module: module.to_string(),
                name: name.to_string(),
                trust: trust(module, name),
            });
            self.out.imports.len() - 1
        }))
    }

    fn surprise(&mut self, what: &str) {
        if !self.out.surprises.iter().any(|known| known == what) {
            self.out.surprises.push(what.to_string());
        }
    }
}

fn text(line: &[u8]) -> Followed<&str> {
    std::str::from_utf8(line).map_err(|_| "has a line that is not text".to_string())
}

/// Bytes of which there are always as many as the step has.
fn fixed<const N: usize>(arg: &[u8]) -> [u8; N] {
    arg.try_into().unwrap_or([0; N])
}

fn memo_key(code: u8, arg: &[u8]) -> Followed<u64> {
    match code {
        b'h' | b'q' => Ok(u8::from_le_bytes(fixed(arg)).into()),
        b'j' | b'r' => Ok(u32::from_le_bytes(fixed(arg)).into()),
        _ => text(arg)?
            .trim()
            .parse()
            .map_err(|_| "refers to nothing".to_string()),
    }
}

fn pairs(items: Vec<Id>) -> Followed<Vec<(Id, Id)>> {
    let (pairs, rest) = items.as_chunks::<2>();
    if !rest.is_empty() {
        return Err("a key without a value".to_string());
    }
    Ok(pairs.iter().map(|[key, value]| (*key, *value)).collect())
}

fn whole_number(text: &str) -> Value {
    text.trim().parse().map_or(Value::LargeInt, Value::Int)
}

fn long(bytes: &[u8]) -> Value {
    if bytes.len() > 8 {
        return Value::LargeInt;
    }
    let is_negative = bytes.last().is_some_and(|b| *b >= 0x80);
    let mut wide = [if is_negative { 0xFF } else { 0 }; 8];
    wide[..bytes.len()].copy_from_slice(bytes);
    Value::Int(i64::from_le_bytes(wide))
}

fn text_or_bytes(bytes: &[u8]) -> Value {
    std::str::from_utf8(bytes).map_or_else(|_| Value::Bytes(bytes.into()), |t| Value::Str(t.into()))
}

/// The text of a Python literal such as `'os'` or `"\x6fs"`.
fn quoted(line: &[u8]) -> Option<Vec<u8>> {
    let line = line.trim_ascii_end();
    let quote = *line.first().filter(|q| matches!(q, b'\'' | b'"'))?;
    if line.len() < 2 || line.last() != Some(&quote) {
        return None;
    }
    let inner = &line[1..line.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut at = 0;
    while let Some(&b) = inner.get(at) {
        at += 1;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let escape = *inner.get(at)?;
        at += 1;
        match escape {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'v' => out.push(11),
            b'\\' | b'\'' | b'"' => out.push(escape),
            b'x' => {
                let digits = std::str::from_utf8(inner.get(at..at + 2)?).ok()?;
                out.push(u8::from_str_radix(digits, 16).ok()?);
                at += 2;
            }
            b'0'..=b'7' => {
                let mut n = u32::from(escape - b'0');
                for _ in 0..2 {
                    let Some(digit @ b'0'..=b'7') = inner.get(at) else {
                        break;
                    };
                    n = n * 8 + u32::from(digit - b'0');
                    at += 1;
                }
                out.push((n & 0xFF) as u8);
            }
            other => out.extend([b'\\', other]),
        }
    }
    Some(out)
}

/// Text in which `\u0041` stands for a letter.
fn unescaped(line: &[u8]) -> String {
    // The other bytes are a letter each.
    let line: String = line.iter().map(|b| char::from(*b)).collect();
    let mut out = String::with_capacity(line.len());
    let mut rest = &*line;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let digits = match rest.as_bytes().get(at + 1) {
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => 0,
        };
        let code = rest.get(at + 2..at + 2 + digits).filter(|_| digits > 0);
        let letter = code.and_then(|code| u32::from_str_radix(code, 16).ok());
        if let Some(code) = letter {
            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
            rest = &rest[at + 2 + digits..];
        } else {
            out.push('\\');
            rest = &rest[at + 1..];
        }
    }
    out.push_str(rest);
    out
}

/// What importing `module.name`, and calling it, can do. Only what is known to hold nothing but data
/// is harmless: importing a module already runs it.
fn trust(module: &str, name: &str) -> Trust {
    if is_harmless(module, name) {
        return Trust::Harmless;
    }
    let first = module.split('.').next().unwrap_or(module);
    let runs = DANGEROUS_MODULES.contains(&first)
        || (module == "builtins" && DANGEROUS_BUILTINS.contains(&name))
        || DANGEROUS_NAMES.contains(&(module, name));
    if runs {
        Trust::Dangerous
    } else {
        Trust::Unknown
    }
}

fn is_harmless(module: &str, name: &str) -> bool {
    const TORCH_DATA: &[&str] = &[
        "Tensor",
        "Size",
        "device",
        "BFloat16Storage",
        "BoolStorage",
        "ByteStorage",
        "CharStorage",
        "ComplexDoubleStorage",
        "ComplexFloatStorage",
        "DoubleStorage",
        "FloatStorage",
        "HalfStorage",
        "IntStorage",
        "LongStorage",
        "ShortStorage",
        "QInt32Storage",
        "QInt8Storage",
        "QUInt8Storage",
        // Types of numbers
        "bfloat16",
        "bool",
        "complex128",
        "complex32",
        "complex64",
        "float16",
        "float32",
        "float64",
        "int16",
        "int32",
        "int64",
        "int8",
        "uint16",
        "uint32",
        "uint64",
        "uint8",
        // Layouts, and the ways to round numbers
        "per_channel_affine",
        "per_tensor_affine",
        "per_tensor_symmetric",
        "qint32",
        "qint8",
        "quint8",
        "strided",
        "sparse_coo",
        "sparse_csr",
        "contiguous_format",
        "preserve_format",
        "channels_last",
    ];
    const TORCH_REBUILD: &[&str] = &[
        "_rebuild_tensor",
        "_rebuild_tensor_v2",
        "_rebuild_tensor_v3",
        "_rebuild_parameter",
        "_rebuild_parameter_with_state",
        "_rebuild_sparse_tensor",
        "_rebuild_sparse_csr_tensor",
        "_rebuild_meta_tensor_no_storage",
        "_rebuild_device_tensor_from_numpy",
        "_rebuild_qtensor",
    ];
    const NUMPY_NUMBERS: &[&str] = &[
        "ndarray",
        "dtype",
        "bool_",
        "float16",
        "float32",
        "float64",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "complex64",
        "complex128",
    ];
    match module {
        "collections" => ["OrderedDict", "defaultdict", "Counter", "deque"].contains(&name),
        "builtins" => [
            "set",
            "frozenset",
            "complex",
            "bytearray",
            "bytes",
            "int",
            "float",
            "bool",
            "str",
            "list",
            "dict",
            "tuple",
            "slice",
            "range",
            "object",
        ]
        .contains(&name),
        "copyreg" => name == "_reconstructor",
        "_codecs" => name == "encode",
        "datetime" => ["datetime", "date", "time", "timedelta", "timezone"].contains(&name),
        "decimal" => name == "Decimal",
        "fractions" => name == "Fraction",
        "uuid" => name == "UUID",
        "argparse" => name == "Namespace",
        "types" => name == "SimpleNamespace",
        "pathlib" => [
            "Path",
            "PosixPath",
            "WindowsPath",
            "PurePath",
            "PurePosixPath",
            "PureWindowsPath",
        ]
        .contains(&name),
        "torch" => TORCH_DATA.contains(&name),
        "torch._utils" => TORCH_REBUILD.contains(&name),
        "torch._tensor" => name == "_rebuild_from_type_v2",
        "torch.nn.parameter" => ["Parameter", "Buffer"].contains(&name),
        "torch.storage" => ["UntypedStorage", "TypedStorage"].contains(&name),
        "torch.serialization" => name == "_get_layout",
        "numpy" => NUMPY_NUMBERS.contains(&name),
        "numpy.core.multiarray" | "numpy._core.multiarray" => {
            ["_reconstruct", "scalar"].contains(&name)
        }
        "numpy.core.numeric" | "numpy._core.numeric" => name == "_frombuffer",
        "numpy.dtypes" => name.ends_with("DType"),
        // The classes of the layers that come with PyTorch
        _ if module.starts_with("torch.nn.modules.") => {
            name.starts_with(|c: char| c.is_ascii_uppercase())
                && name.bytes().all(|b| b.is_ascii_alphanumeric())
        }
        _ => false,
    }
}

/// Nothing in these belongs in a model. The first part of the name of the module is what counts.
const DANGEROUS_MODULES: &[&str] = &[
    "_aix_support",
    "_osx_support",
    "_pickle",
    "_posixsubprocess",
    "_pyrepl",
    "aiohttp",
    "asyncio",
    "bdb",
    "cProfile",
    "code",
    "codeop",
    "commands",
    "ctypes",
    "dill",
    "distutils",
    "doctest",
    "ensurepip",
    "fileinput",
    "ftplib",
    "http",
    "httpx",
    "idlelib",
    "imp",
    "importlib",
    "lib2to3",
    "linecache",
    "marshal",
    "multiprocessing",
    "nt",
    "os",
    "paramiko",
    "pdb",
    "pexpect",
    "pickle",
    "pip",
    "pkgutil",
    "popen2",
    "posix",
    "profile",
    "pty",
    "pydoc",
    "requests",
    "runpy",
    "setuptools",
    "shelve",
    "shutil",
    "signal",
    "site",
    "smtplib",
    "socket",
    "socketserver",
    "sqlite3",
    "ssl",
    "subprocess",
    "sys",
    "tempfile",
    "timeit",
    "trace",
    "urllib",
    "urllib2",
    "urllib3",
    "venv",
    "webbrowser",
    "winreg",
    "wsgiref",
    "xmlrpc",
    "zipimport",
];

const DANGEROUS_BUILTINS: &[&str] = &[
    "__import__",
    "apply",
    "breakpoint",
    "compile",
    "delattr",
    "eval",
    "exec",
    "execfile",
    "file",
    "getattr",
    "globals",
    "input",
    "locals",
    "open",
    "setattr",
    "vars",
];

const DANGEROUS_NAMES: &[(&str, &str)] = &[
    ("functools", "partial"),
    ("functools", "reduce"),
    ("numpy", "load"),
    ("numpy.f2py.crackfortran", "getlincoef"),
    ("numpy.testing._private.utils", "runstring"),
    ("io", "FileIO"),
    ("io", "open"),
    ("_io", "FileIO"),
    ("_io", "open"),
    ("logging.config", "listen"),
    ("operator", "attrgetter"),
    ("operator", "itemgetter"),
    ("operator", "methodcaller"),
    ("torch", "load"),
    ("torch.hub", "load"),
    ("torch.serialization", "load"),
    ("torch.storage", "_load_from_bytes"),
    ("types", "CodeType"),
    ("types", "FunctionType"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn imports(bytes: &[u8]) -> Vec<(String, Trust)> {
        let read = read(bytes, 0);
        let names = read.imports.iter().map(|i| (i.full_name(), i.trust));
        names.collect()
    }

    #[test]
    fn the_ways_to_import_something_are_all_seen() {
        let system = vec![("os.system".to_string(), Trust::Dangerous)];
        for bytes in [
            &b"cos\nsystem\n(S'id'\ntR."[..],
            b"(S'id'\nios\nsystem\n.",
            b"(cos\nsystem\nS'id'\no.",
            b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x02id\x85R.",
            // The names come back from the memo, and one is written with escapes.
            b"\x80\x04\x8c\x02os\x940\x8c\x06system\x940h\x00h\x01\x93\x8c\x02id\x85R.",
            b"\x80\x04S'\\x6fs'\nV\\u0073ystem\n\x93S'id'\n\x85R.",
            // It runs although nothing after it makes sense.
            b"\x80\x04cos\nsystem\nS'id'\n\x85R\xFF\xFF\xFF",
        ] {
            assert_eq!(imports(bytes), system, "{bytes:?}");
            let uses = read(bytes, 0).uses(Trust::Dangerous);
            assert_eq!(uses.first().unwrap(), "os.system(\"id\")");
            assert_eq!(read(bytes, 0).trust(), Trust::Dangerous);
        }
        for bytes in [
            &b"\x80\x04}\x8c\x06system\x93."[..],
            b"\x80\x02\x82\x01.",
            b"\x80\x04\x8c\x01a",
            b"\x80\x02cmypackage\nModel\n)\x81.",
        ] {
            assert_eq!(read(bytes, 0).trust(), Trust::Unknown, "{bytes:?}");
        }
    }

    #[test]
    fn harmless_functions_cannot_be_used_to_reach_others() {
        for bytes in [
            // Calls what a call returned.
            &b"\x80\x02ccollections\nOrderedDict\n)R)R."[..],
            // Changes a class, which others use later.
            b"\x80\x02ccollections\nOrderedDict\n}b.",
            b"\x80\x02c_codecs\nencode\nX\x01\0\0\0aX\x03\0\0\0zip\x86R.",
            // Sets an entry of what is not known to be a dictionary.
            b"\x80\x02ctorch\nSize\n)R(K\x01K\x02u.",
            b"\x80\x02ctorch\nSize\n)R(K\x01K\x02e.",
        ] {
            assert_eq!(read(bytes, 0).trust(), Trust::Unknown, "{bytes:?}");
        }
        let plain = b"\x80\x02ccollections\nOrderedDict\n)R(X\x01\0\0\0aK\x01X\x01\0\0\0bK\x02u}X\x01\0\0\0cK\x01sb.";
        let read = read(plain, 0);
        assert_eq!(read.trust(), Trust::Harmless, "{read:?}");
        assert_eq!(read.end, plain.len());
    }

    #[test]
    fn numbers_are_read_as_python_does() {
        for (bytes, n) in [
            (&b"\x8a\x01\xFF."[..], -1),
            (b"\x8a\x02\xFF\0.", 255),
            (b"\x8a\0.", 0),
            (b"J\xFE\xFF\xFF\xFF.", -2),
            (b"L-12L\n.", -12),
            (b"I7\n.", 7),
        ] {
            let read = read(bytes, 0);
            let root = read.root.unwrap();
            assert!(matches!(read.values[root], Value::Int(found) if found == n));
        }
    }
}
