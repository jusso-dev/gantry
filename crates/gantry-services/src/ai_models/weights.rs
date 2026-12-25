//! Finds the weights in a pickle that [`super::pickle`] has read, without making any of its objects.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::rc::Rc;

use super::pickle::{Id, Pickle, Value};
use super::safetensors::{self, Entry};

/// Models are nested about ten deep.
const MAX_DEPTH: usize = 100;
/// Parts can be in several places of a model, and those can be nested, so there can be more than there
/// are values.
const MAX_VISITS: usize = 5_000_000;
const MAX_NOTES: usize = 1_000;
const MAX_NOTE: usize = 1_000;

/// Numbers in several dimensions, and where they are.
#[derive(Debug, Clone)]
pub struct Tensor {
    pub name: String,
    pub dtype: &'static str,
    pub shape: Vec<u64>,
    /// How far apart the numbers of each dimension are.
    strides: Vec<u64>,
    /// Where the first one is.
    first: u64,
    data: Data,
}

#[derive(Debug, Clone)]
enum Data {
    /// In a file of its own.
    Stored(Rc<str>),
    Inline(Rc<[u8]>),
}

#[derive(Debug, Default)]
pub struct Weights {
    pub tensors: Vec<Tensor>,
    /// Numbers and words next to the weights, such as how long the model was trained.
    pub notes: BTreeMap<String, String>,
}

/// Gives the numbers that a pickle keeps outside of itself.
pub trait Storage {
    /// Put everything that is stored under `key` into `buffer`, which is empty.
    fn load(&mut self, key: &str, buffer: &mut Vec<u8>) -> Result<(), String>;
}

/// The names of numbers as PyTorch and NumPy write them, and as safetensors does.
const DTYPES: &[(&str, &str, &str, &str)] = &[
    ("BoolStorage", "bool", "b1", "BOOL"),
    ("ByteStorage", "uint8", "u1", "U8"),
    ("CharStorage", "int8", "i1", "I8"),
    ("ShortStorage", "int16", "i2", "I16"),
    ("", "uint16", "u2", "U16"),
    ("HalfStorage", "float16", "f2", "F16"),
    ("BFloat16Storage", "bfloat16", "", "BF16"),
    ("IntStorage", "int32", "i4", "I32"),
    ("", "uint32", "u4", "U32"),
    ("FloatStorage", "float32", "f4", "F32"),
    ("LongStorage", "int64", "i8", "I64"),
    ("", "uint64", "u8", "U64"),
    ("DoubleStorage", "float64", "f8", "F64"),
    ("ComplexFloatStorage", "complex64", "c8", "C64"),
];

/// Find every tensor in `pickle`, with the names that the state of the model has for them.
pub fn find(pickle: &Pickle) -> Result<Weights, String> {
    let root = pickle.root.ok_or("The file cannot be read to its end")?;
    // Training programs keep the model next to other things, and those who use it want only that.
    [true, false]
        .into_iter()
        .map(|unwrap| {
            let mut search = Search {
                pickle,
                out: Weights::default(),
                names: HashSet::new(),
                visits: 0,
            };
            search.start(root, unwrap).map(|()| search.out)
        })
        .reduce(|first, second| first.or(second))
        .expect("there are two")
}

struct Search<'a> {
    pickle: &'a Pickle,
    out: Weights,
    names: HashSet<String>,
    visits: usize,
}

impl Search<'_> {
    fn start(&mut self, root: Id, unwrap: bool) -> Result<(), String> {
        const WRAPPERS: [&str; 3] = ["state_dict", "model_state_dict", "model"];
        if let (true, Value::Dict(entries)) = (unwrap, &self.pickle.values[root]) {
            let inner = |name: &str| {
                let mut found = entries.iter();
                found.find(|(key, value)| {
                    self.pickle.str(*key).as_deref() == Some(name)
                        && self.tensor(*value).is_ok_and(|t| t.is_none())
                })
            };
            if let Some((inner, _)) = WRAPPERS.iter().find_map(|name| inner(name)) {
                for (key, value) in entries {
                    let name = if key == inner {
                        String::new()
                    } else {
                        self.key(*key)
                    };
                    self.look(*value, &name, 1)?;
                }
                return Ok(());
            }
        }
        self.look(root, "", 0)
    }

    fn key(&self, id: Id) -> String {
        match &self.pickle.values[id] {
            Value::Str(text) => text.to_string(),
            Value::Int(n) => n.to_string(),
            _ => "?".to_string(),
        }
    }

    fn look(&mut self, id: Id, name: &str, depth: usize) -> Result<(), String> {
        self.visits += 1;
        if depth > MAX_DEPTH || self.visits > MAX_VISITS {
            return Err("The model is nested too deeply".to_string());
        }
        if let Some(mut tensor) = self.tensor(id)? {
            tensor.name = if name.is_empty() { "tensor" } else { name }.to_string();
            if !self.names.insert(tensor.name.clone()) {
                return Err(format!("Two tensors are called '{}'", tensor.name));
            }
            self.out.tensors.push(tensor);
            return Ok(());
        }
        if let Some(note) = self.plain(id) {
            self.note(name, note);
            return Ok(());
        }
        let below = |key: &str| {
            if name.is_empty() {
                key.to_string()
            } else {
                format!("{name}.{key}")
            }
        };
        match &self.pickle.values[id] {
            Value::Dict(entries) => self.look_in(entries, name, depth)?,
            Value::Tuple(items) | Value::List(items) => {
                if let Some(numbers) = self.plain_list(items) {
                    self.note(name, numbers);
                } else {
                    for (at, item) in items.iter().enumerate() {
                        self.look(*item, &below(&at.to_string()), depth + 1)?;
                    }
                }
            }
            Value::Set(items) => {
                for (at, item) in items.iter().enumerate() {
                    self.look(*item, &below(&at.to_string()), depth + 1)?;
                }
            }
            Value::Made {
                what,
                with,
                state,
                entries,
            } => {
                self.look_in(entries, name, depth)?;
                if let Some(entries) = self.old_dict(*what, *with) {
                    self.look_in(&entries, name, depth)?;
                } else {
                    self.look_in_args(*with, name, depth)?;
                }
                if let Some(state) = *state {
                    self.look_in_state(state, name, depth)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn look_in(&mut self, entries: &[(Id, Id)], name: &str, depth: usize) -> Result<(), String> {
        for (key, value) in entries {
            let key = self.key(*key);
            let name = if name.is_empty() {
                key
            } else {
                format!("{name}.{key}")
            };
            self.look(*value, &name, depth + 1)?;
        }
        Ok(())
    }

    /// The entries of a dictionary of Python 2, which was made with a list of pairs.
    fn old_dict(&self, class: Id, args: Id) -> Option<Vec<(Id, Id)>> {
        let class = self.pickle.import(class)?;
        let [pairs] = self.pickle.list(args)? else {
            return None;
        };
        if (&*class.module, &*class.name) != ("collections", "OrderedDict") {
            return None;
        }
        let pairs = self.pickle.list(*pairs)?.iter();
        pairs
            .map(|pair| match self.pickle.list(*pair)? {
                [key, value] => Some((*key, *value)),
                _ => None,
            })
            .collect()
    }

    /// What an object was made with. Most are made with nothing, or with classes.
    fn look_in_args(&mut self, args: Id, name: &str, depth: usize) -> Result<(), String> {
        let args = self.pickle.list(args).unwrap_or_default();
        let holds_more = |id: &&Id| {
            let value = &self.pickle.values[**id];
            matches!(
                value,
                Value::Dict(_) | Value::List(_) | Value::Tuple(_) | Value::Made { .. }
            )
        };
        let args: Vec<Id> = args.iter().filter(holds_more).copied().collect();
        for arg in args {
            self.look(arg, name, depth + 1)?;
        }
        Ok(())
    }

    /// The attributes of an object. The parts of a neural network have their weights in three of them,
    /// which PyTorch leaves out of the names.
    fn look_in_state(&mut self, state: Id, name: &str, depth: usize) -> Result<(), String> {
        const PARTS: [&str; 3] = ["_parameters", "_buffers", "_modules"];
        // What PyTorch keeps for itself, next to them.
        const OWN: [&str; 2] = ["_non_persistent_buffers_set", "_metadata"];
        let Value::Dict(entries) = &self.pickle.values[state] else {
            return self.look(state, name, depth + 1);
        };
        let is_part = |key: Id| {
            let key = self.pickle.str(key);
            key.is_some_and(|key| PARTS.contains(&&*key))
        };
        let is_module = entries.iter().any(|(key, _)| is_part(*key));
        for (key, value) in entries {
            if is_part(*key) {
                self.look(*value, name, depth + 1)?;
            } else if !self
                .pickle
                .str(*key)
                .is_some_and(|key| OWN.contains(&&*key))
            {
                if is_module && !self.holds_tensor(*value, 0) {
                    continue;
                }
                self.look_in(&[(*key, *value)], name, depth)?;
            }
        }
        Ok(())
    }

    fn holds_tensor(&mut self, id: Id, depth: usize) -> bool {
        self.visits += 1;
        if depth > 8 || self.visits > MAX_VISITS {
            return true;
        }
        if !matches!(self.tensor(id), Ok(None)) {
            return true;
        }
        let inner: Vec<Id> = match &self.pickle.values[id] {
            Value::Dict(entries) => entries.iter().map(|(_, value)| *value).collect(),
            Value::Tuple(items) | Value::List(items) | Value::Set(items) => items.clone(),
            Value::Made {
                with,
                state,
                entries,
                ..
            } => {
                let entries = entries.iter().map(|(_, value)| *value);
                entries.chain(*state).chain([*with]).collect()
            }
            _ => Vec::new(),
        };
        inner.into_iter().any(|id| self.holds_tensor(id, depth + 1))
    }

    fn note(&mut self, name: &str, note: String) {
        if self.out.notes.len() < MAX_NOTES && note.len() <= MAX_NOTE && !name.is_empty() {
            self.out.notes.insert(name.to_string(), note);
        }
    }

    /// A number or a few words.
    fn plain(&self, id: Id) -> Option<String> {
        match &self.pickle.values[id] {
            Value::Bool(b) => Some(b.to_string()),
            Value::Int(n) => Some(n.to_string()),
            Value::Float(n) => Some(n.to_string()),
            Value::Str(text) if !text.is_empty() => Some(text.to_string()),
            Value::Made { what, with, .. } => self.numpy_number(*what, *with),
            _ => None,
        }
    }

    fn plain_list(&self, items: &[Id]) -> Option<String> {
        let items: Option<Vec<String>> = items
            .iter()
            .take(MAX_NOTE)
            .map(|id| self.plain(*id))
            .collect();
        items.map(|items| format!("[{}]", items.join(", ")))
    }

    /// The tensor that `id` is, if it is one. Fails if it is one of a kind that cannot be converted.
    fn tensor(&self, id: Id) -> Result<Option<Tensor>, String> {
        let p = self.pickle;
        let mut id = id;
        // A parameter is a tensor that is trained, and wraps one.
        for _ in 0..8 {
            let Value::Made {
                what, with, state, ..
            } = &p.values[id]
            else {
                return Ok(None);
            };
            let Some(made_by) = p.import(*what) else {
                return Ok(None);
            };
            let args = p.list(*with).unwrap_or_default();
            match (&*made_by.module, &*made_by.name) {
                ("torch._utils", "_rebuild_parameter" | "_rebuild_parameter_with_state") => {
                    id = *args.first().ok_or("A parameter has no numbers")?;
                }
                ("torch.nn.parameter", "Parameter" | "Buffer") if !args.is_empty() => id = args[0],
                ("torch._tensor", "_rebuild_from_type_v2") => {
                    // The function that makes the tensor, its class, what it is made with, and more.
                    let inner = args.first().zip(args.get(2));
                    let (what, with) = inner.ok_or("A tensor has no numbers")?;
                    let made_by = p.import(*what).map(|i| i.name.clone());
                    let args = p.list(*with).unwrap_or_default();
                    return self.torch(&made_by.unwrap_or_default(), args).map(Some);
                }
                ("torch._utils", name) if name.starts_with("_rebuild") => {
                    return self.torch(name, args).map(Some);
                }
                ("numpy.core.multiarray" | "numpy._core.multiarray", "_reconstruct") => {
                    return state.map_or(Ok(None), |state| self.array_state(state));
                }
                ("numpy.core.numeric" | "numpy._core.numeric", "_frombuffer") => {
                    let [data, dtype, shape, order] = args else {
                        return Err("The entry of an array cannot be read".to_string());
                    };
                    let columns_first = p.str(*order).as_deref() == Some("F");
                    return self.array(*shape, *dtype, columns_first, *data);
                }
                _ => return Ok(None),
            }
        }
        Err("A tensor is nested too deeply".to_string())
    }

    fn torch(&self, made_by: &str, args: &[Id]) -> Result<Tensor, String> {
        let p = self.pickle;
        let unreadable = || "The entry of a tensor cannot be read".to_string();
        let named_dtype = match made_by {
            "_rebuild_tensor" | "_rebuild_tensor_v2" => None,
            "_rebuild_tensor_v3" => {
                let dtype = args.get(6).and_then(|id| p.import(*id));
                let dtype = dtype
                    .filter(|d| d.module == "torch")
                    .ok_or_else(unreadable)?;
                let known = DTYPES.iter().find(|(_, name, ..)| *name == dtype.name);
                Some(known.ok_or_else(|| cannot_convert(&dtype.name))?.3)
            }
            other => return Err(cannot_convert(other.trim_start_matches("_rebuild_"))),
        };
        let [storage, first, shape, strides, ..] = args else {
            return Err(unreadable());
        };
        let Value::Outside(storage) = p.values[*storage] else {
            return Err(unreadable());
        };
        let storage = p.list(storage).unwrap_or_default();
        let [kind, class, key, ..] = storage else {
            return Err(unreadable());
        };
        let class = p.import(*class).ok_or_else(unreadable)?;
        let key = p.str(*key).ok_or_else(unreadable)?;
        if p.str(*kind).as_deref() != Some("storage") {
            return Err(unreadable());
        }
        let numbers = |id: Id| -> Result<Vec<u64>, String> {
            // Shapes come as `torch.Size` too.
            let id = match &p.values[id] {
                Value::Made { with, .. } => {
                    let args = p.list(*with).unwrap_or_default();
                    *args.first().ok_or_else(unreadable)?
                }
                _ => id,
            };
            let items = p.list(id).ok_or_else(unreadable)?;
            let numbers = items.iter().map(|id| p.int(*id));
            numbers.collect::<Option<_>>().ok_or_else(unreadable)
        };
        let dtype = match named_dtype {
            Some(dtype) => dtype,
            None => {
                let known = DTYPES.iter().find(|(name, ..)| *name == class.name);
                known.ok_or_else(|| cannot_convert(&class.name))?.3
            }
        };
        let (shape, strides) = (numbers(*shape)?, numbers(*strides)?);
        if shape.len() != strides.len() {
            return Err(unreadable());
        }
        Ok(Tensor {
            name: String::new(),
            dtype,
            shape,
            strides,
            first: p.int(*first).ok_or_else(unreadable)?,
            data: Data::Stored(key),
        })
    }

    /// An array of NumPy, from its state: a version, its shape, its type, whether its columns come first,
    /// and its numbers. Those of objects are no tensors.
    fn array_state(&self, state: Id) -> Result<Option<Tensor>, String> {
        let Some([.., shape, dtype, columns_first, data]) = self.pickle.list(state) else {
            return Err("The entry of an array cannot be read".to_string());
        };
        let columns_first = matches!(self.pickle.values[*columns_first], Value::Bool(true));
        self.array(*shape, *dtype, columns_first, *data)
    }

    fn array(
        &self,
        shape: Id,
        dtype: Id,
        columns_first: bool,
        data: Id,
    ) -> Result<Option<Tensor>, String> {
        let p = self.pickle;
        let unreadable = || "The entry of an array cannot be read".to_string();
        let Value::Made { with, state, .. } = &p.values[dtype] else {
            return Err(unreadable());
        };
        let name = p.list(*with).and_then(|args| args.first());
        let name = name.and_then(|id| p.str(*id)).ok_or_else(unreadable)?;
        if name.starts_with('O') {
            return Ok(None);
        }
        // Whether the large part of a number comes first.
        let order = state.and_then(|id| p.list(id)?.get(1).copied());
        let order = order.and_then(|id| p.str(id));
        if order.as_deref() == Some(">") {
            return Err(cannot_convert("big-endian"));
        }
        let known = DTYPES.iter().find(|(_, _, numpy, _)| **numpy == *name);
        let dtype = known.ok_or_else(|| cannot_convert(&name))?.3;
        let data = self.bytes(data).ok_or_else(unreadable)?;
        let shape = p.list(shape).ok_or_else(unreadable)?;
        let shape: Option<Vec<u64>> = shape.iter().map(|id| p.int(*id)).collect();
        let shape = shape.ok_or_else(unreadable)?;
        Ok(Some(Tensor {
            name: String::new(),
            dtype,
            strides: strides(&shape, columns_first).ok_or_else(unreadable)?,
            shape,
            first: 0,
            data: Data::Inline(data),
        }))
    }

    /// Bytes, which older versions write as text with a letter for each.
    fn bytes(&self, id: Id) -> Option<Rc<[u8]>> {
        match &self.pickle.values[id] {
            Value::Bytes(bytes) => Some(Rc::clone(bytes)),
            Value::Str(text) => Some(text.as_bytes().into()),
            Value::Made { what, with, .. } => {
                let codec = self.pickle.import(*what)?;
                let text = self.pickle.str(*self.pickle.list(*with)?.first()?)?;
                let bytes = text.chars().map(|c| u8::try_from(u32::from(c)).ok());
                (codec.module == "_codecs").then(|| bytes.collect())?
            }
            _ => None,
        }
    }

    /// A single number of NumPy.
    fn numpy_number(&self, class: Id, args: Id) -> Option<String> {
        let class = self.pickle.import(class)?;
        let [dtype, bytes] = self.pickle.list(args)? else {
            return None;
        };
        let Value::Made { with, .. } = self.pickle.values[*dtype] else {
            return None;
        };
        let dtype = self.pickle.str(*self.pickle.list(with)?.first()?)?;
        let bytes = self.bytes(*bytes).filter(|_| class.name == "scalar")?;
        Some(match &*dtype {
            "f8" => f64::from_le_bytes(bytes[..].try_into().ok()?).to_string(),
            "f4" => f32::from_le_bytes(bytes[..].try_into().ok()?).to_string(),
            "i8" => i64::from_le_bytes(bytes[..].try_into().ok()?).to_string(),
            "i4" => i32::from_le_bytes(bytes[..].try_into().ok()?).to_string(),
            "b1" => (bytes[..] != [0]).to_string(),
            _ => return None,
        })
    }
}

fn cannot_convert(kind: &str) -> String {
    format!("Tensors of the kind '{kind}' cannot be converted")
}

/// How far apart the numbers of each dimension are if they are next to each other.
fn strides(shape: &[u64], columns_first: bool) -> Option<Vec<u64>> {
    let mut out = vec![1; shape.len()];
    let mut size = 1u64;
    let mut put = |at: usize| -> Option<()> {
        out[at] = size;
        size = size.checked_mul(shape[at].max(1))?;
        Some(())
    };
    if columns_first {
        (0..shape.len()).try_for_each(&mut put)?;
    } else {
        (0..shape.len()).rev().try_for_each(&mut put)?;
    }
    Some(out)
}

impl Tensor {
    fn size(&self) -> Option<u64> {
        safetensors::size_of(self.dtype, &self.shape)
    }

    /// The bytes that its numbers take where they are stored, from the first to the last.
    fn extent(&self, width: u64) -> Option<(u64, u64)> {
        let mut last = self.first;
        for (side, stride) in self.shape.iter().zip(&self.strides) {
            last = last.checked_add(side.checked_sub(1)?.checked_mul(*stride)?)?;
        }
        let start = self.first.checked_mul(width)?;
        Some((start, last.checked_add(1)?.checked_mul(width)?))
    }

    /// Its numbers, one after another.
    fn gather<'a>(&self, stored: &'a [u8]) -> Result<Cow<'a, [u8]>, String> {
        let outside = || format!("'{}' refers to numbers that are not there", self.name);
        let size = self.size().ok_or_else(outside)? as usize;
        if size == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        let count: u64 = self.shape.iter().product();
        let width = size as u64 / count;
        let (start, end) = self.extent(width).ok_or_else(outside)?;
        let stored = stored
            .get(start as usize..end as usize)
            .ok_or_else(outside)?;
        if strides(&self.shape, false).as_deref() == Some(&self.strides) {
            return Ok(Cow::Borrowed(stored));
        }
        let width = width as usize;
        let mut out = Vec::with_capacity(size);
        let mut place = vec![0u64; self.shape.len()];
        let mut at = 0u64;
        loop {
            let from = at as usize * width;
            out.extend_from_slice(&stored[from..from + width]);
            // On to the next one, as a counter does.
            let mut dimension = place.len();
            loop {
                let Some(d) = dimension.checked_sub(1) else {
                    return Ok(Cow::Owned(out));
                };
                dimension = d;
                place[d] += 1;
                at += self.strides[d];
                if place[d] < self.shape[d] {
                    break;
                }
                at -= self.strides[d] * self.shape[d];
                place[d] = 0;
            }
        }
    }
}

impl Weights {
    /// How many bytes the numbers take.
    pub fn size(&self) -> Option<u64> {
        let mut sizes = self.tensors.iter().map(Tensor::size);
        sizes.try_fold(0u64, |sum, size| sum.checked_add(size?))
    }

    /// How many numbers there are.
    pub fn count(&self) -> u64 {
        let counts = self.tensors.iter().map(|t| {
            let mut sides = t.shape.iter();
            sides.try_fold(1u64, |n, side| n.checked_mul(*side))
        });
        counts.fold(0, |sum, n| sum.saturating_add(n.unwrap_or(u64::MAX)))
    }

    /// The types of the numbers.
    pub fn dtypes(&self) -> BTreeSet<&'static str> {
        self.tensors.iter().map(|t| t.dtype).collect()
    }

    /// Write them as safetensors. `go_on` is asked before each one.
    pub fn write(
        &self,
        storage: &mut dyn Storage,
        metadata: &BTreeMap<String, String>,
        to: &mut dyn Write,
        go_on: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        // Large numbers first, so that each starts at a multiple of its size. And those from one place
        // after another, so that each place is read once.
        let mut places: BTreeMap<&str, usize> = BTreeMap::new();
        for (at, tensor) in self.tensors.iter().enumerate() {
            if let Data::Stored(key) = &tensor.data {
                places.entry(key).or_insert(at);
            }
        }
        let mut order: Vec<(usize, &Tensor)> = self.tensors.iter().enumerate().collect();
        order.sort_by_key(|(at, tensor)| {
            let width = safetensors::size_of(tensor.dtype, &[1]).unwrap_or(0);
            let place = match &tensor.data {
                Data::Stored(key) => places[&**key],
                Data::Inline(_) => *at,
            };
            (std::cmp::Reverse(width), place, tensor.first, *at)
        });
        let entries: Option<Vec<Entry>> = order
            .iter()
            .map(|(_, tensor)| {
                Some(Entry {
                    name: tensor.name.clone(),
                    dtype: tensor.dtype.to_string(),
                    shape: tensor.shape.clone(),
                    size: tensor.size()?,
                })
            })
            .collect();
        let entries = entries.ok_or("A tensor is too large")?;
        let failed = |e: std::io::Error| format!("The new file cannot be written: {e}");
        safetensors::write_header(&mut &mut *to, &entries, metadata).map_err(failed)?;
        // The numbers of one place at a time.
        let (mut loaded, mut buffer): (Option<Rc<str>>, _) = (None, Vec::new());
        for (_, tensor) in order {
            if !go_on() {
                return Err("Converting the model took too long".to_string());
            }
            let numbers = match &tensor.data {
                Data::Inline(data) => tensor.gather(data)?,
                Data::Stored(key) => {
                    if loaded.as_ref() != Some(key) {
                        buffer.clear();
                        storage.load(key, &mut buffer)?;
                        loaded = Some(Rc::clone(key));
                    }
                    tensor.gather(&buffer)?
                }
            };
            to.write_all(&numbers).map_err(failed)?;
        }
        Ok(())
    }
}
