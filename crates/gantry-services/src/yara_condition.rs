//! Conditions of YARA rules. They are parsed once, when the rules are compiled, and evaluated for
//! each file. What this does not know is refused when a rule is added.

use std::collections::HashSet;

const MAX_DEPTH: usize = 64;
const MAX_TOKENS: usize = 2048;
/// How much work one rule may take for one file.
const MAX_STEPS: usize = 5_000_000;

/// Matches of one string in a file, in the order of their offsets.
#[derive(Debug, Default, Clone)]
pub(crate) struct Matches {
    /// Offset and length.
    pub found: Vec<(usize, usize)>,
    /// If not every match was kept: the last offset up to which none is missing.
    pub complete_to: Option<usize>,
}

/// The file that a condition is about.
pub(crate) struct Subject<'a> {
    pub data: &'a [u8],
    /// The size of the whole file, of which `data` may only be the start.
    pub file_size: usize,
    /// One for each string of the rule.
    pub matches: &'a [Matches],
    /// Whether the earlier rules of the same source matched.
    pub earlier_rules: &'a [Answer],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    Yes,
    No,
    /// It depends on matches that were not kept, or on bytes that were not read.
    Unsure,
}

#[derive(Debug, Clone)]
pub(crate) struct Condition {
    root: Expr,
    /// How many matches of a string may have to be told apart.
    pub counts_to: usize,
}

/// Which string is meant. `$`, `#`, `@`, and `!` alone stand for the one that a `for` loop is at.
#[derive(Debug, Clone, Copy)]
enum StringRef {
    Index(usize),
    Current,
}

#[derive(Debug, Clone)]
enum Place {
    At(Box<Expr>),
    In(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
enum Quantifier {
    Any,
    All,
    None,
    AtLeast(Box<Expr>),
    Percent(Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    BitOr,
    BitXor,
    BitAnd,
    ShiftLeft,
    ShiftRight,
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
}

#[derive(Debug, Clone)]
enum Expr {
    Bool(bool),
    Int(i64),
    FileSize,
    Variable(usize),
    Rule(usize),
    Found(StringRef, Option<Place>),
    Count(StringRef, Option<(Box<Expr>, Box<Expr>)>),
    /// Offset of the match with this number, from 1.
    Offset(StringRef, Option<Box<Expr>>),
    Length(StringRef, Option<Box<Expr>>),
    Read {
        bytes: usize,
        signed: bool,
        big_endian: bool,
        at: Box<Expr>,
    },
    Negate(Box<Expr>),
    BitNot(Box<Expr>),
    Not(Box<Expr>),
    Defined(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Binary(Operator, Box<Expr>, Box<Expr>),
    Of(Quantifier, Vec<usize>, Option<Place>),
    ForStrings(Quantifier, Vec<usize>, Box<Expr>),
    ForRange(Quantifier, Box<Expr>, Box<Expr>, Box<Expr>),
    ForList(Quantifier, Vec<Expr>, Box<Expr>),
}

// ---------- Reading ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Int(i64),
    /// A name or a keyword.
    Word(String),
    /// `$name`, `#name`, `@name`, or `!name`, and whether `*` follows.
    Text(char, String, bool),
    Symbol(&'static str),
}

const SYMBOLS: &[&str] = &[
    "..", "==", "!=", "<=", ">=", "<<", ">>", "(", ")", "[", "]", ",", ":", "<", ">", "|", "^",
    "&", "~", "+", "-", "*", "\\", "%",
];

fn tokens(source: &str) -> Result<Vec<Token>, String> {
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let mut tokens = Vec::new();
    let mut rest = source.trim_start();
    while let Some(first) = rest.chars().next() {
        if tokens.len() >= MAX_TOKENS {
            return Err(format!(
                "condition exceeds maximum token limit ({MAX_TOKENS})"
            ));
        }
        let name_length = |from: usize| {
            rest.as_bytes()[from..]
                .iter()
                .take_while(|b| is_name(b))
                .count()
        };
        let length =
            if matches!(first, '$' | '#' | '@') || (first == '!' && !rest.starts_with("!=")) {
                let end = 1 + name_length(1);
                let is_prefix = first == '$' && rest[end..].starts_with('*');
                tokens.push(Token::Text(first, format!("${}", &rest[1..end]), is_prefix));
                end + usize::from(is_prefix)
            } else if first.is_ascii_digit() {
                let length = name_length(0);
                tokens.push(Token::Int(number(&rest[..length])?));
                length
            } else if is_name(&(first as u32).try_into().unwrap_or(0)) {
                let length = name_length(0);
                tokens.push(Token::Word(rest[..length].to_string()));
                length
            } else if let Some(symbol) = SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
                tokens.push(Token::Symbol(symbol));
                symbol.len()
            } else {
                return Err(match first {
                    '.' => "modules are not supported".to_string(),
                    '"' | '/' => "text comparisons are not supported".to_string(),
                    _ => format!("unexpected character '{first}' in condition"),
                });
            };
        rest = rest[length..].trim_start();
    }
    Ok(tokens)
}

fn number(text: &str) -> Result<i64, String> {
    let invalid = || format!("invalid number '{text}'");
    if let Some(digits) = text.strip_prefix("0x") {
        return i64::from_str_radix(digits, 16).map_err(|_| invalid());
    }
    if let Some(digits) = text.strip_prefix("0o") {
        return i64::from_str_radix(digits, 8).map_err(|_| invalid());
    }
    let (digits, unit) = match (text.strip_suffix("KB"), text.strip_suffix("MB")) {
        (Some(digits), _) => (digits, 1024),
        (_, Some(digits)) => (digits, 1024 * 1024),
        _ => (text, 1),
    };
    let value: i64 = digits.parse().map_err(|_| invalid())?;
    value.checked_mul(unit).ok_or_else(invalid)
}

struct Parser<'a> {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
    strings: &'a [String],
    rules: &'a [String],
    variables: Vec<String>,
    /// Inside a `for ... of` loop, where `$` alone has a meaning.
    in_string_loop: bool,
    largest_number: i64,
    counts: bool,
    /// Asks for the places of matches, of which any can matter.
    looks_at_places: bool,
}

impl Condition {
    /// `strings` are the identifiers of the rule's strings, with `$` for those without a name, and
    /// `rules` are the names of the rules before it in the same source.
    pub(crate) fn parse(
        source: &str,
        strings: &[String],
        rules: &[String],
    ) -> Result<Self, String> {
        let mut parser = Parser {
            tokens: tokens(source)?,
            at: 0,
            depth: 0,
            strings,
            rules,
            variables: Vec::new(),
            in_string_loop: false,
            largest_number: 0,
            counts: false,
            looks_at_places: false,
        };
        let root = parser.any_of_several()?;
        if let Some(token) = parser.peek() {
            return Err(format!("unsupported syntax at {token:?} in condition"));
        }
        let counts_to = match (parser.looks_at_places, parser.counts) {
            (true, _) => usize::MAX,
            (_, true) => usize::try_from(parser.largest_number).unwrap_or(0),
            _ => 0,
        };
        Ok(Self { root, counts_to })
    }

    pub(crate) fn evaluate(&self, subject: &Subject) -> Result<Answer, String> {
        let mut evaluation = Evaluation {
            subject,
            variables: Vec::new(),
            current: None,
            steps: 0,
        };
        let value = evaluation.value(&self.root)?;
        Ok(value.answer())
    }
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    fn take_symbol(&mut self, symbol: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Symbol(s)) if *s == symbol);
        self.at += usize::from(found);
        found
    }

    fn take_word(&mut self, word: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Word(w)) if w == word);
        self.at += usize::from(found);
        found
    }

    fn expect(&mut self, symbol: &str) -> Result<(), String> {
        if self.take_symbol(symbol) {
            return Ok(());
        }
        Err(match self.peek() {
            Some(token) => format!("expected '{symbol}' at {token:?} in condition"),
            None => format!("expected '{symbol}' at the end of the condition"),
        })
    }

    fn nested<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(format!(
                "condition recursion depth exceeds safety limit ({MAX_DEPTH})"
            ));
        }
        let result = read(self);
        self.depth -= 1;
        result
    }

    fn any_of_several(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.all_of_several()?];
        while self.take_word("or") {
            parts.push(self.all_of_several()?);
        }
        Ok(match parts.len() {
            1 => parts.remove(0),
            _ => Expr::Or(parts),
        })
    }

    fn all_of_several(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.negation()?];
        while self.take_word("and") {
            parts.push(self.negation()?);
        }
        Ok(match parts.len() {
            1 => parts.remove(0),
            _ => Expr::And(parts),
        })
    }

    fn negation(&mut self) -> Result<Expr, String> {
        if self.take_word("not") {
            return Ok(Expr::Not(Box::new(self.nested(Self::negation)?)));
        }
        if self.take_word("defined") {
            return Ok(Expr::Defined(Box::new(self.nested(Self::negation)?)));
        }
        self.binary(0)
    }

    /// Operators from the one that binds least.
    const LEVELS: &'static [&'static [(&'static str, Operator)]] = &[
        &[("==", Operator::Eq), ("!=", Operator::Ne)],
        &[
            ("<=", Operator::Le),
            (">=", Operator::Ge),
            ("<", Operator::Lt),
            (">", Operator::Gt),
        ],
        &[("|", Operator::BitOr)],
        &[("^", Operator::BitXor)],
        &[("&", Operator::BitAnd)],
        &[("<<", Operator::ShiftLeft), (">>", Operator::ShiftRight)],
        &[("+", Operator::Add), ("-", Operator::Subtract)],
        &[
            ("*", Operator::Multiply),
            ("\\", Operator::Divide),
            ("%", Operator::Remainder),
        ],
    ];

    fn binary(&mut self, level: usize) -> Result<Expr, String> {
        let Some(operators) = Self::LEVELS.get(level) else {
            return self.sign();
        };
        let mut left = self.binary(level + 1)?;
        let mut length = 0;
        loop {
            // `50% of them` is not a remainder.
            let is_percentage = level == Self::LEVELS.len() - 1
                && matches!(self.tokens.get(self.at + 1), Some(Token::Word(w)) if w == "of");
            let operator = operators.iter().find(|(symbol, _)| {
                matches!(self.tokens.get(self.at), Some(Token::Symbol(s)) if s == symbol)
            });
            let Some((_, operator)) = operator.filter(|_| !is_percentage) else {
                return Ok(left);
            };
            length += 1;
            if length > MAX_DEPTH * 4 {
                return Err("condition has too many operators in a row".to_string());
            }
            self.at += 1;
            let right = self.binary(level + 1)?;
            left = Expr::Binary(*operator, Box::new(left), Box::new(right));
        }
    }

    fn sign(&mut self) -> Result<Expr, String> {
        if self.take_symbol("-") {
            return Ok(Expr::Negate(Box::new(self.nested(Self::sign)?)));
        }
        if self.take_symbol("~") {
            return Ok(Expr::BitNot(Box::new(self.nested(Self::sign)?)));
        }
        let value = self.primary()?;
        // `2 of them` and `50% of them`
        let is_of = |token: Option<&Token>| matches!(token, Some(Token::Word(w)) if w == "of");
        if is_of(self.peek()) {
            return self.set_of_strings(Quantifier::AtLeast(Box::new(value)));
        }
        if is_of(self.tokens.get(self.at + 1)) && self.take_symbol("%") {
            return self.set_of_strings(Quantifier::Percent(Box::new(value)));
        }
        Ok(value)
    }

    fn boxed(&mut self) -> Result<Box<Expr>, String> {
        Ok(Box::new(self.nested(Self::any_of_several)?))
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let token = self
            .next()
            .ok_or_else(|| "unexpected end of condition".to_string())?;
        match token {
            Token::Symbol("(") => {
                let inner = self.nested(Self::any_of_several)?;
                self.expect(")")?;
                Ok(inner)
            }
            Token::Int(n) => {
                self.largest_number = self.largest_number.max(n);
                Ok(Expr::Int(n))
            }
            Token::Text(kind, name, is_prefix) => self.string(kind, &name, is_prefix),
            Token::Word(word) => self.word(&word),
            other => Err(format!("unexpected {other:?} in condition")),
        }
    }

    fn string_ref(&self, name: &str) -> Result<StringRef, String> {
        if name == "$" {
            return if self.in_string_loop {
                Ok(StringRef::Current)
            } else {
                Err("'$' without a name only has a meaning in a 'for ... of' loop".to_string())
            };
        }
        self.strings
            .iter()
            .position(|s| s == name)
            .map(StringRef::Index)
            .ok_or_else(|| format!("string {name} is not defined"))
    }

    fn string(&mut self, kind: char, name: &str, is_prefix: bool) -> Result<Expr, String> {
        if is_prefix {
            return Err(format!("{name}* can only be used in a set of strings"));
        }
        let string = self.string_ref(name)?;
        if kind == '$' {
            return Ok(Expr::Found(string, self.place()?));
        }
        self.counts = true;
        if kind == '#' {
            let range = if self.take_word("in") {
                Some(self.range()?)
            } else {
                None
            };
            return Ok(Expr::Count(string, range));
        }
        self.looks_at_places |= matches!(self.peek(), Some(Token::Symbol("[")));
        let index = if self.take_symbol("[") {
            let index = self.boxed()?;
            self.expect("]")?;
            Some(index)
        } else {
            None
        };
        Ok(match kind {
            '@' => Expr::Offset(string, index),
            _ => Expr::Length(string, index),
        })
    }

    /// `at 0` or `in (0..100)`, if it follows.
    fn place(&mut self) -> Result<Option<Place>, String> {
        if self.take_word("at") {
            self.looks_at_places = true;
            // Not a comparison: `$a at 0 == true` is not a thing, and `and` ends it.
            let at = self.nested(|p| p.binary(2))?;
            return Ok(Some(Place::At(Box::new(at))));
        }
        if self.take_word("in") {
            let (from, to) = self.range()?;
            return Ok(Some(Place::In(from, to)));
        }
        Ok(None)
    }

    fn range(&mut self) -> Result<(Box<Expr>, Box<Expr>), String> {
        self.looks_at_places = true;
        self.expect("(")?;
        let from = self.boxed()?;
        self.expect("..")?;
        let to = self.boxed()?;
        self.expect(")")?;
        Ok((from, to))
    }

    fn word(&mut self, word: &str) -> Result<Expr, String> {
        if let Some(index) = self.variables.iter().rposition(|v| v == word) {
            return Ok(Expr::Variable(index));
        }
        match word {
            "true" => return Ok(Expr::Bool(true)),
            "false" => return Ok(Expr::Bool(false)),
            "filesize" => return Ok(Expr::FileSize),
            "any" => return self.set_of_strings(Quantifier::Any),
            "all" => return self.set_of_strings(Quantifier::All),
            "none" => return self.set_of_strings(Quantifier::None),
            "for" => return self.for_loop(),
            _ => {}
        }
        if let Some((bytes, signed, big_endian)) = read_function(word) {
            self.expect("(")?;
            let at = self.boxed()?;
            self.expect(")")?;
            return Ok(Expr::Read {
                bytes,
                signed,
                big_endian,
                at,
            });
        }
        if let Some(index) = self.rules.iter().position(|r| r == word) {
            return Ok(Expr::Rule(index));
        }
        Err(if matches!(self.peek(), Some(Token::Symbol("("))) {
            format!("unsupported condition function '{word}'")
        } else {
            format!(
                "'{word}' is not known here; if it is another rule, it has to be before this one in the same signature"
            )
        })
    }

    fn string_set(&mut self) -> Result<Vec<usize>, String> {
        if self.take_word("them") {
            return match self.strings.len() {
                0 => Err("the rule has no strings".to_string()),
                count => Ok((0..count).collect()),
            };
        }
        self.expect("(")?;
        let mut set = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let Some(Token::Text('$', name, is_prefix)) = self.next() else {
                return Err("expected strings after 'of'".to_string());
            };
            let mut found = false;
            for (index, candidate) in self.strings.iter().enumerate() {
                let is_meant = if is_prefix {
                    candidate.starts_with(&name)
                } else {
                    *candidate == name && name != "$"
                };
                if is_meant {
                    found = true;
                    if seen.insert(index) {
                        set.push(index);
                    }
                }
            }
            if !found {
                let star = if is_prefix { "*" } else { "" };
                return Err(format!("string {name}{star} is not defined"));
            }
            if !self.take_symbol(",") {
                self.expect(")")?;
                return Ok(set);
            }
        }
    }

    fn set_of_strings(&mut self, quantifier: Quantifier) -> Result<Expr, String> {
        if !self.take_word("of") {
            return Err("expected 'of' after quantifier".to_string());
        }
        let set = self.string_set()?;
        Ok(Expr::Of(quantifier, set, self.place()?))
    }

    fn quantifier(&mut self) -> Result<Quantifier, String> {
        for (word, quantifier) in [
            ("any", Quantifier::Any),
            ("all", Quantifier::All),
            ("none", Quantifier::None),
        ] {
            if self.take_word(word) {
                return Ok(quantifier);
            }
        }
        let count = Box::new(self.nested(Self::primary)?);
        Ok(if self.take_symbol("%") {
            Quantifier::Percent(count)
        } else {
            Quantifier::AtLeast(count)
        })
    }

    fn body(&mut self) -> Result<Box<Expr>, String> {
        self.expect(":")?;
        self.expect("(")?;
        let body = self.boxed()?;
        self.expect(")")?;
        Ok(body)
    }

    fn for_loop(&mut self) -> Result<Expr, String> {
        let quantifier = self.quantifier()?;
        if self.take_word("of") {
            let set = self.string_set()?;
            let outer = std::mem::replace(&mut self.in_string_loop, true);
            let body = self.body();
            self.in_string_loop = outer;
            return Ok(Expr::ForStrings(quantifier, set, body?));
        }
        let Some(Token::Word(variable)) = self.next() else {
            return Err("expected a variable after 'for'".to_string());
        };
        if !self.take_word("in") {
            return Err(format!("unsupported loop over '{variable}'"));
        }
        self.expect("(")?;
        let first = self.boxed()?;
        let to = if self.take_symbol("..") {
            Some(self.boxed()?)
        } else {
            None
        };
        let mut list = Vec::new();
        while to.is_none() && self.take_symbol(",") {
            list.push(*self.boxed()?);
        }
        self.expect(")")?;
        self.looks_at_places = true;
        self.variables.push(variable);
        let body = self.body();
        self.variables.pop();
        let body = body?;
        Ok(match to {
            Some(to) => Expr::ForRange(quantifier, first, to, body),
            None => {
                list.insert(0, *first);
                Expr::ForList(quantifier, list, body)
            }
        })
    }
}

/// `uint16be` and so on: how many bytes, signed, and big-endian.
fn read_function(name: &str) -> Option<(usize, bool, bool)> {
    let (name, big_endian) = match name.strip_suffix("be") {
        Some(name) => (name, true),
        None => (name, false),
    };
    let (bits, signed) = match name.strip_prefix("uint") {
        Some(bits) => (bits, false),
        None => (name.strip_prefix("int")?, true),
    };
    let bytes = match bits {
        "8" => 1,
        "16" => 2,
        "32" => 4,
        _ => return None,
    };
    Some((bytes, signed, big_endian))
}

// ---------- Evaluating ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// Such as a byte after the end of the file. Nothing that is worked out from it is true.
    Undefined,
    Bool(bool),
    Int(i64),
    /// This number or a larger one, because not every match was kept.
    AtLeast(i64),
    Unsure,
}

impl Value {
    fn answer(self) -> Answer {
        match self {
            Self::Undefined | Self::Bool(false) | Self::Int(0) => Answer::No,
            Self::Bool(true) | Self::Int(_) => Answer::Yes,
            Self::AtLeast(n) if n > 0 => Answer::Yes,
            Self::AtLeast(_) | Self::Unsure => Answer::Unsure,
        }
    }

    fn from_answer(answer: Answer) -> Self {
        match answer {
            Answer::Yes => Self::Bool(true),
            Answer::No => Self::Bool(false),
            Answer::Unsure => Self::Unsure,
        }
    }
}

struct Evaluation<'a> {
    subject: &'a Subject<'a>,
    variables: Vec<Value>,
    /// The string that the innermost `for ... of` loop is at.
    current: Option<usize>,
    steps: usize,
}

/// Counts how many of a number of things are so, as far as that is known.
#[derive(Default)]
struct Tally {
    total: usize,
    yes: usize,
    unsure: usize,
}

impl Tally {
    fn add(&mut self, answer: Answer) {
        self.total += 1;
        match answer {
            Answer::Yes => self.yes += 1,
            Answer::Unsure => self.unsure += 1,
            Answer::No => {}
        }
    }
}

impl Evaluation<'_> {
    fn step(&mut self, count: usize) -> Result<(), String> {
        self.steps = self.steps.saturating_add(count);
        if self.steps > MAX_STEPS {
            return Err("the condition takes too long for this file".to_string());
        }
        Ok(())
    }

    fn matches(&self, string: StringRef) -> &Matches {
        static NONE: Matches = Matches {
            found: Vec::new(),
            complete_to: None,
        };
        let index = match string {
            StringRef::Index(index) => Some(index),
            StringRef::Current => self.current,
        };
        index
            .and_then(|i| self.subject.matches.get(i))
            .unwrap_or(&NONE)
    }

    /// How many matches start from one offset to another, both included.
    fn count_between(&self, string: StringRef, from: i64, to: i64) -> Value {
        let matches = self.matches(string);
        let before = |offset: i64| matches.found.partition_point(|m| (m.0 as i64) < offset);
        let end = to.checked_add(1).map_or(matches.found.len(), before);
        let count = end.saturating_sub(before(from)) as i64;
        match matches.complete_to {
            Some(known) if from <= to && to > known as i64 => Value::AtLeast(count),
            _ => Value::Int(count),
        }
    }

    fn found(&mut self, string: StringRef, place: Option<&Place>) -> Result<Value, String> {
        let (from, to) = match place {
            None => return Ok(Value::Bool(!self.matches(string).found.is_empty())),
            Some(Place::At(at)) => {
                let at = self.value(at)?;
                (at, at)
            }
            Some(Place::In(from, to)) => (self.value(from)?, self.value(to)?),
        };
        let (Value::Int(from), Value::Int(to)) = (from, to) else {
            return Ok(match (from, to) {
                (Value::Undefined, _) | (_, Value::Undefined) => Value::Undefined,
                _ => Value::Unsure,
            });
        };
        Ok(match self.count_between(string, from, to) {
            Value::Int(0) => Value::Bool(false),
            Value::AtLeast(0) => Value::Unsure,
            _ => Value::Bool(true),
        })
    }

    /// The match with this number.
    fn nth(
        &mut self,
        string: StringRef,
        index: Option<&Expr>,
    ) -> Result<Result<(usize, usize), Value>, String> {
        let index = match index {
            Some(index) => self.value(index)?,
            None => Value::Int(1),
        };
        let Value::Int(index) = index else {
            return Ok(Err(match index {
                Value::Undefined | Value::Bool(_) => Value::Undefined,
                _ => Value::Unsure,
            }));
        };
        let matches = self.matches(string);
        let found = usize::try_from(index)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| matches.found.get(i));
        let past_what_is_known = index > 0
            && matches
                .complete_to
                .is_some_and(|known| found.is_none_or(|m| m.0 > known));
        Ok(match found {
            _ if past_what_is_known => Err(Value::Unsure),
            Some(m) => Ok(*m),
            None => Err(Value::Undefined),
        })
    }

    fn read(&self, bytes: usize, signed: bool, big_endian: bool, at: Value) -> Value {
        let at = match at {
            Value::Int(at) => at,
            Value::AtLeast(_) | Value::Unsure => return Value::Unsure,
            Value::Undefined | Value::Bool(_) => return Value::Undefined,
        };
        let Ok(at) = usize::try_from(at) else {
            return Value::Undefined;
        };
        let Some(end) = at.checked_add(bytes) else {
            return Value::Undefined;
        };
        let Some(slice) = self.subject.data.get(at..end) else {
            // Only the start of a very large file is looked at.
            return if end <= self.subject.file_size {
                Value::Unsure
            } else {
                Value::Undefined
            };
        };
        let join = |n: u64, b: &u8| (n << 8) | u64::from(*b);
        let value = if big_endian {
            slice.iter().fold(0, join)
        } else {
            slice.iter().rev().fold(0, join)
        };
        Value::Int(match (bytes, signed) {
            (1, true) => i64::from(value as u8 as i8),
            (2, true) => i64::from(value as u16 as i16),
            (4, true) => i64::from(value as u32 as i32),
            _ => value as i64,
        })
    }

    fn value(&mut self, expr: &Expr) -> Result<Value, String> {
        self.step(1)?;
        Ok(match expr {
            Expr::Bool(b) => Value::Bool(*b),
            Expr::Int(n) => Value::Int(*n),
            Expr::FileSize => Value::Int(self.subject.file_size as i64),
            Expr::Variable(index) => self
                .variables
                .get(*index)
                .copied()
                .unwrap_or(Value::Undefined),
            Expr::Rule(index) => {
                let answer = self.subject.earlier_rules.get(*index);
                Value::from_answer(answer.copied().unwrap_or(Answer::No))
            }
            Expr::Found(string, place) => self.found(*string, place.as_ref())?,
            Expr::Count(string, None) => {
                let matches = self.matches(*string);
                let count = matches.found.len() as i64;
                match matches.complete_to {
                    Some(_) => Value::AtLeast(count),
                    None => Value::Int(count),
                }
            }
            Expr::Count(string, Some((from, to))) => match (self.value(from)?, self.value(to)?) {
                (Value::Int(from), Value::Int(to)) => self.count_between(*string, from, to),
                (Value::Undefined, _) | (_, Value::Undefined) => Value::Undefined,
                _ => Value::Unsure,
            },
            Expr::Offset(string, index) => match self.nth(*string, index.as_deref())? {
                Ok((offset, _)) => Value::Int(offset as i64),
                Err(value) => value,
            },
            Expr::Length(string, index) => match self.nth(*string, index.as_deref())? {
                Ok((_, length)) => Value::Int(length as i64),
                Err(value) => value,
            },
            Expr::Read {
                bytes,
                signed,
                big_endian,
                at,
            } => {
                let at = self.value(at)?;
                self.read(*bytes, *signed, *big_endian, at)
            }
            Expr::Negate(inner) => match self.value(inner)? {
                Value::Int(n) => Value::Int(n.wrapping_neg()),
                Value::AtLeast(_) | Value::Unsure => Value::Unsure,
                Value::Undefined | Value::Bool(_) => Value::Undefined,
            },
            Expr::BitNot(inner) => match self.value(inner)? {
                Value::Int(n) => Value::Int(!n),
                Value::AtLeast(_) | Value::Unsure => Value::Unsure,
                Value::Undefined | Value::Bool(_) => Value::Undefined,
            },
            Expr::Not(inner) => match self.value(inner)? {
                Value::Undefined => Value::Undefined,
                value => match value.answer() {
                    Answer::Yes => Value::Bool(false),
                    Answer::No => Value::Bool(true),
                    Answer::Unsure => Value::Unsure,
                },
            },
            Expr::Defined(inner) => match self.value(inner)? {
                Value::Undefined => Value::Bool(false),
                Value::Unsure => Value::Unsure,
                _ => Value::Bool(true),
            },
            Expr::And(parts) => {
                let mut result = Value::Bool(true);
                for part in parts {
                    match self.value(part)?.answer() {
                        Answer::Yes => {}
                        Answer::No => return Ok(Value::Bool(false)),
                        Answer::Unsure => result = Value::Unsure,
                    }
                }
                result
            }
            Expr::Or(parts) => {
                let mut result = Value::Bool(false);
                for part in parts {
                    match self.value(part)?.answer() {
                        Answer::Yes => return Ok(Value::Bool(true)),
                        Answer::No => {}
                        Answer::Unsure => result = Value::Unsure,
                    }
                }
                result
            }
            Expr::Binary(operator, left, right) => {
                let (left, right) = (self.value(left)?, self.value(right)?);
                binary(*operator, left, right)
            }
            Expr::Of(quantifier, set, place) => {
                self.step(set.len())?;
                let mut tally = Tally::default();
                for index in set {
                    let found = self.found(StringRef::Index(*index), place.as_ref())?;
                    tally.add(found.answer());
                }
                self.enough(quantifier, &tally, set.len())?
            }
            Expr::ForStrings(quantifier, set, body) => {
                let outer = self.current;
                let mut tally = Tally::default();
                for index in set {
                    self.current = Some(*index);
                    tally.add(self.value(body)?.answer());
                }
                self.current = outer;
                self.enough(quantifier, &tally, set.len())?
            }
            Expr::ForRange(quantifier, from, to, body) => {
                let (from, to) = (self.value(from)?, self.value(to)?);
                let (from, to, is_open) = match (from, to) {
                    (Value::Int(from), Value::Int(to)) => (from, to, false),
                    (Value::Int(from), Value::AtLeast(to)) => (from, to, true),
                    (Value::Undefined, _) | (_, Value::Undefined) => return Ok(Value::Undefined),
                    _ => return Ok(Value::Unsure),
                };
                if from > to {
                    return Ok(if is_open {
                        Value::Unsure
                    } else {
                        // Nothing to loop over.
                        Value::Undefined
                    });
                }
                let mut tally = Tally::default();
                for n in from..=to {
                    self.variables.push(Value::Int(n));
                    let answer = self.value(body)?.answer();
                    self.variables.pop();
                    tally.add(answer);
                    // The rest cannot change the answer.
                    let is_settled = match quantifier {
                        Quantifier::Any => answer == Answer::Yes,
                        Quantifier::All => answer == Answer::No,
                        Quantifier::None => answer == Answer::Yes,
                        _ => false,
                    };
                    if is_settled {
                        return Ok(Value::Bool(matches!(quantifier, Quantifier::Any)));
                    }
                }
                if is_open {
                    // There are more values, and nothing is known about them.
                    tally.unsure += 1;
                }
                let total = tally.total + usize::from(is_open);
                self.enough(quantifier, &tally, total)?
            }
            Expr::ForList(quantifier, list, body) => {
                let mut tally = Tally::default();
                for item in list {
                    let item = self.value(item)?;
                    self.variables.push(item);
                    let answer = self.value(body)?.answer();
                    self.variables.pop();
                    tally.add(answer);
                }
                self.enough(quantifier, &tally, list.len())?
            }
        })
    }

    /// Whether so many of `total` things are enough for the quantifier.
    fn enough(
        &mut self,
        quantifier: &Quantifier,
        tally: &Tally,
        total: usize,
    ) -> Result<Value, String> {
        let needed = match quantifier {
            Quantifier::Any => 1,
            Quantifier::All => total,
            Quantifier::None => {
                return Ok(match (tally.yes, tally.unsure) {
                    (0, 0) => Value::Bool(true),
                    (0, _) => Value::Unsure,
                    _ => Value::Bool(false),
                })
            }
            Quantifier::AtLeast(count) => match self.value(count)? {
                Value::Int(0) => return self.enough(&Quantifier::None, tally, total),
                Value::Int(count) => usize::try_from(count).unwrap_or(0),
                Value::AtLeast(_) | Value::Unsure => return Ok(Value::Unsure),
                Value::Undefined | Value::Bool(_) => return Ok(Value::Undefined),
            },
            Quantifier::Percent(percent) => match self.value(percent)? {
                Value::Int(percent) => {
                    let percent = usize::try_from(percent).unwrap_or(0);
                    percent.saturating_mul(total).div_ceil(100)
                }
                Value::AtLeast(_) | Value::Unsure => return Ok(Value::Unsure),
                Value::Undefined | Value::Bool(_) => return Ok(Value::Undefined),
            },
        };
        Ok(if tally.yes >= needed {
            Value::Bool(true)
        } else if tally.yes + tally.unsure >= needed {
            Value::Unsure
        } else {
            Value::Bool(false)
        })
    }
}

fn binary(operator: Operator, left: Value, right: Value) -> Value {
    use Operator::*;
    let number = |value: Value| match value {
        Value::Bool(b) => Value::Int(i64::from(b)),
        other => other,
    };
    let (left, right) = (number(left), number(right));
    let (a, b) = match (left, right) {
        (Value::Undefined, _) | (_, Value::Undefined) => return Value::Undefined,
        (Value::Int(a), Value::Int(b)) => (a, b),
        // A count that is at least 50 is more than 3, and is not 3.
        (Value::AtLeast(a), Value::Int(b)) => {
            return match operator {
                Gt if a > b => Value::Bool(true),
                Ge if a >= b => Value::Bool(true),
                Lt if a >= b => Value::Bool(false),
                Le if a > b => Value::Bool(false),
                Eq if a > b => Value::Bool(false),
                Ne if a > b => Value::Bool(true),
                Add => Value::AtLeast(a.saturating_add(b)),
                Subtract => Value::AtLeast(a.saturating_sub(b)),
                _ => Value::Unsure,
            }
        }
        (Value::Int(_), Value::AtLeast(_)) => {
            let mirrored = match operator {
                Lt => Gt,
                Le => Ge,
                Gt => Lt,
                Ge => Le,
                Eq | Ne | Add => operator,
                _ => return Value::Unsure,
            };
            return binary(mirrored, right, left);
        }
        (Value::AtLeast(a), Value::AtLeast(b)) if operator == Add => {
            return Value::AtLeast(a.saturating_add(b))
        }
        _ => return Value::Unsure,
    };
    Value::Int(match operator {
        Eq => return Value::Bool(a == b),
        Ne => return Value::Bool(a != b),
        Lt => return Value::Bool(a < b),
        Le => return Value::Bool(a <= b),
        Gt => return Value::Bool(a > b),
        Ge => return Value::Bool(a >= b),
        BitOr => a | b,
        BitXor => a ^ b,
        BitAnd => a & b,
        ShiftLeft | ShiftRight if b < 0 => return Value::Undefined,
        ShiftLeft | ShiftRight if b >= 64 => 0,
        ShiftLeft => a.wrapping_shl(b as u32),
        ShiftRight => a.wrapping_shr(b as u32),
        Add => a.wrapping_add(b),
        Subtract => a.wrapping_sub(b),
        Multiply => a.wrapping_mul(b),
        Divide => match a.checked_div(b) {
            Some(n) => n,
            None => return Value::Undefined,
        },
        Remainder => match a.checked_rem(b) {
            Some(n) => n,
            None => return Value::Undefined,
        },
    })
}
