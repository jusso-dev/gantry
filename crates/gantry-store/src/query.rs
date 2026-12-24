use rusqlite::types::{ToSqlOutput, Value as RusqliteValue};
use rusqlite::ToSql;

use crate::datastore::fmt_dt;
use crate::error::{StoreError, StoreResult};
use crate::query_dates::date_span;

/// Typed bind parameter produced by `compile_query`.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Text(String),
    Integer(i64),
    Float(f64),
}

impl ToSql for SqlValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        match self {
            SqlValue::Text(s) => Ok(ToSqlOutput::Owned(RusqliteValue::Text(s.clone()))),
            SqlValue::Integer(i) => Ok(ToSqlOutput::Owned(RusqliteValue::Integer(*i))),
            SqlValue::Float(f) => Ok(ToSqlOutput::Owned(RusqliteValue::Real(*f))),
        }
    }
}

/// Column semantic type controlling how Lucene operators compile to SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// Exact case-insensitive match unless wildcards (`*` / `?`) are supplied.
    Keyword,
    /// Substring match (or wildcard match) against a text column.
    Substring,
    /// Space-delimited token list stored as `" tok1 tok2 "` (e.g. `labels_text`).
    TokenList,
    /// 64-bit signed integer column.
    Integer,
    /// 64-bit floating point column.
    Float,
    /// Boolean stored as SQLite integer `0` or `1`.
    Boolean,
    /// ISO-8601 / RFC3339 timestamp stored as text (lexicographically sortable).
    Date,
}

/// Whitelisted indexed column metadata for safe query & sort compilation.
#[derive(Debug, Clone, Copy)]
pub struct FieldDef {
    pub aliases: &'static [&'static str],
    pub column: &'static str,
    pub field_type: FieldType,
    pub sortable: bool,
}

/// Schema descriptor for a searchable SQLite table.
#[derive(Debug, Clone, Copy)]
pub struct TableSchema {
    pub index_name: &'static str,
    pub table: &'static str,
    pub default_sort: &'static str,
    pub fulltext_column: &'static str,
    pub fields: &'static [FieldDef],
}

impl TableSchema {
    /// Look up a field definition by any of its aliases (case-insensitive).
    pub fn lookup_field(&self, name: &str) -> Option<&FieldDef> {
        let lower = name.to_ascii_lowercase();
        self.fields.iter().find(|f| {
            f.column.eq_ignore_ascii_case(&lower)
                || f.aliases.iter().any(|a| a.eq_ignore_ascii_case(&lower))
        })
    }

    /// Resolve a user-supplied sort field to a static whitelisted SQL column name.
    pub fn lookup_sort_column(&self, name: &str) -> Option<&'static str> {
        self.lookup_field(name)
            .filter(|f| f.sortable)
            .map(|f| f.column)
    }
}

/// Parameterized SQL `WHERE` clause + ordered bind parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledQuery {
    pub where_sql: String,
    pub params: Vec<SqlValue>,
}

/// Comparison operators for scalar/range queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

/// Abstract syntax tree for parsed Lucene-style search queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryAst {
    MatchAll,
    And(Vec<QueryAst>),
    Or(Vec<QueryAst>),
    Not(Box<QueryAst>),
    BareTerm {
        value: String,
        quoted: bool,
    },
    FieldMatch {
        field: String,
        op: CompareOp,
        value: String,
        quoted: bool,
    },
    FieldRange {
        field: String,
        lower: Option<String>,
        lower_inclusive: bool,
        upper: Option<String>,
        upper_inclusive: bool,
    },
    Exists {
        field: String,
    },
}

/// Compile a Lucene-style query string into a 100% parameterized SQLite `WHERE` clause.
pub fn compile_query(input: &str, schema: &TableSchema) -> StoreResult<CompiledQuery> {
    let ast = parse_query(input)?;
    compile_ast(&ast, schema)
}

/// Compile a previously parsed `QueryAst` against `schema`.
pub fn compile_ast(ast: &QueryAst, schema: &TableSchema) -> StoreResult<CompiledQuery> {
    let mut params = Vec::new();
    let where_sql = emit_sql(ast, schema, &mut params)?;
    Ok(CompiledQuery { where_sql, params })
}

const MAX_SORT_LEN: usize = 256;
const MAX_SORT_CLAUSES: usize = 8;

/// Compile an optional sort expression (e.g. `"created desc"`, `"score:asc"`, `"-max_score"`)
/// into a safe SQL `ORDER BY` expression (without the leading `ORDER BY` keyword).
pub fn compile_sort(sort: Option<&str>, schema: &TableSchema) -> String {
    let Some(raw) = sort.map(str::trim).filter(|s| !s.is_empty()) else {
        return schema.default_sort.to_string();
    };
    if raw.len() > MAX_SORT_LEN {
        return schema.default_sort.to_string();
    }

    let mut clauses = Vec::new();
    let mut seen_cols: Vec<&'static str> = Vec::new();
    for part in raw.split(',') {
        if clauses.len() >= MAX_SORT_CLAUSES {
            break;
        }
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (field_raw, dir) = if let Some(stripped) = part.strip_prefix('-') {
            (stripped.trim(), "DESC")
        } else if let Some(stripped) = part.strip_prefix('+') {
            (stripped.trim(), "ASC")
        } else if let Some((f, d)) = part.split_once(':') {
            (
                f.trim(),
                if d.trim().eq_ignore_ascii_case("asc") {
                    "ASC"
                } else {
                    "DESC"
                },
            )
        } else {
            let mut pieces = part.split_whitespace();
            let f = pieces.next().unwrap_or("");
            let d = pieces.next().unwrap_or("desc");
            (
                f,
                if d.eq_ignore_ascii_case("asc") {
                    "ASC"
                } else {
                    "DESC"
                },
            )
        };

        if let Some(col) = schema.lookup_sort_column(field_raw) {
            if !seen_cols.contains(&col) {
                seen_cols.push(col);
                clauses.push(format!("{col} {dir}"));
            }
        }
    }

    if clauses.is_empty() {
        schema.default_sort.to_string()
    } else {
        clauses.join(", ")
    }
}

const MAX_QUERY_LEN: usize = 4096;
const MAX_QUERY_TOKENS: usize = 256;
const MAX_QUERY_DEPTH: usize = 32;

/// Parse a Lucene-style search query string into a `QueryAst`.
pub fn parse_query(input: &str) -> StoreResult<QueryAst> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "*:*" {
        return Ok(QueryAst::MatchAll);
    }
    if trimmed.len() > MAX_QUERY_LEN {
        return Err(StoreError::InvalidQuery(format!(
            "query exceeds maximum length of {MAX_QUERY_LEN} bytes"
        )));
    }

    let tokens = tokenize(trimmed)?;
    if tokens.is_empty() {
        return Ok(QueryAst::MatchAll);
    }
    if tokens.len() > MAX_QUERY_TOKENS {
        return Err(StoreError::InvalidQuery(format!(
            "query exceeds maximum token count of {MAX_QUERY_TOKENS}"
        )));
    }

    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let ast = parser.parse_or(None)?;
    if parser.pos < parser.tokens.len() {
        return Err(StoreError::InvalidQuery(format!(
            "unexpected token at position {}: {:?}",
            parser.pos, parser.tokens[parser.pos]
        )));
    }
    Ok(ast)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    And,
    Or,
    Not,
    To,
    Plus,
    Minus,
    Bang,
    FieldPrefix(String),
    Quoted(String),
    Word(String),
}

fn tokenize(input: &str) -> StoreResult<Vec<Token>> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut expect_field_value = false;

    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }

        match c {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
                expect_field_value = false;
                continue;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
                expect_field_value = false;
                continue;
            }
            '[' => {
                tokens.push(Token::LBracket);
                i += 1;
                expect_field_value = false;
                continue;
            }
            ']' => {
                tokens.push(Token::RBracket);
                i += 1;
                expect_field_value = false;
                continue;
            }
            '{' => {
                tokens.push(Token::LBrace);
                i += 1;
                expect_field_value = false;
                continue;
            }
            '}' => {
                tokens.push(Token::RBrace);
                i += 1;
                expect_field_value = false;
                continue;
            }
            '"' => {
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        buf.push(chars[i + 1]);
                        i += 2;
                    } else if chars[i] == '"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        buf.push(chars[i]);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(StoreError::InvalidQuery(
                        "unterminated quoted string".to_string(),
                    ));
                }
                tokens.push(Token::Quoted(buf));
                expect_field_value = false;
                continue;
            }
            '+' if !expect_field_value && i + 1 < chars.len() && !chars[i + 1].is_whitespace() => {
                tokens.push(Token::Plus);
                i += 1;
                continue;
            }
            '-' if !expect_field_value && i + 1 < chars.len() && !chars[i + 1].is_whitespace() => {
                // Only treat leading '-' as unary NOT when not immediately followed by a digit
                // inside a range (negative numbers like `-100` in `score:[-100 TO 0]`).
                let next_is_digit = chars[i + 1].is_ascii_digit();
                let after_range_open = matches!(
                    tokens.last(),
                    Some(Token::LBracket | Token::LBrace | Token::To)
                );
                if !(next_is_digit && after_range_open) {
                    tokens.push(Token::Minus);
                    i += 1;
                    continue;
                }
            }
            '!' if !expect_field_value => {
                tokens.push(Token::Bang);
                i += 1;
                continue;
            }
            _ => {}
        }

        if let Some((literal, length)) = literal_with_colon(&chars[i..], expect_field_value) {
            tokens.push(Token::Word(literal));
            i += length;
            expect_field_value = false;
            continue;
        }

        // Read a word/field token up to whitespace or structural delimiters.
        let start = i;
        let mut pushed_field_prefix = false;
        while i < chars.len() {
            let ch = chars[i];
            if ch.is_whitespace() || matches!(ch, '(' | ')' | '[' | ']' | '{' | '}' | '"') {
                break;
            }
            if !expect_field_value && ch == ':' {
                let candidate: String = chars[start..i].iter().collect();
                // Check for URLs or bare TLP markings (TLP:CLEAR, etc.)
                let rest: String = chars[i + 1..].iter().take(16).collect();
                let is_url_scheme = rest.starts_with("//");
                let is_tlp_literal = candidate.eq_ignore_ascii_case("tlp")
                    && !rest.is_empty()
                    && matches!(
                        rest.split(|x: char| x.is_whitespace() || matches!(x, ')' | ']' | '}'))
                            .next()
                            .unwrap_or("")
                            .to_ascii_uppercase()
                            .as_str(),
                        "CLEAR"
                            | "WHITE"
                            | "GREEN"
                            | "AMBER"
                            | "AMBER+STRICT"
                            | "RED"
                            | "C"
                            | "W"
                            | "G"
                            | "A"
                            | "A+S"
                            | "R"
                    );
                if !candidate.is_empty()
                    && !is_url_scheme
                    && !is_tlp_literal
                    && is_valid_field_token(&candidate)
                {
                    tokens.push(Token::FieldPrefix(candidate));
                    i += 1; // consume ':'
                    expect_field_value = true;
                    pushed_field_prefix = true;
                    break;
                }
            }
            i += 1;
        }

        if pushed_field_prefix {
            continue;
        }

        let word: String = chars[start..i].iter().collect();
        if !word.is_empty() {
            if !expect_field_value {
                if word.eq_ignore_ascii_case("AND") {
                    tokens.push(Token::And);
                } else if word.eq_ignore_ascii_case("OR") {
                    tokens.push(Token::Or);
                } else if word.eq_ignore_ascii_case("NOT") {
                    tokens.push(Token::Not);
                } else if word.eq_ignore_ascii_case("TO") {
                    tokens.push(Token::To);
                } else {
                    tokens.push(Token::Word(word));
                }
            } else {
                tokens.push(Token::Word(word));
                expect_field_value = false;
            }
        }
    }

    Ok(tokens)
}

/// Text at the start of `rest` that has a colon but is not `field:value`, and its length: an IPv6 or
/// MAC address, a Windows path, a time, or the marking `OFFICIAL: Sensitive`.
fn literal_with_colon(rest: &[char], is_field_value: bool) -> Option<(String, usize)> {
    let is_end =
        |c: &char| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '"');
    let word_len = |from: usize| {
        rest[from..]
            .iter()
            .position(is_end)
            .unwrap_or(rest.len() - from)
    };
    let starts_with = |from: usize, text: &str| {
        rest.len() >= from + text.len()
            && rest[from..]
                .iter()
                .zip(text.chars())
                .all(|(a, b)| a.eq_ignore_ascii_case(&b))
    };

    const FIRST: &str = "OFFICIAL:";
    const SECOND: &str = "Sensitive";
    if starts_with(0, FIRST) {
        let spaces = rest[FIRST.len()..]
            .iter()
            .take_while(|c| **c == ' ')
            .count();
        let second = FIRST.len() + spaces;
        if starts_with(second, SECOND) {
            let end = second + word_len(second);
            let after: String = rest[second + SECOND.len()..end].iter().collect();
            return Some((format!("{FIRST} {SECOND}{after}"), end));
        }
    }
    if is_field_value {
        return None;
    }

    let length = word_len(0);
    let word: String = rest[..length].iter().collect();
    let address = word.split('/').next().unwrap_or("");
    let is_mac = |address: &str| {
        address.split(':').count() == 6
            && address
                .split(':')
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let is_windows_path = word.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && word.get(1..3) == Some(":\\");
    let is_literal = is_windows_path
        || is_mac(address)
        || address.parse::<std::net::Ipv6Addr>().is_ok()
        || (word.contains(':') && date_span(&word, chrono::Utc::now()).is_some());
    is_literal.then_some((word, length))
}

fn is_valid_field_token(s: &str) -> bool {
    s == "*"
        || s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn enter_depth(&mut self) -> StoreResult<()> {
        self.depth += 1;
        if self.depth > MAX_QUERY_DEPTH {
            return Err(StoreError::InvalidQuery(format!(
                "query nesting exceeds maximum depth of {MAX_QUERY_DEPTH}"
            )));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn parse_or(&mut self, default_field: Option<&str>) -> StoreResult<QueryAst> {
        let mut left = self.parse_and(default_field)?;
        let mut items = vec![];

        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let right = self.parse_and(default_field)?;
            if items.is_empty() {
                items.push(left);
            }
            items.push(right);
            left = QueryAst::MatchAll; // placeholder replaced below
        }

        if items.is_empty() {
            Ok(left)
        } else {
            Ok(QueryAst::Or(items))
        }
    }

    fn parse_and(&mut self, default_field: Option<&str>) -> StoreResult<QueryAst> {
        let mut items = vec![self.parse_not(default_field)?];

        loop {
            match self.peek() {
                Some(Token::And) => {
                    self.next();
                    items.push(self.parse_not(default_field)?);
                }
                Some(Token::Or | Token::RParen) | None => break,
                Some(_) => {
                    // Implicit AND between adjacent clauses
                    items.push(self.parse_not(default_field)?);
                }
            }
        }

        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(QueryAst::And(items))
        }
    }

    fn parse_not(&mut self, default_field: Option<&str>) -> StoreResult<QueryAst> {
        match self.peek() {
            Some(Token::Not | Token::Minus | Token::Bang) => {
                self.enter_depth()?;
                self.next();
                let inner = self.parse_not(default_field);
                self.leave_depth();
                Ok(QueryAst::Not(Box::new(inner?)))
            }
            Some(Token::Plus) => {
                self.next();
                self.parse_primary(default_field)
            }
            _ => self.parse_primary(default_field),
        }
    }

    fn parse_primary(&mut self, default_field: Option<&str>) -> StoreResult<QueryAst> {
        let Some(tok) = self.next() else {
            return Err(StoreError::InvalidQuery(
                "unexpected end of query".to_string(),
            ));
        };

        match tok {
            Token::LParen => {
                self.enter_depth()?;
                let inner = self.parse_or(default_field);
                self.leave_depth();
                let inner = inner?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(StoreError::InvalidQuery(
                        "missing closing parenthesis ')'".to_string(),
                    )),
                }
            }
            Token::FieldPrefix(field) => self.parse_field_value(field),
            Token::Quoted(val) => {
                if let Some(field) = default_field {
                    Ok(QueryAst::FieldMatch {
                        field: field.to_string(),
                        op: CompareOp::Eq,
                        value: val,
                        quoted: true,
                    })
                } else {
                    Ok(QueryAst::BareTerm {
                        value: val,
                        quoted: true,
                    })
                }
            }
            // Outside a range, "to" is a word like any other.
            Token::To => Ok(match default_field {
                Some(field) => parse_scalar_field_match(field.to_string(), "to".into(), false),
                None => QueryAst::BareTerm {
                    value: "to".to_string(),
                    quoted: false,
                },
            }),
            Token::Word(val) => {
                if val == "*" && default_field.is_none() {
                    Ok(QueryAst::MatchAll)
                } else if let Some(field) = default_field {
                    Ok(parse_scalar_field_match(field.to_string(), val, false))
                } else {
                    Ok(QueryAst::BareTerm {
                        value: val,
                        quoted: false,
                    })
                }
            }
            other => Err(StoreError::InvalidQuery(format!(
                "unexpected token in query: {other:?}"
            ))),
        }
    }

    fn parse_field_value(&mut self, field: String) -> StoreResult<QueryAst> {
        // `_exists_:field` checks non-null existence of the target field.
        if field.eq_ignore_ascii_case("_exists_") {
            let target = match self.next() {
                Some(Token::Word(w)) | Some(Token::Quoted(w)) => w,
                other => {
                    return Err(StoreError::InvalidQuery(format!(
                        "expected field name after _exists_:, got {other:?}"
                    )))
                }
            };
            return Ok(QueryAst::Exists { field: target });
        }

        // `*:*` matches all
        if field == "*" && matches!(self.peek(), Some(Token::Word(w)) if w == "*") {
            self.next();
            return Ok(QueryAst::MatchAll);
        }

        match self.peek() {
            Some(Token::LParen) => {
                self.enter_depth()?;
                self.next();
                let inner = self.parse_or(Some(&field));
                self.leave_depth();
                let inner = inner?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(StoreError::InvalidQuery(format!(
                        "missing ')' in grouped field query for '{field}'"
                    ))),
                }
            }
            Some(Token::LBracket | Token::LBrace) => {
                let lower_inclusive = matches!(self.next(), Some(Token::LBracket));
                let lower = match self.next() {
                    Some(Token::Word(w)) if w == "*" => None,
                    Some(Token::Word(w)) | Some(Token::Quoted(w)) => Some(w),
                    other => {
                        return Err(StoreError::InvalidQuery(format!(
                            "expected range lower bound for '{field}', got {other:?}"
                        )))
                    }
                };
                match self.next() {
                    Some(Token::To) => {}
                    other => {
                        return Err(StoreError::InvalidQuery(format!(
                            "expected 'TO' in range query for '{field}', got {other:?}"
                        )))
                    }
                }
                let upper = match self.next() {
                    Some(Token::Word(w)) if w == "*" => None,
                    Some(Token::Word(w)) | Some(Token::Quoted(w)) => Some(w),
                    other => {
                        return Err(StoreError::InvalidQuery(format!(
                            "expected range upper bound for '{field}', got {other:?}"
                        )))
                    }
                };
                let upper_inclusive = match self.next() {
                    Some(Token::RBracket) => true,
                    Some(Token::RBrace) => false,
                    other => {
                        return Err(StoreError::InvalidQuery(format!(
                            "expected ']' or '}}' closing range for '{field}', got {other:?}"
                        )))
                    }
                };
                Ok(QueryAst::FieldRange {
                    field,
                    lower,
                    lower_inclusive,
                    upper,
                    upper_inclusive,
                })
            }
            Some(Token::Quoted(_)) => {
                let Some(Token::Quoted(val)) = self.next() else {
                    unreachable!()
                };
                Ok(QueryAst::FieldMatch {
                    field,
                    op: CompareOp::Eq,
                    value: val,
                    quoted: true,
                })
            }
            Some(Token::Word(_)) => {
                let Some(Token::Word(val)) = self.next() else {
                    unreachable!()
                };
                Ok(parse_scalar_field_match(field, val, false))
            }
            Some(Token::Minus) => {
                // Negative number like `score:-100`
                self.next();
                match self.next() {
                    Some(Token::Word(w)) => {
                        Ok(parse_scalar_field_match(field, format!("-{w}"), false))
                    }
                    other => Err(StoreError::InvalidQuery(format!(
                        "expected value after '{field}:-', got {other:?}"
                    ))),
                }
            }
            other => Err(StoreError::InvalidQuery(format!(
                "expected value after '{field}:', got {other:?}"
            ))),
        }
    }
}

fn parse_scalar_field_match(field: String, raw: String, quoted: bool) -> QueryAst {
    if !quoted {
        if let Some(rest) = raw.strip_prefix(">=") {
            return QueryAst::FieldMatch {
                field,
                op: CompareOp::Gte,
                value: rest.to_string(),
                quoted: false,
            };
        }
        if let Some(rest) = raw.strip_prefix("<=") {
            return QueryAst::FieldMatch {
                field,
                op: CompareOp::Lte,
                value: rest.to_string(),
                quoted: false,
            };
        }
        if let Some(rest) = raw.strip_prefix('>') {
            return QueryAst::FieldMatch {
                field,
                op: CompareOp::Gt,
                value: rest.to_string(),
                quoted: false,
            };
        }
        if let Some(rest) = raw.strip_prefix('<') {
            return QueryAst::FieldMatch {
                field,
                op: CompareOp::Lt,
                value: rest.to_string(),
                quoted: false,
            };
        }
    }
    QueryAst::FieldMatch {
        field,
        op: CompareOp::Eq,
        value: raw,
        quoted,
    }
}

fn emit_sql(
    ast: &QueryAst,
    schema: &TableSchema,
    params: &mut Vec<SqlValue>,
) -> StoreResult<String> {
    emit_sql_depth(ast, schema, params, 0)
}

fn emit_sql_depth(
    ast: &QueryAst,
    schema: &TableSchema,
    params: &mut Vec<SqlValue>,
    depth: usize,
) -> StoreResult<String> {
    if depth > MAX_QUERY_DEPTH {
        return Err(StoreError::InvalidQuery(format!(
            "query nesting exceeds maximum depth of {MAX_QUERY_DEPTH}"
        )));
    }
    match ast {
        QueryAst::MatchAll => Ok("1 = 1".to_string()),
        QueryAst::And(items) => {
            if items.is_empty() {
                return Ok("1 = 1".to_string());
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(format!(
                    "({})",
                    emit_sql_depth(item, schema, params, depth + 1)?
                ));
            }
            Ok(parts.join(" AND "))
        }
        QueryAst::Or(items) => {
            if items.is_empty() {
                return Ok("1 = 1".to_string());
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(format!(
                    "({})",
                    emit_sql_depth(item, schema, params, depth + 1)?
                ));
            }
            Ok(parts.join(" OR "))
        }
        QueryAst::Not(inner) => {
            let inner_sql = emit_sql_depth(inner, schema, params, depth + 1)?;
            // Wrap in COALESCE(..., 0) so SQL NULL columns are treated as non-matching
            // and therefore included by `NOT field:value`.
            Ok(format!("NOT COALESCE(({inner_sql}), 0)"))
        }
        QueryAst::BareTerm { value, .. } => {
            if value == "*" {
                return Ok("1 = 1".to_string());
            }
            let pattern = format!("%{}%", wildcard_to_like(&as_in_json(value)));
            params.push(SqlValue::Text(pattern));
            Ok(format!(
                "LOWER({}) LIKE LOWER(?) ESCAPE '\\'",
                schema.fulltext_column
            ))
        }
        QueryAst::Exists { field } => {
            if let Some(def) = schema.lookup_field(field) {
                match def.field_type {
                    FieldType::Integer | FieldType::Float | FieldType::Boolean => {
                        Ok(format!("{} IS NOT NULL", def.column))
                    }
                    _ => Ok(format!("({0} IS NOT NULL AND TRIM({0}) != '')", def.column)),
                }
            } else if is_safe_json_path(field) {
                params.push(SqlValue::Text(format!("$.{field}")));
                Ok(format!(
                    "json_extract({}, ?) IS NOT NULL",
                    schema.fulltext_column
                ))
            } else {
                Ok("0 = 1".to_string())
            }
        }
        QueryAst::FieldMatch {
            field,
            op,
            value,
            quoted: _,
        } => {
            if let Some(def) = schema.lookup_field(field) {
                emit_indexed_field_match(def, *op, value, params)
            } else if is_safe_json_path(field) {
                emit_json_field_match(schema.fulltext_column, field, *op, value, params)
            } else {
                // Unknown non-JSON-path field: safely fall back to searching fulltext data.
                let text = as_in_json(&format!("{field}:{value}"));
                let pattern = format!("%{}%", escape_like(&text));
                params.push(SqlValue::Text(pattern));
                Ok(format!(
                    "LOWER({}) LIKE LOWER(?) ESCAPE '\\'",
                    schema.fulltext_column
                ))
            }
        }
        QueryAst::FieldRange {
            field,
            lower,
            lower_inclusive,
            upper,
            upper_inclusive,
        } => {
            if let Some(def) = schema.lookup_field(field) {
                let mut clauses = Vec::new();
                if let Some(lo) = lower {
                    let op = if *lower_inclusive {
                        CompareOp::Gte
                    } else {
                        CompareOp::Gt
                    };
                    clauses.push(emit_indexed_field_match(def, op, lo, params)?);
                }
                if let Some(hi) = upper {
                    let op = if *upper_inclusive {
                        CompareOp::Lte
                    } else {
                        CompareOp::Lt
                    };
                    clauses.push(emit_indexed_field_match(def, op, hi, params)?);
                }
                if clauses.is_empty() {
                    Ok("1 = 1".to_string())
                } else {
                    Ok(clauses.join(" AND "))
                }
            } else if is_safe_json_path(field) {
                let mut clauses = Vec::new();
                if let Some(lo) = lower {
                    let op = if *lower_inclusive {
                        CompareOp::Gte
                    } else {
                        CompareOp::Gt
                    };
                    clauses.push(emit_json_field_match(
                        schema.fulltext_column,
                        field,
                        op,
                        lo,
                        params,
                    )?);
                }
                if let Some(hi) = upper {
                    let op = if *upper_inclusive {
                        CompareOp::Lte
                    } else {
                        CompareOp::Lt
                    };
                    clauses.push(emit_json_field_match(
                        schema.fulltext_column,
                        field,
                        op,
                        hi,
                        params,
                    )?);
                }
                if clauses.is_empty() {
                    Ok("1 = 1".to_string())
                } else {
                    Ok(clauses.join(" AND "))
                }
            } else {
                Ok("0 = 1".to_string())
            }
        }
    }
}

fn emit_indexed_field_match(
    def: &FieldDef,
    op: CompareOp,
    value: &str,
    params: &mut Vec<SqlValue>,
) -> StoreResult<String> {
    let col = def.column;
    match def.field_type {
        FieldType::Integer => {
            let n: i64 = value.parse().map_err(|_| {
                StoreError::InvalidQuery(format!(
                    "expected integer value for field '{}', got {:?}",
                    col, value
                ))
            })?;
            params.push(SqlValue::Integer(n));
            Ok(format!("{col} {} ?", cmp_sql(op)))
        }
        FieldType::Float => {
            let n: f64 = value.parse().map_err(|_| {
                StoreError::InvalidQuery(format!(
                    "expected numeric value for field '{}', got {:?}",
                    col, value
                ))
            })?;
            params.push(SqlValue::Float(n));
            Ok(format!("{col} {} ?", cmp_sql(op)))
        }
        FieldType::Boolean => {
            let b = parse_bool(value).ok_or_else(|| {
                StoreError::InvalidQuery(format!(
                    "expected boolean value for field '{}', got {:?}",
                    col, value
                ))
            })?;
            params.push(SqlValue::Integer(if b { 1 } else { 0 }));
            Ok(format!("{col} = ?"))
        }
        FieldType::Date => {
            if op == CompareOp::Eq && has_wildcard(value) {
                params.push(SqlValue::Text(wildcard_to_like(value)));
                return Ok(format!("{col} LIKE ? ESCAPE '\\'"));
            }
            let (start, end) = date_span(value, chrono::Utc::now()).ok_or_else(|| {
                StoreError::InvalidQuery(format!(
                    "expected a date for field '{col}', such as 2026-12-24, 2026-12-24T09:30, or now-7d, got {value:?}"
                ))
            })?;
            // Stored dates all have the same length, so they compare as text.
            let mut bound = |date| params.push(SqlValue::Text(fmt_dt(date)));
            Ok(match op {
                CompareOp::Eq => {
                    bound(start);
                    bound(end);
                    format!("{col} >= ? AND {col} < ?")
                }
                CompareOp::Gt => {
                    bound(end);
                    format!("{col} >= ?")
                }
                CompareOp::Gte => {
                    bound(start);
                    format!("{col} >= ?")
                }
                CompareOp::Lt => {
                    bound(start);
                    format!("{col} < ?")
                }
                CompareOp::Lte => {
                    bound(end);
                    format!("{col} < ?")
                }
            })
        }
        FieldType::TokenList => {
            if value == "*" {
                return Ok(format!("({col} IS NOT NULL AND TRIM({col}) != '')"));
            }
            let pattern = format!("% {} %", wildcard_to_like(value));
            params.push(SqlValue::Text(pattern));
            Ok(format!("LOWER({col}) LIKE LOWER(?) ESCAPE '\\'"))
        }
        FieldType::Substring => {
            if value == "*" {
                return Ok(format!("({col} IS NOT NULL AND {col} != '')"));
            }
            let pattern = if has_wildcard(value) {
                wildcard_to_like(value)
            } else {
                format!("%{}%", escape_like(value))
            };
            params.push(SqlValue::Text(pattern));
            Ok(format!("LOWER({col}) LIKE LOWER(?) ESCAPE '\\'"))
        }
        FieldType::Keyword => {
            if value == "*" {
                return Ok(format!("({col} IS NOT NULL AND {col} != '')"));
            }
            match op {
                CompareOp::Eq => {
                    if has_wildcard(value) {
                        params.push(SqlValue::Text(wildcard_to_like(value)));
                        Ok(format!("LOWER({col}) LIKE LOWER(?) ESCAPE '\\'"))
                    } else {
                        params.push(SqlValue::Text(value.to_string()));
                        Ok(format!("LOWER({col}) = LOWER(?)"))
                    }
                }
                _ => {
                    params.push(SqlValue::Text(value.to_string()));
                    Ok(format!("LOWER({col}) {} LOWER(?)", cmp_sql(op)))
                }
            }
        }
    }
}

fn emit_json_field_match(
    fulltext_col: &str,
    field: &str,
    op: CompareOp,
    value: &str,
    params: &mut Vec<SqlValue>,
) -> StoreResult<String> {
    let json_path = format!("$.{field}");
    if op != CompareOp::Eq {
        if let Ok(num) = value.parse::<f64>() {
            params.push(SqlValue::Text(json_path));
            params.push(SqlValue::Float(num));
            return Ok(format!(
                "CAST(json_extract({fulltext_col}, ?) AS REAL) {} ?",
                cmp_sql(op)
            ));
        }
        params.push(SqlValue::Text(json_path));
        params.push(SqlValue::Text(value.to_string()));
        return Ok(format!(
            "CAST(json_extract({fulltext_col}, ?) AS TEXT) {} ?",
            cmp_sql(op)
        ));
    }

    if value == "*" {
        params.push(SqlValue::Text(json_path));
        return Ok(format!("json_extract({fulltext_col}, ?) IS NOT NULL"));
    }

    params.push(SqlValue::Text(json_path));
    let pattern = format!("%{}%", wildcard_to_like(value));
    params.push(SqlValue::Text(pattern));
    Ok(format!(
        "LOWER(CAST(json_extract({fulltext_col}, ?) AS TEXT)) LIKE LOWER(?) ESCAPE '\\'"
    ))
}

fn cmp_sql(op: CompareOp) -> &'static str {
    match op {
        CompareOp::Eq => "=",
        CompareOp::Gt => ">",
        CompareOp::Gte => ">=",
        CompareOp::Lt => "<",
        CompareOp::Lte => "<=",
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn has_wildcard(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

/// How `text` is written inside a JSON string, where a backslash is doubled, for example.
fn as_in_json(text: &str) -> String {
    let quoted = serde_json::Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn wildcard_to_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(c);
            }
            '*' => out.push('%'),
            '?' => out.push('_'),
            _ => out.push(c),
        }
    }
    out
}

fn is_safe_json_path(field: &str) -> bool {
    !field.is_empty()
        && field.split('.').all(|seg| {
            let mut chars = seg.chars();
            match chars.next() {
                Some(first) if first.is_ascii_alphabetic() || first == '_' => {
                    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
                }
                _ => false,
            }
        })
}
