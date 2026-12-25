//! What comes with a request: settings, and files.
//!
//! A setting that Gantry does not know, that it cannot read, or that is given twice with different
//! values is refused, and the answer names it. A file that was sent with `clasification=SECRET`
//! must not be kept as an unclassified one.

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Multipart, Request};
use axum::http::header::CONTENT_TYPE;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::de::value::MapDeserializer;
use serde::de::{
    DeserializeOwned, Deserializer, Error as _, IntoDeserializer, MapAccess, Unexpected, Visitor,
};
use serde::{forward_to_deserialize_any, Deserialize};
use serde_json::Value;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// A form has a handful of settings, so more than this is a mistake or an attack.
const MAX_FIELDS: usize = 64;
const MAX_FIELD_BYTES: usize = 64 * 1024;
const MAX_FILES: usize = 64;

/// Addresses end up in logs and in the history of browsers.
const NOT_IN_THE_ADDRESS: [&str; 4] = ["password", "file_password", "content", "content_base64"];

/// What Gantry fills in itself, or takes from the address. Programs read something, change it, and
/// send all of it back.
const SET_BY_GANTRY: [&str; 30] = [
    "added",
    "api_keys",
    "builtin",
    "created",
    "creation_date",
    "creator",
    "edited_by",
    "first_seen",
    "has_api_token",
    "has_basic_auth",
    "heuristics",
    "hit_count",
    "id",
    "is_builtin",
    "is_catching_up",
    "is_external",
    "last_edit",
    "last_login",
    "last_modified",
    "last_seen",
    "last_sync_at",
    "last_sync_error",
    "mfa_enabled",
    "name",
    "single_sign_on",
    "stats",
    "updated",
    "updated_at",
    "username",
    "version",
];

/// The JSON body of a request, like [`axum::Json`], but it refuses fields that are not known, and
/// its errors look like all others.
pub struct Json<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Json<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        // Browsers send forms of other websites without asking, but not JSON.
        if !is_json(&content_type(req.headers())) {
            return Err(ApiError::UnsupportedMediaType(
                "Send this as JSON, with `Content-Type: application/json`.".to_string(),
            ));
        }
        let body = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::unreadable("the JSON body", e))?;
        Ok(Self(read_json(&body)?))
    }
}

/// The settings in the address, like [`axum::extract::Query`], but it refuses those that are not
/// known.
pub struct Query<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        let mut settings = Settings::default();
        settings.add_address(parts.uri.query())?;
        Ok(Self(settings.read()?))
    }
}

/// A JSON text without fields that are not known.
pub fn read_json<T: DeserializeOwned>(text: &[u8]) -> ApiResult<T> {
    let mut json = serde_json::Deserializer::from_slice(text);
    let value = read_strictly(&mut json, &SET_BY_GANTRY)?;
    json.end().map_err(|e| invalid(e.to_string()))?;
    Ok(value)
}

fn read_strictly<'de, D, T>(source: D, ignored: &[&str]) -> ApiResult<T>
where
    D: Deserializer<'de>,
    D::Error: std::fmt::Display,
    T: Deserialize<'de>,
{
    let mut unknown = Vec::new();
    let mut at = serde_path_to_error::Track::new();
    let value = serde_ignored::deserialize(
        serde_path_to_error::Deserializer::new(source, &mut at),
        // A path has a question mark for each optional value on its way.
        |path| {
            let path = path.to_string().replace("?.", "");
            if !ignored.contains(&path.as_str()) {
                unknown.push(path);
            }
        },
    );
    match value {
        // Before any other mistake: a setting that is missing may be one that was misspelt.
        _ if !unknown.is_empty() => Err(not_known(&unknown)),
        Ok(value) => Ok(value),
        Err(e) => {
            let path = at.path().to_string();
            Err(invalid(if path == "." {
                e.to_string()
            } else {
                format!("`{}`: {e}", shortened(&path))
            }))
        }
    }
}

fn invalid(why: String) -> ApiError {
    ApiError::BadRequest(format!("The request cannot be read: {why}"))
}

fn not_known(names: &[String]) -> ApiError {
    let names: Vec<_> = names
        .iter()
        .take(5)
        .map(|n| format!("`{}`", shortened(n)))
        .collect();
    ApiError::BadRequest(format!(
        "There is no setting called {} here. Nothing was done.",
        names.join(" or ")
    ))
}

fn shortened(text: &str) -> String {
    let mut short: String = text.chars().filter(|c| !c.is_control()).take(80).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

fn content_type(headers: &HeaderMap) -> String {
    let value = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let essence = value.unwrap_or_default().split(';').next();
    essence.unwrap_or_default().trim().to_ascii_lowercase()
}

fn is_json(content_type: &str) -> bool {
    content_type == "application/json"
        || (content_type.starts_with("application/") && content_type.ends_with("+json"))
}

/// What a body can be that is not a form.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OtherBody {
    /// Settings and perhaps a file.
    Json,
    /// The same, or a bare file.
    JsonOrFile,
    /// A bare file, also if it is a JSON file.
    File,
}

pub struct SentFile {
    pub name: Option<String>,
    pub bytes: Vec<u8>,
}

/// Files and the settings for them. They can come as a form, as JSON with the file in `content` or
/// `content_base64`, or as the bare file. Settings can also be in the address.
pub struct Upload<T> {
    pub settings: T,
    /// What the sender calls the file, in the setting `filename` or `name`, or in a header.
    pub name: Option<String>,
    pub files: Vec<SentFile>,
}

impl<T: DeserializeOwned> Upload<T> {
    pub async fn read(req: Request, state: &AppState, other: OtherBody) -> ApiResult<Self> {
        let mut settings = Settings::default();
        settings.add_address(req.uri().query())?;
        let header_name = ["x-filename", "x-file-name"]
            .iter()
            .find_map(|name| req.headers().get(*name)?.to_str().ok())
            .and_then(given);

        let mut files = Vec::new();
        let kind = content_type(req.headers());
        if kind == "multipart/form-data" {
            read_form(req, state, &mut settings, &mut files).await?;
        } else {
            let body = Bytes::from_request(req, state)
                .await
                .map_err(|e| ApiError::unreadable("the body", e))?;
            if other != OtherBody::File && is_json(&kind) {
                let Pairs(pairs) =
                    serde_json::from_slice(&body).map_err(|e| invalid(e.to_string()))?;
                drop(body);
                settings.add_pairs(pairs)?;
            } else if other == OtherBody::Json {
                return Err(ApiError::UnsupportedMediaType(
                    "Send this as a form (`multipart/form-data`), or as JSON with `Content-Type: \
                     application/json`."
                        .to_string(),
                ));
            } else if !body.is_empty() {
                files.push(SentFile {
                    name: None,
                    bytes: Vec::from(body),
                });
            }
        }

        files.extend(settings.take_content()?);
        let name = settings.take_name()?.or(header_name);
        Ok(Self {
            settings: settings.read()?,
            name,
            files,
        })
    }

    /// The settings, and the file, for a route that takes one.
    pub fn one_file(self) -> ApiResult<(T, SentFile)> {
        let count = self.files.len();
        let mut files = self.files.into_iter();
        match (files.next(), count) {
            (Some(mut file), 1) => {
                file.name = self.name.or(file.name);
                Ok((self.settings, file))
            }
            (None, _) => Err(ApiError::BadRequest(
                "There is no file in this request. Send it as the part `bin` or `file` of a form, \
                 or as `content` or `content_base64` in JSON."
                    .to_string(),
            )),
            _ => Err(ApiError::BadRequest(format!(
                "Send one file at a time. This request has {count}."
            ))),
        }
    }
}

/// For routes that work on a file, which has to have something in it.
pub fn check_size(state: &AppState, file: &[u8]) -> ApiResult<()> {
    if file.is_empty() {
        return Err(ApiError::BadRequest("The file is empty.".to_string()));
    }
    let max_size = state.engine.config().max_file_size;
    if file.len() as u64 > max_size {
        return Err(ApiError::PayloadTooLarge(format!(
            "The file has {} bytes, and at most {max_size} are allowed.",
            file.len()
        )));
    }
    Ok(())
}

/// The file in the fields `content` or `content_base64` of JSON.
pub fn file_in_json(plain: Option<String>, encoded: Option<String>) -> ApiResult<Option<SentFile>> {
    match (plain, encoded) {
        (Some(_), Some(_)) => Err(ApiError::BadRequest(
            "Send either `content` or `content_base64`, not both.".to_string(),
        )),
        (Some(text), None) => Ok(Some(SentFile {
            name: Some("snippet.txt".to_string()),
            bytes: text.into_bytes(),
        })),
        (None, Some(mut text)) => {
            text.retain(|c| !c.is_ascii_whitespace());
            let bytes = STANDARD.decode(text).map_err(|e| {
                ApiError::BadRequest(format!("`content_base64` is not base64: {e}"))
            })?;
            Ok(Some(SentFile { name: None, bytes }))
        }
        (None, None) => Ok(None),
    }
}

async fn read_form(
    req: Request,
    state: &AppState,
    settings: &mut Settings,
    files: &mut Vec<SentFile>,
) -> ApiResult<()> {
    let mut form = Multipart::from_request(req, state)
        .await
        .map_err(|e| ApiError::BadRequest(format!("The form cannot be read: {e}")))?;
    while let Some(mut part) = form
        .next_field()
        .await
        .map_err(|e| ApiError::unreadable("the form", e))?
    {
        let field = part.name().unwrap_or_default().to_string();
        let file_name = part.file_name().map(str::to_string);
        let holds_settings = matches!(field.as_str(), "json" | "params" | "policy_json");
        if !holds_settings && (matches!(field.as_str(), "bin" | "file") || file_name.is_some()) {
            if files.len() == MAX_FILES {
                return Err(ApiError::BadRequest(format!(
                    "Send at most {MAX_FILES} files at a time."
                )));
            }
            let bytes = part
                .bytes()
                .await
                .map_err(|e| ApiError::unreadable("the file", e))?;
            files.push(SentFile {
                name: file_name.as_deref().and_then(given),
                bytes: Vec::from(bytes),
            });
            continue;
        }

        let mut text = Vec::new();
        while let Some(chunk) = part
            .chunk()
            .await
            .map_err(|e| ApiError::unreadable("the form", e))?
        {
            if text.len() + chunk.len() > MAX_FIELD_BYTES {
                return Err(ApiError::PayloadTooLarge(format!(
                    "`{}` has more than {MAX_FIELD_BYTES} bytes. To send a file, use the part \
                     `bin` or `file`.",
                    shortened(&field)
                )));
            }
            text.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(text).map_err(|_| {
            ApiError::BadRequest(format!("`{}` is not UTF-8 text.", shortened(&field)))
        })?;
        if matches!(field.as_str(), "json" | "params") {
            if !text.trim().is_empty() {
                let Pairs(pairs) =
                    serde_json::from_str(&text).map_err(|e| invalid(format!("`{field}`: {e}")))?;
                settings.add_pairs(pairs)?;
            }
        } else {
            settings.add(field, Given::Text(text.trim().to_string()))?;
        }
    }
    Ok(())
}

fn given(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// The entries of a JSON object as they were written, so that none can hide behind another one with
/// the same name.
struct Pairs(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for Pairs {
    fn deserialize<D: Deserializer<'de>>(source: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Pairs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object with settings")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Pairs, A::Error> {
                let mut pairs = Vec::new();
                while let Some(pair) = map.next_entry()? {
                    pairs.push(pair);
                    if pairs.len() > MAX_FIELDS {
                        return Err(A::Error::custom("too many settings"));
                    }
                }
                Ok(Pairs(pairs))
            }
        }
        source.deserialize_map(Reader)
    }
}

/// Settings by name, however they were sent.
#[derive(Default)]
struct Settings(Vec<(String, Given)>);

enum Given {
    /// From a form or an address, where everything is text.
    Text(String),
    Json(Value),
}

impl Given {
    fn is_same_as(&self, other: &Given) -> bool {
        match (self, other) {
            (Given::Text(a), Given::Text(b)) => a.trim() == b.trim(),
            (Given::Json(a), Given::Json(b)) => a == b,
            (Given::Text(text), Given::Json(json)) | (Given::Json(json), Given::Text(text)) => {
                match json {
                    Value::String(s) => s.trim() == text.trim(),
                    json => {
                        let json = json.to_string();
                        json == text.trim()
                    }
                }
            }
        }
    }

    fn into_text(self) -> Option<String> {
        match self {
            Given::Text(text) | Given::Json(Value::String(text)) => Some(text),
            Given::Json(_) => None,
        }
    }
}

impl Settings {
    /// What is blank counts as not given.
    fn add(&mut self, name: String, value: Given) -> ApiResult<()> {
        let is_blank = match &value {
            Given::Text(text) => text.trim().is_empty(),
            Given::Json(Value::Null) => true,
            // An empty file is a file.
            Given::Json(Value::String(text)) => text.trim().is_empty() && name != "content",
            Given::Json(_) => false,
        };
        if is_blank {
            // Still refused if there is no such setting: the sender thinks that there is.
            if !self.0.iter().any(|(n, _)| *n == name) {
                self.0.push((name, Given::Json(Value::Null)));
            }
        } else if let Some((_, before)) = self.0.iter_mut().find(|(n, _)| *n == name) {
            if matches!(before, Given::Json(Value::Null)) {
                *before = value;
            } else if !before.is_same_as(&value) {
                return Err(ApiError::BadRequest(format!(
                    "`{}` is given twice, with different values.",
                    shortened(&name)
                )));
            }
        } else {
            self.0.push((name, value));
        }
        if self.0.len() > MAX_FIELDS {
            return Err(ApiError::BadRequest(
                "This request has too many settings.".to_string(),
            ));
        }
        Ok(())
    }

    /// Those in an object called `params` count as if they were not in it.
    fn add_pairs(&mut self, pairs: Vec<(String, Value)>) -> ApiResult<()> {
        for (name, value) in pairs {
            match value {
                Value::Object(inner) if name == "params" => {
                    for (name, value) in inner {
                        self.add(name, Given::Json(value))?;
                    }
                }
                value => self.add(name, Given::Json(value))?,
            }
        }
        Ok(())
    }

    fn add_address(&mut self, query: Option<&str>) -> ApiResult<()> {
        for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            if NOT_IN_THE_ADDRESS.contains(&name.as_ref()) {
                return Err(ApiError::BadRequest(format!(
                    "Do not put `{name}` in the address, because addresses are kept in logs. Send \
                     it in the body."
                )));
            }
            self.add(name.into_owned(), Given::Text(value.trim().to_string()))?;
        }
        Ok(())
    }

    fn take(&mut self, name: &str) -> Option<Given> {
        let index = self.0.iter().position(|(n, _)| n == name)?;
        Some(self.0.swap_remove(index).1).filter(|v| !matches!(v, Given::Json(Value::Null)))
    }

    fn take_text(&mut self, name: &str) -> ApiResult<Option<String>> {
        self.take(name)
            .map(|value| {
                value
                    .into_text()
                    .ok_or_else(|| ApiError::BadRequest(format!("`{name}` has to be text.")))
            })
            .transpose()
    }

    fn take_name(&mut self) -> ApiResult<Option<String>> {
        let long = self.take_text("filename")?;
        let short = self.take_text("name")?;
        match (&long, &short) {
            (Some(a), Some(b)) if a.trim() != b.trim() => Err(ApiError::BadRequest(
                "`filename` and `name` mean the same, but have different values.".to_string(),
            )),
            _ => Ok(long.or(short).as_deref().and_then(given)),
        }
    }

    fn take_content(&mut self) -> ApiResult<Option<SentFile>> {
        let plain = self.take_text("content")?;
        let encoded = self.take_text("content_base64")?;
        file_in_json(plain, encoded)
    }

    fn read<T: DeserializeOwned>(self) -> ApiResult<T> {
        let settings = MapDeserializer::<_, serde_json::Error>::new(self.0.into_iter());
        read_strictly(settings, &[])
    }
}

impl<'de> IntoDeserializer<'de, serde_json::Error> for Given {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

macro_rules! numbers {
    ($($deserialize:ident $visit:ident $number:ty,)*) => {$(
        fn $deserialize<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Given::Json(value) => value.$deserialize(visitor),
                Given::Text(text) => match text.trim().parse::<$number>() {
                    Ok(number) => visitor.$visit(number),
                    Err(_) => Err(Self::Error::invalid_value(Unexpected::Str(&text), &visitor)),
                },
            }
        }
    )*};
}

/// Lists and objects are written as JSON where there is only text.
macro_rules! nested {
    ($($deserialize:ident($($name:ident: $type:ty),*),)*) => {$(
        fn $deserialize<V: Visitor<'de>>(
            self, $($name: $type,)* visitor: V,
        ) -> Result<V::Value, Self::Error> {
            let value = match self {
                Given::Json(value) => value,
                Given::Text(text) => serde_json::from_str(&text)?,
            };
            value.$deserialize($($name,)* visitor)
        }
    )*};
}

impl<'de> Deserializer<'de> for Given {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Given::Json(value) => value.deserialize_any(visitor),
            Given::Text(text) => visitor.visit_string(text),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Given::Json(value) => value.deserialize_bool(visitor),
            Given::Text(text) => match text.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => visitor.visit_bool(true),
                "false" | "0" | "no" | "off" => visitor.visit_bool(false),
                _ => Err(Self::Error::invalid_value(
                    Unexpected::Str(&text),
                    &"`true` or `false`",
                )),
            },
        }
    }

    numbers! {
        deserialize_i8 visit_i8 i8,
        deserialize_i16 visit_i16 i16,
        deserialize_i32 visit_i32 i32,
        deserialize_i64 visit_i64 i64,
        deserialize_u8 visit_u8 u8,
        deserialize_u16 visit_u16 u16,
        deserialize_u32 visit_u32 u32,
        deserialize_u64 visit_u64 u64,
        deserialize_f32 visit_f32 f32,
        deserialize_f64 visit_f64 f64,
    }

    nested! {
        deserialize_seq(),
        deserialize_map(),
        deserialize_tuple(len: usize),
        deserialize_tuple_struct(name: &'static str, len: usize),
        deserialize_struct(name: &'static str, fields: &'static [&'static str]),
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Given::Json(Value::Null) => visitor.visit_none(),
            value => visitor.visit_some(value),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let value = match self {
            Given::Json(value) => value,
            Given::Text(text) => Value::String(text.trim().to_string()),
        };
        value.deserialize_enum(name, variants, visitor)
    }

    forward_to_deserialize_any! {
        i128 u128 char str string bytes byte_buf unit unit_struct identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Debug, Default, Deserialize, PartialEq)]
    #[serde(default)]
    struct Example {
        classification: Option<String>,
        urgent: Option<bool>,
        #[serde(alias = "days")]
        retention_days: Option<u32>,
        tags: Vec<String>,
        specs: BTreeMap<String, BTreeMap<String, u8>>,
        inner: Option<Inner>,
    }

    #[derive(Debug, Default, Deserialize, PartialEq)]
    #[serde(default)]
    struct Inner {
        macros: String,
    }

    fn from_address(query: &str) -> Result<Example, String> {
        let mut settings = Settings::default();
        settings
            .add_address(Some(query))
            .and_then(|()| settings.read())
            .map_err(|e| e.to_string())
    }

    fn from_json(text: &str) -> Result<Example, String> {
        read_json(text.as_bytes()).map_err(|e| e.to_string())
    }

    #[test]
    fn text_is_read_as_what_the_setting_is() {
        let read = from_address(
            "classification=123&urgent=Yes&days=30&tags=[\"a\"]&specs={\"x\":{\"y\":1}}",
        );
        assert_eq!(
            read,
            Ok(Example {
                classification: Some("123".into()),
                urgent: Some(true),
                retention_days: Some(30),
                tags: vec!["a".into()],
                specs: BTreeMap::from([("x".into(), BTreeMap::from([("y".into(), 1)]))]),
                inner: None,
            })
        );
        assert_eq!(from_address(""), Ok(Example::default()));
        assert_eq!(
            from_address("classification=&days=+"),
            Ok(Example::default())
        );
    }

    #[test]
    fn a_mistake_is_named() {
        for (query, named) in [
            ("clasification=SECRET", "`clasification`"),
            ("clasification=", "`clasification`"),
            ("urgent=maybe", "`urgent`"),
            ("days=thirty", "`days`"),
            ("days=-1", "`days`"),
            ("tags=a", "`tags`"),
            ("classification=A&classification=B", "given twice"),
            ("password=x", "Do not put `password` in the address"),
        ] {
            let why = from_address(query).expect_err(query);
            assert!(why.contains(named), "{query}: {why}");
        }
        for (text, named) in [
            (r#"{"clasification": "SECRET"}"#, "`clasification`"),
            (r#"{"inner": {"macro": "remove"}}"#, "`inner.macro`"),
            (r#"{"days": "30"}"#, "`days`"),
            (r#"{"urgent": true, "urgent": false}"#, "duplicate"),
            (r#"{"urgent": true} {}"#, "trailing"),
        ] {
            let why = from_json(text).expect_err(text);
            assert!(why.contains(named), "{text}: {why}");
        }
    }

    #[test]
    fn settings_from_two_places_have_to_agree() {
        let read = |query: &str, json: &str| {
            let mut settings = Settings::default();
            settings.add_address(Some(query))?;
            let Pairs(pairs) = serde_json::from_str(json).unwrap();
            settings.add_pairs(pairs)?;
            settings.read::<Example>()
        };
        let both = read(
            "days=30&urgent=true",
            r#"{"days": 30, "params": {"urgent": true}}"#,
        );
        assert_eq!(both.unwrap().retention_days, Some(30));
        assert!(read("classification=OFFICIAL", r#"{"classification": "SECRET"}"#).is_err());
        assert!(read("", r#"{"classification": "A", "classification": "B"}"#).is_err());
        assert!(read("", r#"{"classification": "A", "classification": null}"#).is_ok());
    }
}
