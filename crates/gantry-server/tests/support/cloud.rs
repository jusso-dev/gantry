//! A stand-in for Amazon S3 and Azure Blob Storage, as far as Gantry uses them.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use regex::Regex;
use tokio::net::TcpListener;

#[derive(Clone, Default)]
pub struct Stored {
    pub bytes: Vec<u8>,
    pub tags: BTreeMap<String, String>,
    etag: String,
}

#[derive(Default)]
struct Contents {
    files: BTreeMap<String, Stored>,
    writes: usize,
    /// What was read, by name.
    reads: Vec<String>,
    /// Files that somebody replaces right after they were read.
    replaced_after_read: HashMap<String, Vec<u8>>,
    refuses_tags: bool,
}

#[derive(Clone, Default)]
pub struct Cloud {
    contents: Arc<Mutex<Contents>>,
    pub url: String,
}

/// Files listed at a time, whatever is asked for.
const PAGE: usize = 3;

impl Cloud {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            ..Default::default()
        };
        let app = Router::new().fallback(answer).with_state(cloud.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        cloud
    }

    pub fn put(&self, key: &str, bytes: &[u8]) {
        self.contents.lock().unwrap().put(key, bytes);
    }

    pub fn give_tag(&self, key: &str, name: &str, value: &str) {
        let mut contents = self.contents.lock().unwrap();
        let tags = &mut contents.files.get_mut(key).unwrap().tags;
        tags.insert(name.to_string(), value.to_string());
    }

    pub fn delete(&self, key: &str) {
        self.contents.lock().unwrap().files.remove(key);
    }

    pub fn replace_after_read(&self, key: &str, bytes: &[u8]) {
        let mut contents = self.contents.lock().unwrap();
        contents
            .replaced_after_read
            .insert(key.to_string(), bytes.to_vec());
    }

    pub fn refuse_tags(&self, refuses: bool) {
        self.contents.lock().unwrap().refuses_tags = refuses;
    }

    pub fn names(&self) -> Vec<String> {
        let contents = self.contents.lock().unwrap();
        contents.files.keys().cloned().collect()
    }

    pub fn get(&self, key: &str) -> Option<Stored> {
        self.contents.lock().unwrap().files.get(key).cloned()
    }

    pub fn tag(&self, key: &str, name: &str) -> Option<String> {
        self.get(key)?.tags.get(name).cloned()
    }

    /// The files that were read since the last time somebody asked.
    pub fn take_reads(&self) -> Vec<String> {
        let mut reads = std::mem::take(&mut self.contents.lock().unwrap().reads);
        reads.sort();
        reads
    }
}

impl Contents {
    fn put(&mut self, key: &str, bytes: &[u8]) {
        self.writes += 1;
        let file = Stored {
            bytes: bytes.to_vec(),
            etag: format!("\"v{}\"", self.writes),
            ..Default::default()
        };
        self.files.insert(key.to_string(), file);
    }
}

fn refusal(status: StatusCode, code: &str) -> Response {
    let body = format!("<Error><Code>{code}</Code><Message>No.</Message></Error>");
    (status, body).into_response()
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;")
}

fn unescaped(text: &str) -> String {
    text.replace("&lt;", "<").replace("&amp;", "&")
}

async fn answer(
    State(cloud): State<Cloud>,
    method: Method,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_azure = headers.contains_key("x-ms-version");
    let given = headers.get("authorization").and_then(|v| v.to_str().ok());
    let expected: &[&str] = match (is_azure, headers.get("x-amz-security-token")) {
        (true, _) => &["SharedKey acct:", "Bearer identity"],
        (false, None) => &["AWS4-HMAC-SHA256 Credential=AKIA/"],
        (false, Some(_)) => &["AWS4-HMAC-SHA256 Credential=ASIA/"],
    };
    if !given.is_some_and(|given| expected.iter().any(|start| given.starts_with(start))) {
        return refusal(StatusCode::FORBIDDEN, "AccessDenied");
    }
    let path = percent_decoded(uri.path());
    let path = path.trim_start_matches('/');
    let (bucket, key) = path.split_once('/').unwrap_or((path, ""));
    if bucket != "files" {
        return refusal(StatusCode::NOT_FOUND, "NoSuchBucket");
    }
    let mut contents = cloud.contents.lock().unwrap();
    if key.is_empty() {
        let after = query.get("continuation-token").or(query.get("marker"));
        let prefix = query.get("prefix").cloned().unwrap_or_default();
        return listing(&contents, is_azure, &prefix, after);
    }
    let is_about_tags =
        query.contains_key("tagging") || query.get("comp").is_some_and(|c| c == "tags");
    if is_about_tags && contents.refuses_tags {
        return refusal(StatusCode::FORBIDDEN, "AccessDenied");
    }
    if method == Method::PUT && !is_about_tags {
        contents.put(key, &body);
        return StatusCode::CREATED.into_response();
    }
    let Some(file) = contents.files.get_mut(key) else {
        return refusal(StatusCode::NOT_FOUND, "NoSuchKey");
    };
    if is_about_tags && method == Method::PUT {
        assert!(headers.contains_key("content-md5"));
        let tag = Regex::new("<Tag><Key>(.*?)</Key><Value>(.*?)</Value></Tag>").unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        let tags = tag.captures_iter(&body);
        file.tags = tags.map(|t| (unescaped(&t[1]), unescaped(&t[2]))).collect();
        return StatusCode::NO_CONTENT.into_response();
    }
    if is_about_tags {
        let tags = file.tags.iter().map(|(name, value)| {
            let (name, value) = (escaped(name), escaped(value));
            format!("<Tag><Key>{name}</Key><Value>{value}</Value></Tag>")
        });
        let root = if is_azure { "Tags" } else { "Tagging" };
        let tags: String = tags.collect();
        return format!("<{root}><TagSet>{tags}</TagSet></{root}>").into_response();
    }
    let etag = HeaderValue::from_str(&file.etag).unwrap();
    if method == Method::DELETE {
        if headers
            .get("if-match")
            .is_some_and(|wanted| *wanted != etag)
        {
            return refusal(StatusCode::PRECONDITION_FAILED, "PreconditionFailed");
        }
        contents.files.remove(key);
        return StatusCode::NO_CONTENT.into_response();
    }
    let answer = ([("etag", etag)], file.bytes.clone()).into_response();
    if method == Method::GET {
        contents.reads.push(key.to_string());
        if let Some(other) = contents.replaced_after_read.remove(key) {
            contents.put(key, &other);
        }
    }
    answer
}

fn listing(contents: &Contents, is_azure: bool, prefix: &str, after: Option<&String>) -> Response {
    let from = |key: &&String| after.is_none_or(|after| *key > after);
    let names = contents.files.keys().filter(|key| key.starts_with(prefix));
    let mut names: Vec<&String> = names.filter(from).take(PAGE + 1).collect();
    let more = names.len() > PAGE;
    names.truncate(PAGE);
    let next = names.last().filter(|_| more).map(|name| escaped(name));
    let files = names.iter().map(|name| {
        let (file, name) = (&contents.files[*name], escaped(name));
        let (etag, size) = (&file.etag, file.bytes.len());
        if is_azure {
            let etag = etag.trim_matches('"');
            format!("<Blob><Name>{name}</Name><Properties><Etag>{etag}</Etag><Content-Length>{size}</Content-Length></Properties></Blob>")
        } else {
            format!("<Contents><Key>{name}</Key><ETag>{etag}</ETag><Size>{size}</Size></Contents>")
        }
    });
    let files: String = files.collect();
    let next = next.unwrap_or_default();
    let body = if is_azure {
        format!("<EnumerationResults><Blobs>{files}</Blobs><NextMarker>{next}</NextMarker></EnumerationResults>")
    } else {
        format!("<ListBucketResult>{files}<NextContinuationToken>{next}</NextContinuationToken></ListBucketResult>")
    };
    body.into_response()
}

fn percent_decoded(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            out.push(u8::from_str_radix(&path[at + 1..at + 3], 16).unwrap());
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).unwrap()
}
