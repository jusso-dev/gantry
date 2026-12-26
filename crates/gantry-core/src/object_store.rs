//! Storage in the cloud: Amazon S3, services that work like it, and Azure Blob Storage.
//!
//! Requests are signed here, without the clouds' own libraries. Secrets come from `GANTRY_MFT_*`
//! variables, or from the role that the cloud gave to the server Gantry runs on.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gantry_models::{ConnectorKind, MftEndpointConfig};
use md5::Md5;
use quick_xml::events::Event;
use quick_xml::XmlVersion;
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::Value;
use sha2::Digest;

use crate::mft_connectors::{
    check_endpoint, hmac_sha256_raw, is_this_machine, resolve_mft_secret, sanitize_leaf_filename,
    sha256_hex_bytes, time_to_move, uri_encode_aws, validate_mft_config, RemoteMftObject,
};

const QUICK: Duration = Duration::from_secs(20);
/// The least time for a file.
const TRANSFER: Duration = Duration::from_secs(120);
const AZURE_VERSION: &str = "2021-12-02";
/// The most tags that both clouds keep on an object.
pub const MAX_TAGS: usize = 10;

/// One page of a listing, and what to ask for the next one with, if there is one.
pub type ObjectPage = (Vec<RemoteMftObject>, Option<String>);

/// Names of an object, and what they stand for.
pub type Tags = Vec<(String, String)>;

/// An object as it was when it was read.
#[derive(Debug)]
pub struct StoredObject {
    pub bytes: Vec<u8>,
    /// Changes with the content.
    pub etag: Option<String>,
    /// If the store keeps older versions.
    pub version_id: Option<String>,
}

struct AwsKeys {
    id: String,
    secret: String,
    /// Comes with the keys of a role.
    session: Option<String>,
}

enum AzureLogin {
    Bearer(String),
    /// A signature that is part of the address.
    Sas(String),
    Key {
        account: String,
        key: Vec<u8>,
    },
}

enum Login {
    S3(AwsKeys),
    Azure(AzureLogin),
}

/// A bucket or container, with what it takes to use it. Keys of a role last an hour or more, so
/// connect again for work that takes longer.
pub struct ObjectStore<'a> {
    http: &'a Client,
    cfg: &'a MftEndpointConfig,
    bucket: &'a str,
    login: Login,
}

/// A request for one object, or for the bucket if there is no key.
struct Ask<'r> {
    method: Method,
    key: Option<&'r str>,
    query: Vec<(&'static str, String)>,
    headers: Vec<(&'static str, String)>,
    /// Only if the object still has this content.
    if_match: Option<&'r str>,
    body: Vec<u8>,
    time: Duration,
}

impl<'r> Ask<'r> {
    fn new(method: Method, key: Option<&'r str>) -> Self {
        Self {
            method,
            key,
            query: Vec::new(),
            headers: Vec::new(),
            if_match: None,
            body: Vec::new(),
            time: QUICK,
        }
    }
}

impl<'a> ObjectStore<'a> {
    pub async fn connect(
        http: &'a Client,
        kind: ConnectorKind,
        cfg: &'a MftEndpointConfig,
    ) -> Result<Self> {
        validate_mft_config(kind, cfg)?;
        let bucket = given(&cfg.bucket_or_drive).context("the bucket or container is missing")?;
        let login = match kind {
            ConnectorKind::S3 => Login::S3(aws_keys(http, cfg).await?),
            ConnectorKind::AzureBlob => Login::Azure(azure_login(http, cfg).await?),
            other => bail!("'{other}' is not storage in the cloud"),
        };
        Ok(Self {
            http,
            cfg,
            bucket,
            login,
        })
    }

    /// What starts with the inbound path of the settings, up to `most` objects at a time.
    pub async fn list(&self, after: Option<&str>, most: usize) -> Result<ObjectPage> {
        let prefix = self.cfg.remote_inbound_path.trim().trim_start_matches('/');
        let mut ask = Ask::new(Method::GET, None);
        let (names, next) = match self.login {
            Login::S3(_) => {
                ask.query.push(("list-type", "2".to_string()));
                ask.query.push(("max-keys", most.to_string()));
                (&S3_LISTING, "continuation-token")
            }
            Login::Azure(_) => {
                ask.query.push(("comp", "list".to_string()));
                ask.query.push(("restype", "container".to_string()));
                ask.query.push(("maxresults", most.to_string()));
                (&AZURE_LISTING, "marker")
            }
        };
        if !prefix.is_empty() {
            ask.query.push(("prefix", prefix.to_string()));
        }
        ask.query
            .extend(after.map(|after| (next, after.to_string())));
        let answer = self.send(ask).await?;
        let xml = accepted(answer, "list the objects").await?.text().await?;
        parse_listing(&xml, names)
    }

    /// Read an object, unless it is larger than `most` bytes.
    pub async fn get(&self, key: &str, most: usize) -> Result<StoredObject> {
        let mut ask = Ask::new(Method::GET, Some(key));
        ask.time = TRANSFER.max(time_to_move(most));
        let mut answer = accepted(self.send(ask).await?, "read the object").await?;
        let header = |name: &str| {
            let value = answer.headers().get(name)?.to_str().ok()?;
            Some(value.to_string()).filter(|v| !v.is_empty() && v != "null")
        };
        let (etag, version_id) = (
            header("etag"),
            header("x-amz-version-id").or_else(|| header("x-ms-version-id")),
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = answer.chunk().await? {
            if bytes.len() + chunk.len() > most {
                bail!("the object is larger than {most} bytes");
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(StoredObject {
            bytes,
            etag,
            version_id,
        })
    }

    pub async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        let mut ask = Ask::new(Method::PUT, Some(key));
        ask.time = TRANSFER.max(time_to_move(bytes.len()));
        ask.body = bytes;
        if matches!(self.login, Login::Azure(_)) {
            ask.headers
                .push(("x-ms-blob-type", "BlockBlob".to_string()));
        }
        accepted(self.send(ask).await?, "write the object").await?;
        Ok(())
    }

    /// Delete an object. With `etag`, one that was replaced since stays, and the answer is `false`.
    pub async fn delete(&self, key: &str, etag: Option<&str>) -> Result<bool> {
        let mut ask = Ask::new(Method::DELETE, Some(key));
        ask.if_match = etag;
        let answer = self.send(ask).await?;
        match answer.status() {
            StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => Ok(false),
            StatusCode::NOT_FOUND => Ok(true),
            _ => accepted(answer, "delete the object").await.map(|_| true),
        }
    }

    /// What changes with the content of an object. `None` if there is no such object.
    pub async fn etag(&self, key: &str) -> Result<Option<String>> {
        let answer = self.send(Ask::new(Method::HEAD, Some(key))).await?;
        if answer.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let answer = accepted(answer, "look at the object").await?;
        let etag = answer.headers().get("etag");
        Ok(etag.and_then(|v| v.to_str().ok()).map(str::to_string))
    }

    fn about_tags<'k>(&self, method: Method, key: &'k str, version: Option<&str>) -> Ask<'k> {
        let mut ask = Ask::new(method, Some(key));
        let (tags, version_id) = match self.login {
            Login::S3(_) => (("tagging", String::new()), "versionId"),
            Login::Azure(_) => (("comp", "tags".to_string()), "versionid"),
        };
        ask.query.push(tags);
        ask.query
            .extend(version.map(|v| (version_id, v.to_string())));
        ask
    }

    pub async fn tags(&self, key: &str, version: Option<&str>) -> Result<Tags> {
        let ask = self.about_tags(Method::GET, key, version);
        let answer = accepted(self.send(ask).await?, "read the tags").await?;
        parse_tags(&answer.text().await?)
    }

    /// Give an object these tags, and no others.
    pub async fn set_tags(&self, key: &str, version: Option<&str>, tags: &Tags) -> Result<()> {
        let mut ask = self.about_tags(Method::PUT, key, version);
        let root = match self.login {
            Login::S3(_) => "Tagging",
            Login::Azure(_) => "Tags",
        };
        let set: String = tags
            .iter()
            .map(|(name, value)| {
                let (name, value) = (xml_escaped(name), xml_escaped(value));
                format!("<Tag><Key>{name}</Key><Value>{value}</Value></Tag>")
            })
            .collect();
        ask.body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><{root}><TagSet>{set}</TagSet></{root}>"
        )
        .into_bytes();
        ask.headers
            .push(("content-type", "application/xml; charset=UTF-8".to_string()));
        ask.headers
            .push(("content-md5", STANDARD.encode(Md5::digest(&ask.body))));
        accepted(self.send(ask).await?, "write the tags").await?;
        Ok(())
    }

    async fn send(&self, ask: Ask<'_>) -> Result<Response> {
        if let Some(key) = ask.key {
            ensure_plain_object_key(key)?;
        }
        let base = self.cfg.endpoint.trim().trim_end_matches('/');
        match &self.login {
            Login::S3(keys) => self.send_to_s3(base, keys, ask).await,
            Login::Azure(login) => send_to_azure(self.http, base, self.bucket, login, ask).await,
        }
    }

    async fn send_to_s3(&self, base: &str, keys: &AwsKeys, mut ask: Ask<'_>) -> Result<Response> {
        let host = host_of(base)?;
        let region = given(&self.cfg.region_or_tenant).unwrap_or("ap-southeast-2");
        let path = path_of(self.bucket, ask.key);
        ask.query.sort();
        let query = query_of(&ask.query);
        let mut headers = ask.headers;
        headers.extend(ask.if_match.map(|etag| ("if-match", etag.to_string())));
        let mark = if query.is_empty() { "" } else { "?" };
        let mut request = self
            .http
            .request(ask.method.clone(), format!("{base}{path}{mark}{query}"))
            .timeout(ask.time);
        let to_sign = (ask.method.as_str(), host.as_str(), path.as_str());
        let signed = signed_for_s3(
            to_sign,
            &query,
            headers,
            &ask.body,
            region,
            keys,
            Utc::now(),
        );
        for (name, value) in signed {
            request = request.header(name, value);
        }
        // Without a length, S3 refuses what it is sent.
        if matches!(ask.method, Method::PUT) {
            request = request.body(ask.body);
        }
        let answer = request.send().await;
        answer.map_err(|err| unreachable("S3", &err))
    }
}

/// Write to another container or storage account, if `target` is a whole address, or into the
/// container of the settings, under `target`.
pub async fn azure_put_to(
    store: &ObjectStore<'_>,
    target: &str,
    name: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    let Login::Azure(login) = &store.login else {
        bail!("not Azure Blob Storage");
    };
    let (base, container, key) = resolve_azure_outbound_target(store.cfg, target, name)?;
    ensure_plain_object_key(&key)?;
    let host = check_endpoint("AzureBlob destination", &base, true)?;
    let is_same = base.eq_ignore_ascii_case(store.cfg.endpoint.trim().trim_end_matches('/'));
    if matches!(login, AzureLogin::Sas(_)) && !is_same {
        bail!("a SAS token for the source account cannot be sent to a different storage account");
    }
    if matches!(login, AzureLogin::Bearer(_)) && !is_same {
        ensure_azure_host(&host)?;
    }
    let mut ask = Ask::new(Method::PUT, Some(&key));
    ask.time = TRANSFER.max(time_to_move(bytes.len()));
    ask.body = bytes;
    ask.headers
        .push(("x-ms-blob-type", "BlockBlob".to_string()));
    let answer = send_to_azure(store.http, &base, &container, login, ask).await?;
    accepted(answer, "write the object").await?;
    Ok(())
}

async fn send_to_azure(
    http: &Client,
    base: &str,
    container: &str,
    login: &AzureLogin,
    ask: Ask<'_>,
) -> Result<Response> {
    let path = path_of(container, ask.key);
    let mut query = query_of(&ask.query);
    if let AzureLogin::Sas(signature) = login {
        let and = if query.is_empty() { "" } else { "&" };
        query = format!("{query}{and}{signature}");
    }
    let mark = if query.is_empty() { "" } else { "?" };
    let mut headers = ask.headers;
    let date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    headers.push(("x-ms-date", date));
    headers.push(("x-ms-version", AZURE_VERSION.to_string()));
    // Listings have it without the quotes that belong to it.
    let quoted = |etag: &str| match etag.contains('"') {
        true => etag.to_string(),
        false => format!("\"{etag}\""),
    };
    headers.extend(ask.if_match.map(|etag| ("if-match", quoted(etag))));
    let is_put = matches!(ask.method, Method::PUT);
    if is_put && !headers.iter().any(|(name, _)| *name == "content-type") {
        headers.push(("content-type", "application/octet-stream".to_string()));
    }
    match login {
        AzureLogin::Sas(_) => {}
        AzureLogin::Bearer(token) => headers.push(("authorization", format!("Bearer {token}"))),
        AzureLogin::Key { account, key } => {
            let what = (ask.method.as_str(), path.as_str());
            let signature =
                signed_for_azure(what, &ask.query, &headers, ask.body.len(), account, key);
            headers.push(("authorization", signature));
        }
    }
    let mut request = http
        .request(ask.method, format!("{base}{path}{mark}{query}"))
        .timeout(ask.time);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if is_put {
        request = request.body(ask.body);
    }
    let answer = request.send().await;
    answer.map_err(|err| unreachable("Azure Blob Storage", &err))
}

/// Why there was no answer, without what lies between, such as the whole address.
fn unreachable(what: &str, err: &reqwest::Error) -> anyhow::Error {
    let mut cause: &dyn std::error::Error = err;
    while let Some(deeper) = cause.source() {
        cause = deeper;
    }
    let why = if err.is_timeout() {
        "it did not answer in time".to_string()
    } else {
        cause.to_string()
    };
    anyhow!("{what} could not be reached: {why}")
}

fn given(setting: &Option<String>) -> Option<&str> {
    setting.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn path_of(bucket: &str, key: Option<&str>) -> String {
    let bucket = uri_encode_aws(bucket, true);
    match key {
        Some(key) => format!("/{bucket}/{}", uri_encode_aws(key, false)),
        None => format!("/{bucket}"),
    }
}

fn query_of(pairs: &[(&'static str, String)]) -> String {
    let pairs = pairs
        .iter()
        .map(|(name, value)| format!("{name}={}", uri_encode_aws(value, true)));
    pairs.collect::<Vec<_>>().join("&")
}

fn host_of(base: &str) -> Result<String> {
    let rest = base.split_once("://").map(|(_, rest)| rest);
    let host = rest.and_then(|rest| rest.split('/').next()).unwrap_or("");
    if host.is_empty() {
        bail!("the endpoint has no host");
    }
    Ok(host.to_string())
}

fn xml_escaped(text: &str) -> String {
    quick_xml::escape::escape(text).into_owned()
}

/// Object names with `.` or `..` between slashes are refused. Those get lost on the way, so a request
/// could be about another object, or another container.
pub(crate) fn ensure_plain_object_key(key: &str) -> Result<()> {
    if key.split('/').any(|part| part == "." || part == "..") {
        bail!("the object name '{key}' has a dot segment and cannot be asked for safely");
    }
    Ok(())
}

/// The answer, unless it is a refusal. The clouds say why in a few lines of XML.
async fn accepted(answer: Response, what: &str) -> Result<Response> {
    let status = answer.status();
    if status.is_success() {
        return Ok(answer);
    }
    let mut body = Vec::new();
    let mut answer = answer;
    while let Ok(Some(chunk)) = answer.chunk().await {
        body.extend_from_slice(&chunk);
        if body.len() > 16 * 1024 {
            break;
        }
    }
    let body = String::from_utf8_lossy(&body);
    let inside = |name: &str| {
        let (_, rest) = body.split_once(&format!("<{name}>"))?;
        let text = rest.split('<').next()?.lines().next()?.trim();
        Some(text.chars().take(200).collect::<String>()).filter(|t| !t.is_empty())
    };
    let why = [inside("Code"), inside("Message")];
    let why: Vec<String> = why.into_iter().flatten().collect();
    if why.is_empty() {
        bail!("could not {what}: HTTP {status}");
    }
    bail!(
        "could not {what}: {} (HTTP {})",
        why.join(": "),
        status.as_u16()
    );
}

/// The headers of a request to S3 with a signature over all of them (AWS Signature Version 4).
fn signed_for_s3(
    (method, host, path): (&str, &str, &str),
    query: &str,
    mut headers: Vec<(&'static str, String)>,
    body: &[u8],
    region: &str,
    keys: &AwsKeys,
    now: DateTime<Utc>,
) -> Vec<(&'static str, String)> {
    let time = now.format("%Y%m%dT%H%M%SZ").to_string();
    let day = now.format("%Y%m%d").to_string();
    let body = sha256_hex_bytes(body);
    headers.push(("host", host.to_string()));
    headers.push(("x-amz-content-sha256", body.clone()));
    headers.push(("x-amz-date", time.clone()));
    let session = keys.session.clone();
    headers.extend(session.map(|token| ("x-amz-security-token", token)));
    headers.sort();
    let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let names = names.join(";");
    let lines = headers.iter().map(|(n, v)| format!("{n}:{}\n", v.trim()));
    let lines: String = lines.collect();
    let request = format!("{method}\n{path}\n{query}\n{lines}\n{names}\n{body}");
    let scope = format!("{day}/{region}/s3/aws4_request");
    let request = sha256_hex_bytes(request.as_bytes());
    let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{request}");
    let mut key = format!("AWS4{}", keys.secret).into_bytes();
    for part in [day.as_str(), region, "s3", "aws4_request"] {
        key = hmac_sha256_raw(&key, part.as_bytes()).to_vec();
    }
    let signature = hex::encode(hmac_sha256_raw(&key, to_sign.as_bytes()));
    headers.retain(|(name, _)| *name != "host");
    headers.push((
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            keys.id
        ),
    ));
    headers
}

/// The `Authorization` header of a request to Azure with the key of the storage account.
fn signed_for_azure(
    (method, path): (&str, &str),
    query: &[(&'static str, String)],
    headers: &[(&'static str, String)],
    length: usize,
    account: &str,
    key: &[u8],
) -> String {
    let header = |wanted: &str| {
        let found = headers.iter().find(|(name, _)| *name == wanted);
        found.map_or("", |(_, value)| value.trim())
    };
    let length = Some(length).filter(|&n| n > 0).map(|n| n.to_string());
    let mut special: Vec<_> = headers
        .iter()
        .filter(|(n, _)| n.starts_with("x-ms-"))
        .collect();
    special.sort();
    let special = special.iter().map(|(n, v)| format!("{n}:{}\n", v.trim()));
    let special: String = special.collect();
    let mut query = query.to_vec();
    query.sort();
    let query: String = query.iter().map(|(n, v)| format!("\n{n}:{v}")).collect();
    let to_sign = format!(
        "{method}\n\n\n{}\n{}\n{}\n\n\n{}\n\n\n\n{special}/{account}{path}{query}",
        length.unwrap_or_default(),
        header("content-md5"),
        header("content-type"),
        header("if-match"),
    );
    let signature = hmac_sha256_raw(key, to_sign.as_bytes());
    format!("SharedKey {account}:{}", STANDARD.encode(signature))
}

/// The access key of the settings, or that of the role that AWS gave to this server or container.
async fn aws_keys(http: &Client, cfg: &MftEndpointConfig) -> Result<AwsKeys> {
    match (given(&cfg.username_or_client_id), resolve_mft_secret(cfg)?) {
        (Some(id), Some(secret)) => Ok(AwsKeys {
            id: id.to_string(),
            secret,
            session: None,
        }),
        (None, None) => {
            let host = check_endpoint("S3 endpoint", &cfg.endpoint, true)?;
            let is_aws = [".amazonaws.com", ".amazonaws.com.cn"]
                .iter()
                .any(|end| host.ends_with(end));
            if !is_aws && !is_this_machine(&host) {
                bail!("'{host}' is not Amazon S3, so it needs an access key ID and a secret");
            }
            role_keys(http).await
        }
        (Some(_), None) => bail!("the variable with the secret for the access key is missing"),
        (None, Some(_)) => bail!("the access key ID is missing"),
    }
}

/// Keys for the role of the container, or else the server, that Gantry runs on.
async fn role_keys(http: &Client) -> Result<AwsKeys> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let relative = var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
    let url = relative.map(|path| format!("http://169.254.170.2{path}"));
    let answer = if let Some(url) = url.or_else(|| var("AWS_CONTAINER_CREDENTIALS_FULL_URI")) {
        let mut request = http.get(url).timeout(QUICK);
        let token = match var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            Some(path) => Some(tokio::fs::read_to_string(path).await?),
            None => var("AWS_CONTAINER_AUTHORIZATION_TOKEN"),
        };
        if let Some(token) = token {
            request = request.header("authorization", token.trim());
        }
        let answer = request.send().await;
        answer.context("the role of this container could not be asked for")?
    } else {
        let about = std::env::var("AWS_EC2_METADATA_SERVICE_ENDPOINT");
        let about = about.unwrap_or_else(|_| "http://169.254.169.254".to_string());
        let about = about.trim_end_matches('/');
        let none = "there is no access key, and this server has no role in AWS";
        let token = http
            .put(format!("{about}/latest/api/token"))
            .header("x-aws-ec2-metadata-token-ttl-seconds", "300")
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .context(none)?;
        let token = token.error_for_status().context(none)?.text().await?;
        let ask = |path: String| {
            let request = http.get(format!("{about}/latest/meta-data/iam/{path}"));
            request
                .header("x-aws-ec2-metadata-token", token.trim())
                .timeout(Duration::from_secs(3))
                .send()
        };
        let role = ask("security-credentials/".to_string())
            .await
            .context(none)?;
        let role = role.error_for_status().context(none)?.text().await?;
        let role = role.lines().next().unwrap_or_default().trim().to_string();
        ask(format!(
            "security-credentials/{}",
            uri_encode_aws(&role, true)
        ))
        .await?
    };
    let answer: Value = answer.error_for_status()?.json().await?;
    let field = |name: &str| {
        let value = answer[name].as_str().filter(|v| !v.is_empty());
        value
            .map(str::to_string)
            .with_context(|| format!("AWS gave no {name} for the role"))
    };
    Ok(AwsKeys {
        id: field("AccessKeyId")?,
        secret: field("SecretAccessKey")?,
        session: Some(field("Token")?),
    })
}

const AZURE_IDENTITY_URL: &str =
    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/";

/// Whoever gets the token of an identity can use everything that the identity may.
fn ensure_azure_host(host: &str) -> Result<()> {
    const AZURE: [&str; 4] = [
        ".blob.core.windows.net",
        ".blob.core.usgovcloudapi.net",
        ".blob.core.chinacloudapi.cn",
        ".blob.storage.azure.net",
    ];
    if AZURE.iter().any(|end| host.ends_with(end)) || is_this_machine(host) {
        return Ok(());
    }
    bail!("'{host}' is not Azure Blob Storage, so the token of the managed identity is not sent there");
}

/// With a secret, that is a token, a SAS, or the key of the account. Without one, the managed
/// identity of this server is used.
async fn azure_login(http: &Client, cfg: &MftEndpointConfig) -> Result<AzureLogin> {
    let host = check_endpoint("AzureBlob endpoint", &cfg.endpoint, true)?;
    if let Some(secret) = resolve_mft_secret(cfg)? {
        let secret = secret.trim();
        if let Some(token) = secret.strip_prefix("Bearer ") {
            return Ok(AzureLogin::Bearer(token.trim().to_string()));
        }
        if secret.contains("sv=") && secret.contains("sig=") {
            let signature = secret.trim_start_matches('?').to_string();
            return Ok(AzureLogin::Sas(signature));
        }
        let key = STANDARD
            .decode(secret)
            .context("the key of the storage account must be base64")?;
        let account = given(&cfg.username_or_client_id)
            .or_else(|| host.split('.').next())
            .unwrap_or_default();
        return Ok(AzureLogin::Key {
            account: account.to_string(),
            key,
        });
    }
    ensure_azure_host(&host)?;
    let mut url = given(&cfg.token_endpoint)
        .unwrap_or(AZURE_IDENTITY_URL)
        .to_string();
    if let Some(client) = given(&cfg.username_or_client_id) {
        let and = if url.contains('?') { '&' } else { '?' };
        url = format!("{url}{and}client_id={}", uri_encode_aws(client, true));
    }
    let answer = http
        .get(&url)
        .header("Metadata", "true")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .context("there is no secret, and this server has no managed identity in Azure")?;
    let answer: Value = accepted(answer, "get a token for the managed identity")
        .await?
        .json()
        .await?;
    let token = answer["access_token"].as_str().filter(|t| !t.is_empty());
    let token = token.ok_or_else(|| anyhow!("Azure gave no token for the managed identity"))?;
    Ok(AzureLogin::Bearer(token.to_string()))
}

const S3_LISTING: ListingNames = ListingNames {
    item: "Contents",
    key: "Key",
    size: "Size",
    next_page: "NextContinuationToken",
};
const AZURE_LISTING: ListingNames = ListingNames {
    item: "Blob",
    key: "Name",
    size: "Content-Length",
    next_page: "NextMarker",
};

/// What the elements of a listing are called.
struct ListingNames {
    item: &'static str,
    key: &'static str,
    size: &'static str,
    next_page: &'static str,
}

/// Read an object-store listing.
///
/// Text and entity references arrive as separate events, so values are accumulated rather than
/// overwritten: `R&amp;D.pdf` must yield `R&D.pdf`, never `D.pdf`. A malformed listing is an
/// error, because a partial one could name the wrong object.
fn parse_listing(xml: &str, tags: &ListingNames) -> Result<ObjectPage> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut in_item = false;
    let mut text = String::new();
    let mut key = String::new();
    let mut key_is_encoded = false;
    let mut size: Option<u64> = None;
    let mut version = String::new();
    let mut etag = None;
    let mut next_page = None;
    let mut out = Vec::new();
    loop {
        match reader
            .read_event()
            .context("malformed object listing XML")?
        {
            Event::Start(e) => {
                text.clear();
                let name = e.local_name();
                let name: &str = name.as_ref();
                if name == tags.item {
                    in_item = true;
                    key.clear();
                    key_is_encoded = false;
                    size = None;
                    version.clear();
                    etag = None;
                } else if in_item && name == tags.key {
                    key_is_encoded = e.attributes().flatten().any(|a| {
                        let k: &str = a.key.as_ref();
                        let v: &str = a.value.as_ref();
                        k == "Encoded" && v == "true"
                    });
                }
            }
            Event::Text(e) => text.push_str(&e.xml_content(XmlVersion::default())),
            Event::GeneralRef(r) => {
                let name: &str = r.as_ref();
                match r.resolve_char_ref().context("bad character reference")? {
                    Some(ch) => text.push(ch),
                    None => text.push_str(
                        quick_xml::escape::resolve_predefined_entity(name)
                            .ok_or_else(|| anyhow::anyhow!("unknown entity '&{name};'"))?,
                    ),
                }
            }
            Event::End(e) => {
                let name = e.local_name();
                let name: &str = name.as_ref();
                if name == tags.item {
                    in_item = false;
                    let mut remote_key = std::mem::take(&mut key);
                    if key_is_encoded {
                        remote_key = percent_decode_utf8(&remote_key)?;
                    }
                    // Folders are empty objects. Anything else with such a name holds something.
                    let is_folder = remote_key.ends_with('/') && size.is_none_or(|n| n == 0);
                    if !remote_key.is_empty() && !is_folder {
                        out.push(RemoteMftObject {
                            filename: sanitize_leaf_filename(&remote_key),
                            remote_key,
                            size,
                            version: std::mem::take(&mut version),
                            etag: etag.take(),
                        });
                    }
                } else if in_item && name == tags.key {
                    key = std::mem::take(&mut text);
                } else if in_item && name == tags.size {
                    size = text.trim().parse().ok();
                } else if in_item
                    && matches!(name, "ETag" | "Etag" | "LastModified" | "Last-Modified")
                {
                    version.push_str(text.trim());
                    version.push(';');
                    if name.eq_ignore_ascii_case("etag") {
                        etag = Some(text.trim().to_string()).filter(|t| !t.is_empty());
                    }
                } else if !in_item && name == tags.next_page {
                    next_page = Some(std::mem::take(&mut text));
                }
            }
            Event::Eof => {
                if in_item {
                    bail!("object listing XML ended inside <{}>", tags.item);
                }
                break;
            }
            _ => {}
        }
    }
    Ok((out, next_page.filter(|t| !t.is_empty())))
}

fn percent_decode_utf8(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw
                .get(i + 1..i + 3)
                .ok_or_else(|| anyhow::anyhow!("truncated percent-encoding in object name"))?;
            out.push(u8::from_str_radix(hex, 16).context("bad percent-encoding in object name")?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("object name is not valid UTF-8")
}

/// Both clouds write tags in the same way.
fn parse_tags(xml: &str) -> Result<Tags> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let (mut text, mut name, mut value) = (String::new(), String::new(), String::new());
    let mut tags = Vec::new();
    loop {
        match reader.read_event().context("the tags are not XML")? {
            Event::Start(_) => text.clear(),
            Event::Text(e) => text.push_str(&e.xml_content(XmlVersion::default())),
            Event::GeneralRef(e) => match e.resolve_char_ref()? {
                Some(c) => text.push(c),
                None => {
                    let known = quick_xml::escape::resolve_predefined_entity(e.as_ref());
                    text.push_str(known.context("the tags have an unknown entity")?);
                }
            },
            Event::End(e) => match e.local_name().as_ref() {
                "Key" => name = std::mem::take(&mut text),
                "Value" => value = std::mem::take(&mut text),
                "Tag" => tags.push((std::mem::take(&mut name), std::mem::take(&mut value))),
                _ => {}
            },
            Event::Eof => return Ok(tags),
            _ => {}
        }
    }
}

fn parse_http_endpoint(raw: &str) -> Result<(String, String, String)> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        bail!("HTTP endpoint must start with http:// or https://");
    };
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    if host.trim().is_empty() {
        bail!("HTTP endpoint missing host");
    }
    Ok((scheme.to_string(), host.trim().to_string(), path))
}

/// Resolve outbound Azure Blob `(base_url, container, blob_key)` supporting both:
/// - Cross-account HACE URL: `https://<high-account>.blob.core.windows.net/<container>[/<prefix>]`
/// - Same-account prefix: `<prefix>` (writes into `cfg.bucket_or_drive`)
pub fn resolve_azure_outbound_target(
    cfg: &MftEndpointConfig,
    out_target: &str,
    out_name: &str,
) -> Result<(String, String, String)> {
    let trimmed = out_target.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let (scheme, host, path) = parse_http_endpoint(trimmed)?;
        let path_clean = path.trim_matches('/');
        let (container, prefix) = match path_clean.split_once('/') {
            Some((c, p)) => (c.trim(), p.trim_matches('/')),
            None => (path_clean, ""),
        };
        if container.is_empty() {
            bail!("AzureBlob cross-account remote_outbound_path must include a container name");
        }
        let key = if prefix.is_empty() {
            out_name.to_string()
        } else {
            format!("{prefix}/{out_name}")
        };
        Ok((format!("{scheme}://{host}"), container.to_string(), key))
    } else {
        let container = cfg
            .bucket_or_drive
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("AzureBlob container name required"))?;
        let base = cfg.endpoint.trim().trim_end_matches('/').to_string();
        let prefix = trimmed.trim_matches('/');
        let key = if prefix.is_empty() {
            out_name.to_string()
        } else {
            format!("{prefix}/{out_name}")
        };
        Ok((base, container.to_string(), key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(session: Option<&str>) -> AwsKeys {
        AwsKeys {
            id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            session: session.map(str::to_string),
        }
    }

    /// The examples in the documentation of Signature Version 4 for S3.
    #[test]
    fn requests_to_s3_are_signed_as_aws_does() {
        let now = DateTime::parse_from_rfc3339("2013-05-24T00:00:00Z").unwrap();
        let sign = |path, query: &str, headers| {
            let what = ("GET", "examplebucket.s3.amazonaws.com", path);
            let now = now.with_timezone(&Utc);
            let signed = signed_for_s3(what, query, headers, b"", "us-east-1", &keys(None), now);
            signed.last().unwrap().1.clone()
        };
        let range = vec![("range", "bytes=0-9".to_string())];
        assert_eq!(
            sign("/test.txt", "", range),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert!(sign("/", "lifecycle=", Vec::new()).ends_with(
            "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        ));
        assert!(sign("/", "max-keys=2&prefix=J", Vec::new()).ends_with(
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        ));
    }

    #[test]
    fn the_token_of_a_role_is_signed_too() {
        let what = ("GET", "s3.example.com", "/b");
        let keys = keys(Some("the-token"));
        let headers = signed_for_s3(what, "", Vec::new(), b"", "r", &keys, Utc::now());
        let value = |name| headers.iter().find(|(n, _)| *n == name).map(|(_, v)| v);
        assert_eq!(value("x-amz-security-token").unwrap(), "the-token");
        let names = "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,";
        assert!(value("authorization").unwrap().contains(names));
        assert!(value("host").is_none());
    }

    #[test]
    fn listings_are_read() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
          <Contents><Key>inbound/</Key><Size>0</Size></Contents>
          <Contents><Key>inbound/report.pdf</Key><ETag>&quot;abc&quot;</ETag><Size>1234</Size></Contents>
          <Contents><Key>inbound/hides/</Key><Size>56</Size></Contents>
          <Contents><Key>inbound/R&amp;D &#233;.pdf</Key><Size>7</Size></Contents>
          <NextContinuationToken>tok/en==</NextContinuationToken>
        </ListBucketResult>"#;
        let (items, next) = parse_listing(xml, &S3_LISTING).unwrap();
        assert_eq!(next.as_deref(), Some("tok/en=="));
        let names: Vec<&str> = items.iter().map(|i| i.remote_key.as_str()).collect();
        assert_eq!(
            names,
            ["inbound/report.pdf", "inbound/hides/", "inbound/R&D é.pdf"]
        );
        assert_eq!(items[0].version, "\"abc\";");
        assert_eq!(items[0].filename, "report.pdf");
        assert_eq!(items[0].size, Some(1234));

        let xml = r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>
            <Blob><Name>drop/report.pdf</Name><Properties><Content-Length>2048</Content-Length></Properties></Blob>
            <Blob><Name>drop/</Name><Properties><Content-Length>0</Content-Length></Properties></Blob>
            <Blob><Name Encoded="true">a%26b.txt</Name></Blob>
          </Blobs><NextMarker/></EnumerationResults>"#;
        let (items, next) = parse_listing(xml, &AZURE_LISTING).unwrap();
        assert_eq!((items.len(), next), (2, None));
        assert_eq!(items[0].size, Some(2048));
        assert_eq!(items[1].remote_key, "a&b.txt");
        assert!(parse_listing("<R><Contents><Key>a", &S3_LISTING).is_err());
        assert!(ensure_plain_object_key("a/../b").is_err());
    }

    #[test]
    fn tags_are_read() {
        let xml = "<Tagging><TagSet><Tag><Key>team</Key><Value>R&amp;D</Value></Tag>\
                   <Tag><Key>empty</Key><Value></Value></Tag></TagSet></Tagging>";
        let expected = [("team", "R&D"), ("empty", "")];
        let expected = expected.map(|(n, v)| (n.to_string(), v.to_string()));
        assert_eq!(parse_tags(xml).unwrap(), expected);
        assert!(parse_tags("<Tags><TagSet/></Tags>").unwrap().is_empty());
        assert!(parse_tags("<Tags><TagSet>").is_ok_and(|t| t.is_empty()));
    }

    #[test]
    fn the_token_of_an_identity_stays_with_microsoft() {
        for host in [
            "acct.blob.core.windows.net",
            "acct.z13.blob.storage.azure.net",
            "127.0.0.1",
        ] {
            assert!(ensure_azure_host(host).is_ok(), "{host}");
        }
        for host in [
            "blob.core.windows.net.example.org",
            "example.org",
            "10.0.0.5",
        ] {
            assert!(ensure_azure_host(host).is_err(), "{host}");
        }
    }
}
