use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy};
use gantry_store::Storage;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::MAX_BODY_SIZE_BYTES;

const ICAP_ISTAG: &str = "\"GANTRY-0.1.0\"";
const ICAP_SERVICE: &str = "Gantry CDR ICAP 0.1.0";
const ICAP_MAX_CONNECTIONS: usize = 100;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Atomic runtime counters for the built-in RFC 3507 ICAP server.
#[derive(Debug, Default)]
pub struct IcapMetrics {
    pub requests_total: AtomicU64,
    pub clean_count: AtomicU64,
    pub sanitised_count: AtomicU64,
    pub disallowed_count: AtomicU64,
    pub errors_count: AtomicU64,
}

impl IcapMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(
        &self,
        enabled: bool,
        bind: Option<String>,
        default_policy: String,
    ) -> IcapStatus {
        IcapStatus {
            enabled,
            bind,
            requests_total: self.requests_total.load(Ordering::Relaxed),
            clean_count: self.clean_count.load(Ordering::Relaxed),
            sanitised_count: self.sanitised_count.load(Ordering::Relaxed),
            disallowed_count: self.disallowed_count.load(Ordering::Relaxed),
            errors_count: self.errors_count.load(Ordering::Relaxed),
            default_policy,
        }
    }
}

/// Public JSON status snapshot returned by `GET /api/v4/system/icap/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcapStatus {
    pub enabled: bool,
    pub bind: Option<String>,
    pub requests_total: u64,
    pub clean_count: u64,
    pub sanitised_count: u64,
    pub disallowed_count: u64,
    pub errors_count: u64,
    pub default_policy: String,
}

/// Start the pure-Rust RFC 3507 ICAP CDR server on `listener` until `shutdown` resolves.
pub async fn serve_icap<F>(
    listener: TcpListener,
    storage: Arc<Storage>,
    metrics: Arc<IcapMetrics>,
    default_policy: String,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_icap_with_sandbox(listener, storage, metrics, default_policy, false, shutdown).await
}

/// Start the pure-Rust RFC 3507 ICAP CDR server with configurable out-of-process CDR worker isolation.
pub async fn serve_icap_with_sandbox<F>(
    listener: TcpListener,
    storage: Arc<Storage>,
    metrics: Arc<IcapMetrics>,
    default_policy: String,
    cdr_sandbox: bool,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    let semaphore = Arc::new(Semaphore::new(ICAP_MAX_CONNECTIONS));
    let default_policy = Arc::new(default_policy);

    info!(
        bind = %local_addr,
        default_policy = %default_policy,
        cdr_sandbox,
        max_connections = ICAP_MAX_CONNECTIONS,
        "Gantry RFC 3507 ICAP CDR server listening"
    );

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!(bind = %local_addr, "ICAP server received shutdown signal");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "ICAP accept error");
                        metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };

                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        warn!(peer = %peer, "ICAP connection rejected: max connections reached");
                        metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                        let mut s = stream;
                        let _ = s.write_all(
                            b"ICAP/1.0 503 Service Unavailable\r\nISTag: \"GANTRY-0.1.0\"\r\nEncapsulated: null-body=0\r\n\r\n",
                        ).await;
                        continue;
                    }
                };

                let storage = storage.clone();
                let metrics = metrics.clone();
                let default_policy = default_policy.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_connection(
                        stream,
                        storage,
                        metrics.clone(),
                        &default_policy,
                        cdr_sandbox,
                    )
                    .await
                    {
                        debug!(peer = %peer, error = %err, "ICAP connection closed with error");
                    }
                });
            }
        }
    }

    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    storage: Arc<Storage>,
    metrics: Arc<IcapMetrics>,
    default_policy: &str,
    cdr_sandbox: bool,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        let header_block =
            match tokio::time::timeout(IDLE_READ_TIMEOUT, read_header_block(&mut reader)).await {
                Ok(Ok(Some(block))) => block,
                Ok(Ok(None)) => return Ok(()), // Clean EOF
                Ok(Err(err)) => {
                    metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                    let _ = write_simple_icap_error(&mut write_half, "400 Bad Request").await;
                    return Err(err);
                }
                Err(_) => return Ok(()), // Idle timeout on keep-alive connection
            };

        let parsed = match parse_icap_request_headers(&header_block) {
            Ok(req) => req,
            Err(err) => {
                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                let _ = write_simple_icap_error(&mut write_half, "400 Bad Request").await;
                return Err(err);
            }
        };

        metrics.requests_total.fetch_add(1, Ordering::Relaxed);

        let should_close = parsed
            .headers
            .get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"));

        match parsed.method.as_str() {
            "OPTIONS" => {
                let resp = format!(
                    "ICAP/1.0 200 OK\r\n\
                     Methods: RESPMOD, REQMOD\r\n\
                     Service: {ICAP_SERVICE}\r\n\
                     ISTag: {ICAP_ISTAG}\r\n\
                     Max-Connections: {ICAP_MAX_CONNECTIONS}\r\n\
                     Options-TTL: 3600\r\n\
                     Allow: 204\r\n\
                     Preview: 0\r\n\
                     Transfer-Complete: *\r\n\
                     Encapsulated: null-body=0\r\n\
                     \r\n"
                );
                write_half.write_all(resp.as_bytes()).await?;
                write_half.flush().await?;
            }
            "RESPMOD" | "REQMOD" => {
                let is_respmod = parsed.method == "RESPMOD";
                let encapsulated = match tokio::time::timeout(
                    IDLE_READ_TIMEOUT,
                    read_encapsulated_payload(
                        &mut reader,
                        &mut write_half,
                        &parsed.headers,
                        is_respmod,
                    ),
                )
                .await
                {
                    Ok(Ok(enc)) => enc,
                    Ok(Err(err)) => {
                        metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                        let _ = write_simple_icap_error(&mut write_half, "400 Bad Request").await;
                        return Err(err);
                    }
                    Err(_) => {
                        metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                        let _ =
                            write_simple_icap_error(&mut write_half, "408 Request Timeout").await;
                        anyhow::bail!("ICAP encapsulated payload read timed out");
                    }
                };

                let explicit_policy = extract_policy_param(&parsed.uri);
                let (policy_name, is_explicit_policy) = match explicit_policy {
                    Some(p) => (p, true),
                    None => (default_policy.to_string(), false),
                };

                tokio::time::timeout(
                    IDLE_READ_TIMEOUT,
                    handle_mod_request(
                        &mut write_half,
                        &storage,
                        &metrics,
                        &parsed,
                        encapsulated,
                        &policy_name,
                        is_explicit_policy,
                        is_respmod,
                        cdr_sandbox,
                    ),
                )
                .await
                .map_err(|_| anyhow::anyhow!("ICAP mod response timed out"))??;
            }
            other => {
                warn!(method = %other, "Unsupported ICAP method");
                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                write_simple_icap_error(&mut write_half, "405 Method Not Allowed").await?;
            }
        }

        if should_close {
            return Ok(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mod_request<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    storage: &Arc<Storage>,
    metrics: &Arc<IcapMetrics>,
    parsed: &ParsedIcapRequest,
    encapsulated: EncapsulatedPayload,
    policy_name: &str,
    is_explicit_policy: bool,
    is_respmod: bool,
    cdr_sandbox: bool,
) -> anyhow::Result<()> {
    let allow_204 = parsed.allow_204();
    let target_hdr_tag = if is_respmod { "res-hdr" } else { "req-hdr" };
    let target_body_tag = if is_respmod { "res-body" } else { "req-body" };
    let target_hdr_bytes = if is_respmod {
        encapsulated.res_hdr.as_deref()
    } else {
        encapsulated.req_hdr.as_deref()
    };

    // If there is no encapsulated body (null-body) or empty body, pass through as clean.
    let Some(body) = encapsulated.body else {
        metrics.clean_count.fetch_add(1, Ordering::Relaxed);
        let default_src = if policy_name.eq_ignore_ascii_case("default") {
            "default"
        } else {
            "named"
        };
        if allow_204 {
            write_204(writer, "passthrough", policy_name, default_src, 0).await?;
        } else {
            let hdr = target_hdr_bytes.unwrap_or_default();
            let resp = format!(
                "ICAP/1.0 200 OK\r\n\
                 ISTag: {ICAP_ISTAG}\r\n\
                 X-Gantry-CDR-Outcome: clean\r\n\
                 X-Gantry-CDR-Policy: {}\r\n\
                 X-Applied-Policy: {} ({default_src})\r\n\
                 X-Gantry-Result-Code: 0\r\n\
                 Encapsulated: {target_hdr_tag}=0, null-body={}\r\n\
                 \r\n",
                sanitize_header_value(policy_name),
                sanitize_header_value(policy_name),
                hdr.len()
            );
            writer.write_all(resp.as_bytes()).await?;
            writer.write_all(hdr).await?;
            writer.flush().await?;
        }
        return Ok(());
    };

    if body.is_empty() {
        metrics.clean_count.fetch_add(1, Ordering::Relaxed);
        let default_src = if policy_name.eq_ignore_ascii_case("default") {
            "default"
        } else {
            "named"
        };
        if allow_204 {
            write_204(writer, "passthrough", policy_name, default_src, 0).await?;
        } else {
            let hdr = target_hdr_bytes.unwrap_or_default();
            let resp = format!(
                "ICAP/1.0 200 OK\r\n\
                 ISTag: {ICAP_ISTAG}\r\n\
                 X-Gantry-CDR-Outcome: clean\r\n\
                 X-Gantry-CDR-Policy: {}\r\n\
                 X-Applied-Policy: {} ({default_src})\r\n\
                 X-Gantry-Result-Code: 0\r\n\
                 Encapsulated: {target_hdr_tag}=0, {target_body_tag}={}\r\n\
                 \r\n",
                sanitize_header_value(policy_name),
                sanitize_header_value(policy_name),
                hdr.len()
            );
            writer.write_all(resp.as_bytes()).await?;
            writer.write_all(hdr).await?;
            writer.write_all(b"0\r\n\r\n").await?;
            writer.flush().await?;
        }
        return Ok(());
    }

    let (policy, policy_source): (CdrPolicy, &'static str) =
        match storage.db.get_cdr_policy(policy_name).ok().flatten() {
            Some(found) => {
                let src = if policy_name.eq_ignore_ascii_case("default") {
                    "default"
                } else {
                    "named"
                };
                (found, src)
            }
            None if is_explicit_policy => {
                // Fail closed when a caller explicitly specifies an unknown `?policy=` name
                // so a strict gateway can never be downgraded to `preset_default`.
                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                write_simple_icap_error(writer, "404 Service Not Found").await?;
                return Ok(());
            }
            None => (CdrPolicy::preset_default(), "fallback"),
        };

    let filename = infer_filename_from_http(
        encapsulated.req_hdr.as_deref(),
        encapsulated.res_hdr.as_deref(),
    );

    let ident = gantry_identify::identify_bytes_with_name(&body, Some(&filename));
    let cdr_res = crate::cdr_sandbox::protect_bytes_with_isolation(
        body.clone(),
        ident.file_type,
        filename.clone(),
        policy.clone(),
        cdr_sandbox,
    )
    .await;

    let (mut report, sanitized_opt) = match cdr_res {
        Ok(res) => res,
        Err(err) => {
            metrics.errors_count.fetch_add(1, Ordering::Relaxed);
            warn!(error = %err, "ICAP CDR worker task panicked");
            write_simple_icap_error(writer, "500 Internal Server Error").await?;
            return Ok(());
        }
    };
    report.applied_policy_source = policy_source.to_string();

    let applied_policy_hdr = format!(
        "{} ({})",
        sanitize_header_value(&report.policy_name),
        sanitize_header_value(&report.applied_policy_source)
    );

    match report.outcome {
        CdrOutcome::Clean | CdrOutcome::Unsupported => {
            metrics.clean_count.fetch_add(1, Ordering::Relaxed);
            if allow_204 {
                write_204(
                    writer,
                    &report.engine,
                    &report.policy_name,
                    &report.applied_policy_source,
                    report.result_code,
                )
                .await?;
            } else {
                let hdr = target_hdr_bytes.unwrap_or_else(|| {
                    if is_respmod {
                        b"HTTP/1.1 200 OK\r\n\r\n".as_slice()
                    } else {
                        b"POST / HTTP/1.1\r\n\r\n".as_slice()
                    }
                });
                let icap_hdr = format!(
                    "ICAP/1.0 200 OK\r\n\
                     ISTag: {ICAP_ISTAG}\r\n\
                     X-Gantry-CDR-Outcome: clean\r\n\
                     X-Gantry-CDR-Engine: {}\r\n\
                     X-Gantry-CDR-Policy: {}\r\n\
                     X-Applied-Policy: {applied_policy_hdr}\r\n\
                     X-Gantry-Result-Code: {}\r\n\
                     Encapsulated: {target_hdr_tag}=0, {target_body_tag}={}\r\n\
                     \r\n",
                    sanitize_header_value(&report.engine),
                    sanitize_header_value(&report.policy_name),
                    report.result_code,
                    hdr.len()
                );
                writer.write_all(icap_hdr.as_bytes()).await?;
                writer.write_all(hdr).await?;
                write_icap_chunked_body(writer, &body).await?;
                writer.flush().await?;
            }
        }
        CdrOutcome::Sanitised => {
            metrics.sanitised_count.fetch_add(1, Ordering::Relaxed);
            let rebuilt = sanitized_opt.unwrap_or(body);
            let sanitised_count = report.sanitisation_items.len();

            let base_hdr = target_hdr_bytes.unwrap_or_else(|| {
                if is_respmod {
                    b"HTTP/1.1 200 OK\r\n\r\n".as_slice()
                } else {
                    b"POST / HTTP/1.1\r\n\r\n".as_slice()
                }
            });
            let rewritten_hdr = rewrite_http_headers(base_hdr, rebuilt.len(), &report);

            let icap_hdr = format!(
                "ICAP/1.0 200 OK\r\n\
                 ISTag: {ICAP_ISTAG}\r\n\
                 X-Gantry-CDR-Outcome: sanitised\r\n\
                 X-Gantry-CDR-Engine: {}\r\n\
                 X-Gantry-CDR-Policy: {}\r\n\
                 X-Applied-Policy: {applied_policy_hdr}\r\n\
                 X-Gantry-Result-Code: {}\r\n\
                 X-Gantry-CDR-Sanitised-Count: {sanitised_count}\r\n\
                 Encapsulated: {target_hdr_tag}=0, {target_body_tag}={}\r\n\
                 \r\n",
                sanitize_header_value(&report.engine),
                sanitize_header_value(&report.policy_name),
                report.result_code,
                rewritten_hdr.len()
            );

            writer.write_all(icap_hdr.as_bytes()).await?;
            writer.write_all(&rewritten_hdr).await?;
            write_icap_chunked_body(writer, &rebuilt).await?;
            writer.flush().await?;
        }
        CdrOutcome::Disallowed => {
            metrics.disallowed_count.fetch_add(1, Ordering::Relaxed);

            let reasons: Vec<serde_json::Value> = report
                .issue_items
                .iter()
                .map(|item| {
                    json!({
                        "item_id": item.item_id,
                        "code": item.code,
                        "category": item.category,
                        "location": item.location,
                        "description": item.description,
                        "risk_level": item.risk_level,
                        "instance_count": item.instance_count,
                    })
                })
                .collect();

            let block_payload = json!({
                "blocked": true,
                "message": format!(
                    "File '{}' was blocked by Gantry CDR policy '{}'",
                    report.original_filename, report.policy_name
                ),
                "outcome": "disallowed",
                "result_code": report.result_code,
                "result_label": report.result_label,
                "policy": report.policy_name,
                "applied_policy_source": report.applied_policy_source,
                "engine": report.engine,
                "filename": report.original_filename,
                "issues": reasons,
            });
            let block_body =
                serde_json::to_vec_pretty(&block_payload).unwrap_or_else(|_| b"{}".to_vec());

            let http_403_hdr = format!(
                "HTTP/1.1 403 Forbidden\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 X-Gantry-CDR-Outcome: disallowed\r\n\
                 X-Gantry-CDR-Engine: {}\r\n\
                 X-Gantry-CDR-Policy: {}\r\n\
                 X-Applied-Policy: {applied_policy_hdr}\r\n\
                 X-Gantry-Result-Code: {}\r\n\
                 \r\n",
                block_body.len(),
                sanitize_header_value(&report.engine),
                sanitize_header_value(&report.policy_name),
                report.result_code,
            );

            let icap_hdr = format!(
                "ICAP/1.0 200 OK\r\n\
                 ISTag: {ICAP_ISTAG}\r\n\
                 X-Infection-Found: Type=0; Resolution=2; Threat=Gantry-Policy-Disallowed;\r\n\
                 X-Gantry-CDR-Outcome: disallowed\r\n\
                 X-Gantry-CDR-Engine: {}\r\n\
                 X-Gantry-CDR-Policy: {}\r\n\
                 X-Applied-Policy: {applied_policy_hdr}\r\n\
                 X-Gantry-Result-Code: {}\r\n\
                 Encapsulated: res-hdr=0, res-body={}\r\n\
                 \r\n",
                sanitize_header_value(&report.engine),
                sanitize_header_value(&report.policy_name),
                report.result_code,
                http_403_hdr.len(),
            );

            writer.write_all(icap_hdr.as_bytes()).await?;
            writer.write_all(http_403_hdr.as_bytes()).await?;
            write_icap_chunked_body(writer, &block_body).await?;
            writer.flush().await?;
        }
    }

    Ok(())
}

async fn write_204<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    engine: &str,
    policy_name: &str,
    policy_source: &str,
    result_code: u16,
) -> anyhow::Result<()> {
    let resp = format!(
        "ICAP/1.0 204 No Modifications Needed\r\n\
         ISTag: {ICAP_ISTAG}\r\n\
         X-Gantry-CDR-Outcome: clean\r\n\
         X-Gantry-CDR-Engine: {}\r\n\
         X-Gantry-CDR-Policy: {}\r\n\
         X-Applied-Policy: {} ({})\r\n\
         X-Gantry-Result-Code: {result_code}\r\n\
         Encapsulated: null-body=0\r\n\
         \r\n",
        sanitize_header_value(engine),
        sanitize_header_value(policy_name),
        sanitize_header_value(policy_name),
        sanitize_header_value(policy_source),
    );
    writer.write_all(resp.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_simple_icap_error<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: &str,
) -> anyhow::Result<()> {
    let resp = format!(
        "ICAP/1.0 {status}\r\n\
         ISTag: {ICAP_ISTAG}\r\n\
         Encapsulated: null-body=0\r\n\
         \r\n"
    );
    writer.write_all(resp.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_icap_chunked_body<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    body: &[u8],
) -> anyhow::Result<()> {
    if !body.is_empty() {
        let header = format!("{:x}\r\n", body.len());
        writer.write_all(header.as_bytes()).await?;
        writer.write_all(body).await?;
        writer.write_all(b"\r\n").await?;
    }
    writer.write_all(b"0\r\n\r\n").await?;
    Ok(())
}

/// Read lines until `\r\n\r\n` (empty line). Returns `Ok(None)` on clean EOF before any bytes.
async fn read_header_block<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            anyhow::bail!("Unexpected EOF while reading ICAP headers");
        }
        if buf.len() + n > MAX_HEADER_BLOCK_BYTES {
            anyhow::bail!("ICAP header block exceeds maximum size");
        }
        buf.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" {
            return Ok(Some(buf));
        }
    }
}

struct ParsedIcapRequest {
    method: String,
    uri: String,
    headers: BTreeMap<String, String>,
}

impl ParsedIcapRequest {
    fn allow_204(&self) -> bool {
        self.headers.get("allow").is_some_and(|val| {
            val.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("204"))
        })
    }
}

fn parse_icap_request_headers(raw: &[u8]) -> anyhow::Result<ParsedIcapRequest> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("Invalid UTF-8 in ICAP request headers"))?;
    let mut lines = text.lines();
    let request_line = lines
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Empty ICAP request line"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing ICAP method"))?
        .to_ascii_uppercase();
    let uri = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing ICAP URI"))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing ICAP version"))?;
    if !version.starts_with("ICAP/") {
        anyhow::bail!("Invalid ICAP protocol version: {version}");
    }

    let mut headers = BTreeMap::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }

    Ok(ParsedIcapRequest {
        method,
        uri,
        headers,
    })
}

struct EncapsulatedPayload {
    req_hdr: Option<Vec<u8>>,
    res_hdr: Option<Vec<u8>>,
    body: Option<Vec<u8>>,
}

fn parse_encapsulated_header(raw: &str) -> anyhow::Result<Vec<(String, usize)>> {
    let mut entries = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (name, offset_str) = trimmed
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("Malformed Encapsulated token: {trimmed}"))?;
        let offset: usize = offset_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid Encapsulated offset: {offset_str}"))?;
        entries.push((name.trim().to_ascii_lowercase(), offset));
    }
    entries.sort_by_key(|(_, off)| *off);
    Ok(entries)
}

async fn read_encapsulated_payload<R, W>(
    reader: &mut R,
    writer: &mut W,
    headers: &BTreeMap<String, String>,
    is_respmod: bool,
) -> anyhow::Result<EncapsulatedPayload>
where
    R: AsyncBufReadExt + AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let Some(enc_raw) = headers.get("encapsulated") else {
        return Ok(EncapsulatedPayload {
            req_hdr: None,
            res_hdr: None,
            body: None,
        });
    };

    let entries = parse_encapsulated_header(enc_raw)?;
    if entries.is_empty() {
        return Ok(EncapsulatedPayload {
            req_hdr: None,
            res_hdr: None,
            body: None,
        });
    }

    let mut req_hdr: Option<Vec<u8>> = None;
    let mut res_hdr: Option<Vec<u8>> = None;
    let mut has_body = false;

    for idx in 0..entries.len() {
        let (ref name, offset) = entries[idx];
        match name.as_str() {
            "req-hdr" | "res-hdr" => {
                let data = if let Some((_, next_offset)) = entries.get(idx + 1) {
                    if *next_offset < offset {
                        anyhow::bail!("Non-monotonic Encapsulated offsets");
                    }
                    let len = next_offset - offset;
                    if len > MAX_HEADER_BLOCK_BYTES {
                        anyhow::bail!("Encapsulated HTTP header block too large");
                    }
                    let mut buf = vec![0u8; len];
                    reader.read_exact(&mut buf).await?;
                    buf
                } else {
                    read_header_block(reader)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("Unexpected EOF in encapsulated header"))?
                };
                if name == "req-hdr" {
                    req_hdr = Some(data);
                } else {
                    res_hdr = Some(data);
                }
            }
            "res-body" if is_respmod => {
                has_body = true;
            }
            "req-body" if !is_respmod => {
                has_body = true;
            }
            "res-body" | "req-body" | "opt-body" => {
                has_body = true;
            }
            "null-body" => {
                has_body = false;
            }
            _ => {}
        }
    }

    let body = if has_body {
        let has_preview = headers.contains_key("preview");
        Some(read_icap_chunked_body(reader, writer, has_preview).await?)
    } else {
        None
    };

    Ok(EncapsulatedPayload {
        req_hdr,
        res_hdr,
        body,
    })
}

const MAX_ICAP_LINE_BYTES: usize = 4096;
const MAX_ICAP_EMPTY_LINES: usize = 16;

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> anyhow::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_len {
                anyhow::bail!("ICAP line exceeds maximum allowed length of {max_len} bytes");
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len() + len > max_len {
            anyhow::bail!("ICAP line exceeds maximum allowed length of {max_len} bytes");
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("Invalid UTF-8 in ICAP framing line"))
}

/// Read an RFC 3507 ICAP chunked body (`<hex>[;ieof]\r\n<bytes>\r\n...0\r\n\r\n`).
/// If the client sent a `Preview` header and the preview terminates with `0\r\n\r\n`
/// (without `; ieof`), sends `ICAP/1.0 100 Continue\r\n\r\n` and reads the remainder.
async fn read_icap_chunked_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    has_preview: bool,
) -> anyhow::Result<Vec<u8>>
where
    R: AsyncBufReadExt + AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut body = Vec::new();
    let mut continued = false;
    let mut consecutive_empty = 0usize;

    loop {
        let Some(size_line) = read_bounded_line(reader, MAX_ICAP_LINE_BYTES).await? else {
            anyhow::bail!("Unexpected EOF while reading ICAP chunk size");
        };
        let trimmed = size_line.trim();
        if trimmed.is_empty() {
            consecutive_empty += 1;
            if consecutive_empty > MAX_ICAP_EMPTY_LINES {
                anyhow::bail!("Too many consecutive empty lines in ICAP chunked body");
            }
            continue;
        }
        consecutive_empty = 0;

        let (hex_part, ext_part) = match trimmed.split_once(';') {
            Some((h, ext)) => (h.trim(), Some(ext.trim())),
            None => (trimmed, None),
        };
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| anyhow::anyhow!("Invalid ICAP chunk size '{hex_part}'"))?;
        let is_ieof = ext_part.is_some_and(|e| e.to_ascii_lowercase().contains("ieof"));

        if chunk_len == 0 {
            // Drain trailer lines (normally just a single `\r\n`), capped in count & length.
            let mut trailer_lines = 0usize;
            loop {
                let Some(trailer) = read_bounded_line(reader, MAX_ICAP_LINE_BYTES).await? else {
                    break;
                };
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                trailer_lines += 1;
                if trailer_lines > 64 {
                    anyhow::bail!("Too many ICAP chunk trailer lines");
                }
            }

            if has_preview && !is_ieof && !continued {
                writer.write_all(b"ICAP/1.0 100 Continue\r\n\r\n").await?;
                writer.flush().await?;
                continued = true;
                continue;
            }
            break;
        }

        if body.len().saturating_add(chunk_len) > MAX_BODY_SIZE_BYTES {
            anyhow::bail!("ICAP encapsulated body exceeds maximum allowed size");
        }

        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader.read_exact(&mut body[start..]).await?;

        // Consume the `\r\n` (or `\n`) trailing the chunk payload.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf[..1]).await?;
        if crlf[0] == b'\r' {
            reader.read_exact(&mut crlf[1..2]).await?;
        }
    }

    Ok(body)
}

fn extract_policy_param(uri: &str) -> Option<String> {
    let query = uri.split_once('?')?.1;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k.eq_ignore_ascii_case("policy") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(percent_decode_basic(trimmed));
            }
        }
    }
    None
}

fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn infer_filename_from_http(req_hdr: Option<&[u8]>, res_hdr: Option<&[u8]>) -> String {
    // 1. Check Content-Disposition in res-hdr or req-hdr
    for hdr in [res_hdr, req_hdr].into_iter().flatten() {
        if let Some(name) = extract_content_disposition_filename(hdr) {
            return name;
        }
    }

    // 2. Check request path in req-hdr (e.g. `GET /docs/report.docm HTTP/1.1`)
    if let Some(hdr) = req_hdr {
        let text = String::from_utf8_lossy(hdr);
        if let Some(first_line) = text.lines().next() {
            if let Some(target) = first_line.split_whitespace().nth(1) {
                let path = target.split('?').next().unwrap_or(target);
                if let Some(seg) = path.rsplit('/').next() {
                    let clean = seg.trim();
                    if !clean.is_empty() && clean.contains('.') {
                        return percent_decode_basic(clean);
                    }
                }
            }
        }
    }

    // 3. Infer extension from Content-Type header
    for hdr in [res_hdr, req_hdr].into_iter().flatten() {
        if let Some(ct) = extract_http_header(hdr, "content-type") {
            let mime = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let ext = match mime.as_str() {
                "text/html" | "application/xhtml+xml" => Some("html"),
                "image/svg+xml" => Some("svg"),
                "application/pdf" => Some("pdf"),
                "image/png" => Some("png"),
                "image/jpeg" => Some("jpg"),
                "application/zip" | "application/x-zip-compressed" => Some("zip"),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
                    Some("docx")
                }
                "application/vnd.ms-word.document.macroenabled.12" => Some("docm"),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => Some("xlsx"),
                "application/vnd.ms-excel.sheet.macroenabled.12" => Some("xlsm"),
                "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
                    Some("pptx")
                }
                "application/vnd.ms-powerpoint.presentation.macroenabled.12" => Some("pptm"),
                "text/plain" => Some("txt"),
                _ => None,
            };
            if let Some(e) = ext {
                return format!("payload.{e}");
            }
        }
    }

    "payload.bin".to_string()
}

fn extract_http_header(raw_hdr: &[u8], header_name_lower: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw_hdr);
    for line in text.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case(header_name_lower) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_content_disposition_filename(raw_hdr: &[u8]) -> Option<String> {
    let cd = extract_http_header(raw_hdr, "content-disposition")?;
    for part in cd.split(';') {
        let trimmed = part.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("filename=") {
            let val = trimmed[9..].trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Rewrite encapsulated HTTP headers for a sanitised payload:
/// - Updates `Content-Length` to `new_len`
/// - Strips `Transfer-Encoding`
/// - Injects `X-Gantry-CDR-Outcome`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Gantry-CDR-Sanitised-Count`
fn rewrite_http_headers(raw_hdr: &[u8], new_len: usize, report: &CdrAnalysisReport) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw_hdr);
    let mut lines = text.lines();
    let start_line = lines
        .next()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .unwrap_or("HTTP/1.1 200 OK");

    let mut out = String::with_capacity(raw_hdr.len() + 256);
    out.push_str(start_line);
    out.push_str("\r\n");

    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, _)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "x-gantry-cdr-outcome"
                    | "x-gantry-cdr-engine"
                    | "x-gantry-cdr-policy"
                    | "x-gantry-cdr-sanitised-count"
                    | "x-applied-policy"
                    | "x-gantry-result-code"
            ) {
                continue;
            }
        }
        out.push_str(trimmed);
        out.push_str("\r\n");
    }

    out.push_str(&format!("Content-Length: {new_len}\r\n"));
    out.push_str("X-Gantry-CDR-Outcome: sanitised\r\n");
    out.push_str(&format!(
        "X-Gantry-CDR-Engine: {}\r\n",
        sanitize_header_value(&report.engine)
    ));
    out.push_str(&format!(
        "X-Gantry-CDR-Policy: {}\r\n",
        sanitize_header_value(&report.policy_name)
    ));
    out.push_str(&format!(
        "X-Applied-Policy: {} ({})\r\n",
        sanitize_header_value(&report.policy_name),
        sanitize_header_value(&report.applied_policy_source)
    ));
    out.push_str(&format!("X-Gantry-Result-Code: {}\r\n", report.result_code));
    out.push_str(&format!(
        "X-Gantry-CDR-Sanitised-Count: {}\r\n",
        report.sanitisation_items.len()
    ));
    out.push_str("\r\n");
    out.into_bytes()
}

fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .collect()
}
