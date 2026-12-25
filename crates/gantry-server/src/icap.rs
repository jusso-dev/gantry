use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use chrono::Utc;
use gantry_core::{
    evaluate_directional_transfer, inspect_file_markings_and_keywords, GantryEngine, ReleaseScan,
    ReleaseScanRequest, ScanScope,
};
use gantry_models::{
    CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem, ContainedFile, DirectionalPolicy,
    Passage,
};
use gantry_services::cdr::file_name;
use gantry_services::dlp::{scan_bytes_dlp, DlpPolicy};
use gantry_services::picture_text::FileTimer;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::icap_names::{has_filename_param, names_for_message, names_for_part, percent_decode};
use crate::icap_text::{is_markup, RequestText};
use crate::look_back::{note_copy, note_passage};
use crate::policies;
use crate::MAX_BODY_SIZE_BYTES;

const ICAP_ISTAG: &str = "\"GANTRY-0.1.0\"";
const ICAP_SERVICE: &str = "Gantry CDR ICAP 0.1.0";
const ICAP_MAX_CONNECTIONS: usize = 100;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Leaves room for two scans and a rebuild inside `IDLE_READ_TIMEOUT`.
const ICAP_SCAN_TIMEOUT_SECS: u64 = 20;
/// For reading the text in pictures, out of the same time.
const ICAP_PICTURE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MULTIPART_PARTS: usize = 64;
const MAX_MULTIPART_PART_HEADER_BYTES: usize = 16 * 1024;
/// Files inside the text of one request, such as a Base64 value in JSON.
const MAX_FILES_IN_TEXT: usize = 64;

/// Atomic runtime counters for the built-in RFC 3507 ICAP server.
#[derive(Default)]
pub struct IcapMetrics {
    pub requests_total: AtomicU64,
    pub clean_count: AtomicU64,
    pub sanitised_count: AtomicU64,
    pub disallowed_count: AtomicU64,
    /// Files blocked because the malware scan found something. Also counted as disallowed.
    pub malware_blocked_count: AtomicU64,
    /// Files blocked because the malware scan could not finish. Also counted as disallowed. A
    /// rising count usually means an antivirus engine is down.
    pub scan_incomplete_count: AtomicU64,
    /// Outbound files refused by the upload policy. Also counted as disallowed.
    pub upload_blocked_count: AtomicU64,
    pub errors_count: AtomicU64,
    sinks: std::sync::RwLock<Option<Arc<gantry_core::SinkManager>>>,
}

impl std::fmt::Debug for IcapMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IcapMetrics")
            .field(
                "requests_total",
                &self.requests_total.load(Ordering::Relaxed),
            )
            .field("clean_count", &self.clean_count.load(Ordering::Relaxed))
            .field(
                "sanitised_count",
                &self.sanitised_count.load(Ordering::Relaxed),
            )
            .field(
                "disallowed_count",
                &self.disallowed_count.load(Ordering::Relaxed),
            )
            .field("errors_count", &self.errors_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl IcapMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a `SinkManager` so every ICAP CDR verdict streams live to configured SIEM sinks.
    pub fn set_sinks(&self, sinks: Arc<gantry_core::SinkManager>) {
        if let Ok(mut guard) = self.sinks.write() {
            *guard = Some(sinks);
        }
    }

    fn emit_cdr_to_sinks(&self, report: &CdrAnalysisReport) {
        if let Ok(guard) = self.sinks.read() {
            if let Some(ref mgr) = *guard {
                let ev = gantry_core::SinkEvent::from_cdr_report(
                    report,
                    "icap-proxy",
                    "icap",
                    "TLP:CLEAR",
                );
                mgr.enqueue_event(&ev);
            }
        }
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
            malware_blocked_count: self.malware_blocked_count.load(Ordering::Relaxed),
            scan_incomplete_count: self.scan_incomplete_count.load(Ordering::Relaxed),
            upload_blocked_count: self.upload_blocked_count.load(Ordering::Relaxed),
            errors_count: self.errors_count.load(Ordering::Relaxed),
            default_policy,
            upload_policy: None,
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
    #[serde(default)]
    pub malware_blocked_count: u64,
    #[serde(default)]
    pub scan_incomplete_count: u64,
    #[serde(default)]
    pub upload_blocked_count: u64,
    pub errors_count: u64,
    pub default_policy: String,
    /// `None` means uploads are not checked for markings, caveats, dirty words, or DLP.
    #[serde(default)]
    pub upload_policy: Option<IcapUploadPolicy>,
}

/// Start the pure-Rust RFC 3507 ICAP CDR server on `listener` until `shutdown` resolves.
pub async fn serve_icap<F>(
    listener: TcpListener,
    engine: GantryEngine,
    metrics: Arc<IcapMetrics>,
    default_policy: String,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let options = IcapOptions {
        default_policy,
        ..Default::default()
    };
    serve_icap_with_options(listener, engine, metrics, options, shutdown).await
}

/// TLS certificate & private key paths for ICAPS (ICAP over TLS, RFC 3507 / port 11344).
#[derive(Debug, Clone)]
pub struct IcapTlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// TLS for ICAPS with the PEM certificate chain and private key at these paths.
pub fn load_icap_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    crate::tls::load_tls_acceptor(cert_path, key_path, None, &[])
}

/// Which rules outbound files must satisfy, and where they are going.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcapUploadPolicy {
    /// Transfer policy supplying the caveats, dirty words, and DLP requirement to enforce.
    pub policy: String,
    /// Classification of the destination. Anything marked higher is blocked.
    pub target_classification: String,
}

/// How the ICAP server treats traffic.
#[derive(Clone, Default)]
pub struct IcapOptions {
    /// CDR policy for requests without `?policy=`.
    pub default_policy: String,
    pub cdr_sandbox: bool,
    pub tls_acceptor: Option<TlsAcceptor>,
    /// Without this, uploads are scanned and rebuilt but not checked for markings or DLP.
    pub upload_policy: Option<IcapUploadPolicy>,
}

/// Start the pure-Rust RFC 3507 ICAP / ICAPS (TLS) server on `listener` until `shutdown` resolves.
pub async fn serve_icap_with_options<F>(
    listener: TcpListener,
    engine: GantryEngine,
    metrics: Arc<IcapMetrics>,
    options: IcapOptions,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    let semaphore = Arc::new(Semaphore::new(ICAP_MAX_CONNECTIONS));
    let options = Arc::new(options);
    let tls_enabled = options.tls_acceptor.is_some();

    info!(
        bind = %local_addr,
        default_policy = %options.default_policy,
        upload_policy = ?options.upload_policy,
        cdr_sandbox = options.cdr_sandbox,
        tls = tls_enabled,
        max_connections = ICAP_MAX_CONNECTIONS,
        "Gantry RFC 3507 ICAP/ICAPS CDR server listening"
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
                        // Descriptor exhaustion fails instantly; do not spin on it.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);

                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        warn!(peer = %peer, "ICAP connection rejected: max connections reached");
                        metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                        if !tls_enabled {
                            let mut s = stream;
                            let _ = s.write_all(
                                b"ICAP/1.0 503 Service Unavailable\r\nISTag: \"GANTRY-0.1.0\"\r\nEncapsulated: null-body=0\r\n\r\n",
                            ).await;
                        }
                        continue;
                    }
                };

                let engine = engine.clone();
                let metrics = metrics.clone();
                let options = options.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(ref acceptor) = options.tls_acceptor {
                        match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(stream)).await {
                            Ok(Ok(tls_stream)) => {
                                if let Err(err) = handle_connection(
                                    tls_stream,
                                    engine,
                                    metrics.clone(),
                                    &options,
                                )
                                .await
                                {
                                    debug!(peer = %peer, error = %err, "ICAPS TLS connection closed with error");
                                }
                            }
                            Ok(Err(err)) => {
                                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                                debug!(peer = %peer, error = %err, "ICAPS TLS handshake failed");
                            }
                            Err(_) => {
                                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                                debug!(peer = %peer, "ICAPS TLS handshake timed out");
                            }
                        }
                    } else if let Err(err) = handle_connection(
                        stream,
                        engine,
                        metrics.clone(),
                        &options,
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

async fn handle_connection<S>(
    stream: S,
    engine: GantryEngine,
    metrics: Arc<IcapMetrics>,
    options: &IcapOptions,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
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

                let (policy_name, is_explicit_policy) = match extract_policy_param(&parsed.uri) {
                    PolicyQueryParam::Explicit(p) => (p, true),
                    PolicyQueryParam::Absent => (options.default_policy.clone(), false),
                    PolicyQueryParam::InvalidEmpty => {
                        metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                        write_simple_icap_error(&mut write_half, "404 Service Not Found").await?;
                        if should_close {
                            return Ok(());
                        }
                        continue;
                    }
                };

                let mut answer = Answer {
                    to: &mut write_half,
                    has_started: false,
                };
                let result = tokio::time::timeout(
                    IDLE_READ_TIMEOUT,
                    handle_mod_request(
                        &mut answer,
                        &engine,
                        &metrics,
                        &parsed,
                        encapsulated,
                        &policy_name,
                        is_explicit_policy,
                        is_respmod,
                        options,
                    ),
                )
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("ICAP mod response timed out")));
                if let Err(err) = result {
                    metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                    answer.fail().await;
                    return Err(err);
                }
            }
            other => {
                warn!(method = %other, "Unsupported ICAP method");
                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                write_simple_icap_error(&mut write_half, "405 Method Not Allowed").await?;
                // What follows may be the body, which must not be read as another request.
                return Ok(());
            }
        }

        if should_close {
            return Ok(());
        }
    }
}

/// A reply that knows whether any of it was sent.
struct Answer<'a, W> {
    to: &'a mut W,
    has_started: bool,
}

impl<W: AsyncWrite + Unpin> Answer<'_, W> {
    /// Tell the client that its file was not checked. Without this it only sees the connection
    /// close, and may take that for a passing fault and let the file through.
    async fn fail(self) {
        // An error cannot follow part of a reply. Closing the connection cuts that short instead.
        if !self.has_started {
            let error = write_simple_icap_error(self.to, "500 Internal Server Error");
            let _ = tokio::time::timeout(Duration::from_secs(5), error).await;
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Answer<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.has_started = true;
        Pin::new(&mut *self.to).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.to).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.to).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mod_request<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    engine: &GantryEngine,
    metrics: &Arc<IcapMetrics>,
    parsed: &ParsedIcapRequest,
    encapsulated: EncapsulatedPayload,
    policy_name: &str,
    is_explicit_policy: bool,
    is_respmod: bool,
    options: &IcapOptions,
) -> anyhow::Result<()> {
    let cdr_sandbox = options.cdr_sandbox;
    let allow_204 = parsed.allow_204();
    let target_hdr_tag = if is_respmod { "res-hdr" } else { "req-hdr" };
    let target_body_tag = if is_respmod { "res-body" } else { "req-body" };

    // 1. In REQMOD, strip `Range` / `If-Range` headers so upstream servers return complete
    //    objects rather than byte-range fragments that split active payloads across requests.
    let (effective_req_hdr, req_range_stripped) = if !is_respmod {
        if let Some(ref raw_req) = encapsulated.req_hdr {
            let (stripped, changed) = strip_range_headers(raw_req);
            (Some(stripped), changed)
        } else {
            (None, false)
        }
    } else {
        (encapsulated.req_hdr.clone(), false)
    };

    let target_hdr_bytes: Option<&[u8]> = if is_respmod {
        encapsulated.res_hdr.as_deref()
    } else {
        effective_req_hdr.as_deref()
    };

    // 2. In RESPMOD, fail closed on HTTP 206 Partial Content or Content-Range responses so
    //    malicious payloads cannot be split across byte-range fragments to evade CDR.
    if is_respmod {
        if let Some(res_hdr) = encapsulated.res_hdr.as_deref() {
            if is_http_partial_content_response(res_hdr) {
                let filename = names_for_message(
                    effective_req_hdr.as_deref(),
                    encapsulated.res_hdr.as_deref(),
                    true,
                    &[],
                )
                .filename;
                let report = build_icap_disallowed_report(
                    policy_name,
                    if policy_name.eq_ignore_ascii_case("default") {
                        "default"
                    } else {
                        "named"
                    },
                    &filename,
                    encapsulated.body.as_deref().unwrap_or_default(),
                    9011,
                    "ICAP-PARTIAL-CONTENT",
                    "HTTP 206 Partial Content / Content-Range responses are disallowed by ICAP CDR policy"
                        .to_string(),
                );
                write_disallowed_response(writer, metrics, &report).await?;
                return Ok(());
            }
        }
    }

    // 3. If there is no encapsulated body (null-body) or empty body, pass through as clean
    //    (returning 200 OK if REQMOD stripped Range/If-Range headers).
    let Some(body) = encapsulated.body else {
        metrics.clean_count.fetch_add(1, Ordering::Relaxed);
        let default_src = if policy_name.eq_ignore_ascii_case("default") {
            "default"
        } else {
            "named"
        };
        if allow_204 && !req_range_stripped {
            write_204(writer, "passthrough", policy_name, default_src, 0, "").await?;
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
        if allow_204 && !req_range_stripped {
            write_204(writer, "passthrough", policy_name, default_src, 0, "").await?;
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

    // 4. Resolve CDR policy fail-closed:
    //    - Any DB error returns ICAP 500 (never silently downgrades to preset_default).
    //    - Any missing explicit `?policy=` or non-default `--icap-policy` returns ICAP 404.
    let (policy, policy_source): (CdrPolicy, &'static str) =
        match engine.db().get_cdr_policy(policy_name) {
            Ok(Some(found)) => {
                let src = if policy_name.eq_ignore_ascii_case("default") {
                    "default"
                } else {
                    "named"
                };
                (found, src)
            }
            Ok(None) => {
                if is_explicit_policy || !policy_name.eq_ignore_ascii_case("default") {
                    metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                    write_simple_icap_error(writer, "404 Service Not Found").await?;
                    return Ok(());
                }
                (CdrPolicy::preset_default(), "fallback")
            }
            Err(err) => {
                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                warn!(policy = %policy_name, error = %err, "ICAP CDR policy lookup failed");
                write_simple_icap_error(writer, "500 Internal Server Error").await?;
                return Ok(());
            }
        };

    // Uploads, and downloads that the proxy marks as outbound, must satisfy the upload policy.
    let marked_outbound = is_marked_outbound(&parsed.uri);
    let upload = match (&options.upload_policy, !is_respmod || marked_outbound) {
        (Some(settings), true) => {
            let http_host = effective_req_hdr
                .as_deref()
                .and_then(|h| extract_http_header(h, "host"));
            match UploadRules::load(engine, settings, parsed, http_host) {
                Ok(rules) => Some(rules),
                Err(err) => {
                    metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                    warn!(error = %err, "ICAP upload policy could not be loaded");
                    write_simple_icap_error(writer, "500 Internal Server Error").await?;
                    return Ok(());
                }
            }
        }
        // The proxy asked for checks that this server is not set up to make.
        (None, true) if marked_outbound => {
            metrics.errors_count.fetch_add(1, Ordering::Relaxed);
            warn!("ICAP request marked outbound, but no upload policy is configured");
            write_simple_icap_error(writer, "404 Service Not Found").await?;
            return Ok(());
        }
        _ => None,
    };

    let trip = WebTrip::new(engine, parsed, effective_req_hdr.as_deref(), !is_respmod);

    // 5. Fail closed on compressed HTTP Content-Encoding (gzip/br/deflate/zstd/etc.) so
    //    compressed payloads cannot evade CDR inspection.
    if let Some(hdr) = target_hdr_bytes {
        if let Some(encoding) = find_non_identity_content_encoding(hdr) {
            let filename = names_for_message(
                effective_req_hdr.as_deref(),
                encapsulated.res_hdr.as_deref(),
                is_respmod,
                &body,
            )
            .filename;
            let report = build_icap_disallowed_report(
                &policy.name,
                policy_source,
                &filename,
                &body,
                9012,
                "ICAP-COMPRESSED-BODY",
                format!(
                    "Compressed HTTP Content-Encoding '{encoding}' cannot be inspected and is disallowed by ICAP CDR policy"
                ),
            );
            write_disallowed_response(writer, metrics, &report).await?;
            return Ok(());
        }
    }

    // 6. Enforce policy.sys.max_input_bytes BEFORE any file parsing, multipart unpacking, or
    //    worker execution so oversized payloads never reach in-process parsers or workers.
    if body.len() > policy.sys.max_input_bytes {
        let filename = names_for_message(
            effective_req_hdr.as_deref(),
            encapsulated.res_hdr.as_deref(),
            is_respmod,
            &body,
        )
        .filename;
        let report = build_icap_disallowed_report(
            &policy.name,
            policy_source,
            &filename,
            &body,
            9001,
            "SYS-TOOLARGE",
            format!(
                "Input size ({} bytes) exceeds policy limit ({} bytes)",
                body.len(),
                policy.sys.max_input_bytes
            ),
        );
        write_disallowed_response(writer, metrics, &report).await?;
        return Ok(());
    }

    // 7. In REQMOD with `Content-Type: multipart/form-data`, parse the MIME boundary,
    //    run CDR per file part, fail closed if any part is malformed/disallowed/unsupported,
    //    and reassemble the multipart body when any part is sanitised.
    if !is_respmod {
        if let Some(ct_header) =
            target_hdr_bytes.and_then(|h| extract_http_header(h, "content-type"))
        {
            if is_multipart_form_data(&ct_header) {
                return handle_reqmod_multipart(
                    writer,
                    engine,
                    metrics,
                    &ct_header,
                    target_hdr_bytes,
                    body,
                    &policy,
                    policy_source,
                    allow_204 && !req_range_stripped,
                    cdr_sandbox,
                    upload.as_ref(),
                    &trip,
                )
                .await;
            }
        }
    }

    // 8. Work out every name and treatment the headers give the body.
    //    Pass the declared `file_type` when non-generic, or empty string `""` to run lightweight
    //    identification inside `--cdr-worker` (or `spawn_blocking`) without computing unused
    //    cryptographic/ssdeep digests on Tokio async worker threads.
    let names = names_for_message(
        effective_req_hdr.as_deref(),
        encapsulated.res_hdr.as_deref(),
        is_respmod,
        &body,
    );
    let filename = names.filename.clone();
    let file_type_arg = names.file_type.unwrap_or("").to_string();

    // Forms and JSON sent to a web site are text, with nothing to rebuild. Text stored under a name
    // that runs or opens as a page, as in `PUT /run.bat`, is a file.
    let stored_as_unsafe_file = names.names_file
        && !file_name::engine_suits_name("text-check", "text/plain", &names.filename);
    let request_text = if is_respmod {
        None
    } else {
        target_hdr_bytes
            .and_then(|h| extract_http_header(h, "content-type"))
            .and_then(|ct| RequestText::parse(&ct, &body))
    };
    let inspected = match request_text {
        Some(text) if !stored_as_unsafe_file => {
            inspect_text(
                engine,
                metrics,
                &policy,
                policy_source,
                &text,
                cdr_sandbox,
                upload.as_ref(),
            )
            .await
        }
        text => {
            // The file checks see the body as it was sent, so check what it decodes to as well.
            let refusal = match (&upload, &text) {
                (Some(rules), Some(text)) => {
                    rules
                        .violation(engine, metrics, &filename, text.text.as_bytes())
                        .await
                }
                _ => Ok(None),
            };
            match refusal {
                Ok(Some(reason)) => Ok(Inspected {
                    report: build_icap_disallowed_report(
                        &policy.name,
                        policy_source,
                        &filename,
                        &body,
                        9016,
                        "ICAP-UPLOAD-POLICY",
                        reason,
                    ),
                    output: None,
                    engines: String::new(),
                    contents: Vec::new(),
                }),
                Ok(None) => {
                    inspect_object(
                        engine,
                        metrics,
                        &policy,
                        policy_source,
                        &body,
                        file_type_arg,
                        &filename,
                        cdr_sandbox,
                        upload.as_ref(),
                    )
                    .await
                }
                Err(err) => Err(err),
            }
        }
    };

    let Inspected {
        mut report,
        output: sanitized_opt,
        engines,
        contents,
    } = match inspected {
        Ok(res) => res,
        Err(err) => {
            metrics.errors_count.fetch_add(1, Ordering::Relaxed);
            warn!(error = %err, "ICAP CDR worker task failed");
            write_simple_icap_error(writer, "500 Internal Server Error").await?;
            return Ok(());
        }
    };
    report.applied_policy_source = policy_source.to_string();
    if let Some(reason) = names.refusal(&report) {
        let report = build_icap_disallowed_report(
            &policy.name,
            policy_source,
            &names.filename,
            &body,
            9014,
            "ICAP-NAME-CONFLICT",
            reason,
        );
        write_disallowed_response(writer, metrics, &report).await?;
        return Ok(());
    }

    if matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised) {
        let copy = sanitized_opt.as_deref();
        trip.note(engine, &report, &contents, copy).await;
    }
    write_cdr_mod_response(
        writer,
        metrics,
        &mut report,
        body,
        sanitized_opt,
        target_hdr_bytes,
        target_hdr_tag,
        target_body_tag,
        is_respmod,
        allow_204 && !req_range_stripped,
        &engines,
    )
    .await
}

/// One object after disarm and malware scanning.
struct Inspected {
    report: CdrAnalysisReport,
    /// Rebuilt bytes, when disarming changed the object.
    output: Option<Vec<u8>>,
    /// Malware engines that returned a verdict, for the `X-Gantry-Scan-Engines` header.
    engines: String,
    /// The hashes of the object and of all that was unpacked from it.
    contents: Vec<ContainedFile>,
}

/// Who asked for what on which web site, for the record of files that went through.
struct WebTrip {
    site: String,
    person: String,
    is_upload: bool,
    classification: String,
}

impl WebTrip {
    fn new(
        engine: &GantryEngine,
        request: &ParsedIcapRequest,
        http: Option<&[u8]>,
        is_upload: bool,
    ) -> Self {
        let site = http.and_then(|h| extract_http_header(h, "host"));
        let plain = |text: String| text.chars().filter(|c| !c.is_control()).take(256).collect();
        Self {
            site: site.map_or_else(|| "an unknown site".to_string(), plain),
            person: request
                .person()
                .or_else(|| request.told("x-client-ip"))
                .unwrap_or_else(|| "somebody".to_string()),
            is_upload,
            classification: engine.markings().unrestricted().to_string(),
        }
    }

    /// Remember a file that goes through. What makes up a web page is left out, or there would be
    /// hundreds for each.
    async fn note(
        &self,
        engine: &GantryEngine,
        report: &CdrAnalysisReport,
        contents: &[ContainedFile],
        copy: Option<&[u8]>,
    ) {
        let part_of_a_page = [
            "text/",
            "code/html",
            "code/css",
            "code/javascript",
            "code/json",
        ];
        let part_of_a_page = |kind: &str| {
            kind.is_empty()
                || kind.starts_with("image/")
                || kind.starts_with("font/")
                || part_of_a_page.iter().any(|start| kind.starts_with(start))
        };
        if !self.is_upload && part_of_a_page(&report.file_type) {
            return;
        }
        let (sender, receiver) = match self.is_upload {
            true => (&self.person, &self.site),
            false => (&self.site, &self.person),
        };
        let is_changed = report.sanitized_sha256 != report.original_sha256;
        let passage = Passage {
            at: Utc::now(),
            channel: "web".to_string(),
            sha256: report.original_sha256.clone(),
            clean_sha256: Some(report.sanitized_sha256.clone())
                .filter(|clean| is_changed && !clean.is_empty()),
            name: report.original_filename.clone(),
            sender: sender.clone(),
            receiver: receiver.clone(),
            classification: self.classification.clone(),
            transfer_id: None,
        };
        if let Some(copy) = copy {
            let (now, before) = (passage.clean_sha256.as_deref(), &passage.sha256);
            note_copy(engine.db(), now, before, &passage.name, copy).await;
        }
        note_passage(engine.db(), passage, contents);
    }
}

/// Disarm and malware-scan one object, turning a detection or a failed scan into a block.
///
/// What matters is the content that will be delivered. Known malware always blocks. A file that
/// only looks suspicious, such as a document with macros, is still delivered if disarming it
/// produced a copy that scans clean.
#[allow(clippy::too_many_arguments)]
async fn inspect_object(
    engine: &GantryEngine,
    metrics: &IcapMetrics,
    policy: &CdrPolicy,
    policy_source: &str,
    body: &[u8],
    file_type: String,
    filename: &str,
    cdr_sandbox: bool,
    upload: Option<&UploadRules>,
) -> anyhow::Result<Inspected> {
    if let Some(rules) = upload {
        if let Some(reason) = rules.violation(engine, metrics, filename, body).await? {
            return Ok(Inspected {
                report: build_icap_disallowed_report(
                    &policy.name,
                    policy_source,
                    filename,
                    body,
                    9016,
                    "ICAP-UPLOAD-POLICY",
                    reason,
                ),
                output: None,
                engines: String::new(),
                contents: Vec::new(),
            });
        }
    }
    let disarm = crate::cdr_sandbox::protect_bytes_with_isolation(
        body.to_vec(),
        file_type,
        filename.to_string(),
        policy.clone(),
        cdr_sandbox,
    );
    if !policy.sys.icap_malware_scan {
        let (report, output) = disarm.await?;
        return Ok(Inspected {
            report,
            output,
            engines: String::new(),
            contents: Vec::new(),
        });
    }

    let (disarmed, mut scan) = tokio::join!(disarm, scan_object(engine, body, filename));
    let contents = std::mem::take(&mut scan.contents);
    let (report, output) = disarmed?;
    let threshold = engine.config().alert_threshold;
    let rejected = matches!(
        report.outcome,
        CdrOutcome::Disallowed | CdrOutcome::Unsupported
    );
    if !rejected
        && !scan.known_malware
        && scan.hold_reason.is_none()
        && scan.score >= threshold
        && report.outcome == CdrOutcome::Sanitised
    {
        if let Some(ref rebuilt) = output {
            scan = scan_object(engine, rebuilt, filename).await;
        }
    }

    if let Some((item_id, code, reason)) = scan_refusal(metrics, &scan, threshold, rejected) {
        return Ok(Inspected {
            report: build_icap_disallowed_report(
                &policy.name,
                policy_source,
                filename,
                body,
                item_id,
                code,
                reason,
            ),
            output: None,
            engines: String::new(),
            contents: Vec::new(),
        });
    }
    Ok(Inspected {
        engines: scan.completed_engines().join(", "),
        report,
        output,
        contents,
    })
}

/// Why the malware scan blocks an object, if it does. An object that disarming has already
/// `rejected` keeps that reason unless it is known malware.
fn scan_refusal(
    metrics: &IcapMetrics,
    scan: &ReleaseScan,
    threshold: i32,
    rejected: bool,
) -> Option<(u32, &'static str, String)> {
    if scan.known_malware || (!rejected && scan.hold_reason.is_none() && scan.score >= threshold) {
        metrics
            .malware_blocked_count
            .fetch_add(1, Ordering::Relaxed);
        let reason = format!("Malware scan blocked this file (score {})", scan.score);
        return Some((9014, "ICAP-MALWARE", reason));
    }
    let reason = scan.hold_reason.clone().filter(|_| !rejected)?;
    metrics
        .scan_incomplete_count
        .fetch_add(1, Ordering::Relaxed);
    Some((9015, "ICAP-SCAN-INCOMPLETE", reason))
}

/// Check text sent to a web site, and any files inside it.
///
/// The request is passed on exactly as sent or not at all: taking something out of a file inside
/// it would break the form or JSON around the file.
async fn inspect_text(
    engine: &GantryEngine,
    metrics: &IcapMetrics,
    policy: &CdrPolicy,
    policy_source: &str,
    request: &RequestText,
    cdr_sandbox: bool,
    upload: Option<&UploadRules>,
) -> anyhow::Result<Inspected> {
    const NAME: &str = "form text";
    let text = request.text.as_bytes();
    let block = |item_id, code: &str, reason: String| Inspected {
        report: build_icap_disallowed_report(
            &policy.name,
            policy_source,
            NAME,
            text,
            item_id,
            code,
            reason,
        ),
        output: None,
        engines: String::new(),
        contents: Vec::new(),
    };

    if let Some(rules) = upload {
        if let Some(reason) = rules.violation(engine, metrics, NAME, text).await? {
            return Ok(block(9016, "ICAP-UPLOAD-POLICY", reason));
        }
    }
    if request.files.len() > MAX_FILES_IN_TEXT {
        let reason = format!("The request has more than {MAX_FILES_IN_TEXT} files inside its text");
        return Ok(block(9017, "ICAP-FILE-IN-TEXT", reason));
    }
    for (bytes, file_type) in &request.files {
        let name = match *file_type {
            "code/html" => "pasted.html",
            _ => "pasted.bin",
        };
        let mut found = inspect_object(
            engine,
            metrics,
            policy,
            policy_source,
            bytes,
            file_type.to_string(),
            name,
            cdr_sandbox,
            upload,
        )
        .await?;
        match found.report.outcome {
            CdrOutcome::Clean => {}
            CdrOutcome::Sanitised => {
                let reason = "The request has a file inside its text that would need rebuilding, \
                              which is only possible for files uploaded separately";
                return Ok(block(9017, "ICAP-FILE-IN-TEXT", reason.to_string()));
            }
            CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
                if found.report.outcome == CdrOutcome::Unsupported {
                    convert_unsupported_to_disallowed(&mut found.report);
                }
                return Ok(found);
            }
        }
    }

    let mut engines = String::new();
    if policy.sys.icap_malware_scan && !text.is_empty() {
        let scan = scan_object(engine, text, NAME).await;
        let threshold = engine.config().alert_threshold;
        if let Some((item_id, code, reason)) = scan_refusal(metrics, &scan, threshold, false) {
            return Ok(block(item_id, code, reason));
        }
        engines = scan.completed_engines().join(", ");
    }
    Ok(Inspected {
        report: build_icap_clean_or_sanitised_report(
            CdrOutcome::Clean,
            &policy.name,
            policy_source,
            "text-check",
            NAME,
            text.len(),
            text.len(),
            0,
            Vec::new(),
        ),
        output: None,
        engines,
        contents: Vec::new(),
    })
}

/// The upload policy as it applies to one ICAP request.
struct UploadRules {
    policy: DirectionalPolicy,
    dlp: DlpPolicy,
    target_classification: String,
    /// Who sent the request and where to, as reported by the proxy, for the audit log.
    origin: serde_json::Value,
}

impl UploadRules {
    fn load(
        engine: &GantryEngine,
        settings: &IcapUploadPolicy,
        request: &ParsedIcapRequest,
        http_host: Option<String>,
    ) -> anyhow::Result<Self> {
        let policy = engine
            .db()
            .get_directional_policy(&settings.policy)?
            .ok_or_else(|| anyhow::anyhow!("transfer policy '{}' not found", settings.policy))?;
        let dlp = policies::dlp_policy(engine.db(), "default")?;
        let (client_ip, user) = (request.told("x-client-ip"), request.person());
        Ok(Self {
            policy,
            dlp,
            target_classification: settings.target_classification.clone(),
            origin: json!({ "client_ip": client_ip, "user": user, "destination": http_host }),
        })
    }

    /// Why `bytes` may not leave, or `None` if it may. Records refusals in the audit log.
    async fn violation(
        &self,
        engine: &GantryEngine,
        metrics: &IcapMetrics,
        filename: &str,
        bytes: &[u8],
    ) -> anyhow::Result<Option<String>> {
        let (policy, dlp, target) = (
            self.policy.clone(),
            self.dlp.clone(),
            self.target_classification.clone(),
        );
        let (markings, name, content) = (
            engine.markings().clone(),
            filename.to_string(),
            bytes.to_vec(),
        );
        let reasons = tokio::task::spawn_blocking(move || {
            let _timer = FileTimer::at_most(ICAP_PICTURE_TIMEOUT);
            // An upload carries no declared classification to compare with, only a destination.
            let undeclared = markings.restricted();
            let report = inspect_file_markings_and_keywords(
                &content, &name, undeclared, &target, &policy, &markings,
            );
            let findings = scan_bytes_dlp(&content, "", &name, &dlp);
            let source = match report.highest_detected_marking {
                Some(ref found) => markings
                    .max_classification(&target, found)
                    .unwrap_or_else(|_| found.clone()),
                None => target.clone(),
            };
            // CDR has its own verdict on ICAP, so only the rest of the policy is judged here.
            let decision = evaluate_directional_transfer(
                &markings,
                &policy,
                &source,
                &target,
                true,
                findings.blocked || findings.truncated || !findings.findings.is_empty(),
            );
            let mut reasons = report.hold_reasons;
            // Nobody can approve an upload while the sender's browser waits. The reasons already
            // found explain the refusal better than the policy's general ones.
            if reasons.is_empty() && (!decision.allowed || decision.requires_human_approval) {
                reasons.extend(decision.reasons);
            }
            if reasons.is_empty() && report.block_recommended {
                reasons.push("The transfer policy blocks this file".to_string());
            }
            reasons
        })
        .await?;
        if reasons.is_empty() {
            return Ok(None);
        }

        metrics.upload_blocked_count.fetch_add(1, Ordering::Relaxed);
        engine.db().append_audit_log(
            "icap",
            "icap.upload",
            filename,
            "blocked",
            json!({
                "sha256": hex::encode(Sha256::digest(bytes)),
                "size": bytes.len(),
                "policy": self.policy.name,
                "target_classification": self.target_classification,
                "origin": self.origin,
                "reasons": reasons,
            }),
        )?;
        Ok(Some(reasons.join("; ")))
    }
}

async fn scan_object(engine: &GantryEngine, bytes: &[u8], filename: &str) -> ReleaseScan {
    engine
        .scan_for_release(ReleaseScanRequest {
            bytes: bytes.to_vec(),
            filename: filename.to_string(),
            source: "icap".to_string(),
            classification: engine.markings().unrestricted().to_string(),
            actor: "icap".to_string(),
            clearance: None,
            scope: ScanScope::LocalOnly,
            timeout_secs: ICAP_SCAN_TIMEOUT_SECS,
        })
        .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_reqmod_multipart<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    engine: &GantryEngine,
    metrics: &Arc<IcapMetrics>,
    content_type_header: &str,
    target_hdr_bytes: Option<&[u8]>,
    body: Vec<u8>,
    policy: &CdrPolicy,
    policy_source: &'static str,
    allow_204: bool,
    cdr_sandbox: bool,
    upload: Option<&UploadRules>,
    trip: &WebTrip,
) -> anyhow::Result<()> {
    let Some(boundary) = extract_multipart_boundary(content_type_header) else {
        let report = build_icap_disallowed_report(
            &policy.name,
            policy_source,
            "multipart-upload",
            &body,
            9013,
            "ICAP-MULTIPART-INVALID",
            "Malformed multipart/form-data Content-Type missing a valid boundary parameter"
                .to_string(),
        );
        write_disallowed_response(writer, metrics, &report).await?;
        return Ok(());
    };

    let mut parts = match parse_multipart_parts(&body, &boundary) {
        Ok(p) => p,
        Err(reason) => {
            let report = build_icap_disallowed_report(
                &policy.name,
                policy_source,
                "multipart-upload",
                &body,
                9013,
                "ICAP-MULTIPART-INVALID",
                format!("Malformed multipart/form-data body rejected by ICAP CDR: {reason}"),
            );
            write_disallowed_response(writer, metrics, &report).await?;
            return Ok(());
        }
    };

    let mut any_sanitised = false;
    let mut aggregate_sanitisation_items: Vec<CdrReportItem> = Vec::new();
    let mut last_engine = "multipart-cdr".to_string();
    let mut last_result_code = 0u16;
    let mut scan_engines = String::new();
    let mut form_text = RequestText::default();
    let mut files: Vec<(CdrAnalysisReport, Vec<ContainedFile>, Option<Vec<u8>>)> = Vec::new();

    for part in &mut parts {
        // Reject non-identity Content-Transfer-Encoding inside multipart parts (fail closed).
        if let Some(cte) = extract_header_from_block(&part.raw_headers, "content-transfer-encoding")
        {
            let cte_lower = cte.trim().to_ascii_lowercase();
            if !cte_lower.is_empty() && !matches!(cte_lower.as_str(), "7bit" | "8bit" | "binary") {
                let report = build_icap_disallowed_report(
                    &policy.name,
                    policy_source,
                    "multipart-part",
                    &part.body,
                    9012,
                    "ICAP-MULTIPART-ENCODING",
                    format!(
                        "Unsupported multipart part Content-Transfer-Encoding '{cte_lower}' disallowed by ICAP CDR"
                    ),
                );
                write_disallowed_response(writer, metrics, &report).await?;
                return Ok(());
            }
        }

        // The names of fields and files leave with the form too.
        form_text.push(&String::from_utf8_lossy(&part.raw_headers));

        let names = names_for_part(&part.raw_headers, &part.body);
        let has_filename = has_filename_param(&part.raw_headers);
        let part_ct = extract_header_from_block(&part.raw_headers, "content-type");

        // Skip completely empty unselected `<input type="file">` fields or empty form fields.
        if part.body.is_empty() {
            continue;
        }

        // Typed fields are checked together after the loop. Anything else is a file, as is typed
        // text containing markup, because here it can be rebuilt.
        let typed = (!has_filename && names.conflict.is_none())
            .then(|| RequestText::parse(part_ct.as_deref().unwrap_or("text/plain"), &part.body))
            .flatten();
        let markup = std::str::from_utf8(&part.body).is_ok_and(is_markup);
        if let Some(typed) = typed.filter(|_| !markup) {
            form_text.append(typed);
            continue;
        }

        if part.body.len() > policy.sys.max_input_bytes {
            let fname = names.filename.clone();
            let report = build_icap_disallowed_report(
                &policy.name,
                policy_source,
                &fname,
                &part.body,
                9001,
                "SYS-TOOLARGE",
                format!(
                    "Multipart part '{}' ({} bytes) exceeds policy limit ({} bytes)",
                    fname,
                    part.body.len(),
                    policy.sys.max_input_bytes
                ),
            );
            write_disallowed_response(writer, metrics, &report).await?;
            return Ok(());
        }

        let file_type = names
            .file_type
            .or((markup && !has_filename).then_some("code/html"));

        let inspected = inspect_object(
            engine,
            metrics,
            policy,
            policy_source,
            &part.body,
            file_type.unwrap_or("").to_string(),
            &names.filename,
            cdr_sandbox,
            upload,
        )
        .await;

        let Inspected {
            mut report,
            output: sanitized_opt,
            engines,
            contents,
        } = match inspected {
            Ok(res) => res,
            Err(err) => {
                metrics.errors_count.fetch_add(1, Ordering::Relaxed);
                warn!(error = %err, "ICAP multipart CDR worker task failed");
                write_simple_icap_error(writer, "500 Internal Server Error").await?;
                return Ok(());
            }
        };
        report.applied_policy_source = policy_source.to_string();
        scan_engines = engines;
        if let Some(reason) = names.refusal(&report) {
            let report = build_icap_disallowed_report(
                &policy.name,
                policy_source,
                &names.filename,
                &part.body,
                9014,
                "ICAP-NAME-CONFLICT",
                reason,
            );
            write_disallowed_response(writer, metrics, &report).await?;
            return Ok(());
        }

        files.push((report.clone(), contents, sanitized_opt.clone()));
        match report.outcome {
            CdrOutcome::Clean => {
                last_engine = report.engine;
                last_result_code = report.result_code;
            }
            CdrOutcome::Sanitised => {
                let rebuilt = sanitized_opt.unwrap_or_else(|| part.body.clone());
                part.body = rebuilt;
                if was_converted(&report) {
                    if let Ok(headers) = std::str::from_utf8(&part.raw_headers) {
                        part.raw_headers = declare_utf8(headers).into_bytes();
                    }
                }
                any_sanitised = true;
                last_engine = report.engine;
                last_result_code = report.result_code;
                aggregate_sanitisation_items.extend(report.sanitisation_items);
            }
            CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
                if report.outcome == CdrOutcome::Unsupported {
                    convert_unsupported_to_disallowed(&mut report);
                }
                write_disallowed_response(writer, metrics, &report).await?;
                return Ok(());
            }
        }
    }

    match inspect_text(
        engine,
        metrics,
        policy,
        policy_source,
        &form_text,
        cdr_sandbox,
        upload,
    )
    .await
    {
        Ok(found) if found.report.outcome == CdrOutcome::Clean => {
            if scan_engines.is_empty() {
                scan_engines = found.engines;
            }
        }
        Ok(found) => return write_disallowed_response(writer, metrics, &found.report).await,
        Err(err) => {
            metrics.errors_count.fetch_add(1, Ordering::Relaxed);
            warn!(error = %err, "ICAP form text check failed");
            return write_simple_icap_error(writer, "500 Internal Server Error").await;
        }
    }

    for (report, contents, copy) in &files {
        trip.note(engine, report, contents, copy.as_deref()).await;
    }
    if any_sanitised {
        let reassembled = reassemble_multipart_parts(&parts, &boundary);
        let mut agg_report = build_icap_clean_or_sanitised_report(
            CdrOutcome::Sanitised,
            &policy.name,
            policy_source,
            &last_engine,
            "multipart-upload",
            body.len(),
            reassembled.len(),
            last_result_code.max(48),
            aggregate_sanitisation_items,
        );
        write_cdr_mod_response(
            writer,
            metrics,
            &mut agg_report,
            body,
            Some(reassembled),
            target_hdr_bytes,
            "req-hdr",
            "req-body",
            false,
            false,
            &scan_engines,
        )
        .await
    } else {
        let mut agg_report = build_icap_clean_or_sanitised_report(
            CdrOutcome::Clean,
            &policy.name,
            policy_source,
            &last_engine,
            "multipart-upload",
            body.len(),
            body.len(),
            last_result_code,
            Vec::new(),
        );
        write_cdr_mod_response(
            writer,
            metrics,
            &mut agg_report,
            body,
            None,
            target_hdr_bytes,
            "req-hdr",
            "req-body",
            false,
            allow_204,
            &scan_engines,
        )
        .await
    }
}

fn convert_unsupported_to_disallowed(report: &mut CdrAnalysisReport) {
    report.outcome = CdrOutcome::Disallowed;
    report.result_code = 422;
    report.result_label = "Disallowed".to_string();
    if report.issue_items.is_empty() {
        let item = CdrReportItem {
            item_id: 9010,
            code: "ICAP-UNSUPPORTED-FORMAT".to_string(),
            category: "icap.policy".to_string(),
            location: report.original_filename.clone(),
            description: format!(
                "Unsupported file format '{}' blocked by fail-closed ICAP CDR policy",
                report.file_type
            ),
            risk_level: "high".to_string(),
            action_taken: "disallowed".to_string(),
            instance_count: 1,
        };
        report.content_items.push(item.clone());
        report.issue_items.push(item);
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_cdr_mod_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    metrics: &Arc<IcapMetrics>,
    report: &mut CdrAnalysisReport,
    original_body: Vec<u8>,
    sanitized_opt: Option<Vec<u8>>,
    target_hdr_bytes: Option<&[u8]>,
    target_hdr_tag: &str,
    target_body_tag: &str,
    is_respmod: bool,
    allow_204: bool,
    scan_engines: &str,
) -> anyhow::Result<()> {
    let applied_policy_hdr = format!(
        "{} ({})",
        sanitize_header_value(&report.policy_name),
        sanitize_header_value(&report.applied_policy_source)
    );
    let scan_hdr = scan_engines_header(scan_engines);

    if matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised) {
        metrics.emit_cdr_to_sinks(report);
    }

    match report.outcome {
        CdrOutcome::Clean => {
            metrics.clean_count.fetch_add(1, Ordering::Relaxed);
            if allow_204 {
                write_204(
                    writer,
                    &report.engine,
                    &report.policy_name,
                    &report.applied_policy_source,
                    report.result_code,
                    scan_engines,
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
                     {scan_hdr}\
                     Encapsulated: {target_hdr_tag}=0, {target_body_tag}={}\r\n\
                     \r\n",
                    sanitize_header_value(&report.engine),
                    sanitize_header_value(&report.policy_name),
                    report.result_code,
                    hdr.len()
                );
                writer.write_all(icap_hdr.as_bytes()).await?;
                writer.write_all(hdr).await?;
                write_icap_chunked_body(writer, &original_body).await?;
                writer.flush().await?;
            }
        }
        CdrOutcome::Sanitised => {
            metrics.sanitised_count.fetch_add(1, Ordering::Relaxed);
            let rebuilt = sanitized_opt.unwrap_or(original_body);
            let sanitised_count = report.sanitisation_items.len();

            let base_hdr = target_hdr_bytes.unwrap_or_else(|| {
                if is_respmod {
                    b"HTTP/1.1 200 OK\r\n\r\n".as_slice()
                } else {
                    b"POST / HTTP/1.1\r\n\r\n".as_slice()
                }
            });
            let rewritten_hdr = rewrite_http_headers(base_hdr, rebuilt.len(), report);

            let icap_hdr = format!(
                "ICAP/1.0 200 OK\r\n\
                 ISTag: {ICAP_ISTAG}\r\n\
                 X-Gantry-CDR-Outcome: sanitised\r\n\
                 X-Gantry-CDR-Engine: {}\r\n\
                 X-Gantry-CDR-Policy: {}\r\n\
                 X-Applied-Policy: {applied_policy_hdr}\r\n\
                 X-Gantry-Result-Code: {}\r\n\
                 X-Gantry-CDR-Sanitised-Count: {sanitised_count}\r\n\
                 {scan_hdr}\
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
        CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
            if report.outcome == CdrOutcome::Unsupported {
                convert_unsupported_to_disallowed(report);
            }
            write_disallowed_response(writer, metrics, report).await?;
        }
    }

    Ok(())
}

async fn write_disallowed_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    metrics: &Arc<IcapMetrics>,
    report: &CdrAnalysisReport,
) -> anyhow::Result<()> {
    metrics.disallowed_count.fetch_add(1, Ordering::Relaxed);

    let applied_policy_hdr = format!(
        "{} ({})",
        sanitize_header_value(&report.policy_name),
        sanitize_header_value(&report.applied_policy_source)
    );

    metrics.emit_cdr_to_sinks(report);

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
    let block_body = serde_json::to_vec_pretty(&block_payload).unwrap_or_else(|_| b"{}".to_vec());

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
    Ok(())
}

fn build_icap_disallowed_report(
    policy_name: &str,
    policy_source: &str,
    filename: &str,
    body: &[u8],
    item_id: u32,
    code: &str,
    description: String,
) -> CdrAnalysisReport {
    let item = CdrReportItem {
        item_id,
        code: code.to_string(),
        category: "icap.policy".to_string(),
        location: filename.to_string(),
        description,
        risk_level: "high".to_string(),
        action_taken: "disallowed".to_string(),
        instance_count: 1,
    };
    CdrAnalysisReport {
        outcome: CdrOutcome::Disallowed,
        policy_name: policy_name.to_string(),
        engine: "icap-guard".to_string(),
        file_type: "unknown".to_string(),
        original_filename: filename.to_string(),
        sanitized_filename: filename.to_string(),
        mime: "application/octet-stream".to_string(),
        original_size: body.len(),
        sanitized_size: 0,
        original_sha256: hex::encode(Sha256::digest(body)),
        sanitized_sha256: String::new(),
        elapsed_ms: 0,
        complexity_level: 0.0,
        file_type_detection_method: "icap-header".to_string(),
        applied_policy_source: policy_source.to_string(),
        result_code: 422,
        result_label: "Disallowed".to_string(),
        content_items: vec![item.clone()],
        sanitisation_items: Vec::new(),
        allowed_items: Vec::new(),
        remedy_items: Vec::new(),
        issue_items: vec![item],
        archive_members: Vec::new(),
        archive_manifest: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_icap_clean_or_sanitised_report(
    outcome: CdrOutcome,
    policy_name: &str,
    policy_source: &str,
    engine: &str,
    filename: &str,
    original_size: usize,
    sanitized_size: usize,
    result_code: u16,
    sanitisation_items: Vec<CdrReportItem>,
) -> CdrAnalysisReport {
    CdrAnalysisReport {
        outcome,
        policy_name: policy_name.to_string(),
        engine: engine.to_string(),
        file_type: "multipart/form-data".to_string(),
        original_filename: filename.to_string(),
        sanitized_filename: filename.to_string(),
        mime: "multipart/form-data".to_string(),
        original_size,
        sanitized_size,
        original_sha256: String::new(),
        sanitized_sha256: String::new(),
        elapsed_ms: 0,
        complexity_level: 0.0,
        file_type_detection_method: "multipart".to_string(),
        applied_policy_source: policy_source.to_string(),
        result_code,
        result_label: match outcome {
            CdrOutcome::Sanitised => "Sanitised".to_string(),
            _ => "Clean".to_string(),
        },
        content_items: sanitisation_items.clone(),
        sanitisation_items,
        allowed_items: Vec::new(),
        remedy_items: Vec::new(),
        issue_items: Vec::new(),
        archive_members: Vec::new(),
        archive_manifest: None,
    }
}

/// Header line naming the malware engines that cleared a file, or nothing if it was not scanned.
/// Proxies can log it as evidence of scanning.
fn scan_engines_header(engines: &str) -> String {
    if engines.is_empty() {
        String::new()
    } else {
        format!(
            "X-Gantry-Scan-Engines: {}\r\n",
            sanitize_header_value(engines)
        )
    }
}

async fn write_204<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    engine: &str,
    policy_name: &str,
    policy_source: &str,
    result_code: u16,
    scan_engines: &str,
) -> anyhow::Result<()> {
    let scan_hdr = scan_engines_header(scan_engines);
    let resp = format!(
        "ICAP/1.0 204 No Modifications Needed\r\n\
         ISTag: {ICAP_ISTAG}\r\n\
         X-Gantry-CDR-Outcome: clean\r\n\
         X-Gantry-CDR-Engine: {}\r\n\
         X-Gantry-CDR-Policy: {}\r\n\
         X-Applied-Policy: {} ({})\r\n\
         X-Gantry-Result-Code: {result_code}\r\n\
         {scan_hdr}\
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

/// Read lines until `\r\n\r\n` (empty line) using strictly bounded streaming reads
/// (enforcing `MAX_HEADER_BLOCK_BYTES` during reads rather than unbounded `read_until`).
/// Returns `Ok(None)` on clean EOF before any bytes.
async fn read_header_block<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let remaining = MAX_HEADER_BLOCK_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            anyhow::bail!("ICAP header block exceeds maximum size");
        }
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if buf.is_empty() && line.is_empty() {
                    return Ok(None);
                }
                anyhow::bail!("Unexpected EOF while reading ICAP headers");
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if line.len() + take > remaining {
                    anyhow::bail!("ICAP header block exceeds maximum size");
                }
                line.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let len = available.len();
            if line.len() + len > remaining {
                anyhow::bail!("ICAP header block exceeds maximum size");
            }
            line.extend_from_slice(available);
            reader.consume(len);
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
    /// What the proxy says in one of its headers.
    fn told(&self, name: &str) -> Option<String> {
        let value = self.headers.get(name)?;
        let plain = value.chars().filter(|c| !c.is_control());
        Some(plain.take(256).collect())
    }

    /// Squid sends the user as `X-Client-Username`; most other proxies do not.
    fn person(&self) -> Option<String> {
        self.told("x-authenticated-user")
            .or_else(|| self.told("x-client-username"))
    }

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
    // Without it there is no telling whether a body follows, which would go through unchecked.
    let entries = match headers.get("encapsulated") {
        Some(value) => parse_encapsulated_header(value)?,
        None => Vec::new(),
    };
    if entries.is_empty() {
        anyhow::bail!("The request has no Encapsulated header");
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

/// Read an RFC 3507 ICAP chunked body (`<hex>[;ieof]\r\n<bytes>\r\n...0\r\n\r\n`) incrementally
/// in fixed 64 KiB slices (never pre-allocating attacker-declared `chunk_len` upfront).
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
    let mut scratch = [0u8; 64 * 1024];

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

        let mut remaining = chunk_len;
        while remaining > 0 {
            let to_read = remaining.min(scratch.len());
            let n = reader.read(&mut scratch[..to_read]).await?;
            if n == 0 {
                anyhow::bail!("Unexpected EOF while reading ICAP chunk payload");
            }
            body.extend_from_slice(&scratch[..n]);
            remaining -= n;
        }

        // Consume the `\r\n` (or `\n`) trailing the chunk payload.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf[..1]).await?;
        if crlf[0] == b'\r' {
            reader.read_exact(&mut crlf[1..2]).await?;
        }
    }

    Ok(body)
}

enum PolicyQueryParam {
    Absent,
    InvalidEmpty,
    Explicit(String),
}

/// Whether the proxy marked this service as carrying outbound files with `?outbound=true`.
///
/// File transfer products often submit files for sending in RESPMOD, which otherwise looks like a
/// download.
fn is_marked_outbound(uri: &str) -> bool {
    let query = uri.split_once('?').map_or("", |(_, query)| query);
    query.split('&').any(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, "true"));
        key.eq_ignore_ascii_case("outbound") && !value.eq_ignore_ascii_case("false")
    })
}

fn extract_policy_param(uri: &str) -> PolicyQueryParam {
    let Some((_, query_with_frag)) = uri.split_once('?') else {
        return PolicyQueryParam::Absent;
    };
    let query = query_with_frag.split('#').next().unwrap_or(query_with_frag);
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("policy") {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return PolicyQueryParam::InvalidEmpty;
            }
            let decoded = percent_decode(trimmed);
            if decoded.trim().is_empty() {
                return PolicyQueryParam::InvalidEmpty;
            }
            return PolicyQueryParam::Explicit(decoded);
        }
    }
    PolicyQueryParam::Absent
}

fn is_http_partial_content_response(res_hdr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(res_hdr);
    let mut lines = text.lines();
    if let Some(status_line) = lines.next() {
        if status_line.split_whitespace().nth(1) == Some("206") {
            return true;
        }
    }
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, _)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-range") {
                return true;
            }
        }
    }
    false
}

fn strip_range_headers(raw_hdr: &[u8]) -> (Vec<u8>, bool) {
    let text = String::from_utf8_lossy(raw_hdr);
    let mut lines = text.lines();
    let Some(start_line) = lines.next() else {
        return (raw_hdr.to_vec(), false);
    };
    let mut out = String::with_capacity(raw_hdr.len());
    out.push_str(start_line.trim_end_matches('\r'));
    out.push_str("\r\n");

    let mut stripped = false;
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, _)) = trimmed.split_once(':') {
            let lower = k.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "range" | "if-range") {
                stripped = true;
                continue;
            }
        }
        out.push_str(trimmed);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    if stripped {
        (out.into_bytes(), true)
    } else {
        (raw_hdr.to_vec(), false)
    }
}

fn find_non_identity_content_encoding(raw_hdr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw_hdr);
    for line in text.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-encoding") {
                for tok in v.split(',') {
                    let cleaned = tok.trim().to_ascii_lowercase();
                    if !cleaned.is_empty() && cleaned != "identity" {
                        return Some(cleaned);
                    }
                }
            }
        }
    }
    None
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

fn extract_header_from_block(raw_headers: &[u8], header_name_lower: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw_headers);
    for line in text.lines() {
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

fn is_multipart_form_data(content_type_header: &str) -> bool {
    content_type_header
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("multipart/form-data")
}

fn extract_multipart_boundary(content_type_header: &str) -> Option<String> {
    for param in content_type_header.split(';').skip(1) {
        let Some((k, v)) = param.trim().split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let trimmed = v.trim();
            let unquoted = if let Some(inner) = trimmed.strip_prefix('"') {
                inner.split('"').next().unwrap_or("")
            } else {
                trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches('\'')
            };
            if !unquoted.is_empty()
                && unquoted.len() <= 70
                && !unquoted.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

struct MultipartPart {
    raw_headers: Vec<u8>,
    body: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_multipart_parts(body: &[u8], boundary: &str) -> Result<Vec<MultipartPart>, String> {
    let dash_boundary = format!("--{boundary}");
    let delim = dash_boundary.as_bytes();
    let Some(first_pos) = find_subslice(body, delim) else {
        return Err("missing opening multipart boundary".to_string());
    };
    // Servers skip text before the first boundary and after the last. Refuse both, because a file
    // hidden there would be accepted by the server without being inspected here.
    if !body[..first_pos].iter().all(u8::is_ascii_whitespace) {
        return Err("unexpected data before the first multipart boundary".to_string());
    }

    let mut cursor = first_pos + delim.len();
    let mut parts = Vec::new();

    loop {
        if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == b"--" {
            // Reached closing `--boundary--`
            if parts.is_empty() {
                return Err("multipart upload contains no parts".to_string());
            }
            if !body[cursor + 2..].iter().all(u8::is_ascii_whitespace) {
                return Err("unexpected data after the closing multipart boundary".to_string());
            }
            return Ok(parts);
        }

        // Expect `\r\n` or `\n` immediately after boundary line (tolerate trailing horizontal whitespace)
        while cursor < body.len() && matches!(body[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == b"\r\n" {
            cursor += 2;
        } else if cursor < body.len() && body[cursor] == b'\n' {
            cursor += 1;
        } else {
            return Err("invalid line ending after multipart boundary".to_string());
        }

        if parts.len() >= MAX_MULTIPART_PARTS {
            return Err(format!(
                "multipart upload exceeds maximum of {MAX_MULTIPART_PARTS} parts"
            ));
        }

        // Split part headers from part body
        let rem = &body[cursor..];
        let (hdr_end, sep_len) = if let Some(p) = find_subslice(rem, b"\r\n\r\n") {
            (p, 4)
        } else if let Some(p) = find_subslice(rem, b"\n\n") {
            (p, 2)
        } else {
            return Err("unterminated multipart part header block".to_string());
        };

        if hdr_end > MAX_MULTIPART_PART_HEADER_BYTES {
            return Err("multipart part header block exceeds maximum size".to_string());
        }
        let raw_headers = rem[..hdr_end].to_vec();
        let body_start = cursor + hdr_end + sep_len;

        // Locate next boundary (`\r\n--boundary` or `\n--boundary`)
        let lf_delim = format!("\n--{boundary}");
        let after_hdrs = &body[body_start..];
        let (part_body_len, next_cursor) =
            // Take the nearest boundary with either line ending. Looking for `\r\n` first would skip
            // one written with `\n` and swallow the part behind it.
            if let Some(p) = find_subslice(after_hdrs, lf_delim.as_bytes()) {
                let has_cr = p > 0 && after_hdrs[p - 1] == b'\r';
                (p - usize::from(has_cr), body_start + p + lf_delim.len())
            } else {
                return Err("missing closing multipart boundary".to_string());
            };

        parts.push(MultipartPart {
            raw_headers,
            body: after_hdrs[..part_body_len].to_vec(),
        });
        cursor = next_cursor;
    }
}

fn reassemble_multipart_parts(parts: &[MultipartPart], boundary: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&part.raw_headers);
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(&part.body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

/// Rewrite encapsulated HTTP headers for a sanitised payload:
/// - Updates `Content-Length` to `new_len`
/// - Strips `Transfer-Encoding`, `Content-Encoding`, `Content-Range`, `Range`, `If-Range`
/// - Injects `X-Gantry-CDR-Outcome`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Gantry-CDR-Sanitised-Count`
fn rewrite_http_headers(raw_hdr: &[u8], new_len: usize, report: &CdrAnalysisReport) -> Vec<u8> {
    let mut text = String::from_utf8_lossy(raw_hdr).into_owned();
    if was_converted(report) {
        text = declare_utf8(&text);
    }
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
                    | "content-encoding"
                    | "content-range"
                    | "range"
                    | "if-range"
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

/// Whether the text was in another character set, so that the headers have to be changed as well.
fn was_converted(report: &CdrAnalysisReport) -> bool {
    report.remedy_items.iter().any(|i| i.code == "TXT-ENCODING")
}

/// Headers with the character set in `Content-Type` changed to UTF-8.
fn declare_utf8(headers: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut is_type = false;
    for line in headers.lines() {
        // The rest of the header before it.
        let is_continued = line.starts_with([' ', '\t']);
        if !is_continued {
            let name = line.split(':').next().unwrap_or_default().trim();
            is_type = name.eq_ignore_ascii_case("content-type");
        }
        match (is_type, is_continued) {
            (false, _) => out.push(line.to_string()),
            (true, false) => out.push(line.trim_end().to_string()),
            (true, true) => {
                let last = out.last_mut().expect("follows a header");
                last.push(' ');
                last.push_str(line.trim());
            }
        }
    }
    for line in &mut out {
        let name = line.split(':').next().unwrap_or_default().trim();
        if name.eq_ignore_ascii_case("content-type") {
            *line = with_utf8_charset(line);
        }
    }
    out.join("\r\n")
}

/// A `Content-Type` header with any `charset` replaced by UTF-8.
fn with_utf8_charset(header: &str) -> String {
    let mut parts = header.split(';').map(str::trim);
    let kind = parts.next().unwrap_or_default().to_string();
    let others = parts.filter(|part| {
        let name = part.split('=').next().unwrap_or_default().trim();
        !name.is_empty() && !name.eq_ignore_ascii_case("charset")
    });
    others.fold(kind, |header, part| header + "; " + part) + "; charset=utf-8"
}

fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .collect()
}

/// Entry point for the `icap` fuzz target in `fuzz/`: read a request as the server would, then
/// check that rebuilding an upload form leaves its parts as they were.
#[cfg(fuzzing)]
pub fn fuzz_request(data: &[u8]) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut reader = data;
        let Ok(Some(head)) = read_header_block(&mut reader).await else {
            return;
        };
        let Ok(request) = parse_icap_request_headers(&head) else {
            return;
        };
        let _ = (extract_policy_param(&request.uri), request.allow_204());
        let is_respmod = request.method == "RESPMOD";
        let mut replies = Vec::new();
        let Ok(payload) =
            read_encapsulated_payload(&mut reader, &mut replies, &request.headers, is_respmod)
                .await
        else {
            return;
        };
        let (req, res) = (payload.req_hdr.as_deref(), payload.res_hdr.as_deref());
        let _ = names_for_message(req, res, is_respmod, b"");
        for header in [req, res].into_iter().flatten() {
            let _ = strip_range_headers(header);
            let _ = find_non_identity_content_encoding(header);
        }
        let (Some(header), Some(body)) = (req, payload.body) else {
            return;
        };
        let Some(content_type) = extract_http_header(header, "content-type") else {
            return;
        };
        let _ = RequestText::parse(&content_type, &body);
        let Some(boundary) = extract_multipart_boundary(&content_type) else {
            return;
        };
        if let Ok(parts) = parse_multipart_parts(&body, &boundary) {
            let rebuilt = reassemble_multipart_parts(&parts, &boundary);
            let again = parse_multipart_parts(&rebuilt, &boundary).expect("rebuilt form is valid");
            let flat = |parts: Vec<MultipartPart>| -> Vec<_> {
                parts.into_iter().map(|p| (p.raw_headers, p.body)).collect()
            };
            assert_eq!(flat(parts), flat(again), "rebuilding changed a form");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{load_icap_tls_acceptor, Answer, AsyncWriteExt};
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::SigningKey;

    /// Self-signed Ed25519 test certificate for the fixed seed `[7u8; 32]` (CN=gantry-icaps-test).
    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBLTCB4KADAgECAhR9Id/nq2o0i/XHyz+GtLjmy1r+1zAFBgMrZXAwHDEaMBgG
A1UEAwwRZ2FudHJ5LWljYXBzLXRlc3QwIBcNMjYxMjE5MTkyMzU3WhgPMjEyNjEx
MjUxOTIzNTdaMBwxGjAYBgNVBAMMEWdhbnRyeS1pY2Fwcy10ZXN0MCowBQYDK2Vw
AyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iyjMjAwMB0GA1UdDgQW
BBRMXs5AI6A0HuKs/8xNFxVKhU8C5TAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANB
AIUOUOLwbKLYHo+7gQfj6wXZfPKJocCgiGozJ2MObD/OoM1jGyWf4nyQzHR5EjMu
MNGVdij9Mo+/WDPuSlPs6Aw=
-----END CERTIFICATE-----
";

    fn test_key_pem() -> String {
        SigningKey::from_bytes(&[7u8; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string()
    }

    fn write(dir: &tempfile::TempDir, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, body).expect("write test pem");
        path
    }

    #[tokio::test]
    async fn a_failed_check_is_reported_unless_a_reply_has_begun() {
        for begun in ["", "ICAP/1.0 200 OK\r\n"] {
            let mut sent = Vec::new();
            let mut answer = Answer {
                to: &mut sent,
                has_started: false,
            };
            if !begun.is_empty() {
                answer.write_all(begun.as_bytes()).await.unwrap();
            }
            answer.fail().await;
            let sent = String::from_utf8(sent).unwrap();
            if begun.is_empty() {
                assert!(sent.starts_with("ICAP/1.0 500 "), "{sent}");
            } else {
                assert_eq!(sent, begun);
            }
        }
    }

    #[test]
    fn loads_pem_cert_chain_and_pkcs8_key() {
        let dir = tempfile::tempdir().unwrap();
        let cert = write(&dir, "cert.pem", TEST_CERT_PEM);
        let key = write(&dir, "key.pem", &test_key_pem());
        load_icap_tls_acceptor(&cert, &key).expect("valid ICAPS TLS material");
    }

    #[test]
    fn rejects_cert_file_without_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let cert = write(&dir, "cert.pem", "not a pem file\n");
        let key = write(&dir, "key.pem", &test_key_pem());
        let err = load_icap_tls_acceptor(&cert, &key)
            .err()
            .expect("must fail");
        assert!(
            err.to_string().contains("No PEM certificates found"),
            "{err}"
        );
    }

    #[test]
    fn rejects_key_file_without_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let cert = write(&dir, "cert.pem", TEST_CERT_PEM);
        let key = write(&dir, "key.pem", TEST_CERT_PEM);
        let err = load_icap_tls_acceptor(&cert, &key)
            .err()
            .expect("must fail");
        assert!(err.to_string().contains("No private key found"), "{err}");
    }
}
