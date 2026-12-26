//! Out-of-process OS-resource-limited & Linux `seccomp-bpf`-locked worker isolation
//! (`gantry --cdr-worker` and `gantry --parser-worker`).
//!
//! When `--cdr-sandbox` (`GANTRY_CDR_SANDBOX=true`, enabled by default) is active, untrusted
//! document/image/archive CDR reconstruction AND untrusted triage parsers (`Extract`,
//! `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp`, `VulnSbom`) run inside short-lived
//! child processes of the `gantry` binary with:
//! - cleared environment (zero inherited secrets),
//! - OS `setrlimit` caps (`RLIMIT_CORE=0`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, Linux `RLIMIT_AS`),
//! - Linux `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and strict `seccomp-bpf` zero-filesystem /
//!   zero-network / zero-exec / W^X (`PROT_EXEC` denied) syscall lockdown,
//! - bounded concurrency semaphore, bounded streaming stdout/stderr framing, and parent wall-clock
//!   `kill_on_drop(true)`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gantry_models::{
    CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem, FileInfo, ServiceSpec,
};
use gantry_services::{
    add_configured_advisories, assess_bytes_sbom_vuln, BinaryInspectorService, ExtractService,
    GantryService, HiddenTextAnalyzerService, ModelInspectorService, NoopListLookup,
    ProactiveDlpService, QrCodeReaderService, SbomVulnReport, ScriptDocAnalyzerService,
    ServiceOutput, ServiceRequest, StaticSignatureProvider, VulnSbomService,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tracing::warn;

const MAX_SANDBOX_META_BYTES: usize = 4 * 1024 * 1024;
/// What a worker takes: the largest file that can be allowed, and what is around it.
const MAX_SANDBOX_PAYLOAD_BYTES: usize = (crate::config::MOST_FILE_MIB as usize + 1) << 20;
const MAX_SANDBOX_STDERR_BYTES: u64 = 64 * 1024;
const MAX_CONCURRENT_CDR_WORKERS: usize = 8;

/// The largest answer that is taken from a worker.
fn largest_answer() -> usize {
    (256 << 20).max(gantry_services::cdr::largest_file() / 4 * 5)
}

/// The memory for a worker: enough for a few copies of a large file.
#[cfg(target_os = "linux")]
fn worker_memory(file: usize) -> u64 {
    (512 << 20).max((256 << 20) + 4 * file as u64)
}

static CDR_WORKER_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn worker_semaphore() -> &'static Arc<Semaphore> {
    CDR_WORKER_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_CDR_WORKERS)))
}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerMeta {
    file_type: String,
    filename: String,
    policy: CdrPolicy,
    #[serde(default)]
    decryption_passwords: Vec<String>,
}

fn identify_lightweight_file_type(bytes: &[u8], filename: &str) -> String {
    let fname_opt = if filename.trim().is_empty() {
        None
    } else {
        Some(filename)
    };
    gantry_identify::identify_binary(bytes)
        .unwrap_or_else(|| gantry_identify::identify_text(bytes, fname_opt))
        .file_type
}

/// Entrypoint for `gantry --cdr-worker`: reads a single framed CDR request from `stdin`,
/// applies OS resource limits, executes `protect_bytes`, writes a framed response to `stdout`,
/// and exits cleanly.
pub fn run_cdr_worker_stdio() -> anyhow::Result<()> {
    let mut stdin = std::io::stdin().lock();

    let mut meta_len_buf = [0u8; 4];
    stdin.read_exact(&mut meta_len_buf)?;
    let meta_len = u32::from_be_bytes(meta_len_buf) as usize;
    if meta_len == 0 || meta_len > MAX_SANDBOX_META_BYTES {
        anyhow::bail!("invalid CDR worker metadata length: {meta_len}");
    }
    let mut meta_buf = vec![0u8; meta_len];
    stdin.read_exact(&mut meta_buf)?;
    let mut meta: WorkerMeta = serde_json::from_slice(&meta_buf)?;
    meta.policy.decryption_passwords = meta.decryption_passwords;

    let mut raw_len_buf = [0u8; 4];
    stdin.read_exact(&mut raw_len_buf)?;
    let raw_len = u32::from_be_bytes(raw_len_buf) as usize;
    if raw_len > MAX_SANDBOX_PAYLOAD_BYTES {
        anyhow::bail!("CDR worker payload exceeds maximum size: {raw_len}");
    }
    let mut raw_bytes = vec![0u8; raw_len];
    stdin.read_exact(&mut raw_bytes)?;
    drop(stdin);

    apply_worker_rlimits(meta.policy.sys.timeout_secs, raw_bytes.len())?;
    crate::seccomp::apply_worker_seccomp()?;

    let effective_file_type = if meta.file_type.trim().is_empty() {
        identify_lightweight_file_type(&raw_bytes, &meta.filename)
    } else {
        meta.file_type.clone()
    };

    let (report, sanitized_opt) = gantry_services::cdr::protect_bytes(
        &raw_bytes,
        &effective_file_type,
        &meta.filename,
        &meta.policy,
    );

    let report_json = serde_json::to_vec(&report)?;
    if report_json.len() > MAX_SANDBOX_META_BYTES {
        anyhow::bail!(
            "CDR worker report JSON exceeds maximum size: {} bytes",
            report_json.len()
        );
    }
    if let Some(ref san) = sanitized_opt {
        if san.len() > MAX_SANDBOX_PAYLOAD_BYTES {
            anyhow::bail!(
                "CDR worker sanitized payload exceeds maximum size: {} bytes",
                san.len()
            );
        }
    }

    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&(report_json.len() as u32).to_be_bytes())?;
    stdout.write_all(&report_json)?;
    match sanitized_opt {
        Some(san) => {
            stdout.write_all(&[1u8])?;
            stdout.write_all(&(san.len() as u32).to_be_bytes())?;
            stdout.write_all(&san)?;
        }
        None => {
            stdout.write_all(&[0u8])?;
        }
    }
    stdout.flush()?;
    Ok(())
}

#[cfg(unix)]
macro_rules! set_rlimit_capped {
    ($resource:expr, $desired:expr, $name:expr) => {{
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let get_rc = unsafe { libc::getrlimit($resource, &mut current) };
        let capped = if get_rc == 0 && current.rlim_max != libc::RLIM_INFINITY {
            ($desired as libc::rlim_t).min(current.rlim_max)
        } else {
            $desired as libc::rlim_t
        };
        let limit = libc::rlimit {
            rlim_cur: capped,
            rlim_max: capped,
        };
        let set_rc = unsafe { libc::setrlimit($resource, &limit) };
        if set_rc != 0 {
            anyhow::bail!(
                "setrlimit({}) failed: {}",
                $name,
                std::io::Error::last_os_error()
            );
        }
    }};
}

#[cfg(unix)]
fn apply_worker_rlimits(timeout_secs: u64, _file: usize) -> anyhow::Result<()> {
    // Disable core dumps so untrusted payload bytes are never written to disk on crash.
    set_rlimit_capped!(libc::RLIMIT_CORE, 0u64, "RLIMIT_CORE");

    // Hard CPU time cap
    let cpu_secs = timeout_secs.clamp(1, 300).saturating_add(5);
    set_rlimit_capped!(libc::RLIMIT_CPU, cpu_secs, "RLIMIT_CPU");

    // Minimal open file descriptor cap (stdin/stdout/stderr + tiny scratch margin)
    set_rlimit_capped!(libc::RLIMIT_NOFILE, 64u64, "RLIMIT_NOFILE");

    // Linux virtual memory cap (macOS dyld/allocator reserves >1 GiB virtual space at startup)
    #[cfg(target_os = "linux")]
    {
        set_rlimit_capped!(libc::RLIMIT_AS, worker_memory(_file), "RLIMIT_AS");
    }

    Ok(())
}

#[cfg(not(unix))]
fn apply_worker_rlimits(_timeout_secs: u64, _file: usize) -> anyhow::Result<()> {
    Ok(())
}

enum StdoutReadError {
    CapExceeded(String),
    Protocol(String),
    EofOrIo(String),
}

impl StdoutReadError {
    fn into_message(self) -> String {
        match self {
            StdoutReadError::CapExceeded(m)
            | StdoutReadError::Protocol(m)
            | StdoutReadError::EofOrIo(m) => m,
        }
    }
}

async fn read_bounded_worker_stdout(
    mut stdout: tokio::process::ChildStdout,
) -> Result<(CdrAnalysisReport, Option<Vec<u8>>), StdoutReadError> {
    let mut rep_len_buf = [0u8; 4];
    stdout
        .read_exact(&mut rep_len_buf)
        .await
        .map_err(|e| StdoutReadError::EofOrIo(format!("failed reading report length: {e}")))?;
    let rep_len = u32::from_be_bytes(rep_len_buf) as usize;
    if rep_len == 0 || rep_len > MAX_SANDBOX_META_BYTES {
        return Err(StdoutReadError::CapExceeded(format!(
            "invalid report frame length: {rep_len} (max {MAX_SANDBOX_META_BYTES})"
        )));
    }
    let mut rep_buf = vec![0u8; rep_len];
    stdout
        .read_exact(&mut rep_buf)
        .await
        .map_err(|e| StdoutReadError::EofOrIo(format!("failed reading report frame: {e}")))?;
    let report: CdrAnalysisReport = serde_json::from_slice(&rep_buf)
        .map_err(|e| StdoutReadError::Protocol(format!("malformed report JSON: {e}")))?;

    let mut has_san = [0u8; 1];
    stdout
        .read_exact(&mut has_san)
        .await
        .map_err(|e| StdoutReadError::EofOrIo(format!("failed reading sanitized flag: {e}")))?;
    let sanitized_opt = match has_san[0] {
        0 => None,
        1 => {
            let mut san_len_buf = [0u8; 4];
            stdout.read_exact(&mut san_len_buf).await.map_err(|e| {
                StdoutReadError::EofOrIo(format!("failed reading sanitized length: {e}"))
            })?;
            let san_len = u32::from_be_bytes(san_len_buf) as usize;
            if san_len > largest_answer() {
                return Err(StdoutReadError::CapExceeded(format!(
                    "invalid sanitized frame length: {san_len} (max {})",
                    largest_answer()
                )));
            }
            let mut san_buf = vec![0u8; san_len];
            stdout.read_exact(&mut san_buf).await.map_err(|e| {
                StdoutReadError::EofOrIo(format!("failed reading sanitized payload: {e}"))
            })?;
            Some(san_buf)
        }
        other => {
            return Err(StdoutReadError::Protocol(format!(
                "invalid sanitized flag byte: {other}"
            )));
        }
    };

    // Reject unexpected trailing output so a misbehaving worker cannot stream unboundedly.
    let mut trailing = [0u8; 1];
    match stdout.read(&mut trailing).await {
        Ok(0) => Ok((report, sanitized_opt)),
        Ok(_) => Err(StdoutReadError::CapExceeded(
            "CDR worker emitted unexpected trailing bytes on stdout".to_string(),
        )),
        Err(e) => Err(StdoutReadError::EofOrIo(format!(
            "failed verifying stdout EOF: {e}"
        ))),
    }
}

async fn read_bounded_stderr(stderr: tokio::process::ChildStderr) -> Result<Vec<u8>, Vec<u8>> {
    let mut buf = Vec::new();
    let mut limited = stderr.take(MAX_SANDBOX_STDERR_BYTES + 1);
    let _ = limited.read_to_end(&mut buf).await;
    if (buf.len() as u64) > MAX_SANDBOX_STDERR_BYTES {
        buf.truncate(MAX_SANDBOX_STDERR_BYTES as usize);
        return Err(buf);
    }
    Ok(buf)
}

/// The program that is running. An upgrade can replace or delete its file before the restart. Linux
/// still knows the one that runs, which is also the version that the worker has to be.
fn own_program() -> std::io::Result<std::path::PathBuf> {
    let running = std::path::Path::new("/proc/self/exe");
    if cfg!(target_os = "linux") && running.exists() {
        return Ok(running.to_path_buf());
    }
    std::env::current_exe()
}

/// Execute CDR protection either in-process (when `sandbox == false`) or inside an isolated
/// `gantry --cdr-worker` child process with OS rlimits and wall-clock timeout (when `sandbox == true`).
///
/// Passing an empty `file_type` performs lightweight file-type identification inside the
/// isolated worker (or `spawn_blocking` task) without computing unused cryptographic/ssdeep digests.
pub async fn protect_bytes_with_isolation(
    bytes: Vec<u8>,
    file_type: String,
    filename: String,
    policy: CdrPolicy,
    sandbox: bool,
) -> anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)> {
    let started = Instant::now();
    let mut policy = policy;
    policy.sys.timeout_secs = gantry_services::cdr::seconds_to_clean(&policy, bytes.len());
    let timeout_secs = policy.sys.timeout_secs.clamp(1, 300);
    // The worker does not know the settings of this server.
    policy.sys.max_input_bytes = gantry_services::cdr::largest_input(&policy);

    // Bound concurrent CDR execution to prevent host PID / RAM / CPU exhaustion.
    let acquire_budget = Duration::from_secs(timeout_secs.min(10));
    let _permit = match tokio::time::timeout(
        acquire_budget,
        worker_semaphore().clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(_)) | Err(_) => {
            let orig_sha = hex::encode(Sha256::digest(&bytes));
            let orig_len = bytes.len();
            warn!(
                filename = %filename,
                max_workers = MAX_CONCURRENT_CDR_WORKERS,
                "CDR worker pool saturated; failing closed"
            );
            return Ok((
                build_sandbox_disallowed_report(
                    &policy.name,
                    &file_type,
                    &filename,
                    orig_len,
                    &orig_sha,
                    started.elapsed().as_millis() as u64,
                    9006,
                    "SYS-SANDBOX-BUSY",
                    "CDR isolation worker pool is saturated; please retry shortly".to_string(),
                ),
                None,
            ));
        }
    };

    if !sandbox {
        return tokio::task::spawn_blocking(move || {
            let effective_ft = if file_type.trim().is_empty() {
                identify_lightweight_file_type(&bytes, &filename)
            } else {
                file_type
            };
            gantry_services::cdr::protect_bytes(&bytes, &effective_ft, &filename, &policy)
        })
        .await
        .map_err(|e| anyhow::anyhow!("CDR task panicked: {e}"));
    }

    let orig_sha = hex::encode(Sha256::digest(&bytes));
    let orig_len = bytes.len();

    let exe = own_program()?;
    let meta_json = serde_json::to_vec(&WorkerMeta {
        file_type: file_type.clone(),
        filename: filename.clone(),
        policy: policy.clone(),
        decryption_passwords: policy.decryption_passwords.clone(),
    })?;

    // Clear parent environment so secrets (API keys, callback secrets, tokens, etc.)
    // are NEVER inherited by the untrusted document-parsing worker process.
    let mut cmd = tokio::process::Command::new(exe);
    cmd.arg("--cdr-worker").env_clear();
    for var in ["PATH", "TMPDIR", "TEMP", "TMP", "RUST_LOG"] {
        if let Ok(val) = std::env::var(var) {
            cmd.env(var, val);
        }
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let stdin_opt = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to capture CDR worker stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to capture CDR worker stderr"))?;

    let wait_budget = Duration::from_secs(timeout_secs.saturating_add(2));
    let run_res = tokio::time::timeout(wait_budget, async {
        let stdin_fut = async {
            if let Some(mut stdin) = stdin_opt {
                let meta_len_bytes = (meta_json.len() as u32).to_be_bytes();
                let raw_len_bytes = (bytes.len() as u32).to_be_bytes();
                let write_res = async {
                    stdin.write_all(&meta_len_bytes).await?;
                    stdin.write_all(&meta_json).await?;
                    stdin.write_all(&raw_len_bytes).await?;
                    stdin.write_all(&bytes).await?;
                    stdin.shutdown().await?;
                    Ok::<(), std::io::Error>(())
                }
                .await;
                if let Err(err) = write_res {
                    warn!(error = %err, "failed streaming payload to isolated CDR worker");
                }
            }
        };

        let mut stdin_fut = std::pin::pin!(stdin_fut);
        let mut stdout_fut = std::pin::pin!(read_bounded_worker_stdout(stdout));
        let mut stderr_fut = std::pin::pin!(read_bounded_stderr(stderr));

        type WorkerStdoutResult = Result<(CdrAnalysisReport, Option<Vec<u8>>), StdoutReadError>;
        let mut stdin_done = false;
        let mut stdout_res: Option<WorkerStdoutResult> = None;
        let mut stderr_res: Option<Result<Vec<u8>, Vec<u8>>> = None;

        while stdout_res.is_none() || stderr_res.is_none() {
            tokio::select! {
                _ = &mut stdin_fut, if !stdin_done => {
                    stdin_done = true;
                }
                res = &mut stdout_fut, if stdout_res.is_none() => {
                    match res {
                        Err(err @ (StdoutReadError::CapExceeded(_) | StdoutReadError::Protocol(_))) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            return Err(anyhow::anyhow!(err.into_message()));
                        }
                        other => {
                            stdout_res = Some(other);
                        }
                    }
                }
                res = &mut stderr_fut, if stderr_res.is_none() => {
                    if let Err(partial) = res {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        let preview: String = String::from_utf8_lossy(&partial)
                            .trim()
                            .chars()
                            .take(256)
                            .collect();
                        return Err(anyhow::anyhow!(
                            "CDR worker stderr exceeded {MAX_SANDBOX_STDERR_BYTES} byte cap: {preview}"
                        ));
                    }
                    stderr_res = Some(res);
                }
            }
        }

        let status = child.wait().await?;
        let stderr_bytes = stderr_res
            .and_then(Result::ok)
            .unwrap_or_default();
        let stdout_parsed = stdout_res.expect("stdout completed");
        Ok::<_, anyhow::Error>((status, stdout_parsed, stderr_bytes))
    })
    .await;

    let (status, stdout_parsed, stderr_bytes) = match run_res {
        Ok(Ok(triple)) => triple,
        Ok(Err(err)) => {
            warn!(error = %err, filename = %filename, "isolated CDR worker violated protocol or output cap; failing closed");
            return Ok((
                build_sandbox_disallowed_report(
                    &policy.name,
                    &file_type,
                    &filename,
                    orig_len,
                    &orig_sha,
                    started.elapsed().as_millis() as u64,
                    9006,
                    "SYS-SANDBOX-PROTOCOL",
                    format!(
                        "Isolated CDR worker terminated due to output/protocol violation: {err}"
                    ),
                ),
                None,
            ));
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            warn!(
                filename = %filename,
                timeout_secs,
                "isolated CDR worker exceeded wall-clock timeout; killed and failing closed"
            );
            return Ok((
                build_sandbox_disallowed_report(
                    &policy.name,
                    &file_type,
                    &filename,
                    orig_len,
                    &orig_sha,
                    started.elapsed().as_millis() as u64,
                    9005,
                    "SYS-TIMEOUT",
                    format!(
                        "Isolated CDR worker exceeded timeout ({timeout_secs}s) and was terminated"
                    ),
                ),
                None,
            ));
        }
    };

    if !status.success() {
        let stderr_preview: String = String::from_utf8_lossy(&stderr_bytes)
            .trim()
            .chars()
            .take(512)
            .collect();
        warn!(
            status = %status,
            stderr = %stderr_preview,
            filename = %filename,
            "isolated CDR worker terminated abnormally; failing closed"
        );
        return Ok((
            build_sandbox_disallowed_report(
                &policy.name,
                &file_type,
                &filename,
                orig_len,
                &orig_sha,
                started.elapsed().as_millis() as u64,
                9006,
                "SYS-SANDBOX-CRASH",
                format!(
                    "Isolated CDR worker terminated abnormally ({}){}",
                    status,
                    if stderr_preview.is_empty() {
                        String::new()
                    } else {
                        format!(": {stderr_preview}")
                    }
                ),
            ),
            None,
        ));
    }

    match stdout_parsed {
        Ok(result) => Ok(result),
        Err(err) => {
            let msg = err.into_message();
            warn!(error = %msg, "isolated CDR worker produced malformed output; failing closed");
            Ok((
                build_sandbox_disallowed_report(
                    &policy.name,
                    &file_type,
                    &filename,
                    orig_len,
                    &orig_sha,
                    started.elapsed().as_millis() as u64,
                    9006,
                    "SYS-SANDBOX-PROTOCOL",
                    format!("Isolated CDR worker returned malformed output: {msg}"),
                ),
                None,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sandbox_disallowed_report(
    policy_name: &str,
    file_type: &str,
    filename: &str,
    original_size: usize,
    original_sha256: &str,
    elapsed_ms: u64,
    item_id: u32,
    code: &str,
    description: String,
) -> CdrAnalysisReport {
    let item = CdrReportItem {
        item_id,
        code: code.to_string(),
        category: "sys.sandbox".to_string(),
        location: "cdr-worker".to_string(),
        description,
        risk_level: "high".to_string(),
        action_taken: "disallowed".to_string(),
        instance_count: 1,
    };
    CdrAnalysisReport {
        outcome: CdrOutcome::Disallowed,
        policy_name: policy_name.to_string(),
        engine: "cdr-sandbox".to_string(),
        file_type: file_type.to_string(),
        original_filename: filename.to_string(),
        sanitized_filename: filename.to_string(),
        mime: "application/octet-stream".to_string(),
        original_size,
        sanitized_size: 0,
        original_sha256: original_sha256.to_string(),
        sanitized_sha256: String::new(),
        elapsed_ms,
        complexity_level: 0.0,
        file_type_detection_method: "sandbox".to_string(),
        applied_policy_source: "default".to_string(),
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

// ============================================================================
// Isolated Untrusted-File Parser Worker (`gantry --parser-worker`)
// ============================================================================

const MAX_CONCURRENT_PARSER_WORKERS: usize = 8;

static PARSER_WORKER_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn parser_worker_semaphore() -> &'static Arc<Semaphore> {
    PARSER_WORKER_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PARSER_WORKERS)))
}

#[derive(Debug, Serialize, Deserialize)]
struct ParserWorkerMeta {
    service_name: String,
    sid: String,
    sha256: String,
    file_name: String,
    file_info: FileInfo,
    depth: u32,
    max_depth: u32,
    deep_scan: bool,
    service_params: BTreeMap<String, serde_json::Value>,
    temp_data: BTreeMap<String, serde_json::Value>,
    timeout_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
enum ParserWorkerResponse {
    ServiceOutput(ServiceOutput),
    SbomReport(SbomVulnReport),
}

/// Entrypoint for `gantry --parser-worker`: reads a single framed parser request from `stdin`,
/// applies OS resource limits and Linux `seccomp-bpf` lockdown, executes the requested untrusted
/// parser service synchronously on a single thread, writes the framed response to `stdout`, and
/// exits cleanly.
pub fn run_parser_worker_stdio() -> anyhow::Result<()> {
    let mut stdin = std::io::stdin().lock();

    let mut meta_len_buf = [0u8; 4];
    stdin.read_exact(&mut meta_len_buf)?;
    let meta_len = u32::from_be_bytes(meta_len_buf) as usize;
    if meta_len == 0 || meta_len > MAX_SANDBOX_META_BYTES {
        anyhow::bail!("invalid parser worker metadata length: {meta_len}");
    }
    let mut meta_buf = vec![0u8; meta_len];
    stdin.read_exact(&mut meta_buf)?;
    let meta: ParserWorkerMeta = serde_json::from_slice(&meta_buf)?;

    let mut raw_len_buf = [0u8; 4];
    stdin.read_exact(&mut raw_len_buf)?;
    let raw_len = u32::from_be_bytes(raw_len_buf) as usize;
    if raw_len > MAX_SANDBOX_PAYLOAD_BYTES {
        anyhow::bail!("parser worker payload exceeds maximum size: {raw_len}");
    }
    let mut raw_bytes = vec![0u8; raw_len];
    stdin.read_exact(&mut raw_bytes)?;
    drop(stdin);

    apply_worker_rlimits(meta.timeout_secs.clamp(5, 300), raw_bytes.len())?;
    crate::seccomp::apply_worker_seccomp()?;

    let req = ServiceRequest {
        sid: meta.sid,
        sha256: meta.sha256,
        file_name: meta.file_name,
        file_bytes: Arc::new(raw_bytes),
        file_info: meta.file_info,
        depth: meta.depth,
        max_depth: meta.max_depth,
        deep_scan: meta.deep_scan,
        service_params: meta.service_params,
        temp_data: meta.temp_data,
        lists: Arc::new(NoopListLookup),
        signatures: Arc::new(StaticSignatureProvider::default()),
    };

    let response = match meta.service_name.as_str() {
        "Extract" => ParserWorkerResponse::ServiceOutput(ExtractService::new().execute_sync(&req)?),
        "BinaryInspector" => {
            ParserWorkerResponse::ServiceOutput(BinaryInspectorService::new().execute_sync(&req)?)
        }
        "ScriptDocAnalyzer" => {
            ParserWorkerResponse::ServiceOutput(ScriptDocAnalyzerService::new().execute_sync(&req)?)
        }
        "QrCodeReader" => {
            ParserWorkerResponse::ServiceOutput(QrCodeReaderService::new().execute_sync(&req)?)
        }
        "HiddenTextAnalyzer" => ParserWorkerResponse::ServiceOutput(
            HiddenTextAnalyzerService::new().execute_sync(&req)?,
        ),
        "ModelInspector" => {
            ParserWorkerResponse::ServiceOutput(ModelInspectorService::new().execute_sync(&req)?)
        }
        "ProactiveDlp" => {
            ParserWorkerResponse::ServiceOutput(ProactiveDlpService::new().execute_sync(&req)?)
        }
        "VulnSbom" => {
            let report = assess_bytes_sbom_vuln(
                &req.file_bytes,
                &req.file_info.file_type,
                &req.file_name,
                &req.sha256,
                None,
            );
            ParserWorkerResponse::SbomReport(report)
        }
        other => anyhow::bail!("unsupported sandboxed parser service: '{other}'"),
    };

    let resp_json = serde_json::to_vec(&response)?;
    if resp_json.len() > MAX_SANDBOX_PAYLOAD_BYTES {
        anyhow::bail!(
            "parser worker output exceeds maximum size: {} bytes",
            resp_json.len()
        );
    }

    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&(resp_json.len() as u32).to_be_bytes())?;
    stdout.write_all(&resp_json)?;
    stdout.flush()?;
    Ok(())
}

async fn read_bounded_parser_stdout(
    mut stdout: tokio::process::ChildStdout,
) -> Result<ParserWorkerResponse, StdoutReadError> {
    let mut len_buf = [0u8; 4];
    stdout.read_exact(&mut len_buf).await.map_err(|e| {
        StdoutReadError::EofOrIo(format!("failed reading parser output length: {e}"))
    })?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_SANDBOX_PAYLOAD_BYTES {
        return Err(StdoutReadError::CapExceeded(format!(
            "invalid parser output frame length: {resp_len} (max {MAX_SANDBOX_PAYLOAD_BYTES})"
        )));
    }
    let mut buf = vec![0u8; resp_len];
    stdout.read_exact(&mut buf).await.map_err(|e| {
        StdoutReadError::EofOrIo(format!("failed reading parser output frame: {e}"))
    })?;
    let parsed: ParserWorkerResponse = serde_json::from_slice(&buf)
        .map_err(|e| StdoutReadError::Protocol(format!("malformed parser output JSON: {e}")))?;

    let mut trailing = [0u8; 1];
    match stdout.read(&mut trailing).await {
        Ok(0) => Ok(parsed),
        Ok(_) => Err(StdoutReadError::CapExceeded(
            "parser worker emitted unexpected trailing bytes on stdout".to_string(),
        )),
        Err(e) => Err(StdoutReadError::EofOrIo(format!(
            "failed verifying parser stdout EOF: {e}"
        ))),
    }
}

async fn run_parser_in_sandbox(
    service_name: &str,
    timeout_secs: u64,
    req: &ServiceRequest,
) -> anyhow::Result<ParserWorkerResponse> {
    let timeout_secs = timeout_secs.clamp(5, 300);
    let acquire_budget = Duration::from_secs(timeout_secs.min(10));
    let _permit = tokio::time::timeout(
        acquire_budget,
        parser_worker_semaphore().clone().acquire_owned(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("isolated parser worker pool saturated for '{service_name}'"))?
    .map_err(|_| anyhow::anyhow!("isolated parser worker semaphore closed"))?;

    let exe = own_program()?;
    let meta = ParserWorkerMeta {
        service_name: service_name.to_string(),
        sid: req.sid.clone(),
        sha256: req.sha256.clone(),
        file_name: req.file_name.clone(),
        file_info: req.file_info.clone(),
        depth: req.depth,
        max_depth: req.max_depth,
        deep_scan: req.deep_scan,
        service_params: req.service_params.clone(),
        temp_data: req.temp_data.clone(),
        timeout_secs,
    };
    let meta_json = serde_json::to_vec(&meta)?;

    let mut cmd = tokio::process::Command::new(exe);
    cmd.arg("--parser-worker").env_clear();
    for var in ["PATH", "RUST_LOG"] {
        if let Ok(val) = std::env::var(var) {
            cmd.env(var, val);
        }
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let stdin_opt = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to capture parser worker stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to capture parser worker stderr"))?;

    let file_bytes = Arc::clone(&req.file_bytes);
    let wait_budget = Duration::from_secs(timeout_secs.saturating_add(2));
    let run_res = tokio::time::timeout(wait_budget, async {
        let stdin_fut = async {
            if let Some(mut stdin) = stdin_opt {
                let meta_len_bytes = (meta_json.len() as u32).to_be_bytes();
                let raw_len_bytes = (file_bytes.len() as u32).to_be_bytes();
                let write_res = async {
                    stdin.write_all(&meta_len_bytes).await?;
                    stdin.write_all(&meta_json).await?;
                    stdin.write_all(&raw_len_bytes).await?;
                    stdin.write_all(&file_bytes).await?;
                    stdin.shutdown().await
                }
                .await;
                if let Err(err) = write_res {
                    warn!(service = %service_name, error = %err, "isolated parser worker stdin write failed");
                }
            }
        };

        let mut stdin_fut = std::pin::pin!(stdin_fut);
        let mut stdout_fut = std::pin::pin!(read_bounded_parser_stdout(stdout));
        let mut stderr_fut = std::pin::pin!(read_bounded_stderr(stderr));

        type ParserStdoutResult = Result<ParserWorkerResponse, StdoutReadError>;
        let mut stdin_done = false;
        let mut stdout_res: Option<ParserStdoutResult> = None;
        let mut stderr_res: Option<Result<Vec<u8>, Vec<u8>>> = None;

        while stdout_res.is_none() || stderr_res.is_none() {
            tokio::select! {
                _ = &mut stdin_fut, if !stdin_done => {
                    stdin_done = true;
                }
                res = &mut stdout_fut, if stdout_res.is_none() => {
                    match res {
                        Err(StdoutReadError::CapExceeded(msg)) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            return Err(anyhow::anyhow!(
                                "isolated parser worker '{}' exceeded output cap: {msg}",
                                service_name
                            ));
                        }
                        other => stdout_res = Some(other),
                    }
                }
                res = &mut stderr_fut, if stderr_res.is_none() => {
                    match res {
                        Err(_) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            return Err(anyhow::anyhow!(
                                "isolated parser worker '{}' exceeded stderr cap",
                                service_name
                            ));
                        }
                        ok => stderr_res = Some(ok),
                    }
                }
            }
        }

        let status = child.wait().await?;
        let stdout_parsed = stdout_res.expect("stdout_res populated");
        let stderr_bytes = stderr_res
            .expect("stderr_res populated")
            .unwrap_or_else(|b| b);
        Ok((status, stdout_parsed, stderr_bytes))
    })
    .await;

    let (status, stdout_parsed, stderr_bytes) = match run_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            anyhow::bail!(
                "isolated parser worker '{}' timed out after {}s and was killed",
                service_name,
                timeout_secs
            );
        }
    };

    if !status.success() {
        let stderr_preview = String::from_utf8_lossy(&stderr_bytes)
            .chars()
            .take(256)
            .collect::<String>();
        anyhow::bail!(
            "isolated parser worker '{}' exited abnormally ({status}){}",
            service_name,
            if stderr_preview.is_empty() {
                String::new()
            } else {
                format!(": {stderr_preview}")
            }
        );
    }

    stdout_parsed.map_err(|e| {
        anyhow::anyhow!(
            "isolated parser worker '{}' produced malformed output: {}",
            service_name,
            e.into_message()
        )
    })
}

/// Generic `GantryService` wrapper executing an untrusted-file parser inside the isolated,
/// `seccomp-bpf`-locked `gantry --parser-worker` child process.
pub struct SandboxedParserService<S: GantryService> {
    inner: S,
}

impl<S: GantryService> SandboxedParserService<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<S: GantryService> GantryService for SandboxedParserService<S> {
    fn spec(&self) -> ServiceSpec {
        self.inner.spec()
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }
        let spec = self.inner.spec();
        match run_parser_in_sandbox(&spec.name, spec.timeout, req).await? {
            ParserWorkerResponse::ServiceOutput(out) => Ok(out),
            ParserWorkerResponse::SbomReport(mut report) => {
                add_configured_advisories(&mut report, &req.file_info.classification).await;
                Ok(VulnSbomService::build_output_from_report(&report))
            }
        }
    }
}

/// Run a self-test of the kernel sandbox (`setrlimit` + Linux `seccomp-bpf`), verifying that
/// pure-Rust CDR executes cleanly under the active filter and optionally attempting a forbidden
/// syscall (`open`, `socket`, `exec`) to verify kernel termination (`SIGSYS`).
pub fn run_sandbox_selftest(probe: Option<&str>) -> anyhow::Result<()> {
    apply_worker_rlimits(10, 0)?;
    crate::seccomp::apply_worker_seccomp()?;

    let sample = b"<html><body><p>ok</p><script>alert(1)</script></body></html>";
    let (rep, out) = gantry_services::cdr::protect_bytes(
        sample,
        "code/html",
        "selftest.html",
        &CdrPolicy::preset_default(),
    );
    if rep.outcome != CdrOutcome::Sanitised || out.is_none() {
        anyhow::bail!(
            "sandbox selftest CDR check failed: outcome={:?}",
            rep.outcome
        );
    }

    if let Some(p) = probe {
        match p.trim().to_ascii_lowercase().as_str() {
            "open" => {
                let _ = std::fs::File::open("/etc/passwd");
                anyhow::bail!("probe 'open' was NOT killed by seccomp");
            }
            "socket" => {
                let _ = std::net::TcpStream::connect("127.0.0.1:1");
                anyhow::bail!("probe 'socket' was NOT killed by seccomp");
            }
            "exec" => {
                let _ = std::process::Command::new("/bin/true").status();
                anyhow::bail!("probe 'exec' was NOT killed by seccomp");
            }
            other => anyhow::bail!(
                "unknown sandbox selftest probe '{other}' (expected open|socket|exec)"
            ),
        }
    }

    println!(
        "{}",
        serde_json::json!({
            "status": "ok",
            "seccomp_supported": crate::seccomp::is_seccomp_supported(),
            "sandbox_mode": crate::seccomp::seccomp_mode_label(true),
            "cdr_outcome": rep.outcome,
        })
    );
    Ok(())
}
