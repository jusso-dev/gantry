//! Out-of-process OS-resource-limited CDR worker isolation (`gantry --cdr-worker`).
//!
//! When `--cdr-sandbox` (`GANTRY_CDR_SANDBOX=true`) is enabled, untrusted document parsing and
//! reconstruction runs inside a short-lived child process of the `gantry` binary with OS
//! `setrlimit` caps (`RLIMIT_CORE=0`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, and `RLIMIT_AS` on Linux),
//! a cleared environment, a bounded concurrency semaphore, streaming bounded stdout/stderr I/O,
//! and a strict parent wall-clock timeout with `kill_on_drop(true)`. If the worker crashes, OOMs,
//! exceeds output caps, or times out, the server fails closed (`CdrOutcome::Disallowed`) while
//! remaining completely unaffected.

use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tracing::warn;

const MAX_SANDBOX_META_BYTES: usize = 4 * 1024 * 1024;
const MAX_SANDBOX_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_SANDBOX_STDERR_BYTES: u64 = 64 * 1024;
const MAX_CONCURRENT_CDR_WORKERS: usize = 8;
#[cfg(target_os = "linux")]
const WORKER_RLIMIT_AS_BYTES: u64 = 512 * 1024 * 1024;

static CDR_WORKER_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn worker_semaphore() -> &'static Arc<Semaphore> {
    CDR_WORKER_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_CDR_WORKERS)))
}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerMeta {
    file_type: String,
    filename: String,
    policy: CdrPolicy,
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
    let meta: WorkerMeta = serde_json::from_slice(&meta_buf)?;

    let mut raw_len_buf = [0u8; 4];
    stdin.read_exact(&mut raw_len_buf)?;
    let raw_len = u32::from_be_bytes(raw_len_buf) as usize;
    if raw_len > MAX_SANDBOX_PAYLOAD_BYTES {
        anyhow::bail!("CDR worker payload exceeds maximum size: {raw_len}");
    }
    let mut raw_bytes = vec![0u8; raw_len];
    stdin.read_exact(&mut raw_bytes)?;
    drop(stdin);

    apply_worker_rlimits(meta.policy.sys.timeout_secs)?;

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
fn apply_worker_rlimits(timeout_secs: u64) -> anyhow::Result<()> {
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
        set_rlimit_capped!(libc::RLIMIT_AS, WORKER_RLIMIT_AS_BYTES, "RLIMIT_AS");
    }

    Ok(())
}

#[cfg(not(unix))]
fn apply_worker_rlimits(_timeout_secs: u64) -> anyhow::Result<()> {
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
            if san_len > MAX_SANDBOX_PAYLOAD_BYTES {
                return Err(StdoutReadError::CapExceeded(format!(
                    "invalid sanitized frame length: {san_len} (max {MAX_SANDBOX_PAYLOAD_BYTES})"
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
    let timeout_secs = policy.sys.timeout_secs.clamp(1, 300);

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

    let exe = std::env::current_exe()?;
    let meta_json = serde_json::to_vec(&WorkerMeta {
        file_type: file_type.clone(),
        filename: filename.clone(),
        policy: policy.clone(),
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
