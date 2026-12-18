//! Out-of-process OS-resource-limited CDR worker isolation (`gantry --cdr-worker`).
//!
//! When `--cdr-sandbox` (`GANTRY_CDR_SANDBOX=true`) is enabled, untrusted document parsing and
//! reconstruction runs inside a short-lived child process of the `gantry` binary with OS
//! `setrlimit` caps (`RLIMIT_CPU`, `RLIMIT_NOFILE`, and `RLIMIT_AS` on Linux) plus a strict
//! parent wall-clock timeout and `kill_on_drop(true)`. If the worker crashes, OOMs, or times out,
//! the server fails closed (`CdrOutcome::Disallowed`) while remaining completely unaffected.

use std::io::{Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tracing::warn;

const MAX_SANDBOX_META_BYTES: usize = 4 * 1024 * 1024;
const MAX_SANDBOX_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
#[cfg(target_os = "linux")]
const WORKER_RLIMIT_AS_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct WorkerMeta {
    file_type: String,
    filename: String,
    policy: CdrPolicy,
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

    apply_worker_rlimits(meta.policy.sys.timeout_secs);

    let (report, sanitized_opt) = gantry_services::cdr::protect_bytes(
        &raw_bytes,
        &meta.file_type,
        &meta.filename,
        &meta.policy,
    );

    let report_json = serde_json::to_vec(&report)?;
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
fn apply_worker_rlimits(timeout_secs: u64) {
    let cpu_secs = timeout_secs.clamp(1, 300).saturating_add(5);
    unsafe {
        // Hard CPU time cap
        let cpu = libc::rlimit {
            rlim_cur: cpu_secs as libc::rlim_t,
            rlim_max: cpu_secs as libc::rlim_t,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);

        // Minimal open file descriptor cap (stdin/stdout/stderr + tiny scratch margin)
        let nofile = libc::rlimit {
            rlim_cur: 64 as libc::rlim_t,
            rlim_max: 64 as libc::rlim_t,
        };
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile);

        // Linux virtual memory cap (macOS dyld/allocator reserves >1 GiB virtual space at startup)
        #[cfg(target_os = "linux")]
        {
            let as_limit = libc::rlimit {
                rlim_cur: WORKER_RLIMIT_AS_BYTES as libc::rlim_t,
                rlim_max: WORKER_RLIMIT_AS_BYTES as libc::rlim_t,
            };
            let _ = libc::setrlimit(libc::RLIMIT_AS, &as_limit);
        }
    }
}

#[cfg(not(unix))]
fn apply_worker_rlimits(_timeout_secs: u64) {}

/// Execute CDR protection either in-process (when `sandbox == false`) or inside an isolated
/// `gantry --cdr-worker` child process with OS rlimits and wall-clock timeout (when `sandbox == true`).
pub async fn protect_bytes_with_isolation(
    bytes: Vec<u8>,
    file_type: String,
    filename: String,
    policy: CdrPolicy,
    sandbox: bool,
) -> anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)> {
    if !sandbox {
        return tokio::task::spawn_blocking(move || {
            gantry_services::cdr::protect_bytes(&bytes, &file_type, &filename, &policy)
        })
        .await
        .map_err(|e| anyhow::anyhow!("CDR task panicked: {e}"));
    }

    let started = Instant::now();
    let orig_sha = hex::encode(Sha256::digest(&bytes));
    let orig_len = bytes.len();
    let timeout_secs = policy.sys.timeout_secs.clamp(1, 300);

    let exe = std::env::current_exe()?;
    let meta_json = serde_json::to_vec(&WorkerMeta {
        file_type: file_type.clone(),
        filename: filename.clone(),
        policy: policy.clone(),
    })?;

    let mut child = tokio::process::Command::new(exe)
        .arg("--cdr-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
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

    let wait_budget = Duration::from_secs(timeout_secs.saturating_add(2));
    let output = match tokio::time::timeout(wait_budget, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            warn!(error = %err, "isolated CDR worker wait failed");
            return Ok((
                build_sandbox_disallowed_report(
                    &policy.name,
                    &file_type,
                    &filename,
                    orig_len,
                    &orig_sha,
                    started.elapsed().as_millis() as u64,
                    9006,
                    "SYS-SANDBOX-IO",
                    format!("Isolated CDR worker execution error: {err}"),
                ),
                None,
            ));
        }
        Err(_) => {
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

    if !output.status.success() {
        let stderr_preview = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr_preview.trim();
        warn!(
            status = %output.status,
            stderr = %trimmed,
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
                    output.status,
                    if trimmed.is_empty() {
                        String::new()
                    } else {
                        format!(": {trimmed}")
                    }
                ),
            ),
            None,
        ));
    }

    decode_worker_output(&output.stdout).or_else(|err| {
        warn!(error = %err, "isolated CDR worker produced malformed output; failing closed");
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
                format!("Isolated CDR worker returned malformed output: {err}"),
            ),
            None,
        ))
    })
}

fn decode_worker_output(stdout: &[u8]) -> anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)> {
    let mut cursor = std::io::Cursor::new(stdout);
    let mut rep_len_buf = [0u8; 4];
    cursor.read_exact(&mut rep_len_buf)?;
    let rep_len = u32::from_be_bytes(rep_len_buf) as usize;
    if rep_len == 0 || rep_len > MAX_SANDBOX_META_BYTES {
        anyhow::bail!("invalid report frame length: {rep_len}");
    }
    let mut rep_buf = vec![0u8; rep_len];
    cursor.read_exact(&mut rep_buf)?;
    let report: CdrAnalysisReport = serde_json::from_slice(&rep_buf)?;

    let mut has_san = [0u8; 1];
    cursor.read_exact(&mut has_san)?;
    let sanitized_opt = if has_san[0] == 1 {
        let mut san_len_buf = [0u8; 4];
        cursor.read_exact(&mut san_len_buf)?;
        let san_len = u32::from_be_bytes(san_len_buf) as usize;
        if san_len > MAX_SANDBOX_PAYLOAD_BYTES {
            anyhow::bail!("invalid sanitized frame length: {san_len}");
        }
        let mut san_buf = vec![0u8; san_len];
        cursor.read_exact(&mut san_buf)?;
        Some(san_buf)
    } else {
        None
    };
    Ok((report, sanitized_opt))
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
