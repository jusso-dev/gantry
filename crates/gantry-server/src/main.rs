use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use gantry_core::{EngineConfig, GantryEngine, MailServer};
use gantry_markings::Preset;
use gantry_models::{CdrPolicy, API_SERVER_VERSION};
use gantry_server::{
    backup, health, look_back, master_key, storage_scan, tip_sync, BOOTSTRAP_PASSWORD_FILE,
};
use gantry_server::{
    build_router, cdr_sandbox, connector_scheduler, load_http_tls_acceptor, load_icap_tls_acceptor,
    load_smtp_tls_acceptor, run_healthcheck, seccomp, serve_icap_with_options, serve_smtp_gateway,
    spawn_connector_scheduler, AppState, IcapMetrics, IcapOptions, IcapRuntimeConfig,
    IcapUploadPolicy, RustlsTcpListener, ServerConfig, SmtpGatewayConfig, SmtpGatewayMetrics,
    SmtpTls, TlsPeerAddr, TrustedProxies,
};
use gantry_services::cdr::{CdrExecutionRunner, CdrSanitizerService};
use gantry_services::outbound_proxy::use_outbound_proxy;
use gantry_services::{
    BinaryInspectorService, ExtractService, HiddenTextAnalyzerService, ModelInspectorService,
    ProactiveDlpService, QrCodeReaderService, ScriptDocAnalyzerService, VulnSbomService,
};
use gantry_store::{DataDirLock, Storage};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

fn bind_addr_is_loopback(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    let lower = bind.trim().to_ascii_lowercase();
    lower.starts_with("localhost:") || lower.starts_with("127.") || lower.starts_with("[::1]:")
}

/// The classification of where files go, or the lowest one if it is not set.
fn target_classification(
    engine: &GantryEngine,
    setting: &Option<String>,
) -> anyhow::Result<String> {
    let markings = engine.markings();
    match setting.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Ok(markings.normalize_classification(raw, true)?),
        _ => Ok(markings.unrestricted().to_string()),
    }
}

/// The mail server that the mail gateway passes mail on to.
fn smtp_upstream(cfg: &ServerConfig) -> anyhow::Result<MailServer> {
    let address = cfg.smtp_upstream.as_deref().map_or("", str::trim);
    anyhow::ensure!(
        !address.is_empty(),
        "--smtp-bind requires --smtp-upstream; without it accepted mail could not be delivered"
    );
    if cfg.smtp_upstream_tls {
        return MailServer::encrypted_with(address, cfg.smtp_upstream_ca.as_deref())
            .context("--smtp-upstream-tls cannot be used");
    }
    anyhow::ensure!(
        cfg.smtp_upstream_ca.is_none(),
        "--smtp-upstream-ca needs --smtp-upstream-tls"
    );
    if !bind_addr_is_loopback(address) {
        warn!("mail is passed on to {address} without encryption. Set GANTRY_SMTP_UPSTREAM_TLS=true unless the network in between is protected");
    }
    Ok(MailServer::plain(address))
}

/// The encryption that the mail gateway offers to senders.
fn smtp_tls(cfg: &ServerConfig) -> anyhow::Result<Option<SmtpTls>> {
    match (&cfg.smtp_tls_cert, &cfg.smtp_tls_key) {
        (Some(cert), Some(key)) => Ok(Some(SmtpTls {
            acceptor: load_smtp_tls_acceptor(cert, key)
                .context("the certificate of the mail gateway cannot be used")?,
            required: cfg.smtp_require_tls,
        })),
        (None, None) => {
            anyhow::ensure!(
                !cfg.smtp_require_tls,
                "--smtp-require-tls needs --smtp-tls-cert and --smtp-tls-key"
            );
            Ok(None)
        }
        _ => anyhow::bail!("--smtp-tls-cert and --smtp-tls-key must be given together"),
    }
}

fn write_bootstrap_password_file(path: &std::path::Path, password: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        writeln!(f, "{password}")?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, format!("{password}\n"))?;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let cfg = ServerConfig::read();

    // Isolated CDR worker mode: execute a single stdin/stdout CDR job with OS rlimits + seccomp
    // without spawning a Tokio thread pool or opening SQLite.
    if cfg.cdr_worker {
        return cdr_sandbox::run_cdr_worker_stdio();
    }

    // Isolated untrusted-file parser worker mode (`Extract`, `BinaryInspector`,
    // `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ProactiveDlp`, `VulnSbom`).
    if cfg.parser_worker {
        return cdr_sandbox::run_parser_worker_stdio();
    }

    // Kernel sandbox self-test mode (verifies rlimits + Linux seccomp-bpf lockdown).
    if cfg.sandbox_selftest {
        return cdr_sandbox::run_sandbox_selftest(cfg.sandbox_selftest_probe.as_deref());
    }

    // Tamper-evident audit log chain verification CLI mode (read-only — never mutates or migrates DB).
    if cfg.verify_audit_log {
        let db_path = cfg.data_dir.join("gantry.db");
        let db = match gantry_store::Datastore::open_read_only(&db_path) {
            Ok(d) => d,
            Err(err) => {
                eprintln!(
                    "Error: failed to open Gantry database read-only at {}: {err}",
                    db_path.display()
                );
                std::process::exit(2);
            }
        };
        let report = match db.verify_audit_chain() {
            Ok(r) => r,
            Err(err) => {
                eprintln!("Error: audit chain verification failed with I/O or query error: {err}");
                std::process::exit(2);
            }
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !report.valid {
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Some(root) = &cfg.backup {
        let (directory, manifest) = backup::create(&cfg.data_dir, root)?;
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        eprintln!("Backed up to {}", directory.display());
        eprintln!("The keys are not in it. Keep gantry.master.key and agency_signing_key.pem somewhere else.");
        return Ok(());
    }

    if let Some(path) = &cfg.check_model {
        std::process::exit(gantry_server::check_model::check(path)?);
    }
    if let (Some(folder), Some(key)) = (&cfg.check_drive, &cfg.public_key) {
        std::process::exit(gantry_server::check_drive::check(folder, key)?);
    }
    if let Some(path) = &cfg.convert_model {
        let converted = gantry_services::ai_models::on_disk::convert(path);
        let (to, tensors) = converted.map_err(|why| anyhow::anyhow!(why))?;
        println!("{}: {tensors} tensors, and no code", to.display());
        return Ok(());
    }

    if let Some(directory) = &cfg.verify_backup {
        let (manifest, problems) = backup::verify(directory)?;
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        if problems.is_empty() {
            eprintln!("The backup is complete and undamaged.");
            return Ok(());
        }
        for problem in problems {
            eprintln!("Problem: {problem}");
        }
        std::process::exit(1);
    }

    if let Some(directory) = &cfg.restore {
        let manifest = backup::restore(directory, &cfg.data_dir)?;
        eprintln!(
            "Restored {} files from {} into {}",
            manifest.files,
            manifest.created_at.to_rfc3339(),
            cfg.data_dir.display()
        );
        if let Some(key) = &manifest.master_key_id {
            eprintln!(
                "It is encrypted. Put the master key {key} in place before you start Gantry."
            );
        }
        return Ok(());
    }

    if let Some(file) = &cfg.change_master_key {
        let (done, next) = master_key::change(&cfg.data_dir, file)?;
        for problem in &done.unreadable {
            eprintln!("Left as it is, because it cannot be read: {problem}");
        }
        println!(
            "Encrypted {} files and {} secrets with the new master key.",
            done.files, done.secrets
        );
        println!("{next}");
        return Ok(());
    }

    if let Some(ref url) = cfg.healthcheck {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed building healthcheck runtime")?;
        let result = rt.block_on(async {
            match url.trim() {
                "" => health::check(&cfg.data_dir, &cfg.bind).await,
                url => run_healthcheck(url).await,
            }
        });
        if let Err(err) = result {
            eprintln!("Healthcheck failed: {err:#}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;
    rt.block_on(run_server(cfg))
}

async fn run_server(cfg: ServerConfig) -> anyhow::Result<()> {
    let env_filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => EnvFilter::try_new(&cfg.log_level).context("invalid --log-level")?,
    };
    if cfg.log_format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_target(true)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_target(true)
            .init();
    }

    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("could not create {}", cfg.data_dir.display()))?;
    let _in_use = match DataDirLock::shared(&cfg.data_dir) {
        Ok(lock) => Some(lock),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => anyhow::bail!(
            "the master key of {} is being changed. Start Gantry when that is finished",
            cfg.data_dir.display()
        ),
        Err(err) => {
            warn!("could not mark the data directory as being in use: {err}");
            None
        }
    };
    gantry_services::settings::check()?;
    if let Some(path) = &cfg.extra_ca_file {
        let count = std::fs::read(path)
            .map_err(Into::into)
            .and_then(gantry_services::net_guard::trust_authorities)
            .with_context(|| format!("--extra-ca-file {} cannot be used", path.display()))?;
        info!("{count} more certificate authorities are trusted");
    }
    if let Some(proxy) = &cfg.outbound_proxy {
        let except = cfg.outbound_proxy_except.as_deref().unwrap_or_default();
        use_outbound_proxy(proxy, except).context("--outbound-proxy cannot be used")?;
        info!("connections to the outside go through a proxy");
    } else if cfg.outbound_proxy_except.is_some() {
        anyhow::bail!("--outbound-proxy-except needs --outbound-proxy");
    }
    let preset = Preset::from_name(&cfg.classification_preset).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown GANTRY_CLASSIFICATION_PRESET '{}'; expected one of: tlp, au_pspf_ism",
            cfg.classification_preset
        )
    })?;
    preset.activate();
    if cfg.accept_new_master_key {
        warn!("--accept-new-master-key is set; remove it once Gantry has started");
    }
    let at_rest_cipher = gantry_store::AtRestCipher::from_env_or_file_with(
        &cfg.data_dir,
        cfg.encrypt_at_rest,
        cfg.accept_new_master_key,
    )
    .context("failed initializing AES-256-GCM at-rest encryption key")?;
    if let Some(ref c) = at_rest_cipher {
        info!(
            key_id = %c.key_id(),
            "AES-256-GCM application-level encryption at rest enabled for DB secrets and filestore blobs"
        );
    }
    let storage = Storage::open_with_cipher(&cfg.data_dir, preset.engine().clone(), at_rest_cipher)
        .with_context(|| format!("failed to open Gantry storage at {:?}", cfg.data_dir))?;

    storage
        .db
        .verify_or_store_master_key(cfg.accept_new_master_key)
        .context("refusing to start with a different master key")?;
    storage
        .db
        .verify_or_store_classification_preset(preset.name())
        .context("failed to verify classification preset compatibility with datastore")?;

    let is_loopback_bind = bind_addr_is_loopback(&cfg.bind);
    let admin_missing = storage
        .db
        .get_user("admin")
        .context("failed to check administrator account")?
        .is_none();
    // Someone deleted `admin` on purpose if another administrator remains. Recreating it would
    // bring back an account with a known name and the bootstrap password.
    let other_admin_active = storage
        .db
        .list_users()
        .context("failed to list administrator accounts")?
        .iter()
        .any(|u| u.is_admin && u.is_active);
    if admin_missing && !other_admin_active {
        let configured_pw = cfg
            .admin_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (bootstrap_pw, was_generated) = match configured_pw {
            Some(pw) => {
                if !is_loopback_bind && pw == "gantry-admin" {
                    anyhow::bail!(
                        "Refusing to initialize administrator account with factory default password on non-loopback bind address '{}'; set a strong GANTRY_ADMIN_PASSWORD",
                        cfg.bind
                    );
                }
                (pw.to_string(), false)
            }
            None => {
                if !is_loopback_bind && !cfg.no_auth {
                    anyhow::bail!(
                        "GANTRY_ADMIN_PASSWORD must be set when initializing a new datastore on non-loopback bind address '{}'",
                        cfg.bind
                    );
                }
                let mut entropy = [0u8; 24];
                UnwrapErr(SysRng).fill_bytes(&mut entropy);
                (URL_SAFE_NO_PAD.encode(entropy), true)
            }
        };

        let seeded_admin = storage
            .db
            .seed_default_admin(&bootstrap_pw, storage.markings.restricted())
            .context("failed to seed default admin account")?;

        // Whoever can read the disk knows this password. One that was chosen for this server is kept,
        // because scripts may sign in with it.
        if seeded_admin && (was_generated || bootstrap_pw == "gantry-admin") {
            storage
                .db
                .set_password_change_due("admin", true)
                .context("failed to require a new administrator password")?;
        }

        if seeded_admin {
            if was_generated {
                let pw_file = cfg.data_dir.join(BOOTSTRAP_PASSWORD_FILE);
                write_bootstrap_password_file(&pw_file, &bootstrap_pw).with_context(|| {
                    format!(
                        "failed to write one-time bootstrap password file at {}",
                        pw_file.display()
                    )
                })?;
                warn!(
                    username = "admin",
                    clearance = %storage.markings.restricted(),
                    password_file = %pw_file.display(),
                    "generated one-time random administrator bootstrap password; read it from the file and sign in. The file is deleted when you choose a new password"
                );
            } else if bootstrap_pw == "gantry-admin" {
                warn!(
                    username = "admin",
                    clearance = %storage.markings.restricted(),
                    "seeded default administrator account using factory dev password on loopback; change immediately or set a strong GANTRY_ADMIN_PASSWORD"
                );
            } else {
                info!(
                    username = "admin",
                    clearance = %storage.markings.restricted(),
                    "seeded administrator account from GANTRY_ADMIN_PASSWORD"
                );
                if cfg.ism_password_policy {
                    warn!("the administrator password is in this server's settings; ISM-1595 asks for it to be changed after the first sign-in");
                }
            }
        }
    }

    if let Some(folder) = cfg.ocr_models.as_deref().filter(|f| !f.trim().is_empty()) {
        let time_per_file = Duration::from_secs(cfg.ocr_seconds);
        gantry_services::picture_text::enable(folder.as_ref(), time_per_file)
            .context("--ocr-models is set, but pictures cannot be read")?;
        info!(folder, "reading the text in pictures and scanned pages");
    }

    gantry_services::picture_text::use_threads();
    gantry_services::cdr::set_largest_file((cfg.max_file_mib as usize) << 20);
    let engine_cfg = EngineConfig {
        alert_threshold: cfg.alert_threshold,
        max_file_size: u64::from(cfg.max_file_mib) << 20,
        ..EngineConfig::default()
    };
    let engine = GantryEngine::new(storage, engine_cfg);
    engine.sinks().set_markings(engine.markings().clone());
    if cfg.cdr_sandbox {
        let runner: CdrExecutionRunner = Arc::new(|bytes, file_type, filename, policy| {
            Box::pin(async move {
                cdr_sandbox::protect_bytes_with_isolation(bytes, file_type, filename, policy, true)
                    .await
            })
        });
        let reg = engine.registry();
        reg.register_native(Arc::new(CdrSanitizerService::with_runner(
            CdrPolicy::preset_default(),
            runner,
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            ExtractService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            BinaryInspectorService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            ScriptDocAnalyzerService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            QrCodeReaderService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            ModelInspectorService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            HiddenTextAnalyzerService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            ProactiveDlpService::new(),
        )));
        reg.register_native(Arc::new(cdr_sandbox::SandboxedParserService::new(
            VulnSbomService::new(),
        )));
    }
    engine
        .bootstrap()
        .context("failed to bootstrap Gantry services, heuristics, and signatures")?;
    engine.start_housekeeping();
    // Must happen before any listener opens: afterwards, unfinished submissions may be new ones.
    engine
        .recover_interrupted_submissions()
        .context("failed to list submissions interrupted by a restart")?;

    let (shutdown_tx, mut http_shutdown_rx) = watch::channel(false);
    let icap_metrics = Arc::new(IcapMetrics::new());

    let icap_bind_trimmed = cfg
        .icap_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (icap_config, icap_handle) = if let Some(bind_addr) = icap_bind_trimmed {
        let icap_policy_exists = engine
            .db()
            .get_cdr_policy(&cfg.icap_policy)
            .with_context(|| {
                format!(
                    "failed to look up configured --icap-policy '{}'",
                    cfg.icap_policy
                )
            })?
            .is_some();
        if !icap_policy_exists {
            anyhow::bail!(
                "configured --icap-policy '{}' does not exist in datastore; refusing to start ICAP server with fallback policy",
                cfg.icap_policy
            );
        }
        let upload_policy = match cfg.icap_upload_policy.as_deref().map(str::trim) {
            Some(name) if !name.is_empty() => {
                if engine.db().get_directional_policy(name)?.is_none() {
                    anyhow::bail!("configured --icap-upload-policy '{name}' does not exist");
                }
                let target = target_classification(&engine, &cfg.icap_upload_classification)
                    .context("invalid --icap-upload-classification")?;
                Some(IcapUploadPolicy {
                    policy: name.to_string(),
                    target_classification: target,
                })
            }
            _ => {
                warn!("ICAP uploads are not checked for protective markings, caveats, dirty words, or DLP. Set --icap-upload-policy before relying on ICAP to stop files leaving");
                None
            }
        };
        let icap_tls_acceptor = match (cfg.icap_tls_cert.as_ref(), cfg.icap_tls_key.as_ref()) {
            (Some(cert), Some(key)) => Some(
                load_icap_tls_acceptor(cert, key)
                    .context("failed initializing ICAPS TLS acceptor")?,
            ),
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("Both --icap-tls-cert and --icap-tls-key must be provided together");
            }
            (None, None) => None,
        };
        let icap_listener = TcpListener::bind(&bind_addr)
            .await
            .with_context(|| format!("failed to bind ICAP TCP listener on {bind_addr}"))?;
        let icap_local = icap_listener.local_addr()?.to_string();
        let mut icap_shutdown_rx = shutdown_tx.subscribe();
        let metrics_clone = icap_metrics.clone();
        metrics_clone.set_sinks(Arc::clone(engine.sinks()));
        let icap_options = IcapOptions {
            default_policy: cfg.icap_policy.clone(),
            cdr_sandbox: cfg.cdr_sandbox,
            tls_acceptor: icap_tls_acceptor,
            upload_policy: upload_policy.clone(),
        };
        let icap_engine = engine.clone();

        let handle = tokio::spawn(async move {
            let shutdown_fut = async move {
                while !*icap_shutdown_rx.borrow() {
                    if icap_shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Err(err) = serve_icap_with_options(
                icap_listener,
                icap_engine,
                metrics_clone,
                icap_options,
                shutdown_fut,
            )
            .await
            {
                warn!(error = %err, "ICAP server exited with error");
            }
        });

        (
            IcapRuntimeConfig {
                enabled: true,
                bind: Some(icap_local),
                default_policy: cfg.icap_policy.clone(),
                upload_policy,
            },
            Some(handle),
        )
    } else {
        (
            IcapRuntimeConfig {
                enabled: false,
                bind: None,
                default_policy: cfg.icap_policy.clone(),
                upload_policy: None,
            },
            None,
        )
    };

    let smtp_metrics = Arc::new(SmtpGatewayMetrics::new());
    let mut smtp_running = None;
    let smtp_handle = if let Some(smtp_bind) = cfg
        .smtp_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let smtp_upstream = smtp_upstream(&cfg)?;
        let smtp_tls = smtp_tls(&cfg)?;
        let smtp_classification = target_classification(&engine, &cfg.smtp_classification)
            .context("invalid --smtp-classification")?;
        info!("mail that is marked higher than {smtp_classification} is held; see GANTRY_SMTP_CLASSIFICATION");
        let smtp_policy_exists = engine
            .storage()
            .db
            .get_directional_policy(&cfg.smtp_policy)?
            .is_some()
            || gantry_models::DirectionalPolicy::builtins()
                .iter()
                .any(|p| p.name == cfg.smtp_policy);
        if !smtp_policy_exists {
            warn!(
                policy = %cfg.smtp_policy,
                "configured --smtp-policy does not exist yet; the SMTP gateway defers all mail (451) until it is created"
            );
        }
        let allowed_recipient_domains: Vec<String> = cfg
            .smtp_allowed_domains
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(|d| d.trim().trim_start_matches('@').to_string())
            .filter(|d| !d.is_empty())
            .collect();
        if allowed_recipient_domains.is_empty() && !bind_addr_is_loopback(smtp_bind) {
            warn!(
                "SMTP gateway will relay to ANY recipient domain; set GANTRY_SMTP_ALLOWED_DOMAINS unless only trusted hosts can reach it"
            );
        }
        let smtp_listener = TcpListener::bind(smtp_bind)
            .await
            .with_context(|| format!("failed to bind SMTP Email Gateway on {smtp_bind}"))?;
        let mut smtp_shutdown_rx = shutdown_tx.subscribe();
        let smtp_metrics = smtp_metrics.clone();
        let smtp_cfg = SmtpGatewayConfig {
            upstream: Some(smtp_upstream),
            tls: smtp_tls,
            directional_policy: cfg.smtp_policy.clone(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: smtp_classification,
            cdr_sandbox: cfg.cdr_sandbox,
            allowed_recipient_domains,
        };
        smtp_running = Some((smtp_bind.to_string(), smtp_cfg.clone()));
        let smtp_engine = engine.clone();
        Some(tokio::spawn(async move {
            let shutdown_fut = async move {
                while !*smtp_shutdown_rx.borrow() {
                    if smtp_shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Err(err) = serve_smtp_gateway(
                smtp_listener,
                smtp_engine,
                smtp_metrics,
                smtp_cfg,
                shutdown_fut,
            )
            .await
            {
                warn!(error = %err, "SMTP Email Gateway exited with error");
            }
        }))
    } else {
        None
    };

    let cors_origins: Vec<String> = cfg
        .cors_origins
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let http_tls_acceptor = match (cfg.tls_cert.as_ref(), cfg.tls_key.as_ref()) {
        (Some(cert), Some(key)) => Some(
            load_http_tls_acceptor(cert, key, cfg.tls_client_ca.as_deref())
                .context("failed initializing native HTTPS TLS/mTLS acceptor")?,
        ),
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("Both --tls-cert and --tls-key must be provided together");
        }
        (None, None) if cfg.tls_client_ca.is_some() => {
            anyhow::bail!(
                "--tls-client-ca requires --tls-cert and --tls-key; without them mTLS would be silently off"
            );
        }
        (None, None) => None,
    };
    let effective_cookie_secure = cfg.cookie_secure || http_tls_acceptor.is_some();

    let trusted_proxies = TrustedProxies::parse(cfg.trusted_proxies.as_deref().unwrap_or(""))
        .context("invalid --trusted-proxies")?;

    // It is loaded again below, where a problem could only end in a panic.
    gantry_core::AgencySigningKey::load_or_create(&cfg.data_dir)
        .context("the signing key cannot be used (GANTRY_SIGNING_KEY_PEM, GANTRY_SIGNING_KEY_FILE, or agency_signing_key.pem in the data directory)")?;
    let mut state = AppState::new(
        engine.clone(),
        cfg.no_auth,
        cfg.static_dir.clone(),
        cfg.alert_threshold,
    )
    .with_icap(icap_config.clone(), icap_metrics)
    .with_security(
        cors_origins,
        cfg.service_api_key.clone(),
        effective_cookie_secure,
    )
    .with_runtime_flags(cfg.cdr_sandbox, cfg.metrics_public)
    .with_enterprise_controls(cfg.api_rate_limit_rpm, cfg.callback_secret.clone())
    .with_defence_auth_policy(cfg.require_mfa, cfg.ism_password_policy)
    .with_session_idle_minutes(cfg.session_idle_minutes)
    .with_look_back_days(cfg.look_back_days)
    .with_trusted_proxies(trusted_proxies);
    if let Some((bind, config)) = smtp_running {
        state = state.with_smtp_gateway(bind, config, smtp_metrics);
    }
    let app = build_router(state.clone());

    let listener = TcpListener::bind(&cfg.bind)
        .await
        .with_context(|| format!("failed to bind TCP listener on {}", cfg.bind))?;
    let local_addr = listener.local_addr()?;

    if cfg.no_auth && !local_addr.ip().is_loopback() {
        warn!(
            bind = %local_addr,
            "SECURITY WARNING: --no-auth is enabled on a non-loopback address; all network callers have full administrator privileges!"
        );
    }

    let auth_mode = if cfg.no_auth {
        "disabled (--no-auth: auto-authenticated as admin)"
    } else {
        "enabled (session cookie / X-User+X-Apikey / Bearer)"
    };
    let spa_mode = cfg
        .static_dir
        .as_ref()
        .map(|p| format!("disk ({})", p.display()))
        .unwrap_or_else(|| "embedded (rust-embed)".to_string());
    let icap_mode = icap_config
        .bind
        .as_deref()
        .map(|b| format!("icap://{b} (policy={})", icap_config.default_policy))
        .unwrap_or_else(|| "disabled".to_string());
    let scheme = if http_tls_acceptor.is_some() {
        "https"
    } else {
        "http"
    };

    info!(
        version = API_SERVER_VERSION,
        url = %format!("{scheme}://{local_addr}"),
        tls = http_tls_acceptor.is_some(),
        mtls = cfg.tls_client_ca.is_some(),
        icap = %icap_mode,
        cdr_sandbox = cfg.cdr_sandbox,
        sandbox_mode = %seccomp::seccomp_mode_label(cfg.cdr_sandbox),
        log_format = %cfg.log_format,
        auth = auth_mode,
        data_dir = %cfg.data_dir.display(),
        frontend = %spa_mode,
        alert_threshold = cfg.alert_threshold,
        "Gantry server started and ready"
    );

    let _health = health::HealthSocket::open(&cfg.data_dir, state.clone())
        .inspect_err(|err| {
            warn!("`gantry --healthcheck` needs a URL, because its socket cannot be made: {err}");
        })
        .ok();
    let tip_handle = tip_sync::spawn_tip_sync(state.clone(), shutdown_tx.subscribe());
    let look_back_handle = look_back::spawn_look_back(state.clone(), shutdown_tx.subscribe());
    let storage_handle = storage_scan::spawn_storage_scans(state.clone(), shutdown_tx.subscribe());
    let scheduler_handle = spawn_connector_scheduler(
        state,
        connector_scheduler::DEFAULT_TICK,
        shutdown_tx.subscribe(),
    );

    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let shutdown_fut = async move {
        while !*http_shutdown_rx.borrow() {
            if http_shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    };

    if let Some(tls_acceptor) = http_tls_acceptor {
        let tls_listener = RustlsTcpListener::new(listener, tls_acceptor);
        axum::serve(
            tls_listener,
            app.into_make_service_with_connect_info::<TlsPeerAddr>(),
        )
        .with_graceful_shutdown(shutdown_fut)
        .await
        .context("Gantry HTTPS server exited with error")?;
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_fut)
        .await
        .context("Gantry HTTP server exited with error")?;
    }

    let _ = shutdown_tx.send(true);
    if let Some(handle) = icap_handle {
        info!("Waiting for ICAP server to shut down...");
        let _ = handle.await;
    }
    if let Some(handle) = smtp_handle {
        info!("Waiting for SMTP Email Gateway to shut down...");
        let _ = handle.await;
    }

    let _ = scheduler_handle.await;
    let _ = tip_handle.await;
    let _ = storage_handle.await;
    let _ = look_back_handle.await;

    info!("Shutting down background housekeeping...");
    engine.stop_housekeeping().await;
    info!("Gantry server stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("Received Ctrl-C signal, initiating graceful shutdown");
        }
        _ = terminate => {
            info!("Received SIGTERM signal, initiating graceful shutdown");
        }
    }
}
