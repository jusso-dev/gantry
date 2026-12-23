use std::path::PathBuf;

use clap::Parser;

/// Gantry server CLI & environment configuration.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "gantry",
    version,
    about = "Gantry: Automated file triage and malware analysis pipeline"
)]
pub struct ServerConfig {
    /// Socket address to bind the HTTP/WebSocket server on.
    #[arg(long, env = "GANTRY_BIND", default_value = "127.0.0.1:8080")]
    pub bind: String,

    /// Data directory for SQLite database (`gantry.db`) and sharded filestore.
    #[arg(long, env = "GANTRY_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,

    /// Bootstrap password for the default `admin` account (used only on first seed).
    /// Must be provided when binding a non-loopback address on a new datastore.
    #[arg(long, env = "GANTRY_ADMIN_PASSWORD")]
    pub admin_password: Option<String>,

    /// Disable authentication checks and auto-authenticate every request as `admin`
    /// (intended for single-user local lab mode).
    #[arg(long, env = "GANTRY_NO_AUTH", default_value_t = false)]
    pub no_auth: bool,

    /// Optional filesystem directory override for serving the React SPA instead of
    /// the embedded `rust-embed` frontend bundle.
    #[arg(long, env = "GANTRY_STATIC_DIR")]
    pub static_dir: Option<PathBuf>,

    /// Minimum submission max_score that automatically generates an Alert.
    #[arg(long, env = "GANTRY_ALERT_THRESHOLD", default_value_t = 500)]
    pub alert_threshold: i32,

    /// Tracing log level / filter directive (e.g. `info`, `debug`, `gantry_server=debug,info`).
    #[arg(long, env = "GANTRY_LOG_LEVEL", default_value = "info")]
    pub log_level: String,

    /// Structured log output format (`pretty` or `json`).
    #[arg(long, env = "GANTRY_LOG_FORMAT", default_value = "pretty")]
    pub log_format: String,

    /// Optional socket address to bind the built-in RFC 3507 ICAP CDR server on (e.g. `0.0.0.0:1344`).
    #[arg(long, env = "GANTRY_ICAP_BIND")]
    pub icap_bind: Option<String>,

    /// Default CDR policy applied to ICAP requests without an explicit `?policy=<name>` parameter.
    #[arg(long, env = "GANTRY_ICAP_POLICY", default_value = "default")]
    pub icap_policy: String,

    /// Transfer policy that files leaving through ICAP must satisfy: markings, caveats, dirty
    /// words, and DLP. Without it, uploads are only scanned for malware and rebuilt.
    #[arg(long, env = "GANTRY_ICAP_UPLOAD_POLICY")]
    pub icap_upload_policy: Option<String>,

    /// Classification of where ICAP uploads go. Files marked higher are blocked. Defaults to the
    /// lowest level.
    #[arg(long, env = "GANTRY_ICAP_UPLOAD_CLASSIFICATION")]
    pub icap_upload_classification: Option<String>,

    /// Optional PEM certificate chain path to enable ICAPS (ICAP over TLS, e.g. port 11344).
    #[arg(long, env = "GANTRY_ICAP_TLS_CERT")]
    pub icap_tls_cert: Option<PathBuf>,

    /// Optional PEM private key path paired with `--icap-tls-cert` for ICAPS (ICAP over TLS).
    #[arg(long, env = "GANTRY_ICAP_TLS_KEY")]
    pub icap_tls_key: Option<PathBuf>,

    /// Optional socket address to bind the native SMTP Email Gateway relay (e.g. `0.0.0.0:2525`).
    #[arg(long, env = "GANTRY_SMTP_BIND")]
    pub smtp_bind: Option<String>,

    /// Upstream SMTP smart host (`host:port`, e.g. Exchange relay) to forward clean/rebuilt emails to.
    #[arg(long, env = "GANTRY_SMTP_UPSTREAM")]
    pub smtp_upstream: Option<String>,

    /// Directional policy applied by the native SMTP Email Gateway (default: `external-exchange`).
    #[arg(long, env = "GANTRY_SMTP_POLICY", default_value = "external-exchange")]
    pub smtp_policy: String,

    /// Optional comma-separated list of allowed CORS origins (empty = same-origin only).
    #[arg(long, env = "GANTRY_CORS_ORIGINS")]
    pub cors_origins: Option<String>,

    /// Dedicated shared secret for external service workers calling `/api/v1/service/*`.
    #[arg(long, env = "GANTRY_SERVICE_API_KEY")]
    pub service_api_key: Option<String>,

    /// Force the `Secure` attribute on `gantry_session` cookies (also auto-enabled when
    /// `X-Forwarded-Proto: https` is present).
    #[arg(long, env = "GANTRY_COOKIE_SECURE", default_value_t = false)]
    pub cookie_secure: bool,

    /// Isolate CDR document parsing & reconstruction in a resource-limited child process
    /// (`gantry --cdr-worker`).
    #[arg(long, env = "GANTRY_CDR_SANDBOX", default_value_t = true)]
    pub cdr_sandbox: bool,

    /// Allow unauthenticated scraping of Prometheus `/metrics` (default `false`: admin-only).
    #[arg(long, env = "GANTRY_METRICS_PUBLIC", default_value_t = false)]
    pub metrics_public: bool,

    /// Classification marking preset (`tlp` for TLP 2.0 or `au_pspf_ism` for Australian Government PSPF/ISM).
    #[arg(long, env = "GANTRY_CLASSIFICATION_PRESET", default_value = "tlp")]
    pub classification_preset: String,

    /// Per-principal API rate limit in requests per minute (`0` disables API rate limiting).
    #[arg(long, env = "GANTRY_API_RATE_LIMIT_RPM", default_value_t = 600)]
    pub api_rate_limit_rpm: u32,

    /// Optional HMAC-SHA256 signing secret for outbound transfer status callback webhooks.
    #[arg(long, env = "GANTRY_CALLBACK_SECRET")]
    pub callback_secret: Option<String>,

    /// Internal mode: execute a single sandboxed CDR task over stdin/stdout and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub cdr_worker: bool,

    /// Internal mode: execute a single sandboxed untrusted-file parser task over stdin/stdout and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub parser_worker: bool,

    /// Internal mode: verify kernel seccomp-bpf + rlimit worker lockdown and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub sandbox_selftest: bool,

    /// Optional syscall probe to execute after locking down `--sandbox-selftest` (`open`, `socket`, `exec`).
    #[arg(long, hide = true)]
    pub sandbox_selftest_probe: Option<String>,

    /// Verify the SHA-256 tamper-evident hash chain over `audit_log` in `--data-dir` and exit
    /// (`0` if valid, `1` if tampered).
    #[arg(long, default_value_t = false)]
    pub verify_audit_log: bool,
}
