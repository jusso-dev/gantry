use std::path::PathBuf;

use clap::builder::BoolishValueParser;
use clap::{ArgAction, CommandFactory, FromArgMatches, Parser};

/// The largest value of `--max-file-mib`.
pub const MOST_FILE_MIB: u32 = 2048;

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

    /// Optional PEM certificate chain path to enable native HTTPS TLS 1.3 on `--bind`.
    #[arg(long, env = "GANTRY_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,

    /// Optional PEM private key path paired with `--tls-cert` for native HTTPS TLS 1.3.
    #[arg(long, env = "GANTRY_TLS_KEY")]
    pub tls_key: Option<PathBuf>,

    /// Optional PEM client CA certificate bundle enabling mandatory Mutual TLS (mTLS)
    /// client-certificate authentication on HTTPS.
    #[arg(long, env = "GANTRY_TLS_CLIENT_CA")]
    pub tls_client_ca: Option<PathBuf>,

    /// PEM file with certificate authorities to trust as well as the public ones, for example that of
    /// your organisation. It counts wherever Gantry connects to with TLS.
    #[arg(long, env = "GANTRY_EXTRA_CA_FILE")]
    pub extra_ca_file: Option<PathBuf>,

    /// Web proxy for connections to the outside, for example `http://proxy.agency.gov.au:8080`.
    /// Private and loopback addresses are always connected to directly.
    #[arg(long, env = "GANTRY_OUTBOUND_PROXY")]
    pub outbound_proxy: Option<String>,

    /// Hosts, domains, and networks to connect to without `--outbound-proxy`, separated by commas,
    /// for example `.agency.gov.au,10.0.0.0/8`.
    #[arg(long, env = "GANTRY_OUTBOUND_PROXY_EXCEPT")]
    pub outbound_proxy_except: Option<String>,

    /// Enable AES-256-GCM application-level encryption at rest for SQLite secrets (`user_mfa`,
    /// `siem_sinks`, `sso_providers`, `tip_connectors`) and sharded filestore blobs (ISM-0459 / ISM-1080).
    #[arg(long, env = "GANTRY_ENCRYPT_AT_REST", default_value_t = false)]
    pub encrypt_at_rest: bool,

    /// Start although the data is encrypted with another master key, or with one that is missing.
    /// What was encrypted with it stays unreadable. Only for when that key is lost for good.
    #[arg(long, env = "GANTRY_ACCEPT_NEW_MASTER_KEY", default_value_t = false)]
    pub accept_new_master_key: bool,

    /// Require a second factor for reviewing transfers and for changes by administrators.
    #[arg(long, env = "GANTRY_REQUIRE_MFA", default_value_t = false)]
    pub require_mfa: bool,

    /// Enforce Australian ISM-0421 passphrase complexity (14+ chars or 10+ chars with 3/4 classes).
    #[arg(long, env = "GANTRY_ISM_PASSWORD_POLICY", default_value_t = false)]
    pub ism_password_policy: bool,

    /// Comma-separated addresses or CIDR ranges of the load balancers and reverse proxies in front of
    /// Gantry. Their `X-Forwarded-For` header then says who each request is from. Without this,
    /// everybody behind a proxy shares one limit on sign-in attempts and requests.
    #[arg(long, env = "GANTRY_TRUSTED_PROXIES")]
    pub trusted_proxies: Option<String>,

    /// Days to remember which files went out through transfers, mail, the web gateway, and shares, so
    /// that people can be told if one turns out to be malicious later (`0` remembers nothing).
    #[arg(long, env = "GANTRY_LOOK_BACK_DAYS", default_value_t = crate::look_back::DEFAULT_LOOK_BACK_DAYS)]
    pub look_back_days: u32,

    /// Largest file that is taken, in MiB (1 to 2048). Uploads, transfers, connectors, storage scans
    /// and the ICAP gateway follow it. A server needs several times this in memory for each file.
    #[arg(long, env = "GANTRY_MAX_FILE_MIB", default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=MOST_FILE_MIB as i64))]
    pub max_file_mib: u32,

    /// Minutes without activity before a person is signed out of the console (ISM-0428). A page
    /// refreshing itself does not count as activity. `0` sets no limit.
    #[arg(long, env = "GANTRY_SESSION_IDLE_MINUTES", default_value_t = crate::state::DEFAULT_SESSION_IDLE_MINUTES)]
    pub session_idle_minutes: u32,

    /// Folder with the text recognition models (`models/ocr`). With it, pictures and scanned pages
    /// are read for markings, caveats, dirty words, and DLP. Unset or empty, they are not looked at.
    #[arg(long, env = "GANTRY_OCR_MODELS")]
    pub ocr_models: Option<String>,

    /// Seconds allowed for reading the pictures in one file. If any are left unread, it is held.
    #[arg(long, env = "GANTRY_OCR_SECONDS", default_value_t = 30)]
    pub ocr_seconds: u64,

    /// Check whether Gantry is ready, and exit (`0` if it is, `1` if not). Without a URL, this asks
    /// the Gantry that uses `--data-dir`.
    #[arg(long, value_name = "URL", num_args = 0..=1, default_missing_value = "")]
    pub healthcheck: Option<String>,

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
    #[arg(
        long,
        env = "GANTRY_LOG_FORMAT",
        default_value = "pretty",
        ignore_case = true
    )]
    #[arg(value_parser = ["pretty", "json"])]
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

    /// Pass mail on to `--smtp-upstream` only encrypted (STARTTLS), and only if it shows a
    /// certificate for its host name from an authority that is trusted.
    #[arg(long, env = "GANTRY_SMTP_UPSTREAM_TLS", default_value_t = false)]
    pub smtp_upstream_tls: bool,

    /// PEM file with the authorities to trust for `--smtp-upstream-tls`, instead of the public ones.
    #[arg(long, env = "GANTRY_SMTP_UPSTREAM_CA")]
    pub smtp_upstream_ca: Option<PathBuf>,

    /// PEM certificate chain with which the SMTP gateway offers encryption (STARTTLS) to senders.
    #[arg(long, env = "GANTRY_SMTP_TLS_CERT")]
    pub smtp_tls_cert: Option<PathBuf>,

    /// PEM private key for `--smtp-tls-cert`.
    #[arg(long, env = "GANTRY_SMTP_TLS_KEY")]
    pub smtp_tls_key: Option<PathBuf>,

    /// Refuse mail from senders that do not encrypt. Needs `--smtp-tls-cert`.
    #[arg(long, env = "GANTRY_SMTP_REQUIRE_TLS", default_value_t = false)]
    pub smtp_require_tls: bool,

    /// Directional policy applied by the native SMTP Email Gateway (default: `external-exchange`).
    #[arg(long, env = "GANTRY_SMTP_POLICY", default_value = "external-exchange")]
    pub smtp_policy: String,

    /// Highest classification of mail that `--smtp-upstream` may get. Mail and attachments that are
    /// marked higher are held. Defaults to the lowest level.
    #[arg(long, env = "GANTRY_SMTP_CLASSIFICATION")]
    pub smtp_classification: Option<String>,

    /// Comma-separated recipient domains the SMTP gateway accepts mail for. When unset it relays
    /// to any domain, so set it unless only trusted hosts can reach the listener.
    #[arg(long, env = "GANTRY_SMTP_ALLOWED_DOMAINS")]
    pub smtp_allowed_domains: Option<String>,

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

    /// API requests per minute for each client address (`0` disables API rate limiting).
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

    /// Back up `--data-dir` into a new directory under this one, and exit. Gantry can keep running.
    #[arg(long, value_name = "DIRECTORY")]
    pub backup: Option<PathBuf>,

    /// Check a backup made with `--backup`, and exit (`0` if it can be restored, `1` if not).
    #[arg(long, value_name = "BACKUP")]
    pub verify_backup: Option<PathBuf>,

    /// Restore a backup made with `--backup` into `--data-dir`, which must be empty, and exit.
    #[arg(long, value_name = "BACKUP")]
    pub restore: Option<PathBuf>,

    /// Check an AI model, or every one in a folder, without running it, and exit (`0` if nothing was
    /// found, `2` if something was). There is no limit on the size.
    #[arg(long, value_name = "PATH")]
    pub check_model: Option<PathBuf>,

    /// Write the weights of a PyTorch model next to it as safetensors, which cannot hold code, and exit.
    #[arg(long, value_name = "FILE")]
    pub convert_model: Option<PathBuf>,

    /// Compare everything on a drive with the signed list that Gantry put there, and exit (`0` if it is
    /// as Gantry released it, `2` if not). Needs `--public-key`, and no server.
    #[arg(long, value_name = "FOLDER", requires = "public_key")]
    pub check_drive: Option<PathBuf>,

    /// The public key of the Gantry that released the files, for `--check-drive`.
    #[arg(long, value_name = "FILE", requires = "check_drive")]
    pub public_key: Option<PathBuf>,

    /// Encrypt everything in `--data-dir` with the master key in this file, and exit. If there is no
    /// such file, a new key is made. Gantry must be stopped.
    #[arg(long, value_name = "FILE")]
    pub change_master_key: Option<PathBuf>,

    /// Verify the SHA-256 tamper-evident hash chain over `audit_log` in `--data-dir` and exit
    /// (`0` if valid, `1` if tampered).
    #[arg(long, default_value_t = false)]
    pub verify_audit_log: bool,
}

impl ServerConfig {
    /// Read the command line and the environment, or say what is wrong with them and exit.
    ///
    /// Call this before the first thread is started, because it changes the environment.
    pub fn read() -> Self {
        // Compose files and orchestrators pass on variables that nobody set as empty ones.
        for (name, value) in std::env::vars_os() {
            if value.is_empty() && name.to_string_lossy().starts_with("GANTRY_") {
                std::env::remove_var(name);
            }
        }
        Self::parse_arguments(std::env::args_os()).unwrap_or_else(|err| err.exit())
    }

    fn parse_arguments(
        arguments: impl IntoIterator<Item = std::ffi::OsString>,
    ) -> Result<Self, clap::Error> {
        // `--flag`, `--flag=false`, and `GANTRY_FLAG=1` all say what they mean.
        let command = Self::command().mut_args(|arg| match (arg.get_action(), arg.get_env()) {
            (ArgAction::SetTrue, Some(_)) => arg
                .action(ArgAction::Set)
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("true")
                .value_parser(BoolishValueParser::new()),
            _ => arg,
        });
        Self::from_arg_matches(&command.try_get_matches_from(arguments)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(arguments: &[&str]) -> Result<ServerConfig, String> {
        let arguments = std::iter::once(&"gantry").chain(arguments);
        ServerConfig::parse_arguments(arguments.map(Into::into)).map_err(|e| e.to_string())
    }

    #[test]
    fn switches_can_be_turned_on_and_off() {
        let config = read(&[]).unwrap();
        assert!(config.cdr_sandbox && !config.no_auth && !config.require_mfa);
        let config = read(&["--no-auth", "--cdr-sandbox=false", "--require-mfa=yes"]).unwrap();
        assert!(!config.cdr_sandbox && config.no_auth && config.require_mfa);
        // A mistake is an error. It must not leave protection off that somebody asked for.
        assert!(read(&["--require-mfa=ture"]).is_err());
        assert!(read(&["--require-mfa="]).is_err());
        // The next argument is not the value of a switch.
        assert!(read(&["--require-mfa", "false"]).is_err());
    }

    #[test]
    fn a_mistyped_log_format_is_an_error() {
        assert!(read(&["--log-format", "JSON"]).is_ok());
        assert!(read(&["--log-format=jsno"]).unwrap_err().contains("pretty"));
    }
}
