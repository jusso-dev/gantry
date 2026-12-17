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
    #[arg(long, env = "GANTRY_ADMIN_PASSWORD", default_value = "gantry-admin")]
    pub admin_password: String,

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

    /// Optional socket address to bind the built-in RFC 3507 ICAP CDR server on (e.g. `0.0.0.0:1344`).
    #[arg(long, env = "GANTRY_ICAP_BIND")]
    pub icap_bind: Option<String>,

    /// Default CDR policy applied to ICAP requests without an explicit `?policy=<name>` parameter.
    #[arg(long, env = "GANTRY_ICAP_POLICY", default_value = "default")]
    pub icap_policy: String,
}
