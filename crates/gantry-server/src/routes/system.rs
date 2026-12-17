use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::extract::{Path, State};
use axum::Json;
use gantry_core::{CoreError, SinkConfig, SinkKind, SinkStatus, SyslogProtocol};
use gantry_models::{ServiceStage, API_SERVER_VERSION};
use gantry_store::BlobStore;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::icap::IcapStatus;
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// `GET /healthz` (unauthenticated health probe)
pub async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": API_SERVER_VERSION,
    }))
}

/// Build the classification definition JSON enriched with `levels_map` for the React console.
pub fn build_classification_payload(state: &AppState) -> Value {
    let def = state.markings().definition();
    let mut levels_map: BTreeMap<String, i32> = BTreeMap::new();
    let levels: Vec<Value> = def
        .levels
        .iter()
        .map(|lvl| {
            levels_map.insert(lvl.name.clone(), lvl.lvl);
            levels_map.insert(lvl.short_name.clone(), lvl.lvl);
            for alias in &lvl.aliases {
                levels_map.insert(alias.clone(), lvl.lvl);
            }
            json!({
                "lvl": lvl.lvl,
                "name": lvl.name,
                "short_name": lvl.short_name,
                "aliases": lvl.aliases,
                "description": lvl.description,
                "is_hidden": lvl.is_hidden,
                "css": lvl.css,
                "styles": {
                    "color": lvl.css.color.hex_color(),
                    "banner": lvl.css.banner,
                    "text": lvl.css.text,
                },
            })
        })
        .collect();

    json!({
        "enforce": def.enforce,
        "unrestricted": def.unrestricted,
        "restricted": def.restricted,
        "dynamic_groups": def.dynamic_groups,
        "levels": levels,
        "levels_map": levels_map,
        "required": def.required,
        "groups": def.groups,
        "subgroups": def.subgroups,
    })
}

/// Build system configuration & UI constants shared by `/api/v4/help/configuration` and `whoami`.
pub fn build_system_config(state: &AppState) -> Value {
    let cfg = state.engine.config();
    let stages: Vec<&str> = ServiceStage::ALL.iter().map(ServiceStage::as_str).collect();
    json!({
        "version": API_SERVER_VERSION,
        "no_auth": state.no_auth,
        "alert_threshold": state.alert_threshold,
        "max_file_size": cfg.max_file_size,
        "default_ttl": cfg.default_submission_ttl_days,
        "default_max_depth": cfg.default_max_extraction_depth,
        "default_max_extracted": cfg.default_max_extracted,
        "stages": stages,
        "verdict_thresholds": {
            "safe": -1,
            "info": 0,
            "suspicious": 100,
            "malicious": 500,
            "highly_malicious": 1000,
        },
    })
}

/// `GET /api/v4/system/status`
pub async fn system_status(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let counts = state.db().system_counts()?;
    let storage_bytes = state.filestore().total_bytes().await.unwrap_or(0);
    let services = state.engine.registry().list_specs()?;
    let services_summary: Vec<Value> = services
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "stage": s.stage.as_str(),
                "category": s.category,
                "enabled": s.enabled,
                "version": s.version,
                "is_external": s.is_external,
                "runs": s.stats.runs,
                "errors": s.stats.errors,
                "avg_ms": s.stats.avg_ms,
            })
        })
        .collect();

    let queue_depth = state.engine.queue_depth();
    let active_submissions = state.engine.active_submissions();
    let external_queue_depth = state.engine.external_queue().queue_depth();
    let live_subscribers = state.events().live_subscriber_count();

    ok(json!({
        "status": "online",
        "version": API_SERVER_VERSION,
        "uptime_secs": state.engine.uptime_secs(),
        "metrics": {
            "active_submissions": active_submissions,
            "external_queue_depth": external_queue_depth,
            "live_subscribers": live_subscribers,
            "active_submission_channels": state.events().active_submission_channels(),
        },
        "services_summary": services_summary,
        "queue_depth": queue_depth,
        "storage_bytes": storage_bytes,
        "counts": counts,
    }))
}

/// `GET /api/v4/system/icap`
pub async fn system_icap(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<IcapStatus>> {
    ok(state.icap_status())
}

/// `GET /api/v4/system/classification`
pub async fn system_classification(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    ok(build_classification_payload(&state))
}

/// `GET /api/v4/help/configuration`
pub async fn help_configuration(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let mut cfg = build_system_config(&state);
    if let Value::Object(ref mut map) = cfg {
        map.insert(
            "classification".to_string(),
            build_classification_payload(&state),
        );
    }
    ok(cfg)
}

// =============================================================================
// SIEM / Telemetry Output Sinks Management (`/api/v4/system/sinks`)
// =============================================================================

fn default_true() -> bool {
    true
}

fn non_empty_trimmed(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn parse_syslog_target(raw: &str) -> Option<(SyslogProtocol, String, u16)> {
    let trimmed = raw.trim();
    let (proto, rest) = if let Some(r) = trimmed.strip_prefix("udp://") {
        (SyslogProtocol::Udp, r)
    } else if let Some(r) = trimmed.strip_prefix("tcp://") {
        (SyslogProtocol::Tcp, r)
    } else if trimmed.contains("://") {
        return None;
    } else {
        (SyslogProtocol::Udp, trimmed)
    };

    let (host, port) = if let Some((h, p)) = rest.rsplit_once(':') {
        let port: u16 = p.trim().parse().ok()?;
        (h.trim().trim_matches(|c| c == '[' || c == ']'), port)
    } else {
        (rest.trim().trim_matches(|c| c == '[' || c == ']'), 514)
    };

    if host.is_empty() || port == 0 {
        return None;
    }
    Some((proto, host.to_string(), port))
}

/// Request body matching the React UI's `AddSinkPayload` interface.
#[derive(Debug, Deserialize)]
pub struct AddSinkRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub min_score: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    // CEF Syslog fields
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<SyslogProtocol>,
    // Webhook / Elastic fields
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub secret_header: Option<String>,
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default)]
    pub ndjson_path: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

/// `GET /api/v4/system/sinks`
pub async fn list_sinks(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Vec<SinkStatus>>> {
    ok(state.engine.sinks().status())
}

/// `POST /api/v4/system/sinks` (Admin only)
pub async fn add_sink(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Json(req): Json<AddSinkRequest>,
) -> ApiResult<ApiJson<SinkStatus>> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::BadRequest("Sink 'name' is required".to_string()));
    }

    let target = non_empty_trimmed(req.target);
    let kind_str = req.kind.trim().to_ascii_lowercase();

    let kind = match kind_str.as_str() {
        "cef_syslog" => {
            let (protocol, host, port) = if let Some(host) = non_empty_trimmed(req.host) {
                let port = req.port.unwrap_or(514);
                let proto = req.protocol.unwrap_or(SyslogProtocol::Udp);
                (proto, host, port)
            } else if let Some(ref t) = target {
                let (parsed_proto, parsed_host, parsed_port) =
                    parse_syslog_target(t).ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "Invalid cef_syslog target '{t}'; expected [udp|tcp]://host:port"
                        ))
                    })?;
                (
                    req.protocol.unwrap_or(parsed_proto),
                    parsed_host,
                    req.port.unwrap_or(parsed_port),
                )
            } else {
                return Err(ApiError::BadRequest(
                    "cef_syslog sink requires 'host' (or 'target')".to_string(),
                ));
            };
            if host.is_empty() || port == 0 {
                return Err(ApiError::BadRequest(
                    "cef_syslog sink requires non-empty host and port between 1 and 65535"
                        .to_string(),
                ));
            }
            SinkKind::CefSyslog {
                host,
                port,
                protocol,
                min_score: req.min_score,
            }
        }
        "sentinel_webhook" => {
            let url = non_empty_trimmed(req.url).or(target).ok_or_else(|| {
                ApiError::BadRequest("sentinel_webhook sink requires 'url' or 'target'".to_string())
            })?;
            SinkKind::SentinelWebhook {
                url,
                bearer_token: non_empty_trimmed(req.bearer_token),
                min_score: req.min_score,
            }
        }
        "elastic_ecs" => {
            let mut url = non_empty_trimmed(req.url);
            let mut ndjson_path = non_empty_trimmed(req.ndjson_path).map(PathBuf::from);
            if url.is_none() && ndjson_path.is_none() {
                if let Some(t) = target {
                    let lower = t.to_ascii_lowercase();
                    if lower.starts_with("http://") || lower.starts_with("https://") {
                        url = Some(t);
                    } else {
                        ndjson_path = Some(PathBuf::from(t));
                    }
                }
            }
            if url.is_none() && ndjson_path.is_none() {
                return Err(ApiError::BadRequest(
                    "elastic_ecs sink requires 'url', 'ndjson_path', or 'target'".to_string(),
                ));
            }
            let index = non_empty_trimmed(req.index)
                .unwrap_or_else(|| "logs-gantry.triage-default".to_string());
            SinkKind::ElasticEcs {
                url,
                index,
                ndjson_path,
                api_key: non_empty_trimmed(req.api_key),
                min_score: req.min_score,
            }
        }
        "generic_webhook" => {
            let url = non_empty_trimmed(req.url).or(target).ok_or_else(|| {
                ApiError::BadRequest("generic_webhook sink requires 'url' or 'target'".to_string())
            })?;
            SinkKind::GenericWebhook {
                url,
                secret_header: non_empty_trimmed(req.secret_header),
                min_score: req.min_score,
            }
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "Unsupported sink kind '{other}'; expected cef_syslog, sentinel_webhook, elastic_ecs, or generic_webhook"
            )));
        }
    };

    let cfg = SinkConfig {
        id: non_empty_trimmed(req.id).unwrap_or_default(),
        name,
        enabled: req.enabled,
        kind,
    };

    let status = state.engine.sinks().add_sink(cfg);
    ok(status)
}

/// `DELETE /api/v4/system/sinks/{id}` (Admin only)
pub async fn delete_sink(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    if state.engine.sinks().remove_sink(&id) {
        ok(json!({ "success": true }))
    } else {
        Err(ApiError::NotFound(format!("Sink '{id}' not found")))
    }
}

/// `POST /api/v4/system/sinks/{id}/test` (Admin only)
pub async fn test_sink(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    match state.engine.sinks().test_sink_by_id(&id).await {
        Ok(msg) => ok(json!({
            "success": true,
            "message": msg,
        })),
        Err(CoreError::NotFound(msg)) => Err(ApiError::NotFound(msg)),
        Err(err) => ok(json!({
            "success": false,
            "message": err.to_string(),
        })),
    }
}
