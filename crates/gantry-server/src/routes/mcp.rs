use std::time::Duration;

use axum::extract::State;
use axum::Json;
use chrono::Utc;
use gantry_models::{
    list_entry_id, AlertEvent, AlertPriority, AlertStatus, BadlistEntry, ListEntryType, ListHashes,
    ListSource, LiveEvent, SafelistEntry, SignatureEntry, SubmissionParams, TagEntry, User,
    API_SERVER_VERSION,
};
use gantry_store::BlobStore;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::state::AppState;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

fn rpc_result(id: Option<Value>, result: Value) -> Json<Value> {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    }))
}

fn rpc_error(id: Option<Value>, code: i64, message: impl Into<String>) -> Json<Value> {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message.into(),
        },
    }))
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

/// `POST /api/v4/mcp` — Built-in Model Context Protocol (MCP) JSON-RPC 2.0 endpoint.
pub async fn handle_mcp(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<JsonRpcRequest>,
) -> Json<Value> {
    if let Some(ref v) = req.jsonrpc {
        if v != "2.0" {
            return rpc_error(req.id, -32600, "Invalid jsonrpc version; expected '2.0'");
        }
    }

    match req.method.as_str() {
        "initialize" => rpc_result(
            req.id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "gantry",
                    "version": API_SERVER_VERSION,
                }
            }),
        ),
        "notifications/initialized" | "ping" => rpc_result(req.id, json!({})),
        "tools/list" => rpc_result(req.id, json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let Some(params) = req.params else {
                return rpc_error(req.id, -32602, "Missing params for tools/call");
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return rpc_error(req.id, -32602, "Missing 'name' in tools/call params");
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match dispatch_tool(&state, &user, tool_name, arguments).await {
                Ok(val) => rpc_result(req.id, tool_ok(val)),
                Err(msg) => rpc_result(req.id, tool_err(msg)),
            }
        }
        other => rpc_error(req.id, -32601, format!("Method not found: '{other}'")),
    }
}

fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "search_submissions",
            "description": "Search Gantry submissions using Lucene query syntax (e.g. 'max_score:>=500 AND state:completed').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Lucene search query (default '*')" },
                    "offset": { "type": "integer", "description": "Pagination offset (default 0)" },
                    "rows": { "type": "integer", "description": "Maximum rows to return (default 20)" },
                    "sort": { "type": "string", "description": "Sort expression (e.g. 'created desc')" }
                }
            }
        }),
        json!({
            "name": "search_alerts",
            "description": "Search Gantry security alerts using Lucene query syntax (e.g. 'priority:CRITICAL OR labels:ransomware').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Lucene search query (default '*')" },
                    "offset": { "type": "integer", "description": "Pagination offset (default 0)" },
                    "rows": { "type": "integer", "description": "Maximum rows to return (default 20)" },
                    "sort": { "type": "string", "description": "Sort expression (e.g. 'reporting_ts desc')" }
                }
            }
        }),
        json!({
            "name": "get_submission",
            "description": "Retrieve full hydrated details (submission, files, results, errors, file tree, summary) for a submission ID.",
            "inputSchema": {
                "type": "object",
                "required": ["sid"],
                "properties": {
                    "sid": { "type": "string", "description": "Submission ID" }
                }
            }
        }),
        json!({
            "name": "get_submission_summary",
            "description": "Retrieve the executive summary (heuristics, MITRE ATT&CK matrix, and tags) for a submission ID.",
            "inputSchema": {
                "type": "object",
                "required": ["sid"],
                "properties": {
                    "sid": { "type": "string", "description": "Submission ID" }
                }
            }
        }),
        json!({
            "name": "get_file_info",
            "description": "Retrieve metadata, hashes, entropy, and analysis results for a file by SHA-256.",
            "inputSchema": {
                "type": "object",
                "required": ["sha256"],
                "properties": {
                    "sha256": { "type": "string", "description": "File SHA-256 hex digest" }
                }
            }
        }),
        json!({
            "name": "hash_lookup",
            "description": "Cross-collection lookup of a SHA-256, SHA-1, or MD5 hash across files, badlist, safelist, and submissions.",
            "inputSchema": {
                "type": "object",
                "required": ["hash"],
                "properties": {
                    "hash": { "type": "string", "description": "SHA-256, SHA-1, or MD5 digest" }
                }
            }
        }),
        json!({
            "name": "submit_content",
            "description": "Submit raw text/script content for automated malware analysis through the Gantry service pipeline.",
            "inputSchema": {
                "type": "object",
                "required": ["content"],
                "properties": {
                    "content": { "type": "string", "description": "Raw text/script payload to analyze" },
                    "name": { "type": "string", "description": "Filename hint (default 'snippet.txt')" },
                    "description": { "type": "string", "description": "Submission description" },
                    "wait": { "type": "boolean", "description": "If true, wait up to 30s for analysis completion (default false)" },
                    "generate_alert": { "type": "boolean", "description": "Force alert creation regardless of score" }
                }
            }
        }),
        json!({
            "name": "triage_alert",
            "description": "Update an alert's triage status, priority, labels, verdict vote, or claim ownership.",
            "inputSchema": {
                "type": "object",
                "required": ["alert_id"],
                "properties": {
                    "alert_id": { "type": "string", "description": "Target alert ID" },
                    "status": { "type": "string", "enum": ["MALICIOUS", "NON-MALICIOUS", "ASSESS", "TRIAGED"] },
                    "priority": { "type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
                    "labels": { "type": "array", "items": { "type": "string" }, "description": "Labels to append" },
                    "verdict": { "type": "string", "enum": ["malicious", "non_malicious"] },
                    "claim_ownership": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "list_services",
            "description": "List all configured Gantry analysis services, their stages, enabled status, and runtime stats.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "search_signatures",
            "description": "Search YARA and detection signatures using Lucene syntax (e.g. 'status:DEPLOYED AND name:*EICAR*').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Lucene search query (default '*')" },
                    "offset": { "type": "integer", "description": "Pagination offset (default 0)" },
                    "rows": { "type": "integer", "description": "Maximum rows to return (default 25)" }
                }
            }
        }),
        json!({
            "name": "add_badlist",
            "description": "Add a file hash (sha256/sha1/md5) or IOC tag to the Gantry badlist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sha256": { "type": "string", "description": "SHA-256 hash to badlist" },
                    "sha1": { "type": "string", "description": "SHA-1 hash to badlist" },
                    "md5": { "type": "string", "description": "MD5 hash to badlist" },
                    "tag_type": { "type": "string", "description": "Tag type (e.g. 'network.static.domain')" },
                    "tag_value": { "type": "string", "description": "Tag value (e.g. 'evil.example')" },
                    "reason": { "type": "string", "description": "Reason for badlisting" }
                }
            }
        }),
        json!({
            "name": "add_safelist",
            "description": "Add a file hash (sha256/sha1/md5), IOC tag, or signature name to the Gantry safelist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sha256": { "type": "string", "description": "SHA-256 hash to safelist" },
                    "sha1": { "type": "string", "description": "SHA-1 hash to safelist" },
                    "md5": { "type": "string", "description": "MD5 hash to safelist" },
                    "tag_type": { "type": "string", "description": "Tag type" },
                    "tag_value": { "type": "string", "description": "Tag value" },
                    "signature_name": { "type": "string", "description": "Signature name to safelist" },
                    "reason": { "type": "string", "description": "Reason for safelisting" }
                }
            }
        }),
        json!({
            "name": "disarm_file",
            "description": "Run Content Disarm & Reconstruction (CDR) on an ingested file by SHA-256 to neutralize active threats (VBA macros, PDF JavaScript/OpenAction, HTML/SVG scripts, external links) and return the CdrReport.",
            "inputSchema": {
                "type": "object",
                "required": ["sha256"],
                "properties": {
                    "sha256": { "type": "string", "description": "File SHA-256 hex digest" },
                    "filename": { "type": "string", "description": "Optional filename hint for format detection" }
                }
            }
        }),
        json!({
            "name": "list_sinks",
            "description": "List all configured SIEM/telemetry output sinks (CEF Syslog, Microsoft Sentinel, Elastic ECS, Webhooks) with delivery counters and status.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "list_cdr_policies",
            "description": "List all configured Gantry CDR policies (built-in presets and custom policies) governing PDF, OOXML, HTML/SVG, Image, and Archive reconstruction.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "get_cdr_catalogue",
            "description": "Retrieve the permanent immutable numeric CDR Item ID catalogue (1001..9006) covering PDF, OOXML, HTML/SVG, Image, Archive, and System findings.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "protect_file",
            "description": "Run policy-driven Content Disarm & Reconstruction (CDR) on an ingested file by SHA-256 using a named policy (default 'default') and return the structured CdrAnalysisReport.",
            "inputSchema": {
                "type": "object",
                "required": ["sha256"],
                "properties": {
                    "sha256": { "type": "string", "description": "File SHA-256 hex digest" },
                    "policy": { "type": "string", "description": "Named CDR policy (default 'default')" },
                    "filename": { "type": "string", "description": "Optional filename hint for format detection" }
                }
            }
        }),
        json!({
            "name": "list_gatekeeper_profiles",
            "description": "List all configured unified Gatekeeper workflow profiles (combining True-Type checks, Threat Score gates, Proactive DLP, Deep CDR + watermarking, and SBOM/CVE gates).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "scan_dlp",
            "description": "Run Gantry's pure-Rust Proactive DLP engine on an ingested file by SHA-256 (or raw text) to detect secrets, credit cards, IBANs, AU TFNs/Medicare, and US SSNs (returns masked findings only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sha256": { "type": "string", "description": "Stored file SHA-256 hex digest" },
                    "content": { "type": "string", "description": "Optional inline text content to scan if sha256 is omitted" },
                    "filename": { "type": "string", "description": "Optional filename hint" },
                    "policy": { "type": "string", "description": "DLP policy name: default, strict, redact, or custom" }
                }
            }
        }),
        json!({
            "name": "assess_sbom",
            "description": "Extract a CycloneDX 1.5 Software Bill of Materials (SBOM) and run offline File-Based Vulnerability Assessment (CVE matching) on an ingested file by SHA-256.",
            "inputSchema": {
                "type": "object",
                "required": ["sha256"],
                "properties": {
                    "sha256": { "type": "string", "description": "Stored file SHA-256 hex digest" },
                    "filename": { "type": "string", "description": "Optional filename hint" }
                }
            }
        }),
        json!({
            "name": "enrich_ioc",
            "description": "Look up IP, domain, URL, or hash reputation against Gantry's local Badlist, SQLite intel cache, and optional MetaDefender Cloud v4 (with strict TLP:RED / TLP:AMBER+STRICT outbound blocking).",
            "inputSchema": {
                "type": "object",
                "required": ["ioc_type", "value"],
                "properties": {
                    "ioc_type": { "type": "string", "enum": ["ip", "domain", "url", "hash"] },
                    "value": { "type": "string", "description": "IOC value to inspect" },
                    "classification": { "type": "string", "description": "TLP classification (default TLP:CLEAR)" }
                }
            }
        }),
        json!({
            "name": "list_directional_policies",
            "description": "List all configured cross-domain directional transfer policies (one-way low-to-high, bi-directional controlled, external exchange).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "list_quarantine",
            "description": "List held cross-domain transfer quarantine items visible to the authenticated user's clearance and role.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["all", "pending_review", "approved_released", "rejected", "remediated", "expired"] },
                    "limit": { "type": "integer", "description": "Maximum items to return (default 50)" }
                }
            }
        }),
    ]
}

async fn dispatch_tool(
    state: &AppState,
    user: &User,
    tool_name: &str,
    args: Value,
) -> Result<Value, String> {
    match tool_name {
        "search_submissions" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("*");
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let rows = args
                .get("rows")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .min(200);
            let sort = args.get("sort").and_then(Value::as_str);
            let res = state
                .db()
                .search_submissions(
                    q,
                    offset,
                    rows,
                    sort,
                    Some(&user.classification),
                    Some(state.markings()),
                )
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "search_alerts" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("*");
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let rows = args
                .get("rows")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .min(200);
            let sort = args.get("sort").and_then(Value::as_str);
            let res = state
                .db()
                .search_alerts(
                    q,
                    offset,
                    rows,
                    sort,
                    Some(&user.classification),
                    Some(state.markings()),
                )
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "get_submission" => {
            let sid = args
                .get("sid")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'sid'".to_string())?;
            let sub = state
                .db()
                .get_submission(sid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Submission '{sid}' not found"))?;
            state
                .ensure_accessible(user, &sub.classification)
                .map_err(|e| e.to_string())?;
            let full = state
                .engine
                .build_submission_full(sid, Some(&user.classification))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Submission '{sid}' not found"))?;
            serde_json::to_value(full).map_err(|e| e.to_string())
        }
        "get_submission_summary" => {
            let sid = args
                .get("sid")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'sid'".to_string())?;
            let sub = state
                .db()
                .get_submission(sid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Submission '{sid}' not found"))?;
            state
                .ensure_accessible(user, &sub.classification)
                .map_err(|e| e.to_string())?;
            let summary = state
                .engine
                .build_submission_summary(sid, Some(&user.classification))
                .map_err(|e| e.to_string())?;
            serde_json::to_value(summary).map_err(|e| e.to_string())
        }
        "get_file_info" => {
            let sha = args
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'sha256'".to_string())?;
            let file = state
                .db()
                .get_file(sha)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("File '{sha}' not found"))?;
            state
                .ensure_accessible(user, &file.classification)
                .map_err(|e| e.to_string())?;
            let results: Vec<_> = state
                .db()
                .get_results_for_sha256(sha)
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|r| state.ensure_accessible(user, &r.classification).is_ok())
                .collect();
            Ok(json!({
                "file_info": file,
                "results": results,
            }))
        }
        "hash_lookup" => {
            let hash = args
                .get("hash")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'hash'".to_string())?;
            let res = state
                .db()
                .hash_search(hash, Some(&user.classification), Some(state.markings()))
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "submit_content" => {
            let content = args
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'content'".to_string())?;
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("snippet.txt");
            let description = args
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(false);
            let generate_alert = args
                .get("generate_alert")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let params = SubmissionParams {
                classification: state.markings().unrestricted().to_string(),
                description,
                generate_alert,
                submitter: user.username.clone(),
                ..SubmissionParams::default()
            };

            let sub = state
                .engine
                .submit_bytes(content.as_bytes().to_vec(), name, params, &user.username)
                .await
                .map_err(|e| e.to_string())?;

            let final_sub = if wait {
                state
                    .engine
                    .wait_for_submission(&sub.sid, Duration::from_secs(30))
                    .await
                    .unwrap_or(sub)
            } else {
                sub
            };
            serde_json::to_value(final_sub).map_err(|e| e.to_string())
        }
        "triage_alert" => {
            let alert_id = args
                .get("alert_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'alert_id'".to_string())?;
            let mut alert = state
                .db()
                .get_alert(alert_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Alert '{alert_id}' not found"))?;
            state
                .ensure_accessible(user, &alert.classification)
                .map_err(|e| e.to_string())?;

            let mut event = AlertEvent {
                entity_type: "user".to_string(),
                entity_id: user.username.clone(),
                entity_name: user.name.clone(),
                ts: Utc::now(),
                labels: Vec::new(),
                labels_removed: Vec::new(),
                status: None,
                priority: None,
            };

            if let Some(st_val) = args.get("status").filter(|v| !v.is_null()) {
                let st: AlertStatus =
                    serde_json::from_value(st_val.clone()).map_err(|e| e.to_string())?;
                alert.status = Some(st);
                event.status = Some(st);
            }
            if let Some(pr_val) = args.get("priority").filter(|v| !v.is_null()) {
                let pr: AlertPriority =
                    serde_json::from_value(pr_val.clone()).map_err(|e| e.to_string())?;
                alert.priority = Some(pr);
                event.priority = Some(pr);
            }
            if let Some(arr) = args.get("labels").and_then(Value::as_array) {
                for v in arr {
                    if let Some(lbl) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if !alert.labels.iter().any(|e| e == lbl) {
                            alert.labels.push(lbl.to_string());
                            event.labels.push(lbl.to_string());
                        }
                    }
                }
            }
            if let Some(verdict) = args.get("verdict").and_then(Value::as_str) {
                match verdict.to_ascii_lowercase().as_str() {
                    "malicious" => {
                        alert.verdict_non_malicious.retain(|u| u != &user.username);
                        if !alert.verdict_malicious.contains(&user.username) {
                            alert.verdict_malicious.push(user.username.clone());
                        }
                    }
                    "non_malicious" | "non-malicious" => {
                        alert.verdict_malicious.retain(|u| u != &user.username);
                        if !alert.verdict_non_malicious.contains(&user.username) {
                            alert.verdict_non_malicious.push(user.username.clone());
                        }
                    }
                    other => return Err(format!("Invalid verdict '{other}'")),
                }
            }
            if args
                .get("claim_ownership")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                alert.owner = Some(user.username.clone());
            }

            alert.events.push(event);
            state.db().put_alert(&alert).map_err(|e| e.to_string())?;
            state
                .events()
                .publish_live(LiveEvent::AlertUpdated(Box::new(alert.clone())));
            serde_json::to_value(alert).map_err(|e| e.to_string())
        }
        "list_services" => {
            let specs = state
                .engine
                .registry()
                .list_specs()
                .map_err(|e| e.to_string())?;
            serde_json::to_value(specs).map_err(|e| e.to_string())
        }
        "search_signatures" => {
            let q = args.get("query").and_then(Value::as_str).unwrap_or("*");
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let rows = args
                .get("rows")
                .and_then(Value::as_u64)
                .unwrap_or(25)
                .min(200);
            let res = state
                .db()
                .search_signatures(
                    q,
                    offset,
                    rows,
                    None,
                    Some(&user.classification),
                    Some(state.markings()),
                )
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "add_badlist" => add_list_entry_mcp(state, user, args, true),
        "add_safelist" => add_list_entry_mcp(state, user, args, false),
        "disarm_file" => {
            let sha = args
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'sha256'".to_string())?;
            let filename = args
                .get("filename")
                .or_else(|| args.get("name"))
                .and_then(Value::as_str);
            let report = crate::routes::file::run_file_cdr(state, user, sha, filename)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "list_sinks" => {
            if !user.is_admin {
                return Err("Administrator privileges required to inspect SIEM sinks".to_string());
            }
            let sinks = state.engine.sinks().status();
            serde_json::to_value(sinks).map_err(|e| e.to_string())
        }
        "list_cdr_policies" => {
            let policies = state.db().list_cdr_policies().map_err(|e| e.to_string())?;
            let payload: Vec<Value> = policies
                .iter()
                .map(crate::routes::cdr::policy_to_json)
                .collect();
            Ok(Value::Array(payload))
        }
        "protect_file" => {
            let sha = args
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument 'sha256'".to_string())?;
            let sha_lower = sha.trim().to_ascii_lowercase();
            let policy_name = args
                .get("policy")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let filename_hint = args
                .get("filename")
                .or_else(|| args.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let policy = state
                .db()
                .get_cdr_policy(policy_name)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("CDR policy '{policy_name}' not found"))?;

            let file_info = state
                .db()
                .get_file(&sha_lower)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("File '{sha_lower}' not found"))?;
            state
                .ensure_accessible(user, &file_info.classification)
                .map_err(|e| e.to_string())?;

            let bytes = state
                .filestore()
                .get(&sha_lower)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("File blob '{sha_lower}' not found"))?;

            let filename = filename_hint.unwrap_or_else(|| {
                let ext = match file_info.file_type.as_str() {
                    "document/pdf" => Some("pdf"),
                    "code/html" => Some("html"),
                    "image/svg" | "image/svg+xml" => Some("svg"),
                    "document/office/word" => Some("docx"),
                    "document/office/excel" => Some("xlsx"),
                    "document/office/powerpoint" => Some("pptx"),
                    "image/jpeg" => Some("jpg"),
                    "image/png" => Some("png"),
                    "archive/zip" => Some("zip"),
                    _ => None,
                };
                match ext {
                    Some(e) => format!("{sha_lower}.{e}"),
                    None => sha_lower.clone(),
                }
            });
            let file_type = file_info.file_type.clone();

            let (report, _sanitized) = tokio::task::spawn_blocking(move || {
                let effective_type = if file_type.is_empty() || file_type == "unknown" {
                    gantry_identify::identify_bytes_with_name(&bytes, Some(&filename)).file_type
                } else {
                    file_type
                };
                gantry_services::cdr::protect_bytes(&bytes, &effective_type, &filename, &policy)
            })
            .await
            .map_err(|e| format!("CDR protect task failed: {e}"))?;

            Ok(crate::routes::cdr::report_to_json(&report))
        }
        "get_cdr_catalogue" => serde_json::to_value(gantry_models::cdr_catalogue())
            .map_err(|e| format!("Failed to serialize CDR catalogue: {e}")),
        "list_gatekeeper_profiles" => {
            let profiles = state
                .db()
                .list_gatekeeper_profiles()
                .map_err(|e| format!("Failed listing Gatekeeper profiles: {e}"))?;
            serde_json::to_value(profiles)
                .map_err(|e| format!("Failed serializing Gatekeeper profiles: {e}"))
        }
        "scan_dlp" => {
            let policy_name = args
                .get("policy")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let policy = state
                .db()
                .get_dlp_policy_json(policy_name)
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_value::<gantry_services::dlp::DlpPolicy>(v).ok())
                .unwrap_or_else(|| gantry_services::dlp::DlpPolicy::from_mode(policy_name));

            let (bytes, ftype, fname) =
                if let Some(sha) = args.get("sha256").and_then(Value::as_str) {
                    let sha_norm = sha.trim().to_ascii_lowercase();
                    let info = state
                        .db()
                        .get_file(&sha_norm)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("File '{sha_norm}' not found"))?;
                    state
                        .ensure_accessible(user, &info.classification)
                        .map_err(|e| e.to_string())?;
                    let raw = state
                        .filestore()
                        .get(&sha_norm)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("Blob '{sha_norm}' not found"))?;
                    let fname = args
                        .get("filename")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("{sha_norm}.bin"));
                    (raw, info.file_type, fname)
                } else if let Some(text) = args.get("content").and_then(Value::as_str) {
                    let fname = args
                        .get("filename")
                        .and_then(Value::as_str)
                        .unwrap_or("snippet.txt")
                        .to_string();
                    (text.as_bytes().to_vec(), "text/plain".to_string(), fname)
                } else {
                    return Err("Provide either 'sha256' or 'content'".to_string());
                };

            let report = tokio::task::spawn_blocking(move || {
                gantry_services::dlp::scan_bytes_dlp(&bytes, &ftype, &fname, &policy)
            })
            .await
            .map_err(|e| format!("DLP scan task failed: {e}"))?;

            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "assess_sbom" => {
            let sha = args
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required 'sha256' argument".to_string())?
                .trim()
                .to_ascii_lowercase();
            let info = state
                .db()
                .get_file(&sha)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("File '{sha}' not found"))?;
            state
                .ensure_accessible(user, &info.classification)
                .map_err(|e| e.to_string())?;
            let raw = state
                .filestore()
                .get(&sha)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Blob '{sha}' not found"))?;
            let fname = args
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{sha}.bin"));
            let ftype = info.file_type;
            let report = tokio::task::spawn_blocking(move || {
                let extra = gantry_services::sbom_vuln::OfflineVulnDb::load_from_env_bundle();
                gantry_services::sbom_vuln::assess_bytes_sbom_vuln(
                    &raw,
                    &ftype,
                    &fname,
                    &sha,
                    extra.as_ref(),
                )
            })
            .await
            .map_err(|e| format!("SBOM assessment task failed: {e}"))?;

            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "enrich_ioc" => {
            let ioc_type = args
                .get("ioc_type")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required 'ioc_type' argument".to_string())?
                .to_string();
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required 'value' argument".to_string())?
                .to_string();
            let classification = args
                .get("classification")
                .and_then(Value::as_str)
                .map(str::to_string);
            let res = crate::routes::gatekeeper::lookup_ioc_inner(
                state,
                user,
                &ioc_type,
                &value,
                classification.as_deref(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "list_directional_policies" => {
            let policies = crate::routes::transfers::merged_directional_policies(state)
                .map_err(|e| format!("Failed listing directional policies: {e:?}"))?;
            serde_json::to_value(policies).map_err(|e| e.to_string())
        }
        "list_quarantine" => {
            let status = args.get("status").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .min(200) as usize;
            let items = state
                .db()
                .list_quarantine_items(status, limit)
                .map_err(|e| format!("Failed listing quarantine items: {e}"))?;
            let can_see_all =
                gantry_models::user_can_approve(user) || gantry_models::user_can_audit(user);
            let visible: Vec<_> = items
                .into_iter()
                .filter(|item| {
                    state.ensure_accessible(user, &item.classification).is_ok()
                        && (can_see_all || item.submitter.eq_ignore_ascii_case(&user.username))
                })
                .collect();
            serde_json::to_value(visible).map_err(|e| e.to_string())
        }
        other => Err(format!("Unknown MCP tool: '{other}'")),
    }
}

fn add_list_entry_mcp(
    state: &AppState,
    user: &User,
    args: Value,
    is_badlist: bool,
) -> Result<Value, String> {
    let sha256 = args
        .get("sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let sha1 = args
        .get("sha1")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let md5 = args
        .get("md5")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let tag_type = args
        .get("tag_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tag_value = args
        .get("tag_value")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let sig_name = args
        .get("signature_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("Added via MCP")
        .to_string();

    let (entry_type, type_str, hashes, tag, signature) = if let (Some(tt), Some(tv)) =
        (tag_type, tag_value)
    {
        (
            ListEntryType::Tag,
            "tag",
            ListHashes::default(),
            Some(TagEntry {
                tag_type: tt,
                value: tv,
            }),
            None,
        )
    } else if let Some(sn) = sig_name {
        (
            ListEntryType::Signature,
            "signature",
            ListHashes::default(),
            None,
            Some(SignatureEntry { name: sn }),
        )
    } else if sha256.is_some() || sha1.is_some() || md5.is_some() {
        (
            ListEntryType::File,
            "file",
            ListHashes {
                sha256,
                sha1,
                md5,
                ..ListHashes::default()
            },
            None,
            None,
        )
    } else {
        return Err("Provide sha256/sha1/md5, tag_type+tag_value, or signature_name".to_string());
    };

    let id = list_entry_id(
        type_str,
        Some(&hashes),
        tag.as_ref(),
        signature.as_ref().map(|s| s.name.as_str()),
    );
    let now = Utc::now();
    let classification = state.markings().unrestricted().to_string();
    let sources = vec![ListSource {
        name: user.username.clone(),
        source_type: "user".to_string(),
        reason: vec![reason],
        classification: classification.clone(),
    }];

    if is_badlist {
        if let Some(existing) = state.db().get_badlist(&id).map_err(|e| e.to_string())? {
            state
                .ensure_accessible(user, &existing.classification)
                .map_err(|e| e.to_string())?;
        }
        let entry = BadlistEntry {
            id: id.clone(),
            entry_type,
            hashes,
            tag,
            signature,
            file: None,
            classification,
            enabled: true,
            added: now,
            updated: now,
            expiry_ts: None,
            sources,
        };
        state.db().put_badlist(&entry).map_err(|e| e.to_string())?;
    } else {
        if let Some(existing) = state.db().get_safelist(&id).map_err(|e| e.to_string())? {
            state
                .ensure_accessible(user, &existing.classification)
                .map_err(|e| e.to_string())?;
        }
        let entry = SafelistEntry {
            id: id.clone(),
            entry_type,
            hashes,
            tag,
            signature,
            file: None,
            classification,
            enabled: true,
            added: now,
            updated: now,
            expiry_ts: None,
            sources,
        };
        state.db().put_safelist(&entry).map_err(|e| e.to_string())?;
    }

    Ok(json!({
        "id": id,
        "hash": id,
        "success": true,
    }))
}
