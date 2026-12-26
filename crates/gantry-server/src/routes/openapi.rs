use axum::Json;
use gantry_models::API_SERVER_VERSION;
use serde_json::{json, Map, Value};

/// `GET /api/v4/openapi.json` — Publicly readable OpenAPI 3.1.0 specification covering
/// Gantry's REST v4 API, Enterprise CDR Policy & Sync Protect endpoints, Strelka Fast-Path
/// Ingress, Alerts/Workflows, Search, SIEM Sinks, External Service Workers, and MCP server.
pub async fn openapi_spec() -> Json<Value> {
    Json(build_openapi_spec())
}

fn merge_paths(dst: &mut Map<String, Value>, src: Value) {
    if let Value::Object(map) = src {
        for (k, v) in map {
            dst.insert(k, v);
        }
    }
}

pub fn build_openapi_spec() -> Value {
    let mut paths = Map::new();
    merge_paths(&mut paths, system_and_cdr_paths());
    merge_paths(&mut paths, gatekeeper_and_transfer_paths());
    merge_paths(&mut paths, transfer_share_and_identity_paths());
    merge_paths(&mut paths, submission_and_ingest_paths());
    merge_paths(&mut paths, file_and_artifact_paths());
    merge_paths(&mut paths, alert_workflow_search_paths());
    merge_paths(&mut paths, catalog_sink_worker_mcp_paths());

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Gantry Enterprise Threat Triage & Zero-Trust CDR API",
            "version": API_SERVER_VERSION,
            "summary": "Assemblyline v4-compatible automated malware triage, Strelka fast-path ingress, pure-Rust Zero-Trust Content Disarm & Reconstruction (CDR), RFC 3507 ICAP telemetry, SIEM sinks, and built-in MCP JSON-RPC 2.0 server.",
            "description": "Gantry provides a unified single-binary file analysis and Content Disarm & Reconstruction (CDR) platform. All `/api/v4/*` JSON endpoints return the standard `ApiEnvelope` (`api_response`, `api_error_message`, `api_server_version`, `api_status_code`) except `/api/v4/openapi.json` and `/api/v4/mcp`.",
            "license": {
                "name": "Apache-2.0",
                "identifier": "Apache-2.0"
            }
        },
        "servers": [
            {
                "url": "/",
                "description": "Current Gantry Server instance"
            }
        ],
        "security": [
            { "BearerAuth": [] },
            { "ApiKeyUser": [], "ApiKeySecret": [] },
            { "SessionCookie": [] }
        ],
        "tags": [
            { "name": "Enterprise CDR", "description": "Policy-driven pure-Rust Content Disarm & Reconstruction (lopdf PDF, ECMA-376 OOXML, ODF .odt/.ods/.odp, RFC 5322 .eml, CSV/DDE, RTF, HTML/SVG, pixel-re-encoded JPEG/PNG/GIF/BMP/WebP, Recursive ZIP with manifest & placeholders, provenance watermarking), permanent item ID catalogue, and policy management" },
            { "name": "Gatekeeper, DLP & SBOM", "description": "Unified 5-stage Ingress Gatekeeper Profiles, pure-Rust Proactive DLP (detection & inline redaction), File-Based Vulnerability Assessment & CycloneDX 1.5 SBOM, Open Threat Feed Import, and cached IOC reputation / MetaDefender telemetry" },
            { "name": "Cross-Domain Transfers & Shares", "description": "Directional cross-domain transfer policies (one-way low-to-high & bi-directional controlled), quarantine & human approval queues with separation of duties, Idempotency-Key + HMAC-SHA256 status callbacks, watched-folder connectors, external entity dropboxes, TOTP MFA, and OIDC/LDAP enterprise identity" },
            { "name": "Fast-Path Ingress", "description": "Strelka-inspired synchronous scanning with optional inline CDR" },
            { "name": "Submissions", "description": "Asynchronous multi-stage submission pipeline, file trees, and summaries" },
            { "name": "Files & Artifacts", "description": "File inspection, hex viewer, strings extraction, raw/ZIP/disarmed downloads, and hash search" },
            { "name": "Alerts & Workflows", "description": "Alert triage, statistics, batch actions, and Lucene automation workflows" },
            { "name": "Search", "description": "Unified Lucene query engine across all Gantry collections" },
            { "name": "Services, Signatures & Lists", "description": "Analysis services, YARA signatures, heuristics, badlist, and safelist" },
            { "name": "SIEM Sinks", "description": "CEF Syslog, Microsoft Sentinel, Elastic ECS, and Webhook telemetry outputs" },
            { "name": "System & ICAP", "description": "System health, classification markings, runtime metrics, and RFC 3507 ICAP gateway status" },
            { "name": "External Workers", "description": "External service worker registration, task polling, and artifact transfer (v1)" },
            { "name": "MCP", "description": "Built-in Model Context Protocol (MCP) JSON-RPC 2.0 endpoint for AI analysts" },
            { "name": "Authentication & Users", "description": "Session cookies, API keys, and RBAC user management" }
        ],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": security_schemes(),
            "schemas": component_schemas(),
        }
    })
}

fn gatekeeper_and_transfer_paths() -> Value {
    json!({
        "/api/v4/gatekeeper/profile": {
            "get": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "List all unified Gatekeeper workflow profiles (built-in presets and custom profiles)",
                "responses": { "200": { "description": "List of GatekeeperProfile records" } }
            }
        },
        "/api/v4/gatekeeper/profile/{name}": {
            "get": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Retrieve a named Gatekeeper profile",
                "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "GatekeeperProfile" }, "404": { "description": "Not found" } }
            },
            "put": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Create or update a named Gatekeeper profile (Admin only)",
                "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Saved GatekeeperProfile" }, "403": { "description": "Admin required" } }
            },
            "delete": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Delete a custom Gatekeeper profile (Admin only)",
                "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deletion confirmation" }, "403": { "description": "Admin required" } }
            }
        },
        "/api/v4/gatekeeper/evaluate": {
            "post": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Evaluate an artifact through all 5 pure-Rust Gatekeeper stages (True-Type, Malware Scan, Proactive DLP, Deep CDR + Watermark, SBOM/CVE Gate)",
                "responses": { "200": { "description": "GatekeeperDecision, DLP/CDR/SBOM reports, and optional output_base64" } }
            }
        },
        "/api/v4/dlp/policy": {
            "get": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "List Proactive DLP policies",
                "responses": { "200": { "description": "List of DlpPolicy records" } }
            }
        },
        "/api/v4/dlp/scan": {
            "post": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Run pure-Rust Proactive DLP detection or inline redaction",
                "responses": { "200": { "description": "Masked DlpReport and optional redacted_base64" } }
            }
        },
        "/api/v4/sbom/assess": {
            "post": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Extract CycloneDX 1.5 SBOM and run offline File-Based Vulnerability Assessment",
                "responses": { "200": { "description": "SbomVulnReport with CycloneDX 1.5 JSON" } }
            }
        },
        "/api/v4/feeds/import": {
            "post": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Import open-source threat feeds (MalwareBazaar, ThreatFox, YARA, OSV) (Admin only)",
                "responses": { "200": { "description": "ThreatFeedSyncSummary" }, "403": { "description": "Admin required" } }
            }
        },
        "/api/v4/intel/metadefender/status": {
            "get": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Live MetaDefender Cloud v4 plan & daily quota snapshot (cached 60s)",
                "responses": { "200": { "description": "MetaDefenderStatusSnapshot" } }
            }
        },
        "/api/v4/av/health": {
            "get": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Unified AV & Threat Intelligence engine health snapshot (YARA, ClamAV, MDE Local/Cloud, MetaDefender Core/Cloud, ICAP Multi-AV, VirusTotal)",
                "responses": { "200": { "description": "Unified AV engine health matrix" } }
            }
        },
        "/api/v4/av/test": {
            "post": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Live connectivity and detection self-test for any configured AV or threat intelligence engine (Admin only)",
                "responses": { "200": { "description": "Engine probe result with latency" }, "403": { "description": "Admin required" } }
            }
        },
        "/api/v4/intel/ioc": {
            "post": {
                "tags": ["Gatekeeper, DLP & SBOM"],
                "summary": "Cached & TLP-guarded IOC reputation lookup",
                "responses": { "200": { "description": "IocReputationResult" } }
            }
        },
        "/api/v4/transfer/policy": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "List built-in and custom directional cross-domain transfer policies",
                "responses": {
                    "200": { "description": "List of DirectionalPolicy records" },
                    "429": { "description": "API rate limit exceeded", "headers": { "Retry-After": { "schema": { "type": "integer" } } } }
                }
            }
        },
        "/api/v4/transfer/policy/{name}": {
            "put": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Create or update a directional cross-domain transfer policy (Admin only)",
                "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Saved DirectionalPolicy" }, "403": { "description": "Admin required" } }
            },
            "delete": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Delete a custom directional policy (Admin only)",
                "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deletion result" }, "403": { "description": "Admin required" } }
            }
        },
        "/api/v4/transfer/submit": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Submit a controlled cross-domain transfer with Idempotency-Key deduplication, Quarantine hold, and optional signed HMAC-SHA256 callback",
                "parameters": [
                    { "name": "Idempotency-Key", "in": "header", "required": false, "schema": { "type": "string", "maxLength": 128 }, "description": "Optional idempotency key (24h TTL)" }
                ],
                "responses": {
                    "200": {
                        "description": "Transfer outcome (`transfer`, `directional`, `gatekeeper`, `released`, `clean_base64`, `idempotent_replay`)",
                        "headers": {
                            "X-Idempotency-Replayed": { "schema": { "type": "string", "enum": ["true"] } }
                        }
                    },
                    "409": { "description": "Idempotency-Key reused with different request payload" },
                    "429": { "description": "API rate limit exceeded", "headers": { "Retry-After": { "schema": { "type": "integer" } } } }
                }
            }
        },
        "/api/v4/transfer/quarantine": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "List quarantined transfers awaiting human review or released",
                "parameters": [
                    { "name": "status", "in": "query", "required": false, "schema": { "type": "string", "enum": ["pending_review", "approved_released", "rejected", "remediated", "expired"] } },
                    { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer" } }
                ],
                "responses": { "200": { "description": "List of TransferQuarantineItem records" } }
            }
        },
        "/api/v4/transfer/quarantine/{id}": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Get a single quarantined transfer item by ID",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "TransferQuarantineItem" }, "404": { "description": "Not found" } }
            }
        },
        "/api/v4/drive": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "List imports from USB drives, cards, and discs",
                "responses": { "200": { "description": "The newest imports, with what became of their files" } }
            },
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Start an import from a drive",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "type": "object", "required": ["label", "reason", "policy"], "properties": { "label": { "type": "string" }, "reason": { "type": "string" }, "policy": { "type": "string" }, "profile": { "type": "string" }, "source_domain": { "type": "string" }, "target_domain": { "type": "string" }, "classification": { "type": "string" }, "target_classification": { "type": "string" } } } } } },
                "responses": { "200": { "description": "The import" }, "400": { "description": "A text is missing or too long" } }
            }
        },
        "/api/v4/drive/public-key": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "The public key that checks the signed lists on drives",
                "responses": { "200": { "description": "Key ID and PEM" } }
            }
        },
        "/api/v4/drive/{id}": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "An import with all its files",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "The import and its files" }, "404": { "description": "Not found" } }
            }
        },
        "/api/v4/drive/{id}/files": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Note files that are on the drive, with their transfers, or why there is none",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "type": "object", "required": ["files"], "properties": { "files": { "type": "array", "maxItems": 500, "items": { "type": "object", "required": ["path", "size"], "properties": { "path": { "type": "string" }, "size": { "type": "integer" }, "transfer_id": { "type": "string" }, "why": { "type": "string" }, "is_left_out": { "type": "boolean" } } } } } } } } },
                "responses": { "200": { "description": "The files, and where their copies belong" }, "403": { "description": "Somebody else started the import" } }
            }
        },
        "/api/v4/drive/{id}/list": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Sign the list of the copies on another drive",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "type": "object", "required": ["files"], "properties": { "files": { "type": "array", "items": { "type": "object", "required": ["path", "sha256"], "properties": { "path": { "type": "string" }, "sha256": { "type": "string" } } } } } } } } },
                "responses": { "200": { "description": "The list, its signature, and import.json" }, "403": { "description": "A file was not released" }, "409": { "description": "A copy is not the file that was released" } }
            }
        },
        "/api/v4/transfer/quarantine/{id}/content": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "The text of the file as it would leave, with what needs a second look (Approver/Admin only)",
                "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "offset", "in": "query", "schema": { "type": "integer" } }
                ],
                "responses": { "200": { "description": "Pieces of text, what was found in them, labels, and hidden content" }, "403": { "description": "Approver required" }, "404": { "description": "Not found, or the file has been deleted" } }
            }
        },
        "/api/v4/transfer/quarantine/{id}/review": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Approve, reject, or remediate a quarantined transfer (Approver/Admin only; enforces Separation of Duties against submitter and sponsor)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["action", "justification"],
                                "properties": {
                                    "action": { "type": "string", "enum": ["approve", "reject", "remediate"] },
                                    "justification": { "type": "string" },
                                    "urgent_override": { "type": "boolean" }
                                }
                            }
                        }
                    }
                },
                "responses": { "200": { "description": "Updated TransferQuarantineItem" }, "403": { "description": "Approver required, directional block override required, or SoD violation" }, "409": { "description": "Item is not pending_review" } }
            }
        },
        "/api/v4/transfer/quarantine/{id}/download": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Download an approved & released transfer artifact",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Hardened binary attachment download" }, "403": { "description": "Not approved" } }
            }
        }
    })
}

fn transfer_share_and_identity_paths() -> Value {
    json!({
        "/api/v4/transfer/connectors": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "List watched-folder / scheduled transfer connectors",
                "responses": { "200": { "description": "TransferConnector list" } }
            }
        },
        "/api/v4/transfer/connectors/{id}": {
            "put": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Create or update a confined watched-folder transfer connector (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Saved TransferConnector" }, "400": { "description": "Path traversal or invalid config" } }
            },
            "delete": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Delete a watched-folder transfer connector (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deletion result" } }
            }
        },
        "/api/v4/transfer/connectors/{id}/run": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Run a transfer connector now, without waiting for its schedule (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Connector sweep summary (`processed`, `released`, `quarantined`, `results`)" } }
            }
        },
        "/api/v4/look-back": {
            "get": {
                "tags": ["Look Back"],
                "summary": "Files that went out and became known as malicious later, with who got them (approver, auditor, or admin)",
                "responses": { "200": { "description": "`items`, `open`, `withheld_open`, and `record`" }, "403": { "description": "Not an approver, auditor, or administrator" } }
            }
        },
        "/api/v4/look-back/open": {
            "get": {
                "tags": ["Look Back"],
                "summary": "How many findings wait for somebody (approver, auditor, or admin)",
                "responses": { "200": { "description": "`open` and `withheld_open`" } }
            }
        },
        "/api/v4/look-back/ask": {
            "post": {
                "tags": ["Look Back"],
                "summary": "Whether files with these SHA-256, SHA-1, or MD5 hashes went out, on their own or in others (approver, auditor, or admin)",
                "responses": { "200": { "description": "`items` by hash, with who got each file, and how far the record goes" } }
            }
        },
        "/api/v4/look-back/{id}": {
            "post": {
                "tags": ["Look Back"],
                "summary": "Say that a finding was dealt with, or open it again (approver, auditor, or admin)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "The finding" }, "404": { "description": "No such finding, or it is above the caller's clearance" } }
            }
        },
        "/api/v4/text": {
            "post": {
                "tags": ["Text"],
                "summary": "The text of a file as a person sees it, without hidden text and sensitive data, for an assistant",
                "responses": { "200": { "description": "`text`, and what was left out, blacked out, and not read" }, "400": { "description": "The file has no text to give" }, "403": { "description": "The marking is higher than `highest`, or the DLP policy blocks the file" }, "404": { "description": "No such file, or it is above the caller's clearance" } }
            }
        },
        "/api/v4/hunt": {
            "get": {
                "tags": ["Hunt"],
                "summary": "The latest hunts of the caller, or of everybody for administrators",
                "responses": { "200": { "description": "`items` and `total`" } }
            },
            "post": {
                "tags": ["Hunt"],
                "summary": "Look for files that match YARA rules, among those that Gantry still has and the caller may see",
                "responses": { "200": { "description": "The hunt, which goes on in the background" }, "400": { "description": "A rule has a mistake" }, "409": { "description": "Another hunt is going on" } }
            }
        },
        "/api/v4/hunt/{id}": {
            "get": {
                "tags": ["Hunt"],
                "summary": "A hunt, and what it has found so far",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "The hunt with `items` and `withheld`" }, "404": { "description": "No such hunt, or it is somebody else's" } }
            },
            "delete": {
                "tags": ["Hunt"],
                "summary": "Forget a hunt and what it found",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deleted" }, "404": { "description": "No such hunt, or it is somebody else's" } }
            }
        },
        "/api/v4/hunt/{id}/stop": {
            "post": {
                "tags": ["Hunt"],
                "summary": "Stop a hunt. What it has found stays",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "It stops after the files in hand" }, "409": { "description": "The hunt is over" } }
            }
        },
        "/api/v4/storage": {
            "get": {
                "tags": ["Storage Scans"],
                "summary": "List the stores whose files are scanned where they are, with how many files are malicious, spilled, or clean",
                "responses": { "200": { "description": "`items` and `total`" } }
            },
            "post": {
                "tags": ["Storage Scans"],
                "summary": "Add an S3 bucket or Azure container (Admin only)",
                "responses": { "200": { "description": "The store, with its `id`" }, "400": { "description": "What is wrong with a setting" } }
            }
        },
        "/api/v4/storage/test": {
            "post": {
                "tags": ["Storage Scans"],
                "summary": "Try settings of a store out without saving them (Admin only)",
                "responses": { "200": { "description": "`ok`, and `files` or `error`" } }
            }
        },
        "/api/v4/storage/{id}": {
            "get": {
                "tags": ["Storage Scans"],
                "summary": "One store, its current or last run, and how its files are",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "The store" }, "404": { "description": "No such store, or it is above the caller's clearance" } }
            },
            "put": {
                "tags": ["Storage Scans"],
                "summary": "Replace the settings of a store (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "The store" }, "409": { "description": "It is being scanned" } }
            },
            "delete": {
                "tags": ["Storage Scans"],
                "summary": "Forget a store and what was found in it. Its files stay (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deletion result" } }
            }
        },
        "/api/v4/storage/{id}/run": {
            "post": {
                "tags": ["Storage Scans"],
                "summary": "Scan a store now, or go on with a run that was stopped (Admin only)",
                "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "full", "in": "query", "schema": { "type": "boolean", "default": false }, "description": "Scan files again that did not change" }
                ],
                "responses": { "200": { "description": "The store, with the run that has begun" }, "409": { "description": "It is being scanned already" } }
            }
        },
        "/api/v4/storage/{id}/stop": {
            "post": {
                "tags": ["Storage Scans"],
                "summary": "Stop scanning a store (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "It stops when the files in hand are done" }, "409": { "description": "It is not being scanned" } }
            }
        },
        "/api/v4/storage/{id}/objects": {
            "get": {
                "tags": ["Storage Scans"],
                "summary": "The files of a store and what was found, worst first",
                "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "verdict", "in": "query", "schema": { "type": "string", "enum": ["malicious", "spill", "suspicious", "not-scanned", "clean", "put-away"] } },
                    { "name": "q", "in": "query", "schema": { "type": "string" }, "description": "Part of a name" },
                    { "name": "offset", "in": "query", "schema": { "type": "integer", "default": 0 } },
                    { "name": "rows", "in": "query", "schema": { "type": "integer", "default": 50, "maximum": 500 } }
                ],
                "responses": { "200": { "description": "`items`, `total`, and `withheld`: how many files are above the caller's clearance" } }
            }
        },
        "/api/v4/shares": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "List external share links and entity upload dropboxes visible to the caller",
                "responses": { "200": { "description": "ExternalShare list" } }
            },
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Create a time-limited, one-time, or write-only external entity share link (Cache-Control: no-store)",
                "responses": { "200": { "description": "Created share + one-time plaintext token + browser/API URLs" }, "403": { "description": "Approver required for read shares or classified file not approved for release" } }
            }
        },
        "/api/v4/shares/{id}": {
            "delete": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Revoke an external share link (owner or Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Revocation result" }, "403": { "description": "Forbidden" } }
            }
        },
        "/api/v4/public/share/{token}": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Inspect public share/dropbox metadata by secret token",
                "security": [],
                "parameters": [{ "name": "token", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Safe share metadata" }, "403": { "description": "Revoked, expired, or usage limit reached" }, "404": { "description": "Not found" } }
            }
        },
        "/api/v4/public/share/{token}/upload": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Upload a file into an external entity dropbox with inline Gatekeeper screening & quarantine hold",
                "security": [],
                "parameters": [
                    { "name": "token", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "X-Share-Passphrase", "in": "header", "required": false, "schema": { "type": "string" } }
                ],
                "responses": { "200": { "description": "Upload & Gatekeeper decision" }, "401": { "description": "Invalid or missing passphrase" }, "403": { "description": "Revoked, expired, mode disallowed, or lockout" }, "429": { "description": "Rate limit exceeded", "headers": { "Retry-After": { "schema": { "type": "integer" } } } } }
            }
        },
        "/api/v4/public/share/{token}/download": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Download a shared file from a read-capable external share link",
                "security": [],
                "parameters": [
                    { "name": "token", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "X-Share-Passphrase", "in": "header", "required": false, "schema": { "type": "string" } }
                ],
                "responses": { "200": { "description": "Hardened attachment download" }, "401": { "description": "Invalid or missing passphrase" }, "403": { "description": "Revoked, expired, mode disallowed, or lockout" } }
            }
        },
        "/api/v4/auth/mfa/status": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "Return TOTP MFA enrollment status for the current user",
                "responses": { "200": { "description": "MfaStatusResponse" } }
            }
        },
        "/api/v4/auth/mfa/enroll": {
            "post": {
                "tags": ["Authentication & Users"],
                "summary": "Start RFC 6238 TOTP MFA enrollment (Cache-Control: no-store; 409 if already enabled)",
                "responses": { "200": { "description": "secret_b32, otpauth_uri, and 8 single-use recovery codes" }, "409": { "description": "MFA already enabled" } }
            }
        },
        "/api/v4/auth/mfa/verify": {
            "post": {
                "tags": ["Authentication & Users"],
                "summary": "Verify a 6-digit TOTP code to activate MFA and revoke other active sessions",
                "responses": { "200": { "description": "MfaStatusResponse" }, "401": { "description": "Invalid or replayed code" } }
            }
        },
        "/api/v4/auth/mfa/disable": {
            "post": {
                "tags": ["Authentication & Users"],
                "summary": "Disable TOTP MFA after verifying a fresh TOTP code or single-use recovery code",
                "responses": { "200": { "description": "MfaStatusResponse" }, "401": { "description": "Invalid code" }, "429": { "description": "Too many attempts" } }
            }
        },
        "/api/v4/auth/sso/providers": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "List enabled OIDC SSO providers (minimal public view; full config for Admin)",
                "security": [],
                "responses": { "200": { "description": "Provider list" } }
            }
        },
        "/api/v4/auth/sso/providers/{id}": {
            "put": {
                "tags": ["Authentication & Users"],
                "summary": "Create or update an OIDC SSO provider (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Saved SsoProviderConfig" } }
            },
            "delete": {
                "tags": ["Authentication & Users"],
                "summary": "Delete an OIDC SSO provider (Admin only)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deletion result" } }
            }
        },
        "/api/v4/auth/oidc/{id}/authorize": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "Initiate an OIDC Authorization Code + PKCE (S256) flow (configuration & authorization URL generation)",
                "security": [],
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "authorize_url, state, provider_id" }, "404": { "description": "Provider not found" } }
            }
        },
        "/api/v4/auth/oidc/callback": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "Complete OIDC Authorization Code + PKCE login (state/nonce/browser-binding, token exchange, JWKS ID-token validation, role/clearance mapping, session issuance)",
                "security": [],
                "parameters": [
                    { "name": "code", "in": "query", "required": true, "schema": { "type": "string" } },
                    { "name": "state", "in": "query", "required": true, "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "JSON session summary (when Accept: application/json)" },
                    "302": { "description": "Redirect to / with gantry_session HttpOnly cookie" },
                    "401": { "description": "Invalid state, binding cookie, nonce, signature, issuer, audience, or expired token" },
                    "403": { "description": "Account disabled, JIT disabled, or local username collision" }
                }
            }
        },
        "/api/v4/auth/sso/callback": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "Alias for /api/v4/auth/oidc/callback",
                "security": [],
                "parameters": [
                    { "name": "code", "in": "query", "required": true, "schema": { "type": "string" } },
                    { "name": "state", "in": "query", "required": true, "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "JSON session summary (when Accept: application/json)" },
                    "302": { "description": "Redirect to / with gantry_session HttpOnly cookie" },
                    "401": { "description": "OIDC authentication failed" }
                }
            }
        },
        "/api/v4/transfer/quarantine/{id}/receipt": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Issue an Ed25519-signed release receipt JSON or downloadable ZIP bundle (?bundle=true) for an approved transfer",
                "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "bundle", "in": "query", "required": false, "schema": { "type": "boolean" } },
                    { "name": "detached_sig", "in": "query", "required": false, "schema": { "type": "boolean" } }
                ],
                "responses": {
                    "200": { "description": "SignedReleaseReceipt JSON or application/zip signed bundle" },
                    "403": { "description": "Transfer not approved/released or insufficient clearance" }
                }
            }
        },
        "/api/v4/transfer/receipt/verify": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Verify an Ed25519-signed release receipt (and optional file bytes) against an explicit trusted agency public key or the local agency signing key",
                "responses": { "200": { "description": "Verification result" } }
            }
        },
        "/api/v4/transfer/status/{id}": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Retrieve submitter-friendly transfer status and actionable remediation steps",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Transfer status and remediation steps" } }
            }
        },
        "/api/v4/transfer/report/monthly": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Export ISM-1586 / ISM-1294 / ISM-0660 monthly transfer verification report (JSON or CSV, optionally Ed25519-signed) (Admin only)",
                "parameters": [
                    { "name": "month", "in": "query", "required": false, "schema": { "type": "string", "example": "2026-12" } },
                    { "name": "from", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                    { "name": "to", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                    { "name": "format", "in": "query", "required": false, "schema": { "type": "string", "enum": ["json", "csv"] } },
                    { "name": "sign", "in": "query", "required": false, "schema": { "type": "boolean" } }
                ],
                "responses": { "200": { "description": "Signed or unsigned monthly verification report" } }
            }
        },
        "/api/v4/diode/package": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "Package an approved transfer into a sequenced, Ed25519-signed one-way diode ZIP bundle (Admin only)",
                "responses": { "200": { "description": "Packed diode bundle with sequence_number and receipt" } }
            }
        },
        "/api/v4/diode/ingest": {
            "post": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "High-side diode bundle verification (Ed25519 signature, SHA-256, sequence gap/replay check, Pass-2 content inspection) (Admin only)",
                "responses": {
                    "200": { "description": "Pass-2 verification verdict and sequence telemetry" },
                    "403": { "description": "Cryptographic signature or hash verification failed" },
                    "409": { "description": "Duplicate/replayed sequence number rejected" }
                }
            }
        },
        "/api/v4/diode/channels": {
            "get": {
                "tags": ["Cross-Domain Transfers & Shares"],
                "summary": "List one-way diode channel sequence and missing-gap telemetry (Admin only)",
                "responses": { "200": { "description": "DiodeChannelState list" } }
            }
        },
        "/api/v4/gatekeeper/structured/validate": {
            "post": {
                "tags": ["Gatekeeper & CDR"],
                "summary": "Validate XML allow-list, JSON Schema, or fixed-layout CSV payloads through Gantry Structured Data Guard",
                "responses": { "200": { "description": "StructuredValidationResult" } }
            }
        },
        "/api/v4/system/audit/verify": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "Verify the SHA-256 tamper-evident audit log hash chain end-to-end (administrators, and auditors with the highest clearance)",
                "responses": { "200": { "description": "AuditChainVerificationReport + agency signing public key" } }
            }
        },
        "/api/v4/system/audit/export": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "Export ordered tamper-evident audit log entries (JSON or CSV) with optional Ed25519 signature (administrators, and auditors with the highest clearance)",
                "parameters": [
                    { "name": "format", "in": "query", "required": false, "schema": { "type": "string", "enum": ["json", "csv"] } },
                    { "name": "sign", "in": "query", "required": false, "schema": { "type": "boolean" } },
                    { "name": "from", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                    { "name": "to", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                    { "name": "action", "in": "query", "required": false, "schema": { "type": "string" } },
                    { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer" } },
                    { "name": "after_id", "in": "query", "required": false, "schema": { "type": "integer" }, "description": "Continue after this entry, from next_after_id of an export that was cut short" }
                ],
                "responses": { "200": { "description": "Audit export payload and optional Ed25519 signature" } }
            }
        },
        "/api/v4/auth/directory": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "Get saved AD/LDAP directory settings, which are not in use (Admin only)",
                "responses": { "200": { "description": "DirectoryConfig" } }
            },
            "put": {
                "tags": ["Authentication & Users"],
                "summary": "Save AD/LDAP directory settings for later; synchronization cannot be enabled yet (Admin only)",
                "responses": { "200": { "description": "Saved DirectoryConfig" }, "400": { "description": "Plaintext LDAP rejected, or an attempt to enable synchronization" } }
            }
        }
    })
}

fn system_and_cdr_paths() -> Value {
    json!({
        "/healthz": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "Unauthenticated liveness probe",
                "security": [],
                "responses": {
                    "200": { "description": "Server is healthy" }
                }
            }
        },
        "/readyz": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "Unauthenticated readiness probe checking SQLite datastore and filestore health",
                "security": [],
                "responses": {
                    "200": { "description": "Datastore and filestore are ready" },
                    "503": { "description": "Datastore or filestore is unavailable" }
                }
            }
        },
        "/metrics": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "Prometheus text exposition metrics (admin-only unless GANTRY_METRICS_PUBLIC=true)",
                "responses": {
                    "200": {
                        "description": "Prometheus text/plain exposition payload",
                        "content": {
                            "text/plain": { "schema": { "type": "string" } }
                        }
                    },
                    "403": { "description": "Administrator privileges required" }
                }
            }
        },
        "/api/v4/system/audit": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "List immutable security audit log entries (administrators, and auditors with the highest clearance)",
                "parameters": [
                    { "name": "limit", "in": "query", "schema": { "type": "integer", "default": 100 } },
                    { "name": "offset", "in": "query", "schema": { "type": "integer", "default": 0 } },
                    { "name": "action", "in": "query", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "Paginated audit log items and total count" },
                    "403": { "description": "Administrator privileges required" }
                }
            }
        },
        "/api/v4/openapi.json": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "OpenAPI 3.1.0 specification document",
                "security": [],
                "responses": {
                    "200": {
                        "description": "OpenAPI 3.1.0 JSON schema",
                        "content": {
                            "application/json": { "schema": { "type": "object" } }
                        }
                    }
                }
            }
        },
        "/api/v4/cdr/catalogue": {
            "get": {
                "tags": ["Enterprise CDR"],
                "summary": "Retrieve the permanent immutable numeric CDR Item ID catalogue (`1001..9006`)",
                "responses": {
                    "200": {
                        "description": "Array of permanent CDR catalogue entries wrapped in `ApiEnvelope`",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "api_response": {
                                            "type": "array",
                                            "items": { "$ref": "#/components/schemas/CdrCatalogueEntry" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/v4/cdr/protect": {
            "post": {
                "tags": ["Enterprise CDR"],
                "summary": "Synchronously sanitise and rebuild a file under a named or per-request dynamic CDR policy",
                "description": "Accepts `multipart/form-data` (`bin` or `file` part, plus optional `policy`, `policy_json`, `format`, `name`) or raw binary body (with optional `X-Gantry-Policy-Json` header). Supports PDF (`lopdf`), OOXML (`quick-xml` ECMA-376 allow-list), HTML/SVG, JPEG/PNG/GIF/BMP/WebP pixel re-encoding, and recursive ZIP archives. Emits `X-Applied-Policy`, `X-Gantry-Result-Code`, `X-Gantry-Result-Label`, and `X-Gantry-CDR-*` headers on all responses.",
                "parameters": [
                    {
                        "name": "policy",
                        "in": "query",
                        "description": "Named CDR policy (e.g. `default`, `strict`, `permissive`, or a custom policy)",
                        "schema": { "type": "string", "default": "default" }
                    },
                    {
                        "name": "format",
                        "in": "query",
                        "description": "Response format: `json` (envelope with report + base64 + XML), `xml` (structured `<AnalysisReport>`), or `binary` (reconstructed file bytes, or HTTP 422 JSON report if disallowed)",
                        "schema": { "type": "string", "enum": ["json", "xml", "binary"], "default": "json" }
                    },
                    {
                        "name": "name",
                        "in": "query",
                        "description": "Optional filename hint when sending raw request bodies",
                        "schema": { "type": "string" }
                    },
                    {
                        "name": "X-Gantry-Policy-Json",
                        "in": "header",
                        "description": "Optional per-request dynamic CDR policy override (raw JSON or base64-encoded JSON matching `CdrPolicy`)",
                        "schema": { "type": "string" }
                    }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "bin": { "type": "string", "format": "binary" },
                                    "policy": { "type": "string" },
                                    "policy_json": { "type": "string", "description": "Per-request dynamic CDR policy JSON override" },
                                    "format": { "type": "string", "enum": ["json", "xml", "binary"] }
                                }
                            }
                        },
                        "application/octet-stream": {
                            "schema": { "type": "string", "format": "binary" }
                        }
                    }
                },
                "responses": {
                    "200": {
                        "description": "CDR analysis report (JSON/XML) or reconstructed clean file bytes (binary)",
                        "headers": {
                            "X-Applied-Policy": { "description": "Applied policy name and source (`dynamic`, `named`, `default`, `fallback`)", "schema": { "type": "string" } },
                            "X-Gantry-Result-Code": { "description": "Standardized numeric processing result code (`0`, `15`, `23`, `30`, `31`, `48`, `60`, `74`, etc.)", "schema": { "type": "integer" } },
                            "X-Gantry-Result-Label": { "description": "Human-readable processing result label", "schema": { "type": "string" } },
                            "X-Gantry-CDR-Outcome": { "description": "CDR outcome (`clean`, `sanitised`, `disallowed`, `unsupported`)", "schema": { "type": "string" } }
                        },
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/CdrProtectEnvelope" }
                            },
                            "application/xml": { "schema": { "type": "string" } },
                            "application/octet-stream": { "schema": { "type": "string", "format": "binary" } }
                        }
                    },
                    "404": { "description": "Requested CDR policy not found" },
                    "422": { "description": "File disallowed by CDR policy when `format=binary`" }
                }
            }
        },
        "/api/v4/cdr/policy": {
            "get": {
                "tags": ["Enterprise CDR"],
                "summary": "List all built-in and custom CDR policies",
                "responses": {
                    "200": {
                        "description": "Array of CDR policies wrapped in `ApiEnvelope`",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "api_response": {
                                            "type": "array",
                                            "items": { "$ref": "#/components/schemas/CdrPolicy" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/v4/cdr/policy/{name}": {
            "parameters": [
                { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }
            ],
            "get": {
                "tags": ["Enterprise CDR"],
                "summary": "Retrieve a CDR policy by name",
                "responses": {
                    "200": { "description": "Named CDR policy" },
                    "404": { "description": "Policy not found" }
                }
            },
            "put": {
                "tags": ["Enterprise CDR"],
                "summary": "Create or update a named CDR policy (Admin)",
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": { "schema": { "$ref": "#/components/schemas/CdrPolicy" } }
                    }
                },
                "responses": {
                    "200": { "description": "Saved CDR policy" },
                    "403": { "description": "Administrator privileges required" }
                }
            },
            "delete": {
                "tags": ["Enterprise CDR"],
                "summary": "Delete a custom CDR policy (Admin; built-in presets cannot be deleted)",
                "responses": {
                    "200": { "description": "Policy deleted" },
                    "400": { "description": "Cannot delete built-in policy" },
                    "404": { "description": "Policy not found" }
                }
            }
        },
        "/api/v4/cdr/policy/{name}/reset": {
            "post": {
                "tags": ["Enterprise CDR"],
                "summary": "Reset a built-in CDR policy (`default`, `strict`, `permissive`) to factory defaults (Admin)",
                "parameters": [
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string", "enum": ["default", "strict", "permissive"] } }
                ],
                "responses": {
                    "200": { "description": "Reset CDR policy" },
                    "400": { "description": "Only built-in policies can be reset" }
                }
            }
        },
        "/api/v4/system/status": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "System metrics, service stats, queue depth, and datastore counts",
                "responses": { "200": { "description": "System status" } }
            }
        },
        "/api/v4/system/smtp": {
            "get": {
                "tags": ["System & ICAP"],
                "summary": "Mail gateway status and counters",
                "responses": {
                    "200": {
                        "description": "`enabled`, `bind`, `upstream`, `tls` (`required`, `offered`, or `off`), `upstream_tls`, `messages_total`, `messages_forwarded`, `messages_sanitised` (those of the forwarded ones that had something removed), `messages_quarantined`, and `errors_total`, wrapped in `ApiEnvelope`"
                    }
                }
            }
        },
        "/api/v4/system/icap": {
            "get": {
                "tags": ["System & ICAP", "Enterprise CDR"],
                "summary": "Live RFC 3507 ICAP CDR server status and counters",
                "responses": {
                    "200": {
                        "description": "ICAP runtime status wrapped in `ApiEnvelope`",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "api_response": { "$ref": "#/components/schemas/IcapStatus" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn submission_and_ingest_paths() -> Value {
    json!({
        "/api/v4/ingest": {
            "post": {
                "tags": ["Fast-Path Ingress"],
                "summary": "Strelka-inspired synchronous file scanning with optional inline CDR",
                "parameters": [
                    { "name": "source", "in": "query", "schema": { "type": "string" } },
                    { "name": "persist", "in": "query", "schema": { "type": "string", "enum": ["malicious_only", "always", "never"], "default": "malicious_only" } },
                    { "name": "cdr", "in": "query", "schema": { "type": "boolean", "default": false } },
                    { "name": "timeout", "in": "query", "schema": { "type": "integer", "default": 30 } },
                    { "name": "name", "in": "query", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "Flat Strelka-style scan event with verdict, score, tags, and optional inline CDR payload" }
                }
            }
        },
        "/api/v4/submit": {
            "post": {
                "tags": ["Submissions"],
                "summary": "Submit file(s) via multipart/form-data or JSON (`sha256`, `url`, `content`)",
                "responses": { "200": { "description": "Created submission record" } }
            }
        },
        "/api/v4/submission": {
            "get": {
                "tags": ["Submissions"],
                "summary": "List and search submissions using Lucene syntax",
                "responses": { "200": { "description": "Paginated submissions" } }
            }
        },
        "/api/v4/submission/{sid}": {
            "parameters": [{ "name": "sid", "in": "path", "required": true, "schema": { "type": "string" } }],
            "get": { "tags": ["Submissions"], "summary": "Get submission metadata", "responses": { "200": { "description": "Submission" } } },
            "delete": { "tags": ["Submissions"], "summary": "Delete submission", "responses": { "200": { "description": "Deleted" } } }
        },
        "/api/v4/submission/full/{sid}": {
            "get": {
                "tags": ["Submissions"],
                "summary": "Get fully hydrated submission (files, results, errors, file tree, summary)",
                "parameters": [{ "name": "sid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Full submission report" } }
            }
        },
        "/api/v4/submission/tree/{sid}": {
            "get": {
                "tags": ["Submissions"],
                "summary": "Get hierarchical extracted file tree for a submission",
                "parameters": [{ "name": "sid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "File tree" } }
            }
        },
        "/api/v4/submission/summary/{sid}": {
            "get": {
                "tags": ["Submissions"],
                "summary": "Get executive summary (MITRE ATT&CK, heuristics, tags)",
                "parameters": [{ "name": "sid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Submission summary" } }
            }
        },
        "/api/v4/submission/{sid}/resubmit": {
            "post": {
                "tags": ["Submissions"],
                "summary": "Re-run an existing submission through the pipeline",
                "parameters": [{ "name": "sid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "New submission" } }
            }
        }
    })
}

fn file_and_artifact_paths() -> Value {
    json!({
        "/api/v4/file/info/{sha256}": {
            "get": {
                "tags": ["Files & Artifacts"],
                "summary": "Get file hashes, type, entropy, and classification",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "File metadata" } }
            }
        },
        "/api/v4/file/result/{sha256}": {
            "get": {
                "tags": ["Files & Artifacts"],
                "summary": "Get all service results, heuristics, tags, parents, and children for a file",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "File analysis results" } }
            }
        },
        "/api/v4/file/hex/{sha256}": {
            "get": {
                "tags": ["Files & Artifacts"],
                "summary": "Inspect binary hex dump slices",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Hex dump lines" } }
            }
        },
        "/api/v4/file/strings/{sha256}": {
            "get": {
                "tags": ["Files & Artifacts"],
                "summary": "Extract ASCII and UTF-16LE printable strings",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Extracted strings" } }
            }
        },
        "/api/v4/file/download/{sha256}": {
            "get": {
                "tags": ["Files & Artifacts"],
                "summary": "Download raw or ZIP-wrapped artifact bytes",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Binary stream" } }
            }
        },
        "/api/v4/file/disarm/{sha256}": {
            "get": {
                "tags": ["Files & Artifacts", "Enterprise CDR"],
                "summary": "Download CDR-disarmed copy of an ingested file",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Sanitised file stream" } }
            }
        },
        "/api/v4/file/disarm/{sha256}/info": {
            "get": {
                "tags": ["Files & Artifacts", "Enterprise CDR"],
                "summary": "Inspect CDR disarmament report for an ingested file",
                "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "CDR report" } }
            }
        },
        "/api/v4/hash_search/{hash}": {
            "get": {
                "tags": ["Files & Artifacts"],
                "summary": "Cross-collection lookup by SHA-256, SHA-1, or MD5",
                "parameters": [{ "name": "hash", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Matching files, badlist, safelist, and submissions" } }
            }
        }
    })
}

fn alert_workflow_search_paths() -> Value {
    json!({
        "/api/v4/alert": {
            "get": {
                "tags": ["Alerts & Workflows"],
                "summary": "List and filter security alerts",
                "responses": { "200": { "description": "Paginated alerts" } }
            }
        },
        "/api/v4/alert/statistics": {
            "get": {
                "tags": ["Alerts & Workflows"],
                "summary": "Aggregated alert counts by status, priority, verdict, labels, and signatures",
                "responses": { "200": { "description": "Alert statistics" } }
            }
        },
        "/api/v4/alert/batch": {
            "post": {
                "tags": ["Alerts & Workflows"],
                "summary": "Apply batch triage actions to multiple alerts",
                "responses": { "200": { "description": "Updated count" } }
            }
        },
        "/api/v4/alert/{alert_id}": {
            "get": {
                "tags": ["Alerts & Workflows"],
                "summary": "Get alert details and audit trail",
                "parameters": [{ "name": "alert_id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Alert record" } }
            }
        },
        "/api/v4/workflow": {
            "get": { "tags": ["Alerts & Workflows"], "summary": "List alert triage workflows", "responses": { "200": { "description": "Workflows" } } },
            "post": { "tags": ["Alerts & Workflows"], "summary": "Create a triage workflow", "responses": { "200": { "description": "Created workflow" } } }
        },
        "/api/v4/workflow/{id}/run": {
            "post": {
                "tags": ["Alerts & Workflows"],
                "summary": "Execute a workflow retroactively across existing alerts",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Matched and updated counts" } }
            }
        },
        "/api/v4/search/fields": {
            "get": { "tags": ["Search"], "summary": "List searchable Lucene fields per collection", "responses": { "200": { "description": "Field metadata" } } }
        },
        "/api/v4/search/{index}": {
            "get": {
                "tags": ["Search"],
                "summary": "Run Lucene query against a collection or `all`",
                "parameters": [
                    { "name": "index", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "query", "in": "query", "schema": { "type": "string", "default": "*" } },
                    { "name": "offset", "in": "query", "schema": { "type": "integer", "default": 0 } },
                    { "name": "rows", "in": "query", "schema": { "type": "integer", "default": 25 } }
                ],
                "responses": { "200": { "description": "Paginated search results" } }
            }
        }
    })
}

fn catalog_sink_worker_mcp_paths() -> Value {
    json!({
        "/api/v4/service/all": {
            "get": { "tags": ["Services, Signatures & Lists"], "summary": "List all built-in and external analysis services", "responses": { "200": { "description": "Service specifications" } } }
        },
        "/api/v4/signature": {
            "get": { "tags": ["Services, Signatures & Lists"], "summary": "Search YARA and detection signatures", "responses": { "200": { "description": "Paginated signatures" } } },
            "post": { "tags": ["Services, Signatures & Lists"], "summary": "Create a YARA or detection signature", "responses": { "200": { "description": "Created signature ID" } } }
        },
        "/api/v4/heuristic": {
            "get": { "tags": ["Services, Signatures & Lists"], "summary": "List scoring heuristics", "responses": { "200": { "description": "Paginated heuristics" } } }
        },
        "/api/v4/badlist": {
            "get": { "tags": ["Services, Signatures & Lists"], "summary": "List badlist entries", "responses": { "200": { "description": "Badlist" } } },
            "post": { "tags": ["Services, Signatures & Lists"], "summary": "Add hash or tag to badlist", "responses": { "200": { "description": "Created entry" } } }
        },
        "/api/v4/safelist": {
            "get": { "tags": ["Services, Signatures & Lists"], "summary": "List safelist entries", "responses": { "200": { "description": "Safelist" } } },
            "post": { "tags": ["Services, Signatures & Lists"], "summary": "Add hash, tag, or signature to safelist", "responses": { "200": { "description": "Created entry" } } }
        },
        "/api/v4/system/mde": {
            "get": { "tags": ["SIEM Sinks"], "summary": "Inspect Microsoft Defender for Endpoint local, cloud, and indicator sink status", "responses": { "200": { "description": "MDE integration status" } } }
        },
        "/api/v4/system/sinks": {
            "get": { "tags": ["SIEM Sinks"], "summary": "List configured SIEM/telemetry sinks", "responses": { "200": { "description": "Sink statuses" } } },
            "post": { "tags": ["SIEM Sinks"], "summary": "Add a SIEM/telemetry sink (Admin)", "responses": { "200": { "description": "Created sink status" } } }
        },
        "/api/v4/system/sinks/{id}": {
            "delete": {
                "tags": ["SIEM Sinks"],
                "summary": "Delete a SIEM sink (Admin)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Deleted" } }
            }
        },
        "/api/v4/system/sinks/{id}/test": {
            "post": {
                "tags": ["SIEM Sinks"],
                "summary": "Send a synthetic test event to a SIEM sink (Admin)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Test delivery outcome" } }
            }
        },
        "/api/v1/service/register": {
            "put": { "tags": ["External Workers"], "summary": "Register an external analysis service worker", "responses": { "200": { "description": "Registered service spec" } } }
        },
        "/api/v1/service/task": {
            "get": { "tags": ["External Workers"], "summary": "Poll next queued task for an external worker", "responses": { "200": { "description": "Task payload or null" } } },
            "post": { "tags": ["External Workers"], "summary": "Submit completed result for a leased external task", "responses": { "200": { "description": "Accepted" } } }
        },
        "/api/v1/service/file/{sha256}": {
            "parameters": [{ "name": "sha256", "in": "path", "required": true, "schema": { "type": "string" } }],
            "get": { "tags": ["External Workers"], "summary": "Download file blob for external analysis", "responses": { "200": { "description": "Raw bytes" } } },
            "put": { "tags": ["External Workers"], "summary": "Upload extracted/supplementary artifact blob", "responses": { "200": { "description": "Stored" } } }
        },
        "/api/v4/mcp": {
            "post": {
                "tags": ["MCP"],
                "summary": "Model Context Protocol (MCP) JSON-RPC 2.0 endpoint (23 tools including CDR, Gatekeeper, DLP, SBOM, directional policies & quarantine)",
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": { "schema": { "$ref": "#/components/schemas/McpJsonRpcRequest" } }
                    }
                },
                "responses": { "200": { "description": "JSON-RPC 2.0 response" } }
            }
        },
        "/api/v4/auth/login": {
            "post": {
                "tags": ["Authentication & Users"],
                "summary": "Authenticate with username/password (and optional TOTP MFA or single-use recovery code) to receive an HTTP-only session cookie",
                "security": [],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["user", "password"],
                                "properties": {
                                    "user": { "type": "string" },
                                    "password": { "type": "string" },
                                    "totp_code": { "type": "string", "description": "6-digit RFC 6238 TOTP code when MFA is enabled" },
                                    "recovery_code": { "type": "string", "description": "Single-use MFA recovery code" }
                                }
                            }
                        }
                    }
                },
                "responses": {
                    "200": { "description": "Login response" },
                    "401": { "description": "Invalid credentials, or `{ mfa_required: true }` challenge when password succeeded and MFA code is needed" },
                    "429": { "description": "API rate limit exceeded", "headers": { "Retry-After": { "schema": { "type": "integer" } } } }
                }
            }
        },
        "/api/v4/user/whoami": {
            "get": {
                "tags": ["Authentication & Users"],
                "summary": "Return current authenticated user, roles, and classification clearance",
                "responses": { "200": { "description": "Current user profile" } }
            }
        }
    })
}

fn security_schemes() -> Value {
    json!({
        "BearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "description": "Gantry API key passed via `Authorization: Bearer <apikey>`"
        },
        "ApiKeyUser": {
            "type": "apiKey",
            "in": "header",
            "name": "X-User",
            "description": "Assemblyline-compatible username header paired with `X-Apikey`"
        },
        "ApiKeySecret": {
            "type": "apiKey",
            "in": "header",
            "name": "X-Apikey",
            "description": "Assemblyline-compatible API key header paired with `X-User`"
        },
        "SessionCookie": {
            "type": "apiKey",
            "in": "cookie",
            "name": "gantry_session"
        }
    })
}

fn component_schemas() -> Value {
    json!({
        "PolicyAction": {
            "type": "string",
            "enum": ["sanitise", "allow", "disallow"]
        },
        "CdrOutcome": {
            "type": "string",
            "enum": ["clean", "sanitised", "disallowed", "unsupported"]
        },
        "CdrCatalogueEntry": {
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "code": { "type": "string" },
                "category": { "type": "string" },
                "risk_level": { "type": "string" },
                "description": { "type": "string" }
            }
        },
        "SysPolicyLimits": {
            "type": "object",
            "properties": {
                "max_input_bytes": { "type": "integer" },
                "max_stream_bytes": { "type": "integer" },
                "max_object_count": { "type": "integer" },
                "max_expansion_ratio": { "type": "number" },
                "timeout_secs": { "type": "integer" },
                "icap_malware_scan": { "type": "boolean", "default": true }
            }
        },
        "CdrPolicy": {
            "type": "object",
            "required": ["name", "pdf", "ooxml", "html_svg", "image", "archive"],
            "properties": {
                "schema_version": { "type": "integer", "default": 1 },
                "name": { "type": "string" },
                "description": { "type": "string" },
                "is_builtin": { "type": "boolean" },
                "updated_at": { "type": "string", "format": "date-time" },
                "sys": { "$ref": "#/components/schemas/SysPolicyLimits" },
                "pdf": {
                    "type": "object",
                    "properties": {
                        "javascript": { "$ref": "#/components/schemas/PolicyAction" },
                        "actions": { "$ref": "#/components/schemas/PolicyAction" },
                        "acroform": { "$ref": "#/components/schemas/PolicyAction" },
                        "embedded_files": { "$ref": "#/components/schemas/PolicyAction" },
                        "external_links": { "$ref": "#/components/schemas/PolicyAction" },
                        "internal_hyperlinks": { "$ref": "#/components/schemas/PolicyAction" },
                        "embedded_images": { "$ref": "#/components/schemas/PolicyAction" },
                        "metadata": { "$ref": "#/components/schemas/PolicyAction" },
                        "digital_signatures": { "$ref": "#/components/schemas/PolicyAction" },
                        "value_outside_reasonable_limits": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                },
                "ooxml": {
                    "type": "object",
                    "properties": {
                        "macros": { "$ref": "#/components/schemas/PolicyAction" },
                        "activex": { "$ref": "#/components/schemas/PolicyAction" },
                        "embedded_files": { "$ref": "#/components/schemas/PolicyAction" },
                        "external_links": { "$ref": "#/components/schemas/PolicyAction" },
                        "internal_hyperlinks": { "$ref": "#/components/schemas/PolicyAction" },
                        "dde_connections": { "$ref": "#/components/schemas/PolicyAction" },
                        "metadata": { "$ref": "#/components/schemas/PolicyAction" },
                        "embedded_images": { "$ref": "#/components/schemas/PolicyAction" },
                        "review_comments": { "$ref": "#/components/schemas/PolicyAction" },
                        "tracked_changes": { "$ref": "#/components/schemas/PolicyAction" },
                        "hidden_data": { "$ref": "#/components/schemas/PolicyAction" },
                        "digital_signatures": { "$ref": "#/components/schemas/PolicyAction" },
                        "field_codes": { "$ref": "#/components/schemas/PolicyAction" },
                        "embedded_fonts": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                },
                "html_svg": {
                    "type": "object",
                    "properties": {
                        "scripts": { "$ref": "#/components/schemas/PolicyAction" },
                        "embedded_objects": { "$ref": "#/components/schemas/PolicyAction" },
                        "event_handlers": { "$ref": "#/components/schemas/PolicyAction" },
                        "external_uris": { "$ref": "#/components/schemas/PolicyAction" },
                        "xml_entities": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                },
                "image": {
                    "type": "object",
                    "properties": {
                        "metadata": { "$ref": "#/components/schemas/PolicyAction" },
                        "trailing_data": { "$ref": "#/components/schemas/PolicyAction" },
                        "qr_codes": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                },
                "archive": {
                    "type": "object",
                    "properties": {
                        "recursive_cdr": { "type": "boolean" },
                        "max_depth": { "type": "integer" },
                        "max_files": { "type": "integer" },
                        "on_disallowed_member": { "$ref": "#/components/schemas/PolicyAction" },
                        "strip_executables": { "$ref": "#/components/schemas/PolicyAction" },
                        "unsafe_entry_paths": { "$ref": "#/components/schemas/PolicyAction" },
                        "max_uncompressed_bytes": { "type": "integer" },
                        "max_nested_archives": { "type": "integer" },
                        "write_manifest": { "type": "boolean" },
                        "write_placeholders": { "type": "boolean" }
                    }
                },
                "text": {
                    "type": "object",
                    "properties": {
                        "hidden_ai_instructions": { "$ref": "#/components/schemas/PolicyAction" },
                        "security_labels": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                },
                "media": {
                    "type": "object",
                    "properties": {
                        "metadata": { "$ref": "#/components/schemas/PolicyAction" },
                        "other_tracks": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                },
                "model": {
                    "type": "object",
                    "properties": {
                        "pickles": { "$ref": "#/components/schemas/PolicyAction" },
                        "chat_templates": { "$ref": "#/components/schemas/PolicyAction" },
                        "metadata": { "$ref": "#/components/schemas/PolicyAction" }
                    }
                }
            }
        },
        "CdrReportItem": {
            "type": "object",
            "properties": {
                "item_id": { "type": "integer" },
                "code": { "type": "string" },
                "category": { "type": "string" },
                "location": { "type": "string" },
                "description": { "type": "string" },
                "risk_level": { "type": "string" },
                "action_taken": { "type": "string" },
                "instance_count": { "type": "integer" }
            }
        },
        "ArchiveManifest": {
            "type": "object",
            "properties": {
                "rebuilt": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": { "type": "string" },
                            "original_filename": { "type": "string" },
                            "outcome": { "$ref": "#/components/schemas/CdrOutcome" },
                            "reason": { "type": ["string", "null"] }
                        }
                    }
                },
                "failed": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": { "type": "string" },
                            "original_filename": { "type": "string" },
                            "outcome": { "$ref": "#/components/schemas/CdrOutcome" },
                            "reason": { "type": ["string", "null"] }
                        }
                    }
                }
            }
        },
        "ArchiveMemberReport": {
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "file_type": { "type": "string" },
                "engine": { "type": "string" },
                "outcome": { "$ref": "#/components/schemas/CdrOutcome" },
                "sanitised_count": { "type": "integer" },
                "issue_count": { "type": "integer" }
            }
        },
        "CdrAnalysisReport": {
            "type": "object",
            "properties": {
                "outcome": { "$ref": "#/components/schemas/CdrOutcome" },
                "policy_name": { "type": "string" },
                "applied_policy_source": { "type": "string" },
                "result_code": { "type": "integer" },
                "result_label": { "type": "string" },
                "complexity_level": { "type": "number" },
                "file_type_detection_method": { "type": "string" },
                "engine": { "type": "string" },
                "file_type": { "type": "string" },
                "original_filename": { "type": "string" },
                "sanitized_filename": { "type": "string" },
                "mime": { "type": "string" },
                "original_size": { "type": "integer" },
                "sanitized_size": { "type": "integer" },
                "original_sha256": { "type": "string" },
                "sanitized_sha256": { "type": "string" },
                "elapsed_ms": { "type": "integer" },
                "content_items": { "type": "array", "items": { "$ref": "#/components/schemas/CdrReportItem" } },
                "sanitisation_items": { "type": "array", "items": { "$ref": "#/components/schemas/CdrReportItem" } },
                "allowed_items": { "type": "array", "items": { "$ref": "#/components/schemas/CdrReportItem" } },
                "remedy_items": { "type": "array", "items": { "$ref": "#/components/schemas/CdrReportItem" } },
                "issue_items": { "type": "array", "items": { "$ref": "#/components/schemas/CdrReportItem" } },
                "archive_members": { "type": "array", "items": { "$ref": "#/components/schemas/ArchiveMemberReport" } },
                "archive_manifest": { "oneOf": [{ "$ref": "#/components/schemas/ArchiveManifest" }, { "type": "null" }] }
            }
        },
        "CdrProtectResponse": {
            "type": "object",
            "properties": {
                "report": { "$ref": "#/components/schemas/CdrAnalysisReport" },
                "sanitized_base64": { "type": ["string", "null"] },
                "xml_report": { "type": "string" }
            }
        },
        "CdrProtectEnvelope": {
            "type": "object",
            "properties": {
                "api_response": { "$ref": "#/components/schemas/CdrProtectResponse" },
                "api_error_message": { "type": "string" },
                "api_server_version": { "type": "string" },
                "api_status_code": { "type": "integer" }
            }
        },
        "IcapStatus": {
            "type": "object",
            "properties": {
                "enabled": { "type": "boolean" },
                "bind": { "type": ["string", "null"] },
                "requests_total": { "type": "integer" },
                "clean_count": { "type": "integer" },
                "sanitised_count": { "type": "integer" },
                "disallowed_count": { "type": "integer" },
                "malware_blocked_count": { "type": "integer" },
                "scan_incomplete_count": { "type": "integer" },
                "upload_blocked_count": { "type": "integer" },
                "upload_policy": {
                    "type": ["object", "null"],
                    "properties": {
                        "policy": { "type": "string" },
                        "target_classification": { "type": "string" }
                    }
                },
                "errors_count": { "type": "integer" },
                "default_policy": { "type": "string" }
            }
        },
        "McpJsonRpcRequest": {
            "type": "object",
            "required": ["jsonrpc", "method"],
            "properties": {
                "jsonrpc": { "type": "string", "const": "2.0" },
                "id": {},
                "method": { "type": "string", "enum": ["initialize", "ping", "tools/list", "tools/call"] },
                "params": { "type": "object" }
            }
        }
    })
}
