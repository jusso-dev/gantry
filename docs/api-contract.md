# Gantry Unified API & WebSocket Contract

All REST API endpoints return the Assemblyline v4 JSON envelope (unless serving raw binary downloads):

```json
{
  "api_response": <T>,
  "api_error_message": "",
  "api_server_version": "0.1.0",
  "api_status_code": 200
}
```

## Authentication
- Session cookie `gantry_session` (`HttpOnly; SameSite=Lax`, plus `Secure` over HTTPS / `GANTRY_COOKIE_SECURE=true`) set by `POST /api/v4/auth/login/`
- Or API key headers: `X-User: <username>` and `X-Apikey: <key>` (or `Authorization: Bearer <key>`) with enforced `R` / `W` / `E` ACL scopes
- External workers (`/api/v1/service/*`): dedicated `GANTRY_SERVICE_API_KEY` (`X-Service-Key` / `Bearer`) or Administrator credentials
- Default bootstrap admin account: username `admin` (configurable via `GANTRY_ADMIN_PASSWORD`, default `gantry-admin` in local dev)
- Optional `--no-auth` / `GANTRY_NO_AUTH=true` flag for single-user local lab mode (auto-authenticates as `admin`)

## Verdict / Score Thresholds
- `score < 0`: `safe` (green)
- `0 <= score < 100`: `info` (slate/blue)
- `100 <= score < 500`: `suspicious` (amber)
- `500 <= score < 1000`: `malicious` (red)
- `score >= 1000`: `highly_malicious` (crimson)

## REST Endpoints (`/api/v4/...`)

### Auth & Session
- `GET  /api/v4/user/whoami/` -> `{ username, name, email, classification, roles, is_admin, is_active, settings, classification_definition, system_config, no_auth }`
- `POST /api/v4/auth/login/` -> body `{ user, password }` -> sets session cookie, returns `{ username, privileges, session_duration }`
- `POST /api/v4/auth/logout/` -> clears session cookie (POST-only to prevent logout CSRF)
- `POST /api/v4/auth/apikey/` -> body `{ name, acl: ["R","W","E"] }` -> `{ apikey, name, acl }`
- `DELETE /api/v4/auth/apikey/{name}/` -> `{ success: true }`

### Submit, Fast-Path Ingress & Submissions
- `POST /api/v4/submit/` -> multipart (`bin` file(s) + optional `json` SubmissionParams) OR JSON `{ sha256 | url | content, name, params }` -> returns `Submission`
- `POST /api/v4/ingest/` -> Strelka-inspired synchronous fast-path triage for email/ICAP/network gateways. Accepts multipart (`bin` or `file` part) OR JSON/raw body `{ content, name, source, persist, cdr, timeout_secs, classification, metadata }` with query params `source`, `persist=malicious_only|always|never` (default `malicious_only`), `cdr=true|false` (default `false`), `timeout` (default `30`s) -> returns flat `StrelkaScanEvent` (`{ timestamp, event_id, source, file, scan: { verdict, score, malicious, elapsed_ms, services_run, heuristics, signatures, attack_ids, tags, extracted_count }, submission_id, alert_created, metadata }`) plus, when `cdr=true`, `cdr: CdrReport` and `sanitized_base64`
- `GET  /api/v4/submission/` -> query `query`, `offset`, `rows`, `sort` -> `{ items: Submission[], total, offset, rows }`
- `GET  /api/v4/submission/{sid}/` -> `Submission`
- `GET  /api/v4/submission/full/{sid}/` -> `{ submission, files: Record<sha256, File>, results: Record<key, Result>, errors: Record<key, Error>, file_tree: FileTreeNode[], summary: SubmissionSummary }`
- `GET  /api/v4/submission/tree/{sid}/` -> `{ tree: FileTreeNode[], classification, filtered, partial, supplementary }`
- `GET  /api/v4/submission/summary/{sid}/` -> `SubmissionSummary`
- `POST /api/v4/submission/{sid}/resubmit/` -> creates new `Submission` for same root file(s)
- `DELETE /api/v4/submission/{sid}/` -> `{ success: true }`

### Files & Results
- `GET  /api/v4/file/info/{sha256}/` -> `File`
- `GET  /api/v4/file/result/{sha256}/` -> `{ file_info: File, results: Result[], errors: Error[], heuristics, tags, childrens, parents }`
- `GET  /api/v4/file/hex/{sha256}/` -> query `offset`, `length` (default 4096) -> `{ sha256, offset, length, total_size, hex_lines: [{ offset, hex, ascii }] }`
- `GET  /api/v4/file/strings/{sha256}/` -> query `min_len` (default 4), `limit` (default 500) -> `{ sha256, strings: [{ offset, encoding, value }] }`
- `GET  /api/v4/file/download/{sha256}/` -> query `encoding=raw|zip`, `name` -> raw binary download (inline only for safe raster images `png`/`jpeg`/`gif`/`webp`/`bmp`, forced `attachment` + `CSP: default-src 'none'; sandbox` + `nosniff` for SVGs and binaries) or ZIP-wrapped artifact archive
- `GET  /api/v4/file/disarm/{sha256}/info/` -> query `name?` -> runs pure-Rust CDR (PDF `lopdf`, OOXML `quick-xml`, HTML/SVG, JPEG/PNG/GIF/BMP/WebP pixel re-encode, recursive ZIP, or optional `GANTRY_DANGERZONE_CMD` hook) enforcing user classification -> `CdrReport`
- `GET  /api/v4/file/disarm/{sha256}/` -> query `name?` -> streams sanitized binary download (`Content-Disposition: attachment`, `CSP: default-src 'none'; sandbox`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Disarmed-Count`), or returns HTTP `422` when disallowed

### Enterprise CDR Policies, Catalogue & Sync Protect (`/api/v4/cdr/...`)
- `GET    /api/v4/cdr/catalogue/` -> immutable permanent numeric CDR Item ID catalogue (`1001..9006`)
- `GET    /api/v4/cdr/policy/` -> list built-in (`default`, `strict`, `permissive`) and custom CDR policies (schema v1)
- `GET    /api/v4/cdr/policy/{name}/` -> retrieve named CDR policy
- `PUT    /api/v4/cdr/policy/{name}/` *(Admin)* -> create or update named CDR policy (41 switches + `sys` limits)
- `DELETE /api/v4/cdr/policy/{name}/` *(Admin)* -> delete custom CDR policy (built-ins protected)
- `POST   /api/v4/cdr/policy/{name}/reset/` *(Admin)* -> reset built-in preset to factory defaults
- `POST   /api/v4/cdr/protect/` -> synchronous policy-driven CDR accepting `multipart/form-data` (`bin`/`file` + optional `policy`, `policy_json`, `format`, `name`) or raw body (`X-Gantry-Policy-Json` header); query `policy`, `format=json|xml|binary`, `name`; emits `X-Applied-Policy`, `X-Gantry-Result-Code`, `X-Gantry-Result-Label`, and `X-Gantry-CDR-*` headers
- `GET  /api/v4/result/{key}/` -> `Result`
- `GET  /api/v4/error/{key}/` -> `Error`
- `GET  /api/v4/hash_search/{hash}/` -> `{ sha256, files: File[], badlist: Badlist[], safelist: Safelist[], submissions: Submission[] }`
- `GET  /api/v4/ontology/submission/{sid}/` -> JSON array of Ontology records

### Alerts & Workflows
- `GET  /api/v4/alert/` -> query `q`, `offset`, `rows`, `sort`, `status`, `priority`, `label`, `verdict` -> `{ items: Alert[], total, offset, rows }`
- `GET  /api/v4/alert/{alert_id}/` -> `Alert`
- `GET  /api/v4/alert/statistics/` -> `{ total, by_status, by_priority, by_verdict, top_labels, top_signatures }`
- `POST /api/v4/alert/label/{alert_id}/` -> body `{ labels: string[] }` -> `{ success: true }`
- `DELETE /api/v4/alert/label/{alert_id}/{label}/` -> `{ success: true }`
- `POST /api/v4/alert/priority/{alert_id}/` -> body `{ priority: "LOW"|"MEDIUM"|"HIGH"|"CRITICAL" }` -> `{ success: true }`
- `POST /api/v4/alert/status/{alert_id}/` -> body `{ status: "MALICIOUS"|"NON-MALICIOUS"|"ASSESS"|"TRIAGED" }` -> `{ success: true }`
- `PUT  /api/v4/alert/verdict/{alert_id}/{verdict}/` -> `verdict` = `malicious` | `non_malicious` -> `{ success: true }`
- `POST /api/v4/alert/ownership/{alert_id}/` -> claims ownership -> `{ success: true, owner }`
- `POST /api/v4/alert/batch/` -> body `{ alert_ids, action, value }` -> `{ updated: number }`

- `GET  /api/v4/workflow/` -> `{ items: Workflow[], total }`
- `GET  /api/v4/workflow/{id}/` -> `Workflow`
- `POST /api/v4/workflow/` -> body `Workflow` -> `{ workflow_id }`
- `PUT  /api/v4/workflow/{id}/` -> body `Workflow` -> `{ success: true }`
- `DELETE /api/v4/workflow/{id}/` -> `{ success: true }`
- `POST /api/v4/workflow/{id}/run/` -> runs retroactively -> `{ matched: number, updated: number }`

### Search
- `GET  /api/v4/search/{index}/` -> `index` in `submission|file|result|alert|signature|heuristic|badlist|safelist|workflow|error|all`, query `query`, `offset`, `rows`, `sort` -> `{ items, total, offset, rows, facets }`
- `GET  /api/v4/search/fields/` -> field schemas per index

### Services, Signatures, Heuristics
- `GET  /api/v4/service/all/` -> `Service[]`
- `GET  /api/v4/service/{name}/` -> `Service`
- `PUT  /api/v4/service/{name}/` -> update enabled/timeout/config/params -> `{ success: true }`
- `GET  /api/v4/service/constants/` -> `{ stages, categories, accepted_formats }`

- `GET  /api/v4/signature/` -> query `query`, `offset`, `rows` -> `{ items: Signature[], total }`
- `GET  /api/v4/signature/{id}/` -> `Signature`
- `POST /api/v4/signature/` -> create/update signature -> `{ id }`
- `PUT  /api/v4/signature/{id}/` -> update signature -> `{ success: true }`
- `PUT  /api/v4/signature/change_status/{id}/{status}/` -> `DEPLOYED|NOISY|DISABLED` -> `{ success: true }`
- `DELETE /api/v4/signature/{id}/` -> `{ success: true }`

- `GET  /api/v4/heuristic/` -> query `query`, `offset`, `rows` -> `{ items: Heuristic[], total }`
- `GET  /api/v4/heuristic/{id}/` -> `Heuristic`

### Badlist & Safelist
- `GET  /api/v4/badlist/` -> `{ items: Badlist[], total }`
- `GET  /api/v4/badlist/{id}/` -> `Badlist`
- `POST /api/v4/badlist/` -> `{ hash, success }`
- `PUT  /api/v4/badlist/enable/{id}/` -> body `{ enabled: bool }` -> `{ success: true }`
- `DELETE /api/v4/badlist/{id}/` -> `{ success: true }`

- `GET  /api/v4/safelist/` -> `{ items: Safelist[], total }`
- `GET  /api/v4/safelist/{id}/` -> `Safelist`
- `POST /api/v4/safelist/` -> `{ hash, success }`
- `PUT  /api/v4/safelist/enable/{id}/` -> body `{ enabled: bool }` -> `{ success: true }`
- `DELETE /api/v4/safelist/{id}/` -> `{ success: true }`

### Users & System
- `GET  /api/v4/user/list/` -> `{ items: User[], total }`
- `GET  /api/v4/user/{username}/` -> `User`
- `POST /api/v4/user/{username}/` -> create/update user -> `{ success: true }`
- `DELETE /api/v4/user/{username}/` -> `{ success: true }`
- `GET  /api/v4/user/settings/{username}/` -> `UserSettings`
- `POST /api/v4/user/settings/{username}/` -> `{ success: true }`

- `GET  /healthz` *(unauthenticated)* -> liveness probe (`{ status: "ok" }`)
- `GET  /api/v4/openapi.json` *(unauthenticated)* -> OpenAPI 3.1.0 specification (47 paths)
- `GET  /api/v4/system/status/` -> `{ status, version, uptime_secs, metrics, services_summary, queue_depth, storage_bytes, counts }`
- `GET  /api/v4/system/icap/` -> live RFC 3507 ICAP gateway status and counters
- `GET  /api/v4/system/classification/` -> `ClassificationDefinition`
- `GET  /api/v4/help/configuration/` -> system configuration & UI constants

### SIEM / Sentinel / Elastic Output Sinks (`/api/v4/system/sinks/...`)
- `GET    /api/v4/system/sinks/` *(Admin)* -> `SinkStatus[]` (credentials and URL query strings redacted)
- `POST   /api/v4/system/sinks/` *(Admin)* -> body `{ name, kind: "cef_syslog"|"sentinel_webhook"|"elastic_ecs"|"generic_webhook", target, min_score?, enabled?, host?, port?, protocol?, url?, bearer_token?, index?, ndjson_path?, api_key?, secret_header? }` -> `SinkStatus` (`ndjson_path` confined to `GANTRY_DATA_DIR`; cloud-metadata URLs blocked)
- `DELETE /api/v4/system/sinks/{id}/` *(Admin)* -> `{ success: true }`
- `POST   /api/v4/system/sinks/{id}/test/` *(Admin)* -> dispatches synthetic test event -> `{ success: true, message }`

### External Service Worker API (`/api/v1/service/...` — `WorkerAuth`: `GANTRY_SERVICE_API_KEY` or Admin)
- `PUT  /api/v1/service/register/` -> register external service manifest (native service name collisions rejected)
- `GET  /api/v1/service/task/` -> poll next service task
- `GET  /api/v1/service/file/{sha256}/` -> download file blob (strict 64-hex SHA-256)
- `POST /api/v1/service/task/` -> submit result or error
- `PUT  /api/v1/service/file/{sha256}/` -> upload extracted/supplementary file

### Built-in MCP Server (`/api/v4/mcp`)
- `POST /api/v4/mcp` -> JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) exposing **17 tools** with full auth, API key ACLs, and TLP classification enforcement:
  - `search_submissions`, `search_alerts`, `get_submission`, `get_submission_summary`
  - `get_file_info`, `hash_lookup`, `submit_content`, `disarm_file`, `protect_file`
  - `list_cdr_policies`, `get_cdr_catalogue`
  - `triage_alert`, `list_services`, `list_sinks` *(Admin)*, `search_signatures`
  - `add_badlist`, `add_safelist`

## Server, ICAP, External Engine, CDR & SIEM Environment Variables
- **Security & ICAP:** `GANTRY_CORS_ORIGINS` (comma-separated allowed origins; default same-origin only), `GANTRY_SERVICE_API_KEY` (dedicated `/api/v1/service/*` worker secret), `GANTRY_COOKIE_SECURE` (`true` forces `Secure` cookies), `GANTRY_ICAP_BIND` (e.g., `0.0.0.0:1344`), `GANTRY_ICAP_POLICY` (default `default`)
- **External Analyzers** (gracefully skipped when unset; `MetaDefender`, `VirusTotal`, and `CapeSandbox` block `TLP:AMBER+STRICT` and `TLP:RED` outbound):
  - `GANTRY_CLAMD_ADDR` (alias `CLAMD_ADDR`), `GANTRY_METADEFENDER_API_KEY` (`GANTRY_METADEFENDER_URL`), `GANTRY_VT_API_KEY` (`GANTRY_VT_URL`), `GANTRY_CAPE_URL` (`GANTRY_CAPE_TOKEN`)
- **CDR Pixel Hook:** `GANTRY_DANGERZONE_CMD` (optional Dangerzone CLI executable/wrapper path)
- **SIEM Output Sinks** (auto-loaded on startup; `GANTRY_SIEM_MIN_SCORE` default `0`; `TLP:AMBER+STRICT`/`TLP:RED` blocked outbound unless `GANTRY_SIEM_ALLOW_RESTRICTED=true`):
  - `GANTRY_SYSLOG_ADDR` (`[udp|tcp]://host:port`), `GANTRY_SENTINEL_WEBHOOK_URL` (`GANTRY_SENTINEL_TOKEN`), `GANTRY_ELASTIC_URL` / `GANTRY_ELASTIC_NDJSON_PATH` (`GANTRY_ELASTIC_INDEX`, `GANTRY_ELASTIC_API_KEY`), `GANTRY_WEBHOOK_URL` (`GANTRY_WEBHOOK_SECRET`), `GANTRY_SINK_HOSTNAME`

## WebSockets (`/api/v4/ws/...`)
- `GET /api/v4/ws/submission/{sid}` -> streams JSON events for one submission:
  `{ type: "start" | "result" | "error" | "file_extracted" | "completed", sid, sha256?, service?, score?, key?, submission? }`
- `GET /api/v4/ws/events` -> global live stream for dashboard/alerts/submissions:
  `{ type: "submission_created" | "submission_completed" | "alert_created" | "alert_updated" | "heartbeat", payload }`
