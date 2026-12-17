# Research Report 03: Assemblyline UI REST API v4, Security, Socket.IO & MCP Server

> **Scope**: Line-by-line research of `_upstream/assemblyline/assemblyline-ui/` (commit `3457f62`) and `_upstream/assemblyline/assemblyline-mcp/` (commit `50cf544`), plus directly referenced models/messages from `assemblyline-base` (commit `34cddbd`) and `assemblyline-core`.
> **Target**: Architectural & protocol specification for `gantry-server` (Axum + WebSockets + embedded MCP).

---

## Table of Contents

1. [Executive Summary & Upstream Version Reconciliation](#1-executive-summary--upstream-version-reconciliation)
2. [Complete File-by-File Inventory](#2-complete-file-by-file-inventory)
3. [API Envelope, Streaming Responses & Global Error Handling](#3-api-envelope-streaming-responses--global-error-handling)
4. [Complete REST API v4 Catalog (All 148 Routes)](#4-complete-rest-api-v4-catalog-all-148-routes)
5. [Authentication, RBAC, Quotas, Audit & Classification Enforcement](#5-authentication-rbac-quotas-audit--classification-enforcement)
6. [Real-Time Streaming (Socket.IO) & Axum WebSocket Mapping](#6-real-time-streaming-socketio--axum-websocket-mapping)
7. [MCP Server Specification (`assemblyline-mcp`)](#7-mcp-server-specification-assemblyline-mcp)
8. [Concrete Axum Router & Middleware Design for `gantry-server`](#8-concrete-axum-router--middleware-design-for-gantry-server)
9. [Upstream Bugs & Security Hardening Notes](#9-upstream-bugs--security-hardening-notes)

---

## 1. Executive Summary & Upstream Version Reconciliation

### What Was Inspected
- **`assemblyline-ui`** (`3457f62`, Assemblyline 4.1-era): A dual-process Python/Flask service:
  - **HTTP REST API** (`assemblyline_ui/app.py`, Gunicorn + gevent on port `5000`): Registers **25 blueprints** exposing **148 routes** (2 `/healthz`, 2 `/api`, 1 `/api/v4`, and 143 sub-API v4 routes across 22 blueprints).
  - **Socket.IO server** (`assemblyline_ui/socketsrv.py`, Gunicorn + `GeventWebSocketWorker` on port `5002`, single worker `-w 1`): Exposes **4 authenticated namespaces** (`/alerts`, `/live_submission`, `/submissions`, `/status`) bridging Redis `CommsQueue` (pub/sub) and `NamedQueue` (lists) to browser clients.
- **`assemblyline-mcp`** (`50cf544`, Assemblyline 4.7+/4.10-era): A stateless Streamable HTTP **FastMCP 3.4.7** server (`mcp_server/app.py`, Uvicorn on port `8000`, path `/mcp/`) exposing **17 active MCP tools** (plus 3 commented-out ontology tools) and a `/health` endpoint. It is a thin proxy over `assemblyline_client>=4.10.1` that forwards per-request `X-USER`/`X-APIKEY` or `Authorization: Bearer <token>` headers to `AL_UI`.

### Critical Version Gap Discovered Between `assemblyline-ui` and `assemblyline-mcp`
The pinned `_upstream/assemblyline` monorepo contains an **older `assemblyline-ui` submodule** (`3457f62`, AL ~4.1) alongside a **newer `assemblyline-mcp` submodule** (`50cf544`, AL ~4.7+):

| Capability | `assemblyline-ui` (`3457f62`) | `assemblyline-mcp` (`50cf544`) | Implication for Gantry |
|---|---|---|---|
| **RBAC Model** | Coarse `user.type` (`user`, `admin`, `signature_manager`, `signature_importer`) + ACL privs (`R`, `W`, `E`) | Expects fine-grained AL 4.4+ roles (e.g., `submission_view`, `badlist_view`, `alert_view`, `USER_ROLES_BASIC`) | Support coarse types **and** map to fine-grained permissions cleanly |
| **OAuth Bearer Auth** | `Authorization: Bearer <JWT>` is **only** for On-Behalf-Of (OBO) app impersonation (`user.apps[token_id]`) | Forwards Keycloak/OIDC `Authorization: Bearer <access_token>` directly via `assemblyline_client(oauth=token)` | Support both OBO JWTs and external OIDC/JWT Bearer tokens |
| **API Keys** | Stored inline in `user.apikeys`; routes under `/api/v4/auth/apikey/...` | Test uses separate `apikey` datastore collection (`get_apikey_id`) | Keep `/api/v4/auth/apikey/` compatibility; optionally alias `/api/v4/apikey/` |
| **Badlist** | **Absent** (only `safelist.py` exists) | Calls `client.badlist(id)` and `client.search.badlist(...)` | Implement `/api/v4/badlist/` mirroring `safelist` + search bucket `badlist` |
| **AI Code Summary** | **Absent** | Calls `client.file.code_summary(file_hash)` | Add optional `/api/v4/file/code_summary/<sha256>/` |
| **Ontology / Archive / Retrohunt** | **Absent** (`use_archive` query param exists on search/list routes, but no dedicated blueprints) | Commented-out `/ontology/{alert,submission,file}/{id}/` tools | Plan extension points in Axum router for `/ontology/`, `/archive/`, `/retrohunt/` |

---

## 2. Complete File-by-File Inventory

### 2.1 `assemblyline-ui` Core & Entrypoints

| File | Lines | Purpose & Key Symbols |
|---|---:|---|
| `assemblyline_ui/__init__.py` | 0 | Package marker. |
| `assemblyline_ui/app.py` | 141 | Flask app factory/singleton (`app`), `AL_UNSECURED_UI` cookie/scheme toggle, registers all 25 blueprints, configures `authlib` OAuth providers (stripping 11 AL-specific config keys), configures root logging & ElasticAPM (`service_name="al_ui"`), `main()` dev runner on `0.0.0.0:5000`. |
| `assemblyline_ui/patched.py` | 4 | Gunicorn entrypoint: calls `gevent.monkey.patch_all()` before importing `assemblyline_ui.app:app`. |
| `assemblyline_ui/gunicorn_config.py` | 20 | Gunicorn settings from env: `PORT` (5000), `WORKERS` (CPU count), `THREADS` (4), `WORKER_CONNECTIONS` (1000), `MAX_REQUESTS` (1000), `MAX_REQUESTS_JITTER` (100), `GRACEFUL_TIMEOUT` (30s), `TIMEOUT` (30s). |
| `assemblyline_ui/config.py` | 148 | Loads `forge.get_config()` & `forge.get_classification()`; defines constants (`ALLOW_RAW_DOWNLOADS`, `APP_ID`, `SECRET_KEY`, `DOWNLOAD_ENCODING`, `BUILD_MASTER/LOWER/NO`, `BUNDLING_DIR=/var/lib/assemblyline/bundling`, `TEMP_DIR=/var/lib/assemblyline/flowjs/`, `TEMP_SUBMIT_DIR=/var/lib/assemblyline/submit/`); initializes Redis structures (`QUOTA_TRACKER` 2m TTL, `SUBMISSION_TRACKER` 60m TTL, `KV_SESSION` hash `"flask_sessions"`, `UI_MESSAGING` hash `"ui_messaging"`, `CommsQueue('submissions')`, `ExpiringSet` factories for `oauth_token_*` 2m, `reset_id_*` 15m, `signup_id_*` 15m); configures `AUDIT_LOG`, `AUDIT_KW_TARGET` (25 keys), `LOGGER`; initializes `APPS_LIST` (cached 1h), `STORAGE` (`archive_access=True`), and `SERVICE_LIST` (cached). |
| `assemblyline_ui/healthz.py` | 54 | `healthz` blueprint (`/healthz`): `/live` (`"OK"`), `/ready` (pings `STORAGE.ds.ping()`, 503 `"FAIL"` on failure). |
| `assemblyline_ui/error.py` | 102 | `errors` blueprint registering app-wide error handlers for HTTP `400`, `401`, `403`, `404`, `500` (unwrapping `AccessDeniedException` -> 403 and `AuthenticationException` -> 401). |
| `assemblyline_ui/http_exceptions.py` | 14 | Custom exception classes: `NotFoundException`, `AccessDeniedException`, `InvalidDataException`, `AuthenticationException`. |
| `assemblyline_ui/logger.py` | 78 | `get_traceback_info`, `dumb_log`, `log_with_traceback`: inspects Python stack frames for `/ui/` to extract `user` context and format `<uname> [<c12n>] :: <msg> - <file>:<fn>:<line>[<build>] (<path>?<qs>)`. |
| `assemblyline_ui/socketsrv.py` | 53 | Standalone Flask-SocketIO server (`port=5002`, `async_mode="gevent"` or `"threading"` in debug, `cors_allowed_origins='*'`); registers `healthz` and 4 Socket.IO namespaces (`/alerts`, `/live_submission`, `/submissions`, `/status`). |

### 2.2 `assemblyline-ui` API Layer (`assemblyline_ui/api/`)

| File | Lines | Blueprint / Prefix | Routes | Summary |
|---|---:|---|---:|---|
| `api/__init__.py` | 0 | — | 0 | Package marker. |
| `api/base.py` | 381 | `api` (`/api`) | 2 | `make_subapi_blueprint`, `api_login` decorator (auto API key auth, session/XSRF checks, OBO JWT impersonation, ToS enforcement, username path guard, audit logging, concurrent API quota tracking), response helpers (`make_api_response`, `make_file_response`, `stream_file_response`, `make_binary_response`, `stream_binary_response`), `/api/` and `/api/site_map/`. |
| `api/v4/__init__.py` | 104 | `apiv4` (`/api/v4`) | 1 | Self-documenting route `/api/v4/` introspecting `current_app.url_map` filtered by user's `type` and `read_only` mode. |
| `api/v4/alert.py` | 876 | `alert` (`/api/v4/alert`) | 17 | Alert fetch, list, grouped search (with `hint_owner` lookup), facets (`statistics`, `labels`, `priorities`, `statuses`), single & batch mutations (`label`, `priority`, `status`, `ownership`), `related` ID stream, and `verdict` (propagated to submission). |
| `api/v4/authentication.py` | 895 | `auth` (`/api/v4/auth`) | 14 | Login (userpass/LDAP/apikey/OAuth/2FA), logout, OAuth callback/validation, API key CRUD, OBO JWT issuance/revocation, TOTP setup/validate/disable, email signup & password reset flows. |
| `api/v4/bundle.py` | 113 | `bundle` (`/api/v4/bundle`) | 2 | Export submission bundle (`<sid>.al_bundle` streamed binary) and import raw/CaRT/base64 bundle. |
| `api/v4/error.py` | 86 | `error` (`/api/v4/error`) | 2 | Get single service error by key and admin-only paginated error list. |
| `api/v4/file.py` | 633 | `file` (`/api/v4/file`) | 9 | File ASCII/hex/strings views (10 MiB cap), CaRT/raw file download, children/info/results/service-results/score endpoints with parallel thread-pool fan-out. |
| `api/v4/hash_search.py` | 151 | `hash_search` (`/api/v4/hash_search`) | 2 | Dynamic plugin loader from `config.datasources`; parallel hash lookup (MD5/SHA1/SHA256) across configured external/internal datasources; list datasources. |
| `api/v4/help.py` | 198 | `help` (`/api/v4/help`) | 4 | Classification definition, whitelisted shareable system configuration, system constants (priorities, file types mapped to accepting services, tag types), Terms of Service markdown. |
| `api/v4/heuristics.py` | 91 | `heuristics` (`/api/v4/heuristics`) | 2 | Fetch single heuristic (with live stats refresh) and stream all accessible heuristic statistics. |
| `api/v4/ingest.py` | 372 | `ingest` (`/api/v4/ingest`) | 3 | High-volume ingestion (`multipart/form-data` binary or JSON `sha256`/`url`) pushed to persistent Redis `NamedQueue("m-ingest")` + `CommsQueue('submissions')`; single/all pop from notification queue `nq-<name>`. |
| `api/v4/live.py` | 162 | `live` (`/api/v4/live`) | 4 | Live submission watch queue setup via `DispatchClient`, outstanding services query, HTTP polling fallback (`get_message`, `get_message_list`) on Redis `NamedQueue(<wq_id>)`. |
| `api/v4/result.py` | 164 | `result` (`/api/v4/result`) | 3 | Single result fetch (classification-sanitized), single error fetch, bulk multi-key fetch (`POST /multiple_keys/`). |
| `api/v4/safelist.py` | 447 | `safelist` (`/api/v4/safelist`) | 5 | Add/update single or bulk safelist entries (`file`, `tag`, `signature` modes with deterministic SHA256/SHA1/MD5 hashing for tags/sigs and distributed Redis lock), check existence, toggle `enabled`, delete (full for admin/sig-mgr, own-source removal for user). |
| `api/v4/search.py` | 392 | `search` (`/api/v4/search`) | 6 | Unified Lucene search, grouped search, field schema introspection (`ALL` or bucket), faceting, integer/date histograms, numeric stats across 8 buckets (`alert`, `file`, `heuristic`, `result`, `signature`, `submission`, `safelist`, `workflow`). |
| `api/v4/service.py` | 611 | `service` (`/api/v4/service`) | 11 | Service YAML manifest install (with `$SERVICE_TAG` resolution & heuristic upsert), full config backup/restore, update check/trigger via Redis hashes (`service-tags`, `container-update`), constants, version list, get/delta-save/delete service, list all services. |
| `api/v4/signature.py` | 740 | `signature` (`/api/v4/signature`) | 12 | Single & bulk signature upsert (`signature_importer`), signature status state machine (`DEPLOYED`/`NOISY`/`DISABLED`/`STAGING`/`TESTING`/`INVALID`), delete, get (with live stats), cached ZIP download (`cachestore('signatures')` 24h TTL + Redis lock), stats stream, `update_available`, and service signature source CRUD (`sources/`). |
| `api/v4/submission.py` | 964 | `submission` (`/api/v4/submission`) | 11 | Submission get, delete (tree bulk), full hydrated submission (with exponential backoff retries), file tree, file-specific submission results (with live extra keys on POST), executive summary (cached in `submission_summary`), printable report (425 if incomplete), `is_completed`, list by group/user, set verdict (propagated to alerts). |
| `api/v4/submit.py` | 398 | `submit` (`/api/v4/submit`) | 3 | Interactive file/SHA256/URL submission (`SubmissionClient`), resubmit existing submission, resubmit file for Dynamic Analysis (with submission quota enforcement). |
| `api/v4/system.py` | 173 | `system` (`/api/v4/system`) | 5 | Admin system banner message CRUD (stored in Redis `UI_MESSAGING` hash) and `tag_safelist.yml` GET/PUT (validated against `Tagging.flat_fields()`, stored in `cachestore('system')` with 100y TTL). |
| `api/v4/ui.py` | 295 | `ui` (`/api/v4/ui`) | 3 | Flow.js chunked upload check (`GET /flowjs/`) & upload/reassembly (`POST /flowjs/`) backed by `cachestore('flowjs')`, plus `POST /start/<ui_sid>/` (auto-detects CaRT AL bundle vs normal submission). |
| `api/v4/user.py` | 852 | `user` (`/api/v4/user`) | 16 | `/whoami/` (user + full UI/auth/submission config + `c12nDef` + `indexes` + `settings` + `system_message`), user account CRUD, list users, avatar GET/POST, favorites CRUD (`alert`, `search`, `submission`, `signature`, `error`), settings GET/POST, flattened `submission_params` GET, ToS agreement (`tos_lockout` & email notifications). |
| `api/v4/webauthn.py` | 163 | `webauthn` (`/api/v4/webauthn`) | 4 | FIDO2/U2F WebAuthn authentication begin (unauthenticated), token registration begin/complete (requires OTP already enabled), token removal; uses CBOR byte arrays in JSON. |
| `api/v4/workflow.py` | 231 | `workflow` (`/api/v4/workflow`) | 5 | Alert triage workflow CRUD (validates Lucene query against `STORAGE.alert.search(..., rows=0)`) and workflow label faceting. |

### 2.3 `assemblyline-ui` Helpers (`assemblyline_ui/helper/`)

| File | Lines | Key Functions & Responsibilities |
|---|---:|---|
| `helper/__init__.py` | 1 | Blank. |
| `helper/discover.py` | 39 | `get_apps_list()`: fetches external app switcher metadata JSON from `config.ui.discover_url` (Eureka-style `applications.application`), excludes self (`config.ui.fqdn`), sorts by `name`. |
| `helper/oauth.py` | 133 | `reorder_name`, `parse_profile` (extracts email, name, username via randomizer/regex/email-split/name, Gravatar MD5 fallback, evaluates `auto_properties` for `access`, `role`, `classification`), `fetch_avatar` (converts image URL to `data:<mime>;base64,...`). |
| `helper/result.py` | 108 | `build_heirarchy_rec` (builds nested section tree from flat `depth` values), `filter_sections` (classification filtering, JSON body parsing for `GRAPH_DATA`/`URL`/`JSON`/`KEY_VALUE`, tag flattening + `safelisted_tags` merge, inserts sanitization warning section), `format_result` (sanitizes sections + `supplementary`/`extracted` files, recomputes `classification`, attaches `section_hierarchy`). |
| `helper/search.py` | 27 | `BUCKET_MAP` (8 datastore collections), `BUCKET_ORDER_MAP` (default sort per bucket), `list_all_fields()`. |
| `helper/service.py` | 93 | `get_default_service_spec`, `get_default_service_list`, `simplify_services`, `simplify_service_spec`, `ui_to_submission_params` (converts nested UI settings format into flat `SubmissionParams`, strips UI-only keys). |
| `helper/submission.py` | 139 | `validate_url`, `validate_redirect`, `safe_download` (SSRF check via `is_ip_reserved` & `MYIP`, enforces `config.submission.max_file_size` during streaming), `get_or_create_summary` (caches completed per-classification summaries in `STORAGE.submission_summary`), `submission_received` (publishes `SubmissionReceived` to `CommsQueue('submissions')`). |
| `helper/user.py` | 162 | `ACCOUNT_USER_MODIFIABLE = ["name", "avatar", "groups", "password"]`, `add_access_control` (builds Lucene classification filter query), `check_submission_quota`, `decrement_submission_quota`, `login` (loads active user + enriches capability flags), `save_user_account`, `get_dynamic_classification` (appends email domain group if `dynamic_groups`), `get_default_user_settings`, `load_user_settings`, `save_user_settings`. |

### 2.4 `assemblyline-ui` Security (`assemblyline_ui/security/`)

| File | Lines | Key Functions & Responsibilities |
|---|---:|---|
| `security/__init__.py` | 0 | Package marker. |
| `security/authenticator.py` | 218 | `BaseSecurityRenderer` (audit logging, session cookie validation & detailed rejection diagnostics, Redis `KV_SESSION` lookup/sliding expiry, IP/UA checks, `require_type` and `allow_readonly` gates) and `default_authenticator` (bruteforce lockout via `NamedQueue("ui-failed-<uname>")`, chained auth: `apikey` -> `oauth` -> `ldap` -> `userpass`, followed by `validate_2fa`). |
| `security/apikey_auth.py` | 24 | `validate_apikey(username, apikey, storage)`: splits `name:password`, verifies bcrypt hash against `user.apikeys[name].password`, returns `(username, key.acl)`. |
| `security/userpass_auth.py` | 17 | `validate_userpass(username, password, storage)`: checks `config.auth.internal.enabled`, verifies bcrypt hash, returns `(username, ["R", "W", "E"])`. |
| `security/oauth_auth.py` | 14 | `validate_oauth(username, oauth_token)`: verifies short-lived token in Redis `ExpiringSet("oauth_token_<uname>")`, returns `(username, ["R", "W", "E"])`. |
| `security/ldap_auth.py` | 214 | `BasicLDAPWrapper` (LDAPv3 bind/search, 300s in-memory caches, DN-to-type and DN-to-classification mappings) and `validate_ldapuser` (auto-create/auto-sync user + avatar, dynamic classification, falls back to internal auth if enabled). |
| `security/second_factor_auth.py` | 77 | `validate_2fa(username, otp_token, state, webauthn_auth_resp, storage)`: checks FIDO2/WebAuthn credential first (`U2FFido2Server`), then TOTP (`get_totp_token`), raising distinct `AuthenticationException` messages. |

### 2.5 `assemblyline-ui` Socket.IO (`assemblyline_ui/sio/`)

| File | Lines | Namespace / Role |
|---|---:|---|
| `sio/__init__.py` | 0 | Package marker. |
| `sio/base.py` | 113 | `SecureNamespace`, `authenticated_only` decorator, `get_request_id`, `get_user_info` (validates Flask session cookie against Redis `KV_SESSION`, optional IP/UA checks, fetches user classification from datastore). |
| `sio/alert.py` | 53 | `AlertMonitoringNamespace('/alerts')`: per-client background listener on `CommsQueue('alerts')`, classification-gated emit to room `sid`, optional audit log. |
| `sio/live_submission.py` | 89 | `LiveSubmissionNamespace('/live_submission')`: per-watch-queue background poller on `NamedQueue(wq_id)` emitting `start`, `cachekey`, `cachekeyerr`, `stop`, `error` to room `wq_id`. |
| `sio/submission.py` | 53 | `SubmissionMonitoringNamespace('/submissions')`: per-client background listener on `CommsQueue('submissions')`, classification-gated emit to room `sid`, optional audit log. |
| `sio/status.py` | 58 | `SystemStatusNamespace('/status')`: single shared background listener on `CommsQueue('status')` broadcasting heartbeats to all clients in `/status`; stops when `len(connections) == 0`. |

### 2.6 `assemblyline-ui` Packaging, Docker, Sample & Tests

| File(s) | Purpose |
|---|---|
| `setup.py` (70 lines) | Python package metadata & dependencies (`flask`, `werkzeug`, `authlib`, `fido2`, `PyJWT`, `python-ldap`, `pyqrcode`, `gunicorn`, `gevent`; `[socketio]` extra: `python-socketio`, `flask-socketio`, `gevent-websocket`). |
| `docker/ui/Dockerfile` (41 lines) | Runs `gunicorn assemblyline_ui.patched:app --config=python:assemblyline_ui.gunicorn_config --worker-class gevent`. |
| `docker/socketio/Dockerfile` (40 lines) | Runs `gunicorn -b :5002 -w 1 -k geventwebsocket.gunicorn.workers.GeventWebSocketWorker assemblyline_ui.socketsrv:app`. |
| `sample/obo_app.py` (61 lines) + `sample/templates/index.html` | Reference Flask client demonstrating On-Behalf-Of (OBO) JWT bearer impersonation against `/api/v4/user/whoami/`. |
| `test/conftest.py` (158 lines) + 21 `test/test_*.py` files | Integration test suite exercising every blueprint + Socket.IO namespaces against live ES/Redis/Nginx. |

### 2.7 `assemblyline-mcp` Complete Inventory

| File | Lines | Purpose |
|---|---:|---|
| `mcp_server/__init__.py` | 0 | Package marker. |
| `mcp_server/app.py` | 431 | Complete FastMCP 3.4.7 server: `get_assemblyline_client()` header-to-client context manager, `initialize_server()` registering 17 active MCP tools (+ 3 commented-out ontology tools), `/health` custom route, TLS cert bundle loading, Uvicorn Streamable HTTP server at `0.0.0.0:8000/mcp/` (`stateless_http=True`). |
| `pyproject.toml` | 85 | Python >=3.14, `fastmcp==3.4.7`, `assemblyline_client>=4.10.1`, dev deps (`pytest-asyncio`, `ruff`, `assemblyline>=4.7`). |
| `Dockerfile` | 12 | `astral/uv:python3.11-alpine`, `uv sync --locked`, exposes `8000`, runs `uv run mcp_server/app.py`. |
| `README.md` | 40 | Bilingual (EN/FR) Docker image tag documentation. |
| `test/test_mcp.py` | 114 | Async pytest suite testing ping, `list_tools`, `hello_world` (unauth), OAuth Keycloak token auth, and `X-USER`/`X-APIKEY` auth via `StreamableHttpTransport`. |
| `test/docker-compose.yaml` | 131 | Full test stack: `al_frontend`, `al_ui` (4.7.1), `al_socketio`, `al_mcp`, ES 8.10.2, Redis, Nginx, MinIO, Keycloak 26.7. |
| `test/config/config.yml` | 110 | AL 4.7 test config showing Keycloak OIDC `allow_external_tokens: true` and fine-grained OAuth scope-to-role mappings (`submission_view`, `badlist_view`, `safelist_view`, `alert_view`, `submission_create`). |
| `test/config/classification.yml`, `test/config/keycloak-realm.json` | 70 / 2262 | Test classification hierarchy & pre-seeded Keycloak realm. |
| `.vscode/mcp.json`, `.vscode/launch.json`, `.vscode/settings.json`, `.devcontainer/devcontainer.json` | 9–32 | Local devcontainer and VS Code MCP debug configuration. |

---

## 3. API Envelope, Streaming Responses & Global Error Handling

### 3.1 Standard JSON Envelope (`make_api_response`)
Every JSON response (success **and** error) uses the exact 4-field envelope from `assemblyline_ui/api/base.py:198-220`:

```json
{
  "api_response": "<arbitrary JSON value: object | array | string | bool | null>",
  "api_error_message": "",
  "api_server_version": "4.1.0",
  "api_status_code": 200
}
```

- `api_server_version`: `f"{BUILD_MASTER}.{BUILD_LOWER}.{BUILD_NO}"` (e.g., `"4.1.0"`).
- `api_status_code`: Mirrors the HTTP status code.
- If `err` is an `Exception`, it formats the Python traceback into `api_error_message` and logs it.
- Optional `cookies: dict` sets response cookies (used by `/auth/login/` to set `XSRF-TOKEN`).
- **Quota release side-effect**: Every response helper (`make_api_response`, `make_file_response`, `stream_file_response`, `make_binary_response`, `stream_binary_response`) pops `quota_user` / `quota_set` from Flask session and calls `QUOTA_TRACKER.end(quota_user)`.

### 3.2 Binary & Streaming Response Helpers (`api/base.py:223-288`)

| Helper | Headers | Streaming Chunk Size | Used By |
|---|---|---:|---|
| `make_file_response(data, name, size, status_code=200, content_type="application/octet-stream")` | `Content-Type`, `Content-Length`, `Content-Disposition: attachment; filename="<safe_str(name)>"` | Buffered | `service/backup` (YAML with `application/json` CT), `signature/download` (`application/zip`) |
| `stream_file_response(reader, name, size, status_code=200)` | `Content-Type: application/octet-stream`, `Content-Length`, `Content-Disposition: attachment; filename="<safe_str(name)>"` | 65,535 bytes | `bundle/<sid>`, `file/download/<sha256>` |
| `make_binary_response(data, size, status_code=200)` | `Content-Type: application/octet-stream`, `Content-Length` | Buffered | (Helper available) |
| `stream_binary_response(reader, status_code=200)` | `Content-Type: application/octet-stream` | 4,096 bytes | (Helper available) |

### 3.3 Global Error Handlers (`assemblyline_ui/error.py`)

| HTTP Code | `api_response` Payload | `api_error_message` | Side Effects |
|---:|---|---|---|
| `400` | `""` | `str(e)` | None |
| `401` | `{"oauth_providers": [...], "allow_userpass_login": bool, "allow_signup": bool, "allow_pw_rest": bool}` *(note typo `allow_pw_rest` in upstream!)* | `e.description` or `str(e)` | Pops `session_id` from Redis `KV_SESSION`, clears Flask session, expires `XSRF-TOKEN` cookie (`max_age=0`). |
| `403` | `{"auth": {"allow_2fa", "allow_apikeys", "allow_security_tokens"}, "ui": {"allow_url_submissions", "read_only", "tos", "tos_lockout", "tos_lockout_notify"}}` | `"Access Denied (<path>) [<msg>]"` | Writes `AUDIT_LOG` entry if `AUDIT` enabled. |
| `404` | `""` | `"Api does not exist (<path>)"` | None |
| `500` | Delegates to `403` if `original_exception` is `AccessDeniedException`, or `401` if `AuthenticationException`; otherwise `""` | Formatted traceback + exception string | Logs exception with traceback. |

### 3.4 Non-Standard / Domain-Specific HTTP Status Codes Used
- **`204`**: `GET /api/v4/ui/flowjs/` when chunk does not exist yet (Flow.js protocol expects non-200 to trigger upload).
- **`409`**: `POST /api/v4/bundle/` when `SubmissionAlreadyExist`.
- **`412`**: Missing required Flow.js query/form parameters; `{` or `}` in username on `PUT /api/v4/user/<username>/`.
- **`413`**: `POST /api/v4/ingest/` when file exceeds `config.submission.max_file_size` and `ignore_size` is false.
- **`425`**: `GET /api/v4/submission/report/<submission_id>/` when submission `state != "completed"` (Too Early).
- **`460`**: `signup` username already exists or invalid characters (`^[a-z-]{3,}$`).
- **`466`**: `signup` email already exists or fails `valid_email_patterns` regex.
- **`469`**: Password mismatch or fails `password_requirements` (`signup`, `reset_pwd`, `add_user_account`, `set_user_account`).
- **`503`**: Concurrency quota exceeded (`api_quota` or `submission_quota`) when `config.ui.enforce_quota` is true; `/healthz/ready` when datastore ping fails.

---

## 4. Complete REST API v4 Catalog (All 148 Routes)

> **Decorator Defaults (`@api_login`)**: Unless explicitly overridden below, `@api_login()` defaults to:
> `require_type=["user"]`, `required_priv=["E"]`, `audit=True`, `check_xsrf_token=True`, `allow_readonly=True`, `username_key="username"`.
> **Legend for Auth column**: `priv=[...]` = required privilege(s) (any intersection suffices); `type=[...]` = required user type(s) (any match suffices); `RO=no` means `allow_readonly=False` (blocked with 403 when `config.ui.read_only=True`); `XSRF=no` means `check_xsrf_token=False`; `Public` = no `@api_login` decorator.

### 4.1 Health & Discovery (`healthz`, `api`, `apiv4` — 5 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/healthz/live` | — | Plain text `"OK"` (no envelope) | `Public` |
| `GET` | `/healthz/ready` | — | Plain text `"OK"` or 503 `"FAIL"` (`STORAGE.ds.ping()`) | `Public` |
| `GET` | `/api/` | — | `["v4"]` (list of integer-suffixed `/api/vN/` versions) | `priv=[R,W]`, `type=[user,signature_importer,signature_manager,admin]`, `audit=no` |
| `GET` | `/api/site_map/` | `?unsafe_only` (flag) | `[{"function", "url", "methods", "protected", "required_type", "audit", "req_priv"}]` | `priv=[E]`, `type=[admin]`, `audit=no` |
| `GET` | `/api/v4/` | — | `{"apis": [{protected, require_type, name, id, function, path, ui_only, methods, description, complete, required_priv}], "blueprints": {bp: doc}}` | `priv=[R,W]`, `type=[user,signature_importer,signature_manager,admin]`, `audit=no` |

### 4.2 `alert` Blueprint (`/api/v4/alert` — 17 routes)

Common time-constraint query params across alert search/facet/batch endpoints:
- `q` (Lucene query, default `"alert_id:*"`), `fq` (repeatable filter queries), `tc_start` (ISO timestamp), `tc` (duration suffix e.g. `1d`, `4h`; appends `config.ui.read_only_offset` if `read_only`), `no_delay` (flag bypassing `config.core.alerter.delay` offset).
- Timing filter generated: `reporting_ts:[<tc_start>||-<tc> TO <tc_start>]`, `reporting_ts:[now-<tc> TO now]`, or `reporting_ts:[* TO <tc_start>]`.

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/alert/<alert_id>/` | — | Alert document dict (404 missing, 403 c12n) | `priv=[R]` |
| `GET` | `/api/v4/alert/statistics/` | `q`, `fq[]`, `tc_start`, `tc`, `no_delay` | `{field: {val: count}}` for fields in `config.ui.statistics.alert` (limit 100/field, parallel threads) | `priv=[E]` |
| `GET` | `/api/v4/alert/labels/` | `q`, `fq[]`, `tc_start`, `tc`, `no_delay` | `{label: count}` (limit 100) | `priv=[E]` |
| `GET` | `/api/v4/alert/priorities/` | `q`, `fq[]`, `tc_start`, `tc`, `no_delay` | `{priority: count}` (limit 100) | `priv=[E]` |
| `GET` | `/api/v4/alert/statuses/` | `q`, `fq[]`, `tc_start`, `tc`, `no_delay` | `{status: count}` (limit 100) | `priv=[E]` |
| `GET` | `/api/v4/alert/list/` | `q`, `fq[]`, `tc_start`, `tc`, `no_delay`, `offset=0`, `rows=100`, `use_archive=false`, `track_total_hits=false` | `{total, offset, rows, items: [Alert]}` sorted `reporting_ts desc` | `priv=[R]` |
| `GET` | `/api/v4/alert/grouped/<field>/` | Same as `/list/` | `{total, counted_total, offset, rows, tc_start, items: [Alert + group_count + optional hint_owner]}` (adds `hint_owner: true` if unowned alert's hash `file.{md5,sha1,sha256}` has another owned alert) | `priv=[R]` |
| `POST` | `/api/v4/alert/label/<alert_id>/` | JSON body: `["LBL1", ...]` | `{"success": bool}` (appends deduplicated labels; c12n checked) | `priv=[W]`, `RO=no` |
| `POST` | `/api/v4/alert/label/batch/` | Query: `q`, `fq[]`, `tc_start`, `tc`; JSON body: `["LBL1", ...]` | `{"success": int/bool}` (`update_by_query` with `access_control`) | `priv=[W]`, `RO=no` |
| `POST` | `/api/v4/alert/priority/<alert_id>/` | JSON body: `"LOW"\|"MEDIUM"\|"HIGH"\|"CRITICAL"` (uppercased) | `{"success": bool}` | `priv=[W]`, `RO=no` |
| `POST` | `/api/v4/alert/priority/batch/` | Query: `q`, `fq[]`, `tc_start`, `tc`; JSON body: priority string | `{"success": int/bool}` | `priv=[W]`, `RO=no` |
| `POST` | `/api/v4/alert/status/<alert_id>/` | JSON body: `"MALICIOUS"\|"NON-MALICIOUS"\|"ASSESS"\|"TRIAGE"` | `{"success": bool}` | `priv=[W]`, `RO=no` |
| `POST` | `/api/v4/alert/status/batch/` | Query: `q`, `fq[]`, `tc_start`, `tc`; JSON body: status string | `{"success": int/bool}` | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/alert/ownership/<alert_id>/` | — | `{"success": bool}` (403 if already owned by someone else) | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/alert/ownership/batch/` | Query: `q`, `fq[]`, `tc_start`, `tc` | `{"success": int/bool}` (auto-adds filter `!owner:*`) | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/alert/related/` | Query: `q` and/or `fq[]` (at least one required), `tc`, `tc_start` | `["alert_id_1", ...]` (streamed list of all matching alert IDs) | `priv=[E]` |
| `PUT` | `/api/v4/alert/verdict/<alert_id>/<verdict>/` | Path `verdict`: `malicious` or `non_malicious` | `{"success": bool}` (updates all alerts with same `sid` AND updates `STORAGE.submission[sid]`) | `priv=[E]`, `audit=no`, `XSRF=no` |

### 4.3 `auth` Blueprint (`/api/v4/auth` — 14 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/auth/apikey/<name>/<priv>/` | Path `priv`: `READ`, `WRITE`, `READ_WRITE`, or `EXTENDED` (if `config.auth.allow_extended_apikeys`) | `{"apikey": "<name>:<48-char-random>"}` (stores bcrypt hash in `user.apikeys[name]`) | `priv=[E]`, `audit=no` |
| `DELETE` | `/api/v4/auth/apikey/<name>/` | — | `{"success": true}` | `priv=[E]`, `audit=no` |
| `GET` | `/api/v4/auth/obo_token/` | Query/form: `client_id`, `redirect_url` (must be `https://`), `scope` (`r`/`w`/`rw`), `server`; checks `request.host in request.referrer` | HTTP 302 redirect to `<redirect_url>?token=<HS256-JWT>` (or `?error=...`) | `priv=[E]`, `audit=no` |
| `DELETE` | `/api/v4/auth/obo_token/<token_id>/` | — | `{"success": bool}` (404 if not in `user.apps`) | `priv=[E]`, `audit=no` |
| `GET` | `/api/v4/auth/disable_otp/` | — | `{"success": true}` (clears `otp_sk` AND `security_tokens`) | `priv=[E]`, `audit=no` |
| `GET` | `/api/v4/auth/setup_otp/` | — | `{"qrcode": "<svg>", "otp_url": "otpauth://totp/...", "secret_key": "<b32>"}` (stores `temp_otp_sk` in Flask session; 400 if already set) | `priv=[E]`, `audit=no` |
| `GET` | `/api/v4/auth/validate_otp/<token>/` | Path `token`: 6-digit int | `{"success": bool}` (persists `temp_otp_sk` -> `user.otp_sk` on match) | `priv=[E]`, `audit=no` |
| `GET`, `POST` | `/api/v4/auth/login/` | JSON or form/query: `user`, `password`, `apikey`, `otp`, `webauthn_auth_resp`, `oauth_provider`, `oauth_token` | If `oauth_provider`: 302 redirect to OAuth IdP (`https://<host>/oauth/<provider>/`). Otherwise: `{"username", "privileges", "session_duration"}` + sets `session` cookie + `XSRF-TOKEN` cookie. Purges expired sessions in `KV_SESSION`. | `Public` |
| `GET` | `/api/v4/auth/logout/` | — | `{"success": true}` + deletes Redis session, clears Flask session, expires `XSRF-TOKEN` cookie | `priv=[R,W]`, `audit=no`, `XSRF=no` |
| `GET` | `/api/v4/auth/oauth/` | Query/form: `provider` + IdP callback params (`code`, `state`, etc.) | `{"avatar", "username", "oauth_token", "email_adr"}` (stores SHA256 token in 2-min `ExpiringSet`, handles `auto_create`/`auto_sync`/`app_provider`/`jwks_uri`/`user_groups`) | `Public` |
| `GET`, `POST` | `/api/v4/auth/get_reset_link/` | JSON/form: `{"email": "..."}` | `{"success": true}` (requires `signup.enabled`; sends email + stores 15m key in `reset_id_<sha256>`) | `Public` |
| `GET`, `POST` | `/api/v4/auth/reset_pwd/` | JSON/form: `{"reset_id", "password", "password_confirm"}` | `{"success": true}` (469 mismatch/weak password, 400 invalid key) | `Public` |
| `GET`, `POST` | `/api/v4/auth/signup/` | JSON/form: `{"user", "password", "password_confirm", "email"}` | `{"success": true}` (validates `^[a-z-]{3,}$` -> 460, password -> 469, email uniqueness & regex -> 466; sends email + stores 15m pending record in `signup_id_<sha256>`) | `Public` |
| `POST` | `/api/v4/auth/signup_validate/` | JSON/form: `{"registration_key": "..."}` | `{"success": true}` (creates `User` with dynamic classification) | `Public` |

### 4.4 `bundle` Blueprint (`/api/v4/bundle` — 2 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/bundle/<sid>/` | — | Streamed binary `<sid>.al_bundle` (`application/octet-stream`) | `priv=[R]` |
| `POST` | `/api/v4/bundle/` | Query: `min_classification` (default `UNRESTRICTED`), `allow_incomplete=true`; Raw body: bundle bytes (raw, CaRT, or base64) | `{"success": bool}` (409 if submission exists, 400 invalid c12n/bundle) | `priv=[W]`, `RO=no` |

### 4.5 `error` Blueprint (`/api/v4/error` — 2 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/error/<error_key>/` | — | Error document dict (403 if missing) | `priv=[R]` |
| `GET` | `/api/v4/error/list/` | `offset=0`, `rows=100`, `query="id:*"`, `sort="created desc"`, `use_archive=false`, `track_total_hits=false` | `{total, offset, rows, items: [Error]}` | `priv=[E]`, `type=[admin]` |

### 4.6 `file` Blueprint (`/api/v4/file` — 9 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/file/ascii/<sha256>/` | — | String with non-printable bytes replaced by `.` (10 MiB limit -> 403) | `priv=[R]` |
| `GET` | `/api/v4/file/download/<sha256>/` | `encoding` (`raw` or `cart`, default user's `download_encoding`), `name` (default `sha256`), `sid` (optional; validates file belongs to `sid`, merges submission metadata & max c12n into CaRT header) | Streamed binary file (`stream_file_response`). Rejects `raw` if `ALLOW_RAW_DOWNLOADS=False` (403). | `priv=[R]`, `XSRF=no` |
| `GET` | `/api/v4/file/hex/<sha256>/` | — | Hexdump string (`hexdump(data)`, 10 MiB limit -> 403) | `priv=[R]` |
| `GET` | `/api/v4/file/strings/<sha256>/` | `len="6"` (minimum string length) | Newline-joined ASCII + UTF-16 strings matching `[\x1f-\x7e]{len,}` (10 MiB limit -> 403) | `priv=[R]` |
| `GET` | `/api/v4/file/children/<sha256>/` | — | `[{"sha256", "name"}]` deduplicated across latest results per service | `priv=[R]` |
| `GET` | `/api/v4/file/info/<sha256>/` | — | File metadata document (`ascii`, `classification`, `entropy`, `hex`, `magic`, `md5`, `mime`, `seen`, `sha1`, `sha256`, `size`, `ssdeep`, `type`, etc.) | `priv=[R]` |
| `GET` | `/api/v4/file/result/<sha256>/` | — | `{file_info, results, alternates: {svc: [...]}, errors: [], parents, childrens, metadata, tags, attack_matrix, heuristics, signatures, file_viewer_only: true}` (parallel 4-thread query; formats results & raises `file_info.classification` to max seen) | `priv=[R]` |
| `GET` | `/api/v4/file/result/<sha256>/<service>/` | `all` (presence flag: 100 results vs 1 latest) | `{"file_info": File, "results": [FormattedResult]}` (searches archive too) | `priv=[R]` |
| `GET` | `/api/v4/file/score/<sha256>/` | — | `{"file_info": File, "score": int, "result_keys": [str]}` (sums latest result score per service) | `priv=[R]` |

### 4.7 `hash_search` Blueprint (`/api/v4/hash_search` — 2 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/hash_search/<file_hash>/` | `db` (`\|`-separated datasource names, default all), `max_timeout="2"` (float seconds) | `{source_name: {"error": str\|null, "items": [{confirmed, data, description, malicious}]}}` (400 if hash not MD5/SHA1/SHA256) | `priv=[R]` |
| `GET` | `/api/v4/hash_search/list_data_sources/` | — | Sorted list of enabled datasource names | `priv=[R]`, `audit=no` |

### 4.8 `help` Blueprint (`/api/v4/help` — 4 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/help/classification_definition/` | — | Parsed classification definition object (`CLASSIFICATION.get_parsed_classification_definition()`) | `priv=[E]`, `audit=no`, `XSRF=no` |
| `GET` | `/api/v4/help/configuration/` | — | Dict of 21 whitelisted config keys (`core.ingester.default_max_*`, `services.*`, `submission.*`, `ui.*`) with `services.categories` & `services.stages` expanded to `[[name, [svc_names]]]` | `priv=[E]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/help/constants/` | — | `{"max_priority", "priorities", "file_types": [[type, [accepting_services]]], "tag_types": [...]}` | `priv=[E]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/help/tos/` | — | Terms of Service markdown string (or `null`); exempt from ToS agreement gate | `priv=[E]`, `audit=no`, `XSRF=no` |

### 4.9 `heuristics` Blueprint (`/api/v4/heuristics` — 2 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/heuristics/<heuristic_id>/` | — | Heuristic object with live-refreshed `stats` (c12n checked) | `priv=[R]`, `RO=no` |
| `GET` | `/api/v4/heuristics/stats/` | — | `[{avg, classification, count, heur_id, first_hit, last_hit, max, min, name, sum}]` | `priv=[R]`, `RO=no` |

### 4.10 `ingest` Blueprint (`/api/v4/ingest` — 3 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/ingest/get_message/<notification_queue>/` | — | Single popped message dict (or `null`) from persistent Redis `NamedQueue("nq-<notification_queue>")` | `priv=[R]`, `RO=no` |
| `GET` | `/api/v4/ingest/get_message_list/<notification_queue>/` | — | List of all currently queued messages drained from `nq-<notification_queue>` | `priv=[R]`, `RO=no` |
| `POST` | `/api/v4/ingest/` | `multipart/form-data` (`json` part + `bin` file part) **OR** `application/json` (`sha256` or `url`, optional `name`, `metadata`, `params`, `generate_alert`, `notification_queue`, `notification_threshold`) | `{"ingest_id": "<uuid>"}`. Forces safe defaults (`deep_scan=False`, `priority=min(p, ingest_max_priority)`, `ignore_cache=False`, `ignore_filtering=False`, `type="INGEST"`, `max_extracted/supplementary` from ingester config, caps `ttl` to `max_dtl`). Decodes CaRT, validates c12n, uploads to filestore, freshens file doc, pushes to `NamedQueue("m-ingest")` & emits `SubmissionReceived`. | `priv=[W]`, `RO=no` |

### 4.11 `live` Blueprint (`/api/v4/live` — 4 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/live/get_message/<wq_id>/` | — | `{type: "timeout"\|"start"\|"stop"\|"cachekey"\|"cachekeyerr"\|"error", err_msg, status_code, msg}` popped non-blocking from `NamedQueue(wq_id)` | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/live/get_message_list/<wq_id>/` | — | List of all currently available watch queue messages drained from `NamedQueue(wq_id)` | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/live/outstanding_services/<sid>/` | — | `{service_name: remaining_file_count}` via `DispatchClient.outstanding_services(sid)` (c12n checked) | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/live/setup_watch_queue/<sid>/` | — | `{"wq_id": "<queue-id>"}` via `DispatchClient.setup_watch_queue(sid)` (404 if no dispatcher owns `sid`; c12n checked) | `priv=[W]`, `RO=no` |

### 4.12 `result` Blueprint (`/api/v4/result` — 3 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `POST` | `/api/v4/result/multiple_keys/` | JSON: `{"error": [keys], "result": [keys]}` | `{"error": {key: Error}, "result": {key: FormattedResult}}` (runs `format_result(..., build_hierarchy=True)` using each file's classification; omits inaccessible results) | `priv=[R]`, `audit=no` |
| `GET` | `/api/v4/result/error/<path:cache_key>/` | — | Error document (404 if missing) | `priv=[R]` |
| `GET` | `/api/v4/result/<path:cache_key>/` | — | Classification-sanitized Result document with `section_hierarchy` (404 missing, 403 inaccessible) | `priv=[R]` |

### 4.13 `safelist` Blueprint (`/api/v4/safelist` — 5 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `PUT`, `POST` | `/api/v4/safelist/` | JSON: Safelist entry (`type`: `file`\|`tag`\|`signature`, `hashes`, `sources`, `enabled`, `classification`, plus type-specific `file`/`tag`/`signature`) | `{"success": true, "op": "add"\|"update"}`. Computes deterministic hashes for `tag` (`"{type}: {value}"`) and `signature` (`"signature: {name}"`). Users may only add `type="user"` source matching their own `uname`; `type="external"` requires `signature_importer`. Uses Redis `Lock(f'add_or_update-safelist-{qhash}', 30)`. | `priv=[W]`, `type=[user,signature_importer]`, `RO=no` |
| `POST`, `PUT` | `/api/v4/safelist/add_update_many/` | JSON: `[SafelistEntry, ...]` | `{"success": count, "errors": [...]}` (bulk merge + upsert) | `priv=[W]`, `type=[signature_importer]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/safelist/<qhash>/` | Path `qhash`: 32, 40, or 64 chars | Safelist document if accessible (400 bad len, 404 not found/inaccessible) | `priv=[R]` |
| `PUT` | `/api/v4/safelist/enable/<qhash>/` | JSON body: `true` or `false` | `{"success": bool}` (in-handler check requires `admin` or `signature_manager`, else 403) | `priv=[E]`, `RO=no` |
| `DELETE` | `/api/v4/safelist/<qhash>/` | — | `{"success": bool}`. `admin`/`signature_manager` deletes whole doc; regular `user` strips only their own source (deleting doc if no sources remain). | `priv=[E]`, `RO=no` |

### 4.14 `search` Blueprint (`/api/v4/search` — 6 routes)

Valid `bucket` values in `BUCKET_MAP` (default sort in parentheses):
`alert` (`reporting_ts desc`), `file` (`seen.last desc`), `heuristic` (`heur_id asc`), `result` (`created desc`), `signature` (`type asc`), `submission` (`times.submitted desc`), `safelist` (`added desc`), `workflow` (`last_seen desc`).
*(All queries automatically inject `access_control=user['access_control']`.)*

| Method(s) | Path | Query (GET) / JSON Body (POST) | Response | Auth / Flags |
|---|---|---|---|---|
| `GET`, `POST` | `/api/v4/search/<bucket>/` | `query` (required), `offset`, `rows`, `sort`, `fl`, `timeout`, `deep_paging_id`, `track_total_hits`, `filters` (list/repeatable), `use_archive` | `{total, offset, rows, next_deep_paging_id?, items: [...]}` | `priv=[R]` |
| `GET`, `POST` | `/api/v4/search/grouped/<bucket>/<group_field>/` | `group_sort`, `limit`, `query`, `offset`, `rows`, `sort`, `fl`, `timeout`, `filters` | `{total, offset, rows, items: [{value, total, items}]}` | `priv=[R]` |
| `GET` | `/api/v4/search/fields/<bucket>/` | `bucket` = valid bucket, `"ALL"`, or (for `admin`) any attribute on `STORAGE` | `{field_name: {indexed, stored, type, list, default}}` (or `{bucket: {...}}` for `ALL`) | `priv=[R]` |
| `GET`, `POST` | `/api/v4/search/facet/<bucket>/<field>/` | `query`, `mincount`, `filters` | `{field_value: count}` (validates `field` exists in bucket) | `priv=[R]` |
| `GET`, `POST` | `/api/v4/search/histogram/<bucket>/<field>/` | `query`, `mincount`, `filters`, `start`, `end`, `gap` (defaults: int `0`/`2000`/`100`; date `now-1d`/`now`/`+1h`; rejects non-int/date fields) | `{bucket_key: count}` | `priv=[R]` |
| `GET`, `POST` | `/api/v4/search/stats/<bucket>/<int_field>/` | `query`, `filters` (requires `integer` or `float` field) | `{count, min, max, avg, sum}` | `priv=[R]` |

### 4.15 `service` Blueprint (`/api/v4/service` — 11 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `PUT` | `/api/v4/service/` | Raw body: YAML `service_manifest.yml` (supports `$SERVICE_TAG` substitution via `get_latest_tag_for_service`) | `{"service_name": str, "new_heuristics": [heur_ids]}` (saves versioned `service` doc, initial `service_delta`, bulk-upserts heuristics prefixed `<SERVICE>.<id>`) | `priv=[E]`, `type=[admin]`, `RO=no` |
| `GET` | `/api/v4/service/backup/` | — | File download `<fqdn>_service_backup.yml` (YAML dump of all `service_delta` + `service` versions) | `priv=[E]`, `type=[admin]`, `audit=no`, `RO=no` |
| `PUT`, `POST` | `/api/v4/service/restore/` | Raw body: YAML backup (must match `backup["server"] == config.ui.fqdn`) | `{"success": true}` (restores versions + deltas, syncs removed/changed signature sources) | `priv=[E]`, `type=[admin]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/service/updates/` | — | `{svc_name: {auth, image, latest_tag, update_available, updating}}` from Redis hashes `service-tags` & `container-update` | `priv=[E]`, `type=[admin]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/service/constants/` | — | `{"stages": [...], "categories": [...]}` | `priv=[R]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/service/versions/<servicename>/` | — | Descending sorted list of installed version strings (404 if unknown) | `priv=[E]`, `type=[admin]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/service/<servicename>/` | `version` (optional) | Full merged service config (`get_service_with_delta`) | `priv=[E]`, `type=[admin]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/service/all/` | — | `[{accepts, category, description, enabled, name, rejects, stage, version}]` | `priv=[R]`, `audit=no`, `RO=no` |
| `DELETE` | `/api/v4/service/<servicename>/` | — | `{"success": bool}` (deletes `service_delta`, all `service` versions, and heuristics `<SERVICENAME>*`) | `priv=[E]`, `type=[admin]`, `RO=no` |
| `POST` | `/api/v4/service/<servicename>/` | JSON: full service config (with `version`) | `{"success": bool, "removed_sources": {src: deleted_sig_count}}` (locks `docker_config.image`, stores recursive delta, syncs sources) | `priv=[E]`, `type=[admin]`, `RO=no` |
| `PUT` | `/api/v4/service/update/` | JSON: `{"name": str, "update_data": {"latest_tag": str, ...}}` | `{"success": true, "status": "updated"\|"updating"}` (switches version immediately if already in datastore, else writes to Redis `container-update` hash) | `priv=[E]`, `type=[admin]`, `audit=no`, `RO=no` |

### 4.16 `signature` Blueprint (`/api/v4/signature` — 12 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `POST`, `PUT` | `/api/v4/signature/add_update/` | Query: `dedup_name=true`; JSON: Signature object (`type`, `source`, `name`, `data`, optional `signature_id`) | `{"success": bool, "id": "<type>_<source>_<sig_id>"}` (preserves existing `status` unless newly `DISABLED`, preserves `state_change_*` & `stats`) | `priv=[W]`, `type=[signature_importer]`, `audit=no`, `RO=no` |
| `POST`, `PUT` | `/api/v4/signature/add_update_many/` | Query: `source` (req), `sig_type` (req), `dedup_name=true`; JSON: `[Signature, ...]` | `{"success": count, "errors": [...], "skipped": [ids]}` | `priv=[W]`, `type=[signature_importer]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/signature/change_status/<sid>/<status>/` | Path `status`: in `DEPLOYED_STATUSES + DRAFT_STATUSES` (`DEPLOYED`, `NOISY`, `DISABLED`, `STAGING`, `TESTING`) | `{"success": bool}`. State rules: `STALE` (`INVALID`) can only transition to `DRAFT`; `DEPLOYED` cannot go back to `DRAFT`; deploying disables older conflicting active revisions with same `signature_id`. Resets `service-updates` in Redis. | `priv=[W]`, `type=[admin,signature_manager]`, `RO=no` |
| `DELETE` | `/api/v4/signature/<sid>/` | — | `{"success": bool}` (c12n checked; resets `service-updates`) | `priv=[W]`, `type=[admin,signature_manager]`, `RO=no` |
| `GET` | `/api/v4/signature/download/` | `query="status:DEPLOYED"` | `application/zip` (`al_signatures_<hash7>.zip`) containing `<type>/<source>` files ordered by `order`; cached 24h in `cachestore('signatures')` keyed by `sha256(query.access.last_modified)` with Redis lock | `priv=[R]`, `type=[signature_importer,user]`, `XSRF=no`, `RO=no` |
| `GET` | `/api/v4/signature/<sid>/` | — | Signature object with live-refreshed `stats` (c12n checked) | `priv=[R]`, `RO=no` |
| `GET` | `/api/v4/signature/stats/` | — | `[{avg, classification, count, first_hit, id, last_hit, max, min, name, source, sum, type}]` | `priv=[R]`, `RO=no` |
| `GET` | `/api/v4/signature/update_available/` | `type="*"`, `last_update="1970-01-01T00:00:00.000000Z"` | `{"update_available": bool}` | `priv=[R]`, `type=[signature_importer,user]`, `RO=no` |
| `GET` | `/api/v4/signature/sources/` | — | `{service_name: [Source, ...]}` for services with `generates_signatures=True` | `priv=[R]`, `type=[admin,signature_manager]`, `audit=no`, `RO=no` |
| `PUT` | `/api/v4/signature/sources/<service>/` | JSON: Source config (`name`, `uri`, `username`, `password`, `header`, `private_key`, `pattern`, `default_classification`, ...) | `{"success": bool}` (sanitizes `name`, appends `\n` to `private_key`, saves to `service_delta`, resets `service-updates`) | `priv=[W]`, `type=[admin,signature_manager]`, `audit=no`, `RO=no` |
| `POST` | `/api/v4/signature/sources/<service>/<name>/` | JSON: Updated Source config (`name` immutable) | `{"success": bool}` (propagates `default_classification` changes to existing signatures via `update_by_query`) | `priv=[W]`, `type=[admin,signature_manager]`, `audit=no`, `RO=no` |
| `DELETE` | `/api/v4/signature/sources/<service>/<path:name>/` | — | `{"success": bool}` (removes source from `service_delta` + deletes all signatures for `type`+`source` + resets `service-updates`) | `priv=[W]`, `type=[admin,signature_manager]`, `audit=no`, `RO=no` |

### 4.17 `submission` Blueprint (`/api/v4/submission` — 11 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `DELETE` | `/api/v4/submission/<sid>/` | — | `{"success": true}` (requires c12n access AND (`submitter == user.uname` OR `admin`); deletes tree + filestore via `delete_submission_tree_bulk`) | `priv=[W]`, `RO=no` |
| `GET`, `POST` | `/api/v4/submission/<sid>/file/<sha256>/` | POST JSON (when `state != "completed"`): `{"extra_result_keys": [], "extra_error_keys": []}` | `{file_info, results, errors, metadata, tags: {type: [(val, h_type, safelisted)]}, attack_matrix, heuristics, signatures}` (404 with `missing: true` if file absent) | `priv=[R]` |
| `GET` | `/api/v4/submission/tree/<sid>/` | — | `{tree: {sha256: {name, score, children, ...}}, classification, filtered, partial}` (`get_or_create_file_tree`) | `priv=[R]` |
| `GET` | `/api/v4/submission/full/<sid>/` | — | Full hydrated submission dict: `file_tree`, `file_infos`, `missing_file_keys`, `results` (dict keyed by result key, sanitized), `missing_result_keys`, `errors` (dict), `missing_error_keys`; retries missing keys up to 10x with backoff `2**(retry-7)` | `priv=[R]` |
| `GET` | `/api/v4/submission/<sid>/` | — | Raw submission document (with key lists `results`/`errors`; c12n checked) | `priv=[R]` |
| `GET` | `/api/v4/submission/summary/<sid>/` | — | `{map, tags: {behavior, attribution, ioc}, attack_matrix, heuristics, classification, filtered, partial}` (cached in `submission_summary` when completed & non-partial) | `priv=[R]` |
| `GET` | `/api/v4/submission/is_completed/<sid>/` | — | Boolean (`data["state"] == "completed"`; 404 if missing; note: no c12n check on boolean) | `priv=[R]`, `audit=no` |
| `GET` | `/api/v4/submission/list/group/<group>/` | `offset=0`, `rows=100`, `query` (filter), `use_archive=false`, `track_total_hits=false` | Paginated search (`group == "ALL"` -> `"id:*"`, else `params.groups:<group>`) sorted `times.submitted desc` | `priv=[R]` |
| `GET` | `/api/v4/submission/list/user/<username>/` | Same as `/list/group/` | Paginated search `params.submitter:<username>` (404 if user unknown; Note: `@api_login` username guard enforces self or `admin`!) | `priv=[R]` |
| `GET` | `/api/v4/submission/report/<submission_id>/` | — | Printable report dict (`file_tree`, `file_info`, `important_files`, `attack_matrix`, `heuristics`, `tags: {behaviors, attributions, indicators_of_compromise}`, `report_filtered`, `report_partial`, `params.services.errors`). Returns **425** if `state != "completed"`. | `priv=[E]`, `audit=no`, `XSRF=no` |
| `PUT` | `/api/v4/submission/verdict/<submission_id>/<verdict>/` | Path `verdict`: `malicious` or `non_malicious` | `{"success": bool}` (updates submission AND propagates to all alerts with `sid:<submission_id>`) | `priv=[E]`, `audit=no`, `XSRF=no` |

### 4.18 `submit` Blueprint (`/api/v4/submit` — 3 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/submit/dynamic/<sha256>/` | `copy_sid` (optional), `name` (optional) | Created `Submission` object. Enforces `submission_quota` (503). Appends `"Dynamic Analysis"` to `services.selected`. | `priv=[W]`, `RO=no` |
| `GET` | `/api/v4/submit/resubmit/<sid>/` | — | Created `Submission` object copying `files`, `metadata`, `params` from `sid`. Enforces `submission_quota`. | `priv=[W]`, `RO=no` |
| `POST` | `/api/v4/submit/` | `multipart/form-data` (`json` + `bin`) **OR** `application/json` (`sha256` or `url`, optional `name`, `metadata`, `params`, `ui_params`) | Created `Submission` object via `SubmissionClient.submit(...)` + emits `SubmissionReceived`. Enforces `submission_quota`, `max_dtl`, user c12n, `allow_url_submissions`, SSRF-checked `safe_download`. | `priv=[W]`, `audit=no`, `RO=no` |

### 4.19 `system` Blueprint (`/api/v4/system` — 5 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/system/system_message/` | — | `{title, user, severity, message}` or `null` (from Redis `UI_MESSAGING`) | `priv=[R]`, `type=[admin]` |
| `PUT`, `POST` | `/api/v4/system/system_message/` | JSON: `{severity, message, title?}` | `{"success": true}` (stamps `user = current_user.uname`) | `priv=[W]`, `type=[admin]` |
| `DELETE` | `/api/v4/system/system_message/` | — | `{"success": true}` | `priv=[W]`, `type=[admin]` |
| `GET` | `/api/v4/system/tag_safelist/` | — | YAML string (from `cachestore('system')`, fallback to `forge.get_tag_safelist_data()`) | `priv=[R]`, `type=[admin]` |
| `PUT` | `/api/v4/system/tag_safelist/` | JSON string containing YAML (`match` & `regex` maps of valid `Tagging.flat_fields()` -> list of strings) | `{"success": true}` (saves to `cachestore('system')` with 100y TTL) | `priv=[W]`, `type=[admin]`, `RO=no` |

### 4.20 `ui` Blueprint (`/api/v4/ui` — 3 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/ui/flowjs/` | Query (all req): `flowChunkNumber`, `flowChunkSize`, `flowTotalSize`, `flowFilename`, `flowTotalChunks`, `flowIdentifier`, `flowCurrentChunkSize` | `200 {"exist": true}` or `204 {"exist": false, "msg": ...}` (412 if missing args) | `priv=[E]`, `audit=no`, `XSRF=no`, `RO=no` |
| `POST` | `/api/v4/ui/flowjs/` | Form (all req): same 7 + `flowRelativePath` + multipart `file` | `{"success": true, "completed": bool}`. On final chunk, concatenates all parts into `ui_sid` in `cachestore('flowjs')` and deletes part keys. | `priv=[E]`, `audit=no`, `XSRF=no`, `RO=no` |
| `POST` | `/api/v4/ui/start/<ui_sid>/` | JSON: UI settings object (`filename`, `classification`, `description`, `services`, `service_spec`, `ttl`, ...) | `{"started": true, "sid": "<sid>"}`. Auto-detects CaRT AL bundle (`meta.al.type == 'archive/bundle/al'`) and calls `import_bundle`; otherwise submits via `SubmissionClient` + emits `SubmissionReceived`. Enforces `submission_quota` & c12n. | `priv=[E]`, `audit=no`, `RO=no` |

### 4.21 `user` Blueprint (`/api/v4/user` — 16 routes)

> Note: Routes with `<username>` are subject to `@api_login`'s automatic `username_key='username'` guard: non-admin users may only pass their own `uname`, `"__global__"`, `"__workflow__"`, or `"__current__"` (case-insensitive); otherwise 403.

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/user/whoami/` | — | `{username, name, email, avatar, classification, groups, is_active, is_admin, roles, agrees_with_tos, c12nDef, configuration: {auth, submission, system, ui}, indexes, settings, system_message?}` (exempt from ToS gate) | `priv=[R]` |
| `GET` | `/api/v4/user/list/` | `offset=0`, `rows=100`, `query="id:*"`, `sort="id asc"` | Paginated user search result | `priv=[E]`, `type=[admin]`, `audit=no` |
| `PUT` | `/api/v4/user/<username>/` | JSON: User object (optional `new_pass`, `avatar`) | `{"success": true}` (412 if `{`/`}` in username, 469 weak password, 400 exists) | `priv=[E]`, `type=[admin]` |
| `GET` | `/api/v4/user/<username>/` | `load_avatar` (presence flag) | Sanitized user doc (`2fa_enabled`, `apikeys` names only, `has_password`, `security_tokens` names only, `security_token_enabled`, optional `avatar`) | `priv=[R]`, `audit=no` |
| `POST` | `/api/v4/user/<username>/` | JSON: User object (optional `new_pass`, `avatar`) | `{"success": bool}`. Non-admins may only modify `name`, `avatar`, `groups`, `password` (else 403). Sends activation emails & rolls back on SMTP failure if `tos_lockout` user is reactivated. | `priv=[E]` |
| `DELETE` | `/api/v4/user/<username>/` | — | `{"success": bool}` (deletes `user`, `user_avatar`, `user_favorites`, `user_settings`) | `priv=[E]`, `type=[admin]` |
| `GET` | `/api/v4/user/avatar/<username>/` | — | Base64 data URI string (404 if none) | `priv=[R]`, `audit=no` |
| `POST` | `/api/v4/user/avatar/<username>/` | Raw string body (`data:image/<fmt>;base64,...`) or empty to delete | `{"success": true}` (strictly self-only, even for admins!) | `priv=[E]`, `audit=no` |
| `GET` | `/api/v4/user/favorites/<username>/` | — | `{alert: [], search: [], signature: [], submission: [], error: []}` (filters by `fav['classification']` if `__global__` or other user) | `priv=[R]`, `audit=no` |
| `POST` | `/api/v4/user/favorites/<username>/` | JSON: `{alert?, search?, signature?, submission?, error?}` | `{"success": bool}` | `priv=[E]`, `audit=no` |
| `PUT` | `/api/v4/user/favorites/<username>/<favorite_type>/` | Path `favorite_type` in `{alert, search, submission, signature, error}`; JSON: `{name, query, ...}` | `{"success": bool}` (stamps `created_by`) | `priv=[E]`, `audit=no` |
| `DELETE` | `/api/v4/user/favorites/<username>/<favorite_type>/` | JSON body: `"name_of_favorite"` | `{"success": bool}` (404 if not found) | `priv=[E]` |
| `GET` | `/api/v4/user/settings/<username>/` | — | User settings dict with hydrated `services` & `service_spec` arrays | `priv=[R,W]`, `audit=no` |
| `POST` | `/api/v4/user/settings/<username>/` | JSON: User settings dict | `{"success": bool}` (simplifies `service_spec` & `services` before saving) | `priv=[E]` |
| `GET` | `/api/v4/user/submission_params/<username>/` | Supports `__CURRENT__` | Flattened `SubmissionParams` ready for `/api/v4/submit/` | `priv=[R,W]`, `audit=no` |
| `GET` | `/api/v4/user/tos/<username>/` | — | `{"success": true}`. Self-only; sets `agrees_with_tos=now_as_iso()`; if `tos_lockout`, sets `is_active=False` & emails `tos_lockout_notify`. Exempt from ToS gate. | `priv=[E]` |

### 4.22 `webauthn` Blueprint (`/api/v4/webauthn` — 4 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `GET` | `/api/v4/webauthn/authenticate/begin/<username>/` | — | `list[int]` (CBOR-encoded FIDO2 `auth_data`); stores `state` in Flask session | `Public` |
| `POST` | `/api/v4/webauthn/register/begin/` | — | `list[int]` (CBOR-encoded FIDO2 `registration_data`); requires `user.otp_sk` already set (else 403); stores `state` in Flask session | `priv=[E]`, `audit=no` |
| `POST` | `/api/v4/webauthn/register/complete/<name>/` | JSON: `list[int]` (CBOR-encoded `{clientDataJSON, attestationObject}`) | `{"success": bool}` (saves websafe base64 `credential_data` under `user.security_tokens[name]`) | `priv=[E]`, `audit=no` |
| `GET` | `/api/v4/webauthn/remove/<name>/` | — | `{"success": bool}` | `priv=[E]`, `audit=no` |

### 4.23 `workflow` Blueprint (`/api/v4/workflow` — 5 routes)

| Method(s) | Path | Query / Body | Response | Auth / Flags |
|---|---|---|---|---|
| `PUT` | `/api/v4/workflow/` | JSON: `{name, query, classification, labels, priority, status}` | `{"success": bool, "workflow_id": "<uuid>"}` (validates `query` via `STORAGE.alert.search(query, rows=0)`) | `priv=[E]`, `RO=no` |
| `POST` | `/api/v4/workflow/<workflow_id>/` | JSON: Updated workflow fields | `{"success": bool}` (validates query, updates `edited_by`/`last_edit`; 404 if missing) | `priv=[E]`, `RO=no` |
| `GET` | `/api/v4/workflow/<workflow_id>/` | — | Workflow document (c12n checked) | `priv=[R]`, `audit=no`, `RO=no` |
| `GET` | `/api/v4/workflow/labels/` | — | `["LABEL1", ...]` (faceted over accessible workflows) | `priv=[R]`, `audit=no`, `RO=no` |
| `DELETE` | `/api/v4/workflow/<workflow_id>/` | — | `{"success": bool}` (404 if missing) | `priv=[E]`, `audit=no`, `RO=no` |

### 4.24 Post-4.1 Extension Blueprints Referenced by `assemblyline-mcp` (Recommended for Gantry)
While absent from the pinned `assemblyline-ui` commit (`3457f62`), `assemblyline-mcp` (and newer `assemblyline_client`) call or reference:
- **`badlist`** (`/api/v4/badlist/`): Symmetric to `safelist` (`GET /<qhash>/`, `PUT/POST /`, `POST /add_update_many/`, `PUT /enable/<qhash>/`, `DELETE /<qhash>/`) plus `badlist` bucket in `search`.
- **`file/code_summary`** (`GET /api/v4/file/code_summary/<sha256>/`): AI code analysis endpoint called by MCP `file_ai_code_analysis`.
- **`ontology`** (`GET /api/v4/ontology/{alert,submission,file}/<id>/`): Returns NDJSON (newline-delimited JSON) ontology records (referenced in commented-out MCP tools).
- **`archive` / `retrohunt` / standalone `apikey`**: Newer AL 4.4+ features; Gantry should reserve route prefixes `/api/v4/archive/`, `/api/v4/retrohunt/`, `/api/v4/apikey/` for parity as needed.

---

## 5. Authentication, RBAC, Quotas, Audit & Classification Enforcement

### 5.1 Request Authentication Pipeline (`api/base.py:api_login` & `security/authenticator.py`)

Every protected endpoint executes the following exact sequence:

```
Request
  │
  ├─ 1. Read-Only Gate: if not allow_readonly and config.ui.read_only -> 403
  │
  ├─ 2. Primary Auth Resolution (get_logged_in_user):
  │    ├─ (a) Stateless API Key Headers: X-USER + X-APIKEY ("<name>:<password>")
  │    │      -> validate_apikey() (bcrypt verify against user.apikeys[name])
  │    │      -> check required_priv ∩ key.acl != ∅ (else 403)
  │    │      -> bypasses session cookie & XSRF check!
  │    │
  │    └─ (b) Session Cookie ("session" signed Flask cookie -> session_id)
  │           -> Redis KV_SESSION.get(session_id) (missing or expire_at < now -> 401)
  │           -> Sliding renewal: expire_at = now + duration; KV_SESSION.set(...)
  │           -> Optional IP check (X-Forwarded-For / remote_addr == session.ip) -> 401
  │           -> Optional User-Agent check == session.user_agent -> 401
  │           -> extra_session_checks:
  │              - required_priv ∩ session.privileges != ∅ (else 403)
  │              - If "E" in session.privileges AND check_xsrf_token:
  │                header X-XSRF-TOKEN (or query param XSRF_TOKEN) == session.xsrf_token (else 403)
  │
  ├─ 3. Optional OBO Impersonation (Authorization: Bearer <JWT>):
  │    -> Parse unverified JWT header: {token_id, user, alg="HS256"}
  │    -> Verify HS256 signature with secret = sha256(f"{SECRET_KEY}_{token_id}").hexdigest()
  │    -> Load target_user = STORAGE.user.get(headers['user']) (404 if missing)
  │    -> Verify target_user.apps[token_id] == decoded AND target_token.client_id == logged_in_uname (else 403)
  │    -> Verify required_priv ∩ SCOPES[decoded.scope] != ∅ (r->[R], w->[W], rw->[R,W])
  │    -> Swap logged_in_uname = headers['user']; record impersonator
  │
  ├─ 4. User Hydration (helper/user.py:login):
  │    -> Load user doc (401 if missing); require user.is_active == True (else 403)
  │    -> Compute user['access_control'] Lucene query string
  │    -> Strip sensitive fields (otp_sk, password) & attach capability flags
  │
  ├─ 5. Terms of Service Gate:
  │    -> If config.ui.tos is not None AND not user.agrees_with_tos
  │       AND path not in {/api/v4/help/tos/, /api/v4/user/whoami/, /api/v4/user/tos/<uname>/, /api/v4/auth/logout/}
  │       -> 403
  │
  ├─ 6. Role Gate (test_require_type):
  │    -> require_type ∩ user.type != ∅ (else 403)
  │
  ├─ 7. Username Path Guard:
  │    -> If route has <username> (username_key): must equal user.uname, "__global__",
  │       "__workflow__", "__current__" (case-insensitive), or "admin" in user.type (else 403)
  │
  ├─ 8. Audit Log (if self.audit and AUDIT and any arg/kwarg/query/json key in AUDIT_KW_TARGET)
  │
  └─ 9. Concurrent API Quota Gate:
       -> QUOTA_TRACKER.begin(uname, user.api_quota [default 10])
       -> If exceeded & config.ui.enforce_quota -> 503
       -> Released in make_api_response / stream_*_response
```

### 5.2 Login & Multi-Factor Authentication (`default_authenticator`)
1. **Bruteforce Lockout**: Redis `NamedQueue(f"ui-failed-{uname}", ttl=config.auth.internal.failure_ttl)`. If `length() >= config.auth.internal.max_failures`, immediately raises `AuthenticationException`. Every failed login pushes `{remote_addr, host, full_path}` to the queue.
2. **Method Precedence**:
   1. **API Key** (`validate_apikey`): No 2FA challenge; returns key's `acl` (`["R"]`, `["W"]`, `["R","W"]`, or `["R","W","E"]`).
   2. **OAuth Token** (`validate_oauth`): Checks 2-minute Redis `ExpiringSet(f"oauth_token_{uname}")`; grants `["R","W","E"]`.
   3. **LDAP** (`validate_ldapuser`): LDAPv3 bind (`BasicLDAPWrapper`, 300s in-memory cache). Maps group DNs (`admin_dn`, `signature_manager_dn`, `signature_importer_dn`) -> `user.type` and `classification_mappings` -> `user.classification` (+ dynamic email domain group). Auto-creates/syncs user & avatar. Falls through to internal auth if LDAP login fails and `config.auth.internal.enabled`. Grants `["R","W","E"]`.
   4. **Internal User/Pass** (`validate_userpass`): `passlib.hash.bcrypt.verify(password, user.password)`. Grants `["R","W","E"]`.
3. **2FA (`validate_2fa`, skipped for API key)**:
   - **WebAuthn / FIDO2**: If `config.auth.allow_security_tokens` and `user.security_tokens` non-empty, decodes CBOR `webauthn_auth_resp` (`credentialId`, `clientDataJSON`, `authenticatorData`, `signature`) and verifies with `U2FFido2Server.authenticate_complete(state, credentials, ...)`.
   - **TOTP**: If `config.auth.allow_2fa` and `user.otp_sk` set, verifies RFC 6238 TOTP (HMAC-SHA1, 30s window, 6 digits, 25-byte base32 secret; note: upstream checks exact current 30s bucket only with zero clock-skew tolerance — Gantry should consider ±1 step tolerance behind a config flag).
   - Either valid WebAuthn **or** valid TOTP satisfies 2FA when both are enabled.
4. **Password Policy** (`assemblyline/common/security.py`):
   - Bcrypt hashing (`passlib.hash.bcrypt`).
   - Defaults: `min_length=12`, `lower=True`, `upper=True`, `number=False`, `special=False`.

### 5.3 Session & XSRF Mechanics
- **Redis storage**: Hash `"flask_sessions"` (`KV_SESSION`) in non-persistent Redis.
- **Session ID**: `sha512(str(current_session)).hexdigest()` stored inside Flask's HMAC-signed cookie (`session`).
- **Session Payload**: `{duration, ip, privileges, time, user_agent, username, xsrf_token, expire_at}`.
- **Sliding TTL**: Every authenticated API request updates `expire_at = now() + duration` and writes back to Redis.
- **XSRF**: Cookie `XSRF-TOKEN` (readable by JS) is set on login; for any session containing `"E"` privilege, every endpoint with `check_xsrf_token=True` requires matching `X-XSRF-TOKEN` header or `XSRF_TOKEN` query parameter.

### 5.4 RBAC Matrix

#### User Types (`USER_TYPES`) vs Privileges (`ACL`)
- **`USER_TYPES`**:
  - `user` (default): Standard analyst — alerts, submissions, files, results, search, workflows, safelist (own sources), self-account settings/API keys/2FA.
  - `admin`: System management — `/api/site_map/`, `/error/list/`, `/service/*` (CRUD, backup/restore, updates), `/system/*` (banner, tag safelist), `/user/list/`, `/user/<other>` CRUD, `/signature/change_status`, `/signature/<sid>` DELETE, `/signature/sources/*`, `/safelist/enable`, `/safelist/<qhash>` full DELETE, delete any submission, cross-user path access.
  - `signature_manager`: Signature lifecycle & source management — `/signature/change_status`, `/signature/<sid>` DELETE, `/signature/sources/*`, `/safelist/enable`, `/safelist/<qhash>` full DELETE.
  - `signature_importer`: Machine/updater accounts — `/signature/add_update/`, `/signature/add_update_many/`, `/signature/download/`, `/signature/update_available/`, `/safelist/` (with `type="external"` sources), `/safelist/add_update_many/`.
- **Privilege Levels (`ACL`)**:
  - `R` (Read): Read-only API keys (`READ`, `READ_WRITE`, `EXTENDED`) and browser sessions.
  - `W` (Write): Write API keys (`WRITE`, `READ_WRITE`, `EXTENDED`) and browser sessions.
  - `E` (Extended): Browser sessions (`userpass`/`LDAP`/`OAuth`) and `EXTENDED` API keys (only if `config.auth.allow_extended_apikeys=True`). Required for sensitive/interactive endpoints (alert stats/related/verdict, API key/OTP/WebAuthn/OBO management, user/service/workflow admin, Flow.js UI endpoints).

### 5.5 Classification Enforcement (Queries & Responses)

1. **Lucene Query Filter (`helper/user.py:add_access_control`)**:
   Every search/facet/histogram/stats/batch-update passes `access_control=user['access_control']`:
   ```lucene
   (__access_grp2__:__EMPTY__ OR __access_grp2__:"<G2_1>" OR ...) AND
   (__access_grp1__:__EMPTY__ OR __access_grp1__:"<G1_1>" OR ...) AND
   -(__access_req__:"<MISSING_REQ_1>" OR ...) AND
   __access_lvl__:[0 TO <USER_LVL>]
   ```
   Where `__access_grp1__`, `__access_grp2__`, `__access_req__`, `__access_lvl__` are derived by `Classification.get_access_control_parts(user.classification, user_classification=True)`. Missing required markings are negated with `-(...)`.

2. **Point-Lookup Access Checks**:
   Every direct GET/POST/PUT/DELETE on `alert`, `submission`, `file`, `result`, `heuristic`, `signature`, `safelist`, `workflow`, `bundle`, `live`, `submit`, and `user/favorites` verifies:
   ```python
   Classification.is_accessible(user['classification'], document['classification'])
   ```
   returning `403` (or `404` for `safelist/<qhash>`) on failure.

3. **Result Sanitization (`helper/result.py:format_result` & `filter_sections`)**:
   - Rejects entire result (`None` -> 403 or omitted) if `min_classification` (file's classification) is inaccessible.
   - Filters `result.sections` keeping only sections accessible to `user['classification']`.
   - Raises each kept section's classification to `max(section['classification'], min_classification)` and tracks `max_classification`.
   - Parses JSON string `body` into structured JSON for `body_format` in `{"GRAPH_DATA", "URL", "JSON", "KEY_VALUE"}`.
   - Flattens `section['tags']` into list format and appends `safelisted_tags` marked `safelisted=True`.
   - **Redaction notice**: If any section was dropped, inserts at index `0` an `UNRESTRICTED` `TEXT` section titled `"WARNING: Service sections have been sanitized"`.
   - Filters `response.extracted` and `response.supplementary` file lists by classification.
   - Sets top-level `r['classification'] = max(max_classification, min_classification)`.
   - Optionally computes `section_hierarchy` tree from flat section `depth` values.

4. **Dynamic Classification**:
   When `Classification.dynamic_groups` is enabled, `get_dynamic_classification(c12n, email)` unions `f"{UNRESTRICTED}//{email.split('@')[1].upper()}"` into the user's classification during LDAP sync, OAuth sync, signup validation, and user creation/edit.

### 5.6 Quotas & Audit Logging
- **API Concurrency Quota**: `UserQuotaTracker('quota', timeout=120s)` in non-persistent Redis; default `user.api_quota = 10`.
- **Submission Concurrency Quota**: `UserQuotaTracker('submissions', timeout=3600s)` in persistent Redis; default `user.submission_quota = 5`. Decremented in `finally` block if submission fails before enqueueing; decremented by Dispatcher on completion.
- **Audit Logging**: Logged to `assemblyline.ui.audit` as `<user> [<c12n>] :: <func>(k=v, ...)` (or `<impersonator> on behalf of <user>`) whenever `AUDIT` is enabled and at least one parameter matches `AUDIT_KW_TARGET`:
  `sid, sha256, copy_sid, filter, query, username, group, rev, wq_id, bucket, cache_key, alert_key, alert_id, url, q, fq, file_hash, heuristic_id, error_key, mac, vm_type, vm_name, config_name, servicename, vm`.

---

## 6. Real-Time Streaming (Socket.IO) & Axum WebSocket Mapping

### 6.1 Upstream Socket.IO Server Architecture (`socketsrv.py` & `sio/`)
Runs as a separate single-worker gevent-websocket process on port `5002`.

#### Connection Auth (`sio/base.py:SecureNamespace`)
- On `connect`: reads Flask `session` cookie -> `session_id` -> Redis `KV_SESSION.get(session_id)`.
- Validates `config.ui.validate_session_ip` and `config.ui.validate_session_useragent`.
- Loads `user.classification` from `datastore.user.get(uname)`.
- Stores `self.connections[request.sid] = {uname, display, classification, ip, sid}` under `RLock`.
- **Note**: On auth failure, `on_connect` logs a warning and returns without adding to `self.connections`; subsequent events decorated with `@authenticated_only` call `disconnect()`.

#### Complete Namespace, Room & Event Catalog

| Namespace | Client -> Server Event | Client Payload | Room Joined | Server -> Client Events | Backing Redis Source | Classification Filtered? |
|---|---|---|---|---|---|---|
| `/alerts` | `alert` | Arbitrary ack data (echoed back) | `user_info['sid']` | `monitoring` (echo), `AlertCreated`, `AlertUpdated` | `CommsQueue('alerts')` (Pub/Sub; per-client task) | **Yes** (`alert.classification`) + Audit log |
| `/submissions` | `monitor` | Arbitrary ack data (echoed back) | `user_info['sid']` | `monitoring` (echo), `SubmissionReceived`, `SubmissionIngested`, `SubmissionStarted`, `SubmissionCompleted` *(+ `SubmissionQueued` in test)* | `CommsQueue('submissions')` (Pub/Sub; per-client task) | **Yes** (`submission.classification`) + Audit log |
| `/live_submission` | `listen` | `{"wq_id": "<watch_queue_id>"}` | `wq_id` | `start` `{status_code:200, msg}`, `cachekey` `{status_code:200, msg: key}`, `cachekeyerr` `{status_code:200, msg: key}`, `stop` `{status_code:200, msg}`, `error` `{status_code:503, msg}` (timeout) | `NamedQueue(wq_id)` (BLPOP 1s timeout; 30s initial retry -> 300s after `START`; closes room on `STOP`/timeout) | Enforced at `/api/v4/live/setup_watch_queue/<sid>/` |
| `/status` | `monitor` | Arbitrary ack data (echoed back) | Broadcast (all in `/status`) | `monitoring` (echo), `DispatcherHeartbeat`, `IngestHeartbeat`, `AlerterHeartbeat`, `ExpiryHeartbeat`, `ArchiveHeartbeat`, `ScalerHeartbeat`, `ScalerStatusHeartbeat`, `ServiceHeartbeat` | `CommsQueue('status')` (single shared background task; stops when 0 connections) | **No** (system metrics) |

*(Note on `ResultCreated`/`ErrorCreated`: In Assemblyline v4, live result/error streaming uses the `/live_submission` watch queue events `cachekey` (for `WatchQueueMessage.status == 'OK'`) and `cachekeyerr` (for `status == 'FAIL'`), carrying the cache key so the frontend hydrates results via `POST /api/v4/result/multiple_keys/` or `POST /api/v4/submission/<sid>/file/<sha256>/`.)*

### 6.2 Clean Mapping to Axum WebSockets in `gantry-server`

Upstream Socket.IO has two major scaling flaws: (1) `/alerts` and `/submissions` open a dedicated Redis connection + greenlet **per connected browser tab**, and (2) `socketsrv.py` requires a single-worker (`-w 1`) separate process.

In `gantry-server`, we eliminate the separate Socket.IO process and run native **Axum WebSockets** inside the same binary backed by shared **`tokio::sync::broadcast` hubs**:

```
Internal Engine / Event Bus (in-process or Redis Pub/Sub)
  ├── alerts_tx:      broadcast::Sender<AlertEvent>       ──► WS /ws/alerts        (filter per-client c12n)
  ├── submissions_tx: broadcast::Sender<SubmissionEvent>  ──► WS /ws/submissions   (filter per-client c12n)
  ├── status_tx:      broadcast::Sender<HeartbeatEvent>   ──► WS /ws/status        (fan-out all heartbeats)
  └── watch_queues:   DashMap<WqId, mpsc/broadcast>       ──► WS /ws/live/:wq_id   (start/cachekey/cachekeyerr/stop/error)
```

#### Wire Protocol (Typed JSON Envelopes over WebSocket Text Frames)
- **Authentication**: Upgrade handshake (`GET /ws/...`) runs the exact same `AuthUser` extractor (session cookie OR `X-USER`/`X-APIKEY` headers; rejects unauthenticated upgrades with `401` before switching protocols).
- **Server -> Client Frame**:
  ```json
  { "event": "AlertCreated", "data": { ... } }
  { "event": "SubmissionStarted", "data": { ... } }
  { "event": "cachekey", "data": { "status_code": 200, "msg": "<sha256>.<svc>.<ver>.<cfg>" } }
  { "event": "DispatcherHeartbeat", "data": { ... } }
  ```
- **Client -> Server Frame**:
  - Optional subscribe/heartbeat ping (`{"event": "ping"}` or `{"event": "listen", "data": {"wq_id": "..."}}` on a multiplexed `/ws` endpoint if desired).
  - Server enforces periodic WebSocket `Ping`/`Pong` keepalive (e.g., 30s) and `Lagged(n)` handling on `broadcast::Receiver` so slow clients never stall producers.
- **Backward Compatibility Option**: Because Gantry builds its own React frontend, native WebSockets on `/ws/{alerts,submissions,live/:wq_id,status}` are clean, zero-dependency, and multi-core safe. If legacy Socket.IO clients ever need direct compatibility, `socketioxide` mounts directly as an Axum Tower layer on `/socket.io/` reusing the exact same `broadcast` hubs.

---

## 7. MCP Server Specification (`assemblyline-mcp`)

### 7.1 Server Transport, Deployment & Auth (`mcp_server/app.py`)
- **Framework**: `FastMCP(name="assemblyline-mcp", version="0")` (`fastmcp==3.4.7`).
- **Transport**: Streamable HTTP (`transport="http"`, `path="/mcp/"`, `host="0.0.0.0"`, `port=8000`, `stateless_http=True`).
- **Health Check**: `GET /health` -> `200 OK` plain text `"OK"`.
- **TLS**: Automatically enables Uvicorn SSL if both `/etc/assemblyline/ssl/mcp/tls.crt` and `tls.key` (overridable via `MCP_CLIENT_CERT_PATH` / `MCP_CLIENT_KEY_PATH`) exist.
- **Upstream API Target**: `AL_UI` env var (default `"http://localhost:5000"`), verifies TLS against `/etc/assemblyline/ssl/al_root-ca.crt` if present.
- **Per-Request Authentication Forwarding (`get_assemblyline_client`)**:
  1. If `x-apikey` and `x-user` headers are present -> `get_client(AL_UI, apikey=(x-user, x-apikey))`.
  2. Else if `authorization` header is present -> extracts last space-delimited token (`Bearer <tok>`) -> `get_client(AL_UI, oauth=token)`.
  3. Otherwise raises `AuthorizationError` (unauthenticated requests can still call `ping`, `list_tools`, and `hello_world`).

### 7.2 Complete MCP Tool Catalog (17 Active + 3 Commented-Out)

| # | Tool Name | Parameters (Types & Defaults) | Tags | Underlying REST v4 Call | Return Payload |
|---:|---|---|---|---|---|
| 1 | `hello_world` | *(none)* | — | *(none — unauthenticated)* | `"Hello from your MCP server!"` |
| 2 | `system_configuration` | *(none)* | — | `GET /api/v4/user/whoami/` -> `["configuration"]` | `{auth, submission, system, ui}` dict |
| 3 | `classification_definition` | *(none)* | — | `GET /api/v4/user/whoami/` -> `["c12nDef"]` | Parsed classification definition dict |
| 4 | `indexes` | *(none)* | — | `GET /api/v4/user/whoami/` -> `["indexes"]` | `{bucket: {field: {indexed, stored, type, ...}}}` |
| 5 | `search` | `index: Literal["alert","file","result","submission","signature","heuristic","safelist","badlist"]`, `query: str = "*"` | `search`, `information retrieval` | `GET /api/v4/search/<index>/?query=<query>` | `{total, offset, rows, items}` |
| 6 | `facet_search` | `index: Literal[same 8]`, `facet_field: str`, `query: str = "*"`, `facet_size: int = 10` | `search`, `information retrieval`, `faceting` | `GET /api/v4/search/facet/<index>/<facet_field>/?query=<query>&size=<facet_size>` | `{value: count}` |
| 7 | `get_alert` | `alert_id: str` | `alert`, `triage`, `retrieval` | `GET /api/v4/alert/<alert_id>/` | Full Alert document |
| 8 | `get_submission` | `submission_id: str` | `submission`, `retrieval` | `GET /api/v4/submission/<submission_id>/` | Full Submission document |
| 9 | `file_info` | `file_hash: str` | `file`, `information` | `GET /api/v4/file/info/<file_hash>/` | File metadata document |
| 10 | `file_strings` | `file_hash: str` | `file`, `information` | `GET /api/v4/file/strings/<file_hash>/` | Extracted ASCII/UTF-16 strings |
| 11 | `file_ai_code_analysis` | `file_hash: str` | `file`, `information` | `GET /api/v4/file/code_summary/<file_hash>/` *(post-4.1)* | AI code summary payload |
| 12 | `get_results` | `result_id: str` | `result`, `retrieval` | `GET /api/v4/result/<result_id>/` | Sanitized Result document |
| 13 | `get_signature` | `signature_id: str` (`{type}_{source}_{name}`) | `signature`, `retrieval` | `GET /api/v4/signature/<signature_id>/` | Signature document + stats |
| 14 | `get_heuristic` | `heuristic_id: str` (`SERVICE.###`) | `heuristic`, `retrieval` | `GET /api/v4/heuristics/<heuristic_id>/` | Heuristic document + stats |
| 15 | `get_safelist` | `safelist_id: str` | `safelist`, `retrieval` | `GET /api/v4/safelist/<safelist_id>/` | Safelist entry document |
| 16 | `get_badlist` | `badlist_id: str` | `badlist`, `retrieval` | `GET /api/v4/badlist/<badlist_id>/` *(post-4.1)* | Badlist entry document |
| 17 | `file_tree` | `submission_id: str` | `file`, `submission`, `structure` | `GET /api/v4/submission/tree/<submission_id>/` | Submission file tree dict |
| *(18)* | *`get_alert_ontology` (commented out)* | `alert_id: str` | `ontology`, `retrieval` | `GET /api/v4/ontology/alert/<alert_id>/` | `list[dict]` (parsed NDJSON) |
| *(19)* | *`get_submission_ontology` (commented out)* | `submission_id: str` | `ontology`, `retrieval` | `GET /api/v4/ontology/submission/<submission_id>/` | `list[dict]` (parsed NDJSON) |
| *(20)* | *`get_file_ontology` (commented out)* | `file_hash: str` | `ontology`, `retrieval` | `GET /api/v4/ontology/file/<file_hash>/` | `list[dict]` (parsed NDJSON) |

- **Resources & Prompts**: `assemblyline-mcp` currently defines **0 MCP resources** and **0 MCP prompts** (only tools; Lucene syntax guide is embedded in the `search` tool description).

### 7.3 Embedding MCP Directly in `gantry-server`
Instead of running a separate Python container that loops back over HTTP to the API server, `gantry-server` should mount a **native Rust Streamable HTTP MCP handler at `/mcp/`** (e.g., via `rmcp` or a lightweight JSON-RPC 2.0 Streamable HTTP router):
- Extracts `AuthUser` from the exact same `X-USER`/`X-APIKEY` or `Authorization: Bearer` middleware.
- Calls Gantry's internal domain service layer (`AppState` repositories + classification engine) directly in-process with zero serialization hop.
- Preserves 100% tool-name, parameter-schema, and description parity with `assemblyline-mcp` (all 17 active tools + optional ontology tools + `hello_world` unauthenticated).

---

## 8. Concrete Axum Router & Middleware Design for `gantry-server`

### 8.1 Shared `AppState`
```rust
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<GantryConfig>,
    pub c12n: Arc<ClassificationEngine>,
    pub store: Arc<dyn DataStore>,           // Alerts, Submissions, Files, Results, Errors, Users, Services, Signatures, Heuristics, Safelist, Badlist, Workflows
    pub filestore: Arc<dyn FileStore>,       // Local disk / S3 object storage
    pub cachestore: Arc<dyn CacheStore>,     // Flow.js chunks, signature ZIP cache, tag_safelist.yml
    pub sessions: Arc<dyn SessionStore>,     // In-memory / Redis session & short-lived token store (OAuth, signup, reset, brute-force)
    pub quotas: Arc<QuotaTracker>,           // api_quota & submission_quota concurrency limiters
    pub dispatcher: Arc<dyn DispatchHandle>, // Submit, ingest, setup_watch_queue, outstanding_services
    pub events: Arc<EventHub>,               // tokio::sync::broadcast channels for alerts, submissions, status, watch queues
    pub hash_sources: Arc<HashSourceRegistry>,
    pub version: &'static str,               // e.g. "4.1.0-gantry"
}
```

### 8.2 Unified Envelope & Error Types
```rust
#[derive(Serialize)]
pub struct ApiEnvelope<T: Serialize> {
    pub api_response: T,
    pub api_error_message: String,
    pub api_server_version: String,
    pub api_status_code: u16,
}

pub struct ApiOk<T>(pub StatusCode, pub T, pub Option<Vec<Cookie<'static>>>);

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")] BadRequest(String),                    // 400
    #[error("{0}")] Unauthorized(String),                  // 401 (+ login capabilities payload, clears session & XSRF cookie)
    #[error("{0}")] Forbidden(String),                     // 403 (+ auth/ui config block + audit log)
    #[error("{0}")] NotFound(String),                      // 404
    #[error("{0}")] Conflict(String),                      // 409
    #[error("{0}")] PreconditionFailed(String),            // 412
    #[error("{0}")] PayloadTooLarge(String),               // 413
    #[error("{0}")] TooEarly(String),                      // 425
    #[error("{0}")] Custom(u16, String, serde_json::Value),// 460, 466, 469
    #[error("{0}")] ServiceUnavailable(String),            // 503
    #[error("{0}")] Internal(#[from] anyhow::Error),       // 500
}
```
Both `ApiOk<T>` and `ApiError` implement `axum::response::IntoResponse`, guaranteeing **every** error (including Axum JSON extraction rejections via custom `ApiJson<T>` extractor and unmatched fallback routes) returns the exact 4-field `ApiEnvelope`.

### 8.3 Tower Middleware Stack (Outer -> Inner)
1. **`TraceLayer` + `RequestIdLayer`**: Structured tracing spans with method, path, status, latency.
2. **`TrailingSlashCompatLayer`**: Assemblyline v4 clients (and `assemblyline_client`) always call routes **with trailing slashes** (`/api/v4/alert/list/`), while modern React/HTTP tools may omit them. Normalize or accept both cleanly so `/api/v4/foo` and `/api/v4/foo/` both match without breaking POST redirects (i.e., rewrite internally rather than 301-redirecting POST bodies).
3. **`CorsLayer` & Security Headers**: Configurable CORS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
4. **`DefaultBodyLimit`**: Small default (e.g., 16 MiB) for JSON routes; elevated/streaming limit (`config.submission.max_file_size`) exclusively on `/api/v4/submit/`, `/api/v4/ingest/`, `/api/v4/bundle/`, `/api/v4/ui/flowjs/`.
5. **`QuotaGuardLayer` (RAII Drop)**: Acquires `QUOTA_TRACKER.begin(user)` inside the auth layer and **automatically releases on `Drop`** — even on panics, client disconnects, or streaming aborts (fixing upstream leaks where unhandled exceptions could skip `QUOTA_TRACKER.end`).

### 8.4 Composable Auth, RBAC & Classification Extractors
Instead of Python decorators with implicit `kwargs['user']`, use strongly typed Axum extractors + route-level middleware:

```rust
pub struct AuthContext {
    pub user: UserRecord,
    pub access_control: AccessControlFilter, // Pre-computed classification bounds + Lucene/SQL filter
    pub privileges: PrivSet,                 // Bitflags: R | W | E
    pub impersonator: Option<String>,
    pub auth_method: AuthMethod,             // Session | ApiKey | OboJwt | OidcBearer
}

/// Route-level guard layer constructed declaratively per route/sub-router:
pub struct RoutePolicy {
    pub require_types: UserTypeSet, // default: USER
    pub require_privs: PrivSet,     // default: E (any intersection passes)
    pub check_xsrf: bool,           // default: true
    pub allow_readonly: bool,       // default: true
    pub audit: bool,                // default: true
    pub exempt_tos: bool,           // default: false
}
```
- **Username path guard**: Helper `auth.ensure_target_user(&username)?` enforcing self, `__global__`, `__workflow__`, `__current__`, or `admin`.
- **Classification guard**: Helper `auth.ensure_accessible(&doc.classification)?` returning `ApiError::Forbidden(...)`.
- **Audit extractor/layer**: Captures path params + query params + top-level JSON keys matching `AUDIT_KW_TARGET` and writes structured audit logs.

### 8.5 Complete Modular Axum Router Layout

```rust
pub fn build_router(state: AppState) -> Router {
    let api_v4 = Router::new()
        .route("/", get(v4_doc::get_api_documentation))
        .nest("/alert", alert::router())
        .nest("/auth", auth::router())
        .nest("/badlist", badlist::router())       // MCP / AL 4.4+ extension
        .nest("/bundle", bundle::router())
        .nest("/error", error::router())
        .nest("/file", file::router())
        .nest("/hash_search", hash_search::router())
        .nest("/help", help::router())
        .nest("/heuristics", heuristics::router())
        .nest("/ingest", ingest::router())
        .nest("/live", live::router())
        .nest("/ontology", ontology::router())     // Optional AL 4.4+ extension
        .nest("/result", result::router())
        .nest("/safelist", safelist::router())
        .nest("/search", search::router())
        .nest("/service", service::router())
        .nest("/signature", signature::router())
        .nest("/submission", submission::router())
        .nest("/submit", submit::router())
        .nest("/system", system::router())
        .nest("/ui", ui::router())
        .nest("/user", user::router())
        .nest("/webauthn", webauthn::router())
        .nest("/workflow", workflow::router());

    let api = Router::new()
        .route("/", get(base::api_version_list))
        .route("/site_map", get(base::site_map))
        .nest("/v4", api_v4);

    let ws = Router::new()
        .route("/alerts", get(ws::alerts_ws))
        .route("/submissions", get(ws::submissions_ws))
        .route("/live/{wq_id}", get(ws::live_submission_ws))
        .route("/status", get(ws::status_ws));

    Router::new()
        .route("/healthz/live", get(healthz::liveness))
        .route("/healthz/ready", get(healthz::readiness))
        .route("/health", get(healthz::liveness))  // MCP parity
        .nest("/api", api)
        .nest("/ws", ws)
        .nest("/mcp", mcp::router())               // Embedded Streamable HTTP MCP
        .fallback(errors::handle_404)
        .layer(middleware::from_fn(trailing_slash_normalize))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
```

*(Route-ordering note for Axum/Matchit: In Axum 0.8 (`matchit`), static segments like `/list`, `/statistics`, `/grouped/{field}`, `/multiple_keys`, `/error/{*cache_key}`, `/sources/{service}/{*name}` automatically take precedence over dynamic `{id}` catch-alls, and wildcard tail parameters use `{*cache_key}` rather than Flask's `<path:cache_key>`.)*

---

## 9. Upstream Bugs & Security Hardening Notes

During the line-by-line review of `assemblyline-ui`, the following concrete bugs and security issues were identified and **must NOT be replicated** in Gantry:

1. **Null-dereference 500s on missing files** (`api/v4/file.py:113`, `:288`): `get_file_ascii` and `get_file_strings` access `file_obj['size']` *before* checking `if not file_obj:`, crashing with `TypeError` instead of returning `404`.
2. **Missing `return` statements** (`api/v4/authentication.py:271`, `api/v4/user.py:427`): Error `make_api_response(...)` calls omit `return`, causing control flow to fall through and return wrong error or `{"success": True}`!
3. **SSRF & TLS bypass in URL submission** (`helper/submission.py:35-67`): `safe_download` sets `verify=False` (disabling TLS cert verification) and resolves DNS once in `validate_url` before `requests.get` (vulnerable to DNS rebinding and IPv6/non-HTTP schemes like `file://`). Gantry must enforce `http`/`https` schemes, pin the resolved non-reserved IP on the HTTP connector, and keep TLS verification enabled.
4. **LDAP TLS disabled & MD5 password cache** (`security/ldap_auth.py:43`, `:113`): Sets `OPT_X_TLS_NEVER` for `ldaps://` and caches MD5 hashes of user passwords in process memory for 300s. Gantry must verify TLS certificates properly and never cache MD5 password digests.
5. **Missing `allow_readonly=False` / `required_priv=['W']` on mutating endpoints**:
   - `alert.py:826` (`PUT /alert/verdict/...`) and `submission.py:914` (`PUT /submission/verdict/...`) omit `allow_readonly=False` and `required_priv=['W']` (and disable XSRF!).
   - `user.py` mutating endpoints (`PUT`/`POST`/`DELETE /user/<username>/`, `POST /user/avatar/`, `POST`/`PUT`/`DELETE /user/favorites/`, `POST /user/settings/`) omit `allow_readonly=False`.
   - `system.py` (`DELETE`/`PUT`/`POST /system/system_message/`) omits `allow_readonly=False`.
6. **Dict-attribute bug & serialization bugs**:
   - `signature.py:644`: `f"Could not found source '{data.name}'..."` raises `AttributeError` (`data` is a `dict`, not an object).
   - `submission.py:610`: `if sha256 not in output['map'][sha256]: output['map'][sha256].append(tag_key)` checks `sha256` instead of `tag_key`, causing duplicate tag keys in the summary map!
   - `safelist.py:69,201`: Assigns `dict_values` (`src_map.values()`) instead of `list(...)`.
   - `service.py:220`: `backup()` returns YAML bytes with `Content-Type: application/json` instead of `application/x-yaml`.
   - `user.py:462,556`: Invalid `favorite_type` returns `500` instead of `400`.
   - `error.py:35`: 401 payload has key typo `"allow_pw_rest"` (note: verify whether frontend expects `"allow_pw_rest"` or `"allow_pw_reset"` before renaming!).
7. **Unbounded queue-name access** (`ingest.py:52,81`, `live.py:42,83`): `get_message`/`get_message_list` allow any authenticated user who knows a `notification_queue` or `wq_id` string to pop messages without per-user ownership binding; Gantry should bind watch/notification queues to the owning user (and use unpredictable CSPRNG IDs).
8. **Session cleanup O(N) scan on every login** (`authentication.py:360`): Iterates over the entire Redis `KV_SESSION` hash on every single login. Gantry should use per-key Redis TTLs (`EXPIRE`) or an indexed expiry sweep.
9. **API key verification performance** (`api/base.py:55`): Every API-key request runs bcrypt synchronously (~100ms CPU), blocking the event loop. Gantry should run bcrypt/argon2 on `tokio::task::spawn_blocking` and optionally cache verified `HMAC(secret, user || apikey)` digests in a short-TTL (e.g., 60s) in-memory cache invalidated on key deletion.
10. **Tracebacks leaked in 500 responses** (`api/base.py:206`, `error.py:101`): Upstream returns full Python stack traces to clients in `api_error_message`. Gantry should log full diagnostics server-side and return sanitized error messages in production mode.
