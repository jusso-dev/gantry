# Gantry API Reference

Gantry is open source under the Apache-2.0 licence: <https://github.com/yumaitau/gantry>.

This is the complete reference for every network interface the Gantry server (`gantry-server`) exposes:

- every HTTP route in the router (`crates/gantry-server/src/routes/mod.rs`): the Assemblyline-compatible REST API under `/api/v4/*`, the external service worker API under `/api/v1/service/*`, the public share routes, health, readiness and metrics probes, and the OpenAPI document;
- the built-in MCP (Model Context Protocol) JSON-RPC server at `/api/v4/mcp`;
- the two WebSocket streams under `/api/v4/ws/*`;
- the RFC 3507 ICAP server and the SMTP email gateway, which listen on their own sockets.

The code is the source of truth. Everything here was taken from the handler source at commit `50c2488` (crate version `0.1.0`). Where the code does not make a field's meaning clear, this document says so rather than guessing. Where the code, its own doc comments, the OpenAPI document or `docs/api-contract.md` disagree, see [Appendix B](#appendix-b-discrepancies-found-in-the-code-and-existing-docs).

**Coverage.** The router registers 138 paths with 168 method and path pairs. All 168 are documented below; the [endpoint index](#4-endpoint-index) lists each one with its auth requirement and section.

## Contents

1. [Overview](#1-overview)
2. [Authentication](#2-authentication)
3. [Common conventions](#3-common-conventions)
4. [Endpoint index](#4-endpoint-index)
5. [Auth, session and API keys](#5-auth-session-and-api-keys)
6. [Users and MFA](#6-users-and-mfa)
7. [Submit, ingest, submissions, files and results](#7-submit-ingest-submissions-files-and-results)
8. [Alerts, workflows, search, services, signatures, heuristics, badlist and safelist](#8-alerts-workflows-search-services-signatures-heuristics-badlist-and-safelist)
9. [CDR, Gatekeeper, DLP, SBOM, feeds, intelligence, TIP and STIX](#9-cdr-gatekeeper-dlp-sbom-feeds-intelligence-tip-and-stix)
10. [Cross-domain transfers, quarantine, shares, connectors, receipts, diodes and structured data](#10-cross-domain-transfers-quarantine-shares-connectors-receipts-diodes-and-structured-data)
11. [SSO, OIDC and LDAP directory](#11-sso-oidc-and-ldap-directory)
12. [System, audit log, SIEM sinks, health and metrics](#12-system-audit-log-siem-sinks-health-and-metrics)
13. [External service worker API](#13-external-service-worker-api)
14. [MCP server, WebSockets and OpenAPI](#14-mcp-server-websockets-and-openapi)
15. [ICAP server and SMTP email gateway](#15-icap-server-and-smtp-email-gateway)
- [Appendix A: Reconciliation with `docs/api-contract.md`](#appendix-a-reconciliation-with-docsapi-contractmd)
- [Appendix B: Discrepancies found in the code and existing docs](#appendix-b-discrepancies-found-in-the-code-and-existing-docs)

---

## 1. Overview

### 1.1 Listeners

| Interface | Configured by | Default | Notes |
|---|---|---|---|
| HTTP API, WebSockets, embedded web UI | `--bind` / `GANTRY_BIND` | `127.0.0.1:8080` | Plain HTTP unless TLS is configured. |
| HTTPS on the same bind | `GANTRY_TLS_CERT` + `GANTRY_TLS_KEY` | off | PEM files. rustls with `with_safe_default_protocol_versions()` (TLS 1.2 and 1.3), although the help text says "TLS 1.3" (`tls.rs:51-53`). |
| Mutual TLS | `GANTRY_TLS_CLIENT_CA` | off | When set, a client certificate signed by this CA is required at the TLS layer. The certificate is **not** mapped to a Gantry user; normal API authentication still applies. |
| ICAP / ICAPS | `GANTRY_ICAP_BIND` (+ `GANTRY_ICAP_TLS_CERT`/`KEY`) | off | See [section 15](#15-icap-server-and-smtp-email-gateway). No default port. |
| SMTP gateway | `GANTRY_SMTP_BIND` | off | See [section 15](#15-icap-server-and-smtp-email-gateway). No default port. |

### 1.2 Path families

| Prefix | Purpose | Auth model |
|---|---|---|
| `/api/v4/*` | Main REST API (Assemblyline v4-compatible envelope) | User session, API key, or none for a few public routes |
| `/api/v4/public/share/{token}*` | External share links and dropboxes | Share token (and passphrase if set) |
| `/api/v1/service/*` | External analysis service workers | `WorkerAuth` (service key or admin `E` API key) |
| `/api/v4/mcp` | MCP JSON-RPC 2.0 | User session or API key |
| `/api/v4/ws/*` | WebSocket streams | User session or API key, plus Origin check |
| `/healthz`, `/readyz`, `/metrics` | Probes and Prometheus | None (`/metrics` is admin-only by default) |
| anything else | Embedded React single-page app | None |

### 1.3 Placeholders used in examples

```bash
export GANTRY=https://gantry.example      # base URL
export GANTRY_USER=alice                  # username for X-User
export GANTRY_APIKEY=gnt_...              # API key minted with POST /api/v4/auth/apikey
```

Examples written by different parts of this reference also use `https://gantry.example` directly, `$GANTRY_ADMIN_APIKEY` (an admin key with `E`), and `$GANTRY_SERVICE_API_KEY` (the worker secret). Never paste real keys into shell history or tickets.

---

## 2. Authentication

All user-facing handlers authenticate through one of four axum extractors defined in `crates/gantry-server/src/auth.rs`. Each endpoint section names the extractor it uses.

### 2.1 Credential types

| Credential | How to send it | Obtained from |
|---|---|---|
| Session cookie | `Cookie: gantry_session=<token>` | `POST /api/v4/auth/login` (or the OIDC callback, or MFA verify, which rotates it) |
| API key with username | `X-User: <username>` and `X-Apikey: <key>` | `POST /api/v4/auth/apikey` |
| API key as bearer token | `Authorization: Bearer <key>` | `POST /api/v4/auth/apikey` |
| Worker service key | `X-Service-Key: <secret>` or `Authorization: Bearer <secret>` | `GANTRY_SERVICE_API_KEY` (server configuration) |

**Session cookie.** The cookie is set as `gantry_session=<token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`, plus `; Secure` when `GANTRY_COOKIE_SECURE=true` or the request carries `X-Forwarded-Proto: https`. The token is 32 random bytes, hex-encoded (64 characters). Only its SHA-256 hash is stored. Sessions last 24 hours (`DEFAULT_SESSION_DURATION_SECS = 86_400`, `state.rs:18`); there is no sliding renewal. An expired session is deleted when it is next presented.

**API keys.** Keys are `gnt_` followed by 48 hex characters (24 random bytes). Only the SHA-256 hash is stored. A key belongs to one user and carries an ACL list. Keys minted through the API never expire (`expiry_ts` is always `null`), but the store honours `expiry_ts` if one is present. Every successful key use updates the key's `last_used`.

### 2.2 Resolution order (`AuthUser`)

`AuthUser` resolves the caller in this order. The first matching branch decides the outcome; later branches are never tried.

1. **No-auth mode** (`--no-auth` / `GANTRY_NO_AUTH=true`). Every request is the stored `admin` user. If no `admin` row exists, a built-in administrator is used with the restricted (highest) classification, roles `["administration"]` and groups `["ADMINS"]`. No API-key ACLs apply.
2. **`X-User` or `X-Apikey` present.** Both must be present, non-empty and valid for an active user. Otherwise: 401 `Invalid X-User / X-Apikey credentials`. The session cookie is never used as a fallback.
3. **`Authorization` header present.** It must be `Bearer <key>` (scheme case-insensitive) for a valid key of an active user. Otherwise: 401 `Invalid Authorization credential`. Any other scheme (for example `Basic`) also fails with that message.
4. **`X-Service-Key` present.** Rejected on user endpoints: 401 `X-Service-Key cannot be used for user authentication`.
5. **`gantry_session` cookie.** The session must exist and be unexpired, and the user must exist. An inactive user gives 401 `User account is disabled`.
6. Nothing matched: 401 `Authentication required`.

### 2.3 API key ACLs

| ACL | Meaning |
|---|---|
| `R` | Read. Required for `GET`, `HEAD` and `OPTIONS` requests. |
| `W` | Write. Required for every other method (`POST`, `PUT`, `DELETE`, `PATCH`). |
| `E` | Extended (administrator). Satisfies `R` and `W`. Required, together with `user.is_admin`, for any `AdminUser` endpoint when calling with an API key. |
| `C` | Treated exactly like `E` everywhere in the code. Its intended meaning is not evident from the code. |

Rules (`acl_allows`, `auth.rs:78-87`):

- A request needs `R` or `W` according to its HTTP method, checked before the handler runs. Failure: 403 `API key '<name>' lacks required '<R|W>' ACL for <METHOD> requests`.
- `W` does **not** imply `R`. A key with only `W` cannot make `GET` requests.
- An empty ACL list allows nothing.
- Session-cookie and no-auth callers have no ACL restrictions.

### 2.4 Extractors and access levels

| Extractor | Who passes | Extra failures |
|---|---|---|
| `AuthUser` ("User" in the index) | Any authenticated active user, resolved as in 2.2, with the method ACL check for API keys. | see 2.2 and 2.3 |
| `CallerAuth` ("User" in the index) | Same as `AuthUser`. Also records whether the caller used an API key and whether it came from a session cookie. Handlers use `is_effective_admin()` = `user.is_admin` **and** (not an API key, **or** the key has `E`/`C`). | none of its own; handler-specific checks |
| `AdminUser` ("Admin" in the index) | `AuthUser`, then `user.is_admin == true`; an API-key caller must also hold `E` or `C`. | 403 `Administrator privileges required`; 403 `API key lacks required 'E' (extended/admin) ACL` |
| `WorkerAuth` ("Worker" in the index) | No-auth mode; or `X-Service-Key` equal to `GANTRY_SERVICE_API_KEY` (constant-time compare); or `Authorization: Bearer` with the service key; or an `AdminUser` API key (Bearer or `X-User`/`X-Apikey`). **Never** a session cookie. | 401 `Invalid X-Service-Key credential` (also when the service key is unset); 401 `Worker endpoints require explicit X-Service-Key, Authorization: Bearer, or X-User/X-Apikey credentials` |

### 2.5 Roles

`User.roles` is a free-form list of strings. Only these role names are checked by code:

| Role | Checked in | Effect |
|---|---|---|
| `approver` | `routes/transfers.rs:847-849` (`caller_can_approve`) | May review (approve, reject, remediate) quarantined transfers, and see all quarantine items. |
| `auditor` | `routes/transfers.rs:851-853` (`caller_can_audit`) | May see all quarantine items and all shares. **Not** accepted by the `/api/v4/system/audit*` endpoints, which are admin-only. |
| `administration` | assigned to the seeded `admin` user and the no-auth fallback user | No handler checks this role directly; admin rights come from `is_admin`. |

Role matching in `caller_has_explicit_role` is case-insensitive but does not trim whitespace. An effective admin always passes the approver and auditor checks.

### 2.6 MFA and password policy

- **TOTP MFA** is per user. When enabled, `POST /api/v4/auth/login` requires `totp_code` or `recovery_code` (see [5.2](#post-apiv4authlogin)). Enrolment endpoints are in [section 6](#6-users-and-mfa).
- **`GANTRY_REQUIRE_MFA=true`** is enforced in exactly one place: `POST /api/v4/transfer/quarantine/{id}/review` refuses reviewers who did not use a second factor to sign in. With single sign-on, that is a provider whose ID token has `mfa` in `amr`, or whose `enforces_mfa` setting is on. For an API key, its owner must have TOTP enabled. It does not force a TOTP code at review time, and it is not checked by any admin policy mutation, despite the flag's help text (`config.rs:35`).
- **`GANTRY_ISM_PASSWORD_POLICY=true`** enforces ISM-0421 passphrase complexity (14 or more characters, or 10 or more with three of the four character classes) when a password is set through `POST /api/v4/user/{username}`.

### 2.7 Bootstrap administrator

On a new datastore the server seeds a user called `admin` with the restricted classification (`main.rs:166-230`):

- If `GANTRY_ADMIN_PASSWORD` is set, it is used. On a non-loopback bind the value `gantry-admin` is refused and the server will not start.
- If it is unset and the bind is loopback (or `--no-auth` is on), a random password is generated and written once to `{data_dir}/bootstrap-admin-password.txt` (mode 0600).
- A generated password has to be changed at the first sign-in. `POST /api/v4/auth/login` and `GET /api/v4/user/whoami` then have `password_change_due: true`, and every other request gets 403 `Choose a new password first, with POST /api/v4/user/{username}`.
- If it is unset on a non-loopback bind without `--no-auth`, the server refuses to start.

### 2.8 Examples

```bash
# Session login (stores the cookie in a jar)
curl -sS -c jar.txt -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"<password>"}' "$GANTRY/api/v4/auth/login"
curl -sS -b jar.txt "$GANTRY/api/v4/user/whoami"

# API key with username
curl -sS -H "X-User: $GANTRY_USER" -H "X-Apikey: $GANTRY_APIKEY" "$GANTRY/api/v4/submission?rows=10"

# API key as bearer token
curl -sS -H "Authorization: Bearer $GANTRY_APIKEY" "$GANTRY/api/v4/alert?rows=10"
```

---

## 3. Common conventions

### 3.1 Response envelope

Almost every JSON endpoint wraps its result in the Assemblyline v4 envelope (`gantry_models::ApiEnvelope`, `crates/gantry-models/src/common.rs:69-110`):

```json
{
  "api_response": <payload>,
  "api_error_message": "",
  "api_server_version": "0.1.0",
  "api_status_code": 200
}
```

- `api_server_version` is the crate version (`CARGO_PKG_VERSION`).
- `api_status_code` repeats the HTTP status.
- On success `api_error_message` is `""`.

**Not enveloped:** `/healthz`, `/readyz`, `/metrics`, `/api/v4/openapi.json`, `/api/v4/mcp` (JSON-RPC objects), WebSocket frames, every binary download (file download, disarm, CDR protect binary output, quarantine and share downloads, worker file download, CSV/NDJSON exports), and OIDC redirects. Each section notes these cases.

### 3.2 Errors

Handler errors (`ApiError`, `crates/gantry-server/src/error.rs`) use the same envelope with `api_response: null`:

```json
{ "api_response": null, "api_error_message": "Insufficient classification clearance", "api_server_version": "0.1.0", "api_status_code": 403 }
```

| Variant | HTTP status |
|---|---|
| `BadRequest` | 400 |
| `Unauthorized` | 401 |
| `Forbidden` | 403 |
| `NotFound` | 404 |
| `Conflict` | 409 |
| `PayloadTooLarge` | 413 |
| `TooManyRequests` | 429 |
| `ServiceUnavailable` | 503, with `Retry-After: 5` |
| `Timeout` | 504 |
| `Internal` | 500 |

- For a 500, `api_error_message` is replaced with `Internal server error`. The real message is only logged.
- Store errors map as: `NotFound` → 404; `InvalidQuery`, `InvalidIndex`, `InvalidKey` → 400; anything else → 500.
- Engine errors map as: `ClassificationDenied` → 403; `NotFound` → 404; `InvalidInput`, `Workflow`, `Markings` → 400; `FileTooLarge` → 413 `File size <n> bytes exceeds maximum allowed <max> bytes`; `Busy` (the submission queue is full) → 503; `Timeout` → 504; anything else → 500.
- `serde_json` errors raised inside a handler → 400 `Invalid JSON payload: <detail>`.

**Extractor rejections are not enveloped.** No custom rejection handler is registered. When axum's own `Json<T>`, `Query<T>`, `Path<T>`, `Multipart` or `WebSocketUpgrade` extractors reject a request, the response is axum's default plain-text body:

- `Json<T>`: 415 if `Content-Type` is not `application/json`; 400 for malformed JSON; 422 for a body that does not match the type (missing required field, wrong type, unknown enum value).
- `Query<T>`: 400 for an unparsable value (for example `rows=abc`).
- Body over the route's limit: 413 from the body-limit layer when the extractor reads the whole body. Some handlers read the body themselves and report an overflow as 400 instead (noted per endpoint).

Clients should handle both shapes.

### 3.3 Paths and trailing slashes

Routes are registered without trailing slashes. The router is wrapped in `NormalizePath::trim_trailing_slash` (`lib.rs:311-313`), so `/api/v4/submit` and `/api/v4/submit/` are equivalent. Any unmatched path under `/api` returns an enveloped 404 `API endpoint not found: <path>`. Any other unmatched path is served by the embedded single-page app (`index.html` for deep links; `assets/*` misses return a plain 404).

### 3.4 Request limits

| Limit | Value | Where |
|---|---|---|
| Default request body | 1 MiB (`DEFAULT_API_BODY_LIMIT_BYTES`) | every route not listed below |
| Upload routes | 100 MiB (`MAX_BODY_SIZE_BYTES`) | `POST /api/v4/submit`, `POST /api/v4/ingest`, `POST /api/v4/cdr/protect`, `POST /api/v4/gatekeeper/evaluate`, `POST /api/v4/dlp/scan`, `POST /api/v4/sbom/assess`, `POST /api/v4/feeds/import`, `POST /api/v4/transfer/submit`, `POST /api/v4/diode/ingest`, `POST /api/v4/gatekeeper/structured/validate`, `POST /api/v4/gatekeeper/structured/sanitize`, `POST /api/v4/public/share/{token}/upload`, `GET`/`PUT /api/v1/service/file/{sha256}` |
| Login | 8 KiB | `POST /api/v4/auth/login` |
| Request time | 15 s | paths starting `/api/v4/auth/` or `/api/v4/user/` |
| Request time | 120 s | all other `/api/` paths |
| Request time | none | `/api/v4/ws/*`, `/healthz`, `/readyz`, `/metrics`, static files |

A timeout returns HTTP 408 with the envelope and the message `Request timed out` (`lib.rs:194-217`). Handlers may enforce further limits (for example the engine's `max_file_size`, which defaults to 100 MiB).

### 3.5 Rate limiting

- **API rate limit.** `GANTRY_API_RATE_LIMIT_RPM` requests per 60-second window for each client address (default `600`; `0` disables it). Behind a proxy, set `GANTRY_TRUSTED_PROXIES`. It applies to `/api/*` except `/api/v4/ws/*`, and to `/metrics` and `/readyz`. It does not apply to `/healthz` or static files. Up to 10,000 addresses are tracked.
- Every rate-limited response carries `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`. When the limit is exceeded the response is 429 `API rate limit exceeded (<n> req/min); retry after <s>s` with `X-RateLimit-Remaining: 0` and `Retry-After`.
- **Login throttling** is separate; see [5.2](#post-apiv4authlogin).
- Other per-feature limits (share passphrase attempts, WebSocket connection caps, worker leases) are described in their sections.

### 3.6 CSRF protection

For every request whose method is not `GET`, `HEAD` or `OPTIONS` (`lib.rs:134-192`):

- If the request carries a `gantry_session` cookie, or the server runs in no-auth mode, **and** it carries no explicit token, then any `Origin` header must equal `http://<Host>` or `https://<Host>` (case-insensitive) or appear in `GANTRY_CORS_ORIGINS`.
- An explicit token is a non-empty `Authorization: Bearer <x>`, a non-empty `X-User` + `X-Apikey` pair, or a non-empty `X-Service-Key` on `/api/v1/service/*`.
- Failure: 403 `Cross-origin state-changing request rejected by CSRF protection`, or 403 `Malformed Origin header rejected by CSRF protection`.
- A request with **no** `Origin` header is not rejected. The cookie's `SameSite=Lax` attribute is the remaining defence.

### 3.7 CORS

`GANTRY_CORS_ORIGINS` is a comma-separated allowlist. When empty (default), no CORS headers are sent (same-origin only). When set, the server allows those origins with credentials, methods `GET, POST, PUT, DELETE, PATCH, OPTIONS`, and request headers `Content-Type`, `Authorization`, `X-User`, `X-Apikey`, `X-Service-Key`, `X-XSRF-Token`, `X-Filename`, `X-File-Name`, `X-Gantry-Policy-Json`, `Idempotency-Key` and `X-Share-Passphrase` (`lib.rs:257-292`). Headers not in that list, such as `X-File-Password`, `X-Task-Id` or `X-Gantry-Signature`, cannot be sent cross-origin from a browser.

### 3.8 Security response headers

Added to every response unless the handler already set them (`lib.rs:230-253`):

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`, only when `GANTRY_COOKIE_SECURE=true` |

Responses are gzip-compressed when the client accepts it.

### 3.9 Pagination and list responses

Search and list endpoints return a `SearchResult` (`common.rs:112-121`):

```json
{ "items": [ ... ], "total": 123, "offset": 0, "rows": 25, "facets": { "<field>": { "<value>": 4 } } }
```

- `offset` (default 0) and `rows` set the window. Defaults and caps differ per endpoint and are listed with each one; values above the cap are clamped, not rejected.
- `facets` is omitted when empty.
- When classification enforcement is on, rows the caller cannot see are removed and `total` counts only visible rows.
- `query` (or `q` where accepted) uses the Lucene-like query language described in [section 8](#8-alerts-workflows-search-services-signatures-heuristics-badlist-and-safelist). `sort` takes `field asc|desc` clauses.
- Some admin lists (Gatekeeper profiles, DLP policies, quarantine, shares) return `{ "items": [...], "total": n }` without paging, and a few return a bare array. Each endpoint states its shape.

### 3.10 Classification (TLP and PSPF) enforcement

Every stored object (submission, file, result, alert, signature, list entry, transfer, share) carries a `classification` string. Each user has a clearance in `User.classification`.

- **Presets.** `GANTRY_CLASSIFICATION_PRESET` selects the marking scheme: `tlp` (default: `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`) or `au_pspf_ism` (aliases `au-pspf-ism`, `pspf`, `ism`, `au`) for Australian Government PSPF/ISM markings. The preset is fixed per datastore. `GET /api/v4/system/classification` returns the active definition.
- **Lists and searches** silently drop items above the caller's clearance.
- **Point lookups** use either `ensure_accessible`, which returns 403 `Insufficient classification clearance`, or `ensure_accessible_or_not_found`, which returns a uniform 404 so callers cannot tell a hidden object from a missing one. Each endpoint says which.
- **Writes** that accept a `classification` normalise it with `normalize_and_check_classification`: empty means the scheme's unrestricted level; an invalid marking gives 400 `Invalid classification: <detail>`; a marking above the caller's clearance gives 403.
- **Egress.** Restricted markings are never sent to external services such as MetaDefender, VirusTotal, CAPE, SIEM sinks (unless `GANTRY_SIEM_ALLOW_RESTRICTED=true`) or TIP connectors. "Restricted" is decided by `is_restricted_for_egress` (`crates/gantry-services/src/external_intel.rs:60`): an empty or unparsable marking, any marking at or above the scheme's outbound block level (under TLP, `TLP:AMBER+STRICT` and `TLP:RED`; under PSPF, `PROTECTED` and above), or any marking carrying caveats or groups (for example `OFFICIAL//CABINET`). External analyser services use the related `is_tlp_red` helper (same file, line 85), which applies the same rule.
- When the marking engine is not enforcing, all classification checks pass.

### 3.11 Verdicts and scores

Scores map to verdicts as follows (`Verdict::from_score`, `crates/gantry-models/src/common.rs:42-50`). The same thresholds are returned in `system_config.verdict_thresholds` by `whoami` and `/api/v4/help/configuration`.

| Score | Verdict |
|---|---|
| `score < 0` | `safe` |
| `0 <= score < 100` | `info` |
| `100 <= score < 500` | `suspicious` |
| `500 <= score < 1000` | `malicious` |
| `score >= 1000` | `highly_malicious` |

A submission whose `max_score` reaches `GANTRY_ALERT_THRESHOLD` (default `500`) raises an alert.

### 3.12 Other conventions

- **Timestamps** are RFC 3339 strings in UTC.
- **Idempotency.** Only `POST /api/v4/transfer/submit` reads `Idempotency-Key` (24-hour retention). No other endpoint deduplicates retries.
- **Audit log.** Security-relevant actions append to a SHA-256 hash-chained audit log. Action names are listed per endpoint and the log is read through `/api/v4/system/audit*`.
- **Live events.** Many mutations publish events to `/api/v4/ws/events` ([section 14](#14-mcp-server-websockets-and-openapi)).

---

## 4. Endpoint index

"User" means any authenticated user (`AuthUser` or `CallerAuth`); "Admin" means `AdminUser`; "Worker" means `WorkerAuth`; "None" means no authentication. Extra role, owner or classification conditions are given in the endpoint's section.

| # | Method | Path | Auth | Section |
|---|---|---|---|---|
| 1 | GET | `/healthz` | None | Health, readiness and metrics |
| 2 | GET | `/readyz` | None | Health, readiness and metrics |
| 3 | GET | `/metrics` | Admin, unless `GANTRY_METRICS_PUBLIC=true` or `--no-auth` | Health, readiness and metrics |
| 4 | GET | `/api/v4/openapi.json` | None | OpenAPI |
| 5 | GET | `/api/v4/cdr/catalogue` | User | CDR policies and protect |
| 6 | GET | `/api/v4/cdr/policy` | User | CDR policies and protect |
| 7 | GET | `/api/v4/cdr/policy/{name}` | User | CDR policies and protect |
| 8 | PUT | `/api/v4/cdr/policy/{name}` | Admin | CDR policies and protect |
| 9 | DELETE | `/api/v4/cdr/policy/{name}` | Admin | CDR policies and protect |
| 10 | POST | `/api/v4/cdr/policy/{name}/reset` | Admin | CDR policies and protect |
| 11 | POST | `/api/v4/cdr/protect` | User | CDR policies and protect |
| 12 | GET | `/api/v4/gatekeeper/profile` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 13 | GET | `/api/v4/gatekeeper/profile/{name}` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 14 | PUT | `/api/v4/gatekeeper/profile/{name}` | Admin | Gatekeeper, DLP, SBOM, feeds and intel |
| 15 | DELETE | `/api/v4/gatekeeper/profile/{name}` | Admin | Gatekeeper, DLP, SBOM, feeds and intel |
| 16 | POST | `/api/v4/gatekeeper/evaluate` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 17 | GET | `/api/v4/dlp/policy` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 18 | PUT | `/api/v4/dlp/policy/{name}` | Admin | Gatekeeper, DLP, SBOM, feeds and intel |
| 19 | DELETE | `/api/v4/dlp/policy/{name}` | Admin | Gatekeeper, DLP, SBOM, feeds and intel |
| 20 | POST | `/api/v4/dlp/scan` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 21 | POST | `/api/v4/sbom/assess` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 22 | POST | `/api/v4/feeds/import` | Admin | Gatekeeper, DLP, SBOM, feeds and intel |
| 23 | GET | `/api/v4/intel/metadefender/status` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 24 | GET | `/api/v4/av/health` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 25 | POST | `/api/v4/intel/ioc` | User | Gatekeeper, DLP, SBOM, feeds and intel |
| 26 | GET | `/api/v4/intel/tip` | User | TIP connectors and STIX export |
| 27 | POST | `/api/v4/intel/tip` | Admin | TIP connectors and STIX export |
| 28 | DELETE | `/api/v4/intel/tip/{id}` | Admin | TIP connectors and STIX export |
| 29 | POST | `/api/v4/intel/tip/{id}/test` | Admin | TIP connectors and STIX export |
| 30 | POST | `/api/v4/intel/tip/{id}/sync` | Admin | TIP connectors and STIX export |
| 31 | POST | `/api/v4/intel/tip/{id}/push/{sid}` | Admin | TIP connectors and STIX export |
| 32 | GET | `/api/v4/intel/stix/submission/{sid}` | User | TIP connectors and STIX export |
| 33 | GET | `/api/v4/intel/stix/alert/{id}` | User | TIP connectors and STIX export |
| 34 | GET | `/api/v4/transfer/policy` | User | Transfers and quarantine |
| 35 | PUT | `/api/v4/transfer/policy/{name}` | Admin | Transfers and quarantine |
| 36 | DELETE | `/api/v4/transfer/policy/{name}` | Admin | Transfers and quarantine |
| 37 | POST | `/api/v4/transfer/submit` | User | Transfers and quarantine |
| 38 | GET | `/api/v4/transfer/quarantine` | User (approver, auditor or effective admin see all; others see own items) | Transfers and quarantine |
| 39 | GET | `/api/v4/transfer/quarantine/{id}` | User (approver, auditor or submitter) | Transfers and quarantine |
| 40 | POST | `/api/v4/transfer/quarantine/{id}/review` | User with role `approver`, or effective admin | Transfers and quarantine |
| 41 | GET | `/api/v4/transfer/quarantine/{id}/download` | User (approver, auditor or submitter; released items only) | Transfers and quarantine |
| 42 | GET | `/api/v4/transfer/quarantine/{id}/receipt` | User (submitter or effective admin) | Receipts, status and reports |
| 43 | POST | `/api/v4/transfer/receipt/verify` | User | Receipts, status and reports |
| 44 | GET | `/api/v4/transfer/status/{id}` | User (submitter or effective admin) | Receipts, status and reports |
| 45 | GET | `/api/v4/transfer/report/monthly` | Admin or auditor | Receipts, status and reports |
| 46 | POST | `/api/v4/diode/package` | Admin | Diode transport |
| 47 | POST | `/api/v4/diode/ingest` | Admin | Diode transport |
| 48 | GET | `/api/v4/diode/channels` | Admin | Diode transport |
| 49 | POST | `/api/v4/gatekeeper/structured/validate` | User | Structured Data Guard |
| 50 | POST | `/api/v4/gatekeeper/structured/sanitize` | User | Structured Data Guard |
| 51 | GET | `/api/v4/transfer/connectors` | Admin | Transfer connectors |
| 52 | PUT | `/api/v4/transfer/connectors/{id}` | Admin | Transfer connectors |
| 53 | DELETE | `/api/v4/transfer/connectors/{id}` | Admin | Transfer connectors |
| 54 | POST | `/api/v4/transfer/connectors/{id}/run` | Admin | Transfer connectors |
| 55 | GET | `/api/v4/shares` | User (effective admin/auditor see all) | External shares |
| 56 | POST | `/api/v4/shares` | User | External shares |
| 57 | DELETE | `/api/v4/shares/{id}` | User (creator or effective admin) | External shares |
| 58 | GET | `/api/v4/public/share/{token}` | None (share token; optional `X-Share-Passphrase`) | External shares |
| 59 | POST | `/api/v4/public/share/{token}/upload` | None (share token; passphrase if set) | External shares |
| 60 | GET | `/api/v4/public/share/{token}/download` | None (share token; passphrase if set) | External shares |
| 61 | GET | `/api/v4/auth/mfa/status` | User | MFA |
| 62 | POST | `/api/v4/auth/mfa/enroll` | User, session cookie only (API keys rejected) | MFA |
| 63 | POST | `/api/v4/auth/mfa/verify` | User, session cookie only (API keys rejected) | MFA |
| 64 | POST | `/api/v4/auth/mfa/disable` | User, session cookie only (API keys rejected) | MFA |
| 65 | GET | `/api/v4/auth/sso/providers` | None (admins see full config) | SSO, OIDC and LDAP |
| 66 | PUT | `/api/v4/auth/sso/providers/{id}` | Admin | SSO, OIDC and LDAP |
| 67 | DELETE | `/api/v4/auth/sso/providers/{id}` | Admin | SSO, OIDC and LDAP |
| 68 | GET | `/api/v4/auth/oidc/{id}/authorize` | None | SSO, OIDC and LDAP |
| 69 | GET | `/api/v4/auth/oidc/callback` | None (OIDC `state` + binding cookie) | SSO, OIDC and LDAP |
| 70 | GET | `/api/v4/auth/sso/callback` | None (OIDC `state` + binding cookie) | SSO, OIDC and LDAP |
| 71 | GET | `/api/v4/auth/directory` | Admin | SSO, OIDC and LDAP |
| 72 | PUT | `/api/v4/auth/directory` | Admin | SSO, OIDC and LDAP |
| 73 | GET | `/api/v4/user/whoami` | User | Auth and session |
| 74 | POST | `/api/v4/auth/login` | None (credentials in body) | Auth and session |
| 75 | POST | `/api/v4/auth/logout` | None (reads `gantry_session` cookie) | Auth and session |
| 76 | POST | `/api/v4/auth/apikey` | User | API keys |
| 77 | DELETE | `/api/v4/auth/apikey/{name}` | User | API keys |
| 78 | POST | `/api/v4/submit` | User | Submit and ingest |
| 79 | POST | `/api/v4/ingest` | User | Submit and ingest |
| 80 | GET | `/api/v4/submission` | User | Submissions |
| 81 | GET | `/api/v4/submission/full/{sid}` | User | Submissions |
| 82 | GET | `/api/v4/submission/tree/{sid}` | User | Submissions |
| 83 | GET | `/api/v4/submission/summary/{sid}` | User | Submissions |
| 84 | POST | `/api/v4/submission/{sid}/resubmit` | User | Submissions |
| 85 | GET | `/api/v4/submission/{sid}` | User | Submissions |
| 86 | DELETE | `/api/v4/submission/{sid}` | User (owner) or effective admin | Submissions |
| 87 | GET | `/api/v4/file/info/{sha256}` | User | Files and results |
| 88 | GET | `/api/v4/file/result/{sha256}` | User | Files and results |
| 89 | GET | `/api/v4/file/hex/{sha256}` | User | Files and results |
| 90 | GET | `/api/v4/file/strings/{sha256}` | User | Files and results |
| 91 | GET | `/api/v4/file/download/{sha256}` | User | Files and results |
| 92 | GET | `/api/v4/file/disarm/{sha256}/info` | User | Files and results |
| 93 | GET | `/api/v4/file/disarm/{sha256}` | User | Files and results |
| 94 | GET | `/api/v4/result/{key}` | User | Files and results |
| 95 | GET | `/api/v4/error/{key}` | User | Files and results |
| 96 | GET | `/api/v4/hash_search/{hash}` | User | Files and results |
| 97 | GET | `/api/v4/ontology/submission/{sid}` | User | Files and results |
| 98 | GET | `/api/v4/alert` | User | Alerts |
| 99 | GET | `/api/v4/alert/statistics` | User | Alerts |
| 100 | POST | `/api/v4/alert/batch` | User | Alerts |
| 101 | POST | `/api/v4/alert/label/{alert_id}` | User | Alerts |
| 102 | DELETE | `/api/v4/alert/label/{alert_id}/{label}` | User | Alerts |
| 103 | POST | `/api/v4/alert/priority/{alert_id}` | User | Alerts |
| 104 | POST | `/api/v4/alert/status/{alert_id}` | User | Alerts |
| 105 | PUT | `/api/v4/alert/verdict/{alert_id}/{verdict}` | User | Alerts |
| 106 | POST | `/api/v4/alert/verdict/{alert_id}/{verdict}` | User | Alerts |
| 107 | POST | `/api/v4/alert/ownership/{alert_id}` | User | Alerts |
| 108 | GET | `/api/v4/alert/{alert_id}` | User | Alerts |
| 109 | GET | `/api/v4/workflow` | User | Workflows |
| 110 | POST | `/api/v4/workflow` | Admin | Workflows |
| 111 | POST | `/api/v4/workflow/{id}/run` | Admin | Workflows |
| 112 | GET | `/api/v4/workflow/{id}` | User | Workflows |
| 113 | PUT | `/api/v4/workflow/{id}` | Admin | Workflows |
| 114 | DELETE | `/api/v4/workflow/{id}` | Admin | Workflows |
| 115 | GET | `/api/v4/search/fields` | User | Search |
| 116 | GET | `/api/v4/search/{index}` | User | Search |
| 117 | GET | `/api/v4/service/all` | User | Services |
| 118 | GET | `/api/v4/service/constants` | User | Services |
| 119 | GET | `/api/v4/service/{name}` | User | Services |
| 120 | PUT | `/api/v4/service/{name}` | Admin | Services |
| 121 | GET | `/api/v4/signature` | User | Signatures |
| 122 | POST | `/api/v4/signature` | Admin | Signatures |
| 123 | PUT | `/api/v4/signature/change_status/{id}/{status}` | Admin | Signatures |
| 124 | GET | `/api/v4/signature/{id}` | User | Signatures |
| 125 | PUT | `/api/v4/signature/{id}` | Admin | Signatures |
| 126 | DELETE | `/api/v4/signature/{id}` | Admin | Signatures |
| 127 | GET | `/api/v4/heuristic` | User | Heuristics |
| 128 | GET | `/api/v4/heuristic/{id}` | User | Heuristics |
| 129 | GET | `/api/v4/badlist` | User | Badlist and safelist |
| 130 | POST | `/api/v4/badlist` | Admin | Badlist and safelist |
| 131 | PUT | `/api/v4/badlist/enable/{id}` | Admin | Badlist and safelist |
| 132 | GET | `/api/v4/badlist/{id}` | User | Badlist and safelist |
| 133 | DELETE | `/api/v4/badlist/{id}` | Admin | Badlist and safelist |
| 134 | GET | `/api/v4/safelist` | User | Badlist and safelist |
| 135 | POST | `/api/v4/safelist` | Admin | Badlist and safelist |
| 136 | PUT | `/api/v4/safelist/enable/{id}` | Admin | Badlist and safelist |
| 137 | GET | `/api/v4/safelist/{id}` | User | Badlist and safelist |
| 138 | DELETE | `/api/v4/safelist/{id}` | Admin | Badlist and safelist |
| 139 | GET | `/api/v4/user/list` | Admin | Users |
| 140 | GET | `/api/v4/user/settings/{username}` | User (self) or effective admin | Users |
| 141 | POST | `/api/v4/user/settings/{username}` | User (self) or effective admin | Users |
| 142 | DELETE | `/api/v4/user/{username}/mfa` | Admin | Users |
| 143 | GET | `/api/v4/user/{username}` | User (self) or effective admin | Users |
| 144 | POST | `/api/v4/user/{username}` | User (self) or effective admin | Users |
| 145 | DELETE | `/api/v4/user/{username}` | Admin | Users |
| 146 | GET | `/api/v4/system/status` | User | System |
| 147 | GET | `/api/v4/system/icap` | User | System |
| 148 | GET | `/api/v4/system/mde` | Admin | System |
| 149 | GET | `/api/v4/system/audit` | Admin | Security audit log |
| 150 | GET | `/api/v4/system/audit/verify` | Admin | Security audit log |
| 151 | GET | `/api/v4/system/audit/export` | Admin | Security audit log |
| 152 | GET | `/api/v4/system/classification` | User | System |
| 153 | GET | `/api/v4/system/sinks` | Admin | SIEM output sinks |
| 154 | POST | `/api/v4/system/sinks` | Admin | SIEM output sinks |
| 155 | DELETE | `/api/v4/system/sinks/{id}` | Admin | SIEM output sinks |
| 156 | POST | `/api/v4/system/sinks/{id}/test` | Admin | SIEM output sinks |
| 157 | GET | `/api/v4/system/sinks/{id}/dlq` | Admin | SIEM output sinks |
| 158 | POST | `/api/v4/system/sinks/{id}/dlq/replay` | Admin | SIEM output sinks |
| 159 | GET | `/api/v4/help/configuration` | User | System |
| 160 | PUT | `/api/v1/service/register` | Worker | External service worker API |
| 161 | GET | `/api/v1/service/task` | Worker | External service worker API |
| 162 | POST | `/api/v1/service/task` | Worker | External service worker API |
| 163 | POST | `/api/v1/service/task/poll` | Worker | External service worker API |
| 164 | GET | `/api/v1/service/file/{sha256}` | Worker | External service worker API |
| 165 | PUT | `/api/v1/service/file/{sha256}` | Worker | External service worker API |
| 166 | POST | `/api/v4/mcp` | User (per-tool ACL; see MCP) | MCP server |
| 167 | GET | `/api/v4/ws/submission/{sid}` | User | WebSockets |
| 168 | GET | `/api/v4/ws/events` | User | WebSockets |

---

## 5. Auth, session and API keys

Source: `crates/gantry-server/src/routes/auth.rs`. All four mutating routes and `whoami` sit under the 15-second `/api/v4/auth/` or `/api/v4/user/` timeout.

#### `GET /api/v4/user/whoami`

**Auth:** `AuthUser` (API key needs `R`).

**Purpose:** Returns the calling user, the active classification definition and UI constants. The web UI calls this on start-up.

**Parameters:** none.

**Response** (`api_response`):

| Field | Type | Notes |
|---|---|---|
| `username` | string | |
| `name` | string | |
| `email` | string or null | |
| `classification` | string | The caller's clearance. |
| `roles` | string[] | |
| `is_admin` | bool | The user flag; not adjusted for API-key ACLs. |
| `is_active` | bool | |
| `settings` | `UserSettings` | See [section 6](#6-users-and-mfa). |
| `classification_definition` | object | Same payload as `GET /api/v4/system/classification`: `enforce`, `unrestricted`, `restricted`, `dynamic_groups`, `levels[]` (`lvl`, `name`, `short_name`, `aliases`, `description`, `is_hidden`, `outbound_blocked`, `css`, `styles{color,banner,text}`), `levels_map` (name, short name and alias to level number), `required`, `groups`, `subgroups`. |
| `system_config` | object | `version`, `no_auth`, `alert_threshold`, `max_file_size`, `default_ttl`, `default_max_depth`, `default_max_extracted`, `stages` (service stage names), `verdict_thresholds` (`{safe:-1, info:0, suspicious:100, malicious:500, highly_malicious:1000}`). |
| `no_auth` | bool | `true` when the server runs in no-auth mode. |
| `session_idle_secs` | int | Seconds without activity before the session ends. `0` means no limit. |

**Errors:** the [authentication errors](#22-resolution-order-authuser).

```bash
curl -sS -H "Authorization: Bearer $GANTRY_APIKEY" "$GANTRY/api/v4/user/whoami"
```

#### `POST /api/v4/auth/login`

**Auth:** none. Credentials are in the body.

**Purpose:** Verifies a username and password (and a TOTP or recovery code when MFA is enabled), creates a session, and sets the `gantry_session` cookie.

**Body limit:** 8 KiB. `Content-Type: application/json` is required (axum `Json` extractor).

**Request body** (`LoginRequest`):

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `user` | string | yes | — | Alias `username`. Trimmed. 1–256 bytes. |
| `password` | string | yes | — | Non-empty, at most 1024 bytes. |
| `totp_code` | string | no | `null` | At most 32 bytes. Required (or `recovery_code`) when the account has MFA enabled. 6-digit code; one 30-second step of clock skew is accepted, and a code cannot be replayed. |
| `recovery_code` | string | no | `null` | At most 64 bytes. Single-use. Used only when `totp_code` is absent or blank. |

**Response (200):** `api_response` = `{ "username": string, "privileges": string[], "session_duration": 86400 }`. `privileges` is `["R","W","E","C"]` for administrators and `["R","W"]` for everyone else. Headers: `Set-Cookie: gantry_session=<token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400` (plus `; Secure` over HTTPS, as decided by `GANTRY_COOKIE_SECURE` or `X-Forwarded-Proto: https`), `Cache-Control: no-store`, `Pragma: no-cache`.

**MFA challenge (401):** when the account has MFA enabled and neither code was supplied, the response is HTTP 401 with a non-null payload, so the client can prompt for a code:

```json
{ "api_response": { "mfa_required": true },
  "api_error_message": "Multi-factor authentication required: enter a 6-digit TOTP code or recovery code",
  "api_server_version": "0.1.0", "api_status_code": 401 }
```

**Errors:**

| Status | Message | Cause |
|---|---|---|
| 400 | `Username and password are required` | Empty `user` (after trimming) or empty `password`. |
| 400 | `Username exceeds maximum allowed length of 256 bytes` | |
| 400 | `Password exceeds maximum allowed length of 1024 bytes` | |
| 400 | `MFA verification code exceeds maximum allowed length` | `totp_code` over 32 or `recovery_code` over 64 bytes. |
| 401 | `Invalid username or password` | Unknown user, wrong password, inactive account, or the account's password changed or it was deactivated while the login was being verified. The message is identical in all cases, and an unknown user still runs a dummy Argon2id verification to equalise timing. |
| 401 | `Too many failed login attempts; please wait before retrying` | Login throttle (below). Note: 401, not 429. |
| 401 | `Too many failed MFA attempts; please wait before retrying` | MFA throttle (below). |
| 401 | `Invalid MFA verification or recovery code` | Wrong, replayed or already-used code. |
| 429 | `Authentication service is busy; please retry shortly` | More than 8 concurrent Argon2id verifications (`MAX_CONCURRENT_ARGON2_JOBS`). |

**Throttling** (`state.rs:175-247`). Attempts are counted *before* the password check, in fixed 5-minute windows, keyed by the peer IP (`local` when unavailable, for example under TLS where the peer address type differs):

| Key | Limit per 5 minutes | Reset |
|---|---|---|
| `login_ip:<ip>` | 60 attempts | window expiry only |
| `login:<ip>:<lower-cased username>` | 15 attempts | cleared on successful login and when an MFA challenge is issued |
| `mfa_login:<ip>:<lower-cased username>` | 5 code attempts | cleared on a successful code |

**Audit log** (`auth.login`, target = username): outcomes `success` (detail `{is_admin}`), `failure` (detail `reason`: `unknown_user`, `invalid_password`, `inactive_account` or `account_changed_during_login`), `rate_limited`, `mfa_challenge`, `mfa_rate_limited`, `mfa_invalid`. A successful login also updates `last_login`.

```bash
# Step 1: password only
curl -sS -c jar.txt -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"<password>"}' "$GANTRY/api/v4/auth/login"
# If the response is 401 with api_response.mfa_required = true, repeat with a code:
curl -sS -c jar.txt -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"<password>","totp_code":"123456"}' "$GANTRY/api/v4/auth/login"
```

#### `POST /api/v4/auth/logout`

**Auth:** none required. The handler reads every `gantry_session` cookie on the request.

**Purpose:** Deletes the sessions named by the request's cookies and clears the cookie. It is POST-only so that a cross-site link cannot log a user out.

**Parameters:** none. No body is read.

**Response (200):** `api_response` = `{ "success": true }`, always, even when no cookie or an unknown token was sent. Headers: `Set-Cookie: gantry_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` (plus `; Secure` over HTTPS), `Cache-Control: no-store`, `Pragma: no-cache`.

**Behaviour notes:** API keys are not affected. When a session was found, the audit log records `auth.logout` with outcome `success`. The CSRF Origin check (section 3.6) applies because the request carries the session cookie.

```bash
curl -sS -b jar.txt -X POST "$GANTRY/api/v4/auth/logout"
```

#### `POST /api/v4/auth/apikey`

**Auth:** `CallerAuth`. An API-key caller needs `W` (it is a POST).

**Purpose:** Mints a new API key for the calling user. The raw key is returned once and cannot be retrieved later.

**Request body** (`CreateApiKeyRequest`, JSON):

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed. 1–128 bytes, no control characters. A name already used by one of your keys is rejected with 409; the existing key is unchanged. |
| `acl` | string[] | no | `["R","W"]` | Each entry is trimmed and upper-cased, and must be `R`, `W`, `E` or `C`. Duplicates are removed. An empty or missing list gives the default. |

**Privilege rules:**

1. Requesting `E` or `C` requires an effective administrator (`is_admin`, and if calling with an API key, that key must hold `E`/`C`).
2. An API-key caller can only mint keys whose ACLs its own key already allows (`E`/`C` allow everything).

**Response (200):** `api_response` = `{ "apikey": "gnt_<48 hex>", "name": string, "acl": string[] }`. Headers `Cache-Control: no-store` and `Pragma: no-cache`.

**Errors:**

| Status | Message |
|---|---|
| 400 | `API key name cannot be empty` |
| 400 | `API key name must be at most 128 bytes without control characters` |
| 400 | `Invalid API key ACL '<entry>'; expected one of: R, W, E, C` |
| 401 | `Account is no longer active` (user was deleted or deactivated concurrently) |
| 409 | `An API key named '<name>' already exists; delete it first or choose another name` |
| 403 | `Administrator privileges with extended ('E') ACL are required to mint E/C API keys` |
| 403 | `API key lacks required '<acl>' ACL to mint a key with that permission` |

**Audit log:** `auth.apikey.create`, target = key name, detail `{acl}`.

```bash
curl -sS -b jar.txt -H 'Content-Type: application/json' \
  -d '{"name":"ci-pipeline","acl":["R","W"]}' "$GANTRY/api/v4/auth/apikey"
```

#### `DELETE /api/v4/auth/apikey/{name}`

**Auth:** `CallerAuth`. An API-key caller needs `W`.

**Purpose:** Revokes one of the calling user's own API keys by name. There is no endpoint for listing keys separately; the key names, ACLs, `created` and `last_used` appear in the `api_keys` map of `GET /api/v4/user/{username}`.

**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `name` | string | yes | Exact key name (not trimmed). |

**Privilege rule:** when the caller uses an API key without `E`/`C`, it may only revoke a key whose ACLs it dominates (every ACL on the target is allowed by the caller's key). For example an `R,W` key cannot revoke an `E` key.

**Response (200):** `api_response` = `{ "success": true }`.

**Errors:**

| Status | Message |
|---|---|
| 401 | `Account is no longer active` |
| 403 | `Insufficient API key ACL to revoke a higher-privilege API key` |
| 404 | `API key '<name>' not found` |

**Audit log:** `auth.apikey.delete`, target = key name.

```bash
curl -sS -X DELETE -H "Authorization: Bearer $GANTRY_APIKEY" "$GANTRY/api/v4/auth/apikey/ci-pipeline"
```

---

## 6. Users and MFA

Sources: `crates/gantry-server/src/routes/user.rs` (user management) and `routes/transfers.rs:4340-4710` (TOTP MFA lifecycle). All routes here have the 15-second `/api/v4/auth/` or `/api/v4/user/` timeout. The MFA routes reject API keys (unless the server runs in no-auth mode), so in practice they need a browser session cookie.

### Users

**`User` object:**

| Key | Type | Notes |
|---|---|---|
| `username` | string | Input alias `uname` |
| `name` | string | |
| `email` | string or null | |
| `classification` | string | Clearance. Default `TLP:CLEAR`. |
| `roles` | string[] | Free-form; for example `administration`, `submission_create`, `submission_view`, `approver`, `auditor` |
| `is_admin` | bool | |
| `is_active` | bool | Default `true` |
| `api_keys` | object | Map of key name to `{ name, acl: string[], created, last_used, expiry_ts }`. The key hash is never serialised. |
| `settings` | `UserSettings` | |
| `groups` | string[] | |
| `created` | datetime | |
| `last_login` | datetime or null | |

The password hash is never serialised.

**`UserSettings` object.** All fields are optional on input; any field that is omitted takes the default shown:

| Key | Type | Default | Notes |
|---|---|---|---|
| `classification` | string | `TLP:CLEAR` | Not normalised or validated by the settings handlers |
| `deep_scan` | bool | `false` | |
| `description` | string | `""` | |
| `download_encoding` | string | `raw` | |
| `expand_min_score` | i32 | `500` | |
| `ignore_cache` | bool | `false` | |
| `ignore_filtering` | bool | `false` | |
| `ignore_recursion_prevention` | bool | `false` | |
| `priority` | u16 | `1000` | |
| `submission_view` | string | `report` | |
| `ttl` | u32 | `30` | Clamped to 1–365 on save |
| `theme` | string | `dark` | |
| `services` | object | `{selected:[],excluded:[],resubmit:[],rescan:[]}` | Each is a string[] |

#### `GET /api/v4/user/list`
**Auth:** `AdminUser`.
**Purpose:** List all users.
**Response:** `{ items: User[], total }`, sorted by username ascending.
**Errors:** Standard `AdminUser` errors. 408 after 15 s.

#### `GET /api/v4/user/{username}`
**Auth:** `CallerAuth`. Allowed for the user themself (exact, case-sensitive match) or an effective administrator. An administrator using an API key without `E` or `C` is treated as a normal user.
**Purpose:** Fetch one user.
**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `username` | string | Yes | Not trimmed |

**Response:** `User`.
**Errors:**
- 403 `Cannot inspect another user's profile`
- 404 `User '{username}' not found`

#### `POST /api/v4/user/{username}`
**Auth:** `CallerAuth`. A non-administrator may only update themself. Only an effective administrator may create users or change administrative fields.
**Purpose:** Create a user (administrator only), or update an existing user.
**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `username` | string | Yes | Trimmed. Must not be empty; at most 256 bytes. |

**Request body:**

| Name | Type | Required | Default (on create) | Notes |
|---|---|---|---|---|
| `name` | string | No | username | |
| `email` | string | No | null | A blank value sets null |
| `password` | string | **Yes on create** | — | At most 1024 bytes. An empty string means "no change". |
| `current_password` | string | Required for non-administrator password changes | — | At most 1024 bytes. Verified whenever supplied alongside `password`, including by administrators. |
| `classification` | string | No | Unrestricted marking | Administrator only. Normalised with auto-select markings suppressed. |
| `roles` | string[] | No | `["administration"]` if `is_admin`, else `["submission_create","submission_view"]` | Administrator only |
| `is_admin` | bool | No | `false` | Administrator only |
| `is_active` | bool | No | `true` | Administrator only |
| `groups` | string[] | No | `["USERS"]` | Administrator only |
| `settings` | `UserSettings` | No | Defaults, with `classification` set to the user's clearance | Replaces the whole settings object. `ttl` is clamped. |
| `create_only` | bool | No | `false` | When `true`, the request only creates: if the username already exists it fails with 409 `User '{u}' already exists` and nothing is changed. The console's Create user form sets it. |
| `must_change_password` | bool | No | unchanged, or `false` for a new user | Administrators only, about other people. While it is `true`, the user can do nothing but choose a new password, in open sessions too. |

On update, administrator-only fields sent by a non-administrator are silently ignored.

**Response:** `{ "success": true }`.
**Errors:**
- Input:
  - 400 `Username cannot be empty`
  - 400 `Username exceeds maximum allowed length of 256 bytes`
  - 400 `Password exceeds maximum allowed length of 1024 bytes`
- Authorisation and account state:
  - 403 `Cannot modify another user's account`
  - 401 `Account is no longer active` (non-administrator whose own record no longer exists)
- Password policy (`GANTRY_ISM_PASSWORD_POLICY`), 400:
  - `ISM-0421 password policy requires either a passphrase of at least 14 characters or a password of at least 10 characters with 3 of 4 character classes (uppercase, lowercase, digit, symbol)`
  - `ISM-0421 password policy requires passwords shorter than 14 characters to include at least 3 of 4 character classes (uppercase, lowercase, digit, symbol)`
- Password change:
  - 400 `current_password is required when changing your password`
  - 429 `Too many password verification attempts; please wait before retrying`
  - 429 `Authentication service is busy; please retry shortly`
  - 401 `Current password is incorrect`
- Concurrent changes:
  - 401 `User account is disabled`
  - 409 `Account credentials changed concurrently; please re-authenticate and retry`
- Create:
  - 409 `User '{u}' already exists` (with `create_only: true`, or when another request created the same username first; the insert is atomic)
  - 409 `Username '{u}' was previously deleted and cannot be reused` (case-insensitive tombstone check)
  - 400 `Password is required when creating a new user`
- Other:
  - 400 classification normalisation error text
  - 404 `User '{u}' not found` (deleted during the update)
  - 500 `Internal server error`

**Behaviour notes:**
- **Password verification limits.** Attempts are limited to 15 per 300 s per `pwchange:{lower-case username}`. The counter is cleared after a correct password. Argon2id work is gated by a non-blocking semaphore.
- **`--no-auth`.** Skips `current_password` verification.
- **ISM password policy.** When `GANTRY_ISM_PASSWORD_POLICY` is on, a passphrase of 14 or more characters is accepted. A password of 10–13 characters needs 3 of 4 character classes.
- **Credential revocation.** The update runs in one IMMEDIATE transaction. If the account is deactivated, the password changes, admin is removed, any role is removed, or clearance is lowered, then the stored API keys are cleared. After commit, the following also happen: all API keys are revoked; all of the user's sessions are deleted, **except the caller's own session cookie when a user updates their own active account with a session** (so a self-service password change keeps you signed in); shares created by the user are revoked; and the user's enabled workflows are disabled. All of these happen whenever any of those conditions is true, including a password change alone (see [Appendix B](#appendix-b-discrepancies-found-in-the-code-and-existing-docs)).
- **Audit actions:**
  - Failed `current_password` check: `user.password_change` with outcome `failure` and detail `{reason: "invalid_current_password"}`.
  - Successful update: `user.password_change` if the password changed, otherwise `user.update`. Detail is `{is_admin, is_active, classification, sessions_revoked, current_session_kept, api_keys_revoked, shares_and_workflows_revoked}`.
  - Create: `user.create` with detail `{is_admin, is_active, classification, sessions_revoked: false}`.
- **Username matching.** The handler does not check for a case-insensitive collision with an existing live username when creating a user.

```bash
curl -fsS -X POST https://gantry.example/api/v4/user/jsmith \
  -H "X-User: admin" -H "X-Apikey: $ADMIN_E_KEY" -H "Content-Type: application/json" \
  -d '{"name":"Jane Smith","email":"jane@example.gov.au","password":"correct horse battery staple",
       "classification":"TLP:AMBER","roles":["submission_create","submission_view","approver"]}'
```

#### `DELETE /api/v4/user/{username}`
**Auth:** `AdminUser`.
**Purpose:** Delete a user permanently.
**Path parameters:** `username` (string, required, not trimmed).
**Response:** `{ "success": true }`.
**Errors:**
- 400 `You cannot delete your own account`
- 404 `User '{username}' not found`

**Behaviour notes:**
- In one transaction, deletes the user's sessions, API keys, MFA record and related idempotency keys. It also revokes the user's shares and disables workflows they created.
- Records a tombstone in `deleted_usernames`, so the name cannot be reused.
- Appends audit entry `user.delete`.

#### `DELETE /api/v4/user/{username}/mfa`
**Auth:** `AdminUser`. There is no self-check and no MFA step-up.
**Purpose:** Reset a locked-out user's TOTP enrolment.
**Path parameters:** `username` (string, required).
**Response:** `{ "success": true, "mfa_removed": bool }`. `mfa_removed` is `false` if the user had no MFA record.
**Errors:** 404 `User '{username}' not found`.
**Behaviour notes:**
- Deletes the MFA record and all of the user's sessions, and revokes all of their API keys.
- Appends audit entry `user.mfa.reset` with detail `{mfa_removed}`.

#### `GET /api/v4/user/settings/{username}`
**Auth:** `CallerAuth`. Allowed for the user themself or an effective administrator.
**Purpose:** Read a user's settings.
**Response:** `UserSettings`.
**Errors:**
- 403 `Cannot view another user's settings`
- 404 `User '{username}' not found`

#### `POST /api/v4/user/settings/{username}`
**Auth:** `CallerAuth`. Allowed for the user themself or an effective administrator.
**Purpose:** Replace a user's settings.
**Request body:** A complete `UserSettings` object. This is a **full replacement**: omitted fields reset to their defaults and are not merged. `ttl` is clamped to 1–365.
**Response:** `{ "success": true }`.
**Errors:**
- 403 `Cannot modify another user's settings`
- 404 `User '{username}' not found or inactive`
- Axum 422 or 400 for type errors

**Behaviour notes:** Atomic update that applies only to active users. No audit entry is written.

### TOTP multi-factor authentication

`UserMfaRecord` (stored, never serialised to clients): `username`, `secret_b32`, `enabled`, `enrolled_at`, `last_used_step`, `recovery_hashes` (SHA-256 hex of each canonical recovery code).

### Model: `MfaStatusResponse` (`transfer.rs:739`)

| Field | Type | Default |
|---|---|---|
| `enabled` | bool | `false` |
| `enrolled_at` | RFC 3339 \| null | `null` |
| `recovery_codes_remaining` | usize | `0` |
| `pending` | bool | `false` |

### Request bodies

`MfaEnrollRequest`:

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `current_password` | string | when auth is enabled | null | Trimmed. Empty counts as absent. |

`MfaCodeRequest`, used by verify and disable:

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `totp_code` | string | see endpoint | null | 6 digits; whitespace removed before checking. |
| `code` | string | — | null | Fallback for `totp_code`. |
| `recovery_code` | string | — | null | Disable only. |
| `current_password` | string | disable, when auth is enabled | null | |

### TOTP and recovery code parameters (`enterprise_auth.rs`)

- Secret: 20 random bytes, RFC 4648 Base32 without padding (32 characters).
- Codes: RFC 6238, HMAC-SHA1, 6 digits, 30 s period. Verify and disable accept ±1 step and compare in constant time.
- Recovery codes: 8 per enrolment, format `XXXX-XXXX-XXXX` from the alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`. Matching is case-insensitive and ignores hyphens and whitespace.
- Rate limit: buckets `mfa_enroll:`, `mfa_verify:` and `mfa_disable:` followed by the lowercased username. Each allows 5 attempts (`MAX_MFA_ATTEMPTS`) per 300 s window, counted per attempt, not per failure. The bucket is cleared on success.

#### `GET /api/v4/auth/mfa/status`
**Auth:** `CallerAuth`. API keys need ACL `R`.
**Purpose:** Returns the caller's MFA enrolment status.
**Path parameters / Query parameters / Request body:** None.
**Response:** `api_response` = `MfaStatusResponse`. With no record, `{enabled:false, enrolled_at:null, recovery_codes_remaining:0, pending:false}`. `signed_in_with_mfa` says whether a second factor was used for this session, and `single_sign_on` whether the account belongs to an identity provider. A pending (unverified) enrolment shows `enabled:false`, `pending:true` and `recovery_codes_remaining:8`.
**Errors:** Standard auth errors.

#### `POST /api/v4/auth/mfa/enroll`
**Auth:** `CallerAuth`. When auth is enabled, API keys are rejected; a session cookie is in practice required (`X-User` + `X-Apikey` and Bearer both count as API keys). `current_password` is also required when auth is enabled.
**Purpose:** Starts enrolment. Generates a new secret and 8 recovery codes, stored as a pending (disabled) record. MFA stays off until verify succeeds.

**Request body:** `MfaEnrollRequest`. Read as raw bytes, so an empty or whitespace-only body is accepted as `{}` and `Content-Type` is not checked.

**Response** (no-store): `api_response`:
- `secret_b32` (string)
- `otpauth_uri`: `otpauth://totp/Gantry:<pct-username>?secret=<secret>&issuer=Gantry&algorithm=SHA1&digits=6&period=30`
- `recovery_codes`: string[8], shown once only

**Errors** (in order of evaluation)

| Status | Message |
|---|---|
| 403 | `"MFA enrollment requires an interactive browser session (API keys are not permitted)"` |
| 409 | `"MFA is already enabled for this account; disable existing MFA with a valid code before re-enrolling"` |
| 400 | `"Invalid JSON payload: …"` |
| 429 | `"Too many MFA enrollment attempts; please wait before retrying"` (auth enabled only) |
| 401 | `"current_password is required to start MFA enrollment"` |
| 401 | `"Invalid current password"` |
| 409 | Same "already enabled" text, from the atomic pending insert race |

**Behaviour notes:**
- Calling enroll again while a pending record exists replaces the pending secret and codes.
- Password verification is Argon2, limited by a semaphore.
- In `--no-auth` mode the API-key, rate-limit and password checks are skipped.
- Audit action `auth.mfa_enroll_started`, outcome `success`, detail `{recovery_codes_issued: 8}`.

#### `POST /api/v4/auth/mfa/verify`
**Auth:** `CallerAuth`. API keys are rejected when auth is enabled.
**Purpose:** Confirms a pending enrolment with a TOTP code and switches MFA on.

**Request body:** `MfaCodeRequest`. `totp_code` (or `code`) is required.

**Response** (no-store): `api_response` = `MfaStatusResponse` (`enabled: true`, `enrolled_at`, `recovery_codes_remaining`). When auth is enabled it also sends `Set-Cookie: gantry_session=<new token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=<session_duration_secs, default 86400>[; Secure]`. `Secure` is added when cookie-secure or TLS is on, or when the first `X-Forwarded-Proto` value is `https`.

**Errors**

| Status | Message |
|---|---|
| 403 | `"MFA activation requires an interactive browser session (API keys are not permitted)"` |
| 429 | `"Too many MFA verification attempts; please wait before retrying"` (also applies in no-auth mode) |
| 400 | `"MFA enrollment has not been started for this user"` |
| 409 | `"MFA is already enabled for this account"` |
| 400 | `"totp_code is required"` |
| 401 | `"Invalid TOTP verification code"` |
| 401 | `"TOTP code has already been used; wait for the next 30-second window"` |
| 409 | `"MFA is already enabled or pending enrollment no longer exists"` |

**Behaviour notes:**
- On success, every API key the user holds is revoked and every session for the user is deleted. A fresh session is then issued, except in no-auth mode, where no session is created and no cookie is set.
- `last_used_step` is set to the matched step.
- Audit action `auth.mfa_enabled`, detail `{enrolled_at, api_keys_revoked, session_rotated}`.

#### `POST /api/v4/auth/mfa/disable`
**Auth:** `CallerAuth`. API keys are rejected when auth is enabled. When MFA is enabled (and auth is enabled), `current_password` plus a valid TOTP code or recovery code are required.
**Purpose:** Turns MFA off, or deletes a pending enrolment.

**Request body:** `MfaCodeRequest`.

**Response** (no-store): `api_response` = `{enabled:false, enrolled_at:null, recovery_codes_remaining:0, pending:false}`.

**Errors**

| Status | Message |
|---|---|
| 403 | `"MFA disablement requires an interactive browser session (API keys are not permitted)"` |
| 429 | `"Too many MFA disable attempts; please wait before retrying"` |
| 401 | `"current_password is required to disable MFA"` |
| 401 | `"Invalid current password"` |
| 401 | `"TOTP code has already been used; wait for the next 30-second window"` |
| 401 | `"Valid totp_code or recovery_code is required to disable MFA"` |
| 409 | `"MFA was concurrently enabled; provide current_password and a TOTP or recovery code to disable it"` |

**Behaviour notes:**
- **Enabled MFA.** `totp_code`/`code` is tried as TOTP first; the step is advanced atomically, so a replay gives 401 straight away. If that is not verified, `recovery_code` (or `totp_code`/`code`) is tried as a recovery code, which is consumed atomically. The MFA record is then deleted, and every session for the user except the cookie on the current request is deleted.
- **Pending (not enabled) record.** It is deleted only if it is still disabled. No password or code is needed.
- **No record.** Returns 200 with the default status and writes no audit entry.
- Audit action `auth.mfa_disabled`, detail `{was_enabled}`.

```bash
# 1. Start enrolment (session cookie required; API keys rejected)
curl -sS -b cookies.txt -c cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"<password>"}' \
  https://gantry.example/api/v4/auth/mfa/enroll
# -> api_response.secret_b32, .otpauth_uri, .recovery_codes (shown once)

# 2. Confirm with a code from the authenticator app (rotates the session cookie)
curl -sS -b cookies.txt -c cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"totp_code":"123456"}' \
  https://gantry.example/api/v4/auth/mfa/verify

# Disable (password plus a TOTP or recovery code)
curl -sS -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"current_password":"<password>","recovery_code":"ABCD-EFGH-JKLM"}' \
  https://gantry.example/api/v4/auth/mfa/disable
```

---

## 7. Submit, ingest, submissions, files and results

Sources: `crates/gantry-server/src/routes/{submit,ingest,submission,file}.rs`.

### 7.0 Section conventions (submit, ingest, submissions, files)

**Envelope.** Every JSON response is wrapped like this:

```json
{ "api_response": <T>, "api_error_message": "", "api_server_version": "<crate version>", "api_status_code": 200 }
```

- Successful calls return HTTP 200 with `api_error_message: ""`. No endpoint in this section returns 201.
- Errors raised as `ApiError` return `api_response: null`.
- For any 5xx error, `api_error_message` is replaced by `"Internal server error"`.
- Rejections from the axum `Query<...>` and `Path<...>` extractors are plain-text 400 responses without the envelope. This happens, for example, when `offset=abc` or `cdr=maybe` is sent as a query parameter on an endpoint that uses `Query<T>`.

**Authentication** (`crates/gantry-server/src/auth.rs`). Every endpoint here uses `AuthUser` or `CallerAuth`, which accept the same credentials:

- `--no-auth` / `GANTRY_NO_AUTH=true`: the caller is the `admin` user from the database. If that row is missing, a fallback admin is used with the restricted (highest) classification and groups `["ADMINS"]`.
- `X-User` + `X-Apikey`: if either header is present, both are required and the session cookie is never tried.
- `Authorization: Bearer <apikey>`: the session cookie is never tried.
- `X-Service-Key` is rejected on these endpoints.
- `gantry_session=<token>` cookie: the user must be active.
- API keys need ACL `R` for `GET`/`HEAD`/`OPTIONS` and `W` for every other method. `E` or `C` satisfies either.

`CallerAuth::is_effective_admin()` is true only when `user.is_admin` holds and either no API key was used or the key has `E` or `C`.

| Status | `api_error_message` |
|---|---|
| 401 | `Authentication required` |
| 401 | `Invalid X-User / X-Apikey credentials` |
| 401 | `Invalid Authorization credential` |
| 401 | `X-Service-Key cannot be used for user authentication` |
| 401 | `User account is disabled` |
| 403 | `API key '<name>' lacks required '<R\|W>' ACL for <METHOD> requests` |

**CSRF.** This applies to every method other than `GET`, `HEAD` and `OPTIONS` (`lib.rs:134-192`). If a request is authenticated by session cookie (or the server runs in `--no-auth` mode), carries no explicit token (Bearer, or an `X-User` + `X-Apikey` pair), and sends an `Origin` that does not match `Host` or `GANTRY_CORS_ORIGINS`, it is rejected:

- 403 `Cross-origin state-changing request rejected by CSRF protection`
- 403 `Malformed Origin header rejected by CSRF protection`

**Classification checks** (`crates/gantry-server/src/state.rs:290-348`):

- `ensure_accessible` returns 403 `Insufficient classification clearance`. It always passes when markings enforcement is off.
- `ensure_accessible_or_not_found` returns 404 `<Resource> not found` instead, so the caller cannot tell "missing" from "not cleared".
- `normalize_and_check_classification` treats an empty value as the unrestricted marking. Invalid markings give 400 `Invalid classification: <detail>`; markings above the caller's clearance give 403 `Insufficient classification clearance`.

**Limits and timeouts:**

| Limit | Value | Error |
|---|---|---|
| Request body, default | 1 MiB | — |
| Request body, `POST /api/v4/submit` and `POST /api/v4/ingest` | 100 MiB (`MAX_BODY_SIZE_BYTES`) | — |
| Request time, any `/api/` path | 120 s | 408 `Request timed out` (enveloped) |
| Per-IP rate limit, when configured | — | 429 `API rate limit exceeded (<n> req/min); retry after <s>s`, with `X-RateLimit-*` and `Retry-After` headers |

**Verdict buckets** (`crates/gantry-models/src/common.rs:42-50`):

| Score | Verdict |
|---|---|
| `< 0` | `safe` |
| `0..100` | `info` |
| `100..500` | `suspicious` |
| `500..1000` | `malicious` |
| `>= 1000` | `highly_malicious` |

**Engine errors mapped to HTTP** (`crates/gantry-server/src/error.rs:80-93`):

| Engine error | HTTP status and message |
|---|---|
| `InvalidInput` / `Workflow` | 400, inner message |
| `NotFound` | 404, inner message |
| `ClassificationDenied` | 403, inner message |
| `FileTooLarge` | 413 `File size <n> bytes exceeds maximum allowed <max> bytes` |
| `Markings` | 400 |
| Submission queue full (`Service`) | 500 `Internal server error` |
| `Timeout` | 500 `Internal server error` |

**Idempotency.** None of these endpoints read `Idempotency-Key`. CORS allows the header globally, but only the transfer routes use it.

---

### Objects

### Submission

From `crates/gantry-models/src/submission.rs:179-214`.

| Field | Type | Notes |
|---|---|---|
| `sid` | string | Base62 encoding of a UUIDv4 (`generate_sid`). |
| `classification` | string | Normalised marking. Default `TLP:CLEAR` on deserialise. |
| `state` | `"submitted"` \| `"completed"` \| `"error"` | `"failed"` is accepted as an alias for `error` on input. Newly created submissions are `submitted`. |
| `files` | `SubmissionFile[]` | Root files: `{ name: string, sha256: string, size: u64 }`. |
| `file_count` | u32 | Number of root files. |
| `max_score` | i32 | Highest per-file score. |
| `per_file_scores` | map sha256 → i32 | |
| `verdict` | Verdict | Default `info`. |
| `verdict_votes` | `{ malicious: string[], non_malicious: string[] }` | |
| `error_count` | u32 | |
| `errors` | string[] | Error keys (`<result key>.e<code>`). |
| `results` | string[] | Result keys (`<sha256>.<service>.v<version>.c<params_hash>`; dots in service name and version become `_`). |
| `metadata` | map string → string | |
| `params` | SubmissionParams | Serialised as below. `file_passwords` is never serialised. |
| `times` | `{ submitted: RFC 3339, completed: RFC 3339 \| null }` | |
| `expiry_ts` | RFC 3339 \| null | `ttl` days (capped at 3650) from submission time. |
| `archived` | bool | |

### SubmissionParams

From `submission.rs:83-137`. The **Default** column is the serde default when the object is deserialised. `POST /api/v4/submit` applies its own defaults, described in the next section.

| Key | Type | Default | Notes |
|---|---|---|---|
| `classification` | string | `TLP:CLEAR` | |
| `description` | string | `""` | |
| `deep_scan` | bool | false | Prevents Filter-stage `drop_file` from dropping a file. Part of the result cache key. |
| `ignore_cache` | bool | false | Bypasses the result cache. |
| `ignore_filtering` | bool | false | Prevents Filter-stage `drop_file` from dropping a file. |
| `ignore_recursion_prevention` | bool | false | Alias `ignore_dynamic_recursion_prevention`. The engine does not read it (meaning not evident from code). |
| `ignore_size` | bool | false | Skips the per-file `max_file_size` check (100 MiB by default) on submit. |
| `generate_alert` | bool | false | Forces an alert on completion. |
| `malicious` | bool | false | Not read by the engine (meaning not evident from code). |
| `max_extracted` | u32 | 100 | |
| `max_supplementary` | u32 | 100 | |
| `max_depth` | u32 | 5 | |
| `priority` | u16 | 1000 | Not read by the engine (meaning not evident from code). |
| `ttl` | u32 | 30 | Days. |
| `submitter` | string | `"admin"` | Ownership for delete. Stored as the `owner` column. |
| `type` | string | `"USER"` | Alias `submission_type`. Ingest sets `"INGRESS"`. |
| `groups` | string[] | `[]` | Not read by the engine beyond storage (meaning not evident from code). |
| `services` | `{ selected, excluded, resubmit, rescan }` (string arrays) | all `[]` | See the service selection note below. |
| `service_spec` | map service → map key → JSON scalar | `{}` | See the `service_spec` note below. |
| `psid` | string \| null | null | Parent sid. Set only by resubmit. Used to merge alerts. |
| `filetype_override` | string \| null | null | Replaces the detected file type for root files (depth 0) when scheduling services. |
| `initial_data` | string \| null | null | A JSON-object **string**, parsed into the services' initial temporary data. |

**Service selection.** Entries match a service's name or category, case-insensitively. If `selected` is non-empty, only services in `selected` ∪ `rescan` run. Anything in `excluded` is always removed. `resubmit` is not read by the engine.

**`service_spec`.** Lookup uses the exact service name as the key. Only two overrides are honoured, even for administrators; every other key is dropped with a warning (`dispatcher.rs:2878-2933`):

- `SafelistBadlist.drop_safelisted`
- `Extract.max_extracted`, clamped to `1..=max_extracted`

### FileInfo

From `crates/gantry-models/src/file.rs:27-66`.

| Field | Type | Notes |
|---|---|---|
| `sha256`, `sha1`, `md5` | string | Lower-case hex. |
| `ssdeep` | string | |
| `tlsh` | string \| null | Set to null on ingest. |
| `size` | u64 | |
| `type` | string | Gantry file type, e.g. `document/pdf`. Alias `file_type` on input. |
| `mime` | string \| null | |
| `magic` | string | |
| `entropy` | f64 | |
| `ascii` | string | Dot-dump of the first 64 bytes. |
| `hex` | string | Hex of the first 64 bytes. |
| `seen_first`, `seen_last` | RFC 3339 | |
| `seen_count` | u64 | Default 1. |
| `classification` | string | |
| `expiry_ts` | RFC 3339 \| null | |
| `is_section_image` | bool | |
| `is_supplementary` | bool | |
| `labels` | string[] | |
| `uri_info` | object \| null | `{ uri, scheme?, netloc?, path?, query?, fragment?, hostname?, port? }` |

### AnalysisResult

From `crates/gantry-models/src/result.rs:202-231`.

| Field | Type | Notes |
|---|---|---|
| `key` | string | Result key. |
| `sha256` | string | |
| `service_name` | string | |
| `service_version` | string | |
| `service_tool_version` | string \| null | |
| `classification` | string | |
| `created` | RFC 3339 | |
| `expiry_ts` | RFC 3339 \| null | |
| `score` | i32 | |
| `sections` | ResultSection[] | |
| `extracted` | ExtractedFile[] | |
| `supplementary` | ExtractedFile[] | |
| `drop_file` | bool | |
| `temp_submission_data` | map string → JSON | |
| `partial` | bool | |
| `service_context` | string \| null | |

**ResultSection:**

- `title_text`: string
- `body`: string | null
- `body_format`: one of `TEXT`, `MEMORY_DUMP`, `GRAPH_DATA`, `URL`, `JSON`, `KEY_VALUE`, `PROCESS_TREE`, `TABLE`, `IMAGE`, `MULTI`, `ORDERED_KEY_VALUE`, `TIMELINE`, `DIVIDER`, `HEX`, `SANDBOX`
- `body_config`: JSON; the key is omitted when null
- `classification`: string
- `depth`: u32
- `heuristic`: null or `{ heur_id, name, score, signatures: {name: count}, attack_ids: string[], description: string|null }`
- `tags`: map type → string[]
- `safelisted_tags`: map type → string[]; omitted when empty
- `auto_collapse`: bool
- `promote_to`: string | null
- `subsections`: ResultSection[]

**ExtractedFile:** `{ name, sha256, description, classification, is_section_image, parent_relation }`. `parent_relation` defaults to `"EXTRACTED"`.

### AnalysisError

From `result.rs:276-290`.

| Field | Type | Notes |
|---|---|---|
| `key` | string | |
| `sha256` | string | |
| `service_name` | string | |
| `service_version` | string | |
| `created` | RFC 3339 | |
| `error_type` | enum | See codes below. Default `EXCEPTION`. |
| `message` | string | |
| `recoverable` | bool | |
| `classification` | string | |

`error_type` values and their codes: `UNKNOWN` (0), `EXCEPTION` (1), `MAX_DEPTH_REACHED` (10), `MAX_FILES_REACHED` (11), `MAX_RETRY_REACHED` (12), `SERVICE_BUSY` (20), `SERVICE_DOWN` (21), `TASK_PREEMPTED` (30).

### FileTreeNode

From `submission.rs:217-236`.

| Field | Type | Notes |
|---|---|---|
| `sha256` | string | |
| `name` | string[] | Every name this sha256 had under the same parent. |
| `type` | string | `"unknown"` if the FileInfo is missing or filtered out. |
| `size` | u64 | 0 if the FileInfo is missing or filtered out. |
| `score` | i32 | Sum of the visible result scores for this sha256. |
| `verdict` | Verdict | Derived from `score`. |
| `truncated` | bool | true when the node is a cycle, or the sha256 was already expanded elsewhere in the tree. Truncated nodes have no children. |
| `is_supplementary` | bool | |
| `children` | FileTreeNode[] | Children whose FileInfo is inaccessible are omitted. Root nodes are never filtered. |

### SubmissionSummary

From `submission.rs:271-286`, built in `dispatcher.rs:2572-2760`.

| Field | Type | Notes |
|---|---|---|
| `classification` | string | Highest of the submission's classification and every visible result and section classification. |
| `filtered` | bool | true if any result or section was hidden by classification (or, in `/full`, anything else was redacted). |
| `heuristics` | map verdict bucket → SummaryHeuristic[] | Keys are `safe`, `info`, `suspicious`, `malicious`, `highly_malicious`. Each item is `{ heur_id, name, score, verdict, times }`. `score` is the highest score seen for that `heur_id`; `times` is the occurrence count. Sorted by score descending, then `heur_id`. |
| `attack_matrix` | map tactic → SummaryAttack[] | Each item is `{ attack_id, name, tactics: string[], verdict }`. Unknown ATT&CK IDs are filed under tactic `"unknown"` with `name` set to the ID. Sorted by `attack_id`. |
| `tags` | SummaryTag[] | Each item is `{ type, short_type, value, verdict, safelisted }`. `short_type` is the segment after the last `.`. `verdict` comes from the owning section's heuristic score (`info` if the section has no heuristic). Safelisted tags have verdict `safe`. Sorted by verdict descending, then type, then value. |

### StrelkaScanEvent (ingest)

From `crates/gantry-core/src/ingress.rs:66-107`.

| Field | Type | Notes |
|---|---|---|
| `timestamp` | RFC 3339 | |
| `event_id` | string | UUIDv4. |
| `source` | string \| null | |
| `file` | object | `{ name, size, sha256, sha1, md5, ssdeep, file_type, mime, entropy }` |
| `scan.verdict` | Verdict | |
| `scan.score` | i32 | `submission.max_score`. If anything was hidden by classification, it is the highest visible per-file score instead. |
| `scan.malicious` | bool | `score >= alert_threshold` (`GANTRY_ALERT_THRESHOLD`, default 500). |
| `scan.elapsed_ms` | u64 | |
| `scan.services_run` | string[] | |
| `scan.heuristics` | string[] | `heur_id`, or `name` when `heur_id` is empty. |
| `scan.signatures` | string[] | Heuristic signature names, plus values of `file.rule.yara` and `av.virus_name` tags. |
| `scan.attack_ids` | string[] | |
| `scan.tags` | map type → string[] | |
| `scan.extracted_count` | u32 | Non-supplementary tree edges with depth > 0. |
| `submission_id` | string \| null | Set only when the scan was persisted. |
| `alert_created` | bool | |
| `classification` | string | The scanned submission's classification. |
| `metadata` | map string → string | Includes `source` if supplied and not already present. |

### CdrReport

From `crates/gantry-services/src/cdr/mod.rs:61-75`.

| Field | Type | Notes |
|---|---|---|
| `supported` | bool | false when the CDR outcome is `unsupported`. |
| `modified` | bool | true when the outcome is `sanitised`. |
| `disallowed` | bool | true when the outcome is `disallowed`. |
| `engine` | string | |
| `sanitized_filename` | string | |
| `mime` | string | |
| `original_size` | usize | |
| `sanitized_size` | usize | |
| `disarmed_items` | `{ code, location, description, severity }[]` | Sanitisation items, then remedy items, then issue items. `severity` is the item's `risk_level`. |

The sanitised bytes themselves are never serialised.

---

### Endpoints

#### `POST /api/v4/submit`

**Auth:** `CallerAuth`. An API key needs `W` (or `E`/`C`). There is no owner concept on create: `submitter` is always forced to the caller. The classification is normalised and must be within the caller's clearance (`normalize_and_check_classification`). Privileged parameters apply only when `is_effective_admin()` is true.

**Purpose:** Creates an asynchronous analysis submission from uploaded files, an existing stored file (by sha256), inline text, or a URL. It returns immediately with `state: "submitted"`.

**Body limit:** 100 MiB.

**Headers read**

| Name | Required | Notes |
|---|---|---|
| `Content-Type` | yes | A value starting with `multipart/form-data` selects multipart mode. Anything else is parsed as JSON, and axum's `Json` extractor requires `application/json`. |
| `X-File-Password` | no | Trimmed. Ignored if empty. UTF-8, at most 256 bytes; anything else is refused with 400. Takes precedence over the multipart `password`/`file_password` part. Kept in memory only (`#[serde(skip)]`) and merged into the services' `passwords` temporary data. At most 8 distinct passwords are used. |

**Request body: multipart**

| Part name | Type | Required | Limits | Notes |
|---|---|---|---|---|
| `bin`, `file`, or any part with a filename | file | at least one | up to 64 file parts | The part's filename is used. If it is blank, the name becomes `upload-<n>.bin`. Each part becomes one root file of the single submission. |
| `json` or `params` | JSON text (SubmissionParamsPatch) | no | 64 KiB | Blank text is ignored. If several are sent, the last one wins. |
| `password` or `file_password` | text | no | 512-byte part; value ≤ 256 bytes once trimmed, or 400 | Read only when `X-File-Password` is absent. |
| any other part without a filename | — | — | — | Ignored. |

**Request body: JSON**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `sha256` | string | one of `sha256`/`content`/`url` | — | Trimmed. Must already exist in the filestore and the files table. |
| `content` | string | as above | — | UTF-8 text submitted as file bytes. |
| `url` | string | as above | — | Trimmed. Not validated. |
| `name` | string | no | see Behaviour notes | |
| `params` | SubmissionParamsPatch | no | see below | |

Unknown keys are ignored.

**SubmissionParamsPatch** (`routes/submit.rs:67-109`)

The patch is merged onto server-side defaults (`submit.rs:242-407`). Unknown keys are ignored, including `submitter` and `psid`. A type mismatch is a 400: a negative or overflowing integer, or `null` inside `service_spec`.

| Key | Type | Who may set | Default when omitted | Validation and limits |
|---|---|---|---|---|
| `classification` | string | anyone | `user.settings.classification`, or the unrestricted marking if blank | Normalised; must be within the caller's clearance. |
| `description` | string | anyone | `""` (filled in by the engine, see notes) | ≤ 4096 bytes. |
| `deep_scan` | bool | anyone | `user.settings.deep_scan` | |
| `ignore_cache` | bool | anyone | `user.settings.ignore_cache` | |
| `ignore_filtering` | bool | anyone | `user.settings.ignore_filtering` | |
| `ignore_recursion_prevention` (alias `ignore_dynamic_recursion_prevention`) | bool | anyone | `user.settings.ignore_recursion_prevention` | |
| `generate_alert` | bool | anyone | false | |
| `malicious` | bool | anyone | false | |
| `max_extracted` | u32 | anyone | 100 | Clamped to 1..=500. |
| `max_supplementary` | u32 | anyone | 100 | Clamped to 1..=500. |
| `max_depth` | u32 | anyone | 5 | Clamped to 1..=10. |
| `priority` | u16 | anyone | `user.settings.priority` (default 1000) | No clamp. |
| `ttl` | u32 | anyone | `user.settings.ttl` (default 30) | Clamped to 1..=365. |
| `services` | `{selected, excluded, resubmit, rescan}` | anyone | all empty. `user.settings.services` is not applied. | Each list ≤ 128 entries; each entry ≤ 128 bytes. |
| `filetype_override` | string | anyone | null | Trimmed; ≤ 128 bytes; blank becomes null. |
| `initial_data` | string containing a JSON object | anyone | null | See the `initial_data` rules below. |
| `ignore_size` | bool | effective admin only | false | Forced to false for anyone else. |
| `type` (alias `submission_type`) | string | effective admin only | `"USER"` | A blank value or one over 64 bytes is silently ignored. Forced to `"USER"` for anyone else. |
| `groups` | string[] | effective admin only | `user.groups` | ≤ 64 entries, each ≤ 128 bytes. Forced to `user.groups` for anyone else. |
| `service_spec` | map service → map key → scalar (string, int, uint, float, bool) | effective admin only | `{}` | ≤ 16 services; service name ≤ 128 bytes; ≤ 32 keys per service; key ≤ 128 bytes; string value ≤ 1024 bytes; floats must be finite. Cleared for anyone else. At run time the engine honours only `SafelistBadlist.drop_safelisted` and `Extract.max_extracted`. |

**`initial_data` rules:**

| Rule | Limit | Error status |
|---|---|---|
| Raw size | ≤ 16 KiB | 413 |
| Blank value | becomes null | — |
| Must be | valid JSON and a JSON object | 400 |
| Nesting depth | ≤ 4 | 400 |
| Total nodes | ≤ 256 | 400 |
| Array length | ≤ 32 | 400 |
| Keys per object | ≤ 64 | 400 |
| Key length | ≤ 128 bytes | 400 |
| String length | ≤ 1024 bytes | 400 |

After merging, the server always sets `submitter` to the caller's username and `psid` to null.

**Response:** `api_response` is a **Submission** with `state: "submitted"`, `times.completed: null`, `max_score: 0` and `verdict: "info"`.

**Errors**

| Status | Message |
|---|---|
| 400 | `Invalid multipart payload: <detail>` |
| 400 | `Failed reading multipart field: <detail>` |
| 400 | `Invalid <label> field: <detail>` (raised while reading a `json`/`params`/`password` part) |
| 400 | `Invalid UTF-8 in '<label>' field: <detail>` |
| 400 | `Failed reading file bytes: <detail>` (this also covers a file part that exceeds the body limit) |
| 400 | `Multipart submission exceeds maximum root file count (64)` |
| 400 | ``Multipart submission must include at least one file (`bin` or `file` part)`` |
| 400 | `Invalid JSON payload: <serde detail>` (multipart `json`/`params` part) |
| 400 | `Invalid JSON submission request: <detail>` (JSON body, including a wrong `Content-Type`) |
| 400 | ``JSON submission must specify one of `sha256`, `url`, or `content` `` |
| 400 | `params.description exceeds maximum length (4096 bytes)` |
| 400 | `params.services list exceeds maximum length (128)` |
| 400 | `params.services entry exceeds maximum length (128 bytes)` |
| 400 | `params.filetype_override exceeds maximum length (128 bytes)` |
| 400 | `params.initial_data must be valid JSON: <detail>` |
| 400 | `params.initial_data must be a JSON object` |
| 400 | `params.initial_data exceeds maximum nesting depth (4)` |
| 400 | `params.initial_data exceeds maximum node count (256)` |
| 400 | `params.initial_data string exceeds maximum length (1024 bytes)` |
| 400 | `params.initial_data array exceeds maximum length (32 items)` |
| 400 | `params.initial_data object exceeds maximum key count (64)` |
| 400 | `params.initial_data key exceeds maximum length (128 bytes)` |
| 400 | `params.groups exceeds maximum count or entry length` |
| 400 | `params.service_spec exceeds maximum service count (16)` |
| 400 | `params.service_spec service name or key count exceeds limit` |
| 400 | `params.service_spec key exceeds maximum length (128 bytes)` |
| 400 | `service_spec string value exceeds maximum length (1024 bytes)` |
| 400 | `service_spec float value must be finite` |
| 400 | `Invalid classification: <detail>` |
| 400 | `invalid SHA-256 hash: "<value>"` (JSON `sha256` that is not 64 hex characters) |
| 403 | `Insufficient classification clearance` |
| 404 | `file '<sha256>' not found` (sha256 missing from the filestore or files table, or above the caller's clearance; the response is the same in each case) |
| 413 | `Multipart '<label>' field exceeds maximum allowed size (<n> bytes)` |
| 413 | `params.initial_data exceeds maximum size (16384 bytes)` |
| 413 | `File size <n> bytes exceeds maximum allowed 104857600 bytes` (not raised when an admin sets `ignore_size`) |
| 503 | `Gantry is busy: <n> of <n> places in the queue are taken. Try again in a few seconds.` with `Retry-After: 5`. There are `max(16*4, 64)` places. |
| 500 | `Internal server error` |

**Behaviour notes**

- **Which JSON field wins.** When several are present, `sha256` takes precedence, then `content`, then `url` (`submit.rs:510-586`).
- **`sha256` submissions.**
  - The root file's `name` is the sha256 itself. A JSON `name` only affects the description, which becomes `Inspection of <name> (<sha256>)` if no description was given. Otherwise the engine sets `Inspection of hash: <sha256>`.
  - The effective classification is the higher of the stored file's classification and the requested one, so it can never be downgraded. If the markings are disjoint, the restricted marking is used. The stored file's classification and expiry are updated to match.
- **`content` submissions.** The filename is `name`, or `snippet.txt` by default.
- **Default description.** For multipart and `content` submissions with no description, the engine sets `Inspection of file: <first file name>`.
- **URL submissions do not fetch anything.**
  - The server makes no outbound request. It strips control characters (including CR/LF) from the URL and submits a text artifact `[InternetShortcut]\nURL=<url>\n`, named `name` or `url-target.url`.
  - The description defaults to `Inspection of URL: <url>`.
  - There is no scheme, host or private-address validation, because nothing is fetched. Whether any analysis service later fetches the URL is not evident from these files.
- **Deduplication.**
  - Blobs are content-addressed by sha256 in the filestore, and the files row is saved or refreshed.
  - Every call creates a new `sid`; there is no submission-level deduplication.
  - Service results are reused from the result cache unless `ignore_cache` is set, the service disables caching, or the classification or list generation changed.
- **Alerts.** When analysis completes, an alert is created if `generate_alert` is true or `max_score >= GANTRY_ALERT_THRESHOLD` (default 500). If the submission was deleted while in flight, no alert is created.
- **Audit log.** This endpoint writes no audit-log entries.

**Examples**

```bash
# Multipart: two files plus params
curl -sS -X POST "$GANTRY/api/v4/submit" \
  -H "Authorization: Bearer $APIKEY" \
  -F "bin=@sample.exe" -F "file=@invoice.docm" \
  -F 'json={"classification":"TLP:AMBER","deep_scan":true,"services":{"excluded":["Antivirus"]}}'

# Multipart: password-protected archive
curl -sS -X POST "$GANTRY/api/v4/submit" \
  -H "X-User: analyst" -H "X-Apikey: $APIKEY" \
  -H "X-File-Password: infected" -F "bin=@archive.zip"

# JSON: resubmit an already-stored file by hash
curl -sS -X POST "$GANTRY/api/v4/submit" \
  -H "Authorization: Bearer $APIKEY" -H "Content-Type: application/json" \
  -d '{"sha256":"<64-hex>","name":"invoice.pdf","params":{"ignore_cache":true}}'

# JSON: URL (packaged as an InternetShortcut artifact; no fetch)
curl -sS -X POST "$GANTRY/api/v4/submit" \
  -H "Authorization: Bearer $APIKEY" -H "Content-Type: application/json" \
  -d '{"url":"https://example.test/payload","params":{"generate_alert":true}}'
```

---

#### `POST /api/v4/ingest`

**Auth:** `AuthUser`. An API key needs `W`. The classification is normalised and must be within the caller's clearance. Scan results are filtered to the caller's clearance (`user.classification`).

**Purpose:** A synchronous fast-path scan for gateways. It scans one file within a timeout and returns a flat StrelkaScanEvent. It can optionally run CDR or a Gatekeeper profile.

**Body limit:** 100 MiB.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `source` | string | no | none | Trimmed; blank is ignored. |
| `persist` | string | no | `malicious_only` | `always`, `malicious_only`, `malicious` (alias) or `never`. Case-insensitive. |
| `cdr` | bool | no | false | Must be `true` or `false`; anything else gives a plain-text 400 from the query extractor. |
| `timeout_secs` | u64 | no | 30 | Takes precedence over `timeout`. Clamped to 1..=300. |
| `timeout` | u64 | no | 30 | |
| `name` | string | no | — | Filename. |
| `classification` | string | no | unrestricted marking | `user.settings.classification` is **not** used. |
| `profile` | string | no | — | Gatekeeper profile name; lower-cased. |

**Headers read**

| Name | Notes |
|---|---|
| `Content-Type` | A value starting with `multipart/form-data` selects multipart. A value starting with `application/json` selects JSON. Anything else, including no `Content-Type`, treats the body as raw file bytes. |
| `X-Filename`, then `X-File-Name` | Filename fallback, used only when the `name` query parameter is absent. |

**Precedence:** body fields override query and header values. Within multipart, later parts override earlier ones.

**Request body: multipart**

| Part | Type | Limit | Notes |
|---|---|---|---|
| `bin`, `file`, or any part with a filename | file | 100 MiB body | **Required.** Only the first file part is used. Its filename is used only if no other name was given. |
| `json` or `params` | JSON (JsonIngestRequest) | 64 KiB | Sets `name`, `source`, `persist`, `cdr`, `timeout_secs`/`timeout`, `classification`, `profile` and `metadata` (string values only). `content`/`content_base64` are ignored here. |
| `metadata` | JSON object of flat scalar values (string, int, float, bool) | 64 KiB | Values are converted to strings. |
| `source`, `persist`, `name`, `classification`, `profile` | text | 4 KiB | Blank values are ignored. |
| `cdr` | text | 4 KiB | `true`/`1`/`yes`/`on` or `false`/`0`/`no`/`off`. Other values are ignored silently. |
| `timeout` or `timeout_secs` | text | 4 KiB | Parsed as u64. Invalid values are ignored silently. |
| any other part | text | 4 KiB | Ignored. |

**Request body: JSON** (`JsonIngestRequest`)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `content_base64` | string | one of these two | — | Standard base64. Takes precedence over `content`. Default filename `ingest.bin`. |
| `content` | string | one of these two | — | UTF-8 text. Default filename `ingest.txt`. |
| `name` | string | no | | |
| `source` | string | no | | |
| `persist` | string | no | | As in the query parameter. |
| `cdr` | bool | no | | |
| `timeout_secs` | u64 | no | | Takes precedence over `timeout`. |
| `timeout` | u64 | no | | |
| `classification` | string | no | | |
| `profile` | string | no | | |
| `metadata` | map string → **string** | no | | A non-string value is a 400. |

**Metadata limits** (all modes): at most 256 entries; key ≤ 256 bytes; value ≤ 4096 bytes.

**Request body: raw.** The whole body is the file. It must not be empty. The filename falls back to `ingest.bin`.

**Response:** `api_response` is a **StrelkaScanEvent** (fields flattened at the top level) plus these optional keys, each omitted when null:

| Key | Present when | Contents |
|---|---|---|
| `cdr` | `cdr=true` | **CdrReport**. With a `profile`, `cdr` holds the Gatekeeper CDR analysis and `sanitized_size` is always 0. |
| `sanitized_base64` | see below | Base64 of the sanitised output. |
| `gatekeeper` | a `profile` was given | **GatekeeperDecision**: `{ profile_name, final_action: "allow"\|"sanitize"\|"quarantine"\|"block", allowed, sanitized, redacted, blocked_reasons: string[], true_type: { filename, extension?, detected_type, mismatch, reason? }, threat_score, dlp_matches, cve_count, stages: [{ stage, status, detail }] }` |

`sanitized_base64` appears in two cases:

- With a profile: only when the Gatekeeper decision is `allowed` and it produced output bytes.
- With `cdr=true` and no profile: only when the outcome is supported, not disallowed, and the output is non-empty.

The HTTP status is 200 even when Gatekeeper blocks the file.

**Errors**

| Status | Message |
|---|---|
| 400 (plain text, not enveloped) | Query extractor rejection |
| 400 | `Invalid multipart ingest payload: <detail>` |
| 400 | `Failed reading multipart field: <detail>` |
| 400 | `Failed reading multipart file bytes: <detail>` |
| 400 | `Failed reading <label> field: <detail>` |
| 400 | `Invalid UTF-8 in '<label>' field: <detail>` |
| 400 | `Invalid JSON payload: <detail>` (`json`/`params` part) |
| 400 | `Invalid metadata JSON (expected flat key->scalar object): <detail>` |
| 400 | ``Multipart ingest requires a `bin` or `file` part`` |
| 400 | `Invalid JSON ingest request: <detail>` |
| 400 | `Invalid content_base64: <detail>` |
| 400 | ``JSON ingest payload must specify `content` or `content_base64` `` |
| 400 | `Failed reading ingest body: <detail>` |
| 400 | `Ingest request body cannot be empty` |
| 400 | `Metadata key or value exceeds maximum allowed length` |
| 400 | `Metadata exceeds maximum allowed entry count (256)` |
| 400 | `Invalid persist mode '<v>'; expected 'malicious_only', 'always', or 'never'` |
| 400 | `Invalid classification: <detail>` |
| 403 | `Insufficient classification clearance` |
| 403 | `user '<name>' is inactive` |
| 404 | `Gatekeeper profile '<name>' not found` |
| 404 | `CDR policy '<name>' not found` |
| 404 | `DLP policy '<name>' not found` |
| 408 | `Request timed out` (global 120 s limit) |
| 413 | `Multipart '<label>' field exceeds maximum allowed size (<n> bytes)` |
| 413 | `File size <n> bytes exceeds maximum allowed 104857600 bytes` |
| 503 | `Gantry is busy: <n> of <n> places in the queue are taken. Try again in a few seconds.` with `Retry-After: 5` |
| 504 | `The scan did not finish in time. Try again, or allow it more time.` |
| 500 | `Internal server error` (CDR task failure, corrupted DLP policy) |

**Behaviour notes**

- **Submission parameters used for the scan:**
  - `type: "INGRESS"`
  - `generate_alert: false`
  - description `Ingress scan (<source>): <filename>`, or `Ingress scan: <filename>` with no source
  - every other parameter at its default (`max_depth` 5, `max_extracted` 100, `ttl` 30, no groups)
- **`persist=never` or `persist=malicious_only`.** The scan runs in memory only. Nothing is written to SQLite, the filestore, or the event and SIEM sinks. With `malicious_only`, if `max_score >= alert_threshold` the scan is persisted afterwards (blob, file, submission, edges, results, errors, ontology) and an alert is created. `submission_id` is set only in that case. On timeout the scan is cancelled and leaves no artifacts.
- **`persist=always`.** A normal submission is created with the metadata, and the server waits for it to complete. On timeout the submission is cancelled. `submission_id` is always set. `alert_created` reflects whether an alert row exists.
- **Profile evaluation runs after the scan.** An unknown profile or policy name is reported only after the scan has run, and possibly after it was persisted.
- **CDR without a profile.** The database `default` CDR policy is used, or the built-in default preset. It runs through the CDR sandbox when `--cdr-sandbox` is enabled.
- **Audit log.** This endpoint writes no audit-log entries.

**Example**

```bash
# Raw body
curl -sS -X POST "$GANTRY/api/v4/ingest?source=mailgw&persist=never&cdr=true&timeout=20" \
  -H "Authorization: Bearer $APIKEY" -H "Content-Type: application/pdf" \
  -H "X-Filename: invoice.pdf" --data-binary @invoice.pdf

# Multipart with metadata and a Gatekeeper profile
curl -sS -X POST "$GANTRY/api/v4/ingest" -H "Authorization: Bearer $APIKEY" \
  -F "file=@attachment.docx" -F "profile=email_gateway" \
  -F 'metadata={"message_id":"<abc@example.test>","spam_score":3.2}'

# JSON
curl -sS -X POST "$GANTRY/api/v4/ingest" -H "Authorization: Bearer $APIKEY" \
  -H "Content-Type: application/json" \
  -d '{"content_base64":"SGVsbG8=","name":"hello.bin","persist":"always","metadata":{"src_ip":"10.0.0.5"}}'
```

---

#### `GET /api/v4/submission`

**Auth:** `AuthUser` (API key `R`). Rows are filtered by classification, row by row, against the caller's clearance. There is no owner filter: any accessible submission from any user is listed.

**Purpose:** Searches and pages through submissions.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `query` | string | no | `*` | Search query in the shared search grammar (`gantry_store::query::parse_query`). Takes precedence over `q`. |
| `q` | string | no | — | Alias of `query`. |
| `offset` | u64 | no | 0 | |
| `rows` | u64 | no | 25 | Capped at 500. |
| `sort` | string | no | `created DESC` | Comma-separated clauses, at most 8, total length ≤ 256 characters (otherwise the default sort is used). Each clause is `-field`, `+field`, `field:asc\|desc` or `field asc\|desc`; with no direction the sort is descending. Sortable fields: `sid`/`id`, `state`, `max_score`/`score`, `verdict`, `classification`, `owner`/`submitter`/`params.submitter`, `created`/`submitted`/`times.submitted`, `completed`/`times.completed`, `expiry_ts`, `file_count`. Unknown fields are ignored. |

**Response:** `{ items: Submission[], total, offset, rows }`.

- `rows` echoes the requested (capped) value, not the number of items returned.
- `total` counts only accessible rows when enforcement is on.
- `facets` is omitted because it is empty.

**Errors:**

- 400 plain text: query extractor rejection, e.g. a non-numeric `offset`.
- 400: invalid query syntax (`StoreError::InvalidQuery`).

```bash
curl -sS -G "$GANTRY/api/v4/submission" -H "Authorization: Bearer $APIKEY" \
  --data-urlencode 'query=verdict:malicious' -d rows=50 -d sort=-max_score
```

#### `GET /api/v4/submission/{sid}`

**Auth:** `AuthUser` (`R`) plus `ensure_accessible_or_not_found` on the submission's classification.

**Purpose:** Returns one submission.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `sid` | string | yes | |

**Response:** **Submission**.

**Errors:** 404 `Submission '<sid>' not found` if the submission is missing or above the caller's clearance.

#### `GET /api/v4/submission/full/{sid}`

**Auth:** As for `GET /api/v4/submission/{sid}`.

**Purpose:** Returns the full hydrated report.

**Path parameters:** `sid` (string, required).

**Response:**

| Key | Type | Notes |
|---|---|---|
| `submission` | Submission | See redaction below. |
| `files` | map sha256 → FileInfo | Inaccessible files are omitted. |
| `results` | map key → AnalysisResult | Inaccessible results are omitted. Inaccessible sections, extracted files and supplementary files are removed, and `score` is recomputed after redaction. |
| `errors` | map key → AnalysisError | Inaccessible errors are omitted. |
| `file_tree` | FileTreeNode[] | |
| `summary` | SubmissionSummary | |

If anything was redacted:

- `submission.results`, `errors`, `error_count`, `max_score`, `verdict` and `per_file_scores` are recomputed from the visible data.
- `summary.filtered` is `true`.

**Errors:** 404 `Submission '<sid>' not found`.

```bash
curl -sS "$GANTRY/api/v4/submission/full/$SID" -H "Authorization: Bearer $APIKEY"
```

#### `GET /api/v4/submission/tree/{sid}`

**Auth:** As for `GET /api/v4/submission/{sid}`.

**Purpose:** Returns the extraction tree of the submission.

**Path parameters:** `sid` (string, required).

**Response:**

| Key | Type | Notes |
|---|---|---|
| `tree` | FileTreeNode[] | |
| `classification` | string | The submission's classification. |
| `filtered` | bool | Always `false` (hard-coded). |
| `partial` | bool | Always `false` (hard-coded). |
| `supplementary` | string[] | sha256s of supplementary edges whose file row exists and is accessible. The code does not deduplicate this list. |

**Errors:** 404 `Submission '<sid>' not found`. A datastore error while checking supplementary files gives a 500.

#### `GET /api/v4/submission/summary/{sid}`

**Auth:** As for `GET /api/v4/submission/{sid}`.

**Purpose:** Returns aggregated heuristics, the ATT&CK matrix and tags.

**Path parameters:** `sid` (string, required).

**Response:** **SubmissionSummary**. Results and sections are filtered by the caller's clearance, and `filtered` is set if anything was hidden.

**Errors:** 404 `Submission '<sid>' not found`.

#### `POST /api/v4/submission/{sid}/resubmit`

**Auth:** `CallerAuth` (API key `W`) plus `ensure_accessible_or_not_found`. **There is no owner check**: any caller cleared for the submission may resubmit it.

**Purpose:** Creates a new submission for the same root files, linked to the original through `params.psid`.

**Path parameters:** `sid` (string, required).

**Request body:** None is read.

**Response:** the new **Submission**, with `state: "submitted"`.

**Errors**

| Status | Message |
|---|---|
| 404 | `Submission '<sid>' not found` |
| 403 | `user '<username>' lacks clearance for submission '<sid>'` (inactive user, or a user with an empty clearance) |
| 400 | `submission '<sid>' has no root files to resubmit` |
| 404 | `blob for root file '<sha256>' is no longer present in filestore` |
| 500 | `Internal server error` (full queue) |

**Behaviour notes**

- The original `params` and `metadata` are copied, then adjusted:
  - `submitter` becomes the caller.
  - `psid` becomes the original `sid`.
  - `groups` becomes the caller's groups.
  - `max_depth` is clamped to 1..=10; `max_extracted` and `max_supplementary` to 1..=500.
  - `ttl` is capped at 3650. It is **not** clamped to 365 as on `/submit`.
  - If the caller is not an effective admin, `service_spec` is cleared and `ignore_size` is set to false. `type` is **not** reset.
- The classification becomes the higher of the original's and the parameters' classification. If the markings are disjoint, the restricted marking is used.
- On completion, the alert merges into the existing alert whose id is `psid`, provided the classification-dominance checks in the alerter pass. Otherwise a new alert is created.
- This endpoint writes no audit-log entries.

```bash
curl -sS -X POST "$GANTRY/api/v4/submission/$SID/resubmit" -H "Authorization: Bearer $APIKEY"
```

#### `DELETE /api/v4/submission/{sid}`

**Auth:** `CallerAuth` (API key `W`) plus `ensure_accessible_or_not_found`. The caller must also be an effective admin or the submission's owner (`params.submitter == caller.username`).

**Purpose:** Cancels the in-flight analysis, if any, and deletes the submission.

**Path parameters:** `sid` (string, required).

**Response:** `{ "success": true }`.

**Errors**

| Status | Message |
|---|---|
| 404 | `Submission '<sid>' not found` |
| 403 | `Only administrators or the submission owner may delete a submission` |
| 500 | `Internal server error` |

**Behaviour notes**

- What is deleted:
  - the submission's `submission_files` edges, its `ontologies` rows and its `submissions` row, in one transaction
  - the alert whose id equals `sid` (errors ignored)
- What is not deleted: files, results, errors and blobs.
- A dispatcher that is still running will not recreate the row or the alert.
- This endpoint writes no audit-log entries.

---

#### `GET /api/v4/file/info/{sha256}`

**Auth:** `AuthUser` (`R`) plus `ensure_accessible_or_not_found` on the file's classification.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `sha256` | string | yes | The format is not validated; the value is lower-cased for lookup. |

**Response:** **FileInfo**.

**Errors:** 404 `File '<sha256 as given>' not found`.

#### `GET /api/v4/file/result/{sha256}`

**Auth:** As for `/file/info`.

**Purpose:** Returns all analysis for one file across every submission.

**Path parameters:** `sha256` (string, required; not validated).

**Response:**

| Key | Type | Notes |
|---|---|---|
| `file_info` | FileInfo | |
| `results` | AnalysisResult[] | Inaccessible results are dropped, and the rest are redacted (sections, extracted, supplementary). `score` is **not** recomputed. |
| `errors` | AnalysisError[] | Inaccessible errors are dropped. |
| `heuristics` | `{ heur_id, name, score, service_name, attack_ids }[]` | One entry per section heuristic, not deduplicated. |
| `tags` | map type → sorted unique string[] | |
| `childrens` | SubmissionFileEdge[] | Accessibility is checked against both the submission and the file. |
| `parents` | SubmissionFileEdge[] | As above. |

A **SubmissionFileEdge** has the fields `{ sid, sha256, parent_sha256: string|null, name, depth, is_supplementary, result_keys: string[] }`.

**Errors:** 404 `File '<sha256>' not found`.

#### `GET /api/v4/file/hex/{sha256}`

**Auth:** As for `/file/info`.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `sha256` | string | yes | Trimmed, lower-cased, and must be exactly 64 hex characters. |

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `offset` | u64 | no | 0 | An offset at or past the end of the file returns no lines. |
| `length` | usize | no | 4096 | Capped at 65536. |

**Response:**

| Key | Notes |
|---|---|
| `sha256` | |
| `offset` | |
| `length` | Bytes actually returned. |
| `total_size` | |
| `hex_lines` | `{ offset, hex, ascii }[]`. 16 bytes per line. `hex` is lower-case pairs separated by spaces. `ascii` shows bytes 0x20–0x7E and `.` for anything else. |

**Errors**

| Status | Message |
|---|---|
| 400 | `Invalid SHA-256 digest: '<raw>'` |
| 404 | `File '<sha256>' not found` |
| 404 | `File blob '<sha256>' not found` |

**Audit log:** if the file's classification is restricted for egress, the action `file.hex.restricted` is logged. Details are in the restricted-classification audit note at the end of the file endpoints.

#### `GET /api/v4/file/strings/{sha256}`

**Auth:** As for `/file/info`.

**Path parameters:** `sha256`, validated as for `/file/hex`.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `min_len` | usize | no | 4 | Clamped to 2..=128. |
| `limit` | usize | no | 500 | Clamped to 1..=5000. |

**Response:**

| Key | Notes |
|---|---|
| `sha256` | |
| `strings` | `{ offset, encoding, value }[]`. `encoding` is `"ascii"` or `"utf-16le"`. |
| `scanned_bytes` | |
| `total_size` | |
| `truncated` | true when `total_size > scanned_bytes`. |

How strings are found:

- Only the first 4 MiB of the file are scanned.
- ASCII runs are bytes 0x20–0x7E plus tab. The value is whitespace-trimmed, and `offset` is where the run starts.
- UTF-16LE strings are ASCII-range characters each followed by `0x00`. They are collected only if ASCII extraction has not already filled `limit`.
- Each value is capped at 4096 bytes.
- Results are sorted by offset, then cut to `limit`.

**Errors:** as for `/file/hex`.

**Audit log:** `file.strings.restricted`.

#### `GET /api/v4/file/download/{sha256}`

**Auth:** As for `/file/info`.

**Path parameters:** `sha256`, validated as for `/file/hex`.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `encoding` | string | no | `raw` | `raw`, `cart` or `zip`. Trimmed and case-insensitive. **Any other value is served as `raw`.** |
| `name` | string | no | the sha256 | Every character outside `[A-Za-z0-9._-]` becomes `_`. An empty result becomes `sample.bin`. |

**Response:** a binary body, not enveloped. The whole blob is loaded into memory.

| `encoding` | `Content-Type` | `Content-Disposition` | Body |
|---|---|---|---|
| `raw` | the file's MIME type if it is `image/png`, `image/jpeg`, `image/gif`, `image/webp` or `image/bmp` | none, so the image is shown inline | original bytes |
| `raw` | any other type, including SVG: `application/octet-stream` | `attachment; filename="<name>"` | original bytes |
| `cart` | `application/octet-stream` | `attachment; filename="<name>.cart"` (`.cart` added if missing) | CaRT v1: zlib-compressed, encrypted with the RC4 default key, no optional header or footer metadata |
| `zip` | `application/zip` | `attachment; filename="<name>.zip"` (`.zip` added if missing) | ZipCrypto archive with password `infected`. The single entry is named `<name>` without `.zip`. |

Every download carries these headers:

- `X-Content-Type-Options: nosniff`
- `Content-Security-Policy: default-src 'none'; sandbox`
- `Cache-Control: no-store, no-cache, must-revalidate`
- `Pragma: no-cache`

The global middleware also adds `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and HSTS when secure cookies are on. The response may be gzip-compressed by the compression layer.

**Errors**

| Status | Message |
|---|---|
| 400 | `Invalid SHA-256 digest: '<raw>'` |
| 404 | `File '<sha256>' not found` |
| 404 | `File blob '<sha256>' not found` |
| 500 | `Internal server error` (packing failure) |

**Behaviour notes:** CaRT and ZIP packing are limited by `packing_semaphore` and run on blocking threads.

**Audit log:** `file.download.restricted`.

```bash
curl -sS -OJ "$GANTRY/api/v4/file/download/$SHA?encoding=zip&name=sample.exe" -H "Authorization: Bearer $APIKEY"
```

#### `GET /api/v4/file/disarm/{sha256}/info`

**Auth:** As for `/file/info`.

**Purpose:** Runs CDR on a stored file and returns the report only.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `sha256` | string | yes | Trimmed and lower-cased. The hex format is **not** validated, so a bad value gives a 404. |

**Query parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `name` | string | no | Filename hint. See the default below. |

When `name` is not given, the filename is built from the file type:

| File type | Default filename |
|---|---|
| `document/pdf` | `<sha256>.pdf` |
| `code/html` | `<sha256>.html` |
| `image/svg`, `image/svg+xml` | `<sha256>.svg` |
| `document/office/word` | `<sha256>.docx` |
| `document/office/excel` | `<sha256>.xlsx` |
| `document/office/powerpoint` | `<sha256>.pptx` |
| anything else | `<sha256>` |

**Response:** **CdrReport**, always with HTTP 200, even when the file is disallowed or unsupported.

**Errors**

| Status | Message |
|---|---|
| 404 | `File '<sha256>' not found` |
| 404 | `File blob '<sha256>' not found` |
| 500 | `Internal server error` (CDR task failure) |

**Behaviour notes:** the database `default` CDR policy is used, or the built-in default preset. CDR runs through the sandbox when `--cdr-sandbox` is enabled.

**Audit log:** `file.disarm.restricted`, with detail `{ classification }` only. This entry is written **before** the blob is fetched, so it is logged even when the request then fails with a 404.

#### `GET /api/v4/file/disarm/{sha256}`

**Auth, parameters and CDR execution:** as for `/file/disarm/{sha256}/info`.

**Purpose:** Downloads the sanitised file.

**Response on success (200):** the body is the sanitised bytes, with these headers:

- `Content-Type`: the report's `mime`, or `application/octet-stream` if it is not a valid header value
- `Content-Disposition: attachment; filename="<sanitised sanitized_filename>"`
- `X-Gantry-CDR-Outcome`: `sanitised` or `clean`
- `X-Gantry-CDR-Engine`: the report's `engine`
- `X-Gantry-CDR-Disarmed-Count`: number of `disarmed_items`
- the four download security headers listed under `/file/download`

**Response on refusal (422):** returned when the outcome is unsupported or disallowed, or the sanitised output is empty. The body is an envelope with `api_status_code: 422`, `api_response` set to the **CdrReport**, and `api_error_message` set to one of:

- `File '<sanitized_filename>' has an unsupported format for CDR and cannot be downloaded as disarmed` (unsupported)
- `File '<sanitized_filename>' was disallowed by CDR policy and cannot be downloaded` (disallowed, **or** empty output)

The 422 response also carries `X-Gantry-CDR-Outcome` (`disallowed`, `unsupported`, `sanitised` or `clean`) and the download security headers. The original bytes are never served.

**Errors:** as for `/file/disarm/{sha256}/info`.

**Audit log:** `file.disarm.restricted`.

```bash
curl -sS -OJ -D - "$GANTRY/api/v4/file/disarm/$SHA?name=report.pdf" -H "Authorization: Bearer $APIKEY"
```

**Restricted-classification audit** (applies to hex, strings, download and disarm). The entry is written when `is_restricted_for_egress(classification)` is true:

- Under TLP: `TLP:AMBER+STRICT` and above, `TLP:RED`, or any caveat or group.
- Under AU PSPF: the PSPF outbound threshold.
- Any marking that cannot be parsed.

Each entry is `append_audit_log(actor=username, action, target=sha256, outcome="success", detail)`. Failures to write are ignored. The `detail` depends on the endpoint:

| Endpoint | `detail` |
|---|---|
| hex | `{classification, offset, length}` |
| strings | `{classification, scanned_bytes, total_size}` |
| download | `{classification, encoding, size}` |
| disarm | `{classification}` |

---

#### `GET /api/v4/result/{key}`

**Auth:** `AuthUser` (`R`) plus `ensure_accessible_or_not_found` on the result's classification.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `key` | string | yes | Format `<sha256>.<service>.v<version>.c<params_hash>`. |

**Response:** **AnalysisResult**, redacted (sections, extracted, supplementary). `score` is not recomputed.

**Errors:** 404 `Result '<key>' not found`.

#### `GET /api/v4/error/{key}`

**Auth:** `AuthUser` (`R`) plus `ensure_accessible_or_not_found`.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `key` | string | yes | Format `<result key>.e<code>`. |

**Response:** **AnalysisError**.

**Errors:** 404 `Error '<key>' not found`.

#### `GET /api/v4/hash_search/{hash}`

**Auth:** `AuthUser` (`R`). Every row is filtered by classification, and inaccessible badlist and safelist `sources` are removed.

**Purpose:** Looks up a hash across files, badlist, safelist and submissions.

**Path parameters**

| Name | Type | Required | Notes |
|---|---|---|---|
| `hash` | string | yes | Trimmed and lower-cased. The format is not validated. |

**What is matched:**

- `files`: sha256, sha1 or md5.
- `badlist` and `safelist`: `id`, sha256, sha1 or md5.
- `submissions`: submissions that reference a resolved sha256, either through a tree edge or as a substring of the submission JSON. A resolved sha256 is the sha256 of a matched file, or the input itself when it is 64 hex characters.

**Response:**

| Key | Type | Notes |
|---|---|---|
| `hash` | string | Normalised input. |
| `sha256` | string | The first matched file's sha256, else the first resolved sha256, else the input hash. |
| `files` | FileInfo[] | |
| `badlist` | Badlist[] | |
| `safelist` | Safelist[] | |
| `submissions` | Submission[] | |

The endpoint returns 200 with empty arrays when nothing matches.

**Errors:** 500 on a datastore failure.

#### `GET /api/v4/ontology/submission/{sid}`

**Auth:** `AuthUser` (`R`) plus `ensure_accessible_or_not_found` on the submission. Records the caller is not cleared for are dropped.

**Path parameters:** `sid` (string, required).

**Response:** an array of **OntologyRecord**:

| Field | Type | Notes |
|---|---|---|
| `odm_type` | string | Default `"Assemblyline Result Ontology"`. |
| `odm_version` | string | Default `"1.14"`. |
| `classification` | string | |
| `file` | object | `{ sha256, sha1, md5, size, type, names[] }` |
| `submission` | object | `{ sid, date?, source_system?, metadata }` |
| `service` | object | `{ name, version, tool_version? }` |
| `results` | object | `{ score, verdict, sections_count }` |
| `heuristics` | array | `[{ heur_id, name, score, attack_ids[], signatures{} }]` |
| `tags` | map type → string[] | |
| `processes` | array | `[{ pid, ppid?, image, command_line?, timestamp?, guid? }]` |
| `network` | array | `[{ protocol?, src_ip?, src_port?, dest_ip?, dest_port?, domain?, uri?, pid?, timestamp? }]` |

**Errors:** 404 `Submission '<sid>' not found`.

---

## 8. Alerts, workflows, search, services, signatures, heuristics, badlist and safelist

Sources: `crates/gantry-server/src/routes/{alert,workflow,search,service,signature,heuristic,lists}.rs`, `crates/gantry-store/src/query.rs` (query language) and `crates/gantry-store/src/datastore.rs` (index schemas).

### 8.0 Section conventions (alerts to lists)

**Trailing slashes.** Routes are registered without a trailing slash. The server wraps the router in `NormalizePath::trim_trailing_slash`, so `/api/v4/alert` and `/api/v4/alert/` are the same route.

**Success envelope.** Every success response looks like this:

```json
{ "api_response": <payload>, "api_error_message": "", "api_server_version": "<crate version>", "api_status_code": 200 }
```

**Error envelope.** Every `ApiError` response looks like this:

```json
{ "api_response": null, "api_error_message": "<message>", "api_server_version": "...", "api_status_code": <code> }
```

For any 5xx status, the real message is logged and the client only sees `"Internal server error"`.

**How store and serde errors map to HTTP:**

| Source error | HTTP status | Message |
|---|---|---|
| `StoreError::InvalidQuery`, `InvalidIndex`, `InvalidKey` | 400 | The inner message, without the `invalid query:` prefix |
| `StoreError::NotFound` | 404 | The inner message |
| `serde_json::Error` raised inside a handler | 400 | `Invalid JSON payload: <serde message>` |
| `MarkingsError` | 400 | The error text |
| `CoreError::InvalidInput` or `CoreError::Workflow` | 400 | The inner message |
| `CoreError::ClassificationDenied` | 403 | The inner message |

**Extractor rejections are plain text, not the envelope.** These come from axum's own extractors:

- `Json<T>` bodies need `Content-Type: application/json`. A missing content type gives 415. Malformed JSON gives 400. JSON that does not match the expected type (wrong enum value, missing required field, wrong type) gives 422.
- `Query<T>` with an unparsable value (for example `rows=abc`) gives 400.
- `Path<String>` always succeeds, and the value is percent-decoded.

**Body limit.** The default request body limit is 1 MiB (`DEFAULT_API_BODY_LIMIT_BYTES`, `lib.rs:48`). None of the routes in this section override it.

**Search result shape.** List and search endpoints return a `SearchResult`:

```json
{ "items": [...], "total": <u64>, "offset": <u64>, "rows": <u64>, "facets": {...} }
```

`facets` is left out when it is empty. Only `GET /api/v4/search/all` fills it in.

**Timestamps** are RFC 3339 strings in UTC.

### Authentication extractors

**`AuthUser`** tries these in order:

1. `--no-auth` mode. The caller is treated as the stored `admin` user. If that user does not exist, a built-in administrator is used with the marking scheme's *restricted* classification.
2. The `X-User` and `X-Apikey` headers. If either header is present, both are required.
3. `Authorization: Bearer <apikey>`.
4. If `X-Service-Key` is present, the request is rejected.
5. The `gantry_session` cookie.

API keys need ACL `R` for GET, HEAD and OPTIONS, and ACL `W` for every other method. `E` or `C` satisfies any requirement.

**`AdminUser`** first runs `AuthUser`, then requires `user.is_admin`. If the caller used an API key, the key must also have `E` or `C`.

**`CallerAuth`** is `AuthUser` plus the API-key ACLs. `is_effective_admin()` is true when `is_admin` is set and either no API key was used or the key allows `E` (which `C` also satisfies).

**Common authentication errors.** Every endpoint below can return these. "Common auth errors" refers to this table.

| Status | Message |
|---|---|
| 401 | `Invalid X-User / X-Apikey credentials` |
| 401 | `Invalid Authorization credential` |
| 401 | `X-Service-Key cannot be used for user authentication` |
| 401 | `User account is disabled` |
| 401 | `Authentication required` |
| 403 | `API key '<name>' lacks required '<R\|W>' ACL for <METHOD> requests` |
| 403 | `Administrator privileges required` (`AdminUser` only) |
| 403 | `API key lacks required 'E' (extended/admin) ACL` (`AdminUser` only) |

### Classification helpers

- **`state.ensure_accessible(user, c12n)`** does nothing if the marking engine is not enforcing. Otherwise it returns 403 `Insufficient classification clearance` when the user cannot access the item.
- **`state.normalize_and_check_classification(user, raw)`**:
  - An empty or missing value becomes the marking scheme's *unrestricted* classification.
  - The value is normalised; failure gives 400 `Invalid classification: <e>`.
  - `ensure_accessible` is then applied, which can give 403.
- **Search endpoints** (`search_typed`) behave differently depending on enforcement:
  - When enforcement is on, inaccessible rows are left out and `total` counts only the rows the caller can see.
  - When enforcement is off, a plain SQL `COUNT` with `LIMIT`/`OFFSET` is used.

---

### Query language (Lucene subset)

All `query` / `q` parameters and workflow `query` fields are parsed by `gantry_store::parse_query` (`query.rs:209`) and compiled into parameterised SQLite by `compile_ast`.

### Limits

| Limit | Value | Error (400) |
|---|---|---|
| Query length | 4096 bytes | `query exceeds maximum length of 4096 bytes` |
| Token count | 256 tokens | `query exceeds maximum token count of 256` |
| Nesting depth | 32 | `query nesting exceeds maximum depth of 32` |

### Match-all

An empty query, `*`, or `*:*` matches every row.

### Syntax

**Boolean operators**

- `AND`, `OR` and `NOT` are keywords in any letter case.
- A prefix `-` or `!` means NOT.
- A prefix `+` is accepted and ignored.
- **Adjacent clauses with no operator are joined with AND.** Standard Lucene uses OR here.
- `&&` and `||` are not operators. They are read as ordinary words.

**Grouping**

- `( ... )` groups clauses.
- `field:( a OR b )` applies `field` to every bare term inside the group.

**Field match**

- Write `field:value` or `field:"quoted value"`. Inside quotes, `\` escapes the next character.
- Field names may only contain `[A-Za-z0-9_.-]`.
- Text with a colon is not read as a field if `//` follows it, or if it is an IPv6 or MAC address, a Windows path such as `C:\Users`, a date with a time, or the marking `OFFICIAL: Sensitive`.
- `TLP:<CLEAR|WHITE|GREEN|AMBER|AMBER+STRICT|RED|C|W|G|A|A+S|R>` is not read as a field prefix.

**Comparisons**

- `field:>N`, `field:>=N`, `field:<N` and `field:<=N` are supported (unquoted values only).
- Negative values are allowed, for example `score:-100`.

**Ranges**

- `field:[lo TO hi]` includes both bounds. `field:{lo TO hi}` excludes both.
- Mixed forms such as `[lo TO hi}` are allowed.
- Use `*` for an open bound.
- A range on an unknown field that is not a valid JSON path matches nothing.

**Exists**

`_exists_:field` checks that the field is not null. For text fields it also checks that the value is not blank.

**Wildcards**

- `*` (any characters) and `?` (one character) are wildcards in values.
- **Wildcards are still active inside quotes**, because the compiler ignores whether a value was quoted (`query.rs:851`).

**Not supported**

Boosts (`^`), fuzzy matching (`~`), proximity, and regex (`/.../`) are not supported. Those characters are treated as literal text.

### How a clause is compiled

**Bare term (no field).** A case-insensitive substring `LIKE` against the whole stored JSON document (the `data` column), wildcards allowed.

**Indexed fields** (listed in the index tables below), by field type:

| Type | Matching rule |
|---|---|
| `keyword` | Case-insensitive exact equality. With a wildcard, a `LIKE` pattern. `*` alone means "not null and not empty". Comparison operators compare as lowercased text. |
| `text` (substring) | Case-insensitive substring. With a wildcard, the pattern is anchored to the whole value. |
| `list` (token list; alert `labels_text`) | Labels are stored as `" l1 l2 "`. A value matches a whole space-delimited token, case-insensitive, wildcards allowed. `*` means at least one label. |
| `integer` / `float` | The value must parse. If not, 400 `expected integer value for field '<col>', got "<v>"` or `expected numeric value ...`. |
| `boolean` | Accepts `true`/`1`/`yes` or `false`/`0`/`no`. Anything else gives 400 `expected boolean value ...`. |
| `date` | See **Dates** below. Anything that is not a date gives 400 `expected a date for field '<col>' ...`. |

**Dates**

- Write as much as is needed: `2026`, `2026-12`, `2026-12-24`, `2026-12-24T09`, `2026-12-24T09:30`, or `2026-12-24T09:30:05`. The value stands for all of that year, day, or minute. So `created:2026-12-24` finds the whole day, `[2026-12-01 TO 2026-12-24]` includes the 24th, and `>2026-12-24` starts on the 25th.
- Dates are in UTC unless a time zone follows the time: `2026-12-24T09:30+11:00`.
- `now` can be moved with `s`, `m` (minutes), `h`, `d`, `w`, `M` (months), and `y`: `created:>now-7d`. `/d` stands for the whole day, so `created:now-1d/d` is yesterday.
- With a wildcard, such as `2026-12-2*`, the value is compared as text.

**Non-indexed fields** whose names are safe JSON paths (dotted segments matching `[A-Za-z_][A-Za-z0-9_]*`):

- Equality uses `json_extract(data, '$.<field>')` with a case-insensitive substring `LIKE`.
- Comparisons cast to REAL when the value is numeric, otherwise to TEXT.

**Any other unknown field** becomes a substring search for the literal text `field:value` in the document JSON.

**NOT** compiles to `NOT COALESCE((inner), 0)`, so rows where the field is NULL are *included*.

### Sort syntax

The `sort` parameter is compiled by `compile_sort` (`query.rs:144`):

- Separate clauses with commas. At most 8 clauses are used, and the whole string must be 256 characters or fewer.
- Each clause can be written as `-field` (descending), `+field` (ascending), `field:asc|desc`, `field asc|desc`, or just `field`.
- **When no direction is given, the default is descending.** With the `field:dir` and `field dir` forms, anything other than `asc` means descending.
- Only fields marked sortable (by any alias) are used. Unknown or unsortable fields are silently dropped.
- If nothing valid remains, or the string is too long, the index's default sort is used.
- In a URL query string `+` decodes to a space. Send `%2B` if you need `+field`.

---

### Searchable indexes and `/search/fields`

**Field schemas** (`datastore.rs:277-944`). `search_fields_metadata()` returns one entry per index:

```json
{
  "<index_name>": [
    { "name": "<first alias>", "column": "<sql column>", "aliases": ["..."], "type": "keyword|text|list|integer|float|boolean|date", "sortable": true }
  ]
}
```

Type names map to the store's field types as follows: `keyword` = Keyword, `text` = Substring, `list` = TokenList, `integer`, `float`, `boolean`, `date`.

**Index names accepted in the path.** `schema_for_index` trims the name and ignores letter case:

| Index | Also accepted as |
|---|---|
| `submission` | `submissions` |
| `file` | `files` |
| `result` | `results` |
| `error` | `errors` |
| `alert` | `alerts` |
| `workflow` | `workflows` |
| `heuristic` | `heuristics` |
| `signature` | `signatures` |
| `badlist` | (no plural) |
| `safelist` | (no plural) |
| `all` | (special) |

### Index fields

Alias lists come first; the SQL column follows `→`. "(sort)" marks a sortable field.

**`submission`** (default sort `created DESC`)

- `sid`/`id` keyword (sort)
- `state` keyword (sort)
- `max_score`/`score` integer (sort)
- `verdict` keyword (sort)
- `classification` keyword (sort)
- `owner`/`submitter`/`params.submitter` keyword (sort)
- `description`/`params.description` text
- `created`/`submitted`/`times.submitted` date (sort)
- `completed`/`times.completed` date (sort)
- `expiry_ts` date (sort)
- `file_count` integer (sort)

**`file`** (default sort `seen_last DESC`)

- `sha256`/`id` keyword (sort)
- `sha1` keyword
- `md5` keyword
- `ssdeep` text
- `type`/`file_type` keyword (sort)
- `size` integer (sort)
- `entropy` float (sort)
- `classification` keyword (sort)
- `seen_first`/`seen.first` date (sort)
- `seen_last`/`seen.last` date (sort)
- `seen_count`/`seen.count` integer (sort)
- `expiry_ts` date (sort)

**`result`** (default sort `created DESC`)

- `key`/`id` keyword (sort)
- `sha256` keyword (sort)
- `service_name`/`service`/`response.service_name` keyword (sort)
- `service_version`/`version`/`response.service_version` keyword (sort)
- `score`/`result.score` integer (sort)
- `classification` keyword (sort)
- `created` date (sort)
- `expiry_ts` date (sort)

**`error`** (default sort `created DESC`)

- `key`/`id` keyword (sort)
- `sha256` keyword (sort)
- `service_name`/`service` keyword (sort)
- `error_type`/`type` keyword (sort)
- `classification` keyword (sort)
- `created` date (sort)

**`alert`** (default sort `reporting_ts DESC`)

- `alert_id`/`id` keyword (sort)
- `sid` keyword (sort)
- `sha256`/`file.sha256` keyword (sort)
- `score`/`al.score` integer (sort)
- `verdict` keyword (sort)
- `priority` keyword (sort)
- `status` keyword (sort)
- `owner` keyword (sort)
- `classification` keyword (sort)
- `reporting_ts` date (sort)
- `ts` date (sort)
- `expiry_ts` date (sort)
- `labels`/`label`/`labels_text` → `labels_text`, list type, not sortable

**`workflow`** (default sort `last_edit DESC`)

- `workflow_id`/`id` keyword (sort)
- `name` text (sort)
- `enabled` boolean (sort)
- `priority` keyword (sort)
- `status` keyword (sort)
- `classification` keyword (sort)
- `hit_count` integer (sort)
- `last_edit` date (sort)

**`heuristic`** (default sort `heur_id ASC`)

- `heur_id`/`id` keyword (sort)
- `service_name`/`service` keyword (sort)
- `name` text (sort)
- `score` integer (sort)
- `classification` keyword (sort)

**`signature`** (default sort `last_modified DESC`)

- `id` keyword (sort)
- `signature_id` keyword (sort)
- `name` text (sort)
- `source` keyword (sort)
- `sig_type`/`type` keyword (sort)
- `status` keyword (sort)
- `classification` keyword (sort)
- `last_modified` date (sort)

**`badlist`** (default sort `updated DESC`)

- `id` keyword (sort)
- `entry_type`/`type` keyword (sort)
- `hash_sha256`/`sha256`/`hashes.sha256` keyword
- `hash_sha1`/`sha1`/`hashes.sha1` keyword
- `hash_md5`/`md5`/`hashes.md5` keyword
- `tag_type`/`tag.type` keyword (sort)
- `tag_value`/`tag.value` text
- `enabled` boolean (sort)
- `classification` keyword (sort)
- `updated` date (sort)
- `expiry_ts` date (sort)

**`safelist`** (default sort `updated DESC`)

- Every `badlist` field, plus `sig_name`/`signature.name` keyword (sort).

### Values stored in indexed columns

| Column | Stored values |
|---|---|
| Alert `priority` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| Alert `status` | `MALICIOUS`, `NON-MALICIOUS`, `ASSESS`, `TRIAGED` |
| Alert `verdict` | The **score-derived** verdict: `safe`, `info`, `suspicious`, `malicious`, `highly_malicious` |
| Signature `status` | `DEPLOYED`, `NOISY`, `DISABLED` |
| List hash columns | Lowercased |

---

### Objects

### Alert (`gantry_models::Alert`)

| Field | Type | Default on deserialise | Notes |
|---|---|---|---|
| `alert_id` | string | required | |
| `sid` | string | required | ID of the submission the alert was raised from. |
| `ts` | datetime | required | |
| `reporting_ts` | datetime | required | Default sort key. |
| `expiry_ts` | datetime \| null | `null` | |
| `classification` | string | `"TLP:CLEAR"` | |
| `file` | AlertFile | required | See below. |
| `score` | i32 | `0` | |
| `verdict` | Verdict | `"info"` | One of `safe`, `info`, `suspicious`, `malicious`, `highly_malicious`. Derived from the score: below 0 is `safe`, 0–99 is `info`, 100–499 is `suspicious`, 500–999 is `malicious`, 1000 or more is `highly_malicious`. |
| `priority` | `"LOW"\|"MEDIUM"\|"HIGH"\|"CRITICAL"` \| null | `null` | |
| `status` | `"MALICIOUS"\|"NON-MALICIOUS"\|"ASSESS"\|"TRIAGED"` \| null | `null` | `"TRIAGE"` is accepted as an input alias for `TRIAGED`. |
| `owner` | string \| null | `null` | |
| `labels` | string[] | `[]` | The input alias `label` is accepted. |
| `al` | AlertAlMetadata | default | See below. |
| `attack_patterns` | string[] | `[]` | |
| `attack_categories` | string[] | `[]` | |
| `heuristics` | string[] | `[]` | |
| `verdict_malicious` | string[] | `[]` | Usernames that voted malicious. |
| `verdict_non_malicious` | string[] | `[]` | Usernames that voted non-malicious. |
| `extended_scan` | `"submitted"\|"skipped"\|"incomplete"\|"completed"` | `"skipped"` | `"complete"` is an input alias for `completed`. |
| `workflows_completed` | bool | `false` | Set to `true` when a retroactive workflow run changes the alert. |
| `events` | AlertEvent[] | `[]` | Audit trail of changes made by analysts and workflows. |
| `metadata` | map<string,string> | `{}` | |

**AlertFile**

- `name` string (required)
- `sha256` string (required)
- `sha1` string (default `""`)
- `md5` string (default `""`)
- `size` u64 (default `0`)
- `type` string (default `""`; input alias `file_type`)

**AlertAlMetadata** (`alert.al`)

- `attrib`, `av`, `behavior`, `domain`, `ip`, `uri`, `yara`: string[] (each defaults to `[]`)
- `request_end_time`: datetime. Required by serde, but the `Default` implementation uses the current time.
- `score`: i32 (default `0`)
- `detailed`: map<string, DetailedItem[]>. What the keys mean is not evident from the code.

**DetailedItem**

- `type` string (input alias `item_type`)
- `value` string
- `verdict` Verdict (default `info`)
- `subtype` string | null

**AlertEvent**

| Field | Type | Notes |
|---|---|---|
| `entity_type` | string | `"user"` or `"workflow"` |
| `entity_id` | string | Username or workflow ID |
| `entity_name` | string | Display name or workflow name |
| `ts` | datetime | |
| `labels` | string[] | Labels added |
| `labels_removed` | string[] | Labels removed |
| `status` | AlertStatus \| null | Status set |
| `priority` | AlertPriority \| null | Priority set |

### AlertStatistics (`gantry_store::AlertStatistics`)

| Field | Type | Notes |
|---|---|---|
| `total` | u64 | Number of accessible alerts. |
| `by_status` | map | Keys are `MALICIOUS`, `NON-MALICIOUS`, `ASSESS`, `TRIAGED`, or `UNASSIGNED` when no status is set. |
| `by_priority` | map | Keys are `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, or `UNASSIGNED`. |
| `by_verdict` | map | Keys are the score-derived verdict strings. |
| `top_labels` | `[{label, count}]` | Top 20 by count descending, ties broken by label ascending. |
| `top_signatures` | `[{label, count}]` | Top 20 entries across `al.yara`, `al.av` and `heuristics`, sorted the same way. |

### Workflow (`gantry_models::Workflow`)

| Field | Type | Default | Notes |
|---|---|---|---|
| `workflow_id` | string | required | |
| `name` | string | required | |
| `query` | string | required | Lucene query against the `alert` index. |
| `classification` | string | `"TLP:CLEAR"` | |
| `creator` | string | required | Username. May be re-bound on update (see PUT). |
| `creation_date` | datetime | required | |
| `last_edit` | datetime | required | |
| `edited_by` | string | required | |
| `labels` | string[] | `[]` | Labels added to matching alerts. |
| `priority` | AlertPriority \| null | `null` | |
| `status` | AlertStatus \| null | `null` | |
| `enabled` | bool | `true` | |
| `hit_count` | u64 | `0` | |
| `first_seen` | datetime \| null | `null` | |
| `last_seen` | datetime \| null | `null` | |
| `origin` | string \| null | `null` | Meaning not evident from the code. |

**How a workflow is applied to an alert** (`apply_workflow_to_alert`, `gantry-core/src/workflow.rs:457`):

- Each non-empty trimmed label that is not already on the alert is added.
- `priority` is set only if no earlier event on the alert records a priority and the value would actually change.
- `status` is set only if the alert's current status is not already `MALICIOUS`, `NON-MALICIOUS` or `ASSESS`.
- If anything changed, an AlertEvent with `entity_type: "workflow"` is appended.

### ServiceSpec (`gantry_models::ServiceSpec`)

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | |
| `version` | string | required | |
| `description` | string | `""` | |
| `category` | string | `"Static Analysis"` | |
| `stage` | `"FILTER"\|"EXTRACT"\|"CORE"\|"SECONDARY"\|"POST"` | `"CORE"` | |
| `enabled` | bool | `true` | |
| `is_external` | bool | `false` | |
| `accepts` | string | `".*"` | A regex. `PUT` and registration refuse one that is not valid. |
| `rejects` | string \| null | `null` | |
| `timeout` | u64 | `60` | Seconds. The dispatcher uses `Duration::from_secs`. |
| `disable_cache` | bool | `false` | |
| `default_result_classification` | string | `"TLP:CLEAR"` | |
| `submission_params` | ServiceParam[] | `[]` | |
| `config` | map<string, any JSON> | `{}` | |
| `heuristics` | Heuristic[] | `[]` | |
| `stats` | `{runs, errors, avg_ms, last_run}` | zeros / null | |

**ServiceParam**

- `name` string
- `type` (input alias `param_type`): `"str"` (default), `"int"`, `"bool"` or `"list"`
- `default` any JSON
- `value` any JSON
- `list` any[]
- `hide` bool

**Redaction for callers who are not effective admins** (`redact_service_spec_for_caller`, `service.rs:31`):

- Every value in `config` is replaced with the string `"[REDACTED]"`.
- Every `submission_params` entry with `hide: true` is removed.
- For each remaining parameter whose name contains (case-insensitive) `secret`, `token`, `api_key`, `apikey`, `password`, `passwd`, `credential`, `private_key` or `auth_header`: `value` and `default` become `"[REDACTED]"` and `list` is emptied.
- `heuristics`, `stats` and all other fields are returned unchanged.

### Signature (`gantry_models::Signature`)

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | string | required | Document key. |
| `signature_id` | string | `""` | |
| `name` | string | required | |
| `source` | string | `"local"` | |
| `type` | string | `"yara"` | Rust field `sig_type`. Serialised as `type`; input alias `sig_type`. |
| `data` | string | required | Rule body. |
| `status` | SignatureStatus | `"DEPLOYED"` | |
| `classification` | string | `"TLP:CLEAR"` | |
| `author` | string \| null | `null` | |
| `description` | string \| null | `null` | |
| `last_modified` | datetime | required | |
| `order` | i32 | `1` | Meaning not evident from the code. |
| `stats` | Stats | zeros | |

**SignatureStatus** is one of `"DEPLOYED"` (the default), `"NOISY"` or `"DISABLED"`. In JSON bodies the value must be upper case exactly. The `change_status` path accepts any case.

**Stats** (shared by signatures and heuristics)

- `count` u64
- `min` i32
- `max` i32
- `avg` f64
- `sum` i64
- `first_hit` datetime | null
- `last_hit` datetime | null

### Heuristic (`gantry_models::Heuristic`)

| Field | Type | Default |
|---|---|---|
| `heur_id` | string | required |
| `name` | string | required |
| `description` | string | `""` |
| `filetype` | string | `"*"` |
| `score` | i32 | `0` |
| `max_score` | i32 \| null | `null` |
| `signature_score_map` | map<string, i32> | `{}` |
| `attack_id` | string[] | `[]` |
| `classification` | string | `"TLP:CLEAR"` |
| `service_name` | string | `""` |
| `stats` | Stats | zeros |

### BadlistEntry and SafelistEntry

The two structures are identical (`gantry_models::lists`).

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | string | required | |
| `type` | `"file"\|"tag"\|"signature"` | `"file"` | Rust field `entry_type`. Serialised as `type`; input alias `entry_type`. |
| `hashes` | ListHashes | `{}` | |
| `tag` | TagEntry \| null | `null` | |
| `signature` | `{ "name": string }` \| null | `null` | |
| `file` | ListFileInfo \| null | `null` | |
| `classification` | string | `"TLP:CLEAR"` | Raised so that it dominates every source's classification. |
| `enabled` | bool | `true` | |
| `added` | datetime | required | |
| `updated` | datetime | required | |
| `expiry_ts` | datetime \| null | `null` | |
| `sources` | ListSource[] | `[]` | Sources the caller cannot access are removed when read. |

**ListHashes**

- `md5`, `sha1`, `sha256`, `ssdeep`, `tlsh`: each a string, and each left out of the JSON when null.
- No format or length validation is done.

**TagEntry**

- `type` string (input alias `tag_type`)
- `value` string

**ListFileInfo**

- `name` string[] (default `[]`)
- `size` u64 | null
- `type` string | null (input alias `file_type`)

**ListSource**

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required by serde | A source without `name` fails the `Json` extractor. |
| `type` | string | `"user"` | Input alias `source_type`. |
| `reason` | string[] | `[]` | |
| `classification` | string | `"TLP:CLEAR"` | Serde default. |

**Deterministic ID** (`list_entry_id`, used when `id` is not supplied):

- **`file`**: the first non-empty hash in the order `sha256`, `sha1`, `md5`, `tlsh`, `ssdeep`, trimmed and lowercased.
- **`tag`**: lowercase hex SHA-256 of `"<tag.type>: <tag.value>"`.
- **`signature`**: lowercase hex SHA-256 of `"signature: <signature.name>"`.
- **Fallback**: SHA-256 over the entry type plus whatever tag or signature fields were supplied.

### Live events

Every alert change below publishes `LiveEvent::AlertUpdated` on `GET /api/v4/ws/events`. On the socket it arrives as `{"type":"alert_updated","payload":<Alert>}`.

Each subscriber only receives the event if `ensure_accessible` passes for the alert's classification (`ws.rs:564`).

---

### Alerts

#### `GET /api/v4/alert`

**Auth:** `AuthUser`. API keys need `R`.

**Purpose:** Search alerts using a free-form query plus convenience filters, with results limited by classification.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `q` | string | no | — | Lucene query. **Takes precedence over `query`.** Trimmed. `""`, `*` and `*:*` are ignored. Wrapped in parentheses before being combined with the filters. |
| `query` | string | no | — | Alias for `q`, used only when `q` is absent. |
| `offset` | u64 | no | `0` | |
| `rows` | u64 | no | `25` | Capped at `500`. |
| `sort` | string | no | `reporting_ts DESC` | See Sort syntax. |
| `status` | string | no | — | Adds `status:"<v>"`, a case-insensitive exact match on the stored value (`MALICIOUS`, `NON-MALICIOUS`, `ASSESS`, `TRIAGED`). `TRIAGE` does not match. |
| `priority` | string | no | — | Adds `priority:"<v>"` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). |
| `label` | string | no | — | Adds `labels:"<v>"`, a whole-token match. |
| `verdict` | string | no | — | Adds `verdict:"<v>"`. This filters the **score-derived** verdict (`safe`, `info`, `suspicious`, `malicious`, `highly_malicious`), not analyst votes. |

Filter values are trimmed, and empty values are ignored. `\` and `"` are escaped before the value is inserted into the query. All clauses are joined with `AND`. With no clauses the query is `*`.

**Response:** `SearchResult<Alert>`, which is `{items, total, offset, rows}`.

**Errors:**

- Common auth errors.
- 400 with the query-parser message, for example `unterminated quoted string`, `missing closing parenthesis ')'`, or `expected integer value for field 'score', got "abc"`.
- 400 (plain text) for an unparsable `offset` or `rows`.

**Behaviour notes:**

- Rows are filtered by classification against `user.classification`.
- There are no facets.
- No audit-log entry is written.

```bash
curl -s -H "Authorization: Bearer $GANTRY_APIKEY" \
  --get "https://gantry.example/api/v4/alert" \
  --data-urlencode 'q=score:>=500 AND NOT owner:*' \
  --data-urlencode 'status=ASSESS' \
  --data-urlencode 'priority=HIGH' \
  --data-urlencode 'label=phishing' \
  --data-urlencode 'sort=score desc,reporting_ts desc' \
  --data-urlencode 'rows=50'
```

#### `GET /api/v4/alert/statistics`

**Auth:** `AuthUser` (`R`).

**Purpose:** Dashboard counts over every alert the caller can access.

**Parameters:** None.

**Response:** `AlertStatistics`, with keys `total`, `by_status`, `by_priority`, `by_verdict`, `top_labels`, `top_signatures`.

**Errors:** Common auth errors.

**Behaviour notes:**

- Reads every row of the `alerts` table and skips rows that fail `is_accessible_row`.
- Neither the query nor the period can be filtered.
- No audit-log entry is written.

#### `GET /api/v4/alert/{alert_id}`

**Auth:** `AuthUser` (`R`).

**Purpose:** Fetch one alert.

**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `alert_id` | string | yes | |

**Response:** `Alert`.

**Errors:**

- Common auth errors.
- 404 `Alert '<alert_id>' not found`, both when the alert does not exist and when the caller lacks clearance.

**Behaviour notes:** `statistics` and `batch` are separate routes, so alerts with those IDs cannot be fetched here.

#### `POST /api/v4/alert/label/{alert_id}`

**Auth:** `AuthUser`. API keys need `W`. No admin rights are needed.

**Purpose:** Add one or more labels to an alert.

**Path parameters:** `alert_id` (string, required).

**Request body:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `labels` | string[] | no | `[]` | |
| `label` | string | no | — | A single label, appended to `labels`. |

**Limits and rules:**

- At most 50 labels in total, counted before trimming and before empty labels are dropped.
- Each label is trimmed. Empty labels are skipped.
- Each trimmed label must be 128 bytes or fewer.
- Labels already on the alert are skipped.

**Response:** `{ "success": true }`. This is returned even if no label was added.

**Errors:**

- Common auth errors.
- 404 `Alert '<id>' not found` (also returned when clearance is denied).
- 400 `Too many labels in a single request (maximum 50)`.
- 400 `Alert label exceeds maximum length of 128 bytes`. The whole request is rejected and nothing is saved.
- 415 / 400 / 422 (plain text) for JSON body problems.

**Behaviour notes:**

- If at least one label was added, an AlertEvent is appended (`entity_type: "user"`, `labels: [added…]`), the alert is saved, and `alert_updated` is published.
- No audit-log entry is written.

#### `DELETE /api/v4/alert/label/{alert_id}/{label}`

**Auth:** `AuthUser` (`W`).

**Purpose:** Remove one label.

**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `alert_id` | string | yes | |
| `label` | string | yes | Percent-decoded. Exact, case-sensitive match. **Not trimmed.** |

**Response:** `{ "success": true }`. Returned even if the label was not present.

**Errors:** Common auth errors; 404 `Alert '<id>' not found`.

**Behaviour notes:** If the label was removed, an AlertEvent with `labels_removed: [label]` is appended, the alert is saved, and `alert_updated` is published.

#### `POST /api/v4/alert/priority/{alert_id}`

**Auth:** `AuthUser` (`W`).

**Purpose:** Set an alert's priority.

**Path parameters:** `alert_id` (string, required).

**Request body:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `priority` | enum | yes | `"LOW"`, `"MEDIUM"`, `"HIGH"` or `"CRITICAL"`. Upper case exactly. Null or other values are rejected, so priority cannot be cleared here. |

**Response:** `{ "success": true }`.

**Errors:**

- Common auth errors.
- 404 `Alert '<id>' not found`.
- 422 (plain text) for an invalid or missing `priority`.

**Behaviour notes:**

- Always appends an AlertEvent with `priority`, saves, and publishes `alert_updated`, even if the value did not change.
- Once an event with an explicit priority exists, later workflow runs stop changing the priority.

#### `POST /api/v4/alert/status/{alert_id}`

**Auth:** `AuthUser` (`W`).

**Purpose:** Set an alert's triage status.

**Path parameters:** `alert_id` (string, required).

**Request body:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `status` | enum | yes | `"MALICIOUS"`, `"NON-MALICIOUS"`, `"ASSESS"`, `"TRIAGED"`, or the alias `"TRIAGE"`. Case-sensitive. |

**Response:** `{ "success": true }`.

**Errors:** Common auth errors; 404 `Alert '<id>' not found`; 422 (plain text) for an invalid value.

**Behaviour notes:** Always appends an AlertEvent with `status`, saves, and publishes `alert_updated`.

#### `PUT /api/v4/alert/verdict/{alert_id}/{verdict}`
#### `POST /api/v4/alert/verdict/{alert_id}/{verdict}`

**Auth:** `AuthUser` (`W`).

**Purpose:** Record the caller's verdict vote on an alert, and on its submission.

**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `alert_id` | string | yes | |
| `verdict` | string | yes | Trimmed and case-insensitive. One of `malicious`, `non_malicious` or `non-malicious`. |

**Response:** `{ "success": true }`.

**Errors:**

- Common auth errors.
- 404 `Alert '<id>' not found`.
- 400 `Invalid verdict '<lowercased value>'; expected 'malicious' or 'non_malicious'`.

**Behaviour notes:**

- The caller's username is moved into `verdict_malicious` or `verdict_non_malicious` and removed from the other list.
- If submission `sid` exists and the caller can access it, `verdict_votes.malicious` / `verdict_votes.non_malicious` on the submission are updated the same way. Failures to update the submission are ignored.
- The alert's score-derived `verdict` field is **not** changed.
- **No AlertEvent is appended.**
- The alert is saved and `alert_updated` is published.

#### `POST /api/v4/alert/ownership/{alert_id}`

**Auth:** `AuthUser` (`W`).

**Purpose:** Make the caller the alert's owner.

**Path parameters:** `alert_id` (string, required).

**Request body:** None.

**Response:** `{ "success": true, "owner": "<username>" }`.

**Errors:** Common auth errors; 404 `Alert '<id>' not found`.

**Behaviour notes:**

- Overwrites any existing owner without checking.
- Appends an AlertEvent that has no label, status or priority fields.
- Saves and publishes `alert_updated`.

#### `POST /api/v4/alert/batch`

**Auth:** `AuthUser` (`W`).

**Purpose:** Apply one action to many alerts.

**Request body:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `alert_ids` | string[] | yes | — | At most 200 entries. Each is trimmed. Empty IDs and duplicates are skipped. |
| `action` | string | yes | — | Trimmed and lowercased. Values are listed below. |
| `value` | string \| string[] | depends on action | — | Any other JSON type (number, object, bool) is a 422 extractor rejection. |

**Actions:**

| `action` | `value` | Effect |
|---|---|---|
| `status` | string, an AlertStatus value (case-sensitive) | Sets the status and records it in an event. |
| `priority` | string, an AlertPriority value | Sets the priority and records it in an event. |
| `label`, `add_label`, `labels` | string or string[] | At most 50 labels. Each is trimmed, empties dropped, 128 bytes or fewer. Adds labels that are missing. |
| `remove_label` | string | Exact match. Not trimmed. |
| `ownership` | ignored | Sets `owner` to the caller. |
| `verdict` | string: `malicious`, `non_malicious` or `non-malicious` (any case) | Same as the verdict endpoint, including the submission votes. |

**Response:** `{ "updated": <u64> }`.

**Errors:**

- Common auth errors.
- 400 `Batch request exceeds maximum of 200 alert_ids`.
- 400 `Batch 'status' action requires a string value`. The same message is used for `'priority'`, `'remove_label'` and `'verdict'`.
- 400 `Batch 'label' action requires a string or string array value`.
- 400 `Too many labels in batch request (maximum 50)`.
- 400 `Alert label exceeds maximum length of 128 bytes`.
- 400 `Invalid verdict '<value>'; expected 'malicious' or 'non_malicious'`.
- 400 `Invalid JSON payload: unknown variant ...` for a bad status or priority string.
- 400 `Unsupported batch action: '<action>'`.
- 422 (plain text) when `alert_ids` or `action` is missing.

**Behaviour notes:**

- The action is validated before any alert is touched.
- Missing alerts and alerts the caller cannot access are skipped silently.
- An alert counts as updated, and gets an event, a save and `alert_updated`, when:
  - the action is `status`, `priority`, `ownership` or `verdict` (always, even if nothing actually changed); or
  - the action is a label add or remove and the labels really changed.
- The batch event carries the same fields as the single-alert endpoints, except that `verdict` also appends a user event with no fields set (the single-alert verdict endpoint appends none).
- A store error partway through returns 500 after earlier alerts have already been saved.

```bash
curl -s -X POST -H "Authorization: Bearer $GANTRY_APIKEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/alert/batch \
  -d '{"alert_ids":["a1","a2","a3"],"action":"labels","value":["campaign-x","reviewed"]}'
```

---

### Workflows

#### `GET /api/v4/workflow`

**Auth:** `AuthUser` (`R`).

**Purpose:** List or search workflows.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `query` | string | no | `*` | Lucene query against the `workflow` index. **`q` is not accepted.** |
| `offset` | u64 | no | `0` | |
| `rows` | u64 | no | `100` | Capped at `500`. |
| `sort` | string | no | `last_edit DESC` | |

**Response:** `SearchResult<Workflow>`.

**Errors:** Common auth errors; 400 query-parser messages.

**Behaviour notes:** Results are filtered by classification.

#### `GET /api/v4/workflow/{id}`

**Auth:** `AuthUser` (`R`).

**Purpose:** Fetch one workflow.

**Path parameters:** `id` (string, required).

**Response:** `Workflow`.

**Errors:** Common auth errors; 404 `Workflow '<id>' not found` (also returned when clearance is denied).

#### `POST /api/v4/workflow`

**Auth:** `AdminUser`.

**Purpose:** Create a workflow.

**Request body (`WorkflowInput`).** Unknown fields, and server-managed `Workflow` fields, are ignored.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `workflow_id` | string | no | `wf-<32 hex chars>` | Trimmed. Must not already exist. |
| `name` | string | yes | — | Trimmed; must not be empty. |
| `query` | string | yes | — | Trimmed; must not be empty. Compiled against the `alert` schema before it is saved. |
| `classification` | string | no | the scheme's unrestricted classification | Normalised and checked against the caller's clearance. |
| `labels` | string[] | no | `[]` | Stored as given. No trimming, count or length limits. |
| `priority` | string | no | `null` | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. Trimmed. Empty means null. |
| `status` | string | no | `null` | `MALICIOUS`, `NON-MALICIOUS`, `ASSESS`, `TRIAGED` or `TRIAGE`. Empty means null. |
| `enabled` | bool | no | `true` | |
| `origin` | string | no | `null` | |

**Response:** `{ "workflow_id": "<id>" }`.

**Errors:**

- Common auth errors.
- 400 `Workflow 'name' is required`.
- 400 `Workflow 'query' is required`.
- 400 query-parser message.
- 400 `Invalid classification: <e>`.
- 403 `Insufficient classification clearance`.
- 400 `Invalid JSON payload: unknown variant ...` for a bad priority or status.
- 409 `Workflow '<id>' already exists`. This is returned even when the existing workflow is not accessible to the caller.

**Behaviour notes:**

- `creator` and `edited_by` are set to the caller. `creation_date` and `last_edit` are set to now. `hit_count` is `0`.
- Audit log action: `workflow.create` with details `{name, classification, enabled, query, status, priority, labels}`.
- Workflows that are enabled are evaluated automatically against new alerts in this order:
  1. workflows that set `MALICIOUS`
  2. then `NON-MALICIOUS`
  3. then `ASSESS`
  4. then `TRIAGED`
  5. then workflows with no status

  Ties are broken by name, then ID (`gantry-core/src/workflow.rs:120-140`).

```bash
curl -s -X POST -H "Authorization: Bearer $GANTRY_ADMIN_APIKEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/workflow \
  -d '{"name":"Emotet triage","query":"score:>=1000 AND file.sha256:*","labels":["emotet"],"priority":"HIGH","status":"TRIAGED","classification":"TLP:CLEAR"}'
```

#### `PUT /api/v4/workflow/{id}`

**Auth:** `AdminUser`.

**Purpose:** Partly update a workflow.

**Path parameters:** `id` (string, required).

**Request body:** `WorkflowInput`. `workflow_id` is ignored. How each field is applied:

| Field | Rule |
|---|---|
| `name`, `query` | Applied only when non-empty after trimming. A new `query` is compiled against the `alert` schema first. |
| `classification` | Applied if present. An empty string becomes the unrestricted classification. |
| `labels` | If present, replaces the whole list. |
| `priority`, `status` | Applied if present. An empty string clears the value. |
| `enabled` | Applied if present. |
| `origin` | Applied if present. A JSON `null` leaves it unchanged. |

**Response:** `{ "success": true }`.

**Errors:** Common auth errors; 404 `Workflow '<id>' not found` (also when clearance is denied); 400 or 403 as for POST.

**Behaviour notes:**

- If the caller is not the creator, and the caller's clearance does not dominate the creator's classification (or the creator no longer exists), `creator` is re-bound to the caller.
- `last_edit` is set to now and `edited_by` to the caller.
- Audit log action: `workflow.update` with the same details as `workflow.create`, and `changes`.

#### `DELETE /api/v4/workflow/{id}`

**Auth:** `AdminUser`.

**Purpose:** Delete a workflow.

**Path parameters:** `id` (string, required).

**Response:** `{ "success": true }`.

**Errors:** Common auth errors; 404 `Workflow '<id>' not found`.

**Behaviour notes:** Audit log action: `workflow.delete` with the same details as `workflow.create`.

#### `POST /api/v4/workflow/{id}/run`

**Auth:** `AdminUser`.

**Purpose:** Run a workflow retroactively against existing alerts.

**Path parameters:** `id` (string, required).

**Request body:** None.

**Response:** `{ "matched": <u64>, "updated": <u64> }`.

- `matched` is the number of matching alerts that were accessible.
- `updated` is the number of those alerts that actually changed.

**Errors:**

- Common auth errors.
- 404 `Workflow '<id>' not found`.
- 400 `invalid workflow query: <e>`.
- 400 `workflow '<id>' has missing or invalid classification '<c>'`.
- 400 `caller has missing or invalid classification '<c>'`.
- 400 `failed to intersect workflow clearances ...`.
- 500 if the background task panics.

**Behaviour notes:**

- The run happens in `spawn_blocking` (`gantry-core/src/workflow.rs:224`).
- When enforcement is on, the search clearance is the *minimum* of the workflow's classification, the caller's, the creator's (or unrestricted if the creator is missing or inactive), and the last editor's. Each alert must be accessible under all of these bounds.
- Alerts are paged 500 at a time, sorted `reporting_ts asc`. At most 5,000 matching alerts are processed.
- **The workflow's `enabled` flag is not checked.**
- Changed alerts are updated atomically and get `workflows_completed = true` and an `entity_type: "workflow"` event. `alert_updated` is published for each.
- If `updated > 0`, `hit_count` is increased by `updated`, `first_seen` is set if it was empty, and `last_seen` is set to now.
- Audit log action: `workflow.run` with details `{matched, updated}`.

---

### Search

#### `GET /api/v4/search/fields`

**Auth:** `AuthUser` (`R`).

**Purpose:** Describe the searchable fields of every index.

**Parameters:** None.

**Response:** A map from index name to a field array: `{ "<index>": [ {name, column, aliases, type, sortable} ] }`. The keys are `alert`, `badlist`, `error`, `file`, `heuristic`, `result`, `safelist`, `signature`, `submission` and `workflow`. `all` is not included.

**Errors:** Common auth errors.

#### `GET /api/v4/search/{index}`

**Auth:** `AuthUser` (`R`).

**Purpose:** Run a generic Lucene search against one index, or against `all`.

**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `index` | string | yes | Any accepted index name or plural (see the table above), or `all`. Case-insensitive. |

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `query` | string | no | `*` | **Takes precedence over `q`.** |
| `q` | string | no | — | Alias, used only when `query` is absent. |
| `offset` | u64 | no | `0` | |
| `rows` | u64 | no | `25` | Capped at `500`. |
| `sort` | string | no | the index default | Ignored for `all`. |

**Response:** `SearchResult<any JSON>`. Each item is the stored document exactly as saved, so fields are named as in the object tables above.

**Errors:**

- Common auth errors.
- 400 `unknown search index: "<index>"`.
- 400 query-parser messages. For `all`, only if no index understands the query (see below).

**Behaviour notes:**

- **Classification filtering.** Rows the caller cannot access are left out.
  - For `result` documents, inaccessible nested sections are removed.
  - For `badlist` and `safelist`, inaccessible sources are removed.
  - After redaction the query is evaluated again against the redacted JSON, so hidden text cannot be matched or probed with `NOT`.
- **How `all` works:**
  - It searches `submission`, `file`, `alert`, `signature`, `heuristic`, `badlist`, `safelist` and `workflow`, in that order. `result` and `error` are **not** included.
  - Each index is searched with its default sort and at most `clamp(offset+rows, 50, 10000)` rows.
  - Every item gets an `_index` key naming its index.
  - The combined list is concatenated and then sliced by `offset` and `rows`.
  - `total` is the sum of the per-index totals.
  - `facets` is `{ "index": { "<index_name>": <total>, ... } }`.
  - An index in which the query makes no sense, for example because the field is a number there, is left out. If that is so for all of them, the first message is returned with 400.

```bash
curl -s -H "Authorization: Bearer $GANTRY_APIKEY" --get \
  https://gantry.example/api/v4/search/submission \
  --data-urlencode 'query=max_score:[500 TO *] AND created:2026-12*' \
  --data-urlencode 'sort=-max_score' --data-urlencode 'rows=100'
```

---

### Services

#### `GET /api/v4/service/all`

**Auth:** `CallerAuth`, which is `AuthUser` with `R` for API keys.

**Purpose:** List every service spec.

**Response:** `ServiceSpec[]`. Specs come from the datastore; if the datastore has none, the in-memory registry is used, sorted by name.

**Errors:** Common auth errors.

**Behaviour notes:** If `caller.is_effective_admin()` is false, every spec is redacted as described under ServiceSpec.

#### `GET /api/v4/service/constants`

**Auth:** `AuthUser` (`R`).

**Purpose:** Return fixed lists for UI pickers.

**Response:**

| Key | Value |
|---|---|
| `stages` | `["FILTER","EXTRACT","CORE","SECONDARY","POST"]` |
| `categories` | `["Antivirus","Dynamic Analysis","External","Extraction","Filtering","Internet Connected","Networking","Static Analysis"]` |
| `accepted_formats` | `[".*","archive/.*","code/.*","document/.*","executable/.*","image/.*","network/.*","text/.*"]` |

**Errors:** Common auth errors.

#### `GET /api/v4/service/{name}`

**Auth:** `CallerAuth` (`R`).

**Purpose:** Fetch one service spec.

**Path parameters:** `name` (string, required).

**Response:** `ServiceSpec`, redacted when the caller is not an effective admin.

**Errors:** Common auth errors; 404 `Service '<name>' not found`.

#### `PUT /api/v4/service/{name}`

**Auth:** `AdminUser`.

**Purpose:** Patch a service's runtime configuration.

**Path parameters:** `name` (string, required).

**Request body (`ServicePatch`).** Every field is optional, and unknown fields are ignored.

| Name | Type | Notes |
|---|---|---|
| `enabled` | bool | Setting `false` drains the service's external task queue. |
| `timeout` | u64 | Seconds. Must be greater than 0. |
| `accepts` | string | Trimmed. Must be a valid regex and not empty (else 400). |
| `rejects` | string | Trimmed. Must be a valid regex (else 400). Empty means null. |
| `disable_cache` | bool | |
| `default_result_classification` | string | Normalised with `markings().normalize_classification`. **Not checked against the admin's clearance.** |
| `description` | string | |
| `category` | string | Free text; not checked against `constants`. |
| `stage` | enum | `FILTER`, `EXTRACT`, `CORE`, `SECONDARY` or `POST`. Otherwise 422. |
| `config` | map<string, JSON> | **Replaces the whole map.** Checked for SSRF. |
| `submission_params` | ServiceParam[] | **Replaces the whole list.** Each `value` and `default` is checked for SSRF using the parameter's `name` as the key. |

**SSRF checks** (`service.rs:60`), applied recursively through arrays and objects (nested object keys are used as the key):

- Strings that are empty or exactly `"[REDACTED]"` are skipped. **`"[REDACTED]"` is stored literally.**
- Values starting with `http://` or `https://` must pass `validate_sink_url`.
- Keys containing `url`, `uri`, `endpoint`, `webhook` or `proxy`, keys equal to `host`, and keys ending in `_host` or `.host` are treated as host keys. Their values:
  - must not contain `://`;
  - must not contain control characters, whitespace, `\` or `@`;
  - are wrapped as `http://<v>` and passed to `validate_sink_url`.

**Response:** `{ "success": true }`.

**Errors:**

- Common auth errors.
- 404 `Service '<name>' not found`.
- 400 `Service timeout must be greater than 0`.
- 400 `Service 'accepts' regex cannot be empty`.
- 400 classification normalisation error text.
- 400 `Service config '<key>' must use http:// or https:// scheme`.
- 400 `Service config '<key>' contains forbidden host characters`.
- 400 `validate_sink_url` messages, for example `SIEM sink host '<h>' is blocked (cloud metadata / link-local address)`.
- 422 (plain text) for wrong field types.

**Behaviour notes:** Audit log action: `service.update` with details `{enabled, changes}`.

---

### Signatures

#### `GET /api/v4/signature`

**Auth:** `AuthUser` (`R`).

**Purpose:** Search signatures.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `query` | string | no | `*` | Takes precedence over `q`. |
| `q` | string | no | — | Alias. |
| `offset` | u64 | no | `0` | |
| `rows` | u64 | no | `50` | Capped at `500`. |
| `sort` | string | no | `last_modified DESC` | |

**Response:** `SearchResult<Signature>`.

**Errors:** Common auth errors; 400 query-parser messages.

**Behaviour notes:** Results are filtered by classification.

#### `GET /api/v4/signature/{id}`

**Auth:** `AuthUser` (`R`).

**Purpose:** Fetch one signature.

**Path parameters:** `id` (string, required).

**Response:** `Signature`.

**Errors:** Common auth errors; 404 `Signature '<id>' not found` (also returned when clearance is denied).

#### `POST /api/v4/signature`

**Auth:** `AdminUser`.

**Purpose:** Create a signature. This endpoint creates only; it never updates.

**Request body (`SignatureInput`):**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | no | generated | Trimmed. Generated form: `<type>_<lowercased source>_<slug>_<8 hex>`, where slug is `name` lowercased with every character other than `[a-z0-9_]` replaced by `_`. `source` is not slugified. |
| `signature_id` | string | no | `name` | Trimmed. |
| `name` | string | yes | — | Trimmed; must not be empty. |
| `source` | string | no | `"local"` | Trimmed. |
| `sig_type` | string | no | `"yara"` | Lowercased. Takes precedence over `type`. |
| `type` | string | no | — | Alias for `sig_type`. |
| `data` | string | yes | — | Must not be whitespace only. 262,144 bytes (256 KiB) or fewer. |
| `status` | enum | no | `"DEPLOYED"` | `DEPLOYED`, `NOISY` or `DISABLED`. Upper case exactly. |
| `classification` | string | no | the unrestricted classification | Normalised and checked against clearance. |
| `author` | string | no | the caller's username | |
| `description` | string | no | `null` | |
| `order` | i32 | no | `1` | |

**YARA validation.** Applies only when the type is `yara`, case-insensitive. It runs in `spawn_blocking`:

- The body must parse.
- It must contain at least 1 and at most 64 rules.
- It must contain at most 512 string definitions in total.

Other types get no syntax check.

**Response:** `{ "id": "<id>" }`.

**Errors:**

- Common auth errors.
- 400 `Signature 'name' is required`.
- 400 `Signature 'data' is required`.
- 413 `Signature body exceeds maximum size of 262144 bytes`.
- 400 `Invalid YARA signature syntax: <e>`.
- 400 ``YARA signature must define at least one `rule` block``.
- 400 `YARA signature exceeds maximum of 64 rules per signature`.
- 400 `YARA signature exceeds maximum of 512 string definitions`.
- 400 `Invalid classification: <e>`.
- 403 `Insufficient classification clearance`.
- 409 `Signature '<id>' already exists`.
- 422 (plain text) for a bad `status`.

**Behaviour notes:**

- `last_modified` is set to now and `stats` is zeroed.
- Audit log action: `signature.create` with details `{name, sig_type, classification}`.

```bash
curl -s -X POST -H "Authorization: Bearer $GANTRY_ADMIN_APIKEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/signature \
  -d '{"name":"Win_Ransom_Note","type":"yara","source":"local","status":"DEPLOYED","data":"rule win_ransom_note { strings: $a = \"YOUR FILES ARE ENCRYPTED\" condition: $a }"}'
```

#### `PUT /api/v4/signature/{id}`

**Auth:** `AdminUser`.

**Purpose:** Partly update a signature.

**Path parameters:** `id` (string, required).

**Request body:** `SignatureInput`. `id` and `signature_id` are ignored. How each field is applied:

| Field | Rule |
|---|---|
| `name`, `source` | Applied only when non-empty after trimming. |
| `sig_type` / `type` | Applied only when non-empty after trimming; lowercased. |
| `data` | If present, validated against the (possibly new) type, then stored. An empty string is accepted for non-YARA types. |
| (type change without new `data`) | The existing `data` is re-validated against the new type. |
| `status` | Applied if present. |
| `classification` | Applied if present: normalised and checked. |
| `author`, `description` | Applied when present and not null. JSON `null` leaves them unchanged. |
| `order` | Applied if present. |

`last_modified` is set to now.

**Response:** `{ "success": true }`.

**Errors:** Common auth errors; 404 `Signature '<id>' not found`; the same validation errors as POST.

**Behaviour notes:** Audit log action: `signature.update` with details `{name, sig_type, classification, changes}`.

#### `PUT /api/v4/signature/change_status/{id}/{status}`

**Auth:** `AdminUser`.

**Purpose:** Change a signature's deployment status.

**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `id` | string | yes | |
| `status` | string | yes | Trimmed and case-insensitive: `DEPLOYED`, `NOISY` or `DISABLED`. |

**Request body:** None.

**Response:** `{ "success": true }`.

**Errors:**

- Common auth errors.
- 404 `Signature '<id>' not found`.
- 400 `Invalid signature status '<UPPERCASED>'; expected DEPLOYED, NOISY, or DISABLED`.

**Behaviour notes:** Sets `last_modified`. Audit log action: `signature.status` with details `{name, status, status_before}`.

#### `DELETE /api/v4/signature/{id}`

**Auth:** `AdminUser`.

**Purpose:** Delete a signature.

**Path parameters:** `id` (string, required).

**Response:** `{ "success": true }`.

**Errors:** Common auth errors; 404 `Signature '<id>' not found`.

**Behaviour notes:** Audit log action: `signature.delete` with details `{name, source, status}`.

---

### Heuristics

#### `GET /api/v4/heuristic`

**Auth:** `AuthUser` (`R`).

**Purpose:** Search heuristics.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `query` | string | no | `*` | Takes precedence over `q`. |
| `q` | string | no | — | Alias. |
| `offset` | u64 | no | `0` | |
| `rows` | u64 | no | `100` | Capped at `500`. |
| `sort` | string | no | `heur_id ASC` | |

**Response:** `SearchResult<Heuristic>`.

**Errors:** Common auth errors; 400 query-parser messages.

**Behaviour notes:** Results are filtered by classification.

#### `GET /api/v4/heuristic/{id}`

**Auth:** `AuthUser` (`R`).

**Purpose:** Fetch one heuristic.

**Path parameters:** `id` (string, required). This is the `heur_id`.

**Response:** `Heuristic`.

**Errors:**

- Common auth errors.
- 404 `Heuristic '<id>' not found`.
- **403 `Insufficient classification clearance`** when the caller lacks clearance. Unlike the other point lookups in this section, this endpoint does not return a uniform 404.

---

### Badlist and Safelist

The two lists have identical handlers. The only differences are the word `Badlist`/`Safelist` in messages, the audit-log action prefix (`badlist.` or `safelist.`), and the extra `sig_name` search field on the safelist.

#### `GET /api/v4/badlist`
#### `GET /api/v4/safelist`

**Auth:** `AuthUser` (`R`).

**Purpose:** Search list entries.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `query` | string | no | `*` | Takes precedence over `q`. |
| `q` | string | no | — | Alias. |
| `offset` | u64 | no | `0` | |
| `rows` | u64 | no | `50` | Capped at `500`. |
| `sort` | string | no | `updated DESC` | |

**Response:** `SearchResult<BadlistEntry>` or `SearchResult<SafelistEntry>`.

**Errors:** Common auth errors; 400 query-parser messages.

**Behaviour notes:**

- Entries the caller cannot access are left out.
- Inside each entry, `sources` the caller cannot access are removed.
- When enforcement is on, the query is evaluated again against the redacted document.

#### `GET /api/v4/badlist/{id}`
#### `GET /api/v4/safelist/{id}`

**Auth:** `AuthUser` (`R`).

**Purpose:** Fetch one entry.

**Path parameters:** `id` (string, required).

**Response:** The entry, with inaccessible `sources` removed.

**Errors:** Common auth errors; 404 `Badlist entry '<id>' not found` or `Safelist entry '<id>' not found` (also returned when clearance is denied).

#### `POST /api/v4/badlist`
#### `POST /api/v4/safelist`

**Auth:** `AdminUser`.

**Purpose:** Add an entry, or merge into an existing entry with the same ID.

**Request body (`ListEntryInput`):**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | no | deterministic ID | Trimmed. See "Deterministic ID". |
| `entry_type` | `"file"\|"tag"\|"signature"` | no | inferred | Takes precedence over `type`. If both are absent: `tag` when `tag` is present, otherwise `signature` when `signature` is present, otherwise `file`. |
| `type` | same | no | — | Alias. |
| `hashes` | ListHashes | for `file` | `{}` | `file` needs at least one non-blank `sha256`, `sha1`, `md5`, `ssdeep` or `tlsh`. |
| `tag` | `{type\|tag_type, value}` | for `tag` | — | Both values must be non-blank. |
| `signature` | `{name}` | for `signature` | — | `name` must be non-blank. |
| `file` | ListFileInfo | no | `null` | |
| `classification` | string | no | the unrestricted classification | Normalised and checked. |
| `enabled` | bool | no | `true` | |
| `expiry_ts` | RFC 3339 datetime | no | `null` | |
| `sources` | ListSource[] | no | `[]` | At most 32 incoming. |

**How sources are processed:**

- **Empty `sources`.** One default source is added: `{name: <caller>, type: "user", reason: ["Added via API"], classification: <entry classification>}`.
- **Otherwise, for each source:**
  - `name`: if blank or equal to `"analyst"`, it becomes the caller's username. Otherwise it is trimmed and must be 128 bytes or fewer.
  - `type`: if blank, it becomes `"user"`. Otherwise it must be `"user"` or `"external"`.
  - `reason`: at most 32 entries. Each is trimmed and must be 512 bytes or fewer. Empty entries are dropped.
  - `classification`: if blank (only when explicitly `""`, since serde defaults an omitted value to `"TLP:CLEAR"`), the entry classification is used. Otherwise it is normalised and checked against clearance.
  - The entry classification is raised to the maximum of itself and each source classification, and must stay accessible to the caller.

**Merge when the ID already exists** (atomic, `IMMEDIATE` transaction):

- If the existing entry is not accessible: 404 `<List> entry '<id>' not found`.
- If the types differ: 400 `Cannot merge <list> entry with mismatched entry_type`.
- New sources that are not already present (full-equality comparison) are appended, up to 64 in total. Extra sources are dropped silently.
- The classification becomes the maximum of the existing value, the incoming value, and every source. If the caller cannot access the result: 404 `List entry not accessible`.
- `enabled` is overwritten with the incoming value, which **defaults to `true`, so re-adding an entry re-enables it**.
- `updated` is set to now.
- `expiry_ts` is replaced only if one is supplied.
- `hashes`, `tag`, `signature` and `file` on the existing entry are not changed.

**New entry:** `added` and `updated` are both set to now.

**Response:** `{ "hash": "<id>", "id": "<id>", "success": true }`.

**Errors:**

- Common auth errors.
- 400 `File list entry must include at least one hash (sha256, sha1, md5, ssdeep, or tlsh)`.
- 400 `Tag list entry must include non-empty tag.type and tag.value`.
- 400 `Signature list entry must include non-empty signature.name`.
- 400 `Too many sources in request (maximum 32)`.
- 400 `Source name exceeds maximum length of 128 bytes`.
- 400 `Invalid source_type '<t>'; expected 'user' or 'external'`.
- 400 `Source exceeds maximum of 32 reasons`.
- 400 `Source reason exceeds maximum length of 512 bytes`.
- 400 `Invalid classification: <e>`.
- 400 `Incompatible classifications: <e>` or `Incompatible source classification: <e>`.
- 403 `Insufficient classification clearance`.
- The merge errors listed above.
- 422 (plain text) for a wrong enum value or a source missing `name`.

**Behaviour notes:** Audit log action: `badlist.upsert` or `safelist.upsert`, with details `{classification, enabled}`.

```bash
curl -s -X POST -H "Authorization: Bearer $GANTRY_ADMIN_APIKEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/badlist \
  -d '{"type":"file","hashes":{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"file":{"name":["dropper.exe"],"size":0},"sources":[{"name":"cert-feed","type":"external","reason":["Seen in campaign X"],"classification":"TLP:CLEAR"}]}'

curl -s -X POST -H "Authorization: Bearer $GANTRY_ADMIN_APIKEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/badlist \
  -d '{"type":"tag","tag":{"type":"network.static.domain","value":"evil.example"}}'
```

#### `PUT /api/v4/badlist/enable/{id}`
#### `PUT /api/v4/safelist/enable/{id}`

**Auth:** `AdminUser`.

**Purpose:** Turn an entry on or off.

**Path parameters:** `id` (string, required).

**Request body:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `enabled` | bool | yes | |

**Response:** `{ "success": true }`.

**Errors:**

- Common auth errors.
- 404 `<List> entry '<id>' not found` when the entry is missing or the caller cannot access it. The clearance check happens in the same transaction as the update.
- 422 (plain text) when `enabled` is missing or not a boolean.

**Behaviour notes:** `updated` is set to now. Audit log action: `badlist.enable` or `safelist.enable`, with details `{enabled}`.

#### `DELETE /api/v4/badlist/{id}`
#### `DELETE /api/v4/safelist/{id}`

**Auth:** `AdminUser`.

**Purpose:** Delete an entry.

**Path parameters:** `id` (string, required).

**Response:** `{ "success": true }`.

**Errors:** Common auth errors; 404 `<List> entry '<id>' not found`.

**Behaviour notes:** Audit log action: `badlist.delete` or `safelist.delete`, with details `{}`.

---

## 9. CDR, Gatekeeper, DLP, SBOM, feeds, intelligence, TIP and STIX

Sources: `crates/gantry-server/src/routes/{cdr,gatekeeper,tip}.rs`, with models in `crates/gantry-models/src/{cdr,gatekeeper}.rs`.

### 9.0 Section conventions (CDR to STIX)

- **Paths.** Routes are registered without a trailing slash. An outer `NormalizePath::trim_trailing_slash` makes `/api/v4/cdr/policy/` and `/api/v4/cdr/policy` equivalent (`crates/gantry-server/src/lib.rs:311-313`).
- **Envelope.** JSON endpoints return `{ api_response, api_error_message, api_server_version, api_status_code }`. Errors from handlers return `api_response: null`. Any 5xx message is replaced with `"Internal server error"` (the real message is only logged).
- **Extractor rejections are not enveloped.** These handlers use axum's `Json<T>`, `Query<T>` and `Path<T>` extractors without a custom rejection handler. When those extractors reject a request, axum's default response is returned: a plain-text body, not the envelope. For `Json`, a body that does not match the schema (for example an unknown enum value) gives 422, malformed JSON gives 400, and a missing `Content-Type: application/json` gives 415. A bad query value (for example `run_scan=maybe`) gives 400.
  - Handlers that read the body themselves and call `serde_json::from_slice` behave differently. That applies to the JSON branch of evaluate, DLP scan and SBOM assess. They return an enveloped 400 with `Invalid JSON payload: <serde error>`.
- **Body limits.** The default limit is 1 MiB. The following routes use a 100 MiB limit (`MAX_BODY_SIZE_BYTES`):
  - `POST /api/v4/cdr/protect`
  - `POST /api/v4/gatekeeper/evaluate`
  - `POST /api/v4/dlp/scan`
  - `POST /api/v4/sbom/assess`
  - `POST /api/v4/feeds/import`
- **Request timeout.** All `/api/` paths have a 120 s handler budget. When it runs out, the response is 408 with `"Request timed out"` (`lib.rs:194-215`).
- **Auth extractors.**
  - `AuthUser`: any authenticated, active user. Accepts the session cookie `gantry_session`, the `X-User` + `X-Apikey` pair, or `Authorization: Bearer <apikey>`.
    - API keys need ACL `R` for GET/HEAD/OPTIONS and `W` for everything else. `E` or `C` satisfies any requirement.
    - Failure messages: `401 "Authentication required"`, `401 "Invalid X-User / X-Apikey credentials"`, `401 "Invalid Authorization credential"`, `403 "API key '<name>' lacks required '<R|W>' ACL for <METHOD> requests"`.
  - `AdminUser`: `AuthUser` plus `is_admin`. When an API key is used, the key must also have `E` or `C`.
    - Failure messages: `403 "Administrator privileges required"`, `403 "API key lacks required 'E' (extended/admin) ACL"`.
  - `CallerAuth`: same authentication as `AuthUser`. It also exposes `is_effective_admin()`, which is `is_admin` AND (no API key, or the key has `E`/`C`).
  - `--no-auth`: every request is authenticated as the `admin` user.
- **CSRF.** A mutating request authenticated by session cookie (or any request under `--no-auth`) that has no explicit bearer or `X-User`/`X-Apikey` token is rejected if its `Origin` header is not allowed: `403 "Cross-origin state-changing request rejected by CSRF protection"`.
- **MFA.** None of the handlers in this section check `GANTRY_REQUIRE_MFA` (`state.require_mfa`). Admin changes to CDR policies, Gatekeeper profiles, DLP policies, feed imports and TIP connectors do **not** require MFA step-up. The only enforcement found is in `routes/transfers.rs:2249`.
- **Classification access check.** `ensure_accessible` fails with `403 "Insufficient classification clearance"`. It always passes when marking enforcement is disabled.

---

### CDR (Content Disarm and Reconstruction)

#### `GET /api/v4/cdr/catalogue`
**Auth:** `AuthUser`.
**Purpose:** Returns the fixed catalogue of numeric CDR item IDs that appear as `item_id` in CDR reports.
**Path parameters / Query parameters / Request body:** None.
**Response:** `api_response` is an array of catalogue entries. See [CDR catalogue](#cdr-catalogue-item-ids).

| Field | Type | Notes |
|---|---|---|
| `id` | u32 | Permanent numeric ID |
| `code` | string | e.g. `PDF-JS` |
| `category` | string | e.g. `pdf.javascript` (usually matches the policy switch path) |
| `risk_level` | string | `high` \| `medium` \| `low` |
| `description` | string | |

**Errors:** Authentication errors only.
**Behaviour notes:** The catalogue is a compile-time constant (`gantry-models/src/cdr.rs:23-482`).

#### `GET /api/v4/cdr/policy`
**Auth:** `AuthUser`.
**Purpose:** Lists every stored CDR policy. Built-ins (`default`, `strict`, `permissive`) are seeded into the datastore at migration with `INSERT OR IGNORE`.
**Path parameters / Query parameters / Request body:** None.
**Response:** `api_response` is a **bare array** of [CDR policy objects](#cdr-policy-object), not `{items,total}`. Each object includes the compatibility aliases.
**Errors:** Store errors return 500.

#### `GET /api/v4/cdr/policy/{name}`
**Auth:** `AuthUser`.
**Purpose:** Fetches one CDR policy.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased before lookup |

**Response:** `api_response` is a [CDR policy object](#cdr-policy-object), with aliases.
**Errors:** `404 "CDR policy '<name>' not found"`.

#### `PUT /api/v4/cdr/policy/{name}`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Creates or partially updates a named CDR policy. Built-in names can be edited too.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased. Must be non-empty and contain only `[a-z0-9-_.]`. No length limit. |

**Request body:** JSON, 1 MiB limit, type `CdrPolicyInput`.
- Every field is optional, and unknown fields are ignored.
- Each section you omit is copied whole from the **base** policy. Each field you omit within a supplied section is also copied from the base.
- The base is chosen in this order: the existing stored policy, then the built-in preset of the same name, then `CdrPolicy::preset_default()`.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `schema_version` | u32 | no | base value | Floor of 1 |
| `name` | string | no | — | **Ignored.** The path name is used. |
| `description` | string | no | base description | A new custom policy inherits the `default` preset's description |
| `sys` | object | no | base | See [`sys`](#sys-limits) |
| `pdf` | object | no | base | 10 switches |
| `ooxml` | object | no | base | 14 switches. `dde` is an alias of `dde_connections`; `dde_connections` wins if both are given. |
| `html_svg` | object | no | base | 5 switches |
| `image` / `images` | object | no | base | `images` is an alias. `image` wins if both are given. |
| `archive` | object | no | base | `recursive` is an alias of `recursive_cdr`; `executables` is an alias of `strip_executables` |

- **Switch values** use the `PolicyAction` serde enum, which is case-sensitive: `"sanitise"`, `"allow"` or `"disallow"`. Spellings such as `"sanitize"` are rejected by the `Json` extractor (plain-text 4xx).
  - **Exception:** `archive.on_disallowed_member` is a free string parsed case-insensitively. `sanitise`, `sanitize` and `remove` mean Sanitise. `allow`, `pass_through` and `passthrough` mean Allow. `disallow`, `disallow_archive` and `block` mean Disallow.
- **Clamping** happens only when the containing section is present:
  - `sys.max_input_bytes`: 1024..2 GiB
  - `sys.max_stream_bytes`: 1024..2 GiB
  - `sys.max_object_count`: 10..5,000,000
  - `sys.max_expansion_ratio`: must be finite and at least 1.0, otherwise 400. It is then clamped to at most 10,000.
  - `sys.timeout_secs`: 1..600
  - `archive.max_depth`: 1..16
  - `archive.max_files`: 1..5000
  - `archive.max_uncompressed_bytes`: 1024..4 GiB
  - `archive.max_nested_archives`: 1..1000

**Response:** `api_response` is the saved [CDR policy object](#cdr-policy-object), with aliases.
- `is_builtin` is `true` exactly when the name is `default`, `strict` or `permissive`.
- `updated_at` is set to the current time.

**Errors:**
- `400 "CDR policy name must be non-empty and contain only alphanumeric, '-', '_', or '.' characters"`
- `400 "sys.max_expansion_ratio must be a finite number >= 1.0"`
- `400 "Invalid CDR policy action '<x>'; expected 'sanitise', 'allow', or 'disallow'"` (from `on_disallowed_member`)

**Behaviour notes:** Writes audit action `cdr.policy.save` with target `<name>`, result `success` and detail `{ "is_builtin": bool, "changes": {...} }`.

#### `DELETE /api/v4/cdr/policy/{name}`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Deletes a custom CDR policy.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased |

**Response:** `api_response: { "success": true }`.
**Errors:**
- `400 "Cannot delete built-in CDR policy '<name>'"` for `default`, `strict` or `permissive`.
- `409 "Cannot delete CDR policy '<name>': still referenced by Gatekeeper profile(s): <p1>, <p2>"`
- `404 "CDR policy '<name>' not found"`

**Behaviour notes:** Writes audit action `cdr.policy.delete` with detail `{}`.

#### `POST /api/v4/cdr/policy/{name}/reset`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Overwrites a built-in policy with its factory preset.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased. Must be `default`, `strict` or `permissive`. |

**Request body:** None.
**Response:** `api_response` is the preset [CDR policy object](#cdr-policy-object).
**Errors:** `400 "Only built-in CDR policies ('default', 'strict', 'permissive') can be reset; got '<name>'"`.
**Behaviour notes:** Writes audit action `cdr.policy.reset` with detail `{}`.

#### `POST /api/v4/cdr/protect`
**Auth:** `CallerAuth`, so any authenticated user. An API key needs `W`. `is_effective_admin()` controls how far a dynamic policy can relax resource limits (see behaviour notes).
**Purpose:** Runs policy-driven CDR on one file synchronously. Returns a JSON report, an XML report, or the sanitised file.
**Body limit:** 100 MiB.

**Request body.** There are two forms:
1. **`multipart/form-data`.**
   - The file part is the first part named `bin` or `file`, or the first part that has a filename. Later file parts are ignored.
   - Text parts are read only when the same value was not already supplied by query or header: `policy`, `policy_json`, `format`, `name`, `password` / `file_password` (at most 256 chars). Unreadable or empty text parts are ignored.
2. **Any other content type.** The raw body bytes are the file.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `policy` | string | no | — | Named policy, lower-cased. Overrides the multipart `policy` part. |
| `format` | string | no | `json` | `json` \| `xml` \| `binary` (case-insensitive) |
| `name` | string | no | — | Filename. Overrides `X-Filename` and the multipart `name` part. |

**Headers read:**

| Header | Notes |
|---|---|
| `X-Filename` / `X-File-Name` | Filename, used when `?name=` is absent |
| `X-Gantry-Policy-Json` | Dynamic policy: raw JSON starting with `{`, or base64 of that JSON. Takes precedence over the multipart `policy_json` part. |
| `X-File-Password` | Candidate decryption password. UTF-8, at most 256 bytes; anything else is refused with 400. Used only in memory and never serialised. |

**Filename resolution:** `?name=`, then `X-Filename` / `X-File-Name`, then multipart `name`, then the multipart part's filename, then `upload.bin`.

**Policy resolution** (`applied_policy_source` in brackets):
1. **Dynamic `[dynamic]`.** Applies when `X-Gantry-Policy-Json` or the multipart `policy_json` is present.
   - Parsed as `CdrPolicyInput`, with at most 64 KiB both before and after base64 decoding.
   - Merged onto a base: the named `policy` if given (404 if missing), otherwise the stored `default`, otherwise the built-in preset.
   - The policy name is the dynamic JSON's `name`, or `"dynamic"` if absent.
   - The same validation and clamps as the PUT endpoint apply.
2. **Named `[named]`.** `?policy=` or the multipart `policy`, looked up in the datastore only. If the requested name is `default`, the source is `default`.
3. **Stored `default` `[default]`.**
4. **`CdrPolicy::preset_default()` `[fallback]`.**

**Response, `format=json` (default):** HTTP 200. `api_response` contains:

| Field | Type | Notes |
|---|---|---|
| `report` | object | [CDR analysis report](#cdr-analysis-report-object), with aliases |
| `sanitized_base64` | string \| null | `null` when outcome is `disallowed` or `unsupported`, or when the engine produced no output |
| `xml_report` | string | Same content as `format=xml` |

**Response, `format=xml`:** HTTP 200. The raw body is `<AnalysisReport xmlns="urn:gantry:cdr:analysis-report:1.0" ...>` with `Content-Type: application/xml; charset=utf-8`. It is not enveloped.

**Response, `format=binary`:**
- **Success:** HTTP 200. The body is the sanitised bytes, with:
  - `Content-Type: application/octet-stream`
  - `Content-Disposition: attachment; filename="<sanitised_filename>"`. Characters other than `[A-Za-z0-9._-]` become `_`. An empty name, `.` or `..` becomes `cleaned.bin`.
  - `X-Content-Type-Options: nosniff`
  - `Content-Security-Policy: default-src 'none'; sandbox`
  - `Cache-Control: no-store, no-cache, must-revalidate`
  - `Pragma: no-cache`
- **Outcome `disallowed` or `unsupported`, or no sanitised bytes:** HTTP **422**. The body is an envelope with `api_status_code: 422` and a **non-null** `api_response: { report, sanitized_base64: null, xml_report }`.
  - `api_error_message` is either `"File '<f>' has an unsupported format for CDR policy '<p>' and cannot be returned as binary"` or `"File '<f>' was disallowed by CDR policy '<p>'"`.
  - The CDR headers and the four security headers listed above are also set.
  - Raw input bytes are never returned.

**Custom response headers (all formats, including the 422):**

| Header | Value |
|---|---|
| `X-Gantry-CDR-Outcome` | `clean` \| `sanitised` \| `disallowed` \| `unsupported` |
| `X-Gantry-CDR-Engine` | Engine name (control characters stripped) |
| `X-Gantry-CDR-Policy` | Applied policy name |
| `X-Gantry-CDR-Sanitised-Count` | `sanitisation_items.len()` |
| `X-Applied-Policy` | `<policy_name> (<dynamic\|named\|default\|fallback>)` |
| `X-Gantry-Result-Code` | Numeric [processing result code](#cdr-processing-result-codes) |
| `X-Gantry-Result-Label` | Result label, e.g. `Blocked by CDR` |

**Errors:**
- `400 "Invalid multipart CDR payload: <e>"`
- `400 "Failed reading multipart field: <e>"`
- `400 "Failed reading multipart file bytes: <e>"`
- `400 "Multipart CDR protect request requires a \`bin\` or \`file\` part"`
- `400 "Failed reading CDR request body: <e>"`
- `400 "CDR protect payload cannot be empty"`
- `400 "Invalid dynamic CDR policy JSON: <e>"`
- `400 "Invalid dynamic CDR policy payload (expected JSON or base64 JSON): <e>"`
- `400 "Invalid decoded dynamic CDR policy JSON: <e>"`
- `413 "Dynamic CDR policy JSON exceeds maximum size (65536 bytes)"`
- `413 "Decoded dynamic CDR policy JSON exceeds maximum size (65536 bytes)"`
- `404 "CDR policy '<name>' not found"`
- `400 "Unsupported format '<f>'; expected 'json', 'xml', or 'binary'"`
- `500 "Internal server error"` (CDR worker failure)
- The dynamic-policy validation errors from the PUT endpoint also apply.

**Behaviour notes:**
- **Non-admin dynamic policies.** When the caller is not an effective admin, a dynamic policy cannot raise resource limits above the base policy. Each of these is set to the lower of the dynamic and base values:
  - `sys`: `max_input_bytes`, `max_stream_bytes`, `max_object_count`, `max_expansion_ratio`, `timeout_secs`
  - `archive`: `max_depth`, `max_files`, `max_uncompressed_bytes`, `max_nested_archives`

  **Policy switches are not limited.** A non-admin can set, for example, `pdf.javascript: "allow"` for their own request.
- CDR runs through `cdr_sandbox::protect_bytes_with_isolation` (an isolated worker when `--cdr-sandbox` is on).
- The file type is identified with `gantry_identify::identify_bytes_with_name`.
- A SIEM sink event (`SinkEvent::from_cdr_report`, source `api_cdr`) is queued with the **unrestricted** baseline classification, whatever the caller's clearance.
- There is no audit-log entry.
- The handler does not check against `engine.config().max_file_size`. Size is bounded by the 100 MiB body limit and the policy's `sys.max_input_bytes`.

```bash
# Multipart, named policy, JSON report
curl -sS -X POST "https://gantry.example/api/v4/cdr/protect?policy=strict" \
  -H "Authorization: Bearer $GANTRY_APIKEY" \
  -F "bin=@invoice.docm" -F "format=json"

# Raw body, sanitised binary download, dynamic override, password-protected PDF
curl -sS -X POST "https://gantry.example/api/v4/cdr/protect?format=binary&name=report.pdf" \
  -H "Authorization: Bearer $GANTRY_APIKEY" \
  -H "Content-Type: application/octet-stream" \
  -H 'X-Gantry-Policy-Json: {"pdf":{"external_links":"allow"},"sys":{"timeout_secs":20}}' \
  -H "X-File-Password: hunter2" \
  --data-binary @report.pdf -D headers.txt -o report.clean.pdf
```

---

### Gatekeeper

#### `GET /api/v4/gatekeeper/profile`
**Auth:** `AuthUser`.
**Purpose:** Lists all stored Gatekeeper profiles. Built-ins are seeded at migration.
**Response:** `api_response: { "items": GatekeeperProfile[], "total": number }`. See [Gatekeeper profile object](#gatekeeper-profile-object).

#### `GET /api/v4/gatekeeper/profile/{name}`
**Auth:** `AuthUser`.
**Purpose:** Fetches one profile.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased |

**Response:** `api_response` is a `GatekeeperProfile`.
**Errors:** `404 "Gatekeeper profile '<name>' not found"`.

#### `PUT /api/v4/gatekeeper/profile/{name}`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Creates or partially updates a profile. Built-in names can be edited.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Lower-cased. 1–64 characters from `[a-z0-9-_]` only. No `.` allowed. |

**Request body:** JSON (`GatekeeperProfileInput`), 1 MiB limit. All fields are optional. The base is the stored profile, then the built-in preset of that name, then `preset_default()`.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `description` | string | no | base. A **new custom** profile gets `""`. | |
| `channel` | string | no | base | Empty or whitespace keeps the base value |
| `verify_true_type` | bool | no | base | |
| `block_on_type_mismatch` | bool | no | base | |
| `max_threat_score` | i32 | no | base | Must be at least 0 |
| `dlp_mode` | enum | no | base | `off` \| `detect` \| `redact` \| `block` |
| `dlp_policy_name` | string | no | base | Lower-cased. Must exist. |
| `cdr_enabled` | bool | no | base | |
| `cdr_policy_name` | string | no | base | Lower-cased. Must exist. |
| `cdr_watermark` | bool | no | base | |
| `cve_gate` | enum | no | base | `none` \| `critical` \| `high` \| `medium` \| `low` |
| `encrypted_archive_action` | enum | no | base | `allow` \| `quarantine` \| `block` |
| `on_threat_action` | enum | no | base | `allow` \| `sanitize` \| `quarantine` \| `block` |

**Response:** `api_response` is the saved `GatekeeperProfile`. `is_builtin` is `true` exactly when the name is `default`, `zero-trust`, `email-gateway` or `kiosk`.
**Errors:**
- `400 "Gatekeeper profile name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"`
- `400 "max_threat_score must be >= 0"`
- `400 "CDR policy '<name>' not found"`, `400 "DLP policy '<name>' not found"`

**Behaviour notes:** Writes audit action `gatekeeper_profile.save` with detail `{ is_builtin, channel }`.

#### `DELETE /api/v4/gatekeeper/profile/{name}`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Deletes a profile.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased |

**Response:** `api_response: { "deleted": bool, "name": "<name>" }`. Returns **200 with `deleted: false`** when the profile did not exist.
**Errors:** `400 "cannot delete built-in 'default' Gatekeeper profile"`. This comes from the store layer and applies to `default` only. `409 "Cannot delete Gatekeeper profile '<name>': still used by connector(s): <list>"`.
**Behaviour notes:**
- The built-ins `zero-trust`, `email-gateway` and `kiosk` **can** be deleted. After deletion, evaluation requests that name them fail with 404.
- Audit action `gatekeeper_profile.delete` (result `success`, detail `{ deleted }`) is written even when nothing was deleted.

#### `POST /api/v4/gatekeeper/evaluate`
**Auth:** `AuthUser`. An API key needs `W`.
**Purpose:** Runs a file through the five-stage Gatekeeper pipeline:
1. True-type check
2. Threat score / malware scan
3. Proactive DLP
4. Deep CDR, with an optional watermark
5. SBOM/CVE gate

Returns the decision and any releasable output.
**Body limit:** 100 MiB, plus the engine's `max_file_size` (default 100 MiB).

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `profile` | string | no | stored `default`, then the preset | Lower-cased |
| `filename` | string | no | — | Takes precedence over `name` |
| `name` | string | no | — | Alias for the filename |
| `classification` | string | no | unrestricted marking | Normalised. The caller must be cleared for it. |
| `run_scan` | bool | no | see notes | `true`/`false` only (a serde bool) |
| `scan_threat` | bool | no | — | Alias, used if `run_scan` is absent |

**Headers read:** `X-Filename` / `X-File-Name`, used when neither query filename is given.

**Request body.** Three forms:
1. **`multipart/form-data`.** The file is the first `bin`/`file` part or the first part with a filename. Text parts `profile`, `classification`, `filename`/`name` and `scan_threat`/`run_scan` are used only when not set by query. Booleans in text parts accept `true|1|yes|on|false|0|no|off`; anything else counts as unset.
2. **`application/json`** (`EvaluateJsonBody`). Each field below applies only when not set by query.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `content` | string | one of | — | UTF-8 text payload |
| `content_base64` | string | one of | — | Whitespace is stripped before decoding. Wins over `content`. |
| `filename` | string | no | — | |
| `profile` | string | no | — | |
| `classification` | string | no | — | |
| `run_scan` / `scan_threat` | bool | no | — | |

3. **Anything else.** The raw bytes are the file.

**Filename default:** `upload.bin`.

**Scanning rule:**
- If `run_scan` is not set and the payload is over 10 MiB (10,485,760 bytes), the request fails with 413. This stops callers padding files past the inline limit to skip scanning.
- If `run_scan=false`, the threat score is 0, and the `malware_scan` stage is rewritten to `status: "skipped"` with `detail: "Malware scan skipped by explicit caller request"`.
- Otherwise the file is scanned through `scan_ingress_for_user`:
  - `persist: Never`
  - `timeout_secs: 30`
  - `source: "gatekeeper:<profile>"`

**Response:** `api_response` contains:

| Field | Type | Notes |
|---|---|---|
| `decision` | object | [GatekeeperDecision](#gatekeeper-decision-object) |
| `dlp` | object \| null | [DLP report](#dlp-report-object). `null` when `dlp_mode` is `off`. |
| `cdr` | object \| null | Plain `CdrAnalysisReport` **without** the protect-endpoint aliases. `null` when CDR is disabled or failed. |
| `sbom` | object | [SBOM report](#sbom-report-object) |
| `output_base64` | string \| null | Releasable bytes (redacted, sanitised or watermarked). Present only when `final_action` is `allow` or `sanitize`. |

**Errors:**
- `400 "Invalid multipart gatekeeper payload: <e>"`
- `400 "Failed reading multipart field: <e>"`
- `400 "Failed reading multipart file bytes: <e>"`
- `400 "Multipart gatekeeper evaluate request requires a \`bin\` or \`file\` part"`
- `400 "Failed reading JSON request body: <e>"`
- `400 "Invalid JSON payload: <e>"`
- `400 "Invalid base64 in gatekeeper evaluate request: <e>"`
- `400 "JSON gatekeeper evaluate request requires 'content' or 'content_base64'"`
- `400 "Failed reading gatekeeper request body: <e>"`
- `400 "Gatekeeper evaluate payload cannot be empty"`
- `413 "Payload size <n> bytes exceeds maximum allowed <max> bytes"`
- `413 "Payload size <n> bytes exceeds default inline Gatekeeper scan limit (10485760 bytes); pass run_scan=true to scan larger payloads"`
- `404 "Gatekeeper profile '<name>' not found"` (explicitly named profile missing)
- `404 "CDR policy '<name>' not found"`. The profile's CDR policy is missing; only `default` falls back to the preset.
- `404 "DLP policy '<name>' not found"`. The profile's DLP policy is missing and is not a built-in name.
- `500` for a corrupt stored DLP policy
- `400 "Invalid classification: <e>"`
- `403 "Insufficient classification clearance"`

**Behaviour notes:**
- **Stage escalation.** Stages escalate `final_action` by rank: `allow` < `sanitize` < `quarantine` < `block`. `allowed` is true only for `allow` or `sanitize`.
- **"Fail closed".** Several stages say they fail closed. In each case the action is `quarantine` when the profile's `on_threat_action` is `quarantine`, and `block` otherwise.
- **Threat score.** The threshold is reached when `threat_score >= max_threat_score`.
- **DLP mode overrides** (Stage 3) change the policy's actions as follows:
  - `detect`: `block` becomes `detect`.
  - `redact`: any action other than `allow` becomes `redact`.
  - `block`: any action other than `allow` becomes `block`, and any match blocks the file.
  - If Redact cannot redact the format (for example a PDF), Gatekeeper fails closed.
- **CDR outcomes** (Stage 4):
  - `disallowed`: block.
  - `unsupported`: fails closed, stage status `unsupported`.
  - `sanitised` without output bytes: fails closed.
  - CDR runner error: fails closed, stage status `error`.
  - Result code 12 or 15 (encrypted or password-protected) applies `encrypted_archive_action`.
- **Watermark.** The label is `GANTRY CDR [<profile>] <classification> <YYYY-MM-DD>`. It is applied to clean or sanitised output when `cdr_watermark` is true.
- **SBOM gate** (Stage 5):
  - Assesses the **original** bytes against the built-in offline vulnerability DB, plus `GANTRY_OSV_BUNDLE_PATH` if set.
  - A CVE at or above `cve_gate` fails closed.
  - While the gate is active, incomplete archive inspection also fails closed.
- **SIEM.** When a CDR report exists, a SIEM sink event (source `gatekeeper`) is queued with the request classification.
- There is no audit-log entry.

```bash
curl -sS -X POST "https://gantry.example/api/v4/gatekeeper/evaluate?profile=zero-trust&classification=TLP:AMBER" \
  -H "Authorization: Bearer $GANTRY_APIKEY" \
  -F "file=@upload.xlsx"

# JSON form, skip the malware scan
curl -sS -X POST "https://gantry.example/api/v4/gatekeeper/evaluate" \
  -H "Authorization: Bearer $GANTRY_APIKEY" -H "Content-Type: application/json" \
  -d '{"profile":"email-gateway","filename":"note.txt","content":"card 4111111111111111","run_scan":false}'
```

---

### Proactive DLP

#### `GET /api/v4/dlp/policy`
**Auth:** `AuthUser`.
**Purpose:** Lists the built-in DLP presets combined with stored policies. A stored policy with the same name replaces the preset. The `pattern` of a custom rule is `[hidden]` unless the caller is an effective administrator.
**Response:** `api_response: { "items": DlpPolicy[], "total": number }`. Ordering is `default`, `strict`, `redact`, then custom policies in name order.
**Behaviour notes:**
- Stored rows that fail to deserialise are silently skipped.
- There is no `GET /api/v4/dlp/policy/{name}` route.

#### `PUT /api/v4/dlp/policy/{name}`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Creates or **fully replaces** a DLP policy. There is no merge with the existing policy.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Lower-cased. 1–64 characters from `[a-z0-9-_]`. |

**Request body:** A complete [DLP policy object](#dlp-policy-object), 1 MiB limit. The body **must** contain a `name` string because the field has no serde default; its value is overwritten by the path.
**Response:** `api_response` is the stored `DlpPolicy`.
**Errors:**
- `400 "DLP policy name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"`
- Body or schema errors return plain-text axum rejections.

**Behaviour notes:**
- Built-in names (`default`, `strict`, `redact`) can be overwritten and are stored with `is_builtin = true`.
- Regex validity, the rule count and pattern size are **not** checked at save time. They are applied at scan time: at most 64 rules, patterns up to 4096 bytes, a compiled-regex size limit of 2 MiB, and invalid regexes or `allow` rules skipped.
- Writes audit action `dlp_policy.save` with detail `{ is_builtin, enabled, custom_rule_count }`.

#### `DELETE /api/v4/dlp/policy/{name}`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Deletes a custom DLP policy.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lower-cased |

**Response:** `api_response: { "deleted": bool, "name": "<name>" }`. Returns 200 with `deleted: false` if the policy is not found.
**Errors:**
- `400 "Cannot delete built-in DLP policy '<name>'"`
- `409 "Cannot delete DLP policy '<name>': still referenced by Gatekeeper profile(s): <list>"`

**Behaviour notes:** Writes audit action `dlp_policy.delete` with detail `{ deleted }`.

#### `POST /api/v4/dlp/scan`
**Auth:** `AuthUser`. An API key needs `W`.
**Purpose:** Runs a DLP scan on demand, with optional inline redaction.
**Body limit:** 100 MiB, plus the engine's `max_file_size`. There is no 10 MiB rule here.

**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `policy` | string | no | `default` | Stored policy, or a built-in name. Otherwise 404. |
| `filename` / `name` | string | no | — | `filename` wins |
| `redact` | bool | no | `false` | When true, `detect` actions are upgraded to `redact` for this request |

**Headers read:** `X-Filename` / `X-File-Name`.

**Request body:**
- **Multipart:** the `bin`/`file` part, plus text parts `policy`, `filename`/`name` and `redact`.
- **JSON:** `content` | `content_base64` (required, one of), plus optional `filename`, `policy`, `redact`.
- **Anything else:** raw bytes.

Query values take precedence. The default filename is `upload.txt`.

**Response:** `api_response` contains:

| Field | Type | Notes |
|---|---|---|
| `report` | object | [DLP report](#dlp-report-object) |
| `redacted_base64` | string \| null | Produced only when redaction ran, which happens when `redact=true` or the policy has any `redact` or `block` action |
| `filename` | string | Resolved filename |

**Errors:**
- `400 "Invalid multipart DLP payload: <e>"`
- `400 "Multipart DLP scan request requires a \`bin\` or \`file\` part"`
- `400 "Failed reading JSON DLP body: <e>"`
- `400 "Invalid base64 in DLP scan request: <e>"`
- `400 "JSON DLP scan request requires 'content' or 'content_base64'"`
- `400 "Failed reading DLP request body: <e>"`
- `400 "DLP scan payload cannot be empty"`
- `413 "Payload size <n> bytes exceeds maximum allowed <max> bytes"`
- `404 "DLP policy '<name>' not found"`
- `500` when the scan task fails

**Behaviour notes:**
- A policy with `enabled: false` returns an empty report.
- `masked_match` never contains the raw value. Values of 8 characters or fewer become `[REDACTED]`; 9–12 characters keep the first 2 and last 2; longer values keep the first 4 and last 4. PEM private keys become `[REDACTED PRIVATE KEY]`.
- There is no audit-log entry.

```bash
curl -sS -X POST "https://gantry.example/api/v4/dlp/scan?policy=strict&redact=true" \
  -H "Authorization: Bearer $GANTRY_APIKEY" -H "Content-Type: application/json" \
  -d '{"filename":"notes.txt","content":"AKIAIOSFODNN7EXAMPLE and 4111 1111 1111 1111"}'
```

---

### SBOM and threat feeds

#### `POST /api/v4/sbom/assess`
**Auth:** `AuthUser`. An API key needs `W`.
**Purpose:** Extracts software components from the file, builds a CycloneDX 1.5 SBOM, and matches the components against offline vulnerability data.
**Body limit:** 100 MiB, plus the engine's `max_file_size`.

| Query | Type | Required | Default | Notes |
|---|---|---|---|---|
| `filename` / `name` | string | no | `upload.bin` | `filename` wins. Then `X-Filename` / `X-File-Name`. |

**Request body:**
- **Multipart:** the `bin`/`file` part, plus text parts `filename`/`name`.
- **JSON:** `content` | `content_base64` (one required), plus `filename`.
- **Anything else:** raw bytes.

**Response:** `api_response: { filename, sha256, file_type, report }`. See [SBOM report](#sbom-report-object).
**Errors:**
- `400 "Invalid multipart SBOM payload: <e>"`
- `400 "Multipart SBOM assess request requires a \`bin\` or \`file\` part"`
- `400 "Failed reading JSON SBOM body: <e>"`
- `400 "Invalid base64 in SBOM assess request: <e>"`
- `400 "JSON SBOM assess request requires 'content' or 'content_base64'"`
- `400 "Failed reading SBOM request body: <e>"`
- `400 "SBOM assess payload cannot be empty"`
- `413` (size)
- `500` when the assessment task fails

**Behaviour notes:**
- Uses the built-in offline DB, plus the OSV JSON bundle at `GANTRY_OSV_BUNDLE_PATH`. The bundle is cached by path, mtime and size, and an oversized bundle is ignored with a warning.
- No online OSV query is made from this route.
- There is no audit-log entry.

```bash
curl -sS -X POST "https://gantry.example/api/v4/sbom/assess" \
  -H "Authorization: Bearer $GANTRY_APIKEY" -F "file=@Cargo.lock"
```

#### `POST /api/v4/feeds/import`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Imports an open-source feed that you supply in the request body into the local badlist or signature stores.
**Body limit:** 100 MiB.

| Body field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `kind` | enum | yes | — | `malware_bazaar_sha256` \| `threat_fox_ioc` \| `yara_ruleset` \| `osv_advisory_bundle` \| `stix2` |
| `source` | string | no | `malwarebazaar` / `threatfox` / `yara_feed` / `osv_bundle` / `stix2_bundle`, by kind | Provenance source name |
| `data` | string | yes | — | Feed text. Must not be blank. `content` is accepted as an alias. |
| `max_entries` | usize | no | 5000 | Clamped to 1..10,000 |

**What each `kind` does:**
- `malware_bazaar_sha256`: plain-text `recent_sha256.txt` or CSV export, stored as badlist entries.
- `threat_fox_ioc`: ThreatFox JSON. IPs, domains and URLs become tag entries (`network.static.ip` / `.domain` / `.uri`); `sha256_hash` becomes a file badlist entry.
- `yara_ruleset`: each rule becomes a deployed YARA signature.
- `stix2`: a STIX bundle becomes badlist entries, with the unrestricted marking as the default classification.
- `osv_advisory_bundle`: **validated only, not persisted.** `imported` is `min(count, max_entries)`. The audit note tells you to place the file at `GANTRY_OSV_BUNDLE_PATH`.

**Response:** `api_response` is a `ThreatFeedSyncSummary`:

| Field | Type | Notes |
|---|---|---|
| `kind` | string | As above |
| `source` | string | |
| `imported` | usize | |
| `skipped` | usize | |
| `errors` | string[] | Capped at 50 |
| `synced_at` | RFC 3339 | |

**Errors:**
- `400 "Threat feed 'data' payload cannot be empty"`
- Schema errors return plain-text axum rejections, e.g. an unknown `kind`.

**Behaviour notes:**
- **Badlist merge.** When an entry already exists, the merge keeps the existing `enabled`, `expiry_ts` and `added`. It keeps the higher classification; incompatible markings make the result restricted. It merges provenance sources and reasons.
- **Signature merge.** Re-imported signatures keep their existing `status` and `stats` and the higher classification.
- **Inaccessible entries.** If the admin is not cleared for an existing entry, that entry is skipped and an error string is recorded.
- Writes audit action `threat_feed.import` with target `<source>`. The result is `success`, or `partial` if there were errors. Detail is `{ kind, imported, skipped, error_count, note }`.

---

### External intelligence and AV health

#### `GET /api/v4/intel/metadefender/status`
**Auth:** `CallerAuth`, so any authenticated user. Behaviour differs for effective admins.
**Purpose:** Returns sanitised MetaDefender Cloud v4 licence and quota telemetry.
**Response:** `api_response` is a `MetaDefenderStatusSnapshot`:

| Field | Type | Notes |
|---|---|---|
| `configured`, `reachable`, `paid_user`, `enforce_private_scan` | bool | |
| `license_type` | string | `unconfigured` when no key; `unknown` on failure or for a non-admin without a cached value |
| `time_interval` | string | e.g. `daily` |
| `max_upload_file_size_mb` | u64 | |
| `reputation`, `prevention`, `sandbox`, `feed`, `threat_intel_search` | `{ limit, used, remaining }` | u64 each |
| `error` | string | Omitted when absent. Always the generic `"MetaDefender status check failed"`. |
| `checked_at` | RFC 3339 | |

**Behaviour notes:**
- **Environment variables:**
  - `GANTRY_METADEFENDER_API_KEY` (or `GANTRY_METADEFENDER_APIKEY`)
  - `GANTRY_METADEFENDER_URL` (default `https://api.metadefender.com`, trailing `/` stripped)
- **No key:** the endpoint returns `configured: false` and makes no network call.
- **Cache:** key `metadefender:status`. Successes are cached for 60 s and failures for 15 s.
- **Non-admins:** they get the cached snapshot if one exists, otherwise a placeholder (`configured: true, reachable: false, license_type: "unknown"`). Only effective admins trigger live probes.
- **Outbound client:** DNS-pinned, no redirects, 10 s timeout, 4 MiB response cap. Cloud metadata and link-local addresses are blocked; private addresses are allowed (`require_https_and_public = false`).

#### `GET /api/v4/av/health`
**Auth:** `AuthUser`.
**Purpose:** Reports health and definition freshness for ClamAV, on-prem MetaDefender Core and ICAP multi-AV engines.
**Response:** `api_response` contains:

| Field | Type | Notes |
|---|---|---|
| `status` | string | `degraded_fail_closed` if any configured engine set is fail-closed and unreachable (ICAP: any unreachable engine); otherwise `ok` |
| `checked_at` | RFC 3339 | |
| `clamav` | object | `configured, endpoint, reachable, fail_closed`, plus optional `raw_version, engine_version, signature_db_version, signature_db_timestamp, signature_age_hours, error` |
| `metadefender_core` | object | `configured, endpoint, reachable, fail_closed, min_consensus, total_engines, active_engines, inactive_engines`, plus optional `oldest_def_time, newest_def_time, engines[{engine_name, active, def_time?, state?}], error` |
| `icap_multi_av` | object | `configured, fail_closed, min_consensus, total_engines, reachable_engines, unreachable_engines, engines[{name, endpoint, reachable, istag?, service_banner?, methods?, latency_ms, error?}]` (`engines` omitted when empty) |

**Environment variables:**

| Engine | Variables |
|---|---|
| ClamAV | `GANTRY_CLAMD_ADDR` (fallback `CLAMD_ADDR`), `GANTRY_CLAMAV_FAIL_CLOSED` |
| MetaDefender Core | `GANTRY_METADEFENDER_CORE_URL`, `GANTRY_METADEFENDER_CORE_API_KEY`, `GANTRY_METADEFENDER_CORE_FAIL_CLOSED`, `GANTRY_METADEFENDER_CORE_MIN_CONSENSUS` (default 1, minimum 1) |
| ICAP multi-AV | `GANTRY_ICAP_AV_ENDPOINTS` (comma-separated; entries like `name=icap://host:1344/svc`, `icap://host:1344/svc` or `host:1344/svc`), `GANTRY_ICAP_AV_FAIL_CLOSED`, `GANTRY_ICAP_AV_MIN_CONSENSUS` |

Boolean variables accept `1|true|yes|on`.

**Behaviour notes:** Every call probes the configured backends live, with no caching and no admin restriction.

#### `POST /api/v4/intel/ioc`
**Auth:** `AuthUser`. An API key needs `W`.
**Purpose:** Looks up the reputation of an IP, domain, URL or hash. It checks the local badlist, then the cache, then live TIP connectors, then MetaDefender Cloud, with TLP/PSPF egress guardrails throughout.

| Body field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `ioc_type` | string | yes | — | `ip` \| `domain` \| `url` \| `hash` (case-insensitive) |
| `value` | string | yes | — | Trimmed. Non-empty, at most 2048 characters, no control characters. |
| `classification` | string | no | unrestricted marking | An invalid marking becomes the restricted marking, so the lookup is blocked rather than rejected |

**Normalisation by type:**
- `ip`: parsed as an IP address and output in canonical form.
- `domain`: trailing `.` stripped and lower-cased. Must not contain `/`, `?`, `#` or whitespace.
- `url`: used as given.
- `hash`: 32, 40 or 64 hex characters, lower-cased.

**Response:** `api_response` is an `IocReputationResult`:

| Field | Type | Notes |
|---|---|---|
| `ioc_type`, `value` | string | Normalised values |
| `provider` | string | `tlp_guardrail` \| `local_badlist` \| `opencti:<id>` \| `misp:<id>` \| `metadefender` |
| `detected_by`, `total_sources` | u64 | |
| `verdict` | string | `clean` \| `suspicious` \| `malicious` \| `unknown` \| `blocked_tlp` |
| `categories` | string[] | |
| `cached` | bool | Always `false` from this route, including cache hits |
| `raw_summary` | object | Provider-specific |

**Lookup order:**
1. **Local badlist.**
   - Hashes match enabled, unexpired `File` entries.
   - IPs, domains and URLs match enabled, unexpired tag entries (`network.static.ip` / `.domain` / `.uri`).
   - If the caller is cleared for the entry, the endpoint returns `verdict: "malicious"`, `provider: "local_badlist"`, `raw_summary: { badlist_id, sources, classification }`. Sources above the caller's clearance are redacted.
2. **Caller guardrail.** If the request classification is restricted for egress or `is_tlp_red`, the endpoint returns `provider: "tlp_guardrail"`, `verdict: "blocked_tlp"`, `raw_summary: { blocked: true, classification, reason }`. Nothing has been sent anywhere by then.
3. **Egress lift.** The egress classification is raised to the highest marking among:
   - any matched badlist entry, even one the caller cannot see;
   - for hashes, any stored file record with that hash.

   If the result is restricted, the endpoint returns the offline `unknown` result and does not reveal why.
4. **Intel cache.** Key `ioc:<type>:<value>`.
5. **TIP connectors.** Each connector with `enabled` and `enable_live_lookup` is tried in turn. The first hit is cached for 3600 s and returned. Connector errors are ignored.
6. **MetaDefender Cloud**, if a key is set.
   - Rate limit: 30 requests per minute per user, otherwise `429 "External threat intelligence lookup rate limit exceeded; retry later"`.
   - Upstream failure returns 500.
   - Results are cached for 300 s when `unknown` and 3600 s otherwise. `blocked_tlp` results are not cached.
7. **Offline fallback.** `provider: "local_badlist"`, `detected_by: 0`, `total_sources: 1`, `verdict: "unknown"`, `raw_summary: { local_badlist_match: false, metadefender_configured: false }`.

**Errors:**
- `400 "IOC value must be non-empty, <= 2048 characters, and contain no control characters"`
- `400 "Invalid IP address IOC '<v>'"`
- `400 "Invalid domain IOC '<v>'"`
- `400 "Invalid hash IOC '<v>'; expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex characters"`
- `400 "Unsupported ioc_type '<t>'; expected 'ip', 'domain', 'url', or 'hash'"`
- `429` (see step 6)
- `500` (MetaDefender failure)

**Behaviour notes:**
- The same logic serves the MCP tool `enrich_ioc` (`lookup_ioc_inner`).
- There is no audit-log entry.

```bash
curl -sS -X POST "https://gantry.example/api/v4/intel/ioc" \
  -H "Authorization: Bearer $GANTRY_APIKEY" -H "Content-Type: application/json" \
  -d '{"ioc_type":"hash","value":"44d88612fea8a8f36de82e1278abb02f","classification":"TLP:GREEN"}'
```

---

### Threat Intelligence Platform (TIP) connectors and STIX export

#### `GET /api/v4/intel/tip`
**Auth:** `AuthUser`. Not admin-only.
**Purpose:** Lists TIP connectors with their secrets redacted. `url` is empty unless the caller is an effective administrator.
**Response:** `api_response` is a `TipConnectorPublic[]`. See [TIP connector object](#tip-connector-object). Rows whose stored config cannot be parsed are skipped silently.

#### `POST /api/v4/intel/tip`
**Auth:** `AdminUser`. No MFA check.
**Purpose:** Creates or updates an OpenCTI, MISP or TAXII 2.1 connector. This is an upsert keyed by `id`.

| Body field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. 1–64 characters from `[A-Za-z0-9-_.]`. Case is preserved. |
| `name` | string | yes | — | A blank value becomes `id` |
| `kind` | string | yes | — | `opencti`/`open_cti`, `misp`, or `taxii`/`taxii2`/`taxii_2`/`stix_taxii` (case-insensitive) |
| `enabled` | bool | no | `true` | |
| `url` | string | yes | — | Trimmed. Must start with `http://` or `https://`. |
| `api_token` | string | no | existing value | OpenCTI/TAXII bearer token or MISP auth key. A blank or omitted value keeps the stored secret. |
| `username` | string | no | existing value | TAXII Basic Auth. A blank or omitted value keeps the stored one. |
| `password` | string | no | existing value | TAXII Basic Auth. A blank or omitted value keeps the stored one. |
| `collection_id` | string | no for OpenCTI/MISP; **required for `taxii2`** | `null` | Not kept from the previous config if omitted |
| `opencti_connector_id` | string | no | `null` | Not kept from the previous config if omitted |
| `filter_tags` | string[] | no | `[]` | Trimmed; empty entries dropped |
| `default_classification` | string | no | unrestricted marking | Normalised. An invalid marking returns 400. |
| `enable_live_lookup` | bool | no | `true` | Used by `POST /intel/ioc` |
| `enable_outbound_push` | bool | no | `true` | Used by `/push` |

**Response:** `api_response` is a `TipConnectorPublic`.
**Errors:**
- `400 "TIP connector id must be 1-64 ASCII alphanumeric/dash/underscore/dot characters"`
- `400 "Unsupported TIP connector kind '<k>'; expected opencti, misp, or taxii2"`
- `400 "TIP connector 'url' must start with http:// or https://"`
- `400 "TAXII 2.1 connector requires a non-empty 'collection_id'"`
- `400` for an invalid classification

**Behaviour notes:**
- Secrets cannot be cleared through this endpoint, because an empty value keeps the stored one.
- The previous `last_sync_at` is kept.
- The URL is only checked by prefix when saved. SSRF checks run when the connector is used:
  - cloud metadata hostnames (e.g. `metadata.google.internal`, `169.254.169.254`, `fd00:ec2::254`) are blocked;
  - link-local, unspecified, broadcast and multicast addresses are blocked;
  - RFC 1918 and loopback addresses are **allowed**;
  - redirects are disabled, DNS results are pinned, DNS times out after 5 s, HTTP after 20 s, and responses are capped at 16 MiB.
- Writes audit action `intel.tip.upsert` with detail `{ kind, url, enabled, encrypted_at_rest }`, and queues a matching SIEM sink event.
- `encrypted_at_rest` reports `state.db().is_encrypted()`.

```bash
curl -sS -X POST "https://gantry.example/api/v4/intel/tip" \
  -H "Authorization: Bearer $GANTRY_ADMIN_APIKEY" -H "Content-Type: application/json" \
  -d '{"id":"ctis-taxii","name":"CTIS TAXII","kind":"taxii2","url":"https://taxii.example/taxii2/default",
       "collection_id":"indicators","username":"svc","password":"REDACTED",
       "default_classification":"TLP:GREEN","enable_outbound_push":false}'
```

#### `DELETE /api/v4/intel/tip/{id}`
**Auth:** `AdminUser`. No MFA check.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. Format is not validated. |

**Response:** `api_response: { "deleted": true, "id": "<id>" }`.
**Errors:** `404 "TIP connector '<id>' not found"`.
**Behaviour notes:** Writes audit action `intel.tip.delete` with detail `{ deleted: true }`, plus a SIEM sink event.

#### `POST /api/v4/intel/tip/{id}/test`
**Auth:** `AdminUser`.
**Purpose:** Tests connectivity to a connector. For OpenCTI it sends the GraphQL query `{ about { version } }`. The MISP and TAXII probes are (meaning not evident from code reviewed).

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed |

**Response:** HTTP 200 even when the test fails. `api_response` is a `TipTestResult`:

| Field | Type | Notes |
|---|---|---|
| `connector_id` | string | |
| `kind` | string | |
| `reachable` | bool | |
| `server_version` | string \| null | |
| `detail` | string | On failure, the error text, e.g. `"TIP host '<h>' is blocked by SSRF policy"` |
| `latency_ms` | u64 | |

**Errors:** `404 "TIP connector '<id>' not found"`; `500` for a corrupt stored config.
**Behaviour notes:**
- The test runs even when the connector is disabled.
- There is no audit entry.

#### `POST /api/v4/intel/tip/{id}/sync`
**Auth:** `AdminUser`.
**Purpose:** Pulls IOCs from the connector into the local badlist.

| Param | In | Type | Required | Default | Notes |
|---|---|---|---|---|---|
| `id` | path | string | yes | — | Trimmed |
| `max_entries` | query | usize | no | 2000 | Clamped to 1..50,000 |

**Response:** `api_response` is a `TipSyncSummary`: `{ connector_id, kind, raw_objects_seen, imported, skipped, errors[], synced_at }`.
**Errors:**
- `404 "TIP connector '<id>' not found"`
- `400 "TIP connector '<id>' is disabled"`
- `400 "TIP sync failed: <e>"`

**Behaviour notes:**
- Each entry's classification is normalised; if that fails, the unrestricted marking is used.
- Entries above the admin's clearance are skipped.
- Entries are written with `put_badlist` **directly**. Unlike `/feeds/import`, there is no merge with existing rows.
- Store errors are capped at 50.
- Updates `last_sync_at` on the connector.
- Writes audit action `intel.tip.sync` with detail `{ kind, raw_objects_seen, imported, skipped }`, plus a SIEM sink event.

#### `POST /api/v4/intel/tip/{id}/push/{sid}`
**Auth:** `AdminUser`.
**Purpose:** Pushes a submission's intelligence to OpenCTI (as a STIX 2.1 bundle) or to MISP (as an event with attributes).

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Connector id, trimmed |
| `sid` | string | yes | — | Submission id, trimmed |

**Response:** `api_response` is a `TipPushResult`: `{ connector_id, kind, submission_id, pushed, remote_id, indicators_exported, detail, pushed_at }`.
**Errors:**
- `404 "TIP connector '<id>' not found"`
- `404 "Submission '<sid>' not found"`
- `403 "Insufficient classification clearance"`
- `403 "Outbound TIP push blocked: submission '<sid>' classification '<c>' is restricted for external transmission"`
- `400 "TIP push failed: <e>"`. Examples of `<e>`:
  - `Outbound push is disabled on TIP connector '<id>'` (also returned when the connector is disabled)
  - `TAXII 2.1 connector is pull-only; use OpenCTI or MISP for outbound push (or GET /api/v4/intel/stix/submission/{sid} to export a STIX 2.1 bundle)`

**Behaviour notes:**
- A push is blocked when the submission classification is restricted for egress under the active marking engine, or `is_tlp_red`. That covers TLP:AMBER+STRICT, TLP:RED, PSPF PROTECTED and above, any caveat or group, and empty or unparseable markings.
- A blocked push writes audit action `intel.tip.push_blocked` with result `denied` and detail `{ submission_id, classification, reason: "restricted_classification_egress_blocked" }`, plus a SIEM sink event.
- A successful push writes audit action `intel.tip.push` with detail `{ kind, submission_id, remote_id, indicators_exported }`, plus a SIEM sink event.

#### `GET /api/v4/intel/stix/submission/{sid}`
**Auth:** `AuthUser`.
**Purpose:** Exports a submission as a STIX 2.1 bundle.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `sid` | string | yes | — | Trimmed |

**Response:** HTTP 200. The **raw bundle JSON is not enveloped**, and is served with `Content-Type: application/stix+json;version=2.1`.
- The bundle is `{ "type": "bundle", "id", "objects": [...] }`.
- Object types produced include `identity`, `marking-definition`, `file`, `indicator`, `attack-pattern` and `relationship`.
- IDs are deterministic UUIDv5-style values derived with SHA-256, so repeated exports are identical.
- The TLP 2.0 marking is chosen from the classification:
  - `RED`, `SECRET` or `TOP SECRET`: red
  - `AMBER+STRICT` or `PROTECTED`: amber+strict
  - `AMBER` or `OFFICIAL:SENSITIVE`: amber
  - `GREEN`: green
  - anything else: clear

**Errors:** `404 "Submission '<sid>' not found"`; `403 "Insufficient classification clearance"`.
**Behaviour notes:** There is no egress block; this is a local download.

#### `GET /api/v4/intel/stix/alert/{id}`
**Auth:** `AuthUser`.
**Purpose:** Exports an alert as a STIX 2.1 bundle. The content type and format are the same as for the submission export; object types are `identity`, `marking-definition`, `file` and `indicator`.

| Path param | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed |

**Errors:** `404 "Alert '<id>' not found"`; `403 "Insufficient classification clearance"`.

---

### Object reference

#### CDR policy object
Schema version: `schema_version` = 1 (`CdrPolicy`, `gantry-models/src/cdr.rs:841-869`).

**Top-level fields:**
- `schema_version` (u32)
- `name` (string)
- `description` (string)
- `is_builtin` (bool)
- `sys`, `pdf`, `ooxml`, `html_svg`, `image`, `archive` (objects)
- `updated_at` (RFC 3339)

**Response-only compatibility aliases** (added by `policy_to_json`):
- `builtin` (same as `is_builtin`)
- `images` (same as `image`)
- `ooxml.dde` (same as `ooxml.dde_connections`)
- `archive.recursive` (same as `archive.recursive_cdr`)
- `archive.executables` (same as `archive.strip_executables`)

`decryption_passwords` is never serialised.

Action values are `sanitise`, `allow` or `disallow`:
- `sanitise` strips the element and rebuilds the file.
- `allow` passes it through and logs it in `allowed_items` / `content_items`.
- `disallow` rejects the whole file and logs it in `issue_items`; the outcome becomes `disallowed`.

There are 41 switches. Preset values:

| Switch | Serde default / `default` preset | `strict` | `permissive` |
|---|---|---|---|
| `pdf.javascript` | sanitise | disallow | sanitise |
| `pdf.actions` | sanitise | disallow | sanitise |
| `pdf.acroform` | sanitise | sanitise | sanitise |
| `pdf.embedded_files` | sanitise | disallow | sanitise |
| `pdf.external_links` | sanitise | sanitise | allow |
| `pdf.internal_hyperlinks` | sanitise | sanitise | allow |
| `pdf.embedded_images` | **allow** | sanitise | allow |
| `pdf.metadata` | sanitise | sanitise | allow |
| `pdf.digital_signatures` | sanitise | sanitise | allow |
| `pdf.value_outside_reasonable_limits` | sanitise | disallow | sanitise |
| `ooxml.macros` | sanitise | disallow | sanitise |
| `ooxml.activex` | sanitise | disallow | sanitise |
| `ooxml.embedded_files` | sanitise | disallow | sanitise |
| `ooxml.external_links` | sanitise | sanitise | allow |
| `ooxml.internal_hyperlinks` | sanitise | sanitise | allow |
| `ooxml.dde_connections` | sanitise | disallow | sanitise |
| `ooxml.metadata` | sanitise | sanitise | allow |
| `ooxml.embedded_images` | **allow** | sanitise | allow |
| `ooxml.review_comments` | sanitise | sanitise | allow |
| `ooxml.tracked_changes` | sanitise | sanitise | allow |
| `ooxml.hidden_data` | sanitise | sanitise | allow |
| `ooxml.digital_signatures` | sanitise | sanitise | allow |
| `ooxml.field_codes` | sanitise | sanitise | allow |
| `ooxml.embedded_fonts` | sanitise | sanitise | allow |
| `html_svg.scripts` | sanitise | disallow | sanitise |
| `html_svg.embedded_objects` | sanitise | disallow | sanitise |
| `html_svg.event_handlers` | sanitise | sanitise | sanitise |
| `html_svg.external_uris` | sanitise | sanitise | sanitise |
| `html_svg.xml_entities` | sanitise | disallow | sanitise |
| `image.metadata` | sanitise | sanitise | allow |
| `image.trailing_data` | sanitise | disallow | sanitise |
| `archive.recursive_cdr` (bool) | true | true | true |
| `archive.max_depth` (u32) | 3 | 3 | 3 |
| `archive.max_files` (usize) | 64 | 64 | 64 |
| `archive.on_disallowed_member` | sanitise | disallow | sanitise |
| `archive.strip_executables` | sanitise | disallow | sanitise |
| `archive.unsafe_entry_paths` | sanitise | disallow | sanitise |
| `archive.max_uncompressed_bytes` (u64) | 524,288,000 (500 MiB) | same | same |
| `archive.max_nested_archives` (usize) | 50 | 50 | 50 |
| `archive.write_manifest` (bool) | true | true | true |
| `archive.write_placeholders` (bool) | true | true | true |

##### `sys` limits
These defaults are the same in all three presets.

| Field | Type | Default | Clamp on PUT/dynamic |
|---|---|---|---|
| `max_input_bytes` | usize | 104,857,600 (100 MiB) | 1024..2 GiB |
| `max_stream_bytes` | u64 | 52,428,800 (50 MiB) | 1024..2 GiB |
| `max_object_count` | usize | 100,000 | 10..5,000,000. Objects in a PDF, or parts of another file. 20 times as many XML elements, JSON values, or table cells are allowed. |
| `max_expansion_ratio` | f64 | 100.0 | finite and at least 1.0 (else 400); at most 10,000. It counts once something unpacks to more than 16 MiB |
| `timeout_secs` | u64 | 30 | 1..600 |

#### CDR analysis report object
**Fields:**
- `outcome` (`clean` | `sanitised` | `disallowed` | `unsupported`)
- `policy_name`, `engine`, `file_type`, `original_filename`, `sanitized_filename`, `mime`
- `original_size`, `sanitized_size`
- `original_sha256`, `sanitized_sha256`
- `elapsed_ms`
- `complexity_level`: `log10(max(object_count, 1))`, capped at 10, two decimal places
- `file_type_detection_method`
- `applied_policy_source`
- `result_code` (u16), `result_label`
- `content_items[]`, `sanitisation_items[]`, `allowed_items[]`, `remedy_items[]`, `issue_items[]`. Each list holds at most 512 items, with overflow compacted.
- `archive_members[]`: `{ path, file_type, engine, outcome, sanitised_count, issue_count }`
- `archive_manifest`: `{ rebuilt[], failed[] }`, each entry `{ filename, original_filename, outcome, reason? }`. Omitted when absent.

**Report item fields:**
- `item_id` (catalogue ID)
- `code`, `category`, `location`, `description`
- `risk_level`
- `action_taken`
- `instance_count` (default 1)

**Aliases added by `/cdr/protect` only:**
- `filename` (same as `original_filename`)
- `processing_time_ms` (same as `elapsed_ms`)
- `modified` (`outcome == sanitised`)
- `supported` (`outcome != unsupported`)
- On each item: `severity` (same as `risk_level`) and `action` (same as `action_taken`)
- On each archive member: `sanitisation_count` (same as `sanitised_count`), plus `original_size` and `sanitized_size`. These two are always `0`, because the source struct has no such fields.

#### CDR processing result codes
`ProcessingResultCode` (`gantry-models/src/cdr.rs:497-548`). The outcome maps to a code as follows:
- `clean` → 0
- `sanitised` → 48
- `unsupported` → 23
- `disallowed` → the engine's override code, or 30 if none

| Code | Label | Emitted by CDR engines |
|---|---|---|
| 0 | No Threat Detected | yes |
| 1 | Infected | not in CDR code |
| 2 | Suspicious | not in CDR code |
| 3 | Failed | not in CDR code |
| 7 | Allowlisted | not in CDR code |
| 8 | Blocklisted | not in CDR code |
| 9 | Exceeded Archive Depth | yes |
| 12 | Encrypted Archive | yes |
| 13 | Exceeded Archive Size | yes |
| 14 | Exceeded Archive File Number | yes |
| 15 | Password Protected Document | yes |
| 17 | Type Mismatch | not in CDR code |
| 21 | YARA Rule Matched | not in CDR code |
| 23 | Unsupported File Type | yes |
| 30 | Blocked by CDR | yes |
| 31 | Timeout Exceeded | yes |
| 48 | Sanitised | yes |
| 55 | Rejected | yes (e.g. zero-byte input) |
| 60 | Exceeded Archive Expansion Factor | yes |
| 74 | Structural Limit Exceeded | yes (e.g. over `sys.max_input_bytes`) |

#### CDR catalogue item IDs
Reserved ranges: 1001–1029 PDF; 2001–2029 OOXML; 3001–3019 HTML/SVG; 4001–4019 image; 5001–5019 archive; 6001–6019 email, CSV, RTF, OpenDocument and watermark; 9001–9019 engine/system. 64 IDs are currently assigned:

| ID | Code | Category | Risk |
|---|---|---|---|
| 1001 | PDF-JS | pdf.javascript | high |
| 1002 | PDF-ACTION | pdf.actions | high |
| 1003 | PDF-ACROFORM | pdf.acroform | high |
| 1004 | PDF-EMBEDDED | pdf.embedded_files | high |
| 1005 | PDF-URI | pdf.external_links | medium |
| 1006 | PDF-GOTO | pdf.internal_hyperlinks | medium |
| 1007 | PDF-META | pdf.metadata | medium |
| 1008 | PDF-SIG | pdf.digital_signatures | low |
| 1009 | PDF-IMAGE | pdf.embedded_images | medium |
| 1010 | PDF-PRUNE | pdf.structure | low |
| 1011 | PDF-ENCRYPTED | pdf.structure | high |
| 1012 | PDF-REPAIR | pdf.structure | medium |
| 1013 | PDF-LIMIT | pdf.value_outside_reasonable_limits | medium |
| 2001 | OOXML-VBA | ooxml.macros | high |
| 2002 | OOXML-ACTIVEX | ooxml.activex | high |
| 2003 | OOXML-OLE | ooxml.embedded_files | high |
| 2004 | OOXML-EXTREL | ooxml.external_links | medium |
| 2005 | OOXML-INTLINK | ooxml.internal_hyperlinks | medium |
| 2006 | OOXML-DDE | ooxml.dde_connections | high |
| 2007 | OOXML-META | ooxml.metadata | medium |
| 2008 | OOXML-COMMENTS | ooxml.review_comments | medium |
| 2009 | OOXML-TRACKED | ooxml.tracked_changes | medium |
| 2010 | OOXML-HIDDEN | ooxml.hidden_data | medium |
| 2011 | OOXML-SIG | ooxml.digital_signatures | low |
| 2012 | OOXML-FIELD | ooxml.field_codes | medium |
| 2013 | OOXML-FONT | ooxml.embedded_fonts | low |
| 2014 | OOXML-IMAGE | ooxml.embedded_images | medium |
| 2015 | OOXML-NONSPEC | ooxml.structure | medium |
| 2016 | OOXML-EMBED-RECURSE | ooxml.embedded_files | medium |
| 2017 | OOXML-MAXDEPTH | ooxml.structure | high |
| 3001 | HTML-SCRIPT | html_svg.scripts | high |
| 3002 | HTML-EMBED | html_svg.embedded_objects | high |
| 3003 | HTML-EVENT | html_svg.event_handlers | high |
| 3004 | HTML-URI | html_svg.external_uris | high |
| 3005 | SVG-XXE | html_svg.xml_entities | high |
| 4001 | IMG-METADATA | image.metadata | medium |
| 4002 | IMG-TRAILING | image.trailing_data | high |
| 4003 | IMG-REENCODE | image.structure | low |
| 4004 | IMG-DIMLIMIT | image.structure | high |
| 5001 | ARCH-ZIPSLIP-NORM | archive.unsafe_entry_paths | high |
| 5002 | ARCH-ZIPSLIP-DENY | archive.unsafe_entry_paths | high |
| 5003 | ARCH-EXEC | archive.strip_executables | high |
| 5004 | ARCH-PLACEHOLDER | archive.on_disallowed_member | medium |
| 5005 | ARCH-LIMIT | archive.structure | high |
| 5006 | ARCH-MANIFEST | archive.structure | low |
| 6001 | EML-HEADER | email.headers | medium |
| 6002 | EML-HTML | email.html_body | high |
| 6003 | EML-ATTACH | email.attachments | high |
| 6004 | EML-MALFORMED | email.structure | high |
| 6005 | CSV-FORMULA | csv.formula_injection | high |
| 6006 | RTF-ACTIVE | rtf.active_content | high |
| 6007 | RTF-MALFORMED | rtf.structure | high |
| 6008 | ODF-SCRIPT | odf.scripts | high |
| 6009 | ODF-EXTLINK | odf.external_links | medium |
| 6010 | ODF-META | odf.metadata | low |
| 6011 | ODF-IMAGE | odf.embedded_images | medium |
| 6012 | ODF-MALFORMED | odf.structure | high |
| 6013 | CDR-WATERMARK | cdr.watermark | low |
| 9001 | SYS-TOOLARGE | sys.limits | high |
| 9002 | SYS-ZEROBYTES | sys.limits | medium |
| 9003 | SYS-STREAMBOMB | sys.limits | high |
| 9004 | SYS-OBJLIMIT | sys.limits | high |
| 9005 | SYS-TIMEOUT | sys.limits | high |
| 9006 | SYS-UNSUPPORTED | sys.filetype | low |

#### Gatekeeper profile object
`GatekeeperProfile` fields, with the serde defaults used when a stored or partial object omits them:

| Field | Type | Serde default |
|---|---|---|
| `name` | string | required |
| `description` | string | `""` |
| `is_builtin` | bool | false |
| `channel` | string | `general` |
| `verify_true_type` | bool | true |
| `block_on_type_mismatch` | bool | false |
| `max_threat_score` | i32 | 500 |
| `dlp_mode` | `off`\|`detect`\|`redact`\|`block` | `detect` |
| `dlp_policy_name` | string | `default` |
| `cdr_enabled` | bool | true |
| `cdr_policy_name` | string | `default` |
| `cdr_watermark` | bool | false |
| `cve_gate` | `none`\|`critical`\|`high`\|`medium`\|`low` | `none` |
| `encrypted_archive_action` | `allow`\|`quarantine`\|`block` | `quarantine` |
| `on_threat_action` | `allow`\|`sanitize`\|`quarantine`\|`block` | `block` |
| `updated` | RFC 3339 | now |

Built-in presets:

| Preset | channel | type mismatch blocks | max score | dlp_mode / policy | cdr policy / watermark | cve_gate | encrypted | on_threat |
|---|---|---|---|---|---|---|---|---|
| `default` | general | no | 500 | detect / default | default / no | none | quarantine | block |
| `zero-trust` | web_upload | yes | 300 | redact / strict | strict / yes | critical | block | block |
| `email-gateway` | email | yes | 500 | block / default | default / no | high | quarantine | quarantine |
| `kiosk` | kiosk | yes | 100 | block / strict | strict / yes | high | block | block |

All four presets have `verify_true_type: true` and `cdr_enabled: true`.

`cve_gate` severity ranking: critical 4, high 3, medium or moderate 2, low 1, anything else 0. A CVE blocks when its rank is at or above the gate's rank.

#### Gatekeeper decision object
**Fields:**
- `profile_name`
- `final_action` (`allow` | `sanitize` | `quarantine` | `block`)
- `allowed`, `sanitized`, `redacted` (bool)
- `blocked_reasons[]`
- `true_type`: `{ filename, extension?, detected_type, mismatch, reason? }`
- `threat_score`
- `dlp_matches`
- `cve_count`
- `stages[]`: `{ stage, status, detail }`

**Stage names:** `true_type`, `malware_scan`, `proactive_dlp`, `deep_cdr`, `vuln_sbom`.

**Status values emitted:** `pass`, `warn`, `blocked`, `quarantined`, `skipped`, `redacted`, `sanitized`, `unsupported`, `error`.

#### DLP policy object
`DlpPolicy` (`gantry-services/src/dlp.rs:140-158`):

| Field | Type | Serde default | Notes |
|---|---|---|---|
| `name` | string | **required** | |
| `description` | string | `""` | |
| `enabled` | bool | true | `false` produces an empty report |
| `secrets_action` | DlpAction | `detect` | |
| `financial_action` | DlpAction | `detect` | |
| `gov_id_action` | DlpAction | `detect` | |
| `pii_action` | DlpAction | `allow` | |
| `redaction_marker` | string | `[REDACTED]` | Truncated to 128 bytes when used. Empty means `[REDACTED]`. |
| `custom_rules` | array | `[]` | See below |

**Values:**
- `DlpAction`: `allow` | `detect` | `redact` | `block`
- Custom rule (all fields required): `{ id, name, pattern (regex), category, severity, action }`
  - `category`: `secret` | `financial` | `government_id` | `pii` | `custom`
  - `severity`: `low` | `medium` | `high` | `critical`

**Built-in presets:**

| Preset | secrets | financial | gov_id | pii |
|---|---|---|---|---|
| `default` | detect | detect | detect | allow |
| `strict` | block | block | block | detect |
| `redact` | redact | redact | redact | redact |

#### DLP report object
**Fields:**
- `policy_name`
- `blocked`, `redacted` (bool)
- `total_matches`
- `findings[]`: `{ rule_id, rule_name, category, severity, action_taken, location, masked_match, count }`
- `highest_severity`: `low` | `medium` | `high` | `critical` | `null`
- `truncated` (bool)

#### SBOM report object
**Fields:**
- `components[]`: `{ name, version, ecosystem, purl, source_path, supplier? }`
- `vulnerabilities[]`: `{ advisory_id, package, ecosystem, installed_version, fixed_version?, severity, summary, source_path, purl }`
- `highest_severity`: `unknown` | `low` | `medium` | `high` | `critical` | `null`
- `cyclonedx_json`: a CycloneDX 1.5 document
- `truncated` (bool)
- `warnings[]`: omitted when empty

#### TIP connector object
**Public view** (`TipConnectorPublic`, returned by the API):
- `id`, `name`
- `kind` (`opencti` | `misp` | `taxii2`)
- `enabled`
- `url`
- `has_api_token` (bool)
- `has_basic_auth` (bool): true only when both username and password are non-blank
- `collection_id`, `opencti_connector_id`
- `filter_tags[]`
- `default_classification`
- `enable_live_lookup`, `enable_outbound_push`
- `last_sync_at`, `updated_at`

**Stored config** (`TipConnectorConfig`) also holds `api_token`, `username` and `password`, which are never returned. Its serde defaults are:
- `enabled`, `enable_live_lookup` and `enable_outbound_push`: `true`
- `default_classification`: `TLP:CLEAR` (`DEFAULT_CLASSIFICATION`)

---

## 10. Cross-domain transfers, quarantine, shares, connectors, receipts, diodes and structured data

Source: `crates/gantry-server/src/routes/transfers.rs`, with models in `crates/gantry-models/src/transfer.rs`. Subsection 10.2 onwards keeps the per-area conventions noted by each part.

### 10.1 Policies, transfer submission, quarantine and external shares

**Shared conventions for this section**

- **Success envelope.** `{ "api_response": <data>, "api_error_message": "", "api_server_version": "<ver>", "api_status_code": 200 }`.
- **Error envelope.** `{ "api_response": null, "api_error_message": "<msg>", "api_server_version": "<ver>", "api_status_code": <code> }`. Every 5xx message is replaced with `"Internal server error"`.
- **Malformed JSON bodies.** Handlers that use axum's `Json<T>` extractor (policy PUT, quarantine review, share create) inherit axum's default rejections. These come back as plain text, not the envelope:
  - 415 when `Content-Type` is not `application/json`
  - 400 for malformed JSON
  - 422 when a required field is missing or has the wrong type
- **Body limit.** The default is 1 MiB. `POST /api/v4/transfer/submit` and `POST /api/v4/public/share/{token}/upload` raise it to 100 MiB (`MAX_BODY_SIZE_BYTES`). Those two handlers also enforce `engine.config().max_file_size`, which defaults to 100 MiB (see `ensure_payload_bounds`).
- **Global middleware.** This applies to every `/api/` path:
  - an optional per-IP rate limit (429 `"API rate limit exceeded (N req/min); retry after Ss"`, with `X-RateLimit-*` and `Retry-After` headers)
  - a 120-second request timeout (408 `"Request timed out"`)
  - a CSRF Origin check on mutating requests that carry a `gantry_session` cookie (or any mutating request when the server runs with `--no-auth`) and no explicit `Authorization: Bearer` or `X-User`/`X-Apikey` pair (403 `"Cross-origin state-changing request rejected by CSRF protection"`)
- **`CallerAuth`.** This is `AuthUser` plus API-key ACL awareness. "Effective admin" means `is_admin` and either session-cookie auth or an API key holding `E` (or `C`).
- **Role helpers (lines 843–859).**
  - `caller_can_approve` = effective admin **or** the user's `roles` contains `"approver"` (case-insensitive exact match, not trimmed).
  - `caller_can_audit` = effective admin **or** the role `"auditor"`.
  - `caller_can_view_quarantine_item` = can approve **or** can audit **or** `item.submitter` equals the caller's username (case-insensitive).

---

### Directional policy object

`gantry_models::DirectionalPolicy` (`crates/gantry-models/src/transfer.rs:120`). Built-in presets: `one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`. They are seeded into SQLite at start-up with `INSERT OR IGNORE`.

| Field | Type | Serde default when omitted | Notes |
|---|---|---|---|
| `name` | string | **required** (no default) | On PUT it is overwritten by the path name, but it must still be present in the body. |
| `description` | string | `""` | Trimmed on PUT. |
| `is_builtin` | bool | `false` | Set by the server on PUT: `true` if the name is one of the three built-ins. |
| `source_domain` | string | `""` | Trimmed on PUT. Used as the default `source_domain` of submitted transfers. |
| `target_domain` | string | `""` | Trimmed on PUT. Used as the default `target_domain` of submitted transfers. |
| `allow_low_to_high` | bool | `true` | |
| `allow_high_to_low` | bool | `false` | Cannot be `true` on `one-way-low-to-high`. |
| `allow_lateral` | bool | `true` | |
| `require_human_approval_high_to_low` | bool | `true` | |
| `require_human_approval_low_to_high` | bool | `false` | |
| `required_approvals` | u32 | `1` | Clamped to `1..=10` (`MAX_REQUIRED_APPROVALS`) on PUT. N-of-M distinct approvers. |
| `require_cdr_before_release` | bool | `true` | |
| `require_dlp_clean` | bool | `true` | |
| `allow_urgent_override` | bool | `true` | Cannot be `true` on `one-way-low-to-high`. Note: the serde default (`true`) differs from that preset's value (`false`). |
| `max_target_classification` | string | `"TLP:RED"` | Trimmed. If non-empty, normalised through the marking engine on PUT. An empty string means no cap. |
| `enforce_content_marking_match` | bool | `true` | Hold when an embedded marking exceeds the declared or target classification. |
| `dirty_words` | string[] | `[]` | Redacted (emptied) for non-effective-admin callers on list. |
| `blocked_caveats` | string[] | `[]` | For example `AUSTEO`, `AGAO`, `REL TO`. Redacted for non-admins on list. |
| `mip_label_map` | object (string → string) | `{}` | Maps MIP label GUID or name to a PSPF/TLP level. |
| `rms_encrypted_policy` | string | `"hold"` | The doc comment says `"hold"` or `"block"`. The value is not validated on PUT. |
| `decryption_passwords` | string[] | `[]` | Passwords tried on encrypted ZIP/PDF files. Redacted for non-admins on list. |
| `structured_schema_name` | string \| null | `null` | Not supported. A non-empty value is rejected with 400. |
| `updated_at` | RFC 3339 datetime | now | Set by the server on PUT. |

Preset values that differ from the serde defaults:

| Preset | `source_domain` | `target_domain` | `allow_high_to_low` | `allow_urgent_override` | `blocked_caveats` |
|---|---|---|---|---|---|
| `one-way-low-to-high` | `PROTECTED` | `SECRET` | `false` | `false` | `[]` |
| `bidirectional-controlled` | `PROTECTED` | `SECRET` | `true` | `true` | `["AUSTEO", "AGAO", "REL TO"]` |
| `external-exchange` | `EXTERNAL` | `INTERNAL` | `true` | `true` | `["AUSTEO", "AGAO", "REL TO"]` |

### Quarantine item object

`gantry_models::TransferQuarantineItem` (`transfer.rs:413`). Every submitted transfer creates one of these records, whether it is released or held.

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | string | required | Format `tx-` followed by 16 lowercase hex characters. |
| `filename` | string | required | Sanitised: basename only, control characters removed, capped at 255 bytes. |
| `sha256` | string | required | SHA-256 of the original submitted bytes. |
| `clean_sha256` | string \| null | `null` | SHA-256 of the CDR output, or of the decrypted plaintext when the file was decrypted. |
| `size` | u64 | `0` | Original size in bytes. |
| `file_type` | string | `""` | Gatekeeper true-type detection result. |
| `source_domain` | string | `""` | From the request, otherwise the policy's `source_domain`. External uploads use `EXTERNAL:<entity_name>`. |
| `target_domain` | string | `""` | From the request, otherwise the policy's `target_domain`. External uploads use `INTERNAL`. |
| `classification` | string | `"TLP:CLEAR"` | Normalised declared source classification. Lifted to the stored classification if the same SHA-256 already exists in the file registry. |
| `target_classification` | string | `"TLP:CLEAR"` | Normalised. Defaults to `classification`. |
| `highest_detected_marking` | string \| null | `null` | Highest protective marking or MIP label found inside the file. |
| `direction` | enum | `low_to_high` | `one_way_low_to_high`, `bi_directional`, `low_to_high`, `high_to_low`, `lateral`, `external_ingress`, `external_egress`. |
| `policy_name` | string | `""` | Governing directional policy. |
| `profile_name` | string | `""` | Gatekeeper profile. |
| `submitter` | string | required | Username, or `external:<entity_name>` for share uploads. |
| `sponsor` | string \| null | `null` | For share uploads, the share creator. Separation of duties is also enforced against this user. |
| `status` | enum | `pending_review` | `pending_review`, `approved_released`, `rejected`, `remediated`, `expired`. |
| `reasons` | enum[] | `[]` | `high_to_low_release`, `threat_score_exceeded`, `dlp_violation`, `cdr_disallowed`, `encrypted_archive`, `unsupported_file_type`, `type_mismatch`, `cve_gate_blocked`, `directional_blocked`, `manual_hold`, `marking_mismatch`, `mip_label_mismatch`, `rms_protected`, `dirty_word_match`, `caveat_blocked`, `structured_data_invalid`. |
| `reason_details` | string[] | `[]` | Free-text detail. |
| `urgent` | bool | `false` | |
| `urgent_justification` | string \| null | `null` | |
| `callback_url` | string \| null | `null` | |
| `retention_purpose` | string \| null | `null` | |
| `expires_at` | datetime \| null | `null` | `created_at` + `retention_days` (clamped to 1..3650). |
| `created_at` | datetime | now | |
| `updated_at` | datetime | now | Used for compare-and-swap on review. |
| `required_approvals` | u32 | `1` | Copied from the policy, clamped 1..10. Raised on approve if the live policy requires more. |
| `approvals` | ApprovalDecision[] | `[]` | See below. |
| `gatekeeper_summary` | JSON | `null` | The serialised `GatekeeperDecision` (`profile_name`, `final_action`, `allowed`, `sanitized`, `redacted`, `blocked_reasons`, `true_type`, `threat_score`, `dlp_matches`, `cve_count`, `stages[] {stage, status, detail}`). |
| `quarantine_file_rel` | string \| null | `null` | Relative path of a confined raw copy (set by connectors, which are outside this section). Deleted once a final review decision is made. |

`ApprovalDecision`: `reviewer` (string), `action` (`"approve"` \| `"reject"` \| `"remediate"`), `justification` (string, default `""`), `urgent_override` (bool, default `false`), `decided_at` (datetime, default now).

### Share object

`gantry_models::ExternalShare` (`transfer.rs:688`). `token_hash` and `passphrase_hash` are never serialised (`skip_serializing`).

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | string | required | Format `shr-` followed by 16 hex characters. |
| `entity_name` | string | required | External party name, 1–128 bytes after trimming. |
| `folder_label` | string | `""` | |
| `mode` | enum | `write_only` | `write_only` (dropbox upload), `read_only` (download), `read_write`. |
| `created_by` | string | required | Creator's username. |
| `classification` | string | `"TLP:CLEAR"` | Normalised. The caller must be cleared for it. |
| `profile_name` | string | `"default"` | Gatekeeper profile applied to uploads. |
| `file_sha256` | string \| null | `null` | File offered for download. For classified files this is the CDR-clean SHA-256 of the backing release. |
| `filename` | string \| null | `null` | Download name. Defaults to `<sha256>.bin` when a file is attached. |
| `max_uses` | u32 \| null | `null` | `null` means unlimited. A request value of `0` is stored as `null`. |
| `use_count` | u32 | `0` | Incremented once per successful public upload or download. |
| `expires_at` | datetime | required | |
| `retention_days` | u32 \| null | `null` | Clamped 1..3650. Sets `expires_at` on quarantine items created from uploads. |
| `retention_purpose` | string \| null | `null` | Copied to quarantine items created from uploads. |
| `has_passphrase` | bool | `false` | |
| `failed_passphrase_attempts` | u32 | `0` | Persistent counter. The share is revoked automatically at 10. |
| `revoked` | bool | `false` | |
| `created_at` | datetime | now | |
| `last_accessed_at` | datetime \| null | `null` | Set when a use is reserved. |
| `uploaded_files` | ShareUploadedFile[] | `[]` | `{filename, sha256, size, uploaded_at, gatekeeper_action, quarantine_id}`. `gatekeeper_action` is `allow`, `sanitize`, `quarantine` or `block`. |
| `quarantine_id` | string \| null | `null` | Backing approved release for a classified read-capable share. |

---

### Directional policies

#### `GET /api/v4/transfer/policy`
**Auth:** `CallerAuth` (any authenticated user; an API key needs `R`). There is no role check. Callers who are not effective admins get `decryption_passwords`, `dirty_words` and `blocked_caveats` emptied in every item.

**Purpose:** Lists the built-in directional policies and any stored custom policies or overrides.

**Path / Query / Body:** none.

**Response:** `api_response` = `{ "items": DirectionalPolicy[], "total": number }`. The three built-ins come first in fixed order (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`), followed by custom policies sorted by name. A stored policy with a built-in's name replaces the preset.

**Errors:** 401 or 403 from authentication only.

**Behaviour notes:** Read-only. No audit entry.

#### `PUT /api/v4/transfer/policy/{name}`
**Auth:** `AdminUser` (`is_admin`; an API key must hold `E` or `C`). `GANTRY_REQUIRE_MFA` is not checked.

**Purpose:** Creates or replaces a directional policy, including overrides of the built-ins.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed, 1–64 characters, ASCII alphanumeric, `-` or `_` only. Stored lowercased. |

**Request body:** a full DirectionalPolicy object as JSON (`Content-Type: application/json`). See the field table above for defaults. `name` must be present but is replaced by the path value. `is_builtin` and `updated_at` are set by the server. `required_approvals` is clamped to 1..10.

**Response:** `api_response` = the saved DirectionalPolicy, unredacted.

**Errors:**
- 400 `"Directional policy name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"`
- 400 `"Built-in 'one-way-low-to-high' diode policy cannot enable high-to-low release or urgent_override"`
- 400 `"Invalid max_target_classification: <marking error>"`
- 403 `"Administrator privileges required"` or `"API key lacks required 'E' (extended/admin) ACL"`
- 415, 400 or 422 (plain text, axum) for a bad JSON body

**Behaviour notes:** Audit action `directional_policy.save`, result `success`. The audit details include `is_builtin`, the domains, the direction flags, `require_human_approval_high_to_low`, `required_approvals`, `require_cdr_before_release` and `require_dlp_clean`. Changes take effect for later approvals and downloads, because both re-evaluate against the live policy.

#### `DELETE /api/v4/transfer/policy/{name}`
**Auth:** `AdminUser`.

**Purpose:** Deletes a custom directional policy.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Trimmed and lowercased. No character validation. |

**Response:** `api_response` = `{ "deleted": bool, "name": string }`. `deleted` is `false` when no row matched.

**Errors:** 400 `"cannot delete built-in directional policy"` for the three built-in names. An override of a built-in therefore cannot be removed through this endpoint. 409 `"Cannot delete directional policy '<name>': still used by connector(s): <list>"`.

**Behaviour notes:**
- Audit action `directional_policy.delete`, result `success`, with details `{deleted}`.
- Pending transfers that reference a deleted policy can no longer be approved (403) or downloaded (403).

---

### Transfer submission

#### `POST /api/v4/transfer/submit`
**Auth:** `AuthUser` (any authenticated user; an API key needs `W`). There is no role check. The caller's clearance must cover the declared `classification`. If the same SHA-256 already exists in the file registry, the caller must also be cleared for the stored classification and for the lifted result.

**Purpose:** Submits a file for cross-domain transfer. The handler applies controlled decryption, inspects content markings, MIP labels, RMS, dirty words and caveats, runs an inline malware scan, runs the Gatekeeper (true-type, DLP, CDR, CVE) and evaluates the directional policy. The file is then released immediately or held in quarantine.

**Body:** 100 MiB route limit, plus `max_file_size` (default 100 MiB). The handler chooses a parser from `Content-Type`:
- `multipart/form-data`: the **first** part named `bin` or `file`, or any part with a filename, is the payload. Other named text parts supply parameters.
- `application/json`: see the JSON body table.
- anything else (for example `application/octet-stream`): the raw body is the payload.

**Precedence:**
- `filename`: query `filename`, then query `name`, then the `X-Filename`/`X-File-Name` header, then the body or multipart field, then the multipart part's filename.
- password: the `X-File-Password` header, then the multipart or JSON field.
- all other parameters: query first, then body or multipart field.

Empty or whitespace-only values are ignored.

**Request headers**

| Name | Required | Notes |
|---|---|---|
| `Idempotency-Key` | no | Must be valid ASCII, at most 128 characters after trimming, with no control characters. Empty is treated as absent. |
| `X-Filename` / `X-File-Name` | no | Filename fallback. |
| `X-File-Password` | no | Password for an encrypted ZIP or PDF. |
| `Content-Type` | no | `multipart/form-data`, `application/json`, or anything else for a raw body. |

**Query parameters** (all optional; multipart text fields with the same names are accepted)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `filename` | string | no | `transfer.bin` | Sanitised: basename, control characters removed, capped at 255 bytes. |
| `name` | string | no | — | Alias for `filename`. |
| `policy` | string | no | `one-way-low-to-high` | Directional policy name, lowercased. |
| `profile` | string | no | `default` | Gatekeeper profile, lowercased. The profile's `cdr_policy_name` and `dlp_policy_name` must also resolve. |
| `source_domain` | string | no | policy's `source_domain` | |
| `target_domain` | string | no | policy's `target_domain` | |
| `classification` | string | no | unrestricted level of the marking scheme | Normalised. The caller must be cleared for it. |
| `target_classification` | string | no | same as `classification` | Normalised. Not clearance-checked against the caller at submit. |
| `urgent` | bool | no | `false` | In multipart, accepts `true/1/yes/on` or `false/0/no/off`. Anything else is ignored. Forces a `manual_hold`. |
| `urgent_justification` | string | no | — | |
| `callback_url` | string | no | — | Must pass `validate_callback_url`: `https://` only, no embedded credentials, no whitespace or control characters, no localhost, `.local` or `.internal` hosts, no trailing dot, and other SSRF rules. |
| `retention_days` | u32 | no | none (no expiry) | Clamped to 1..3650. Sets `expires_at`. |
| `retention_purpose` | string | no | — | |
| `run_scan` | bool | no | scan if the effective payload is ≤ 10 MiB | Multipart also accepts `scan_threat` as an alias. If `false`, or the payload is over 10 MiB, the scan is skipped and the item is held with `manual_hold`. |

Multipart-only text field aliases: `name` (filename), `scan_threat` (run_scan), `password` or `file_password`.

**JSON body** (`SubmitTransferJsonBody`; all fields optional and `#[serde(default)]`)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `content_base64` | string | one of these two | — | Standard base64. Whitespace is stripped. Takes precedence over `content`. |
| `content` | string | one of these two | — | UTF-8 text payload. |
| `filename`, `policy`, `profile`, `source_domain`, `target_domain`, `classification`, `target_classification`, `urgent_justification`, `callback_url`, `retention_purpose` | string | no | as in the query table | |
| `urgent`, `run_scan` | bool | no | as in the query table | |
| `retention_days` | u32 | no | — | |
| `password` | string | no | — | Encrypted-file password. There is no `file_password` alias in JSON. |

**Response:** 200 `application/json`, even when the transfer is held. `api_response` contains:

| Key | Type | Notes |
|---|---|---|
| `transfer` | TransferQuarantineItem | For callers whose `is_admin` is false, `reason_details` entries containing "dirty word" are replaced with `"File matched one or more restricted policy keywords (details restricted to administrators)"`. |
| `directional` | object | `{allowed, requires_human_approval, direction, source_level, target_level, reasons[]}`. |
| `gatekeeper` | object | `GatekeeperDecision` (fields as in `gatekeeper_summary`). |
| `content_inspection` | object | `{format_inspected, detected_markings[{raw_text, normalized_level, rank, source}], highest_detected_marking, highest_detected_rank, mip_labels[{guid, name, enabled, site_id, method, mapped_classification, source}], rms_protected, rms_reason, detected_caveats[], dirty_word_hits[{term, kind, source}], blocked_caveat_hits[], exceeds_declared_classification, exceeds_target_classification, mip_exceeds_target_classification, hold_reasons[], block_recommended}`. When `is_admin` is false, `dirty_word_hits[].term` becomes `"[redacted]"` and dirty-word `hold_reasons` entries are replaced. |
| `decryption` | object | Tagged by `status`: `{"status":"not_encrypted"}` \| `{"status":"decrypted","format","password_source":"submitter"\|"policy_list","entries_decrypted"}` \| `{"status":"failed_closed","format","reason","remediation"}`. |
| `remediation_steps` | string[] | Plain-language steps derived from `reasons`. |
| `released` | bool | `true` only when nothing triggered a hold. |
| `clean_base64` | string \| null | Base64 of the CDR output, or of the decrypted plaintext if there was no CDR output. Only set when `released` is `true`; otherwise `null`. Always `null` on an idempotent replay. |
| `idempotent_replay` | bool | `false` on a live response, `true` on a replay. |

**Item status:**
- `rejected` when content inspection sets `block_recommended`.
- otherwise `approved_released` when `released` is `true`.
- otherwise `pending_review`.

A Gatekeeper block on its own produces `pending_review`, not `rejected`.

The item is held when any of these is true:
- the directional policy disallows it, or requires human approval
- the Gatekeeper decision is not `allowed`
- `urgent` is `true`
- the inline scan was skipped
- decryption failed closed
- content inspection produced hold reasons or `block_recommended`

**Errors**
- 400:
  - `"Idempotency-Key header must be valid ASCII"`
  - `"Idempotency-Key must be at most 128 characters"`
  - `"Idempotency-Key must not contain control characters"`
  - `"Invalid multipart transfer payload: …"`
  - `"Failed reading multipart field: …"`
  - `"Failed reading multipart file bytes: …"`
  - `"Multipart transfer request requires a `bin` or `file` part"`
  - `"Failed reading JSON transfer body: …"`
  - `"Invalid JSON payload: …"`
  - `"Invalid base64 in transfer request: …"`
  - `"JSON transfer request requires 'content' or 'content_base64'"`
  - `"Failed reading transfer body: …"`
  - `"Transfer payload cannot be empty"`
  - `"Invalid classification: …"`
  - `"Invalid target_classification: …"`
- A body over the 100 MiB route limit surfaces as one of the 400 "Failed reading …" messages, not 413.
- 413: `"Payload size N bytes exceeds maximum allowed M bytes"` (`max_file_size`).
- 403:
  - `"Insufficient classification clearance"`
  - `"Transfer rejected: insufficient classification clearance for artifact"`
  - `"Transfer rejected: artifact classification is incompatible with requested source classification"`
  - `"Transfer callback_url rejected: <reason>"`
- 404:
  - `"Gatekeeper profile '<p>' not found"`
  - `"CDR policy '<p>' not found"`
  - `"DLP policy '<p>' not found"`
  - `"Directional policy '<p>' not found"`
- 409:
  - `"Idempotency-Key already used with different request payload"`
  - `"Transfer with this Idempotency-Key is currently in progress; retry shortly"`
- 408: request timeout after 120 s (middleware).

**Behaviour notes**
- **Idempotency.**
  - The key is scoped as `transfer:<username>:<key>`.
  - The request hash is a SHA-256 over: username, sanitised filename, payload SHA-256, policy, profile, effective classification, target classification, source and target domain, `urgent`, `urgent_justification`, `callback_url`, `retention_days`, `retention_purpose`, `run_scan`, and the SHA-256 of the password.
  - A first request claims the key with a 120-second in-progress lease.
  - On success the cached envelope is kept for 24 hours. It never includes `clean_base64`.
  - A replay re-checks the caller's clearance, then returns the cached body with `idempotent_replay: true` and the header `X-Idempotency-Replayed: true`.
  - Any error before completion releases the claim.
  - Note the ordering: callback URL validation happens after the claim. Classification checks happen before it.
- **Persistence.** The original bytes, the decrypted plaintext (if any) and the CDR output (if any) are all written to the filestore, keyed by SHA-256. This happens whatever the outcome.
- **Passwords tried by CDR.** The submitter's password plus the policy's `decryption_passwords`, trimmed, non-empty, at most 256 characters each, first 8 only.
- **Directional evaluation** uses `max(declared classification, highest detected marking)` as the source.
- **Audit.** Action `transfer.submit`, result = item status. Details: `filename`, `sha256`, `clean_sha256`, `direction`, `classification`, `target_classification`, `highest_detected_marking`, `policy_name`, `profile_name`, `urgent`, `reasons`.
- **SIEM sink events.** `transfer_submit`, plus a CDR report event when CDR ran.
- **Callback.** Sent only if `callback_url` is set **and** `direction` is not `high_to_low`.
  - Payload: `{event:"transfer.submitted", transfer_id, status, released, direction, updated_at}`.
  - Headers: `X-Gantry-Event: transfer.status`, `X-Gantry-Timestamp`, and `X-Gantry-Signature-256: sha256=<HMAC-SHA256 hex of "<timestamp>.<body>">` when a callback signing secret is configured.
- **Notification.** A notification is also spawned with event `transfer.released`, `transfer.held` or `transfer.rejected`. Its payload is `{event, transfer_id, filename, status, submitter, source_domain, target_domain, classification, target_classification, summary, reasons, remediation_steps, timestamp}`. It goes to:
  - `GANTRY_NOTIFY_WEBHOOK_URL`, if set
  - the submitter's email through `GANTRY_NOTIFY_SMTP_ADDR`, if set

```bash
# Multipart upload with idempotency and a callback
curl -sS -X POST "$GANTRY/api/v4/transfer/submit?policy=bidirectional-controlled&classification=TLP:GREEN&target_classification=TLP:GREEN" \
  -H "X-User: alice" -H "X-Apikey: $KEY" \
  -H "Idempotency-Key: 3f1c9b2e-report-2026-12" \
  -F "bin=@report.pdf" \
  -F "callback_url=https://hooks.example.org/gantry" \
  -F "retention_days=30"

# JSON body with base64 content
curl -sS -X POST "$GANTRY/api/v4/transfer/submit" \
  -H "X-User: alice" -H "X-Apikey: $KEY" -H "Content-Type: application/json" \
  -d '{"filename":"notes.txt","content_base64":"SGVsbG8=","policy":"one-way-low-to-high","urgent":true,"urgent_justification":"Ops request 4411"}'
```

---

### Quarantine

#### `GET /api/v4/transfer/quarantine`
**Auth:** `CallerAuth` (an API key needs `R`). Each item is returned only if:
- the caller is cleared for `classification`, `target_classification` and `highest_detected_marking` (if set), **and**
- the caller is an effective admin, holds role `"approver"` or `"auditor"`, or is the item's `submitter`.

**Purpose:** Lists transfer records (released and held), newest first.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `status` | string | no | all | Exact match on `pending_review`, `approved_released`, `rejected`, `remediated` or `expired`. Empty or `all` means no filter. |
| `limit` | integer | no | `100` | Clamped to 1..500. Counts only items the caller may see. |
| `offset` | integer | no | `0` | How many of the items the caller may see to skip. |

**Response:** `api_response` = `{ "items": TransferQuarantineItem[], "total": number, "offset": number, "limit": number, "has_more": boolean }`. `total` is the number of items in this page. Items are returned unredacted.

**Errors:** authentication errors only.

**Behaviour notes:** No audit entry.

#### `GET /api/v4/transfer/quarantine/{id}`
**Auth:** `CallerAuth` (`R`). In order:
1. Clearance for `classification`, `target_classification` and `highest_detected_marking` (if set).
2. The `caller_can_view_quarantine_item` rule (approver, auditor, effective admin or submitter).

**Purpose:** Fetches one transfer record.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. |

**Response:** `api_response` = TransferQuarantineItem, unredacted.

**Errors:**
- 404 `"Transfer '<id>' not found"`
- 403 `"Insufficient classification clearance"`
- 403 `"Insufficient permissions to view this quarantined transfer"`

#### `POST /api/v4/transfer/quarantine/{id}/review`
**Auth:** `CallerAuth` (an API key needs `W`). Checks run in this order:
1. `caller_can_approve`: effective admin or role `"approver"`.
2. If `GANTRY_REQUIRE_MFA` / `--require-mfa` is on and the server is not in `--no-auth` mode, the reviewer must have signed in with a second factor (see [2.6](#26-mfa-and-password-policy)). No TOTP code is requested or verified in this call.
3. `urgent_override: true` requires an effective admin.
4. Clearance for `classification`, `target_classification` and `highest_detected_marking`.
5. Separation of duties: the reviewer must differ from `submitter` and from `sponsor` (case-insensitive).

**Purpose:** Records an approve, reject or remediate decision on a `pending_review` transfer. Approvals count towards an N-of-M quorum.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. |

**Request body** (`ReviewQuarantineRequest`, `application/json`)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `action` | string | yes | — | `approve`, `reject` or `remediate`. Trimmed and case-insensitive. |
| `justification` | string | effectively yes | `""` | Must be non-empty after trimming. |
| `urgent_override` | bool | no | `false` | Effective admin only, and the live policy must have `allow_urgent_override`. |

**Approve logic** (re-evaluated against the **live** directional policy):
1. The policy must still exist.
2. Items with `rms_protected` can never be approved.
3. If the stored or live direction is `high_to_low`, the policy must have `allow_high_to_low`. An override cannot get past this rule.
4. `urgent_override` must be allowed by the policy.
5. If the live evaluation disallows the transfer, or `reasons` contains `directional_blocked`, approval needs an effective override (effective admin + `urgent_override` + policy allows it).
6. Approval also needs an effective override when:
   - there is no `clean_sha256` and either an active hazard is present or `require_cdr_before_release` is set, **or**
   - a content-policy hazard is present (`marking_mismatch`, `mip_label_mismatch`, `rms_protected`, `dirty_word_match`, `caveat_blocked`, `structured_data_invalid`).
7. A reviewer cannot approve the same item twice.
8. The required count is the larger of the item's and the live policy's `required_approvals`. The status becomes `approved_released` only when the distinct approvals including this one reach that count; otherwise it stays `pending_review`.

`reject` sets the status to `rejected`. `remediate` sets it to `remediated`.

**Response:** `api_response` = the updated TransferQuarantineItem, with the new `ApprovalDecision` appended to `approvals`.

**Errors:**
- 403:
  - `"Approver or administrator role required to review quarantined transfers"`
  - `"Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA)…"`, and what to do about it
  - `"Only an administrator with extended (E) privileges may use urgent_override"`
  - `"Insufficient classification clearance"`
  - `"Separation of duties violation: submitter cannot review or approve their own transfer"`
  - `"Separation of duties violation: share or connector sponsor cannot review or approve transfers they sponsored"`
  - `"Directional policy '<p>' no longer exists; transfer cannot be approved"`
  - `"RMS-encrypted files cannot be inspected by the gateway and cannot be approved for release; remove RMS protection and resubmit"`
  - `"Policy '<p>' prohibits high-to-low release; this unidirectional block cannot be approved"`
  - `"Policy '<p>' does not permit urgent_override"`
  - `"Transfer violates current directional policy and cannot be approved without an administrator urgent_override permitted by policy"`
  - `"Cannot approve transfer with unresolved security or content-policy hazards without a permitted administrator urgent_override"`
- 404: `"Transfer '<id>' not found"`
- 409:
  - `"Transfer '<id>' is in status '<status>' and cannot be reviewed"`
  - `"Transfer '<id>' has expired and cannot be reviewed"`
  - `"Reviewer '<u>' has already approved transfer '<id>'; a distinct approver is required to satisfy quorum"`
  - `"Transfer '<id>' was already reviewed, updated, or expired concurrently"` (compare-and-swap on `status` + `updated_at` failed)
- 400:
  - `"Review justification must not be empty"`
  - `"Review action must be one of: approve, reject, remediate"`

**Behaviour notes**
- **Audit.**
  - `transfer.mfa_required_blocked` (result `denied`)
  - `transfer.sod_blocked` (`denied`; the submitter case is also sent as a SIEM sink event)
  - `transfer.duplicate_approval_blocked` (`denied`)
  - on success, `transfer.approval_recorded` for a partial quorum or `transfer.review` for a final decision. Result = new status. Details: `action`, `submitter`, `justification`, `urgent_override`, `status`, `approvals_collected`, `required_approvals`, `remaining_approvals`.
- **SIEM sink event** `transfer_review`, with `review_action` and `remaining_approvals`.
- **On a final decision** (not a partial quorum):
  - the confined raw copy (`quarantine_file_rel`) is deleted
  - if `callback_url` is set, a callback `{event:"transfer.reviewed", transfer_id, status, released, direction, updated_at}` is sent, whatever the direction
- **On `rejected` or `remediated`:** all external shares bound to this item are revoked.
- **Notification** (`transfer.released`, `transfer.held` or `transfer.rejected`) goes to the submitter's email and `GANTRY_NOTIFY_WEBHOOK_URL`, but not to `callback_url`.

```bash
curl -sS -X POST "$GANTRY/api/v4/transfer/quarantine/tx-0123456789abcdef/review" \
  -H "X-User: bob" -H "X-Apikey: $KEY" -H "Content-Type: application/json" \
  -d '{"action":"approve","justification":"Checked CDR output and markings; release approved"}'
```

#### `GET /api/v4/transfer/quarantine/{id}/download`
**Auth:** `CallerAuth` (`R`), then:
1. The `caller_can_view_quarantine_item` rule.
2. For `approved_released` items: clearance for `target_classification` and `highest_detected_marking`.
3. For any other status: clearance for `classification`, `target_classification` and `highest_detected_marking`, after which the request is refused.

**Purpose:** Downloads the released artefact, preferring the CDR-clean blob.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. |

**Response:** 200 with the raw bytes. Headers:
- `Content-Type: application/octet-stream`
- `Content-Disposition: attachment; filename="<name>"`. The name is the basename with every character other than ASCII alphanumeric, `.`, `-` or `_` replaced by `_`, leading and trailing dots trimmed, and `download.bin` used if the result is empty.
- `X-Content-Type-Options: nosniff`
- `Content-Security-Policy: default-src 'none'; sandbox`
- `Cache-Control: no-store, no-cache, must-revalidate`
- `Pragma: no-cache`
- `Vary: Cookie, Authorization, X-Share-Passphrase`

The blob served is `clean_sha256` if present, otherwise the original `sha256`. The original is served only if `require_cdr_before_release` is false and there are no active hazards, unless an approval recorded `urgent_override` and the policy allows overrides.

**Errors:**
- 404:
  - `"Transfer '<id>' not found"`
  - `"Transfer blob '<sha>' not found in filestore"`
- 403:
  - `"Insufficient permissions to download this transfer"`
  - `"Insufficient classification clearance"`
  - `"Transfer '<id>' cannot be downloaded while status is '<status>' (must be approved_released)"`
  - `"Transfer '<id>' has expired and is no longer available for download"`
  - `"Directional policy '<p>' no longer exists; transfer download is blocked"`
  - `"Policy '<p>' prohibits high-to-low release; download is blocked"`
  - `"Current directional policy '<p>' prohibits releasing this transfer"` (the live direction is disallowed, or `target_classification` exceeds `max_target_classification`, with no permitted override)
  - `"Transfer policy requires a CDR-cleaned artifact; raw original download is blocked"`

**Behaviour notes:** Audit action `transfer.download`, result `success`, details `{filename, blob_sha256, size, classification: target_classification}`. The live policy is re-evaluated on every download.

---

### External shares

#### `GET /api/v4/shares`
**Auth:** `CallerAuth` (`R`). Effective admins and holders of role `"auditor"` see every share. Everyone else sees only shares they created. Shares whose `classification` the caller is not cleared for are left out.

**Purpose:** Lists external share links and dropboxes. Those that still work come first, then the newest.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `offset` | u64 | no | `0` | |
| `limit` | u64 | no | `100` | Clamped to 1..500. |
| `active_only` | bool | no | `false` | When true, only `revoked = 0 AND expires_at > now`. |

**Response:** `api_response` = `{ "items": Share[], "total": number, "offset": number, "limit": number, "total_matching": number }`.
- `total` is the number of items on this page.
- `total_matching` is the number of shares the caller may see, on all pages.
- `token_hash` and `passphrase_hash` are never included.

**Errors:** authentication errors only.

#### `POST /api/v4/shares`
**Auth:** `CallerAuth` (an API key needs `W`). Extra rules:
- `mode` `read_only` or `read_write`: the API key must also allow `R`, **and** the caller must be an effective admin or hold role `"approver"`.
- Callers who are not effective admins are limited to 50 active (unrevoked, unexpired) shares.
- The caller must be cleared for the share `classification`.

**Purpose:** Creates a tokenised, time-limited external share link (download) or entity dropbox (upload).

**Request body** (`CreateShareRequest`, `application/json`)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `entity_name` | string | yes | — | Trimmed, 1–128 bytes. |
| `folder_label` | string | no | `""` | Trimmed. |
| `mode` | string enum | no | `write_only` | `write_only`, `read_only` or `read_write`. |
| `classification` | string | no | unrestricted level | Normalised and clearance-checked. |
| `profile_name` | string | no | `default` | Lowercased. Must resolve to a Gatekeeper profile. |
| `file_sha256` | string | required for `read_only` | — | 64 hex characters, case-insensitive. See the rules below. |
| `filename` | string | no | `<sha256>.bin` when a file is attached | Sanitised: basename, control characters removed, at most 255 bytes. |
| `max_uses` | u32 | no | unlimited | `0` is treated as unlimited. |
| `expires_in_hours` | u32 | no | `72` | Clamped to 1..8760. Capped further at the backing release's `expires_at`. |
| `retention_days` | u32 | no | — | Clamped to 1..3650. |
| `retention_purpose` | string | no | — | |
| `passphrase` | string | no | — | Trimmed. Hashed with Argon2 (default parameters) and never returned. |

**`file_sha256` rules for read-capable modes:**
- The file must exist in the file registry.
- The caller must be cleared for the file's classification.
- The share `classification` must dominate the file's classification (document lattice).

If the file is not the unrestricted level, one of the latest 500 `approved_released` transfer items must meet all of these conditions:
- its `sha256` or `clean_sha256` matches
- it has not expired
- its direction is `high_to_low` or `external_egress`
- its `target_classification` is not barred from external egress (`TLP:RED`, `TLP:AMBER+STRICT`, `SECRET`, `TOP SECRET`, or restricted-level and above)
- neither its submitter nor its sponsor is the caller
- it has at least one `approve` decision from a reviewer who is neither the submitter nor the sponsor
- it is CDR-clean where its policy requires CDR, unless an override was permitted

That item becomes `quarantine_id`. Its `clean_sha256` is bound as `file_sha256`.

For `write_only`, a supplied `file_sha256` is stored without any of these checks.

**Response:** 200 with `Cache-Control: no-store, no-cache, must-revalidate` and `Pragma: no-cache`. `api_response` = `{ "share": Share, "token": string, "public_url": "/share/<token>", "api_url": "/api/v4/public/share/<token>" }`. The token is 32 random bytes encoded as URL-safe base64 without padding (43 characters). Only its SHA-256 is stored, so the token cannot be fetched again.

**Errors:**
- 400:
  - `"entity_name must be between 1 and 128 characters"`
  - `"Invalid classification: …"`
  - `"Invalid SHA-256 digest: '<raw>'"`
  - `"Classification comparison failed: …"`
  - `"Read-only external share requires file_sha256"`
- 403:
  - `"API key lacks required 'R' ACL to create read-capable external shares"`
  - `"Approver or administrator role required to create read-capable external shares"`
  - `"Insufficient classification clearance"`
  - `"Share classification '<s>' cannot be lower than file classification '<f>'"`
  - `"Classified files must complete an unexpired, human-approved cross-domain/external transfer release satisfying Separation of Duties before being shared externally"`
- 404:
  - `"Gatekeeper profile '<p>' not found"`
  - `"File '<sha>' not found"`
- 429: `"Active external share limit (50) reached; revoke unused shares first"`

**Behaviour notes:** Audit action `share.create`, result `success`, details `{entity_name, folder_label, mode, classification, has_passphrase, expires_at, max_uses, quarantine_id}`. Rejecting or remediating the backing transfer later revokes the share.

```bash
curl -sS -X POST "$GANTRY/api/v4/shares" \
  -H "X-User: alice" -H "X-Apikey: $KEY" -H "Content-Type: application/json" \
  -d '{"entity_name":"Acme Logistics","folder_label":"Q4 invoices","mode":"write_only","classification":"TLP:GREEN","expires_in_hours":168,"max_uses":20,"passphrase":"correct horse battery staple"}'
```

#### `DELETE /api/v4/shares/{id}`
**Auth:** `CallerAuth` (`W`). The caller must be cleared for the share's `classification` **and** be either an effective admin or the share's `created_by` (case-insensitive).

**Purpose:** Revokes a share.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. Share id (`shr-…`), not the token. |

**Response:** `api_response` = `{ "id": string, "revoked": bool }`. `revoked` is `true` whenever the share exists, including when it was already revoked.

**Errors:**
- 404 `"External share '<id>' not found"`
- 403 `"Insufficient classification clearance"`
- 403 `"Only the share creator or an administrator may revoke this share"`

**Behaviour notes:** Audit action `share.revoke`, result `success`, details `{entity_name, revoked}`.

---

### Public share endpoints (no Gantry authentication)

These routes have no auth extractor. Access depends on the share token, and on `X-Share-Passphrase` when the share has a passphrase.

Common checks (`validate_share_access`, lines 1107–1147), each returning 403:
- `"Share link has been revoked"`
- `"Share link has expired"`
- `"Share link usage limit has been reached"`
- `"Share link is no longer active"`: the creator is missing or inactive. This check is skipped under `--no-auth`.
- `"Underlying transfer release is no longer valid"`: the backing quarantine item is missing.
- `"Underlying transfer release has expired or been revoked"`: the backing item is not `approved_released`, or has expired.

An unknown token returns 404 `"Share link not found or invalid"`.

Passphrase verification (`verify_share_passphrase`, lines 1165–1236) applies when `has_passphrase` is true:

| Condition | Response |
|---|---|
| Header missing or empty | 401 `"This share link requires a valid X-Share-Passphrase header"` |
| More than 10 attempts in a rolling 5-minute in-memory window for this share (a slot is reserved before Argon2 runs) | 429 `"Too many passphrase attempts; please wait before retrying"` |
| Wrong passphrase | 401 `"Invalid share passphrase"` |
| Wrong passphrase that takes the persistent `failed_passphrase_attempts` to 10 | 403 `"Share link has been revoked after repeated failed passphrase attempts"` |

On the 10th failure the share is revoked and audit action `share.passphrase_lockout` is written (actor `external:<entity_name>`, result `revoked`). A correct passphrase clears the in-memory window only.

#### `GET /api/v4/public/share/{token}`
**Auth:** none. Token lookup plus `validate_share_access`. The passphrase is checked only if `X-Share-Passphrase` is supplied.

**Purpose:** Returns the metadata a landing page needs. Does not consume a use.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `token` | string | yes | — | Trimmed, then SHA-256 hashed for lookup. |

**Headers:** `X-Share-Passphrase` (optional).

**Response:** 200 with no-store headers. `api_response` = `{ "entity_name", "folder_label", "mode", "filename", "expires_at", "has_passphrase", "remaining_uses" }`.
- `remaining_uses` is `max_uses - use_count`, or `null` when the share is unlimited.
- On a passphrase-protected share requested without the header, `entity_name` and `folder_label` are `""` and `filename` is `null`.

**Errors:** the common 404 and 403 errors. The passphrase 401, 403 and 429 errors apply only when the header is sent.

#### `POST /api/v4/public/share/{token}/upload`
**Auth:** none. The checks are:
1. token lookup
2. `validate_share_access`
3. `mode` must be `write_only` or `read_write`
4. passphrase verification

**Purpose:** An external party uploads a file into a dropbox. It is screened like a transfer under the fixed `external-exchange` directional policy.

**Body:** 100 MiB route limit plus `max_file_size`. The parser follows `Content-Type`:
- `multipart/form-data`: the first part named `bin` or `file`, or any part with a filename. A `filename` or `name` text part sets the filename.
- `application/json`: see the JSON body table.
- anything else: raw body.

The `X-Filename` / `X-File-Name` header takes precedence over body-supplied names. There is no password or decryption parameter.

**Headers**

| Name | Required | Notes |
|---|---|---|
| `X-Share-Passphrase` | if the share has one | |
| `X-Filename` / `X-File-Name` | no | Defaults to `external_upload.bin`. Sanitised. |
| `Content-Type` | no | As above. |

**JSON body** (`PublicShareUploadJsonBody`)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `filename` | string | no | `external_upload.bin` | |
| `content_base64` | string | one of these two | — | Standard base64. Whitespace stripped. Takes precedence. |
| `content` | string | one of these two | — | Text payload. |

**Response:** 200 with no-store headers. `api_response` contains:

| Key | Type | Notes |
|---|---|---|
| `share_id` | string | |
| `filename` | string | Sanitised filename. |
| `sha256` | string | SHA-256 of the original upload. |
| `size` | number | Bytes. |
| `status` | string | `"quarantined"` or `"accepted"`. |
| `verdict` | string | `"allow"` when accepted. When quarantined: `"quarantine"` if the Gatekeeper allowed the file (the hold came from directional, content or scan rules), otherwise the Gatekeeper `final_action` (`sanitize`, `quarantine` or `block`). |
| `quarantine_id` | string \| null | Set when the upload was held. |
| `remaining_uses` | number \| null | After this use. `null` when unlimited. |

The detailed Gatekeeper decision is deliberately left out.

**Errors:**
- the common 404 and 403 errors, plus the passphrase 401, 403 and 429 errors
- 403:
  - `"This share link does not permit uploads"`
  - `"Share link is revoked, expired, or usage limit has been reached"` (atomic use reservation failed)
- 400:
  - `"Invalid multipart upload payload: …"`
  - `"Failed reading multipart field: …"`
  - `"Failed reading multipart file bytes: …"`
  - `"Multipart share upload requires a `bin` or `file` part"`
  - `"Failed reading JSON upload body: …"`
  - `"Invalid JSON payload: …"`
  - `"Invalid base64 in share upload request: …"`
  - `"JSON share upload request requires 'content' or 'content_base64'"`
  - `"Failed reading upload body: …"`
  - `"Share upload payload cannot be empty"`
- 413: `"Payload size N bytes exceeds maximum allowed M bytes"`
- 404: profile, CDR, DLP or `external-exchange` policy not found

**Behaviour notes**
- **Use reservation.** One use is reserved atomically (SQLite `IMMEDIATE` transaction) **before** scanning. It is consumed even if later processing fails.
- **Screening inputs.**
  - source classification: the unrestricted level
  - target classification: the share's `classification`
  - Gatekeeper profile: the share's `profile_name`
  - malware scan: inline when the payload is ≤ 10 MiB; larger files are held with `manual_hold`
- **Hold conditions** are the same as for submit, except that `urgent` does not apply.
- **When held,** a TransferQuarantineItem is created with:
  - `source_domain` `EXTERNAL:<entity_name>`, `target_domain` `INTERNAL`
  - `direction` `external_ingress`
  - `submitter` `external:<entity_name>`, `sponsor` = share creator
  - `status` `rejected` if content inspection recommends blocking, otherwise `pending_review`
  - `expires_at` from the share's `retention_days`, `retention_purpose` from the share
- Accepted uploads create no quarantine item.
- **Record and audit.** A `ShareUploadedFile` entry is appended to the share. Audit action `share.external_upload` (actor `external:<entity_name>`, result `quarantined` or `accepted`), details `{entity_name, filename, sha256, clean_sha256, size, gatekeeper_action, quarantine_id}`.
- **No callbacks, notifications or sink events** are emitted.
- **CSRF.** Under `--no-auth`, or if a `gantry_session` cookie is sent, a disallowed `Origin` header causes the global CSRF middleware to return 403.

```bash
curl -sS -X POST "$GANTRY/api/v4/public/share/$TOKEN/upload" \
  -H "X-Share-Passphrase: correct horse battery staple" \
  -F "file=@invoice-2026-12.pdf"
```

#### `GET /api/v4/public/share/{token}/download`
**Auth:** none. The checks are:
1. token lookup
2. `validate_share_access`
3. `mode` must be `read_only` or `read_write`
4. passphrase verification

**Purpose:** An external party downloads the file attached to a read-capable share.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `token` | string | yes | — | Trimmed, then SHA-256 hashed. |

**Headers:** `X-Share-Passphrase` if the share has one.

**Response:** 200 with the raw bytes. The headers are the same as for the quarantine download (`application/octet-stream`, attachment `Content-Disposition`, `nosniff`, sandbox CSP, no-store, `Vary: Cookie, Authorization, X-Share-Passphrase`). The filename is the share's `filename`, or `<sha256>.bin`, sanitised as for the quarantine download.

**Errors:**
- the common 404 and 403 errors, plus the passphrase 401, 403 and 429 errors
- 403:
  - `"This share link does not permit downloads"`
  - `"Share link is revoked, expired, or usage limit has been reached"`
- 404:
  - `"Share link has no file attached for download"`
  - `"Shared file blob '<sha>' not found"`

**Behaviour notes:**
- The blob is loaded first. One use is then reserved atomically.
- Audit action `share.external_download` (actor `external:<entity_name>`, result `success`), details `{entity_name, sha256, filename, size, use_count}`.

```bash
curl -sS -o released.pdf \
  -H "X-Share-Passphrase: correct horse battery staple" \
  "$GANTRY/api/v4/public/share/$TOKEN/download"
```

### 10.2 Connectors (and shared notes for 10.2 to 10.4)

### Section conventions for 10.2 to 10.4 and section 11

- **Success envelope.** Handlers that return `ok(..)` produce the standard envelope `{api_response, api_error_message, api_server_version, api_status_code}` with HTTP 200. Handlers marked **no-store** use `ok_no_store` (`transfers.rs:1149`). These also send `Content-Type: application/json`, `Cache-Control: no-store, no-cache, must-revalidate` and `Pragma: no-cache`.
- **Errors.** `ApiError` renders as the error envelope. Any 5xx message is replaced with `"Internal server error"`. Some `ApiError::Internal` texts appear below; clients never see them. Malformed JSON parsed with `serde_json::from_slice` (only in `mfa_enroll`) gives 400 `"Invalid JSON payload: <serde error>"`. The other endpoints use axum's `Json<T>` extractor. Its rejections (missing `Content-Type: application/json`, bad syntax, wrong types, unknown enum values) are axum's default plain-text responses, not the envelope. No custom rejection handler exists in `gantry-server`.
- **CSRF.** Middleware applies to POST, PUT and DELETE (`lib.rs:134-192`). If the request carries a `gantry_session` cookie (or the server runs `--no-auth`) and has no explicit token (`Authorization: Bearer …`, or both `X-User` and `X-Apikey`), then any `Origin` header must match `Host` or `GANTRY_CORS_ORIGINS`. Otherwise the response is 403 `"Cross-origin state-changing request rejected by CSRF protection"`, or 403 `"Malformed Origin header rejected by CSRF protection"`.
- **Timeouts.** `/api/v4/auth/*` routes get 15 s. All other routes here get 120 s. On expiry the response is 408 `"Request timed out"`.
- **Per-IP API rate limiter.** Applies to all `/api/` paths when enabled. Over the limit gives 429 `"API rate limit exceeded (<n> req/min); retry after <s>s"` with `X-RateLimit-*` and `Retry-After` headers.
- **Body limits.** The default is 1 MiB. Only `POST /api/v4/diode/ingest`, `/api/v4/gatekeeper/structured/validate` and `/api/v4/gatekeeper/structured/sanitize` raise it to 100 MiB (`MAX_BODY_SIZE_BYTES`).
- **`AdminUser` failures.** 403 `"Administrator privileges required"`, or 403 `"API key lacks required 'E' (extended/admin) ACL"`. In `--no-auth` mode every extractor resolves to the stored `admin` user, or a fallback admin.
- **Identifier rule** (`validate_identifier_name`, `transfers.rs:99`). The value is trimmed and must be 1–64 characters of ASCII alphanumerics, `-` or `_`. Otherwise: 400 `"<Label> name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"`.
- **Callback webhooks.** None of these endpoints sends a status callback, so `GANTRY_CALLBACK_SECRET` is not used here. Quarantine items created by connectors have `callback_url: null`.
- **ISM passphrase policy and org-wide MFA.** No handler in this section calls `enterprise_auth::validate_ism_passphrase` (ISM-0421: at least 14 characters, or at least 10 characters with 3 of the 4 classes; enabled by `GANTRY_ISM_PASSWORD_POLICY`). It is used in `routes/user.rs:144,382`. `GANTRY_REQUIRE_MFA` (`org_require_mfa_enabled`) affects quarantine review (`transfers.rs:2249`), not these endpoints.

---

### Watched-folder and scheduled transfer connectors

### Model: `TransferConnector` (`gantry-models/src/transfer.rs:600`)

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes (serde) | — | Overwritten by the `{id}` path parameter on PUT. |
| `name` | string | yes (serde) | — | Trimmed. If empty, set to `id`. |
| `kind` | enum | no | `"watched_folder"` | One of `watched_folder`, `scheduled_pull`, `sftp`, `smb`, `s3`, `sharepoint`. |
| `enabled` | bool | no | `true` | |
| `watch_subdir` | string | yes | — | Relative path under `{data_dir}/transfers/`. |
| `output_subdir` | string | yes | — | As above. |
| `quarantine_subdir` | string | yes | — | As above. |
| `mft_config` | `MftEndpointConfig` \| null | no | `null` | Required for `sftp`, `smb`, `s3` and `sharepoint`. |
| `profile_name` | string | no | `"default"` | Trimmed and lowercased. Empty becomes `"default"`. Gatekeeper profile. |
| `directional_policy_name` | string | no | `"one-way-low-to-high"` | Trimmed and lowercased. Empty becomes `"one-way-low-to-high"`. |
| `classification` | string | no | `"TLP:CLEAR"` | Source classification. Not validated on PUT; normalised at run time (empty means the marking scheme's unrestricted level). |
| `target_classification` | string | no | `"TLP:CLEAR"` | Not validated on PUT. Empty at run time means the same as `classification`. |
| `poll_interval_secs` | u64 | no | `30` | Clamped to 5..=86 400 on PUT. |
| `delete_source_after_ingest` | bool | no | `true` | |
| `retention_days` | u32 \| null | no | `null` | Clamped to 1..=3650 when it sets `expires_at` on quarantine items. |
| `retention_purpose` | string \| null | no | `null` | Copied to quarantine items. |
| `last_run` | RFC 3339 \| null | no | `null` | Runtime counter. Accepted from the client on PUT (see [Appendix B](#appendix-b-discrepancies-found-in-the-code-and-existing-docs)). |
| `files_processed` | u64 | no | `0` | Runtime counter. |
| `files_quarantined` | u64 | no | `0` | Runtime counter. |
| `updated_at` | RFC 3339 | no | now | Overwritten with the server time on PUT. |

### Model: `MftEndpointConfig` (`transfer.rs:558`)

All fields default (`#[serde(default)]`).

| Field | Type | Default | Notes |
|---|---|---|---|
| `endpoint` | string | `""` | Must not be empty or contain control characters. S3, Azure Blob, and SharePoint: an `http://` or `https://` URL without a user name or password, and not a cloud metadata or link-local address. Azure Blob and SharePoint must use `https://` unless the host is this machine, because their credentials travel in the request. SFTP: only `[A-Za-z0-9.-_:]` and must not start with `-`. SMB: also allows `/`, must not start with `-`. |
| `port` | u16 \| null | null | |
| `username_or_client_id` | string \| null | null | Non-secret identifier. |
| `secret_env` | string \| null | null | Name of an environment variable. Must start with `GANTRY_MFT_`, be longer than that prefix, be at most 128 characters, and use only `A-Z0-9_`. The variable must be set and non-empty at use time. |
| `ssh_identity_file` | string \| null | null | SFTP. |
| `ssh_known_hosts_file` | string \| null | null | SFTP strict host-key file. |
| `bucket_or_drive` | string \| null | null | Required (non-empty) for `s3` (bucket) and `sharepoint` (Graph drive ID). |
| `region_or_tenant` | string \| null | null | S3 region or Entra ID tenant ID. |
| `remote_inbound_path` | string | `""` | Must not contain `..` or control characters. |
| `remote_outbound_path` | string \| null | null | Same rule. If set and non-empty, released files are pushed to it. For Azure Blob it can be a URL in another storage account, with the same rules as `endpoint`. |
| `token_endpoint` | string \| null | null | OAuth2 token URL override. SharePoint sends the client secret there, so it must be `https://` on a Microsoft Entra ID sign-in host (`login.microsoftonline.com`, `login.microsoftonline.us`, `login.chinacloudapi.cn`, `login.microsoftonline.de`) or this machine. |
| `schedule_hint` | string \| null | null | Informational only. |

`validate_mft_config` errors are returned as 400 with the `anyhow` message. Examples: `"MFT secret_env must start with 'GANTRY_MFT_' and contain only uppercase ASCII letters, digits, and underscores"`, `"MFT endpoint must not be empty for connector kind 's3'"`, `"S3 connector requires 'bucket_or_drive' (S3 bucket name)"`, `"SFTP endpoint must be a valid hostname or IP address"`.

**Directory confinement** (`gantry_core::resolve_confined_transfer_dir`). `data_dir` is the parent of the filestore root when that root is named `filestore`; otherwise it is the filestore root. Each subdirectory must be non-empty and relative POSIX, with no NUL, no leading `/` or `\`, no `\`, no `.` or `..` segments, and no symlink in `{data_dir}/transfers` or any resolved component. The three directories must be distinct and must not nest inside each other.

#### `GET /api/v4/transfer/connectors`
**Auth:** `AdminUser`.
**Purpose:** Lists all transfer connectors.
**Path parameters / Query parameters / Request body:** None.
**Response:** `api_response` = `{ "items": [TransferConnector…], "total": <int> }`. Ordered by `name` ascending.
**Errors:** Only the standard auth errors.
**Behaviour notes:** No audit entry.

#### `PUT /api/v4/transfer/connectors/{id}`
**Auth:** `AdminUser`.
**Purpose:** Creates or replaces (upserts) a connector.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Identifier rule. Overrides body `id`. |

**Request body:** `TransferConnector` JSON (see the model above).

**Response:** `api_response` = the stored `TransferConnector` after normalisation.

**Errors**

| Status | Message |
|---|---|
| 400 | `"Transfer connector name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"` |
| 400 | `"Gatekeeper profile '<name>' not found"`, `"Directional policy '<name>' not found"` |
| 400 | `"Connector kind '<kind>' requires 'mft_config'"` (kinds `sftp`, `smb`, `s3`, `sharepoint`) |
| 400 | `mft_config` validation message (see above) |
| 400 | `"Invalid watch_subdir: <reason>"`, `"Invalid output_subdir: <reason>"`, `"Invalid quarantine_subdir: <reason>"` |
| 400 | `"<a> and <b> must be distinct and non-nested directories"` (for example `watch_subdir and output_subdir`) |

**Behaviour notes:**
- Directories are validated but not created.
- `mft_config` is not validated for `watched_folder` or `scheduled_pull`.
- Audit action `connector.save`, target = `id`, outcome `success`. Detail: `name`, `kind`, `enabled`, `watch_subdir`, `output_subdir`, `quarantine_subdir`, `profile_name`, `directional_policy_name`.

#### `DELETE /api/v4/transfer/connectors/{id}`
**Auth:** `AdminUser`.
**Purpose:** Deletes a connector.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. Not validated. |

**Response:** `api_response` = `{ "deleted": <bool>, "id": "<trimmed id>" }`. Returns 200 with `deleted: false` if the connector does not exist.
**Errors:** Standard auth errors only.
**Behaviour notes:** Audit action `connector.delete`, outcome `success`, detail `{deleted}`.

#### `POST /api/v4/transfer/connectors/{id}/run`
**Auth:** `AdminUser`.
**Purpose:** Runs one sweep of the connector now. It optionally pulls remote objects (S3 or SharePoint) into `watch_subdir`, then sends each file through decryption, content and marking inspection, the inline malware scan, Gatekeeper (CDR/DLP) and directional policy. Each file is either released to `output_subdir` (with an optional remote push) or quarantined.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. |

**Request body:** None (ignored).

**Response:** `api_response` contains:
- `connector`: the latest `TransferConnector` (re-read after the counters are updated)
- `processed`, `released`, `quarantined`: u64
- `results`: an array with one object per file:
  - `{filename, sha256, clean_sha256, status:"released", output_file, remote_push}`. `remote_push` is `null`, `"pushed"` or `"push_failed: <err>"`.
  - `{filename, sha256, status:"quarantined", quarantine_id, quarantine_file}`
  - `{filename, status:"skipped", reason}` (unsafe or out-of-bounds read)
  - `{filename, status:"error", reason}`

**Errors**

| Status | Message |
|---|---|
| 409 | `"Transfer connector '<id>' sweep is already in progress"` (in-process per-ID lock) |
| 404 | `"Transfer connector '<id>' not found"` |
| 409 | `"Transfer connector '<id>' is currently disabled"` |
| 400 | `mft_config` and directory errors, as for PUT |
| 400 | `"Invalid connector classification: …"`, `"Invalid connector target_classification: …"` |
| 400 | `resolve_mft_secret` errors, for example `"Required MFT secret environment variable '<name>' is not set"` (S3 and SharePoint pull) |
| 404 | `"Gatekeeper profile '<n>' not found"`, `"CDR policy '<n>' not found"`, `"DLP policy '<n>' not found"`, `"Directional policy '<n>' not found"` |
| 500 | S3 list or SharePoint auth/list failure, or directory create/read failure (message masked) |

**Behaviour notes:**
- **Pull stage.** Applies to `s3` and `sharepoint` when `mft_config` is set. Up to 32 objects (`MAX_CONNECTOR_SWEEP_FILES`) are downloaded into `watch_dir`; download errors are silently skipped. For S3 only, the remote object is deleted when `delete_source_after_ingest` is true. `sftp` and `smb` have no pull stage.
- **File selection.** Regular files only (symlinks skipped), sorted, at most 32 per run. Each is opened with `O_NOFOLLOW` and size-checked to 1..=`max_file_size` (engine config).
- **Live re-check.** Before each file and again before release, the connector is re-read. If it was deleted, disabled, or its `profile_name`, `directional_policy_name`, `classification` or `target_classification` changed, the sweep stops (`break`) without an error.
- **Classification lift.** If the file's SHA-256 already exists in the file registry, the source classification is raised to the higher of the two. If the markings are incomparable, the file is held with reason `directional_blocked`.
- **Inline malware scan.** Runs only for effective bytes ≤ 10 MiB (`DEFAULT_INLINE_SCAN_LIMIT_BYTES`). A larger file or a scan error holds the file with `manual_hold`.
- **Release condition.** Directional allowed, no human approval required, Gatekeeper allowed, scan not skipped, no lift error, no decrypt failure, and no content hold reasons or block recommendation.
- **Release output.** File name `<first 8 hex of input sha256>_<sanitised name>`, written atomically. If `remote_outbound_path` is set, the file is pushed (S3 put; SharePoint upload; SFTP to `<prefix>/<out_name>`; SMB via `smbclient`).
- **Quarantine.** The original bytes are written as `tx-<16 hex>_<sanitised name>` in `quarantine_dir`. A `TransferQuarantineItem` is created with `submitter` = `connector:<id>`, `sponsor` = the admin username, and status `rejected` if content inspection recommends a block, otherwise `pending_review`. `required_approvals` comes from the directional policy (clamped 1..=10).
- **Source deletion.** If `delete_source_after_ingest` is true, the local source file is deleted after each processed file.
- **Counters.** `last_run`, `files_processed` and `files_quarantined` are updated atomically only if the row still exists.
- **Audit.** Action `connector.run`, outcome `success`. Detail: `processed`, `released`, `quarantined`, `stats_updated`.
- **Scheduling.** No background scheduler in this code calls this logic. `gantry_core::is_connector_due` is only exported and tested. Sweeps happen only through this endpoint.

### 10.3 Receipts, status, reports, diode transport and Structured Data Guard

---

### Signed release receipts, transfer status and monthly report

### Signing key

`AgencySigningKey::load_or_create` loads the agency Ed25519 key from the first of:
1. `GANTRY_SIGNING_KEY_PEM` (PKCS#8 PEM)
2. `GANTRY_SIGNING_KEY_FILE`
3. `<parent of filestore root>/agency_signing_key.pem`. The file must not be group- or world-readable (mode `0600`). It is created with mode `0600` if absent.

`key_id` is the first 8 bytes of SHA-256 over the raw public key, as 16 hex characters. Signatures are standard base64 of the 64-byte Ed25519 signature.

### Model: `ReleaseReceiptManifest` (`gantry-core/src/signing.rs:192`)

| Field | Type | Notes |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `transfer_id` | string | |
| `sequence_number` | u64 \| null | Null for receipts. Set for diode bundles. |
| `filename` | string | |
| `input_sha256` | string | Original upload. |
| `output_sha256` | string | `clean_sha256` if CDR was applied, otherwise `sha256`. |
| `output_size_bytes` | u64 | |
| `source_domain`, `target_domain` | string | |
| `source_classification`, `target_classification` | string | |
| `policy_name`, `profile_name` | string | |
| `submitter` | string | |
| `approvers` | string[] | Distinct `approve` reviewers, case-insensitive deduplication. |
| `verdicts` | JSON | The item's `gatekeeper_summary`. |
| `cdr_applied` | bool | Default `false`. |
| `urgent_override` | bool | Default `false`. |
| `issued_at` | RFC 3339 | |
| `detached_file_signature_b64` | string \| null | Ed25519 signature over the released file bytes. |

### Model: `SignedReleaseReceipt` (`signing.rs:221`)

| Field | Type | Notes |
|---|---|---|
| `algorithm` | string | `"Ed25519"` |
| `key_id` | string | |
| `public_key_pem` | string | SPKI PEM. Informational only; never trusted for verification. |
| `canonical_manifest_json` | string | `serde_json::to_string(manifest)`. This exact string is what is signed. |
| `signature_b64` | string | |
| `manifest` | `ReleaseReceiptManifest` | Must equal the parsed `canonical_manifest_json`. |

#### `GET /api/v4/transfer/quarantine/{id}/receipt`
**Auth:** `CallerAuth`. The caller must be the submitter (exact, case-sensitive username match) or `is_effective_admin()` (admin, plus ACL `E` when using an API key). The caller also needs clearance for the item's `classification` and `highest_detected_marking`.
**Purpose:** Issues a freshly signed Ed25519 release receipt for an approved and released transfer, as JSON or as a ZIP bundle.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Quarantine or transfer ID, trimmed. |

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `bundle` | bool | no | `false` | `true` returns a ZIP. |
| `detached_sig` | bool | no | `true` | Include the detached file signature. |

**Response**
- JSON (no-store): `api_response` = `SignedReleaseReceipt`.
- `bundle=true`: raw 200 response with `Content-Type: application/zip`, `Content-Disposition: attachment; filename="<id>-signed-bundle.zip"`, `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. The ZIP is uncompressed (stored) and contains:
  - `manifest.signed.json`: the pretty-printed `SignedReleaseReceipt`
  - `<sanitised filename>`: the released bytes. Path separators stripped, control characters removed, at most 255 bytes; default `released.bin`.
  - `<sanitised filename>.sig`: the base64 detached signature text, only when `detached_sig` is true.

**Errors**

| Status | Message |
|---|---|
| 404 | `"Transfer '<id>' not found"` (also returned to non-owners) |
| 403 | `"Insufficient classification clearance"` |
| 403 | `"Signed release receipt is only available for approved/released transfers (current status: '<status>')"` |
| 404 | `"Released file blob is no longer available in filestore"` |
| 500 | Signing failure, for example a blob SHA-256 mismatch (message masked) |

**Behaviour notes:** Each call signs a new receipt with the current `issued_at`. Audit action `transfer.receipt.issue`, detail `{key_id, bundle, output_sha256, cdr_applied, urgent_override}`.

#### `POST /api/v4/transfer/receipt/verify`
**Auth:** `AuthUser`. API keys need ACL `W`.
**Purpose:** Verifies a signed receipt on the receiving side, and optionally the released file, against a trusted public key. The key embedded in the receipt is never trusted.

**Request body**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `receipt` | `SignedReleaseReceipt` | yes | — | Full object including `manifest`. |
| `trusted_public_key_pem` | string | no | local agency key | SPKI PEM. If empty or absent, this server's own signing key is used. |
| `file_base64` | string | no | — | Standard base64 of the released file. Subject to the 1 MiB body limit. |

**Response:** `api_response`:
- Valid: `{valid:true, trusted:true, trusted_key_source:"explicit"|"local_agency", key_id, file_verified:<bool>, manifest}`
- Invalid: `{valid:false, trusted:false, trusted_key_source, error:"<reason>"}`. Still HTTP 200.

**Errors:** 400 `"Invalid file_base64: <err>"`.

**Behaviour notes:**
- Verification steps:
  1. `algorithm` must be `"Ed25519"`.
  2. The trusted PEM must parse.
  3. `key_id` must equal the trusted key's ID (case-insensitive).
  4. `verify_strict` of `signature_b64` over `canonical_manifest_json`.
  5. The parsed canonical JSON must equal `manifest`.
  6. If the file is supplied, its SHA-256 must equal `output_sha256`, and any `detached_file_signature_b64` must verify.
- Example failure texts: `"Receipt key_id '<x>' does not match trusted agency key '<y>'"`, `"Ed25519 strict signature verification failed"`, `"Receipt manifest object does not match signed canonical_manifest_json"`, `"Released file SHA-256 mismatch: expected …, got …"`.
- Audit action `transfer.receipt.verify`, outcome `success` or `failure`. The target is the manifest's `transfer_id`; on failure it is the unverified ID taken from the request.

```bash
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  https://gantry-high.example/api/v4/transfer/receipt/verify \
  -d "$(jq -n --slurpfile r receipt.json --rawfile pem sender_pub.pem \
        --arg f "$(base64 < released.pdf)" \
        '{receipt:$r[0], trusted_public_key_pem:$pem, file_base64:$f}')"
```

#### `GET /api/v4/transfer/status/{id}`
**Auth:** `CallerAuth`. Same rules as the receipt: submitter (case-sensitive) or effective admin, plus clearance for `classification` and `highest_detected_marking`.
**Purpose:** Shows the status of a transfer, why it was held, and plain-language remediation steps.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Trimmed. |

**Response:** `api_response` fields:
- `transfer_id`, `filename`
- `status`: `pending_review`, `approved_released`, `rejected`, `remediated` or `expired`
- `submitter`, `source_domain`, `target_domain`, `classification`, `target_classification`, `highest_detected_marking`
- `direction`: `one_way_low_to_high`, `bi_directional`, `low_to_high`, `high_to_low`, `lateral`, `external_ingress` or `external_egress`
- `policy_name`, `profile_name`
- `reasons`: snake_case `QuarantineReason` values: `high_to_low_release`, `threat_score_exceeded`, `dlp_violation`, `cdr_disallowed`, `encrypted_archive`, `unsupported_file_type`, `type_mismatch`, `cve_gate_blocked`, `directional_blocked`, `manual_hold`, `marking_mismatch`, `mip_label_mismatch`, `rms_protected`, `dirty_word_match`, `caveat_blocked`, `structured_data_invalid`
- `reason_details`
- `remediation_steps`: deduplicated fixed strings per reason from `gantry_core::remediation_steps_for_reasons`. If there are no reasons: `"No remediation required; transfer passed all automated checks."`
- `required_approvals` (clamped 1..=10)
- `approvals_collected` (distinct approvers)
- `approvals`: `[{reviewer, action, justification, urgent_override, decided_at}]`
- `created_at`, `updated_at`

**Errors:** 404 `"Transfer '<id>' not found"`; 403 `"Insufficient classification clearance"`.

**Behaviour notes:** For non-admins, any `reason_details` entry containing `"dirty word"` is replaced with `"File matched one or more restricted policy keywords (details restricted to administrators)"`. No audit entry.

#### `GET /api/v4/transfer/report/monthly`
**Auth:** `AuditReader`: an administrator, or a user with the `auditor` role and the highest clearance.
**Purpose:** Exports the ISM-1586 / ISM-1294 / ISM-0660 transfer log verification report (who, what, from, to, when, why, how) as JSON or CSV, with an optional Ed25519 signature.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `month` | string | no | — | `YYYY-MM`. Covers UTC month start to next month start minus 1 ns. Takes precedence; `from`/`to` are ignored when set. |
| `from` | string | no | — | RFC 3339, converted to UTC. Inclusive. |
| `to` | string | no | — | RFC 3339, converted to UTC. Inclusive, including the rest of that second if no fraction is given. |
| `format` | string | no | `json` | `json` or `csv` (trimmed, case-insensitive). |
| `sign` | bool | no | `false` | |

A transfer is included if it was submitted or reviewed in the period, so one that was submitted in one month and approved in the next is in both reports. With no bounds, all transfers are included.

**Response:** Always the JSON envelope (the report is a string inside it). `api_response`:
- `format`
- `content_type`: `"application/json"` or `"text/csv"` (informational; the HTTP `Content-Type` stays JSON)
- `total_transfers`
- `payload`: string
- `signature`: null, or `{algorithm:"Ed25519", key_id, public_key_pem, signature_b64}` signed over the exact UTF-8 bytes of `payload`

JSON `payload` document: `{report_type:"ism_monthly_transfer_verification", ism_controls:["ISM-1586","ISM-1294","ISM-0660"], generated_at, generated_by, period_month, from, to, total_transfers, transfers:[row…]}`.

Each row: `transfer_id`, `who_submitted`, `who_authorised` (`"reviewer(action)"` for every decision), `who_approved`, `who_rejected`, `what_filename`, `what_file_type`, `what_size_bytes`, `what_input_sha256`, `what_output_sha256`, `from_domain`, `from_classification`, `highest_detected_marking`, `to_domain`, `to_classification`, `when_submitted`, `when_authorised` (last decision time, or `""`), `why`, `how_policy`, `how_profile`, `how_direction`, `status`.

`why` is the first available of: the last decision's non-blank justification, `retention_purpose`, `urgent_justification`, the joined `reason_details`, or `"Automated policy release"`.

CSV header: `transfer_id,who_submitted,who_authorised,what_filename,what_file_type,what_size_bytes,what_input_sha256,what_output_sha256,from_domain,from_classification,to_domain,to_classification,when_submitted,when_authorised,why,how_policy,how_profile,how_direction,status,who_approved,who_rejected,highest_detected_marking`. Names are joined with `;`. Each cell is protected against formula injection: a leading `=`, `+`, `-`, `@`, tab or CR gets a `'` prefix, and the cell is quoted when it contains `,`, `"`, newline or CR, or starts with `'`.

**Errors (400)**
- `"Invalid 'format' parameter; expected 'json' or 'csv'"`
- `"Invalid 'month' parameter; expected YYYY-MM"`
- `"Invalid year in 'month'"`, `"Invalid month in 'month'"`
- `"Invalid YYYY-MM date"`
- `"Invalid 'from' timestamp; expected RFC 3339 format"`, `"Invalid 'to' timestamp; expected RFC 3339 format"`

**Behaviour notes:** Rows are ordered by `created_at` ascending. Audit action `transfer.report.monthly`, target = `month` or `"custom"`, detail `{format, signed, total_transfers}`.

---

### Diode-friendly one-way transport

### Diode bundle format (`gantry-core/src/diode.rs`)

- An uncompressed (stored) ZIP named `<channel (non [A-Za-z0-9_-] replaced by _, max 48)>_<seq, 12-digit zero-padded>.gantry-diode.zip`.
- Entries:
  - `manifest.signed.json`: a pretty-printed `SignedReleaseReceipt` whose `manifest.sequence_number` = seq (≥ 1) and which always carries `detached_file_signature_b64`
  - the payload file: name sanitised to `[A-Za-z0-9._-]`, at most 128 characters; defaults to `payload.bin`
  - `<payload>.sig`: the base64 detached signature
- Size limit: payload and bundle at most 32 MiB (`MAX_DIODE_BUNDLE_BYTES`).
- On receipt:
  - at most 8 entries
  - no entry name containing `..` or starting with `/` or `\`
  - exactly one payload entry
  - any `.sig` entry must equal the manifest's detached signature
  - the full receipt verification runs against the trusted sender key, with the payload as the file

### Model: `DiodeChannelState` (`gantry-store/src/datastore.rs:164`)

| Field | Type | Notes |
|---|---|---|
| `channel_id` | string | |
| `direction` | string | `"send"` or `"receive"`. A channel ID used for both has a row for each. |
| `last_sequence` | u64 | Highest allocated (send) or seen (receive) sequence |
| `duplicate_count` | u64 | |
| `missing_sequences` | u64[] | Outstanding gaps. At most 1024 recorded per jump and 4096 kept in total. |
| `updated_at` | RFC 3339 | |

### Model: `DiodeSequenceCheck` (`datastore.rs:175`)

Fields: `channel_id`, `sequence_number`, `accepted` (bool), `duplicate` (bool), `previous_highest` (u64), `new_missing_sequences` (u64[]), `outstanding_missing_sequences` (u64[]).

A sequence counts as a duplicate if it is in the last 2048 seen, or is ≤ `last_sequence` and not in the missing list. A late arrival that fills a gap is removed from `missing_sequences`.

#### `POST /api/v4/diode/package`
**Auth:** `AdminUser`. The admin also needs clearance for the item's `classification`.
**Purpose:** Packages an approved and released transfer into a sequenced, signed diode ZIP. It also returns a UDP FEC transmission plan; nothing is transmitted.

**Request body** (1 MiB limit)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `channel_id` | string | yes | — | Identifier rule (label `Diode channel`). |
| `transfer_id` | string | yes | — | Trimmed. |
| `fec_group_size` | u32 | no | `4` | Clamped to 1..=64. |
| `repeat_count` | u8 | no | `1` | Clamped to 1..=4. |

**Response:** `api_response`:
- `channel_id`, `sequence_number`, `bundle_filename`, `bundle_size_bytes`
- `bundle_base64`: standard base64 of the ZIP
- `fec_plan`: `{protocol:"GNTF-XOR-FEC", fec_group_size, data_chunks: ceil(bundle_len/1200), parity_chunks: ceil(data_chunks/fec_group_size), repeat_count, total_datagrams: (data+parity)×repeat, max_recoverable_drops_per_group: 1}`
- `receipt`: `SignedReleaseReceipt`

**Errors**

| Status | Message |
|---|---|
| 400 | Identifier error |
| 404 | `"Transfer '<id>' not found"` |
| 403 | `"Insufficient classification clearance"` |
| 403 | `"Only approved/released transfers can be packaged for diode transport (status: '<status>')"` |
| 404 | `"Released file blob not found in filestore"` |
| 400 | `"The file is larger than 31 MB, the most that one diode bundle can carry"`. No sequence number is used. |
| 500 | Another packing failure (masked) |

**Behaviour notes:** The next send sequence for the channel is allocated atomically before packing. Audit action `diode.package`, target = channel, detail `{transfer_id, sequence_number, bundle_filename, bundle_size, key_id}`.

```bash
curl -sS -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  https://gantry-low.example/api/v4/diode/package \
  -d '{"channel_id":"low-to-high-1","transfer_id":"tx-0123456789abcdef","fec_group_size":8,"repeat_count":2}' \
  | jq -r '.api_response.bundle_base64' > bundle.b64
```

#### `POST /api/v4/diode/ingest`
**Auth:** `AdminUser`.
**Purpose:** Receives a diode bundle on the high side. It verifies the signature, key ID, SHA-256 and detached signature against an explicitly trusted sender key, enforces monotonic sequencing (duplicates rejected, gaps recorded), then runs second-pass content inspection and Gatekeeper evaluation.

**Request body** (100 MiB route limit; the decoded bundle must be ≤ 32 MiB)

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `channel_id` | string | yes | — | Identifier rule. |
| `trusted_public_key_pem` | string | yes | — | Sender's SPKI PEM. Must not be blank. |
| `bundle_base64` | string | yes | — | Standard base64; whitespace removed. |
| `policy` | string | no | `"one-way-low-to-high"` | Directional policy, trimmed and lowercased. |
| `profile` | string | no | `"default"` | Gatekeeper profile, trimmed and lowercased. |

**Response:** `api_response`:
- `channel_id`
- `accepted`: equals `pass2_clean`
- `sequence`: `DiodeSequenceCheck`
- `manifest`: the verified `ReleaseReceiptManifest`
- `filename`
- `payload_sha256`: SHA-256 of the (possibly decrypted) payload
- `pass2_clean`: bool
- `pass2_content_inspection`: the content inspection report
- `pass2_gatekeeper`: the Gatekeeper decision

A payload that fails pass 2 still returns HTTP 200, with `accepted:false`.

**Errors**

| Status | Message |
|---|---|
| 400 | Identifier error |
| 400 | `"trusted_public_key_pem is required for high-side diode verification"` |
| 400 | `"Invalid bundle_base64: <err>"` |
| 403 | `"Diode bundle cryptographic verification failed: <err>"`. For signature, key ID or hash failures, `<err>` is the context text `diode bundle cryptographic verification failed`, because anyhow `Display` prints only the outermost context. Structural errors (size, ZIP, entries, missing manifest or sequence) show their own message. |
| 400 | `"The bundle is marked '<marking>', which this side does not know. Its sequence number was not used"` |
| 409 | `"Duplicate/replayed diode sequence number <n> rejected on channel '<id>'"` |
| 404 | `"Directional policy '<n>' not found"`, `"Gatekeeper profile '<n>' not found"`, CDR or DLP policy not found |

**Behaviour notes:**
- `pass2_clean` = no malware found, Gatekeeper and the receiving side's directional policy allow it, no approval is needed, and content inspection found nothing.
- Every bundle becomes a transfer record, `local_transfer_id`. Accepted ones can be downloaded, and held ones reviewed.
- The sequence number is used in the same step that stores the record. A bundle that fails before that can be ingested again.
- Audit action `diode.ingest` with outcome:
  - `rejected_signature`, detail `{error}`
  - `rejected_duplicate`, detail `{sequence_number, transfer_id}`
  - `deferred_scan_unavailable`, detail `{sequence_number, transfer_id, malware_scan}`. The reply is 503.
  - `accepted` or `held_pass2`, detail `{sequence_number, missing_sequences, transfer_id, filename, payload_sha256, pass2_clean}`

```bash
curl -sS -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  https://gantry-high.example/api/v4/diode/ingest \
  -d "$(jq -n --rawfile pem low_side_pub.pem --rawfile b bundle.b64 \
        '{channel_id:"low-to-high-1", trusted_public_key_pem:$pem, bundle_base64:$b, policy:"one-way-low-to-high", profile:"default"}')"
```

#### `GET /api/v4/diode/channels`
**Auth:** `AdminUser`.
**Purpose:** Lists diode channel sequence state and gap telemetry.
**Response:** `api_response` = `{total, items:[DiodeChannelState…]}`, ordered by `channel_id` ascending.

---

### Structured Data Guard

### Model: `StructuredSchemaRule` (`gantry-core/src/structured_data.rs:58`)

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | yes | — | Echoed as `schema_name`. |
| `kind` | enum | yes | — | `"xml"`, `"json"` or `"csv"`. |
| `max_bytes` | usize | no | 5 242 880 | Payload size limit. |
| `max_depth` | usize | no | 16 | XML element or JSON nesting depth. |
| `allowed_elements` | string[] | no | `[]` | XML local names. Empty allows all. |
| `allowed_attributes` | string[] | no | `[]` | XML attribute local names. Empty allows all. |
| `forbid_dtd_and_entities` | bool | no | `true` | Rejects `<!DOCTYPE` and `<!ENTITY` (case-insensitive) and DocType events. |
| `max_text_node_bytes` | usize | no | 65 536 | For the text between two tags, including CDATA, and for each attribute value. |
| `json_schema` | JSON \| null | no | null | Supported keywords: `type` (one or a list), `enum`, `const`, `minLength`, `maxLength`, `pattern` (Rust regex, matches anywhere unless it has `^` and `$`), `format` (`date`, `date-time`, `ipv4`, `ipv6`, `uuid`), `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `required`, `properties`, `additionalProperties`, `minProperties`, `maxProperties`, `items` (one schema), `minItems`, `maxItems`, `uniqueItems`, `allOf`, `anyOf`, `oneOf`, `not`, and notes such as `title`. **Nothing passes a schema with any other keyword,** such as `$ref`, because it could not be checked. |
| `csv_expected_headers` | string[] | no | `[]` | Exact match after trimming. Empty means the first-line column count is used. |
| `csv_column_types` | array | no | `[]` | Per column: `"string"`, `"integer"`, `"decimal"` (finite), `"boolean"` (`true`/`false`/`0`/`1`), `"date_iso"` (`YYYY-MM-DD` or RFC 3339), or `{"pattern":"<regex>"}`, which matches anywhere in the cell unless it has `^` and `$`. |
| `csv_max_rows` | usize | no | 100 000 | |
| `csv_max_cell_bytes` | usize | no | 4096 | |
| `csv_forbid_formula_prefixes` | bool | no | `true` | Rejects cells and headers starting with `=`, `+`, `@`, their wide forms, a tab, or a `-` that is not part of a number. |

Other validation rules:
- XML rejects processing instructions in every case. There must be one root element, closed, with no text outside it. References must be to a character or one of the five names that XML defines. Comments pass validation; `/sanitize` removes them.
- JSON rejects a key given twice in one object, and numbers with more than 17 digits, because programs read them differently.
- CSV rejects control characters, including a carriage return on its own, and quotation marks that do not enclose a whole cell. A cell cannot contain a line break.
- The payload must be UTF-8.
- About 32 violations are collected at most.

### Request body: `StructuredValidateRequest`

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `rule` | `StructuredSchemaRule` | yes | — | |
| `content` | string | one of the two | — | UTF-8 text. |
| `content_base64` | string | one of the two | — | Standard base64; whitespace removed. Takes precedence over `content`. |
| `canonicalize` | bool | no | `false` | Forced to `true` on `/sanitize`. |

#### `POST /api/v4/gatekeeper/structured/validate`
**Auth:** `AuthUser`. API keys need ACL `W`.
**Purpose:** Validates an XML, JSON or fixed-layout CSV payload against an allow-list rule. With `canonicalize: true` it also rebuilds the payload canonically.

**Request body:** `StructuredValidateRequest` (100 MiB route limit; the payload must also be ≤ the engine's `max_file_size` and ≤ `rule.max_bytes`).

**Response**
- `canonicalize: false`: `api_response` = `{valid, schema_name, kind, elements_checked, rows_checked, violations[]}`. `elements_checked` counts XML elements, JSON nodes or CSV cells. `rows_checked` applies to CSV only.
- `canonicalize: true`: `api_response` = `{valid, schema_name, kind, elements_checked, rows_checked, violations, modified, canonical_sha256, canonical_output_base64, covert_channels_stripped[]}`.
  - Tags in `covert_channels_stripped`: `xml_comments_stripped`, `xml_cdata_flattened`, `xml_whitespace_normalized`, `xml_line_endings_normalized`, `xml_attributes_canonicalized`, `json_keys_and_formatting_canonicalized`, `csv_formatting_canonicalized`, or the generic `xml_canonicalized`, `json_canonicalized` or `csv_canonicalized`.
  - If the payload is invalid, or the rebuild fails, the result fails closed: `canonical_sha256` and `canonical_output_base64` are null, `modified:false`, and a rebuild failure adds the violation `"Canonical reconstruction failed closed: <err>"`.

**Errors**

| Status | Message |
|---|---|
| 400 | `"JSON structured validation request requires 'content' or 'content_base64'"` |
| 400 | `"Invalid base64 in structured validation request: <err>"` |
| 400 | `"Structured payload payload cannot be empty"` |
| 413 | `"Payload size <n> bytes exceeds maximum allowed <max> bytes"` |

A schema failure is not an HTTP error: the response is 200 with `valid:false`.

**Behaviour notes:** Audit action `gatekeeper.structured.validate`, or `gatekeeper.structured.sanitize` when canonicalising. Target = `schema_name`, outcome `valid` or `invalid`. Detail: `{kind, elements_checked, rows_checked, violation_count}`, plus `{modified, covert_channels_stripped}` when canonicalising.

```bash
curl -sS -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/gatekeeper/structured/validate \
  -d '{
    "rule":{"name":"order-v1","kind":"json","max_depth":4,
      "json_schema":{"type":"object","required":["id","qty"],"additionalProperties":false,
        "properties":{"id":{"type":"string","pattern":"^[A-Z0-9-]{1,20}$"},
                      "qty":{"type":"integer","minimum":1,"maximum":1000}}}},
    "content":"{\"qty\":5,\"id\":\"PO-77\"}",
    "canonicalize":true
  }'
```

#### `POST /api/v4/gatekeeper/structured/sanitize`
**Auth:** `AuthUser`. API keys need ACL `W`.
**Purpose:** Same as `validate` with `canonicalize` forced to `true`. It rebuilds the payload to remove covert channels and fails closed when validation fails.
**Request body:** `StructuredValidateRequest`. `canonicalize` is ignored.
**Response / Errors / Behaviour notes:** As for `validate` with `canonicalize: true`. Audit action `gatekeeper.structured.sanitize`.

---

## 11. SSO, OIDC and LDAP directory

Source: `crates/gantry-server/src/routes/transfers.rs:4710-5580` and `crates/gantry-server/src/enterprise_auth.rs`. The general notes at the start of [10.2](#102-connectors-and-shared-notes-for-102-to-104) (identifier rule, axum rejections, 15-second timeout on `/api/v4/auth/*`) apply here too.

---

### SSO / OIDC providers

### Model: `SsoProviderConfig` (`transfer.rs:749`)

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes (serde) | — | Overwritten by the path parameter. |
| `name` | string | yes (serde) | — | Trimmed. Empty becomes `id`. |
| `kind` | string | no | `"oidc"` | Trimmed and lowercased. Must be `oidc` or `oauth2`. Both use the OIDC flow. `saml` is refused. |
| `enabled` | bool | no | `false` | |
| `issuer_url` | string | yes (serde) | — | Trimmed. May be `""` only if `authorization_endpoint` is set. Must pass OIDC URL validation if non-empty. |
| `authorization_endpoint` | string \| null | no | null | If absent, found through discovery when a sign-in starts. |
| `token_endpoint` | string \| null | no | null | If absent, found through discovery at callback time. |
| `jwks_uri` | string \| null | no | null | Same. |
| `userinfo_endpoint` | string \| null | no | null | Validated and stored. Not used by the callback. |
| `client_id` | string | yes | — | Must not be empty. |
| `client_secret_env` | string \| null | no | null | Environment variable name. Must start with `GANTRY_OIDC_`, be longer than the prefix, be at most 128 characters, and use only `A-Z0-9_`. Never returned by the API. If a `PUT` leaves it out, the saved value is kept; send `""` to clear it. |
| `redirect_uri` | string | no | `""` | If empty, the placeholder `https://gantry.invalid/api/v4/auth/oidc/callback` is used. |
| `scopes` | string[] | no | `[]` | If empty, `openid profile email` is used. |
| `group_claim` | string | no | `"groups"` | Extra claim read for groups. |
| `role_mappings` | map\<string, string[]\> | no | `{}` | IdP group to Gantry roles. Group names match case-insensitively. |
| `clearance_mappings` | map\<string, string\> | no | `{}` | IdP group to clearance. Each one must be a marking that this deployment has, otherwise 400 `"clearance_mappings: '<group>' has a marking that does not exist: …"`. The highest level wins. |
| `allowed_tenant_ids` | string[] | no | `[]` | Entra ID multi-tenant (`{tenantid}`, `common`, `organizations`) issuer matching works only if this is non-empty and contains the token's `tid`. |
| `allow_jit_provisioning` | bool | no | `false` | |
| `enforces_mfa` | bool | no | `false` | The provider asks everybody for a second factor, even if its tokens do not say so. |
| `updated_at` | RFC 3339 | no | now | Overwritten on PUT. Any change invalidates outstanding OIDC states. |

**OIDC URL validation** (`validate_oidc_url`, `enterprise_auth.rs:425`):
- Trimmed, non-empty, no whitespace or control characters, must use `https://`.
- Authority must have a host, no `@` userinfo and no `\`.
- Must pass `gantry_core::validate_sink_url` (SSRF and canonical parse).
- Host must not end with a dot.
- Rejected hosts: `localhost`, `*.localhost`, `*.local`, `*.internal`, `metadata`, `metadata.goog`, `*.metadata.goog`, `metadata.google.internal`, `instance-data`.
- Rejected IPs: any non-global IP (`is_forbidden_callback_ip`).
- Error format: `"<label> must use https://"`, `"<label> failed SSRF validation: …"`, and so on.
- A test-only loopback mode (`AppState::with_oidc_allow_loopback`) allows `http://127.0.0.1:`, `http://localhost:` and `http://[::1]:`. It is not exposed through configuration.

#### `GET /api/v4/auth/sso/providers`
**Auth:** **Unauthenticated access allowed.** The handler tries `AdminUser` internally. If that fails for any reason, including bad credentials, the caller gets the public view with no error.
**Purpose:** Lists SSO providers for the login page, or the full configuration for admins.
**Path parameters / Query parameters / Request body:** None.
**Response:** `api_response` = `{items, total}`, ordered by `name` ascending.
- Non-admin: enabled providers only, each `{id, name, kind}`.
- Admin (including `--no-auth`): all providers, full `SsoProviderConfig` with `client_secret_env` removed.

#### `PUT /api/v4/auth/sso/providers/{id}`
**Auth:** `AdminUser`.
**Purpose:** Creates or replaces an SSO provider.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Identifier rule. |

**Request body:** `SsoProviderConfig`.

**Response:** `api_response` = the stored `SsoProviderConfig`. This includes `client_secret_env` (the variable name, not its value).

**Errors (400)**
- `"SSO provider name must be 1-64 characters …"`
- `"SSO provider kind must be one of: oidc, oauth2"`
- `"SAML sign-in is not available. Connect the identity provider with OpenID Connect (kind 'oidc')"`
- `"client_secret_env must start with 'GANTRY_OIDC_' and contain only uppercase ASCII letters, digits, and underscores"`
- `"OIDC client_id must not be empty"`
- `"OIDC issuer_url or auth_endpoint must be provided"`
- URL validation errors with labels `OIDC issuer_url`, `OIDC redirect_uri`, `OIDC auth_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `redirect_uri`

**Behaviour notes:**
- Optional endpoint strings are trimmed; empty becomes null.
- The handler builds a trial authorise URL (state `validation-state`) to validate the configuration.
- The secret value is never stored. It is read from the environment at callback time.
- Audit action `sso.save`, detail `{name, kind, enabled, issuer_url}`.

```bash
curl -sS -X PUT -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  https://gantry.example/api/v4/auth/sso/providers/entra \
  -d '{
    "id":"entra","name":"Entra ID","kind":"oidc","enabled":true,
    "issuer_url":"https://login.microsoftonline.com/<tenant-id>/v2.0",
    "client_id":"<app-id>","client_secret_env":"GANTRY_OIDC_ENTRA_SECRET",
    "redirect_uri":"https://gantry.example/api/v4/auth/oidc/callback",
    "scopes":["openid","profile","email"],
    "role_mappings":{"Gantry-Admins":["admin"],"Gantry-Approvers":["approver"]},
    "clearance_mappings":{"Gantry-Protected":"PROTECTED"},
    "allow_jit_provisioning":true
  }'
```

The API key needs ACL `E` or `C`.

#### `DELETE /api/v4/auth/sso/providers/{id}`
**Auth:** `AdminUser`.
**Purpose:** Deletes an SSO provider.
**Path parameters:** `id` (string, trimmed, not validated).
**Response:** `api_response` = `{deleted: <bool>, id}`. Returns 200 with `deleted:false` if the provider is missing.
**Behaviour notes:** Audit action `sso.delete`, detail `{deleted}`.

#### `GET /api/v4/auth/oidc/{id}/authorize`
**Auth:** **Unauthenticated.**
**Purpose:** Starts an OIDC Authorisation Code + PKCE (`S256`) flow. It returns the IdP URL as JSON, which the sign-in page then opens; it does not redirect. The browser must call this endpoint on the Gantry origin, so the binding cookie is set, and then navigate to `authorize_url`.

**Path parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | yes | — | Provider ID, trimmed. |

**Response** (no-store): `api_response` = `{authorize_url, state, provider_id}`, plus `Set-Cookie: gantry_oidc_binding=<64 hex>; Path=/; HttpOnly; SameSite=Lax; Max-Age=600[; Secure]`.

`authorize_url` is `<authorization_endpoint, from the provider's settings or its discovery document>?response_type=code&client_id=…&redirect_uri=…&scope=…&state=<64 hex>&code_challenge=<b64url>&code_challenge_method=S256&nonce=<64 hex>`.

**Errors**

| Status | Message |
|---|---|
| 404 | `"SSO provider '<id>' not found"` (missing and disabled providers get the same response) |
| 429 | `"Too many pending OIDC authorization requests; please retry shortly"` (10 000 pending states or more) |
| 503 | `"The identity provider could not be reached. Try again, or ask an administrator to check its issuer URL"` |
| 400 | URL build or validation error |

**Behaviour notes:**
- Expired states are purged on each call.
- Stored state: state token, provider ID, PKCE verifier (43-character base64url of 32 random bytes), expiry now + 10 min, provider `updated_at`, SHA-256 hex of the binding cookie value, nonce, and the redirect URI used.
- The discovery document is kept for 10 minutes, so that starting many sign-ins does not flood the provider.
- A failed lookup is recorded as `auth.oidc.authorize`. Otherwise there is no audit entry.

```bash
curl -sS -c cookies.txt https://gantry.example/api/v4/auth/oidc/entra/authorize
# then open api_response.authorize_url in the same browser/cookie jar
```

#### `GET /api/v4/auth/oidc/callback`
#### `GET /api/v4/auth/sso/callback`
Both routes use the same handler, `oidc_callback`.

**Auth:** **Unauthenticated.** Requires a valid single-use `state` and the matching `gantry_oidc_binding` cookie.
**Purpose:** Completes the OIDC login. It exchanges the code, verifies the ID token, maps groups to roles and clearance, provisions or updates the user, and issues a Gantry session.

**Query parameters**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `code` | string | yes (unless `error`) | — | Trimmed. |
| `state` | string | yes (unless `error`) | — | Trimmed. |
| `error` | string | no | — | If present, the login fails immediately. |
| `error_description` | string | no | — | Logged only. Control characters removed; first 128 characters kept. |

**Headers read:** `Cookie` (`gantry_oidc_binding`), `Accept` (JSON if it contains `application/json`), `X-Forwarded-Proto`.

**Response**
- If `Accept` contains `application/json`: 200 no-store, `api_response` = `{authenticated:true, provider_id, username, name, email, is_admin, roles, classification}`.
- Otherwise: 302 with `Location: /` and `Cache-Control: no-store`, empty body.
- If it fails and `Accept` contains `text/html`, as a browser sends: 302 to `/?sso_error=no_account` instead of a 403, or `/?sso_error=failed` instead of any other error.
- Both successful forms set two cookies:
  - `Set-Cookie: gantry_session=<token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=<session_duration_secs>[; Secure]`
  - `Set-Cookie: gantry_oidc_binding=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0[; Secure]`

**Errors**

| Status | Message |
|---|---|
| 401 | `"OIDC authentication failed"`. Covers every protocol, crypto and IdP failure, including IdP `error`, missing state or code, invalid, expired or reused state, provider disabled or changed since authorise, binding cookie missing or mismatched, missing nonce, discovery failure or issuer mismatch, invalid endpoint URLs, token exchange network or HTTP error, bad token JSON, missing `id_token`, JWKS fetch failure, and ID token validation failure. |
| 403 | `"Linked user account no longer exists"` |
| 403 | `"Account is disabled"` |
| 403 | `"User account is not linked to this SSO identity and just-in-time provisioning is disabled"` |
| 403 | `"SSO username collides with an existing local account; automatic linking is prohibited"` |
| 408 | `"Request timed out"`, if discovery, token exchange and JWKS together exceed the 15 s `/api/v4/auth/` budget |

**Behaviour notes:**
1. **State.** The state row is deleted with `DELETE … RETURNING`, so it is consumed even if later checks fail. It must be unexpired, and the provider must still exist, be enabled, and have the same `updated_at`.
2. **Binding.** SHA-256 hex of the cookie value is compared in constant time with the stored hash.
3. **Discovery.** Used only if `token_endpoint` or `jwks_uri` is missing. Fetches `<issuer>/.well-known/openid-configuration` (10 s timeout, 512 KiB cap). The discovered `issuer` must equal the configured issuer, or match the Entra `common`/`organizations` → `{tenantid}` template.
4. **Token exchange.** POST form `grant_type=authorization_code`, `code`, `redirect_uri` (the one stored with the state), `client_id`, `code_verifier`, and `client_secret` from `std::env::var(client_secret_env)` if the name is allowed and the value is non-empty. Response capped at 512 KiB. The HTTP client does not follow redirects and has a 15 s timeout.
5. **ID token.** JWKS fetched with a 10 s timeout and 1 MiB cap; it must contain keys.
   - Allowed algorithms: RS256/384/512, PS256/384/512, ES256 (P-256), ES384 (P-384), EdDSA (Ed25519). `none` and `HS*` are rejected.
   - Keys are matched on `kid`, or on any `use=sig` key if the token has no `kid`.
   - `exp` and `nbf` are checked with 30 s leeway. `exp`, `sub` and `iss` are required.
   - `iss` must match exactly, or match the Entra tenant template using `tid` when `allowed_tenant_ids` is configured.
   - `aud` must contain `client_id`. `azp` must equal `client_id` when there are multiple audiences, or whenever `azp` is present.
   - `nonce` is required and compared in constant time.
6. **Identity.**
   - Username: `preferred_username`, then `upn`, then `email`, then `sub`. Lowercased; characters outside `[a-z0-9._@-]` become `_`; at most 64 characters; `_` trimmed. If the result is empty, `oidc_<16 hex of sha256(sub)>`.
   - Email: `email`, then `upn`, then `preferred_username`.
   - Display name: `name`, then username.
   - Groups: the union of `group_claim`, `groups` and `roles`. A string claim is split on commas and spaces.
7. **Mapping.** Roles are deduplicated and sorted. If there are none, `["user"]`. `is_admin` is true if a role equals `admin` or `administrator` (case-insensitive). Clearance is the highest-ranked mapped clearance, otherwise the marking scheme's unrestricted level, then normalised (falling back to the default on error).
8. **Account resolution.** Only the durable `(provider_id, issuer, subject)` binding is used. There is no automatic linking by username or email.
   - **Linked user.** `name` and `groups` are always overwritten. `email` is updated if non-empty. `roles` and `is_admin` are updated only if `role_mappings` is non-empty. `classification` is updated only if `clearance_mappings` is non-empty. `last_login` is set.
   - **Unlinked identity.** JIT must be enabled. The username must not exist and must not be `admin`. The new user gets a random unusable Argon2 password, and the identity binding is stored.
9. **Audit.** Failures log `auth.oidc.callback` (actor `anonymous`, outcome `failure`) with a `reason` such as `invalid_or_expired_state`, `state_missing_browser_binding_hash`, `missing_browser_binding_cookie`, `mismatched_browser_binding_cookie`, `discovery_failed`, `discovered_issuer_mismatch`, `invalid_token_endpoint`, `invalid_jwks_uri`, `token_exchange_network_error`, `token_response_read_error`, `token_response_json_error`, `token_exchange_rejected`, `missing_id_token`, `jwks_fetch_failed` or `id_token_validation_failed`. Account outcomes log `auth.oidc.login`: failure reasons `linked_user_missing`, `account_disabled`, `jit_provisioning_disabled`, `local_account_collision_blocked`; success detail `{issuer, subject, is_admin, roles, classification}`.

---

### AD/LDAP directory configuration

### Model: `DirectoryConfig` (`transfer.rs:791`)

All fields have serde defaults.

| Field | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | |
| `protocol` | string | `"ldaps"` | PUT accepts only `ldaps` or `ldap_starttls` (trimmed and lowercased). |
| `host` | string | `""` | Required if `enabled`. |
| `port` | u16 | `636` | Not validated. |
| `bind_dn` | string | `""` | Trimmed. |
| `bind_password_env` | string \| null | null | Environment variable name. Trimmed; empty becomes null. No namespace restriction. |
| `base_dn` | string | `""` | Trimmed. |
| `user_filter` | string | `"(objectClass=person)"` | Trimmed. |
| `group_filter` | string | `"(objectClass=group)"` | Trimmed. |
| `role_mappings` | map\<string, string[]\> | `{}` | Not validated. |
| `clearance_mappings` | map\<string, string\> | `{}` | Not validated. |
| `sync_interval_mins` | u32 | `15` | Clamped to 1..=1440. |
| `updated_at` | RFC 3339 | now | Overwritten on PUT. |

There is a single row with ID `default`. No LDAP sync implementation in `gantry-server` or `gantry-core` reads this configuration; it is stored and returned only.

#### `GET /api/v4/auth/directory`
**Auth:** `AdminUser`.
**Purpose:** Returns the directory configuration.
**Response:** `api_response` = `DirectoryConfig`, or the defaults above if none has been saved.

#### `PUT /api/v4/auth/directory`
**Auth:** `AdminUser`.
**Purpose:** Saves the directory configuration. Plaintext LDAP is rejected.
**Request body:** `DirectoryConfig`.
**Response:** `api_response` = the stored `DirectoryConfig`.

**Errors (400)**
- `"Directory protocol must be 'ldaps' or 'ldap_starttls' (plaintext LDAP is not permitted)"`
- `"Directory synchronization is not available. Use an OpenID Connect provider, which can map directory groups to roles and clearances"` when `enabled` is `true`

**Behaviour notes:** Audit action `directory.save`, target `default`, detail `{enabled, protocol, host, port, base_dn, sync_interval_mins}`.

---

## 12. System, audit log, SIEM sinks, health and metrics

Source: `crates/gantry-server/src/routes/system.rs`.

### 12.0 Section conventions (system, users, worker)

- **Envelope.** JSON endpoints under `/api/v4/*` and `/api/v1/*` wrap results in `{ "api_response": …, "api_error_message": "", "api_server_version": "<crate version>", "api_status_code": 200 }`. Errors use `{ "api_response": null, "api_error_message": "<text>", "api_server_version": …, "api_status_code": <status> }`. For any 5xx error, `api_error_message` is replaced with `Internal server error` and the real error is only logged on the server (`crates/gantry-server/src/error.rs:54-66`).
- **Not enveloped.** `GET /healthz`, `GET /readyz`, `GET /metrics` and `GET /api/v1/service/file/{sha256}` return raw bodies.
- **Extractor rejections.** Axum's own extractors (`Json`, `Query`, `Path`, body limit) reject bad input before the handler runs. Their responses are Axum's default plain-text responses, not the Gantry envelope. For example, a missing required JSON field, a body that is not valid JSON, a missing `Content-Type: application/json` header, or a missing required query parameter. No custom rejection handler is registered in `crates/gantry-server/src`.
- **Trailing slashes** are normalised. `/api/v4/user/list` and `/api/v4/user/list/` resolve to the same route (`crates/gantry-server/src/lib.rs:311-313`).
- **Body limit.** The default is 1 MiB. `GET` and `PUT /api/v1/service/file/{sha256}` allow up to 100 MiB (`MAX_BODY_SIZE_BYTES`, `lib.rs:46-48`; `routes/mod.rs:429-434`).
- **Request timeout.** Paths starting `/api/v4/auth/` or `/api/v4/user/` have 15 s. All other `/api/` paths have 120 s, except `/api/v4/ws/`, which has none. `/healthz`, `/readyz` and `/metrics` have no timeout. A timeout returns status 408 in the envelope with message `Request timed out` (`lib.rs:195-216`).
- **Rate limiting.** The limit is `GANTRY_API_RATE_LIMIT_RPM` requests per minute (default `600`; `0` disables it), counted per peer IP. It applies to `/api/*` (excluding `/api/v4/ws/*`), `/metrics` and `/readyz`, but not to `/healthz`. When exceeded, the response is 429 `API rate limit exceeded ({limit} req/min); retry after {n}s`, with headers `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0`, `X-RateLimit-Reset` and `Retry-After`. Successful responses that were rate-limit checked also carry the three `X-RateLimit-*` headers (`lib.rs:89-131, 217-228`).
- **CSRF check.** It applies to non-GET/HEAD/OPTIONS requests that carry a `gantry_session` cookie, or to any such request in `--no-auth` mode, unless one of these explicit tokens is present:
  - `Authorization: Bearer <token>`
  - both `X-User` and `X-Apikey`
  - `X-Service-Key` on `/api/v1/service/*`

  In that case any `Origin` header must match the `Host` (`http://` or `https://`) or a `GANTRY_CORS_ORIGINS` entry. Errors (403):
  - `Cross-origin state-changing request rejected by CSRF protection`
  - `Malformed Origin header rejected by CSRF protection`

  A request with no `Origin` header is not rejected (`lib.rs:133-192`).

#### Authentication extractors referenced below

| Extractor | Accepts | Failure responses |
|---|---|---|
| `AuthUser` | In `--no-auth` mode it always succeeds as the `admin` user, or a built-in fallback administrator if no `admin` row exists. Otherwise it checks, in this order:<br>1. `X-User` and `X-Apikey`<br>2. `Authorization: Bearer <apikey>`<br>3. the `gantry_session` cookie (active user only)<br>If either `X-User` or `X-Apikey` is present, or an `Authorization` header is present, the cookie is never used. API keys need ACL `R` for GET/HEAD/OPTIONS and `W` for every other method. `E` or `C` satisfies either. | 401: `Invalid X-User / X-Apikey credentials`<br>401: `Invalid Authorization credential`<br>401: `X-Service-Key cannot be used for user authentication`<br>401: `User account is disabled`<br>401: `Authentication required`<br>403: `API key '{name}' lacks required '{R\|W}' ACL for {METHOD} requests` |
| `CallerAuth` | Same as `AuthUser`, plus principal metadata. `is_effective_admin()` is `user.is_admin` and, when authenticated by API key, the key has ACL `E` or `C`. | Same as `AuthUser` |
| `AdminUser` | `AuthUser`, then `user.is_admin == true`. When authenticated by API key, the key must also have `E` or `C`. | Same as `AuthUser`, plus 403 `Administrator privileges required` and 403 `API key lacks required 'E' (extended/admin) ACL` |
| `WorkerAuth` | In `--no-auth` mode it always succeeds. Otherwise:<br>1. `X-Service-Key` equal to `GANTRY_SERVICE_API_KEY` (constant-time compare)<br>2. `Authorization: Bearer <token>` where the token equals `GANTRY_SERVICE_API_KEY`, or else passes `AdminUser` as an API key<br>3. `X-User` and `X-Apikey` passing `AdminUser`<br>The session cookie is never accepted. | 401: `Invalid X-Service-Key credential`. This also occurs when `GANTRY_SERVICE_API_KEY` is unset and the header is sent. `AdminUser` errors for the Bearer or X-User paths.<br>401: `Worker endpoints require explicit X-Service-Key, Authorization: Bearer, or X-User/X-Apikey credentials` |

**MFA and password policy.** `GANTRY_REQUIRE_MFA` is not checked by any endpoint in this section. It is only enforced in `routes/transfers.rs:2249`, and no MFA step-up applies here. `GANTRY_ISM_PASSWORD_POLICY` is enforced on password set and change in `POST /api/v4/user/{username}`.

---

### Health and metrics

#### `GET /healthz`
**Auth:** None.
**Purpose:** Liveness probe.
**Path parameters / Query parameters / Request body:** None.
**Response:** Raw JSON, not enveloped. Always status 200: `{ "status": "ok", "version": "<crate version>" }`.
**Errors:** None generated by the handler.
**Behaviour notes:** Not rate limited and has no timeout. Performs no datastore access.

```bash
curl -fsS https://gantry.example/healthz
```

#### `GET /readyz`
**Auth:** None.
**Purpose:** Readiness probe. Checks that the SQLite datastore answers a ping and that the filestore root directory exists.
**Path parameters / Query parameters / Request body:** None.
**Response:** Raw JSON, not enveloped.
- 200: `{ "status": "ready", "version": "…", "datastore": "ok", "filestore": "ok" }`
- 503: `{ "status": "not_ready", "version": "…", "datastore": "ok"|"error", "filestore": "ok"|"error" }`

**Errors:** 503 as above. 429 from the rate limiter (enveloped).
**Behaviour notes:** Subject to API rate limiting (`lib.rs:93-96`).

```bash
curl -fsS -o /dev/null -w '%{http_code}\n' https://gantry.example/readyz
```

#### `GET /metrics`
**Auth:** `AdminUser`, unless `GANTRY_METRICS_PUBLIC=true` (CLI flag `--metrics-public`, default `false`) or `--no-auth` is active. In those two cases no authentication is performed.
**Purpose:** Prometheus scrape endpoint.
**Path parameters / Query parameters / Request body:** None.
**Response:** Raw body, status 200, `Content-Type: text/plain; version=0.0.4; charset=utf-8`. Every metric is preceded by `# HELP` and `# TYPE` lines:

| Metric | Type | Labels | Source |
|---|---|---|---|
| `gantry_uptime_seconds` | gauge | none | Engine uptime |
| `gantry_storage_bytes` | gauge | none | Filestore total bytes (cached 30 s) |
| `gantry_queue_depth` | gauge | none | Analysis pipeline queue depth |
| `gantry_active_submissions` | gauge | none | Currently executing submissions |
| `gantry_external_queue_depth` | gauge | none | External worker tasks queued or awaiting completion (`ExternalTaskQueue::queue_depth` = in-flight map size) |
| `gantry_live_ws_subscribers` | gauge | none | Live WebSocket event subscribers |
| `gantry_audit_write_failures_total` | counter | none | Audit log entries that could not be written since start-up |
| `gantry_records_total` | gauge | `collection` = `submissions`, `files`, `results`, `errors`, `alerts`, `workflows`, `services`, `heuristics`, `signatures`, `badlist`, `safelist`, `users`, `sessions`, `ontologies` | Row counts per table |
| `gantry_icap_requests_total` | counter | none | ICAP requests handled |
| `gantry_icap_outcomes_total` | counter | `outcome` = `clean`, `sanitised`, `disallowed`, `error` | ICAP outcomes |
| `gantry_siem_sink_events_total` | counter | `sink_id`, `kind`, `status` = `sent`, `error`, `dropped`, `withheld` | Per configured sink. Label values have `\` and `"` escaped. |
| `gantry_mde_local_configured` | gauge | none | `1` if `GANTRY_MDE_LOCAL_CMD` is set |
| `gantry_mde_local_healthy` | gauge | none | `1` if the local Defender health probe passed (probe result cached 30 s) |
| `gantry_mde_cloud_configured` | gauge | none | `1` if `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID` and `GANTRY_MDE_CLIENT_SECRET` are all set |
| `gantry_siem_sink_events_waiting` | gauge | `sink_id` | Events that wait to be delivered again |
| `gantry_mde_indicator_sinks_total` | gauge | none | Count of **enabled** `mde_indicators` sinks |

**Errors:**
- 401 and 403 (enveloped) from `AdminUser` when the endpoint is not public.
- 500 `Internal server error` if the count task fails.
- 429 from the rate limiter.

**Behaviour notes:** Rate limited. When public, sink IDs and kinds are visible without authentication.

```bash
# Admin-only (default)
curl -fsS -H "Authorization: Bearer $GANTRY_ADMIN_E_APIKEY" https://gantry.example/metrics
# Public (GANTRY_METRICS_PUBLIC=true)
curl -fsS https://gantry.example/metrics
```

---

### System status and configuration

#### `GET /api/v4/system/status`
**Auth:** `CallerAuth`, so any authenticated user. The response shape depends on `is_effective_admin()`.
**Purpose:** Server status, service summary and record counts.
**Path parameters / Query parameters / Request body:** None.
**Response:** `api_response`, which differs for administrators and other users.

*Effective administrator:*

| Key | Type | Notes |
|---|---|---|
| `status` | string | Always `"online"` |
| `version` | string | Server version |
| `uptime_secs` | integer | |
| `sandbox_mode` | string | `"disabled (in-process)"`, `"out-of-process (seccomp-bpf + setrlimit + cleared-env)"` (Linux x86_64/aarch64) or `"out-of-process (setrlimit + cleared-env)"` |
| `seccomp_supported` | bool | |
| `audit_write_failures` | integer | Audit log entries that could not be written since start-up |
| `audit_log_works` | bool | Whether the newest entry could be written |
| `metrics` | object | `{ active_submissions, external_queue_depth, live_subscribers, active_submission_channels }` |
| `services_summary` | array | `{ name, stage, category, enabled, version, is_external, runs, errors, avg_ms }` |
| `queue_depth` | integer | |
| `storage_bytes` | integer | Cached 30 s |
| `counts` | object | `SystemCounts`: `submissions, files, results, errors, alerts, workflows, services, heuristics, signatures, badlist, safelist, users, sessions, ontologies` |

*Non-administrator:* `{ status, version, uptime_secs, services_summary, counts }`.
- `services_summary` entries omit `runs`, `errors` and `avg_ms`.
- `counts` comes from `system_counts_for_clearance`, which counts only records whose classification the caller can access when markings enforcement is on.
- `users` and `sessions` are forced to `0`.

`stage` is one of `FILTER`, `EXTRACT`, `CORE`, `SECONDARY`, `POST`.

**Errors:** Standard `AuthUser` errors. 500 `Internal server error`.

#### `GET /api/v4/system/icap`
**Auth:** `AuthUser`.
**Purpose:** ICAP gateway status and counters.
**Response:** `IcapStatus`:

| Key | Type |
|---|---|
| `enabled` | bool |
| `bind` | string or null |
| `requests_total` | integer |
| `clean_count` | integer |
| `sanitised_count` | integer |
| `disallowed_count` | integer |
| `errors_count` | integer |
| `default_policy` | string |

**Errors:** Standard `AuthUser` errors.

#### `GET /api/v4/system/mde`
**Auth:** `AdminUser`.
**Purpose:** Status of the three Microsoft Defender for Endpoint layers: local engine, cloud reputation configuration, and indicator push sinks.
**Response:**

| Key | Type | Notes |
|---|---|---|
| `local` | object | `MdeLocalHealth`: `configured` (bool), `command` (string or null), `healthy` (bool), `licensed`, `real_time_protection_enabled` (bool or null), `engine_version`, `definitions_version`, `definitions_status`, `definitions_updated`, `error` (string or null). All defaults when `GANTRY_MDE_LOCAL_CMD` is unset. The probe is cached 30 s. |
| `cloud` | object | `MdeCloudStatus`: `configured` (bool), `api_url` (string; `GANTRY_MDE_API_URL` or `https://au.api.security.microsoft.com`), `tenant_id_hint` (string or null). The hint is the first 4 and last 4 characters of the tenant ID joined by `…`, or `"configured"` if the ID is 8 characters or fewer. Secrets are never returned. |
| `indicator_sinks_count` | integer | All `mde_indicators` sinks |
| `indicator_sinks_enabled` | integer | Enabled `mde_indicators` sinks |

**Errors:** Standard `AdminUser` errors.

#### `GET /api/v4/system/classification`
**Auth:** `AuthUser`.
**Purpose:** Active classification (marking) scheme, enriched for the console.
**Response:**

| Key | Type | Notes |
|---|---|---|
| `enforce` | bool | |
| `unrestricted` | string | e.g. `TLP:CLEAR` under the `tlp` preset |
| `restricted` | string | |
| `dynamic_groups` | bool | |
| `levels` | array | Each entry: `lvl` (int), `name`, `short_name`, `aliases` (string[]), `description`, `is_hidden`, `outbound_blocked` (Gantry looks nothing with this marking up with outside services), `css` (`{ color, banner?, text? }`, where `color` is one of `default`, `primary`, `secondary`, `success`, `info`, `warning`, `error`), `styles` (`{ color: <hex>, banner, text }`) |
| `levels_map` | object | Maps every level `name`, `short_name` and alias to its `lvl` |
| `required` | array | `RequiredDef`: `name`, `short_name`, `aliases`, `description`, `require_lvl`, `is_required_group`, `is_hidden` |
| `groups` | array | `GroupDef`: `name`, `short_name`, `aliases`, `auto_select`, `solitary_display_name`, `description`, `is_hidden` |
| `subgroups` | array | `SubgroupDef`: `name`, `short_name`, `aliases`, `auto_select`, `require_group`, `limited_to_group`, `description`, `is_hidden` |

**Errors:** Standard `AuthUser` errors.

#### `GET /api/v4/help/configuration`
**Auth:** `AuthUser`.
**Purpose:** System configuration and UI constants.
**Response:**

| Key | Type | Notes |
|---|---|---|
| `version` | string | |
| `no_auth` | bool | |
| `alert_threshold` | integer | |
| `max_file_size` | integer | Engine config |
| `default_ttl` | integer | `default_submission_ttl_days` |
| `default_max_depth` | integer | `default_max_extraction_depth` |
| `default_max_extracted` | integer | |
| `stages` | string[] | `["FILTER","EXTRACT","CORE","SECONDARY","POST"]` |
| `verdict_thresholds` | object | Fixed values `{ safe: -1, info: 0, suspicious: 100, malicious: 500, highly_malicious: 1000 }` |
| `classification` | object | Same payload as `GET /api/v4/system/classification` |

**Errors:** Standard `AuthUser` errors.

---

### Security audit log

Audit entries are append-only and SHA-256 hash-chained. Each `entry_hash` is computed over `prev_hash`, `ts`, `actor`, `action`, `target`, `outcome` and `detail_json`, each prefixed with its 8-byte big-endian length. The genesis `prev_hash` is 64 zeros.

**`AuditLogEntry` object:**

| Key | Type | Notes |
|---|---|---|
| `id` | integer | |
| `ts` | RFC 3339 datetime | |
| `ts_raw` | string | Timestamp exactly as stored and hashed |
| `actor` | string | |
| `action` | string | |
| `target` | string | |
| `outcome` | string | |
| `detail` | object | Parsed detail JSON |
| `detail_json_raw` | string | Detail JSON exactly as stored and hashed |
| `prev_hash` | string | |
| `entry_hash` | string | |

#### `GET /api/v4/system/audit`
**Auth:** `AuditReader`: an administrator, or a user with the `auditor` role and the highest clearance, because entries can name files of any classification.
**Purpose:** Page through the audit log, newest first.
**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `limit` | u64 | No | `100` | Clamped to 1–500 |
| `offset` | u64 | No | `0` | |
| `action` | string | No | none | Exact match. A trailing `*` gives a prefix match (SQL `LIKE 'prefix%'`). Blank is ignored. |

**Response:** `{ items: AuditLogEntry[], total, limit, offset }`. `total` is the count matching the filter.

**What was changed.** When an existing setting is saved, `detail.changes` has each field that is different: `{ "pdf.javascript": { "from": "sanitise", "to": "allow" } }`. For a new one, `detail.created` is `true`. That is so for services, signatures, workflows, CDR, DLP and transfer policies, gatekeeper profiles, connectors, single sign-on providers, and users. Values of secrets, DLP patterns, and dirty words are `[hidden]`. Long values are cut after 200 characters, and an entry lists up to 60 fields (`more_changes` says how many are left).
**Errors:** 401, or 403 `Administrator or auditor role required` or `The audit log can name files of any classification, so reading it needs {marking} clearance`. Axum 400 (plain text) for a non-numeric `limit` or `offset`.

#### `GET /api/v4/system/audit/verify`
**Auth:** `AuditReader`: an administrator, or a user with the `auditor` role and the highest clearance, because entries can name files of any classification.
**Purpose:** Walk the whole hash chain and report integrity.
**Response:**

| Key | Type | Notes |
|---|---|---|
| `valid` | bool | |
| `total_entries` | integer | |
| `verified_entries` | integer | Entries verified before the first break |
| `head_hash` | string | Last verified `entry_hash`, or the genesis hash |
| `first_broken_id` | integer or null | |
| `error` | string or null | `Hash chain link broken at audit entry id={id}: prev_hash mismatch (expected …, found …)` or `Audit entry tampered at id={id}: entry_hash mismatch (expected …, found …)` |
| `public_key_pem` | string | Server Ed25519 SPKI public key |
| `key_id` | string | 16-hex-character key identifier |

**Errors:** 401, or 403 `Administrator or auditor role required` or `The audit log can name files of any classification, so reading it needs {marking} clearance`. 500 `Internal server error`.

#### `GET /api/v4/system/audit/export`
**Auth:** `AuditReader`: an administrator, or a user with the `auditor` role and the highest clearance, because entries can name files of any classification.
**Purpose:** Export audit entries in ascending `id` order as JSON or CSV text, with chain verification status and an optional Ed25519 signature.
**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `format` | string | No | `json` | `json` or `csv`. Trimmed and case-insensitive. |
| `sign` | bool | No | `false` | `true` or `false` |
| `action` | string | No | none | Exact match, or prefix match with a trailing `*` |
| `from` | string | No | none | RFC 3339. Inclusive lower bound on `ts`. Blank is ignored. |
| `to` | string | No | none | RFC 3339. Inclusive upper bound on `ts`. Blank is ignored. |
| `limit` | u64 | No | `10000` | Clamped to 1–50 000 |
| `after_id` | i64 | No | `0` | Only entries with a higher `id`. Use `next_after_id` from an export that was cut short. |

**Response:** The export is returned **inside the envelope**. There is no file download and no `Content-Disposition` header. `api_response` contains:

| Key | Type | Notes |
|---|---|---|
| `format` | string | `json` or `csv` |
| `content_type` | string | `application/json` or `text/csv` (describes `payload` only) |
| `chain_verification` | object | `{ valid, total_entries, verified_entries, head_hash, first_broken_id, error }` for the whole chain |
| `count` | integer | Entries exported |
| `truncated` | bool | `true` if more entries match than `limit` allowed. The oldest come first, so the newest are missing. |
| `next_after_id` | integer or null | When `truncated`, the `after_id` that continues the export |
| `payload` | string | See below |
| `signature` | object or null | When `sign=true`: `{ algorithm: "Ed25519", key_id, public_key_pem, signature_b64 }`. The signature covers the exact UTF-8 bytes of `payload`. |

The `payload` string takes one of two forms:
- **JSON:** `{"exported_at": <RFC 3339>, "chain_valid": bool, "head_hash": "…", "total_exported": n, "truncated": bool, "next_after_id": id or null, "entries": [AuditLogEntry…]}`
- **CSV:** header `id,ts,actor,action,target,outcome,prev_hash,entry_hash,detail_json`, then one row per entry.
  - `ts` and `detail_json` use the raw stored strings.
  - Fields beginning with `=`, `+`, `-`, `@`, tab or CR get a leading `'` to neutralise spreadsheet formula injection.
  - Fields containing `,`, `"`, LF or CR, or starting with `'`, are double-quoted with `"` doubled.

**Errors:**
- 400 `Invalid 'format' parameter; expected 'json' or 'csv'`
- 400 `Invalid 'from' timestamp; expected RFC 3339 format`
- 400 `Invalid 'to' timestamp; expected RFC 3339 format`
- Axum 400 (plain text) for a non-boolean `sign` or non-numeric `limit`
- 500 `Internal server error`

**Behaviour notes:**
- Appends audit entry `system.audit.export` (actor = admin username, target = format, outcome `success`, detail `{count, signed, chain_valid}`) after building the export, so the new entry is not included in it.
- Date and action filtering happens in memory after reading the whole table.

```bash
curl -fsS -H "X-User: admin" -H "X-Apikey: $ADMIN_E_KEY" \
  "https://gantry.example/api/v4/system/audit/export?format=csv&sign=true&from=2026-12-01T00:00:00Z" \
  | tee export.json | jq -r '.api_response.payload' > audit.csv
jq -r '.api_response.signature.signature_b64' export.json
```

---

### SIEM output sinks

**`SinkStatus` object** (returned by list, create and the metrics source):

| Key | Type | Notes |
|---|---|---|
| `id` | string | |
| `name` | string | |
| `kind` | string | `cef_syslog`, `splunk_hec`, `sentinel_webhook`, `elastic_ecs`, `generic_webhook` or `mde_indicators` |
| `target` | string | Display summary with no secrets (see below) |
| `min_score` | integer | |
| `audit_events` | bool | Whether audit log entries are sent too |
| `enabled` | bool | |
| `sent_count` | u64 | In-memory counter |
| `error_count` | u64 | In-memory counter |
| `dropped_count` | u64 | In-memory counter |
| `retried_count` | u64 | In-memory counter |
| `dead_letter_count` | u64 | In-memory counter |
| `withheld_count` | u64 | In-memory counter: events not sent because their marking may not leave Gantry |
| `waiting_count` | u64 | Events that could not be delivered and are waiting to be sent again |
| `last_sent` | datetime or null | |
| `last_error` | string or null | |

`target` takes these forms:
- `cef_syslog`: `{protocol}://{host}:{port}`
- `splunk_hec`: URL, plus ` (index={index})` when an index is set
- `sentinel_webhook` and `generic_webhook`: URL
- `elastic_ecs`: `{url}/{index}`, `{url}/{index} + {path}`, `{path}`, or `unconfigured/{index}`
- `mde_indicators`: `{api_url} ({action})`

In every case URLs have their userinfo, fragment and query removed. A removed query is shown as `?<redacted>`.

#### `GET /api/v4/system/sinks`
**Auth:** `AdminUser`.
**Purpose:** List configured sinks and their delivery counters.
**Response:** `SinkStatus[]`.
**Errors:** Standard `AdminUser` errors.

#### `POST /api/v4/system/sinks`
**Auth:** `AdminUser`.
**Purpose:** Create a sink, or replace an existing one with the same `id`.
**Request body — common fields:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `id` | string | No | Generated `sink-<12 hex>` | Trimmed. An existing ID **replaces** that sink: the old worker is cancelled and counters reset. |
| `name` | string | **Yes** | — | Trimmed and must not be empty |
| `kind` | string | **Yes** | — | Trimmed and case-insensitive. One of the six kinds below. |
| `target` | string | No | — | Shorthand for host or URL, depending on kind |
| `min_score` | i32 | No | `0`, or `500` for `mde_indicators` | Events with a score below this are not delivered. |
| `audit_events` | bool | No | `false` | Also send audit log entries, whatever `min_score` is and without file names. Not for `mde_indicators`. See [Configuration](CONFIGURATION.md). |
| `enabled` | bool | No | `true` | |

**Kind `cef_syslog`** — RFC 5424 syslog carrying ArcSight CEF.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `host` | string | One of `host` or `target` | — | Takes precedence over `target` |
| `port` | u16 | No | `514` (or the port parsed from `target`) | Must be 1–65535 |
| `protocol` | string | No | `udp` (or the scheme parsed from `target`) | Exactly `udp`, `tcp` or `tls` (lower case; other values are rejected by serde) |
| `target` | string | — | — | `[udp\|tcp\|tls]://host[:port]`. No scheme means UDP; no port means 514; IPv6 brackets are stripped. |
| `ca_cert_pem` | string | Required when `protocol` is `tls` | — | PEM CA bundle |
| `tls_server_name` | string | No | `host` | SNI override |

The host must not contain control characters, whitespace, `/`, `\`, `@`, `?` or `#`. It is also checked by the sink URL validator described below.

**Kind `splunk_hec`** — delivers to `POST {url}/services/collector/event`.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `url` | string | One of `url` or `target` | — | Validated |
| `hec_token` | string | No | Falls back to `bearer_token` | Redacted in responses |
| `index` | string | No | — | |
| `sourcetype` | string | No | `gantry:security` at delivery | |
| `source` | string | No | `gantry` at delivery | |

**Kind `sentinel_webhook`** — Microsoft Sentinel or Azure Monitor HTTPS JSON webhook.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `url` | string | One of `url` or `target` | — | Validated |
| `bearer_token` | string | No | — | Redacted |

**Kind `elastic_ecs`** — ECS NDJSON file and/or Elasticsearch/OpenSearch `_bulk`.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `url` | string | At least one of `url`, `ndjson_path` or `target` | — | Validated |
| `ndjson_path` | string | (as above) | — | See path rules below |
| `target` | string | (as above) | — | Used only when both `url` and `ndjson_path` are absent. `http://` or `https://` means URL; anything else means NDJSON path. |
| `index` | string | No | `logs-gantry.triage-default` | |
| `api_key` | string | No | — | Redacted |

`ndjson_path` rules:
- Must not be empty and must not contain NUL or `..` components.
- A bare file name resolves to `{data_dir}/sinks/{name}`. Other relative paths resolve under `data_dir`. Absolute paths are accepted only if they lie inside `data_dir`, where `data_dir` is the parent of the filestore root.
- The file name must end in `.ndjson`, `.jsonl` or `.log`, and must not start with `gantry.db`.
- The nearest existing ancestor directory, after canonicalisation, must be inside `data_dir`.
- The target must not be an existing symlink.

**Kind `generic_webhook`** — JSON `POST` of the sink event.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `url` | string | One of `url` or `target` | — | Validated |
| `secret_header` | string | No | — | `"Header-Name: value"` sends that header. A value with no colon is sent as `X-Gantry-Secret: <value>`. Redacted. |

**Kind `mde_indicators`** — pushes Microsoft Defender for Endpoint threat indicators. Only files that analysis found malicious are pushed. A transfer that a reviewer rejects, or a file that a rebuild policy does not allow, is not, and neither is a file on the safelist or one whose alert was marked as not malicious.

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `tenant_id` | string | **Yes** | — | |
| `client_id` | string | **Yes** | — | |
| `client_secret` | string | No | — | Inline secret. Redacted as `[REDACTED]` in any redacted config. |
| `client_secret_env` | string | No | `GANTRY_MDE_CLIENT_SECRET` | Must start with `GANTRY_MDE_`, be at most 64 characters, and contain only `A-Z`, `0-9` and `_` |
| `api_url` | string | No | `url`, then `target`, then `https://au.api.security.microsoft.com` | Validated |
| `token_url` | string | No | — | Validated. If no inline `client_secret` is given, it must be `https://` with host `login.microsoftonline.com`, `login.microsoftonline.us`, `login.chinacloudapi.cn` or `login.microsoftonline.de`, and no userinfo or backslash. |
| `action` | string | No | `Block` | `Audit`, `Warn`, `Block` or `BlockAndRemediate`. Case-insensitive; `_`, `-` and whitespace are ignored. |
| `expiration_days` | u32 | No | `90` | Clamped to 1–3650 |

Unknown body fields are ignored.

**Sink URL validator** (`validate_sink_url`, `crates/gantry-core/src/sinks.rs:3786`). Applied to every URL, and to `cef_syslog` hosts through a synthetic URL. It rejects:
- empty URLs, or URLs containing control or whitespace characters;
- schemes other than `http` and `https`;
- a backslash in the authority;
- a host with a trailing dot;
- cloud metadata hostnames;
- these IP ranges:
  - 0/8
  - 100.64/10
  - 169.254/16
  - 192.0.0/24, 192.0.2/24, 192.88.99/24
  - 198.18/15, 198.51.100/24
  - 203.0.113/24
  - 224/4 and above
  - IPv6 unspecified and IPv4-mapped addresses, among others

RFC 1918 private and loopback IPv4 addresses are not blocked by this check.

**Response:** `SinkStatus` for the new or replaced sink.
**Errors** (all 400 unless noted):
- `Sink 'name' is required`
- `Unsupported sink kind '{kind}'; expected cef_syslog, splunk_hec, sentinel_webhook, elastic_ecs, generic_webhook, or mde_indicators`
- `cef_syslog`:
  - `cef_syslog sink requires 'host' (or 'target')`
  - `Invalid cef_syslog target '{t}'; expected [udp|tcp|tls]://host:port`
  - `cef_syslog sink requires non-empty host and port between 1 and 65535`
  - `cef_syslog host contains forbidden characters`
  - `cef_syslog with protocol 'tls' requires 'ca_cert_pem'`
- URL kinds:
  - `splunk_hec sink requires 'url' or 'target'`
  - `sentinel_webhook sink requires 'url' or 'target'`
  - `generic_webhook sink requires 'url' or 'target'`
  - `elastic_ecs sink requires 'url', 'ndjson_path', or 'target'`
- `elastic_ecs` path:
  - `elastic_ecs ndjson_path cannot be empty or contain NUL bytes`
  - `elastic_ecs ndjson_path must not contain '..' path traversal components`
  - `Invalid ndjson_path filename`
  - `elastic_ecs ndjson_path must end with '.ndjson', '.jsonl', or '.log'`
  - `elastic_ecs ndjson_path cannot target the SQLite database`
  - `Invalid ndjson_path parent directory`
  - `Invalid ndjson_path directory`
  - `elastic_ecs ndjson_path must reside inside Gantry's data directory ({dir})`
  - `elastic_ecs ndjson_path must not target a symlink`
- `mde_indicators`:
  - `mde_indicators sink requires 'tenant_id'`
  - `mde_indicators sink requires 'client_id'`
  - `Invalid MDE indicator action '{raw}'; expected Audit, Warn, Block, or BlockAndRemediate`
  - `mde_indicators client_secret_env must be an allowlisted GANTRY_MDE_* variable name`
  - `mde_indicators token_url must use https:// when reading secrets from the environment`
  - `mde_indicators token_url authority must not contain userinfo or backslashes`
  - `mde_indicators token_url host '{host}' is not an approved Microsoft Entra ID endpoint`
- URL validator:
  - `SIEM sink URL must not be empty or contain control/whitespace characters`
  - `SIEM sink URL must use 'https://' or 'http://' scheme`
  - `SIEM sink URL authority must not contain backslashes`
  - `invalid SIEM sink URL: {e}`
  - `SIEM sink URL is missing a valid host`
  - `SIEM sink host '{h}' is blocked (trailing dot not permitted)`
  - `SIEM sink host '{h}' is blocked (cloud metadata / link-local address)`
  - `SIEM sink host '{h}' is blocked (cloud metadata / non-global special-purpose IP)`
- 500 if the data directory cannot be resolved
- Axum 422 or 400 (plain text) for a missing `name` or `kind`, wrong types, or an invalid `protocol` value

**Behaviour notes:**
- The sink is persisted to SQLite `siem_sinks`. A persistence failure is only logged and the request still succeeds.
- Appends audit entry `siem.sink.add` (target = sink ID, outcome `success`, detail `{name, kind, target}`). `target` here is the redacted display string.

```bash
curl -fsS -X POST https://gantry.example/api/v4/system/sinks \
  -H "Authorization: Bearer $ADMIN_E_KEY" -H "Content-Type: application/json" \
  -d '{"name":"SOC syslog","kind":"cef_syslog","host":"siem.corp.example","port":6514,
       "protocol":"tls","ca_cert_pem":"-----BEGIN CERTIFICATE-----\n…","min_score":500}'

curl -fsS -X POST https://gantry.example/api/v4/system/sinks \
  -H "Authorization: Bearer $ADMIN_E_KEY" -H "Content-Type: application/json" \
  -d '{"name":"Defender","kind":"mde_indicators","tenant_id":"<tenant>","client_id":"<app-id>",
       "client_secret_env":"GANTRY_MDE_CLIENT_SECRET","action":"Block","min_score":500}'
```

#### `DELETE /api/v4/system/sinks/{id}`
**Auth:** `AdminUser`.
**Purpose:** Remove a sink from memory and SQLite, and stop its worker.
**Path parameters:**

| Name | Type | Required | Notes |
|---|---|---|---|
| `id` | string | Yes | Exact sink ID |

**Response:** `{ "success": true }`.
**Errors:** 404 `Sink '{id}' not found`. Returned only if the ID was in neither memory nor SQLite.
**Behaviour notes:** Appends audit entry `siem.sink.delete` (target = ID, detail `{}`).

#### `POST /api/v4/system/sinks/{id}/test`
**Auth:** `AdminUser`.
**Purpose:** Send a synthetic test event directly to the sink.
**Path parameters:** `id` (string, required).
**Request body:** None.
**Response:** Status 200 in both cases:
- Success: `{ "success": true, "message": "Successfully delivered test event to {name} ({target})" }`
- Delivery failure: `{ "success": false, "message": "<core error text>" }`. The message carries the core error prefix, for example `internal error: …` or `invalid input: …`.

**Errors:** 404 `sink '{id}' not found` (lower-case "sink"; only checks sinks held in memory).
**Behaviour notes:**
- The event has `event_type` `sink_test`, score 100 and classification `TLP:CLEAR`.
- It is sent directly, bypassing the `enabled` and `min_score` checks.
- Updates `sent_count` or `error_count` and `last_sent` or `last_error`.
- No audit entry is written.

#### `GET /api/v4/system/sinks/{id}/dlq`
**Auth:** `AdminUser`.
**Purpose:** Inspect events dead-lettered in SQLite for a sink.
**Path parameters:** `id` (string, required).
**Response:** `{ sink_id, total, entries }`.
- `total` is the total number of dead-letter rows for the sink.
- `entries` holds up to 200 rows, the least tried first and then the oldest. Each row: `{ id, sink_id, event_id, event_type, event_json (string, the full serialised sink event), attempts, last_error, created_at, updated_at }`.

**Errors:** 404 `Sink '{id}' not found` if the sink is not registered in memory. 500 `Internal server error`.
**Behaviour notes:** No audit entry is written.

#### `POST /api/v4/system/sinks/{id}/dlq/replay`
**Auth:** `AdminUser`.
**Purpose:** Deliver up to 200 undelivered events now. Gantry also does this by itself: see [Configuration](CONFIGURATION.md#15-siem-and-telemetry-output-sinks).
**Path parameters:** `id` (string, required).
**Request body:** None.
**Response:** `SiemDlqReplaySummary`: `{ sink_id, attempted, succeeded, failed, withdrawn, remaining }`. `remaining` is the row count after the replay. `withdrawn` counts Defender indicators that were deleted unsent, because the file has been cleared since or was never a detection.
**Errors:**
- 404 `SIEM sink '{id}' not found`
- 400 `DLQ replay failed: {core error}`, e.g. `DLQ replay failed: invalid input: SIEM DLQ replay requires a persistent datastore`

**Behaviour notes:**
- Delivered rows are deleted. Failed or corrupt rows record the error and stay in the queue.
- Stops after three failures in a row.
- Delivery calls the delivery function directly, without checking `enabled` or `min_score`.
- Appends audit entry `siem.dlq.replay` with outcome `success`, `partial` or `failure`. Detail is `{attempted, succeeded, failed, remaining}`.

---

---

## 13. External service worker API

---

### External service worker API (`/api/v1/service/*`)

All worker endpoints use `WorkerAuth`. Task grants ("leases") are held in server process memory with a 900 s lifetime. They are not persisted and are pruned on access.

**Worker task object (`ExternalTask`):**

| Key | Type | Notes |
|---|---|---|
| `task_id` | string | UUID v4 |
| `sid` | string | Submission ID |
| `sha256` | string | File to analyse |
| `file_name` | string | |
| `file_type` | string | |
| `service_name` | string | |
| `depth` | u32 | |
| `max_depth` | u32 | |
| `deep_scan` | bool | |
| `service_params` | object | |
| `temp_data` | object | |
| `created` | datetime | |

#### `PUT /api/v1/service/register`
**Auth:** `WorkerAuth`.
**Purpose:** Register or update an external service manifest (`ServiceSpec`).
**Request body (`ServiceSpec`):**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | **Yes** | — | Trimmed. Must not be empty; at most 128 bytes; no control characters. |
| `version` | string | **Yes** | — | |
| `description` | string | No | `""` | |
| `category` | string | No | `Static Analysis` | |
| `stage` | string | No | `CORE` | `FILTER`, `EXTRACT`, `CORE`, `SECONDARY` or `POST` |
| `enabled` | bool | No | `true` | Ignored when the service already exists |
| `is_external` | bool | No | — | Always forced to `true` |
| `accepts` | string | No | `.*` | Must be a valid regular expression |
| `rejects` | string or null | No | null | Must be a valid regular expression |
| `timeout` | u64 | No | `60` | Clamped to 5–300 s. This is how long the dispatcher waits for a result. |
| `disable_cache` | bool | No | `false` | |
| `default_result_classification` | string | No | `TLP:CLEAR` | Normalised; blank becomes the unrestricted marking |
| `submission_params` | array | No | `[]` | `{ name, type (alias param_type): "str"\|"int"\|"bool"\|"list", default, value, list, hide }` |
| `config` | object | No | `{}` | |
| `heuristics` | array | No | `[]` | `Heuristic`: `heur_id` (required, non-empty), `name`, `description`, `filetype` (default `*`), `score`, `max_score`, `signature_score_map`, `attack_id`, `classification`, `service_name` (forced to the service name), `stats` |
| `stats` | object | No | — | `{ runs, errors, avg_ms, last_run }` |

**Response:** The stored `ServiceSpec`, with every `config` value replaced by `"[REDACTED]"`.
**Errors** (all 400 unless noted):
- `External service manifest must include a non-empty 'name'`
- `external service name must be non-empty, <= 128 bytes, and contain no control characters`
- `cannot register external worker using built-in native service name '{n}'`
- `external service name '{n}' conflicts case-insensitively with existing service '{m}'`
- `invalid 'accepts' regex pattern: '{p}'`
- `invalid 'rejects' regex pattern: '{p}'`
- `invalid default_result_classification '{c}': {e}`
- `external service heuristic must include a non-empty 'heur_id'`
- `cannot overwrite built-in native heuristic '{id}'`
- `cannot overwrite heuristic '{id}' owned by service '{svc}'`
- Axum 422 (missing `version` or `name`)
- `WorkerAuth` errors

**Behaviour notes:**
- On re-registration, these administrator-controlled fields are preserved: `enabled`, `default_result_classification`, `stage`, `accepts`, `rejects`, `timeout`, `disable_cache`, `config`, `stats`, and parameter `value`s.
- Existing heuristics owned by the same service keep `score`, `max_score`, `stats` and a non-empty `signature_score_map`.
- A new service is enabled by default.

```bash
curl -fsS -X PUT https://gantry.example/api/v1/service/register \
  -H "X-Service-Key: $GANTRY_SERVICE_API_KEY" -H "Content-Type: application/json" \
  -d '{"name":"MyScanner","version":"1.0.0","stage":"CORE","accepts":"^executable/","timeout":120}'
```

#### `GET /api/v1/service/task`
#### `POST /api/v1/service/task/poll`
**Auth:** `WorkerAuth`.
**Purpose:** Long-poll for the next queued task for a service. Both routes use the same handler. For `POST`, the parameters are still read from the **query string** and the body is ignored.
**Query parameters:**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `service` | string | **Yes** | — | Trimmed registered external service name |
| `timeout` | u64 | No | `5` | Seconds to wait. Capped at 30. `0` returns immediately. |

**Response:** `ExternalTask`, or `null` (as `api_response`) if no task arrived within the timeout.
**Errors:**
- 400 `Query parameter 'service' is required` (blank value only; a missing parameter gives Axum's plain-text 400)
- 400 `External service '{svc}' is not registered`
- 403 `Service '{svc}' is not an enabled external service`
- `WorkerAuth` errors

**Behaviour notes:**
- A returned task is removed from the queue and a 900 s lease is recorded for its `task_id`. The lease allows download of `sha256` and upload of artefacts.
- The dispatcher waits `timeout` seconds (from the service spec, 5–300) for completion. After that it cancels the task and records a `SERVICE_BUSY` error. A late completion then returns `accepted: false`.
- Tasks are not re-queued if a worker dies.

```bash
curl -fsS -G https://gantry.example/api/v1/service/task \
  -H "X-Service-Key: $GANTRY_SERVICE_API_KEY" \
  --data-urlencode service=MyScanner --data-urlencode timeout=30
```

#### `GET /api/v1/service/file/{sha256}`
**Auth:** `WorkerAuth`.
**Purpose:** Download a file blob for an active task.
**Path parameters:** `sha256`: 64 hexadecimal characters, case-insensitive, trimmed.
**Headers:** `X-Task-Id` (optional but recommended).
- With `X-Task-Id`: the digest must be that lease's input `sha256` or an artefact uploaded under it.
- Without `X-Task-Id`: any active lease covering the digest is enough. In `--no-auth` mode, a digest uploaded without a lease is also allowed.

**Response:** Raw bytes, status 200, `Content-Type: application/octet-stream`. Not enveloped.
**Errors:**
- 400 `Invalid SHA-256 digest: '{sha256}'`
- 403 `Restricted classification files cannot be exported to external workers`
- 403 `File is not authorized for any active external worker task`
- 404 `File blob '{sha}' not found`

**Behaviour notes:**
- Restricted files are always refused, under the active preset's egress rule.
- Audit actions, all with actor `external_worker`:
  - `worker.file.download`: outcome `success`, detail `{task_id, bytes}`
  - `worker.file.download.denied`: outcome `denied`, detail `{reason: "restricted_classification", classification}` or `{reason: "no_active_task_grant", task_id}`

```bash
curl -fsS -o sample.bin -H "X-Service-Key: $GANTRY_SERVICE_API_KEY" -H "X-Task-Id: $TASK_ID" \
  https://gantry.example/api/v1/service/file/$SHA256
```

#### `PUT /api/v1/service/file/{sha256}`
**Auth:** `WorkerAuth`.
**Purpose:** Upload an extracted or supplementary artefact for an active task.
**Path parameters:** `sha256`: 64 hexadecimal characters. It must equal the SHA-256 of the body.
**Headers:** `X-Task-Id` (recommended).
**Request body:** Raw bytes, up to 100 MiB. Any content type is accepted.
**Response:** `{ "sha256": "<lower-case hex>", "size": <bytes>, "success": true }`.
**Errors:**
- 400 `Invalid SHA-256 digest: '{sha256}'`
- 400 `Uploaded content SHA-256 ({actual}) does not match path ({sha})`
- 403 `Task '{tid}' is not an active external worker task`
- 403 `Uploading worker artifacts requires an active in-flight external task`
- 429 `External task exceeded maximum uploaded file count (64)`
- 413 `External task exceeded maximum uploaded artifact byte budget` (128 MiB total per task)
- Axum 413 if the body exceeds 100 MiB

**Behaviour notes:**
- Each task may upload at most 64 distinct digests and 128 MiB in total. Re-uploading the same digest does not count again.
- Without `X-Task-Id`, the upload is charged to an arbitrary active lease.
- In `--no-auth` mode with no lease, up to 512 digests are tracked for 900 s.
- The blob is stored and identified. Its `FileInfo` row is saved with the unrestricted classification and `expiry_ts` set to now plus `default_submission_ttl_days`, clamped to 1–30 days.
- No audit entry is written.

```bash
SHA=$(sha256sum out.bin | cut -d' ' -f1)
curl -fsS -X PUT --data-binary @out.bin -H "X-Service-Key: $GANTRY_SERVICE_API_KEY" \
  -H "X-Task-Id: $TASK_ID" https://gantry.example/api/v1/service/file/$SHA
```

#### `POST /api/v1/service/task`
**Auth:** `WorkerAuth`.
**Purpose:** Submit the result, or an error, for a task.
**Request body (`ExternalTaskResult`):**

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `task_id` | string | **Yes** | — | Trimmed; must not be empty |
| `service_name` | string | **Yes** | — | Must match the task's service |
| `service_version` | string | No | null | If not empty, overrides the spec version on the stored result |
| `service_tool_version` | string | No | null | |
| `classification` | string | No | null | Normalised; blank means none |
| `sections` | `ResultSection[]` | No | `[]` | At most 256 in total, nesting depth at most 16. Each section's classification is normalised. |
| `extracted` | `ExtractedFile[]` | No | `[]` | At most 256 |
| `supplementary` | `ExtractedFile[]` | No | `[]` | At most 256 |
| `drop_file` | bool | No | `false` | |
| `temp_submission_data` | object | No | `{}` | |
| `error` | object | No | null | `{ error_type, message (required), recoverable (default false) }`. `error_type` is one of `UNKNOWN`, `EXCEPTION` (default), `MAX_DEPTH_REACHED`, `MAX_FILES_REACHED`, `MAX_RETRY_REACHED`, `SERVICE_BUSY`, `SERVICE_DOWN`, `TASK_PREEMPTED`. When present, the task is recorded as failed and the result content is ignored. |

`ResultSection` fields:
- `title_text` (required)
- `body` (string or null)
- `body_format`: one of `TEXT` (default), `MEMORY_DUMP`, `GRAPH_DATA`, `URL`, `JSON`, `KEY_VALUE`, `PROCESS_TREE`, `TABLE`, `IMAGE`, `MULTI`, `ORDERED_KEY_VALUE`, `TIMELINE`, `DIVIDER`, `HEX`, `SANDBOX`
- `body_config`
- `classification` (default `TLP:CLEAR`)
- `depth`
- `heuristic`: `{ heur_id, name, score, signatures: {name: count}, attack_ids, description }`
- `tags`: `{type: [values]}`
- `safelisted_tags`
- `auto_collapse`
- `promote_to`
- `subsections`

`ExtractedFile` fields: `name` (required; must not be blank; at most 512 bytes; no NUL), `sha256` (required, 64 hexadecimal characters), `description`, `classification` (default `TLP:CLEAR`), `is_section_image`, `parent_relation` (default `EXTRACTED`).

**Response:** `{ "accepted": bool }`. `false` means the task is unknown, expired or already cancelled.
**Errors** (all 400 unless noted):
- `External task result must include 'task_id'`
- `Invalid extracted/supplementary SHA-256 digest: '{v}'`
- `Extracted/supplementary file name must be non-empty, <= 512 bytes, and contain no NUL bytes`
- `Referenced extracted/supplementary blob '{sha}' does not exist in filestore`
- 403 `External worker results cannot reference restricted classification files`
- 403 `External worker results cannot reference classified files not uploaded for this task` (when markings are enforced, for an above-unrestricted file that is neither the task input nor uploaded under the lease)
- `task '{id}' belongs to service '{expected}', not '{given}'`
- `external service '{name}' is disabled or unregistered` (the task is also cancelled)
- `external task result exceeds maximum extracted/supplementary file count (256)`
- `invalid external task classification '{c}': {e}`
- `external task result section nesting exceeds maximum depth of 16`
- `external task result exceeds maximum section count of 256`
- `invalid section classification '{c}': {e}`

**Behaviour notes:** The lease is released only when `accepted` is `true`. Otherwise it expires after 900 s.

```bash
curl -fsS -X POST https://gantry.example/api/v1/service/task \
  -H "X-Service-Key: $GANTRY_SERVICE_API_KEY" -H "Content-Type: application/json" \
  -d '{"task_id":"'"$TASK_ID"'","service_name":"MyScanner","service_version":"1.0.1",
       "sections":[{"title_text":"Packer detected","body":"UPX 3.96","heuristic":{"heur_id":"MYSCANNER.1","name":"Packed","score":100}}],
       "extracted":[{"name":"unpacked.exe","sha256":"'"$SHA"'"}]}'
# Failure:
curl -fsS -X POST https://gantry.example/api/v1/service/task \
  -H "X-Service-Key: $GANTRY_SERVICE_API_KEY" -H "Content-Type: application/json" \
  -d '{"task_id":"'"$TASK_ID"'","service_name":"MyScanner","error":{"error_type":"EXCEPTION","message":"parser crashed","recoverable":true}}'
```

---

## 14. MCP server, WebSockets and OpenAPI

### Shared behaviour for these endpoints

These routes sit behind the same server-wide middleware as the rest of the API (`crates/gantry-server/src/lib.rs`):

- **Body limit:** the default is 1 MiB (`DEFAULT_API_BODY_LIMIT_BYTES`, lib.rs:48). `/api/v4/mcp` does not raise it (routes/mod.rs:436).
- **Request timeout:** 120 s for `/api/*` paths. WebSocket paths (`/api/v4/ws/*`) have no timeout (lib.rs:197-206). A timeout returns HTTP 408 with the standard envelope and the message `"Request timed out"`.
- **Rate limit:** limiting is per peer IP and applies only when `api_rate_limit_rpm > 0`. It covers `/api/*`, except `/api/v4/ws/*`, plus `/metrics` and `/readyz` (lib.rs:92-96). Over the limit you get HTTP 429 with `x-ratelimit-limit`, `x-ratelimit-remaining: 0`, `x-ratelimit-reset` and `retry-after`.
- **CSRF check:** this applies to mutating methods (anything except GET, HEAD and OPTIONS) that use a `gantry_session` cookie or no-auth mode *and* carry no explicit token. An explicit token means a non-empty `Authorization: Bearer`, an `X-User` + `X-Apikey` pair, or `X-Service-Key` on `/api/v1/service/*`. For those requests, any `Origin` header must equal `http://<Host>` or `https://<Host>`, or appear in `GANTRY_CORS_ORIGINS`. Otherwise you get 403 `"Cross-origin state-changing request rejected by CSRF protection"`, or 403 `"Malformed Origin header rejected by CSRF protection"` (lib.rs:130-191). A missing `Origin` header passes.
- **Trailing slash:** a trailing slash is trimmed before routing (lib.rs:311-313).

---

### MCP: `POST /api/v4/mcp`

#### `POST /api/v4/mcp`

**Auth:** `CallerAuth` (mcp.rs:80). This is the same chain as `AuthUser` (auth.rs:164-271):
- **No-auth mode:** the caller is the `admin` user from the database, or a built-in fallback admin, with no API-key ACLs, so every check passes.
- **`X-User` + `X-Apikey`:** if either header is present, both must be valid. The cookie is never used as a fallback.
- **`Authorization: Bearer <apikey>`:** if the header is present, it must be valid. The cookie is never used as a fallback.
- **`X-Service-Key`:** rejected on this endpoint with 401.
- **`gantry_session` cookie:** the user must be active.

Because the method is POST, **an API key must hold `W`, `E` or `C`**, or the request fails with 403 `"API key '<name>' lacks required 'W' ACL for POST requests"` (auth.rs:101-113). This happens before the JSON-RPC body is read. Cookie sessions and no-auth callers have no ACL restriction (`api_key_acls = None`).

Each tool then has its own ACL check (`enforce_mcp_tool_acl`, mcp.rs:398-443):

| Tool group | Requirement | Failure text (returned as a tool error) |
|---|---|---|
| `list_sinks`, `add_badlist`, `add_safelist` | `caller.is_effective_admin()`: `user.is_admin` and, if using an API key, `E` or `C` | `Administrator privileges (and 'E' API key ACL) required for MCP tool '<tool>'` |
| `submit_content`, `triage_alert` | `caller.allows_acl("W")`: always true for cookie or no-auth; for API keys, `W`, `E` or `C` | `API key lacks required 'W' ACL for MCP tool '<tool>'` |
| The other 18 tools | `caller.allows_acl("R")`: for API keys, `R`, `E` or `C` | `API key lacks required 'R' ACL for MCP tool '<tool>'` |

`W` does not imply `R` (`acl_allows`, auth.rs:78-87). For API keys, then:
- The read tools need `R`+`W`, or `E` or `C`.
- A key with only `R` is rejected at the HTTP layer.

**Purpose:** a built-in Model Context Protocol server using JSON-RPC 2.0 over a single HTTP POST. There is no streaming and no SSE.

**Request body:** `Content-Type: application/json`. It is deserialised into `JsonRpcRequest` (mcp.rs:32-41):

| Name | Type | Required | Default | Notes |
|---|---|---|---|---|
| `jsonrpc` | string | No | none | If present, it must be exactly `"2.0"`, otherwise you get error -32600. If absent, the request is accepted. |
| `id` | string, integer (i64 or u64) or null | No | `null` | Objects, arrays and floats fail to deserialise (comment at mcp.rs:21-22). The id is echoed back; a missing id is echoed as `null`. |
| `method` | string | Yes | none | See the method table. |
| `params` | any JSON | No | none | Must be an object for `tools/call`. |

**Supported methods** (mcp.rs:89-123):

| Method | Result |
|---|---|
| `initialize` | `{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"gantry","version":"<API_SERVER_VERSION>"}}`. The version is `CARGO_PKG_VERSION`; the workspace version is `0.1.0` (Cargo.toml:14). `params` are ignored. There is no version negotiation. |
| `notifications/initialized` | `{}`. A response is still sent even though this is a notification. |
| `ping` | `{}` |
| `tools/list` | `{"tools":[ ...23 tool definitions... ]}`. Each definition has `name`, `description` and `inputSchema`. No pagination; `nextCursor` is never returned. |
| `tools/call` | `params.name` (string, required) and `params.arguments` (any; default `{}`). Returns an MCP tool result. |
| anything else | Error -32601 |

**JSON-RPC notifications:** requests without an `id` still receive a full response with `"id": null`. Other notifications, such as `notifications/cancelled`, get -32601.

**Batching:** not supported. The body must deserialise into the single-request struct. An array of request objects fails extraction, and axum's `Json` rejection is returned as plain text, not a JSON-RPC error. Quirk: serde's derived struct deserialiser also accepts a positional JSON array such as `["2.0", 1, "ping"]`. This follows from `#[derive(Deserialize)]` and is not an intentional feature.

**Response envelope:** these responses are not wrapped in `ApiEnvelope`. Every JSON-RPC outcome is HTTP 200.
- Success: `{"jsonrpc":"2.0","id":<id>,"result":<result>}` (mcp.rs:43-49).
- Error: `{"jsonrpc":"2.0","id":<id>,"error":{"code":<int>,"message":"<text>"}}` (mcp.rs:51-60). There is no `data` member.

**Tool result shape** (mcp.rs:62-75):
- Success: `{"content":[{"type":"text","text":"<pretty-printed JSON of the payload>"}],"isError":false}`
- Failure: `{"content":[{"type":"text","text":"<error message>"}],"isError":true}`

Tool failures are always a JSON-RPC **result** with `isError: true`, never a JSON-RPC error. This includes ACL denials, an unknown tool name, not-found errors and validation errors.

**Errors:**

| Where | HTTP | Code | Message |
|---|---|---|---|
| Auth extractor | 401 | none | Envelope. Message is one of `Invalid X-User / X-Apikey credentials`, `Invalid Authorization credential`, `X-Service-Key cannot be used for user authentication`, `User account is disabled` or `Authentication required`. |
| API key lacks W | 403 | none | Envelope: `API key '<name>' lacks required 'W' ACL for POST requests` |
| CSRF Origin | 403 | none | Envelope; see the shared behaviour section |
| Body not JSON, wrong Content-Type, over 1 MiB, or shape mismatch | axum `Json` rejection (plain text, not envelope, not JSON-RPC) | none | axum defaults: 415 for a missing or wrong content type, 400 for invalid syntax, 422 for a type or shape mismatch (such as a missing `method` or an object `id`), and 413 for over the limit. |
| `jsonrpc` present and not `"2.0"` | 200 | -32600 | `Invalid jsonrpc version; expected '2.0'` |
| Unknown method | 200 | -32601 | `Method not found: '<method>'` |
| `tools/call` without object `params` | 200 | -32602 | `Missing params object for tools/call` |
| `tools/call` without a string `params.name` | 200 | -32602 | `Missing 'name' in tools/call params` |

No -32700 parse error is ever produced: axum rejects malformed JSON before the handler runs.

**Behaviour notes:**
- If `arguments` is not an object, every argument lookup returns nothing. Required arguments then fail with "Missing required argument …".
- Integer arguments are read as `u64`. Negative, fractional or string values are silently replaced with the default.
- Results are filtered by classification using the caller's `user.classification` via `state.ensure_accessible`. When markings enforcement is off, everything is accessible.
- When an item is hidden by classification, the tool reports it as `"<Resource> '<id>' not found"`, so its existence is not revealed.

#### MCP tools (23)

Descriptions below are the exact `description` strings from `mcp_tool_definitions()` (mcp.rs:126-395). "ACL" refers to the per-tool group in the table above.

##### 1. `search_submissions`
**Description:** "Search Gantry submissions using Lucene query syntax (e.g. 'max_score:>=500 AND state:completed')."
**ACL:** R

| Arg | Type | Required | Default | Limits / notes |
|---|---|---|---|---|
| `query` | string | No | `"*"` | Lucene |
| `offset` | integer | No | 0 | Non-negative integer only |
| `rows` | integer | No | 20 | Capped at 200 (mcp.rs:462) |
| `sort` | string | No | none | e.g. `created desc` |

**Returns:** `SearchResult<Submission>` as `{items, total, offset, rows, facets?}`. `facets` is omitted when empty. Results are filtered to the caller's clearance.

##### 2. `search_alerts`
**Description:** "Search Gantry security alerts using Lucene query syntax (e.g. 'priority:CRITICAL OR labels:ransomware')."
**ACL:** R

Arguments are the same as `search_submissions`: `query` default `"*"`, `offset` default 0, `rows` default 20 and capped at 200, `sort` optional (e.g. `reporting_ts desc`).

**Returns:** `SearchResult<Alert>`, filtered by clearance.

##### 3. `get_submission`
**Description:** "Retrieve full hydrated details (submission, files, results, errors, file tree, summary) for a submission ID."
**ACL:** R

| Arg | Type | Required | Default | Notes |
|---|---|---|---|---|
| `sid` | string | Yes | none | Submission ID |

**Returns:** the object from `engine.build_submission_full(sid, Some(user.classification))`, which is the hydrated submission report.

**Errors:**
- `Missing required argument 'sid'`
- `Submission '<sid>' not found`: returned when the submission is missing, inaccessible, or the hydrated build returns nothing.

##### 4. `get_submission_summary`
**Description:** "Retrieve the executive summary (heuristics, MITRE ATT&CK matrix, and tags) for a submission ID."
**ACL:** R

Takes `sid` (string, required). **Returns:** `engine.build_submission_summary(...)`, scoped to the caller's classification. Errors are the same as `get_submission`.

##### 5. `get_file_info`
**Description:** "Retrieve metadata, hashes, entropy, and analysis results for a file by SHA-256."
**ACL:** R

| Arg | Type | Required | Notes |
|---|---|---|---|
| `sha256` | string | Yes | Trimmed and lower-cased |

**Returns:** `{"file_info": FileInfo, "results": [AnalysisResult...]}`. Results are filtered by clearance and redacted with `redact_analysis_result`.

**Side effect:** if the file's classification is restricted for egress, an audit entry `mcp.get_file_info.restricted` is written.

**Errors:** `File '<sha>' not found`.

##### 6. `hash_lookup`
**Description:** "Cross-collection lookup of a SHA-256, SHA-1, or MD5 hash across files, badlist, safelist, and submissions."
**ACL:** R

Takes `hash` (string, required). **Returns:** `HashSearchResult` as `{hash, sha256, files, badlist, safelist, submissions}`. Badlist and safelist `sources` are redacted to the caller's clearance (mcp.rs:586-591).

##### 7. `submit_content`
**Description:** "Submit raw text/script content for automated malware analysis through the Gantry service pipeline."
**ACL:** W

| Arg | Type | Required | Default | Notes |
|---|---|---|---|---|
| `content` | string | Yes | none | Submitted as UTF-8 bytes. Limited only by the 1 MiB request body. |
| `name` | string | No | `"snippet.txt"` | Filename hint |
| `description` | string | No | `""` | |
| `classification` | string | No | The caller's default marking, or else the lowest | Must be one that the caller is cleared for |
| `wait` | boolean | No | false | If true, waits up to 30 s for completion |
| `generate_alert` | boolean | No | false | |

**Returns:** a `Submission` object.
- With `wait: true`, it is the completed submission. If the wait times out or errors, the original just-created submission is returned instead (mcp.rs:628-636).
- The submitter is the caller's username.

##### 8. `triage_alert`
**Description:** "Update an alert's triage status, priority, labels, verdict vote, or claim ownership."
**ACL:** W

| Arg | Type | Required | Values / notes |
|---|---|---|---|
| `alert_id` | string | Yes | |
| `status` | string | No | `MALICIOUS`, `NON-MALICIOUS`, `ASSESS`, `TRIAGED`. `TRIAGE` is also accepted as a serde alias. Case-sensitive. |
| `priority` | string | No | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (case-sensitive) |
| `labels` | array of strings | No | Appended. Values are trimmed, empty values ignored, duplicates skipped. |
| `verdict` | string | No | `malicious` or `non_malicious`, case-insensitive; `non-malicious` is also accepted. A user's vote moves between the two lists. |
| `claim_ownership` | boolean | No | If true, `owner` is set to the caller |

**Returns:** the full updated `Alert`.

**Side effects:**
- An `AlertEvent` (`entity_type: "user"`) is appended on every call, even when nothing changed.
- The alert is saved.
- `LiveEvent::AlertUpdated` is published to `/api/v4/ws/events`.
- No audit-log entry is written.

**Errors:**
- `Alert '<id>' not found`: missing or inaccessible.
- The serde error text for a bad `status` or `priority`.
- `Invalid verdict '<v>'`.

##### 9. `list_services`
**Description:** "List all configured Gantry analysis services, their stages, enabled status, and runtime stats."
**ACL:** R

No arguments. **Returns:** an array of service specs. For callers who are not effective admins, each spec passes through `redact_service_spec_for_caller(spec, false)` (mcp.rs:719-729).

##### 10. `search_signatures`
**Description:** "Search YARA and detection signatures using Lucene syntax (e.g. 'status:DEPLOYED AND name:*EICAR*')."
**ACL:** R

| Arg | Type | Default | Limits |
|---|---|---|---|
| `query` | string | `"*"` | |
| `offset` | integer | 0 | |
| `rows` | integer | 25 | Capped at 200 |

There is no `sort` argument; `None` is passed. **Returns:** `SearchResult<Signature>`, filtered by clearance.

##### 11. `add_badlist`
**Description:** "Add a file hash (sha256/sha1/md5) or IOC tag to the Gantry badlist."
**ACL:** effective admin. This is checked twice: mcp.rs:400 and mcp.rs:1082.

| Arg | Type | Required | Notes |
|---|---|---|---|
| `sha256`, `sha1`, `md5` | string | One of the entry selectors | Trimmed and lower-cased |
| `tag_type`, `tag_value` | string | Both needed for a tag entry | Trimmed |
| `reason` | string | No | Default `"Added via MCP"` |
| `signature_name` | string | Not in schema | Accepted by the handler; creates a `signature` entry (mcp.rs:1120) |
| `classification` | string | Not in schema | Default is the unrestricted marking. Normalised, and the caller must be able to access it (mcp.rs:1179-1184). |

**Entry type precedence:** a tag (both tag fields present), then `signature_name`, then hashes. If none are present, the error is `Provide sha256/sha1/md5, tag_type+tag_value, or signature_name`.

**Upsert behaviour:** the upsert is atomic. On an existing entry:
- The entry type must match, otherwise `Cannot merge badlist entry with mismatched entry_type`.
- A new user source is added, up to 64 sources (`MAX_MCP_LIST_SOURCES`).
- The classification is raised to the maximum of the existing and new values.
- `enabled` is set to true and `updated` is refreshed.
- An inaccessible existing entry gives `Badlist entry '<id>' not found`.

An audit entry `mcp.badlist.upsert` is written.

**Returns:** `{"id": "<id>", "hash": "<id>", "success": true}`.

##### 12. `add_safelist`
**Description:** "Add a file hash (sha256/sha1/md5), IOC tag, or signature name to the Gantry safelist."
**ACL:** effective admin

Arguments are as for `add_badlist`. `signature_name` is in the schema here; `classification` is accepted but not in the schema.

The merge rules are the same, with messages saying "safelist". The audit entry is `mcp.safelist.upsert`. **Returns:** `{id, hash, success: true}`.

##### 13. `disarm_file`
**Description:** "Run Content Disarm & Reconstruction (CDR) on an ingested file by SHA-256 to neutralize active threats (VBA macros, PDF JavaScript/OpenAction, HTML/SVG scripts, external links) and return the CdrReport."
**ACL:** R

| Arg | Type | Required | Notes |
|---|---|---|---|
| `sha256` | string | Yes | |
| `filename` | string | No | Format hint. `name` is accepted as an undocumented alias (mcp.rs:762). |

**Returns:** `CdrReport` from `routes::file::run_file_cdr`. A restricted-classification file writes an audit entry `file.disarm.restricted`.

**Errors:**
- `File '<sha>' not found`: a classification Forbidden is mapped to this.
- `File blob '<sha>' not found`.

##### 14. `list_sinks`
**Description:** "List all configured SIEM/telemetry output sinks (CEF Syslog, Microsoft Sentinel, Elastic ECS, Webhooks) with delivery counters and status."
**ACL:** effective admin

No arguments. **Returns:** `engine.sinks().status()`, an array of sink status records.

##### 15. `list_cdr_policies`
**Description:** "List all configured Gantry CDR policies (built-in presets and custom policies) governing PDF, OOXML, HTML/SVG, Image, and Archive reconstruction."
**ACL:** R

No arguments. **Returns:** an array of `routes::cdr::policy_to_json(policy)` objects.

##### 16. `get_cdr_catalogue`
**Description:** "Retrieve the permanent immutable numeric CDR Item ID catalogue (1001..9006) covering PDF, OOXML, HTML/SVG, Image, Archive, and System findings."
**ACL:** R

No arguments. **Returns:** `gantry_models::cdr_catalogue()` serialised.

##### 17. `protect_file`
**Description:** "Run policy-driven Content Disarm & Reconstruction (CDR) on an ingested file by SHA-256 using a named policy (default 'default') and return the structured CdrAnalysisReport."
**ACL:** R

| Arg | Type | Required | Default | Notes |
|---|---|---|---|---|
| `sha256` | string | Yes | none | Trimmed and lower-cased |
| `policy` | string | No | `"default"` | Trimmed and lower-cased |
| `filename` | string | No | Derived | `name` is an undocumented alias (mcp.rs:801). |

**Default filename:** `<sha>.<ext>`, where the extension comes from `file_type`: pdf, html, svg, docx, xlsx, pptx, jpg, png or zip. If there is no match, it is plain `<sha>`.

If `file_type` is empty or `"unknown"`, the type is re-identified from the bytes. The file runs through `cdr_sandbox::protect_bytes_with_isolation`. A restricted file writes an audit entry `mcp.protect_file.restricted`.

**Returns:** `routes::cdr::report_to_json(&report)`. The sanitised bytes are **not** returned.

**Errors:**
- `CDR policy '<p>' not found`
- `File '<sha>' not found`
- `CDR protect task failed: …`

##### 18. `list_gatekeeper_profiles`
**Description:** "List all configured unified Gatekeeper workflow profiles (combining True-Type checks, Threat Score gates, Proactive DLP, Deep CDR + watermarking, and SBOM/CVE gates)."
**ACL:** R

No arguments. **Returns:** all profiles unchanged. There is no classification or admin redaction.

##### 19. `scan_dlp`
**Description:** "Run Gantry's pure-Rust Proactive DLP engine on an ingested file by SHA-256 (or raw text) to detect secrets, credit cards, IBANs, AU TFNs/Medicare, and US SSNs (returns masked findings only)."
**ACL:** R

| Arg | Type | Required | Default | Notes |
|---|---|---|---|---|
| `sha256` | string | One of `sha256` or `content` | none | Takes precedence over `content` |
| `content` | string | One of `sha256` or `content` | none | Scanned as `text/plain` |
| `filename` | string | No | `<sha>.bin` or `snippet.txt` | |
| `policy` | string | No | `"default"` | Lower-cased |

**Policy resolution:**
1. The stored DLP policy with that name, if one exists.
2. Otherwise `DlpPolicy::from_mode`, which maps `strict` and `redact` to presets and anything else to the default preset (gantry-services/src/dlp.rs:222-227).

A restricted file writes an audit entry `mcp.scan_dlp.restricted`.

**Returns:** the DLP report from `scan_bytes_dlp`.

**Errors:**
- `Provide either 'sha256' or 'content'`
- `File '<sha>' not found`
- `DLP scan task failed: …`

##### 20. `assess_sbom`
**Description:** "Extract a CycloneDX 1.5 Software Bill of Materials (SBOM) and run offline File-Based Vulnerability Assessment (CVE matching) on an ingested file by SHA-256."
**ACL:** R

| Arg | Type | Required | Default |
|---|---|---|---|
| `sha256` | string | Yes | none |
| `filename` | string | No | `<sha>.bin` |

The extra offline vulnerability database is loaded with `OfflineVulnDb::load_from_env_bundle()`. A restricted file writes an audit entry `mcp.assess_sbom.restricted`.

**Returns:** the SBOM and vulnerability report.

**Errors:**
- `Missing required 'sha256' argument`
- `File '<sha>' not found`
- `SBOM assessment task failed: …`

##### 21. `enrich_ioc`
**Description:** "Look up IP, domain, URL, or hash reputation against Gantry's local Badlist, SQLite intel cache, and optional MetaDefender Cloud v4 (with strict TLP:RED / TLP:AMBER+STRICT outbound blocking)."
**ACL:** R

| Arg | Type | Required | Default | Limits |
|---|---|---|---|---|
| `ioc_type` | string enum | Yes | none | `ip`, `domain`, `url` or `hash`, case-insensitive |
| `value` | string | Yes | none | Trimmed. Must be non-empty, at most 2048 characters and contain no control characters. `ip` must parse as an IP address. `domain` must not contain `/ ? #` or whitespace. `hash` must be 32, 40 or 64 hex characters (gatekeeper.rs:1288-1330). |
| `classification` | string | No | Unrestricted marking | An invalid value normalises to the *restricted* marking, which blocks the lookup. |

**Returns:** `IocReputationResult` as `{ioc_type, value, provider, detected_by, total_sources, verdict, categories, cached, raw_summary}`. `verdict` is one of `clean`, `suspicious`, `malicious`, `unknown` or `blocked_tlp`. A restricted or TLP:RED classification returns `provider: "tlp_guardrail"` and `verdict: "blocked_tlp"` without any network call.

##### 22. `list_directional_policies`
**Description:** "List all configured cross-domain directional transfer policies (one-way low-to-high, bi-directional controlled, external exchange)."
**ACL:** R

No arguments. **Returns:** the merged directional policies.

For callers whose `user.is_admin` is false, three fields are cleared: `decryption_passwords`, `dirty_words` and `blocked_caveats` (mcp.rs:1033-1039).

##### 23. `list_quarantine`
**Description:** "List held cross-domain transfer quarantine items visible to the authenticated user's clearance and role."
**ACL:** R

| Arg | Type | Default | Notes |
|---|---|---|---|
| `status` | string enum | none (all) | Schema values: `all`, `pending_review`, `approved_released`, `rejected`, `remediated`, `expired`. `all` or empty means no filter. The value is not validated server-side. |
| `limit` | integer | 50 | Capped at 200 |

**Returns:** an array of quarantine items, filtered *after* the database limit is applied. An item is shown only if all of these hold:
- the item's `classification` is accessible
- `target_classification` is accessible, or empty
- `highest_detected_marking` is accessible, or absent
- the caller can approve or audit, or is the submitter (case-insensitive)

#### MCP examples

**`initialize`**
```bash
curl -sS -X POST https://gantry.example/api/v4/mcp \
  -H 'Authorization: Bearer <apikey-with-W-or-E>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
```
```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"gantry","version":"0.1.0"}}}
```

**`tools/list`**
```bash
curl -sS -X POST https://gantry.example/api/v4/mcp \
  -H 'Authorization: Bearer <apikey>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```
This returns `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search_submissions","description":"…","inputSchema":{…}}, …23 entries…]}}`.

**`tools/call`**
```bash
curl -sS -X POST https://gantry.example/api/v4/mcp \
  -H 'X-User: analyst' -H 'X-Apikey: <key with R+W, or E>' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_alerts","arguments":{"query":"priority:CRITICAL","rows":5,"sort":"reporting_ts desc"}}}'
```
```json
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\n  \"items\": [ … ],\n  \"total\": 2,\n  \"offset\": 0,\n  \"rows\": 5\n}"}],"isError":false}}
```

---

### WebSockets

Both endpoints are plain `GET` routes with axum's `WebSocketUpgrade` extractor (routes/mod.rs:438-439).

#### Authentication and admission (both endpoints)

1. **`CallerAuth` extractor.** This uses the same chain as HTTP: no-auth mode, then `X-User` + `X-Apikey`, then `Authorization: Bearer`, then the `gantry_session` cookie. Because the method is GET, API keys need `R`, `E` or `C`.
   - There is **no query-string token** and no subprotocol token.
   - Browsers cannot set custom headers on `new WebSocket(...)`, so browser clients authenticate with the session cookie.
   - Failures return 401 or 403 with the standard envelope, before the upgrade.
2. **Origin check** (`validate_ws_origin`, ws.rs:182-192). If an `Origin` header is present, it must equal `http://<Host>` or `https://<Host>` (case-insensitive) or appear in `GANTRY_CORS_ORIGINS`. Otherwise the response is 403 `"Cross-origin WebSocket connection rejected"`. A missing `Origin` header, as with non-browser clients, is allowed.
3. **Credential binding** (`extract_ws_credential`, ws.rs:84-135). The credential is captured for later revalidation, in this precedence order: no-auth, then the `X-User`+`X-Apikey` pair, then Bearer, then cookie. If none is found, the response is 401 `"Unable to bind WebSocket credential for session revalidation"`. This is practically unreachable after step 1 succeeds.
4. **Submission lookup** (submission endpoint only). A missing or inaccessible submission returns 404 `"Submission '<sid>' not found"`.
5. **Connection limits** (`acquire_ws_guard`, ws.rs:57-82). Both return 429 with the envelope:
   - Global limit of 128 (`MAX_CONCURRENT_WS_CONNECTIONS`, state.rs:24): `"Maximum concurrent WebSocket connections reached"`.
   - Per-user limit of 16, keyed on the lower-cased username (`MAX_WS_CONNECTIONS_PER_USER`, ws.rs:22): `"Too many concurrent WebSocket connections for user (maximum 16)"`.
6. **Upgrade.** Non-upgrade requests are rejected by axum's `WebSocketUpgrade` extractor with axum's plain-text rejection, not the envelope.

#### Ongoing revalidation (both endpoints)

- On connect, every 5 s (`WS_REVALIDATE_INTERVAL`, ws.rs:24) and before forwarding each event, the server reloads the user from the bound credential (`revalidate_ws_user`, ws.rs:139-180).
- The socket is closed if any of these happen:
  - the session no longer exists
  - the user is inactive or missing
  - the API key no longer matches or lacks `R`, `E` or `C`
- Effective admin is re-derived each time:
  - session: `user.is_admin`
  - API key: `user.is_admin && acl_allows(acl,"E")`, where `C` also satisfies `E`
  - no-auth: always admin, using the live `admin` user record
- Clearance is the reloaded `user.classification`. Clearance changes take effect within 5 s.

#### Common transport behaviour

- **Server to client:** JSON text frames only, one event per frame.
- **Client to server:**
  - `Ping` gets a `Pong` with the same payload.
  - `Close`, end of stream or an error ends the loop.
  - Text, binary and pong frames are accepted and **ignored**. There are no client commands or subscriptions.
- **Pings:** the server does not send WebSocket pings. Liveness on `/ws/events` comes from application heartbeat events (below). The submission stream has no heartbeat.
- **Close frames:** every server-initiated close is `Message::Close(None)`, with **no close code or reason**. Clients see status 1005 (no status received).
- **Limits:**
  - No idle timeout; the HTTP 120 s timeout is skipped for `/api/v4/ws/*`.
  - Not rate-limited.
  - No explicit maximum message size is configured in `ws.rs`, so axum or tungstenite defaults apply (not set in code).
- **Lagging clients:** if a client falls behind the broadcast buffer, missed events are **silently dropped**. The buffer holds 512 events for the global channel and 256 per submission (gantry-store/src/events.rs:5-6); see `RecvError::Lagged => continue`.

#### `GET /api/v4/ws/submission/{sid}`

**Auth:** as described above.
**Purpose:** stream the real-time `SubmissionEvent` frames for one submission.

**Parameters:**

| Name | In | Type | Required | Notes |
|---|---|---|---|---|
| `sid` | path | string | Yes | Submission ID |

**Flow** (ws.rs:290-427):
1. The server subscribes to the submission channel *before* re-reading state, so a completion during connect is not missed.
2. If the submission's `state` is not `submitted` (that is, `completed` or `error`):
   - It sends one `completed` frame with the stored submission, if the user can still access it.
   - Then it closes.
3. Otherwise it sends a synthetic `start` frame, then forwards events as they arrive:
   - **`completed`:** if it is inaccessible to the live user, the socket closes *without* sending it. Otherwise it is sent, then the socket closes.
   - **`start`:** dropped only if the submission exists and is inaccessible.
   - **`result` and `error`:** dropped if the stored result or error record's classification is inaccessible. If the record is missing, the service's `default_result_classification` is checked instead, when markings are enforced. Also dropped if the file is inaccessible.
   - **`file_extracted`:** dropped if any of these is inaccessible: the service default classification, the child file or the parent file.
4. During the 5 s revalidation, the socket also closes if the submission's own classification becomes inaccessible.

**Message types.** `SubmissionEvent` is internally tagged with `"type"` in snake_case (gantry-models/src/events.rs:7-38):

| `type` | Fields |
|---|---|
| `start` | `sid` |
| `result` | `sid`, `sha256`, `service`, `score` (i32), `key` |
| `error` | `sid`, `sha256`, `service`, `key`, `message` |
| `file_extracted` | `sid`, `parent_sha256`, `sha256`, `name`, `service` |
| `completed` | `sid`, `submission` (a full `Submission` object) |

Example frames:
```json
{"type":"start","sid":"4XKZ…"}
{"type":"result","sid":"4XKZ…","sha256":"ab12…","service":"yara","score":500,"key":"ab12….yara.v1"}
{"type":"completed","sid":"4XKZ…","submission":{ … }}
```

**Errors (pre-upgrade):** 401/403 (auth or Origin), 404 (submission), 429 (limits). All use the envelope.

#### `GET /api/v4/ws/events`

**Auth:** as described above.
**Purpose:** the global live stream for the dashboard: submissions, alerts and heartbeats.
**Parameters:** none.

**Message types.** `LiveEvent` is adjacently tagged as `{"type": "...", "payload": ...}` (events.rs:41-49):

| `type` | `payload` | Filtering |
|---|---|---|
| `submission_created` | `Submission` | Sent only if `submission.classification` is accessible |
| `submission_completed` | `Submission` | Same |
| `alert_created` | `Alert` | Sent only if `alert.classification` is accessible |
| `alert_updated` | `Alert` | Same. Also published by MCP `triage_alert`, the alert routes, workflows and the alerter. |
| `heartbeat` | object | See below |

**Heartbeat frames:**
- **On connect** (ws.rs:457-485), one immediate heartbeat is sent:
  - Admin: `{timestamp (RFC 3339), uptime_secs, queue_depth, counts: SystemCounts | null}`
  - Non-admin: `{timestamp, uptime_secs, counts}`. Here `counts` is scoped to the user's clearance (`system_counts_for_clearance`), with `users` and `sessions` forced to 0, or null on error.
  - `SystemCounts` fields are `submissions, files, results, errors, alerts, workflows, services, heuristics, signatures, badlist, safelist, users, sessions, ontologies` (gantry-store/src/datastore.rs:88-103).
- **Periodic heartbeats** are broadcast by housekeeping every `heartbeat_interval_secs`. The default is 5 s (gantry-core/src/config.rs:39), and `main.rs` does not override it.
  - Payload (housekeeping.rs:251-267): `{timestamp, uptime_secs, active_submissions, external_queue_depth, queue_depth, live_subscribers}`.
  - Admins receive it unchanged.
  - Non-admins receive only `{timestamp, uptime_secs}` (ws.rs:571-590).

**Errors (pre-upgrade):** 401/403 (auth or Origin) and 429 (limits). All use the envelope.

#### Examples

```bash
# API key (header auth; no Origin header sent by websocat by default)
websocat -H 'Authorization: Bearer <apikey-with-R>' wss://gantry.example/api/v4/ws/events

# Single submission
websocat -H 'X-User: analyst' -H 'X-Apikey: <key>' wss://gantry.example/api/v4/ws/submission/4XKZ...
```

```js
// Browser, same origin: authenticates with the gantry_session cookie; the Origin must match Host.
const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/v4/ws/events`);
ws.onmessage = (e) => {
  const evt = JSON.parse(e.data);          // { type, payload }
  if (evt.type === "heartbeat") return;
  console.log(evt.type, evt.payload);
};
ws.onclose = (e) => console.log("closed", e.code); // 1005: the server sends no close code
```

---

### OpenAPI

#### `GET /api/v4/openapi.json`

**Auth:** none. The handler takes no auth extractor (openapi.rs:8-10), and the path declares `"security": []` (openapi.rs:594-607). The global rate limit, if configured, and the 120 s timeout still apply.

**Purpose:** return the hand-built OpenAPI document (`build_openapi_spec`, openapi.rs:20-75).

**Parameters:** none.

**Response:** HTTP 200 with the raw JSON document, not wrapped in `ApiEnvelope`.
- `openapi`: `"3.1.0"`
- `info`:
  - `title`: `"Gantry Enterprise Threat Triage & Zero-Trust CDR API"`
  - `version`: `API_SERVER_VERSION`, the crate version (`0.1.0` in the workspace)
  - `summary` and `description`: the description notes that every `/api/v4/*` JSON endpoint returns the envelope except `openapi.json` and `mcp`
  - `license`: `{name: "Apache-2.0", identifier: "Apache-2.0"}`
- `servers`: `[{url: "/", description: "Current Gantry Server instance"}]`
- Global `security`: any one of `BearerAuth`, `ApiKeyUser`+`ApiKeySecret`, or `SessionCookie`
- `tags`: 14 tag objects
- `components.securitySchemes`:
  - `BearerAuth`: http bearer
  - `ApiKeyUser`: header `X-User`
  - `ApiKeySecret`: header `X-Apikey`
  - `SessionCookie`: cookie `gantry_session`
- `components.schemas`, 13 entries: `PolicyAction`, `CdrOutcome`, `CdrCatalogueEntry`, `SysPolicyLimits`, `CdrPolicy`, `CdrReportItem`, `ArchiveManifest`, `ArchiveMemberReport`, `CdrAnalysisReport`, `CdrProtectResponse`, `CdrProtectEnvelope`, `IcapStatus`, `McpJsonRpcRequest`
- `paths`: **95 path keys and 112 operations**, merged from 7 builder functions. There are no duplicate keys.
  - Paths with `"security": []`: the public share routes, `/auth/sso/providers`, the OIDC authorize and callback routes, `/healthz`, `/readyz`, `/openapi.json` and `/auth/login`.

**Errors:** only the global middleware errors (429, 408). The handler itself cannot fail.

**Spec coverage against the router.** The router has 138 `.route(` calls with 138 unique paths and 168 path+method pairs (routes/mod.rs:35-440).

- **Spec paths that do not exist in the router:** none.
- **HTTP-method mismatches on the 95 shared paths:** none. Every method listed in the spec matches the router.
- **Router paths absent from the spec (43), with routes/mod.rs line and methods:**

| # | Line | Method(s) | Path |
|---|---|---|---|
| 1 | 69 | PUT, DELETE | `/api/v4/dlp/policy/{name}` |
| 2 | 89 | GET | `/api/v4/av/health` |
| 3 | 92 | GET, POST | `/api/v4/intel/tip` |
| 4 | 96 | DELETE | `/api/v4/intel/tip/{id}` |
| 5 | 97 | POST | `/api/v4/intel/tip/{id}/test` |
| 6 | 101 | POST | `/api/v4/intel/tip/{id}/sync` |
| 7 | 105 | POST | `/api/v4/intel/tip/{id}/push/{sid}` |
| 8 | 109 | GET | `/api/v4/intel/stix/submission/{sid}` |
| 9 | 113 | GET | `/api/v4/intel/stix/alert/{id}` |
| 10 | 178 | POST | `/api/v4/gatekeeper/structured/sanitize` |
| 11 | 243 | POST | `/api/v4/auth/logout` |
| 12 | 244 | POST | `/api/v4/auth/apikey` |
| 13 | 245 | DELETE | `/api/v4/auth/apikey/{name}` |
| 14 | 287 | GET | `/api/v4/result/{key}` |
| 15 | 288 | GET | `/api/v4/error/{key}` |
| 16 | 290 | GET | `/api/v4/ontology/submission/{sid}` |
| 17 | 298 | POST | `/api/v4/alert/label/{alert_id}` |
| 18 | 299 | DELETE | `/api/v4/alert/label/{alert_id}/{label}` |
| 19 | 303 | POST | `/api/v4/alert/priority/{alert_id}` |
| 20 | 307 | POST | `/api/v4/alert/status/{alert_id}` |
| 21 | 308 | PUT, POST | `/api/v4/alert/verdict/{alert_id}/{verdict}` |
| 22 | 312 | POST | `/api/v4/alert/ownership/{alert_id}` |
| 23 | 323 | GET, PUT, DELETE | `/api/v4/workflow/{id}` |
| 24 | 334 | GET | `/api/v4/service/constants` |
| 25 | 335 | GET, PUT | `/api/v4/service/{name}` |
| 26 | 344 | PUT | `/api/v4/signature/change_status/{id}/{status}` |
| 27 | 348 | GET, PUT, DELETE | `/api/v4/signature/{id}` |
| 28 | 356 | GET | `/api/v4/heuristic/{id}` |
| 29 | 362 | PUT | `/api/v4/badlist/enable/{id}` |
| 30 | 363 | GET, DELETE | `/api/v4/badlist/{id}` |
| 31 | 372 | PUT | `/api/v4/safelist/enable/{id}` |
| 32 | 373 | GET, DELETE | `/api/v4/safelist/{id}` |
| 33 | 378 | GET | `/api/v4/user/list` |
| 34 | 379 | GET, POST | `/api/v4/user/settings/{username}` |
| 35 | 383 | DELETE | `/api/v4/user/{username}/mfa` |
| 36 | 384 | GET, POST, DELETE | `/api/v4/user/{username}` |
| 37 | 403 | GET | `/api/v4/system/classification` |
| 38 | 413 | GET | `/api/v4/system/sinks/{id}/dlq` |
| 39 | 414 | POST | `/api/v4/system/sinks/{id}/dlq/replay` |
| 40 | 418 | GET | `/api/v4/help/configuration` |
| 41 | 428 | POST | `/api/v1/service/task/poll` |
| 42 | 438 | GET (WebSocket) | `/api/v4/ws/submission/{sid}` |
| 43 | 439 | GET (WebSocket) | `/api/v4/ws/events` |

That is 95 + 43 = 138, which accounts for every router path.

---

## 15. ICAP server and SMTP email gateway

These are not HTTP routes; they listen on their own sockets and are off unless configured. Key points: the ICAP server ignores the service path (only the method and `?policy=` matter); neither listener has a default port; with no `GANTRY_SMTP_UPSTREAM` the SMTP gateway accepts mail with 250 and discards it; SMTP counters are not exposed by any endpoint or `/metrics`.

---

### ICAP server (RFC 3507)

Source: `crates/gantry-server/src/icap.rs`. Started from `crates/gantry-server/src/main.rs:281-365`. Configured in `crates/gantry-server/src/config.rs:79-93`.

#### Configuration and startup

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--icap-bind` | `GANTRY_ICAP_BIND` | *(unset: ICAP disabled)* | Socket address for the ICAP listener, e.g. `0.0.0.0:1344`. The value is trimmed, and an empty value counts as unset. |
| `--icap-policy` | `GANTRY_ICAP_POLICY` | `default` | CDR policy used when a request has no `?policy=` parameter. |
| `--icap-tls-cert` | `GANTRY_ICAP_TLS_CERT` | *(unset)* | PEM certificate chain. Setting both cert and key turns the listener into ICAPS (TLS). |
| `--icap-tls-key` | `GANTRY_ICAP_TLS_KEY` | *(unset)* | PEM private key paired with the certificate. |
| `--cdr-sandbox` | `GANTRY_CDR_SANDBOX` | `true` | Runs CDR in the isolated `--cdr-worker` child process (`config.rs:120-123`). ICAP shares this flag. |

At startup, when `GANTRY_ICAP_BIND` is set (`main.rs:288-347`):
1. The configured `--icap-policy` must already exist in the datastore. If it does not, the process exits with: `configured --icap-policy '<name>' does not exist in datastore; refusing to start ICAP server with fallback policy`. Built-in policies `default`, `strict` and `permissive` are seeded at datastore initialisation.
2. Supplying only one of cert and key is fatal: `Both --icap-tls-cert and --icap-tls-key must be provided together`.
3. The listener binds, and the server is attached to the SIEM `SinkManager` so every verdict streams to configured sinks.
4. On shutdown the accept loop stops once the HTTP server has exited (`main.rs:536-540`). Connection tasks still in progress are not drained (not evident from code that they are awaited).

There are **no default ports**. 1344 (ICAP) and 11344 (ICAPS) appear only as examples in help text and docs.

#### Transport and connection handling

| Aspect | Behaviour | Source |
| --- | --- | --- |
| Protocol | ICAP/1.0 over TCP. `TCP_NODELAY` is set on each accepted socket. | `icap.rs:251` |
| TLS (ICAPS) | When cert and key are given, **every** connection on the listener must complete a TLS handshake. Plain and TLS cannot share a port, and there is no second listener. Uses rustls with the `aws-lc-rs` provider and `with_safe_default_protocol_versions()` (TLS 1.2 and 1.3), a single certificate chain, **no client-certificate authentication** and no ALPN. The key may be any PEM private key form `rustls-pki-types` accepts (PKCS#8, PKCS#1, SEC1). | `icap.rs:144-181` |
| TLS handshake timeout | 15 s. On failure or timeout the connection is dropped and `errors_count` goes up by 1. | `icap.rs:276-297` |
| Concurrency | 100 simultaneous connections (`ICAP_MAX_CONNECTIONS`). Further connections are rejected straight away, not queued. In plain mode the server writes `ICAP/1.0 503 Service Unavailable` (with `ISTag` and `Encapsulated: null-body=0`) and closes. In TLS mode it closes without a response. `errors_count` goes up by 1 in both modes. | `icap.rs:25, 253-265` |
| Keep-alive | Connections are persistent: several requests can be sent in sequence on one connection. A connection closes after a response when the request's `Connection` header contains `close` (case-insensitive), on clean EOF, or after any 400/408 error. | `icap.rs:331-445` |
| Idle timeout | 60 s waiting for the next request header block. On expiry the connection closes silently with no response. | `icap.rs:27, 333-341` |
| Payload read timeout | 60 s to read the encapsulated headers and chunked body. On expiry the server replies `408 Request Timeout` and closes. | `icap.rs:380-403` |
| Processing timeout | 60 s for policy lookup, CDR and writing the response. On expiry the connection is dropped **without** an ICAP response, and `errors_count` is not incremented. | `icap.rs:418-433` |
| ICAP header block limit | 64 KiB (`MAX_HEADER_BLOCK_BYTES`), enforced while streaming. Exceeding it gives `400 Bad Request`. | `icap.rs:26, 1316-1356` |
| Encapsulated HTTP header limit | 64 KiB per `req-hdr`/`res-hdr` section. | `icap.rs:1491` |
| Chunk-size / trailer line limit | 4096 bytes per line. At most 16 consecutive empty lines and 64 trailer lines. | `icap.rs:1538-1539, 1594-1630` |
| Encapsulated body limit | `MAX_BODY_SIZE_BYTES` = 100 MiB (`lib.rs:46`). Exceeding it gives `400 Bad Request`. The policy's `sys.max_input_bytes` (default 100 MiB) is checked again afterwards; see block codes below. | `icap.rs:1640` |
| Body buffering | The whole body is buffered in memory before CDR, read in 64 KiB slices. | `icap.rs:1579-1664` |
| Authentication | **None.** ICAP has no client authentication of any kind: no `X-Authenticated-User`, no mTLS. Restrict access at the network layer. | — |

#### Request parsing

- **Request line:** `<METHOD> <URI> <VERSION>`. The method is matched without regard to case. The version must start with `ICAP/`, otherwise the server returns `400 Bad Request` and closes. Header bytes must be valid UTF-8 (otherwise 400) (`icap.rs:1373-1397`).
- **Headers:** names are matched without regard to case. Repeated headers are joined with `, ` (`icap.rs:1399-1416`).
- **ICAP request headers the server reads:**

  | Header | Use |
  | --- | --- |
  | `Encapsulated` | Parsed into `name=offset` pairs and sorted by offset. A malformed token or offset gives 400, and non-increasing offsets give 400. `req-hdr`/`res-hdr` sections are read by offset length, or as a header block if they are the last entry. Any of `res-body`, `req-body` or `opt-body` marks a body present, whatever the method. `null-body` means no body. Unknown tokens are ignored. A missing `Encapsulated` header is treated as no headers and no body (`icap.rs:1431-1536`). |
  | `Allow` | 204 is allowed only if a comma-separated token equals `204` (`icap.rs:1365-1370`). |
  | `Preview` | Only its **presence** matters; the value is ignored. See *Preview handling*. |
  | `Connection` | A value containing `close` closes the connection after the response. |

  `Host`, `X-Client-IP`, `X-Client-Username`, `X-Authenticated-User` and all other ICAP headers are **not read**.
- **Service URI / path:** the path is **ignored**. Any URI is accepted, for example `icap://h/respmod`, `icap://h/reqmod`, `icap://h/` or `icap://h/anything`. The **method** alone decides REQMOD or RESPMOD handling. A path that names no service never produces `404`.
- **Query parameter `policy`** (`icap.rs:1672-1714`):
  - The key `policy` is matched without regard to case. The first `policy=` pair wins. Anything after `#` is dropped. The value is percent-decoded, with invalid UTF-8 replaced lossily. `+` is **not** decoded to a space.
  - An empty value (`?policy=` or a value that decodes to whitespace) gives `404 Service Not Found`. The connection stays open unless `Connection: close` was sent.
  - With no `policy` parameter, `GANTRY_ICAP_POLICY` is used.
  - No other query parameters are recognised.

#### Preview handling

`read_icap_chunked_body` (`icap.rs:1579-1664`) works like this:
- Chunk-size lines accept extensions after `;`. An extension containing `ieof` marks end of file.
- If the request had a `Preview` header, and the first zero-length chunk arrives **without** `ieof`, the server sends `ICAP/1.0 100 Continue\r\n\r\n` and keeps reading the rest of the body. This happens once per request.
- A zero chunk with `; ieof` ends the body with no `100 Continue`.
- The server **never** answers a preview early with a 204. It always reads the full body before deciding.
- A lone `\n` is accepted where `\r\n` is expected after chunk data.

#### OPTIONS

The reply is the same whatever the URI. The `opt-body` is not read.

```
ICAP/1.0 200 OK
Methods: RESPMOD, REQMOD
Service: Gantry CDR ICAP 0.1.0
ISTag: "GANTRY-0.1.0"
Max-Connections: 100
Options-TTL: 3600
Allow: 204
Preview: 0
Transfer-Complete: *
Encapsulated: null-body=0

```
(`icap.rs:23-25, 361-377`). There are no `Transfer-Preview`, `Transfer-Ignore` or `Date` headers. The `ISTag` value is the constant `"GANTRY-0.1.0"`. It does not change when policies change.

#### REQMOD / RESPMOD processing order

From `handle_mod_request` (`icap.rs:449-725`). The *target* header and body are `res-hdr`/`res-body` for RESPMOD and `req-hdr`/`req-body` for REQMOD.

1. **REQMOD range stripping.** `Range` and `If-Range` are removed from the encapsulated `req-hdr`. If anything was removed, a 204 is never sent for this request, so the client receives the rewritten request headers.
2. **RESPMOD partial content.** If the HTTP status is `206`, or any `Content-Range` header is present, the response is blocked with item `9011 ICAP-PARTIAL-CONTENT`. This runs **before** the policy lookup and before the empty-body check.
3. **No body or empty body.** The policy is **not** looked up. The request counts as clean (`clean_count` +1) and passes through:
   - If 204 is allowed and no range headers were stripped, the reply is `204` with engine `passthrough` and result code `0`.
   - Otherwise the reply is `200` echoing the target headers. For `null-body` the `Encapsulated` header is `<hdr>=0, null-body=<len>`. For an empty body it is `<hdr>=0, <body>=<len>` followed by `0\r\n\r\n`. This 200 has **no** `X-Gantry-CDR-Engine` header.
4. **Policy resolution** (fails closed, `icap.rs:581-605`):
   - Found: the source label is `default` if the name equals `default` (ignoring case), otherwise `named`. The datastore lookup itself is case-sensitive.
   - Not found, with the policy given in `?policy=` or a configured name other than `default`: `404 Service Not Found`.
   - Not found, with the implicit name `default`: the built-in `preset_default` is used with source `fallback`. In practice this only happens if `default` is deleted after startup.
   - Datastore error: `500 Internal Server Error`.
5. **Compressed body.** Any target `Content-Encoding` token other than `identity` is blocked with `9012 ICAP-COMPRESSED-BODY`.
6. **Size.** A body larger than `policy.sys.max_input_bytes` is blocked with `9001 SYS-TOOLARGE`.
7. **REQMOD `multipart/form-data`.** Each part is handled separately; see below.
8. **Single-object CDR.**
   - The filename comes from `Content-Disposition` (`filename*=` per RFC 5987, preferred over `filename=`, checking `res-hdr` then `req-hdr`). Failing that, the last segment of the `req-hdr` request path if it contains a `.`. Failing that, `payload.<ext>` from the Content-Type, or `payload.bin`.
   - A recognised target `Content-Type` other than `text/plain` is passed to CDR as the authoritative file type (`icap.rs:1716-1817`). Recognised types: HTML/XHTML, SVG, PDF, CSV, TSV, RTF, `message/rfc822`, PNG, JPEG, GIF, BMP, WebP, ZIP, DOCX/DOCM, XLSX/XLSM, PPTX/PPTM, ODT/ODS/ODP and `text/plain`.
   - CDR runs through `protect_bytes_with_isolation`, in the sandbox when `GANTRY_CDR_SANDBOX=true`. A worker failure gives `500 Internal Server Error`.

**Multipart REQMOD** (`icap.rs:728-943, 1985-2119`):
- **Rejected as `9013 ICAP-MULTIPART-INVALID`:**
  - The boundary is missing, longer than 70 characters, or contains control characters.
  - Parsing fails: no opening or closing boundary, a bad line ending after a boundary, or a part header block that never ends.
  - There are more than 64 parts, or a part header block exceeds 16 KiB.
- **Encoded parts:** a part `Content-Transfer-Encoding` other than `7bit`, `8bit` or `binary` is blocked with `9012 ICAP-MULTIPART-ENCODING`.
- **Which parts are inspected:** empty parts are skipped. A part is inspected if any of these is true:
  - it has a filename;
  - it has its own `Content-Type`;
  - it is larger than 4 KiB;
  - it contains a NUL byte or `<`;
  - it starts with a known document or image magic number (ZIP, PDF, RTF, PNG, JPEG, GIF, BMP, RIFF or OLE).

  Short plain form fields pass through.
- **Per-part checks:** a part over `max_input_bytes` is blocked with `9001 SYS-TOOLARGE`. A Disallowed or Unsupported CDR result for any part blocks the **whole** request.
- **Rebuild:** if any part was sanitised, the body is rebuilt with the same boundary and CRLF line endings. The result code is `max(last_part_code, 48)` and a 204 is never sent. If every part is clean, the 204 rules in step 3 apply.

**Unsupported → Disallowed:** an `Unsupported` CDR result is always turned into a block. The result code becomes `422` and the label `Disallowed`. If the report has no issues, `9010 ICAP-UNSUPPORTED-FORMAT` is added (`icap.rs:945-966`).

#### Responses by outcome

All header values are stripped of CR, LF and control characters. Response bodies are always sent as **one chunk** followed by `0\r\n\r\n` (`icap.rs:1299-1311`). If the request carried no target header, the server makes one up: `HTTP/1.1 200 OK\r\n\r\n` for RESPMOD or `POST / HTTP/1.1\r\n\r\n` for REQMOD.

**Clean, 204 allowed** (`icap.rs:1257-1282`):
```
ICAP/1.0 204 No Modifications Needed
ISTag: "GANTRY-0.1.0"
X-Gantry-CDR-Outcome: clean
X-Gantry-CDR-Engine: <engine>
X-Gantry-CDR-Policy: <policy>
X-Applied-Policy: <policy> (<default|named|fallback>)
X-Gantry-Result-Code: <code>
Encapsulated: null-body=0
```

**Clean, 204 not allowed:** `ICAP/1.0 200 OK` with the same `X-Gantry-*` headers. Then `Encapsulated: <req|res>-hdr=0, <req|res>-body=<n>`, the original HTTP headers unchanged, and the original body.

**Sanitised** (always 200, never 204; `icap.rs:1032-1067`):
- ICAP headers: `X-Gantry-CDR-Outcome: sanitised`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Applied-Policy`, `X-Gantry-Result-Code` and `X-Gantry-CDR-Sanitised-Count: <n>`.
- The encapsulated HTTP headers are rewritten (`icap.rs:2125-2189`):
  - removed: `Content-Length`, `Transfer-Encoding`, `Content-Encoding`, `Content-Range`, `Range`, `If-Range`, and any existing `X-Gantry-*` or `X-Applied-Policy` headers;
  - added: `Content-Length: <rebuilt length>`, `X-Gantry-CDR-Outcome: sanitised`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Applied-Policy`, `X-Gantry-Result-Code` and `X-Gantry-CDR-Sanitised-Count`.
- The body is the rebuilt file.

**Disallowed** (any block, for REQMOD and RESPMOD alike; `icap.rs:1079-1165`):
- ICAP status is `200 OK`, with an encapsulated HTTP `403 Forbidden` and a JSON body.
- ICAP headers:
  ```
  ICAP/1.0 200 OK
  ISTag: "GANTRY-0.1.0"
  X-Infection-Found: Type=0; Resolution=2; Threat=Gantry-Policy-Disallowed;
  X-Gantry-CDR-Outcome: disallowed
  X-Gantry-CDR-Engine: <engine>
  X-Gantry-CDR-Policy: <policy>
  X-Applied-Policy: <policy> (<source>)
  X-Gantry-Result-Code: <code>
  Encapsulated: res-hdr=0, res-body=<n>
  ```
- Encapsulated HTTP headers: `HTTP/1.1 403 Forbidden`, `Content-Type: application/json`, `Content-Length`, and the same four `X-Gantry-*` / `X-Applied-Policy` headers.
- JSON body keys: `blocked` (true), `message` (`File '<filename>' was blocked by Gantry CDR policy '<policy>'`), `outcome` (`"disallowed"`), `result_code`, `result_label`, `policy`, `applied_policy_source`, `engine`, `filename`, and `issues[]`. Each issue has `item_id`, `code`, `category`, `location`, `description`, `risk_level` and `instance_count`.
- Blocks raised by the ICAP layer itself use engine `icap-guard`, result code `422`, category `icap.policy` and risk `high`:

| item_id | code | Trigger |
| --- | --- | --- |
| 9001 | `SYS-TOOLARGE` | Body or multipart part is larger than `policy.sys.max_input_bytes` |
| 9010 | `ICAP-UNSUPPORTED-FORMAT` | CDR returned Unsupported and gave no issues |
| 9011 | `ICAP-PARTIAL-CONTENT` | RESPMOD response is a `206` or carries `Content-Range` |
| 9012 | `ICAP-COMPRESSED-BODY` | Non-identity `Content-Encoding` |
| 9012 | `ICAP-MULTIPART-ENCODING` | Multipart part `Content-Transfer-Encoding` is not `7bit`, `8bit` or `binary` |
| 9013 | `ICAP-MULTIPART-INVALID` | Bad boundary or malformed multipart body |

**Error replies.** These have no body and are formatted as `ICAP/1.0 <status>\r\nISTag: "GANTRY-0.1.0"\r\nEncapsulated: null-body=0\r\n\r\n` (`icap.rs:1284-1297`):

| Status line | Cause | Connection afterwards |
| --- | --- | --- |
| `400 Bad Request` | Header block too large, unexpected EOF, invalid UTF-8, bad request line or version, malformed `Encapsulated`, bad chunk framing, body over 100 MiB | Closed |
| `404 Service Not Found` | Empty `?policy=` value, or a named policy that does not exist (only checked when there is a body) | Kept open |
| `405 Method Not Allowed` | Any method other than OPTIONS, REQMOD or RESPMOD | Kept open. Any body sent with the request is **not** read. |
| `408 Request Timeout` | Encapsulated payload not received within 60 s | Closed |
| `500 Internal Server Error` | Policy datastore error, or CDR worker failure | Kept open |
| `503 Service Unavailable` | 100 connections already open (plain mode only) | Closed |

#### Metrics and status

- **Counters** (`IcapMetrics`, `icap.rs:32-107`):
  - `requests_total` goes up for every request whose header block parsed, including OPTIONS.
  - `clean_count`, `sanitised_count` and `disallowed_count` go up once per response with that outcome.
  - `errors_count` goes up for accept errors, rejected connections, TLS handshake failures and timeouts, 400, 404, 405, 408 and 500 responses. It does **not** go up for the 60 s processing timeout.
- **SIEM sinks:** clean, sanitised and disallowed verdicts are queued as `SinkEvent::from_cdr_report(report, "icap-proxy", "icap", "TLP:CLEAR")`. Clean passthroughs with no body or an empty body are not sent.
- **`GET /api/v4/system/icap`** (a trailing slash is also accepted): needs any authenticated user (`AuthUser`, `routes/system.rs:703-709`). Returns `{"api_response": IcapStatus}`, where `IcapStatus` has these fields: `enabled`, `bind` (the address actually bound, or `null`), `requests_total`, `clean_count`, `sanitised_count`, `disallowed_count`, `errors_count` and `default_policy`.
- **Prometheus `GET /metrics`** (admin only unless `GANTRY_METRICS_PUBLIC=true` or `--no-auth`; `routes/system.rs:177-183, 258-281`) exposes:
  - `gantry_icap_requests_total`
  - `gantry_icap_outcomes_total{outcome="clean"|"sanitised"|"disallowed"|"error"}`

#### Examples

**Raw ICAP exchange: RESPMOD of a partial-content response.** This is illustrative, but the bytes, offsets and lengths are worked out from the code. The policy is the implicit `default`.

Request:
```
RESPMOD icap://gantry.example:1344/respmod ICAP/1.0
Host: gantry.example
Allow: 204
Encapsulated: req-hdr=0, res-hdr=55, res-body=167

GET /files/report.pdf HTTP/1.1
Host: files.example

HTTP/1.1 206 Partial Content
Content-Type: application/pdf
Content-Range: bytes 0-3/100
Content-Length: 4

4
%PDF
0

```
Response:
```
ICAP/1.0 200 OK
ISTag: "GANTRY-0.1.0"
X-Infection-Found: Type=0; Resolution=2; Threat=Gantry-Policy-Disallowed;
X-Gantry-CDR-Outcome: disallowed
X-Gantry-CDR-Engine: icap-guard
X-Gantry-CDR-Policy: default
X-Applied-Policy: default (default)
X-Gantry-Result-Code: 422
Encapsulated: res-hdr=0, res-body=240

HTTP/1.1 403 Forbidden
Content-Type: application/json
Content-Length: 614
X-Gantry-CDR-Outcome: disallowed
X-Gantry-CDR-Engine: icap-guard
X-Gantry-CDR-Policy: default
X-Applied-Policy: default (default)
X-Gantry-Result-Code: 422

266
{
  "applied_policy_source": "default",
  "blocked": true,
  "engine": "icap-guard",
  "filename": "report.pdf",
  "issues": [
    {
      "category": "icap.policy",
      "code": "ICAP-PARTIAL-CONTENT",
      "description": "HTTP 206 Partial Content / Content-Range responses are disallowed by ICAP CDR policy",
      "instance_count": 1,
      "item_id": 9011,
      "location": "report.pdf",
      "risk_level": "high"
    }
  ],
  "message": "File 'report.pdf' was blocked by Gantry CDR policy 'default'",
  "outcome": "disallowed",
  "policy": "default",
  "result_code": 422,
  "result_label": "Disallowed"
}
0

```
All line endings on the wire are CRLF. JSON keys come out in alphabetical order because `serde_json` is built without `preserve_order`.

**`c-icap-client`** (example, not taken from the repo):
```bash
# RESPMOD with a named policy; the server sends 100 Continue after c-icap-client's preview
c-icap-client -i gantry.example -p 1344 -s 'respmod?policy=strict' -f ./upload.docx -o ./upload.clean.docx -v
```

**Squid** (example, adapted from `docs/ICAP_MFT_INTEROP.md:83-97`; the service path is cosmetic):
```squid
icap_enable on
icap_preview_enable off
icap_service_failure_limit -1
icap_service gantry_resp respmod_precache bypass=0 icap://127.0.0.1:1344/respmod?policy=strict
icap_service gantry_req  reqmod_precache  bypass=0 icap://127.0.0.1:1344/reqmod?policy=strict
adaptation_access gantry_resp allow all
adaptation_access gantry_req  allow all
```

**ICAPS OPTIONS probe** (example):
```bash
printf 'OPTIONS icaps://127.0.0.1:11344/ ICAP/1.0\r\nHost: 127.0.0.1\r\nEncapsulated: null-body=0\r\nConnection: close\r\n\r\n' \
  | openssl s_client -connect 127.0.0.1:11344 -quiet
```

---

### SMTP email gateway

Source: `crates/gantry-server/src/smtp_gateway.rs`. Started from `main.rs:367-414`. Configured in `config.rs:95-105`.

#### Configuration and startup

| Flag | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--smtp-bind` | `GANTRY_SMTP_BIND` | *(unset: gateway disabled)* | Listener address, e.g. `0.0.0.0:2525`. Trimmed; an empty value counts as unset. |
| `--smtp-upstream` | `GANTRY_SMTP_UPSTREAM` | *(unset)* | Smart host `host:port` that receives clean or rebuilt mail. Trimmed; empty counts as unset. |
| `--smtp-policy` | `GANTRY_SMTP_POLICY` | `external-exchange` | Name of the directional (transfer) policy. |
| `--cdr-sandbox` | `GANTRY_CDR_SANDBOX` | `true` | Runs attachment CDR in the isolated worker. |

Fixed in `main.rs:379-389`, with no flag to change them:
- Gatekeeper profile `email-gateway`.
- Target classification empty, which resolves to the classification engine's unrestricted level.

At startup no policy or upstream is validated. Only the bind is checked, and a bind failure is fatal. Shutdown follows the ICAP pattern (`main.rs:541-544`).

#### Transport and limits

| Aspect | Behaviour | Source |
| --- | --- | --- |
| Transport | Plain TCP only. **No STARTTLS, no SMTPS, no AUTH.** | — |
| Concurrency | 64 connections. Over the limit the server sends `421 4.7.0 Too many concurrent connections` and closes, with no greeting. `errors_total` is not incremented. | `:43, 155-162` |
| Command timeout | 60 s per command line (`SMTP_IO_TIMEOUT`). On expiry the session ends silently with no reply. | `:46, 217-219` |
| DATA line timeout | 60 s per line. | `:278-281` |
| Command line length | No limit (`read_line`). | `:217` |
| Message size | 25 MiB = 26,214,400 bytes after dot-unstuffing. | `:44` |
| Recipients | 100 per transaction. | `:45` |
| Upstream timeouts | 15 s to connect and 15 s for each reply. | `:843, 868` |

#### Commands and replies

Commands are matched without regard to case on the trimmed line. Every reply ends in CRLF.

| Command | Reply | Notes |
| --- | --- | --- |
| *(on connect)* | `220 gantry.local ESMTP Gantry Email CDR Gateway` | |
| `EHLO [x]` | `250-gantry.local` / `250-SIZE 26214400` / `250-8BITMIME` / `250 OK` | The argument is ignored. EHLO is not required before MAIL. |
| `HELO [x]` | `250 gantry.local` | |
| `MAIL FROM:<addr> [params]` | `250 2.1.0 Sender OK` | Text inside `<>` is used, or else the first token. Control characters are removed and the address is cut to 256 characters. Parameters such as `SIZE=` and `BODY=` are ignored. Existing recipients are cleared. |
| `RCPT TO:<addr>` | `250 2.1.5 Recipient OK` / `452 4.5.3 Too many recipients` | Accepted even if MAIL has not been sent. Addresses are parsed the same way. |
| `DATA` | `503 5.5.1 Need MAIL command first` / `503 5.5.1 Need RCPT command first` / `354 End data with <CR><LF>.<CR><LF>` | Must be exactly `DATA`. |
| `RSET` | `250 2.0.0 Reset OK` | Must be exact. |
| `NOOP` | `250 2.0.0 OK` | Must be exact; `NOOP x` gets 500. |
| `QUIT` | `221 2.0.0 Bye` | Then closes. |
| anything else (`STARTTLS`, `AUTH`, `VRFY`, `EXPN`, `HELP`, `BDAT`, …) | `500 5.5.2 Command not recognized` | |

After the end of DATA (`.\r\n` or `.\n`, with leading-dot unstuffing per RFC 5321 §4.5.2):

| Result | Reply |
| --- | --- |
| Too large (the rest of DATA is read and discarded) | `552 5.3.4 Message exceeds maximum permitted size` |
| Forwarded or accepted | `250 2.0.0 OK (Gantry scanned <n> attachment(s), sanitised=<true\|false>)` |
| Quarantined | `550 5.7.1 Message quarantined by Gantry Email Gateway (id=<qid>): <summary>` (summary has control characters removed and is cut to 180 characters) |
| Any processing or upstream error | `451 4.3.0 Temporary local error in Gantry Email Gateway (fail closed)` |

The MAIL and RCPT state is reset after every DATA outcome.

#### Message processing

From `process_and_relay_message`, `:442-763`.

1. **Resolve policies.**
   - The directional policy is looked up in the datastore by `GANTRY_SMTP_POLICY`. If that fails, the built-in of that name is used. If that fails too, the message is deferred with `451`.
   - The Gatekeeper profile `email-gateway` is resolved the same way.
   - The CDR policy is `profile.cdr_policy_name` from the datastore, or else `CdrPolicy::default()` (`preset_default`).
   - The DLP policy is `profile.dlp_policy_name`, or else the default.
   - A datastore error gives 451.
2. **Whole-message inspection.** `inspect_file_markings_and_keywords` runs over the raw message as `message.eml`, checking protective markings, MIP, dirty words and caveats. The declared classification is unrestricted, and so is the target. If there is any hold reason or a block is recommended, the **entire raw message** is quarantined with reason `MarkingMismatch` and the reply is 550.
3. **Attachment pass**, only when the top-level headers declare a `boundary=` of at most 128 characters:
   - The body is split on `--<boundary>`. Only **top-level** parts whose headers contain `filename=` or `name=` count as attachments. Other parts, including nested `multipart/*` containers and the attachments inside them, are copied unchanged.
   - Base64 parts (detected by `Content-Transfer-Encoding` containing `base64`) are decoded, falling back to the raw bytes if decoding fails. Other encodings, including quoted-printable, are inspected **raw**.
   - For each attachment, in order:
     - controlled decryption using the directional policy's `decryption_passwords`;
     - marking and keyword inspection;
     - Gatekeeper evaluation with CDR (`evaluate_gatekeeper_with_cdr` through the sandbox when `cdr_sandbox`, otherwise `evaluate_gatekeeper` in `spawn_blocking`).
   - The attachment is **blocked** if decryption failed closed, there are hold reasons, a block is recommended, or the Gatekeeper decision is not allowed.
     - Quarantine reasons are taken from `EncryptedArchive`, `RmsProtected`, `MarkingMismatch`, `DirtyWordMatch`, `CaveatBlocked` and `CdrDisallowed`.
     - Only the offending attachment (its original encoded-then-decoded bytes, before decryption) is quarantined.
     - Processing stops at the first blocked attachment and the reply is 550.
   - Otherwise the part headers are written back unchanged and followed by the Gatekeeper output bytes, re-encoded as base64 wrapped at 76 columns, or written as lossy UTF-8 text for parts that were not base64.
   - The message counts as sanitised if the Gatekeeper reported `sanitized` or the bytes changed.
4. **Header stamp.** A header is added at the **top** of the message:
   - multipart: `X-Gantry-Gateway: scanned; outcome=<sanitised|clean>; attachments=<n>`
   - single-part with a header/body separator: `X-Gantry-Gateway: scanned; outcome=clean; attachments=0`
   - no header/body separator at all: the message is forwarded unchanged with no stamp.
5. **Relay.** Only if `GANTRY_SMTP_UPSTREAM` is set (`forward_smtp_message`, `:862-933`):
   - plain TCP, waits for `220`;
   - `EHLO gantry.local` → expects `250`;
   - `MAIL FROM:<sender>` → `250`;
   - `RCPT TO:<rcpt>` for each recipient → `250` or `251`;
   - `DATA` → `354`;
   - line endings normalised to CRLF, leading dots stuffed, end with `.\r\n` → expects `250`;
   - `QUIT` (the reply is not awaited).

   Any other reply code, or a timeout, gives 451 to the client. **If no upstream is set, the message is accepted with 250 and then discarded.**
6. **Audit log.** `smtp.gateway.forward` is recorded with actor `smtp:<sender>`, target set to the comma-joined recipients, and outcome `sanitised` or `clean`. Details include `sender`, `recipients`, `attachments_scanned`, `sanitised` and `upstream`. Audit write errors are ignored.

#### Quarantine record

From `quarantine_smtp_message`, `:766-836`.
- The quarantined bytes are stored in the content-addressed filestore under their SHA-256.
- A `TransferQuarantineItem` is created with:
  - `id`: `tx-` followed by 16 hex characters;
  - `file_type`: `email/attachment` (also used for whole-message quarantine);
  - `direction`: `ExternalIngress`;
  - `source_domain`: `SMTP:<sender>`;
  - `target_domain`: `SMTP:<rcpt1,rcpt2…>`;
  - `submitter`: `smtp:<sender>`;
  - `status`: `rejected` if a block was recommended, otherwise `pending_review`;
  - `retention_purpose`: `SMTP Email Gateway Quarantine`;
  - `required_approvals`: the directional policy's value, clamped to between 1 and `MAX_REQUIRED_APPROVALS`;
  - `gatekeeper_summary`: `{"source":"smtp_gateway"}`.
- These items go into the same transfer quarantine queue served by `/api/v4/transfer/quarantine*`.
- The audit log records `smtp.gateway.quarantine` with the quarantine id, the status, and details `filename`, `recipients` and `reasons`.

#### Metrics and status

- `SmtpGatewayMetrics` counts `messages_total`, `messages_forwarded`, `messages_sanitised`, `messages_quarantined` and `errors_total` (`:71-78`).
  - `messages_total` excludes messages rejected for size (those go up in `errors_total`).
  - `messages_forwarded` includes messages accepted with no upstream configured.
- **No API endpoint or Prometheus metric exposes these counters.** The metrics object is created locally in `main.rs:378` and never attached to `AppState`. `SmtpGatewayStatus` (`:80-90`) is defined and exported, but nothing serves it.
- SMTP verdicts are **not** sent to SIEM sinks.

#### Example session

Illustrative; reply texts are exact from the code. `C:` lines are sent by the client and `S:` lines by the gateway.

```
S: 220 gantry.local ESMTP Gantry Email CDR Gateway
C: EHLO mta.partner.example
S: 250-gantry.local
S: 250-SIZE 26214400
S: 250-8BITMIME
S: 250 OK
C: MAIL FROM:<partner@external.example>
S: 250 2.1.0 Sender OK
C: RCPT TO:<analyst@agency.gov.au>
S: 250 2.1.5 Recipient OK
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: partner@external.example
C: To: analyst@agency.gov.au
C: Subject: Monthly briefing
C: MIME-Version: 1.0
C: Content-Type: multipart/mixed; boundary="BND123"
C:
C: --BND123
C: Content-Type: text/plain
C:
C: Please see attached report.
C: --BND123
C: Content-Type: text/html; name="brief.html"
C: Content-Transfer-Encoding: base64
C: Content-Disposition: attachment; filename="brief.html"
C:
C: <base64 of HTML containing <script>>
C: --BND123--
C: .
S: 250 2.0.0 OK (Gantry scanned 1 attachment(s), sanitised=true)
C: MAIL FROM:<leak@external.example>
S: 250 2.1.0 Sender OK
C: RCPT TO:<analyst@agency.gov.au>
S: 250 2.1.5 Recipient OK
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: Subject: Classified [SEC=PROTECTED]
C: X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=AUSTEO
C:
C: PROTECTED // AUSTEO sensitive payload
C: .
S: 550 5.7.1 Message quarantined by Gantry Email Gateway (id=tx-<16 hex>): <first hold reason>
C: QUIT
S: 221 2.0.0 Bye
```
The two outcomes match the module test at `smtp_gateway.rs:1020-1117`. That test sets the target classification to `OFFICIAL`; the production startup leaves it empty, which means unrestricted.

---

## Appendix A: Reconciliation with `docs/api-contract.md`

`docs/api-contract.md` is a 170-line summary. It was not edited. Compared with the router:

### A.1 Coverage

- The router has 168 method and path pairs on 138 paths. `docs/api-contract.md` mentions 96 of those pairs. It names no route that is missing from the router, and it has no wrong paths, apart from writing every path with a trailing slash (harmless because of `NormalizePath`).
- **62 router paths (72 method and path pairs) are absent from `docs/api-contract.md`:**
  - probes: `/readyz`, `/metrics`;
  - Gatekeeper, DLP, SBOM, feeds and intel: `/api/v4/gatekeeper/profile`, `/api/v4/gatekeeper/profile/{name}`, `/api/v4/gatekeeper/evaluate`, `/api/v4/dlp/policy`, `/api/v4/dlp/policy/{name}`, `/api/v4/dlp/scan`, `/api/v4/sbom/assess`, `/api/v4/feeds/import`, `/api/v4/intel/metadefender/status`, `/api/v4/av/health`, `/api/v4/intel/ioc`;
  - TIP and STIX: `/api/v4/intel/tip`, `/api/v4/intel/tip/{id}`, `/api/v4/intel/tip/{id}/test`, `/api/v4/intel/tip/{id}/sync`, `/api/v4/intel/tip/{id}/push/{sid}`, `/api/v4/intel/stix/submission/{sid}`, `/api/v4/intel/stix/alert/{id}`;
  - transfers: `/api/v4/transfer/policy`, `/api/v4/transfer/policy/{name}`, `/api/v4/transfer/submit`, `/api/v4/transfer/quarantine`, `/api/v4/transfer/quarantine/{id}`, `/api/v4/transfer/quarantine/{id}/review`, `/api/v4/transfer/quarantine/{id}/download`, `/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/receipt/verify`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`, `/api/v4/transfer/connectors`, `/api/v4/transfer/connectors/{id}`, `/api/v4/transfer/connectors/{id}/run`;
  - diode and structured data: `/api/v4/diode/package`, `/api/v4/diode/ingest`, `/api/v4/diode/channels`, `/api/v4/gatekeeper/structured/validate`, `/api/v4/gatekeeper/structured/sanitize`;
  - shares: `/api/v4/shares`, `/api/v4/shares/{id}`, `/api/v4/public/share/{token}`, `/api/v4/public/share/{token}/upload`, `/api/v4/public/share/{token}/download`;
  - identity: `/api/v4/auth/mfa/status`, `/api/v4/auth/mfa/enroll`, `/api/v4/auth/mfa/verify`, `/api/v4/auth/mfa/disable`, `/api/v4/auth/sso/providers`, `/api/v4/auth/sso/providers/{id}`, `/api/v4/auth/oidc/{id}/authorize`, `/api/v4/auth/oidc/callback`, `/api/v4/auth/sso/callback`, `/api/v4/auth/directory`, `/api/v4/user/{username}/mfa`;
  - system: `/api/v4/system/mde`, `/api/v4/system/audit`, `/api/v4/system/audit/verify`, `/api/v4/system/audit/export`, `/api/v4/system/sinks/{id}/dlq`, `/api/v4/system/sinks/{id}/dlq/replay`;
  - worker: `/api/v1/service/task/poll`.
- One method is missing on a documented path: `POST /api/v4/alert/verdict/{alert_id}/{verdict}` (the contract lists only `PUT`; both are routed, `routes/mod.rs:308-311`).
- Of those 62 paths, 26 under `/api/v4` (plus `/api/v1/service/task/poll`) are not mentioned in **any** file under `docs/` or the repository root: the Gatekeeper profile list, MetaDefender status, AV health, IOC lookup, all seven TIP/STIX routes, quarantine download and receipt, receipt verify, transfer status, monthly report, both structured-data routes, public share upload and download, MFA status, the SSO callback alias, user MFA reset, audit export, and both sink DLQ routes.

### A.2 Missing or wrong auth notes

`docs/api-contract.md` marks only CDR policy mutations and SIEM sinks as *(Admin)*. These are also admin-only (`AdminUser`) but not marked: `POST /api/v4/workflow`, `PUT`/`DELETE /api/v4/workflow/{id}`, `POST /api/v4/workflow/{id}/run`, `PUT /api/v4/service/{name}`, `POST /api/v4/signature`, `PUT`/`DELETE /api/v4/signature/{id}`, `PUT /api/v4/signature/change_status/{id}/{status}`, `POST /api/v4/badlist`, `PUT /api/v4/badlist/enable/{id}`, `DELETE /api/v4/badlist/{id}`, and the same three safelist routes, `GET /api/v4/user/list`, `DELETE /api/v4/user/{username}`. It also omits that:

- `GET`/`POST /api/v4/user/{username}` and both user-settings routes are limited to the user themself or an effective administrator (`routes/user.rs`);
- `DELETE /api/v4/submission/{sid}` is limited to the owner or an effective administrator, while resubmit has no owner check (`routes/submission.rs:142-183`);
- the worker API's "or Admin" means an administrator **API key** with `E`/`C`; session cookies are never accepted (`auth.rs:320-368`);
- MCP `add_badlist` and `add_safelist` are admin-only, like `list_sinks` (`routes/mcp.rs:398-443`), and an `R`-only API key cannot call MCP at all, because the POST needs `W`.

### A.3 Stale counts and shapes

| `docs/api-contract.md` | Code |
|---|---|
| Line 131: OpenAPI has "47 paths" | 95 paths and 112 operations (`routes/openapi.rs`); 43 router paths are missing from the spec ([section 14](#14-mcp-server-websockets-and-openapi)). |
| Lines 151-156: MCP exposes "17 tools" | 23 tools; the contract omits `list_gatekeeper_profiles`, `scan_dlp`, `assess_sbom`, `enrich_ioc`, `list_directional_policies`, `list_quarantine`. It also omits the `ping` and `notifications/initialized` methods. |
| Line 130: `/healthz` returns `{ status: "ok" }` | Also returns `version` (`routes/system.rs:137-140`). |
| Line 139: four sink kinds | Six: also `splunk_hec` and `mde_indicators`; `target` is optional. |
| Line 167-168: submission WebSocket fields | Omits `message` (on `error`) and `parent_sha256`, `name` (on `file_extracted`). |
| Line 53: download `encoding=raw|zip` | Also `cart`; unknown values silently fall back to `raw`; ZIP password is `infected`. |
| Line 101: `POST /api/v4/signature` "create/update" | Create only; 409 if the ID exists. |
| Line 18: default admin password `gantry-admin` in local dev | No default: an unset `GANTRY_ADMIN_PASSWORD` on loopback generates a random password written to `bootstrap-admin-password.txt`; `gantry-admin` is refused on non-loopback binds (`main.rs:166-230`). |

Section-level detail for each of these is in Appendix B.

---

## Appendix B: Discrepancies found in the code and existing docs

These were found while reading the handlers. Each item gives a file and line reference. They are recorded here for maintainers; the endpoint sections above describe what the code actually does. Line numbers refer to commit `50c2488`.

### B.1 Submit, ingest, submissions, files and results

**Compared with `docs/api-contract.md`:**

- **L38 (submit):**
  - The contract lists only `bin` and `json`. The code also accepts a `file` part, any part with a filename, a `params` part as an alias for `json`, `password`/`file_password` parts, and the `X-File-Password` header (`routes/submit.rs:426-479`).
  - The contract and the handler comment (`submit.rs:413`) both list the JSON options as `sha256 | url | content`, but the actual precedence is `sha256` > `content` > `url` (`submit.rs:510-586`).
- **L39 (ingest):**
  - Undocumented inputs: query `timeout_secs`, `name`, `classification`, `profile`; body `content_base64` and `profile`; the `persist=malicious` alias; the multipart `metadata`/`json`/`params` parts; the `X-Filename`/`X-File-Name` headers (`ingest.rs:174-218, 276-283`).
  - Undocumented response fields: the event's `classification` field (`ingress.rs:105`) and the `gatekeeper` object (`ingest.rs:229`).
  - "JSON/raw body `{ content, ... }`" is misleading. A raw body is the file bytes and carries no options.
  - `cdr` and `sanitized_base64` are not always present when `cdr=true`. `sanitized_base64` is left out when CDR is disallowed, unsupported or produces empty output, or when a profile blocks the file (`ingest.rs:523-558`).
- **L40 (list):** the `q` alias, the 25-row default and the 500-row cap are undocumented (`submission.rs:31-37`).
- **L43 (tree):** `filtered` and `partial` are hard-coded to `false` (`submission.rs:116-117`), so they never report redaction.
- **L45 (resubmit):** there is no owner check (`submission.rs:142-164`), and `ttl` may be up to 3650 here, while `/submit` clamps it to 365 (`ingester.rs:757` compared with `submit.rs:396`).
- **L46 (delete):** the owner-or-effective-admin rule is not documented (`submission.rs:179-183`).
- **L51 (hex):** the 65536-byte cap on `length` and the sha256 validation are not documented (`file.rs:156-164, 202`).
- **L52 (strings):** the response also has `scanned_bytes`, `total_size` and `truncated`; the 4 MiB scan cap and the `min_len`/`limit` clamps are not documented (`file.rs:318-331`).
- **L53 (download):**
  - The contract lists `encoding=raw|zip`. The code also supports `cart`, and unknown values fall back to `raw` silently (`file.rs:471, 508`).
  - The ZIP password `infected` is not documented (`file.rs:531`).
- **L55 (disarm):**
  - A 422 is also returned for unsupported formats and for empty sanitised output. The empty-output case uses the "disallowed by CDR policy" message (`file.rs:812-823`).
  - The `X-Gantry-CDR-Outcome` header is not listed.
- **L67 (hash_search):** the response also has a `hash` field, and `sha256` falls back to the input hash when nothing resolves (`file.rs:911-918`).
- **L65, L66, L68:** these match the code.

**Other issues in the code:**

- **Engine parameters that are stored but never read.**
  - `priority`, `malicious`, `ignore_recursion_prevention` and `services.resubmit` are accepted and stored but no code in `gantry-core` or `gantry-services` reads them.
  - `groups` and `type` are only stored (ingest sets `type` itself).
  - `service_spec` is admin-only at the API, yet only two keys are ever honoured (`dispatcher.rs:2884-2891`).
- **User settings not applied by `/submit`.** `UserSettings.description` and `UserSettings.services` are not applied (`submit.rs:250-265`).
- **Ingest classification default.** Ingest defaults to the unrestricted marking, not `user.settings.classification` (`ingest.rs:464-465`).
- **Ingest timeout above the request timeout.** Ingest allows `timeout` up to 300 s (`ingest.rs:21`), but the global middleware cuts `/api/` requests at 120 s (`lib.rs:200`), so values over about 120 return a 408.
- **Oversized multipart file part.** It is reported as 400 `Failed reading file bytes: ...`, not 413 (`submit.rs:474-477`).
- **`name` on a sha256 submission.** It only changes the description; the root file is named by its sha256 (`ingester.rs:571`, `submit.rs:516-525`).
- **Inconsistent sha256 validation.** `/file/info`, `/file/result` and `/file/disarm*` do not validate the path sha256, while `/file/hex`, `/file/strings` and `/file/download` do (`file.rs:36-61, 730`).
- **Disarm audit timing.** `file.disarm.restricted` is written with outcome `success` before the blob lookup, so it is logged even when a 404 follows (`file.rs:738-752`).
- **Resubmit `type` not reset.** Resubmit does not reset `type` for non-admin callers, so an admin's custom type, or `INGRESS`, carries over (`ingester.rs:748-761`).
- **Ingest with a profile.** The CDR report always shows `sanitized_size: 0` (`ingest.rs:530-533`). An unknown profile or policy is reported only after the scan has run, and possibly after it was persisted (`ingest.rs:487-503`).
- **Tree `supplementary` duplicates.** The list is not deduplicated across edges (`submission.rs:104-111`).
- **Delete leaves data behind.** Results, errors, file rows and blobs are kept (`datastore.rs:1403-1410`, `ingester.rs:337-341`).
- **List visibility.** The submission list does no owner filtering; every submission the caller is cleared for is visible (`submission.rs:39-46`).

### B.2 Alerts, workflows, search, services, signatures, heuristics and lists

#### Compared with `docs/api-contract.md` lines 70–120

- **L71 (alert list).**
  - The code also accepts `query`, and `q` wins when both are given (`alert.rs:53-56`).
  - The `verdict` filter matches the score-derived verdict (`safe`…`highly_malicious`), not analyst votes (`datastore.rs:2200`).
- **L74 (add labels).** The body also accepts a single `label` string (`alert.rs:147`).
- **L78 (verdict).**
  - The contract lists only PUT; POST is also routed (`mod.rs:310`).
  - `non-malicious` is accepted as well (`alert.rs:372`).
- **L80 (batch).** The batch actions (`status`, `priority`, `label`/`add_label`/`labels`, `remove_label`, `ownership`, `verdict`) and the 200-ID limit are not documented (`alert.rs:16, 465-542`).
- **L82 (workflow list).**
  - The response also includes `offset` and `rows`.
  - Only `query` is accepted, not `q` (`workflow.rs:16-25`).
- **L84–87 (workflows).**
  - POST, PUT, DELETE and run are admin-only (`AdminUser`, `workflow.rs:104, 180, 263, 285`), but none are marked *(Admin)*.
  - The body is `WorkflowInput`, not `Workflow`. Server-managed fields are ignored.
  - POST returns 409 when the ID already exists.
- **L90 (search).**
  - Plural index names and the `q` alias are accepted but not documented.
  - `facets` is only filled in for `all`.
  - `all` leaves out the `result` and `error` indexes and ignores `sort` (`datastore.rs:6759, 6782-6791`).
- **L94–96 (services).**
  - PUT is admin-only and not marked.
  - The contract does not mention that non-admin GET responses are redacted (`service.rs:31-46`).
  - Changes to `accepts`, `rejects`, `stage`, `description` and `category` of a built-in service survive a restart and an upgrade. Until one of them is changed, it follows the version of Gantry. The names of the changed ones are in `customized`.
  - PUT also accepts `accepts`, `rejects`, `disable_cache`, `default_result_classification`, `description`, `category` and `stage` (`service.rs:175-198`).
- **L99 (signature list).** `q` and `sort` are also accepted, and `offset`/`rows` are returned.
- **L101 (signature POST).** It is create-only, not "create/update": it returns 409 if the ID exists (`signature.rs:216`). It is also admin-only and not marked.
- **L102–104 (signature PUT, change_status, DELETE).** All admin-only and not marked.
- **L106 (heuristic list).** `q` and `sort` are also accepted.
- **L112 / L118 (list POST).**
  - The response is `{hash, id, success}`.
  - It is an upsert with merge semantics.
  - It is admin-only and not marked (`lists.rs:330, 395-399`).
- **L113–114 / L119–120 (enable, delete).** Admin-only and not marked.

#### Code inconsistencies and edge cases

- **Heuristic GET returns 403 instead of 404** for inaccessible items (`heuristic.rs:59`). Every other point lookup in this section returns a uniform 404.
- **Alert `q` vs `query` precedence is the reverse** of search, signature, heuristic and lists (`alert.rs:53-56` against `search.rs:42-46`, `signature.rs:39-43`).
- **The 409 responses still reveal that an ID exists**, even for workflows or signatures the caller cannot access (`workflow.rs:140`, `signature.rs:216`). The code comments say this prevents a classification oracle; it prevents overwriting, not existence leaks.
- **`run_workflow` ignores `enabled`** (`workflow.rs:283-316`, `gantry-core/src/workflow.rs:224`).
- **Workflow `labels` have no count, length or trim limits** (`workflow.rs:156, 231-233`), unlike alert labels (`alert.rs:16-18`).
- **The single-alert verdict endpoint appends no AlertEvent** (`alert.rs:340`). Batch `verdict` appends an empty user event (`alert.rs:622-629`).
- **`claim_ownership` overwrites any existing owner** without a check (`alert.rs:413`).
- **Batch counts alerts as updated even when nothing changed** for `status`, `priority`, `ownership` and `verdict` (`alert.rs:591-625`).
- **Alert writes need only `AuthUser` and write no audit log.** Only `alert.events` records the change (`alert.rs:151-639`).
- **Add-label trims labels; remove-label does not** (`alert.rs:177` against `alert.rs:227`).
- **The `TRIAGE` input alias** (`gantry-models/src/alert.rs:27`) does not work as a list filter value, because the filter compares against the stored `TRIAGED` (`alert.rs:68`).
- **Labels containing spaces** are stored space-joined in `labels_text` (`datastore.rs:8043-8049`), so a token search can match part of a multi-word label.
- **Query language departs from Lucene:**
  - Wildcards stay active inside quoted values (`query.rs:851`).
  - The implicit operator is AND, not OR (`query.rs:522-525`).
  - `+` in a URL query string decodes to a space, which affects `sort=+field`.
- **`search/all` hides query errors.** Per-index errors are swallowed (`datastore.rs:6800-6802`), so an invalid query returns 200 with zero results instead of 400.
- **`PUT /service/{name}` does not clearance-check `default_result_classification`.** It calls `markings().normalize_classification` directly instead of `normalize_and_check_classification` (`service.rs:244-246`).
- **`PUT /service/{name}` stores `"[REDACTED]"` literally** in `config` and `submission_params` (`service.rs:64`). `accepts` is called a regex but is never compiled (`service.rs:224-231`).
- **Generated signature IDs include `source` without slugifying it** (`signature.rs:198-203`), so IDs can contain characters such as `/` or spaces.
- **Signature PUT accepts empty `data`** for non-YARA types (`signature.rs:291-293`).
- **In `lists.rs`, the `!user.is_admin` branches cannot be reached** because the handlers require `AdminUser` (`lists.rs:181, 192`).
- **The "blank source classification inherits the entry classification" rule** (`lists.rs:219-221`) only applies to an explicit `""`. An omitted source classification is set to `"TLP:CLEAR"` by serde (`gantry-models/src/lists.rs:68`).
- **The source name `"analyst"` is silently replaced** with the caller's username (`lists.rs:181`).
- **Merging into an existing list entry** never updates `hashes`, `tag`, `signature` or `file`. Sources beyond 64 are dropped silently (`lists.rs:347-369`).
- **The badlist search schema has no `sig_name` column** (`datastore.rs:775-848`) while the safelist does (`datastore.rs:898-902`). A `signature.name:` query on the badlist falls back to a JSON-path substring match.
- **List hashes are not validated** for format or length, and are stored un-lowercased in the document (lowercased only in the indexed columns; `datastore.rs` upsert).

### B.3 CDR, Gatekeeper, DLP, SBOM, feeds, intelligence, TIP and STIX

**Stale or inaccurate doc comments**
- `gatekeeper.rs:1034,1110`: the doc comments say `POST /api/v4/intel/feeds/import`, but the route is `/api/v4/feeds/import` (`routes/mod.rs:82`).
- `gatekeeper.rs:1279`: the doc comment says `POST /api/v4/intel/ioc/lookup`, but the route is `/api/v4/intel/ioc` (`routes/mod.rs:90`).
- `gatekeeper.rs:1704-1706`: the doc comment says the AV health check covers "local Microsoft Defender (`mdatp`)". The code probes ClamAV, MetaDefender Core and ICAP multi-AV, and returns `icap_multi_av`. There is no mdatp probe.
- `gantry-models/src/gatekeeper.rs:317`: the documented stage statuses leave out `unsupported` and `error`, which `gantry-core/src/gatekeeper.rs:476,553` emit.
- `tip.rs:3`: the doc comment says connectors are stored "AES-256-GCM at rest" unconditionally. The handler reports `encrypted_at_rest: state.db().is_encrypted()` (`tip.rs:207`), so encryption depends on datastore configuration.

**Inconsistent responses and protections**
- `gatekeeper.rs:407-425`: profile delete has no built-in protection at the route. The store only protects `default` (`datastore.rs:4305`). It returns 200 `deleted:false` for a missing profile, where CDR delete returns 404 (`cdr.rs:565-569`), and it writes a `success` audit entry even when nothing was deleted. Profile delete also has no reference check.
- `gatekeeper.rs:729-769`: DLP delete also returns 200 `deleted:false` for a missing policy.
- `gatekeeper.rs:705`: `PUT /dlp/policy/{name}` requires `name` in the body (no serde default, `dlp.rs:141`) and then overwrites it with the path. Unlike the CDR and Gatekeeper PUTs, it replaces the whole policy instead of merging.
- `gatekeeper.rs:376-382`: Gatekeeper `PUT` does not check that `cdr_policy_name` / `dlp_policy_name` exist. Errors only show up at evaluate time (404).
- List response shapes differ: CDR policy list returns a bare array (`cdr.rs:472-479`); Gatekeeper and DLP lists return `{items,total}` (`gatekeeper.rs:314,694`).
- Name rules differ: CDR policy names allow `.` and have no length limit (`cdr.rs:503-511`); Gatekeeper and DLP names are 1–64 characters with no `.` (`gatekeeper.rs:80-93`).
- `tip.rs:452,475`: STIX exports use `ensure_accessible` (403), not `ensure_accessible_or_not_found` (404). This reveals that inaccessible submissions and alerts exist.
- None of the admin mutation handlers in scope check `GANTRY_REQUIRE_MFA`.

**`/cdr/protect` behaviour**
- `cdr.rs:916-941`: with `format=binary`, an outcome of `clean` with no sanitised bytes would return 422 with the message "was disallowed by CDR policy". Whether engines ever return `clean` without bytes is (meaning not evident from code).
- `cdr.rs:942-947`: the binary 422 response is an envelope with a non-null `api_response`, unlike the standard error envelope.
- `cdr.rs:145-148`: archive member `original_size` / `sanitized_size` aliases are always 0.
- `cdr.rs:833-855`: for non-admin callers, a dynamic policy is limited only for resource limits. Content switches can be loosened per request.

**Intelligence endpoints**
- `gatekeeper.rs:1591`: IOC cache hits set `cached = false`, so the `cached` field is never true from this route.
- `gatekeeper.rs:1479-1482,1583`: the offline result reports `metadefender_configured: false` even when it is returned because of the egress-classification lift while MetaDefender is configured.
- `tip.rs:313`: TIP sync writes badlist entries without the merge used by `/feeds/import` (`gatekeeper.rs:1048-1086`). A sync can therefore re-enable disabled entries, clear expiries, or replace provenance.
- `tip.rs:177-178`: on update, `collection_id` and `opencti_connector_id` are not kept when omitted (secrets are). Secrets cannot be cleared through the API.

**`docs/api-contract.md` lines 57–64 against the code**
- Line 59 says the list includes "built-in … and custom". That matches, but the response is a bare array, which the contract does not show.
- Line 61's "41 switches + `sys` limits" matches the count (10 PDF + 14 OOXML + 5 HTML/SVG + 2 image + 10 archive).
- Line 61 does not mention that `PUT` merges partially, that built-in names can be edited, or that `on_disallowed_member` accepts lenient strings.
- Line 62 does not mention the 409 when Gatekeeper profiles reference the policy, or that deleting a built-in returns 400 (not 403).
- Line 64 leaves out `X-Filename` / `X-File-Name`, `X-File-Password`, the multipart `password` / `file_password` parts, base64 encoding of `X-Gantry-Policy-Json`, the 64 KiB dynamic-policy cap, the 422 on binary disallow, and the binary security headers (CSP sandbox, `no-store`, `nosniff`).
- Line 58's `1001..9006` is the overall span. IDs are sparse (64 assigned), and the reserved ranges in `gantry-models/src/cdr.rs:6-13` go up to x019/x029.
- None of the Gatekeeper, DLP, SBOM, feeds, IOC, AV-health, MetaDefender, TIP or STIX endpoints appear anywhere in `docs/api-contract.md`.

### B.4 Transfers, quarantine and shares

- **Wrong paths in doc comments.** The handler doc comments for `CreateShareRequest`, `list_shares`, `create_share` and `revoke_share` give the path as `/api/v4/transfer/share[/{id}]` (`transfers.rs:2765, 2814, 2849, 3105`). The registered routes are `/api/v4/shares` and `/api/v4/shares/{id}` (`routes/mod.rs:196–200`).
- **`GANTRY_REQUIRE_MFA` scope.**
  - `config.rs:35` says it covers "sensitive transfer approvals and admin policy mutations", but `put_directional_policy` and `delete_directional_policy` (`transfers.rs:1285–1361`) do not check it.
  - `review_quarantine` (`2249–2267`) only checks that MFA is enabled. It does not verify a TOTP code, so this is an enrolment gate, not a step-up check.
- **Body-limit overflow returns 400, not 413.** On the 100 MiB routes, a body that exceeds the route limit surfaces as 400 because read errors are mapped to `BadRequest` (`1474–1491`, `1558–1560`, `1606–1608`, `3228–3246`, `3264–3276`).
- **Default policy differs.** `resolve_directional_policy` defaults an empty name to `bidirectional-controlled` (`155–156`), while submit defaults to `one-way-low-to-high` (`1618–1619`). There is no practical effect, because submit never passes an empty name.
- **Role matching differs.** `caller_has_explicit_role` (`843–845`) does not trim role strings. `gantry_models::user_has_role` (`transfer.rs:29–40`) does.
- **Persistent passphrase counter never resets.** `failed_passphrase_attempts` is only ever incremented (`datastore.rs:5278–5312`). A successful passphrase clears only the in-memory window (`transfers.rs:1234`), so 10 lifetime failures revoke a share.
- **Gatekeeper block yields `pending_review`.** A Gatekeeper block (`decision.allowed == false`) on submit produces `pending_review`, not `rejected`. Only content-inspection `block_recommended` produces `rejected` (`1918–1924`).
- **Write-only shares skip file checks.** `write_only` shares store any supplied `file_sha256` without existence, clearance or release checks (`3005–3010`).
- **Built-in overrides cannot be removed.** `PUT` accepts overrides of built-in policies, but `DELETE` refuses all built-in names (`datastore.rs:4494–4503`).
- **Audit result on no-op delete.** `directional_policy.delete` is audited with result `success` even when `deleted` is `false` (`transfers.rs:1350–1356`).
- **PUT body still needs `name`.** The PUT body must include `name`, because `DirectionalPolicy.name` has no serde default, even though the path value overwrites it (`transfer.rs:121`, `transfers.rs:1302`).

### B.5 Connectors, MFA, SSO, directory, receipts, diode and structured data

- Doc comments use the singular path `/api/v4/transfer/connector…` (`transfers.rs:3602, 3615, 3698, 3719`); the routes are `/api/v4/transfer/connectors…` (`routes/mod.rs:185-195`).
- The `oidc_authorize` doc comment says `GET /api/v4/auth/sso/{id}/authorize` (`transfers.rs:4873`); the route is `/api/v4/auth/oidc/{id}/authorize` (`routes/mod.rs:228`).
- The `oidc_callback` rustdoc block (`transfers.rs:4998-5005`) sits above `sanitize_oidc_audit_fragment`, so it documents the wrong item.
- `TransferConnector` requires `id`, `name`, `watch_subdir`, `output_subdir` and `quarantine_subdir` in the body (no serde default, `transfer.rs:600-609`), even though `id` is overwritten from the path. `SsoProviderConfig` likewise requires `id`, `name`, `issuer_url` and `client_id` (`transfer.rs:750-765`).
- `put_connector` accepts client-supplied runtime counters (`last_run`, `files_processed`, `files_quarantined`) and stores them unchanged (`transfers.rs:3620-3677`).
- `poll_interval_secs` is clamped to a minimum of 5, but scheduled runs are at least 10 seconds apart.
- For SharePoint, `delete_source_after_ingest` does not delete the remote item, unlike the other remote kinds.
- `userinfo_endpoint` is validated (`transfers.rs:4817`) but never used.
- `DirectoryConfig` is stored but nothing reads it for LDAP sync. `bind_password_env` has no `GANTRY_*` namespace restriction (`transfers.rs:5553`), unlike `client_secret_env` and `secret_env`.
- Receipt and status access uses owner-or-effective-admin with a case-sensitive username comparison (`transfers.rs:5612, 5837`). `caller_can_view_quarantine_item` uses approver/auditor roles and a case-insensitive comparison (`transfers.rs:855-858`). Approvers and auditors therefore get 404 on status and receipt for other users' transfers.
- In ingest, `payload_sha256` (`stored_sha`) is the hash of `effective_bytes`. When Gatekeeper produces output bytes, the filestore key is the hash of those bytes instead (`transfers.rs:6405-6409`).
- The ingest error text repeats itself for crypto failures: `"Diode bundle cryptographic verification failed: diode bundle cryptographic verification failed"` (`transfers.rs:6333` with `diode.rs:314`).
- The structured guard's empty-payload error reads `"Structured payload payload cannot be empty"` (`transfers.rs:748` with `6480`).
- `mfa_verify` in `--no-auth` mode still revokes all API keys and deletes all sessions for `admin`, but issues no replacement session (`transfers.rs:4540-4553`).
- `oidc_callback` clears the `gantry_oidc_binding` cookie only on success (`transfers.rs:5484`). Failure paths leave it in place until `Max-Age` expires. The OIDC state is consumed before the binding check (`transfers.rs:5045`).

### B.6 System, users and worker API

**Comparison with `docs/api-contract.md` lines 122-148:**
- **Line 138 (sink body).** Lists only four kinds and omits `splunk_hec` and `mde_indicators` (`system.rs:967-1130`). It also omits these body fields: `id`, `ca_cert_pem`, `tls_server_name`, `hec_token`, `sourcetype`, `source` and all MDE fields. It shows `target` as required, but it is optional (`system.rs:780-781`).
- **Line 138 (`ndjson_path`).** Says the path is confined to `GANTRY_DATA_DIR`. The code confines it to the parent of the filestore root, and bare file names go to `{data_dir}/sinks/` (`system.rs:870-895`).
- **Line 140 (sink test).** Documents only `{ success: true, message }`. Failures also return 200, with `success: false` (`system.rs:1183-1186`).
- **Line 129 (`/healthz`).** Shows `{ status: "ok" }`. The response also includes `version` (`system.rs:137-140`).
- **Line 131 (`/system/status`).** Gives only the administrator shape. Non-administrators get a reduced shape, and the administrator shape also has `sandbox_mode` and `seccomp_supported` (`system.rs:664-699`).
- **Endpoints missing from the contract:**
  - `/readyz`
  - `/metrics`
  - `/api/v4/system/mde`
  - `/system/audit`, `/system/audit/verify` and `/system/audit/export`
  - `/system/sinks/{id}/dlq` and `/system/sinks/{id}/dlq/replay`
  - `DELETE /api/v4/user/{username}/mfa`
  - `POST /api/v1/service/task/poll`
- **Line 142 (worker auth).** Says "or Admin", but an administrator is accepted only via an API key with `E` or `C`, never a session cookie (`auth.rs:344-366`).
- **Lines 144 and 146 (worker files).** Do not mention that downloads and uploads need an active task lease (`worker.rs:353-366, 410-417`).
- **Lines 123 and 126 (users).** Do not say that `GET /user/{username}` and user settings are limited to the user themself or an administrator.
- **Line 127 (user settings).** Does not say that `POST /user/settings/{username}` replaces the whole object.

**Code-level issues:**
- **`user.rs:337-342` vs `user.rs:318-319` and `359-360`.** Shares and workflows are revoked whenever credentials are revoked, including on a password change alone. The audit detail still records `shares_and_workflows_revoked: false` in that case.
- **`worker.rs:146`.** An upload without `X-Task-Id` is charged to whichever lease `HashMap` iteration returns first, which is non-deterministic.
- **`worker.rs:208-212, 220-225`.** A missing `service` parameter is rejected by Axum with a plain-text 400 before the enveloped `Query parameter 'service' is required` check runs. `POST /task/poll` (`mod.rs:428`) reads only the query string.
- **`system.rs:1197`.** `GET /dlq` requires the sink to be registered in memory, so dead-letter rows for deleted sinks cannot be inspected. Replay (`sinks.rs:2549-2600`) bypasses the `enabled` and `min_score` checks.
- **`system.rs:225-229` vs `crates/gantry-core/src/registry.rs:410-414`.** The help text for `gantry_external_queue_depth` says "Pending tasks", but the value counts in-flight tasks too.
- **`system.rs:518-528`.** The export signature covers the CSV after formula neutralisation (`system.rs:411-421`). For fields starting with `=`, `+`, `-` or `@`, entry hashes therefore cannot be recomputed directly from CSV values. The JSON export uses the raw `ts_raw` and `detail_json_raw` and is suitable for hash verification.
- **`datastore.rs:6287-6320`.** Export date and action filtering reads the whole `audit_log` table in Rust on every call, and `verify_audit_chain` is also run on every export.
- **Username trimming.** `user.rs:98` trims the username for `POST`, but `GET` and `DELETE` (`user.rs:55, 457, 482`) use the raw path value. Lookups are case-sensitive, while the deleted-username tombstone check is case-insensitive (`datastore.rs:3516-3524`).
- **`user.rs:477-497`.** MFA reset has no `GANTRY_REQUIRE_MFA` or step-up check and no self-reset guard.
- **`user.rs:518-539`.** Settings updates write no audit entry, and `settings.classification` is not validated against the user's clearance (also `user.rs:415-418`).
- **`auth.rs:21`.** The doc comment says `AdminUser` requires the `E` ACL. `has_extended()` (`auth.rs:39-43`) also accepts `C`.

### B.7 MCP, WebSockets and OpenAPI

- **docs/api-contract.md:151-156:** the doc says MCP exposes "17 tools". The code defines and ACL-maps **23** (mcp.rs:126-394 and 398-443).
  - The doc list omits `list_gatekeeper_profiles`, `scan_dlp`, `assess_sbom`, `enrich_ioc`, `list_directional_policies` and `list_quarantine`.
  - The OpenAPI summary at openapi.rs:1070 correctly says 23.
- **docs/api-contract.md:154-155:** only `list_sinks` is marked *(Admin)*. The code also requires effective admin for `add_badlist` and `add_safelist` (mcp.rs:400, 1082).
- **docs/api-contract.md:151:** the doc lists `initialize`, `tools/list` and `tools/call`. The handler also answers `ping` and `notifications/initialized` (mcp.rs:105).
- **MCP is unusable with an R-only key.** `CallerAuth` on a POST requires `W` (auth.rs:101-105), so an API key with only `R` gets 403 before any tool runs. A key with only `W` passes that check but then fails every read tool with "lacks required 'R' ACL" (mcp.rs:434). In practice, API-key callers need `R`+`W`, or `E` or `C`, and the per-tool `R` gate does not deliver the read-only access it implies.
- **Undocumented tool arguments the handler accepts:**
  - `add_badlist` accepts `signature_name` and `classification` (mcp.rs:1120, 1182), and `add_safelist` accepts `classification`. Neither appears in its `inputSchema`.
  - `disarm_file` and `protect_file` accept `name` as an alias for `filename` (mcp.rs:762, 801).
- **`scan_dlp` schema (mcp.rs:346)** offers `custom` as a policy, but there is no special handling. An unknown name with no stored policy silently becomes the default preset (dlp.rs:222-227). The schema also does not express that one of `sha256` or `content` is required.
- **`submit_content`:** its `wait` timeout silently returns the in-progress submission.
- **`triage_alert` (mcp.rs:653-711)** appends an `AlertEvent` even when no field changed, and writes no audit-log entry. By contrast, the MCP badlist and safelist upserts do write one (mcp.rs:1250, 1313).
- **Spec and code disagree on `McpJsonRpcRequest` (openapi.rs:1366-1374):**
  - The spec marks `jsonrpc` required, but the code accepts it missing (mcp.rs:34-35).
  - The spec's `method` enum omits `notifications/initialized`.
  - The spec's `id` is untyped (`{}`), but the code rejects object, array and float ids (mcp.rs:23-30).
- **Batch and parse errors:** there is no JSON-RPC batch support and no -32700. Malformed or array bodies produce axum's plain-text rejection instead of a JSON-RPC error object (mcp.rs:81).
- **docs/api-contract.md:167-168:** the submission-stream field list `{ type, sid, sha256?, service?, score?, key?, submission? }` omits `message` (on `error`) and `parent_sha256` and `name` (on `file_extracted`) (events.rs:20-33).
- **docs/api-contract.md:169-170:** the `/ws/events` types match the code (events.rs:43-49). The doc does not mention clearance filtering, heartbeat field stripping for non-admins, the 16-per-user and 128-global connection limits, or the 5 s revalidation.
- **Inconsistent heartbeats for non-admins.** The initial heartbeat includes clearance-scoped `counts` (ws.rs:466-479), but periodic heartbeats are stripped to `timestamp` and `uptime_secs` (ws.rs:576-588). The housekeeping comment says global counts are omitted for this reason (housekeeping.rs:248-250).
- **No close codes.** Every server close is `Message::Close(None)` (ws.rs:333, 350, 371, 376, 385, 393, 406, 453, 495, 503), so clients cannot tell an auth revocation from a normal completion.
- **docs/api-contract.md:131:** the doc says the OpenAPI spec has "47 paths". It actually has **95 path keys and 112 operations** (openapi.rs:79-1115), against 138 router paths. The 43 router paths in the table above are missing, including both WebSocket routes.
- **openapi.rs:5-7** describes the spec as covering the "REST v4 API". That is incomplete: the TIP/STIX intel routes, API-key management, logout, per-alert mutation routes, per-ID signature, badlist, safelist, heuristic, service and workflow routes, user management, the sink DLQ routes and `/api/v1/service/task/poll` are all absent.

### B.8 ICAP and SMTP

- **204 reason phrase.** `docs/ICAP_MFT_INTEROP.md:35` says `204 No Content`, but the code sends `ICAP/1.0 204 No Modifications Needed` (`icap.rs:1265`).
- **Service paths.** `docs/ICAP_MFT_INTEROP.md:33-37` presents `/respmod` and `/reqmod` as distinct services. The code ignores the URI path completely; only the method and `?policy=` matter (`icap.rs:360-379, 1672-1694`).
- **"Every response" headers.** `docs/ICAP_MFT_INTEROP.md:42` says every response carries `X-Gantry-CDR-Outcome`, `X-Gantry-CDR-Policy`, `X-Applied-Policy` and `X-Gantry-Result-Code`. OPTIONS and all error replies (400/404/405/408/500/503) carry none of them (`icap.rs:362-374, 1284-1297`). The 200 passthrough for empty or `null-body` requests also leaves out `X-Gantry-CDR-Engine` (`icap.rs:526-538, 557-569`).
- **Missing policy not always a 404.** The comment at `icap.rs:579-580` says a missing explicit `?policy=` returns ICAP 404. Two paths skip that:
  - requests with no body or an empty body return clean 204/200 without looking up the policy (`icap.rs:515-576`);
  - RESPMOD 206/`Content-Range` responses are blocked before the lookup (`icap.rs:485-511`), so a request naming a policy that does not exist gets a 403 block, not a 404.
- **206 status wording.** `docs/ICAP_MFT_INTEROP.md:40` says 206 responses "fail closed (`403 Forbidden`)". The ICAP status is actually `200 OK` with an **encapsulated** HTTP 403 (`icap.rs:1127-1158`).
- **503 in TLS mode.** The 503 at the connection limit is only written in plain mode; ICAPS connections are closed with no reply (`icap.rs:258-263`). No doc mentions this.
- **Policy name case.** Policy lookup is case-sensitive in SQL (`gantry-store/src/datastore.rs:4190`), while the `default`/`named` source label is chosen without regard to case (`icap.rs:584-588`).
- **Unread Squid option.** `docs/ICAP_MFT_INTEROP.md:86` sets `icap_send_client_ip on`, but the server never reads `X-Client-IP`.
- **"curl" with no curl example.** `docs/ICAP_MFT_INTEROP.md:104` says to probe "with `curl` or `openssl s_client`" but gives only an `openssl` example.
- **`/metrics` access.** `docs/ICAP_MFT_INTEROP.md:112` does not say that `/metrics` is admin-only by default (`routes/system.rs:177-183`).
- **Implied default port 1344.** `README.md:59,67,87,104,225` and `docs/ARCHITECTURE.md:34` describe the ICAP server as running on `:1344`. ICAP is actually off unless `GANTRY_ICAP_BIND` is set, and there is no default port (`config.rs:79-81`, `main.rs:281-288`). `README.md:184` states this correctly.
- **SMTP attachment coverage.** The module doc (`smtp_gateway.rs:3-5`) says "every … MIME attachment" is inspected. Two gaps:
  - Only top-level parts with `filename=` or `name=` are inspected; nested multiparts are not descended into (`:539-565`).
  - Quoted-printable bodies are not decoded before inspection (`:424-429, 569-579`).
- **SMTP metrics never exposed.** `SmtpGatewayMetrics` and `SmtpGatewayStatus` exist (`smtp_gateway.rs:71-114`), but nothing serves them through an API or `/metrics` (`main.rs:378`).
- **8BITMIME not preserved.** `8BITMIME` is advertised (`smtp_gateway.rs:229`), but the multipart rebuild and the upstream relay go through `String::from_utf8_lossy` (`:541, 711, 912`). Non-UTF-8 8-bit content, and non-base64 binary attachments, can be changed.
- **SIZE checked late.** `SIZE` is advertised (`smtp_gateway.rs:229`), but the `SIZE=` parameter on `MAIL FROM` is ignored. Oversize mail is only rejected (`552`) after the whole DATA phase has been received (`:294-309`).
- **Hard-coded SMTP settings.** `gatekeeper_profile` (`email-gateway`) and `target_classification` (empty, meaning unrestricted) are fixed in `main.rs:387-388`, with no flag or environment variable to change them.
