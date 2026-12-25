# System status

> Route: `/status` · Source: `frontend/src/pages/StatusPage.tsx` · Access: any signed-in user can open the page; SIEM sink management, Microsoft Defender for Endpoint (MDE) status, full telemetry and the security audit log are administrator-only

![System status, ICAP telemetry, SIEM sinks and audit log](../../assets/screenshots/06-siem-status.png)

## Purpose and access

The System status page shows runtime health (version, uptime, queue, storage, parser sandbox), ICAP server counters, MDE integration status, datastore collection counts, SIEM output sinks, fast-path ingress and MCP endpoint references, per-service health and, for administrators, the security audit log. Administrators also add, test and delete SIEM sinks here.

It is reached from **System → Status** in the nav, and from the **Live / Syncing / Offline · Stream** indicator at the bottom of the side rail.

| Section | Non-administrator | Administrator |
| --- | --- | --- |
| Telemetry strip | **Status**, **Version**, **Uptime** populated. **Queue depth**, **Storage size** and **Parser sandbox** show fallback values because the server omits those fields for non-admins (`crates/gantry-server/src/routes/system.rs:684-692`): `0`, `0 B`, and `IN-PROCESS` / `Sandbox disabled`. | All values. |
| ICAP server & OpenAPI | Visible (`GET /api/v4/system/icap/` accepts any signed-in user). | Visible. |
| Microsoft Defender for Endpoint (MDE) | Section is rendered, but `GET /api/v4/system/mde/` is admin-only and the 403 is silently ignored (`StatusPage.tsx:196-203`), so every layer shows the "not configured" fallback text even when MDE is configured. | Live status. |
| Collection inventory | Counts limited to items within your clearance; `users` and `sessions` forced to `0` (`system.rs:678-683`). | Full counts. |
| SIEM / Sentinel output sinks | Header shows `Read-only · Admin required to manage sinks`. `GET /api/v4/system/sinks/` is admin-only; the 403 is swallowed (`StatusPage.tsx:163-173`), so the table always shows the empty-state text. | List, **Add sink**, **Test**, **Delete**. |
| Fast-path ingress & MCP endpoints | Visible. | Visible. |
| Service health | Names, stage and status only; **Runs** and **Errors** show `0` because the server omits stats for non-admins (`system.rs:628-647`). | Full. |
| Security audit log | Not rendered. | Visible. |

The page auto-refreshes every 10 seconds (`StatusPage.tsx:237-241`), re-requesting status, sinks, ICAP, MDE and (administrators) the audit log.

## Layout

### Header

- Heading: **System status**
- Subheading: `Runtime health, datastore inventory, SIEM sinks, and endpoints.`
- **Refresh** button (icon spins while the status call is loading). Refreshes every section.

### Telemetry strip (six cells, left to right)

| Cell | Value |
| --- | --- |
| **Status** | `status` from the server in upper case (the server always sends `online`); `ONLINE` before data arrives. |
| **Version** | `v{version}`; `v0.1.0` before data arrives. |
| **Uptime** | Formatted as `{d}d {h}h {m}m`, with seconds only when under an hour (for example `3m 12s`); `0s` if unknown. |
| **Queue depth** | Dispatcher queue depth. |
| **Storage size** | File store size (`B`, `KB`, `MB`, `GB`, `TB`). |
| **Parser sandbox** | Badge derived from the server's `sandbox_mode` string (tooltip shows the raw string): `SECCOMP-BPF` with `CDR + 5 parsers isolated` (Linux x86_64/aarch64 with sandbox on), `RLIMITS` with `OS rlimits + cleared env` (sandbox on, other platforms), or `IN-PROCESS` with `Sandbox disabled`. Green dot when out-of-process, amber otherwise. |

### ICAP server (RFC 3507) & OpenAPI 3.1

Header: **ICAP server (RFC 3507) & OpenAPI 3.1**, a status badge **ICAP Active** (ICAP enabled) or **ICAP Standby**, and three links opening in a new tab:

| Link | Target | Notes |
| --- | --- | --- |
| **OpenAPI 3.1 JSON** | `/api/v4/openapi.json` | Unauthenticated. |
| **Prometheus /metrics** (tooltip `Prometheus metrics scrape endpoint`) | `/metrics` | Admin-only unless `GANTRY_METRICS_PUBLIC=true` (`system.rs:177-185`). Non-administrators get an error response. |
| **Readiness /readyz** (tooltip `Kubernetes readiness probe endpoint`) | `/readyz` | Unauthenticated; returns `{"status":"ready"…}` (200) or `not_ready` (503). |

Counter tiles:

| Tile | Value | Caption |
| --- | --- | --- |
| **ICAP bind** | Bind address, or `—` when disabled (set with `GANTRY_ICAP_BIND`, for example `0.0.0.0:1344`) | `Policy: {default_policy}` (`GANTRY_ICAP_POLICY`, default `default`) |
| **ICAP requests** | Total ICAP requests | `Errors: {n}` |
| **Clean** | Count | `204 / Verified` |
| **Sanitised** | Count | `200 / Rebuilt` |
| **Disallowed** | Count (red when above 0) | `403 / Blocked` |
| **OpenAPI spec** | Copy button (copies the absolute URL) and link `/api/v4/openapi.json` | `REST v4 & CDR Schema` |

### Microsoft Defender for Endpoint (MDE)

Header **Microsoft Defender for Endpoint (MDE)**, description `On-prem mdatp/MpCmdRun engine, geo-pinned cloud reputation, and closed-loop indicator blocking.`, and an overall badge **Active** (local engine healthy, cloud configured, or at least one enabled indicator sink) or **Standby (unconfigured)**.

| Column | Status text | Detail line |
| --- | --- | --- |
| **Layer 1 · Local AV engine** | `Healthy`, `Degraded` (configured but unhealthy) or `Not configured` | `Defs {definitions_version} · Engine {engine_version}`, else the error text, else `Set GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` |
| **Layer 2 · Cloud reputation & fleet** | `Configured` or `Not configured` | Cloud API URL, default `https://au.api.security.microsoft.com` |
| **Layer 3 · Indicator push sinks** | `{enabled} active`, plus ` / {total} total` when some are disabled | `Auto-blocks detected SHA-256 hashes across tenant endpoints (TLP:RED safe).` |

### Collection inventory

Header **Collection inventory** with `{n} collections`. One tile per key in `counts`, in server order: `submissions`, `files`, `results`, `errors`, `alerts`, `workflows`, `services`, `heuristics`, `signatures`, `badlist`, `safelist`, `users`, `sessions`, `ontologies` (`crates/gantry-store/src/datastore.rs:88-103`). Empty state: `No collection metrics reported yet.`

### Mail gateway

Only shown if the gateway runs (`--smtp-bind`). Its address and mail server, whether mail arrives and is passed on encrypted, and since the last start: **Delivered unchanged**, **Delivered, something removed**, **Held**, and **Errors**.

### SIEM / Sentinel output sinks

Header **SIEM / Sentinel output sinks**, description `Forward verdicts and alerts to Sentinel, Syslog, Elastic, or webhooks.` Right side: **Add sink** (administrators) or `Read-only · Admin required to manage sinks`.

| Column | Content |
| --- | --- |
| **Sink** | Dot (green `Enabled` / grey `Disabled` tooltip), sink name, and `Last error: {message}` in red when the last delivery failed. |
| **Type** | Badge: `CEF Syslog`, `Splunk`, `Sentinel Webhook`, `Elastic ECS`, `MDE Indicators`, or `Generic Webhook`. |
| **Target** | Display target from the server (for syslog `udp://host:port`; Elastic URL with ` (index=…)`; secrets redacted). Truncated; full value in tooltip. |
| **Min score** | `≥ {min_score}` |
| **Sent / errors** | `{sent} / {errors}` (errors red when above 0), plus relative time of the last send (for example `2 minutes ago`) when present. `{n} waiting`: events that could not be delivered yet; Gantry keeps sending them until they arrive. `{n} withheld (marking)`: events that were not sent because their marking may not leave Gantry. |
| **Actions** | Administrators: **Test** (tooltip `Send synthetic test event to this sink`) and **Delete** (tooltip `Delete sink`). Others: `Read-only`. |

There is no sort, filter or pagination. Sinks created from environment variables appear with IDs such as `env-cef-syslog`, `env-sentinel-webhook`, `env-elastic-ecs`, `env-generic-webhook`, `env-splunk-hec`, `env-mde-indicators`.

Empty state:

> No SIEM output sinks configured yet.
> Click **Add sink** above or configure via `GANTRY_SYSLOG_ADDR`, `GANTRY_SENTINEL_WEBHOOK_URL`, `GANTRY_ELASTIC_URL`, or `GANTRY_WEBHOOK_URL`.

### Fast-path ingress & MCP endpoints

Header **Fast-path ingress & MCP endpoints** with a static badge `TLP:RED Outbound Guard Active` (always shown; it is not driven by configuration).

| Panel | Content |
| --- | --- |
| **Synchronous scan ingress** | **Copy URL** button, `POST {origin}/api/v4/ingest/`, and the description `Strelka-inspired synchronous endpoint … (persist=malicious|always|never).` The server's accepted values are `malicious_only` (alias `malicious`), `always`, `never` (`crates/gantry-server/src/routes/ingest.rs:232-240`). |
| **Model Context Protocol (MCP)** | **Copy URL** button, `POST {origin}/api/v4/mcp`, and a description of the JSON-RPC 2.0 methods `initialize`, `tools/list`, `tools/call`. |

Below, four static reference cards for external engines: **ClamAV (`clamd` INSTREAM)** (`GANTRY_CLAMD_ADDR` or `ClamAV` service config `addr`), **OPSWAT MetaDefender Cloud v4** (`GANTRY_METADEFENDER_API_KEY` or `MetaDefender` service `api_key`), **VirusTotal v3** (`GANTRY_VT_API_KEY` or `VirusTotal` service `api_key`), **CAPEv2 Sandbox** (`GANTRY_CAPE_URL` / `GANTRY_CAPE_TOKEN`). These are text only; configure the services on the [Services](services.md) page or with environment variables.

Copy buttons show a tick and `Copied` for 1.6 seconds; clipboard failures are silently ignored.

### Service health

Header **Service health** with `{n} services`.

| Column | Content |
| --- | --- |
| **Service** | Name |
| **Stage** | `FILTER`, `EXTRACT`, `CORE`, `SECONDARY` or `POST` |
| **Status** | `Enabled` / `Disabled` |
| **Runs** | Run count (administrators only; `0` otherwise) |
| **Errors** | Error count, red when above 0 |

Rows are in server order (alphabetical by service name). Empty state: `No service telemetry reported yet.`

### Security audit log (administrators and auditors)

Header **Security audit log** with how many entries there are, a filter field (placeholder `Action starts with, e.g. auth`) and a **Refresh** button.

| Column | Content |
| --- | --- |
| **Time** | Exact time; relative time in tooltip. |
| **Actor** | Username, or `system`. |
| **Action** | Action code, for example `auth.login`, `auth.logout`, `auth.apikey.create`, `user.create`, `user.update`, `user.password_change`, `user.delete`, `user.mfa.reset`, `service.update`, `siem.sink.add`, `siem.sink.delete`, `siem.dlq.replay`. |
| **Target** | Target identifier, or `—`. |
| **Outcome** | Badge. Green for `ok`, `success`, `allowed`, `created`, `updated`; red for `denied`, `failed`, `failure`, `error`, `blocked`; blue for anything else (for example `mfa_challenge`, `rate_limited`). |

Shows the 50 most recent matching entries, newest first. **Load older entries** adds 50 more. Entries that are written in the meantime wait behind **Show {n} new entries**, so that rows stay in place while somebody reads.

A click on a row shows its details: the time with the time zone, the entry number, and what else was recorded. For a changed setting, that is each field with its value before and after. That a secret changed is shown, but not what it is.

## Controls reference

### Page and section controls

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** (header) | Button | — | Status failure: toast with server message or `Failed to fetch system status`. Failures of sinks, ICAP and MDE calls are silent. | Calls `GET /api/v4/system/status/`, `/system/sinks/`, `/system/icap/`, `/system/mde/` and (admins) `/system/audit/?limit=50`. |
| **OpenAPI 3.1 JSON**, `/api/v4/openapi.json` | Links | — | — | Opens the spec in a new tab. |
| **Prometheus /metrics** | Link | — | Non-admins receive `Administrator privileges required` unless metrics are public. | Opens `/metrics` in a new tab. |
| **Readiness /readyz** | Link | — | — | Opens `/readyz` in a new tab. |
| OpenAPI copy button | Icon button | — | — | Copies `{origin}/api/v4/openapi.json`. |
| **Copy URL** (ingress) | Button | — | — | Copies `{origin}/api/v4/ingest/`. |
| **Copy URL** (MCP) | Button | — | — | Copies `{origin}/api/v4/mcp`. |
| **Add sink** | Button (admins) | — | — | Opens the Add sink dialog. |
| **Test** | Button (admins) | Shows a spinner while testing; Test and Delete on that row are disabled meanwhile. | — | `POST /api/v4/system/sinks/{id}/test/`. Delivers one synthetic event. Success toast: the server message `Successfully delivered test event to {name} ({target})`. Delivery failure: error toast with the delivery error (the server returns HTTP 200 with `success: false`). Unknown ID: `sink '{id}' not found`. The row's counters reload afterwards. |
| **Delete** | Button (admins) | Spinner while deleting. | Asks first (**Delete this sink?**). Failure toast: server message (for example `Sink '{id}' not found`) or `Failed to remove sink {name}`. | `DELETE /api/v4/system/sinks/{id}/`. Removes it from memory and from the persisted `siem_sinks` table. Success toast `Removed sink "{name}"`. Audit action `siem.sink.delete`. |
| Audit action filter | Text input | Empty (all actions) | Applies after a short pause, or at once with Enter. Finds actions that start with the text. | `GET /api/v4/system/audit/?limit=50&offset=&action={text}*` |
| **Refresh** (audit) | Button | Disabled while loading | Failure shows the message inline in the section (or `Unable to load security audit log`). | Reloads the audit log with the current filter. |

### Add SIEM sink dialog

Title **Add SIEM / Telemetry Output Sink**, subtitle `Route Gantry alerts & verdicts to external SIEM, Syslog, Elastic, or SOAR destinations`. Footer: **Cancel** and **Create sink** (`Saving…` with spinner while busy). Closing the dialog (Cancel, X, backdrop, Escape) resets every field to its default.

Common fields:

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Sink Type** | Six option tiles | `CEF Syslog` (`RFC 5424 + CEF v0 (Sentinel / QRadar / Splunk)`), `Splunk` (`HTTP Event Collector (HEC)`), `Sentinel Webhook` (`Azure Monitor DCE/DCR JSON ingestion`), `Elastic ECS` (`ECS 8.11 Elasticsearch _bulk or NDJSON file`), `Generic Webhook` (`JSON POST for SOAR / Slack / Teams / Logic Apps`), `MDE Indicators` (`Closed-loop SHA-256 block/audit push to Microsoft Defender`). Default `CEF Syslog`. | — | Sets `kind`: `cef_syslog`, `splunk_hec`, `sentinel_webhook`, `elastic_ecs`, `generic_webhook`, `mde_indicators`. Switching type keeps already-typed values in shared fields. |
| **Display Name** | Text (required) | Empty. Placeholder varies by type: `e.g. Microsoft Sentinel AMA Syslog`, `e.g. SOC Splunk`, `e.g. Azure Monitor Sentinel DCR`, `e.g. SOC Elastic ECS Cluster`, `e.g. AU Government MDE Auto-Block`, `e.g. SOAR Triage Webhook`. | Browser `required`; client toast `Sink name is required`; server `Sink 'name' is required`. | `name` |
| **Minimum Score Threshold** | Number, `min=0`, `max=10000` | `500`. Hint: `0 = all scans · 100 = suspicious and above · 500 = malicious and above` | Negative values clamp to `0`; blank becomes `0`. The max is a browser hint only. | `min_score`. Events below the threshold are not sent. For MDE, a value of `0` is sent as `500` (`StatusPage.tsx:339`). |

All sinks are created with `enabled: true`. There is no edit or enable/disable control; to change a sink, delete it and add it again.

Fields for **CEF Syslog**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **Protocol** | Select | `TLS` (default), `TCP`, `UDP` | — | `protocol`. The dialog warns that `TCP` and `UDP` are not encrypted. |
| **Syslog Host / IP** | Text (required) | `127.0.0.1`; placeholder `10.0.10.25` | Client: `Syslog host is required`. Server: `cef_syslog host contains forbidden characters` (whitespace, `/`, `\`, `@`, `?`, `#`), and the outbound host checks (`SIEM sink host '{host}' is blocked (cloud metadata / link-local address)` or `… (cloud metadata / non-global special-purpose IP)`). Loopback and private (RFC 1918) addresses are allowed. | `host`; also `target` = `{protocol}://{host}:{port}` |
| **Port** | Number, `min=1`, `max=65535` (required) | `6514` for TLS, otherwise `514` | Out-of-range values are clamped to 1–65535; blank becomes the default. Follows the protocol until you change it. | `port` |
| **CA Certificate (PEM)** | Text area (required), TLS only | Empty; placeholder `-----BEGIN CERTIFICATE-----` | Server, when delivering: `invalid syslog TLS ca_cert_pem: …`. Select **Test** to check it. | `ca_cert_pem`. The authority that issued the collector's certificate. Nothing is sent to a collector that cannot be verified with it. |
| **Name in the Certificate (optional)** | Text, TLS only | Empty | — | `tls_server_name`, if the certificate has another name than **Syslog Host / IP**. |

Fields for **Splunk**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **Splunk URL** | Text (required) | Empty; placeholder `https://splunk.internal:8088` | Client: `Splunk URL is required`. Server: URL validator messages as for Sentinel. | `url` and `target`. `/services/collector/event` is added if the URL does not have it. |
| **Index (optional)** | Text | Empty: the default index of the token | — | `index` |
| **HEC Token** | Password (required) | Empty | — | `hec_token` |

Fields for **Sentinel Webhook**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **Target Webhook URL** | Text (required) | Empty; placeholder `https://<dce>.ingest.monitor.azure.com/dataCollectionRules/.../streams/Custom-GantryAlerts_CL?api-version=2023-01-01` | Client: `Sentinel webhook URL is required`. Server URL validator: `SIEM sink URL must use 'https://' or 'http://' scheme`, `SIEM sink URL must not be empty or contain control/whitespace characters`, `SIEM sink URL is missing a valid host`, `SIEM sink URL authority must not contain backslashes`, `SIEM sink host '{host}' is blocked (trailing dot not permitted)`, and the blocked-host messages above. | `url` and `target` |
| **Bearer Token (optional)** | Password | Empty; placeholder `Stored server-side and redacted in API responses` | — | `bearer_token` (omitted if blank) |

Fields for **Elastic ECS**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **Elasticsearch URL or Local NDJSON Path** | Text (required) | Empty; placeholder `https://elastic.internal:9200 or gantry-ecs.ndjson` | Client: `Elasticsearch URL or NDJSON path is required`. A value starting `http://` or `https://` is sent as `url` (URL validator applies); anything else as `ndjson_path`, which the server confines: `elastic_ecs ndjson_path must not contain '..' path traversal components`, `elastic_ecs ndjson_path must end with '.ndjson', '.jsonl', or '.log'`, `elastic_ecs ndjson_path cannot target the SQLite database`, `elastic_ecs ndjson_path must reside inside Gantry's data directory ({dir})`, `elastic_ecs ndjson_path must not target a symlink`. A bare filename is written to `{data_dir}/sinks/{name}`. | `url` or `ndjson_path`, plus `target` |
| **Index / Data Stream Name** | Text | `gantry-events` | Blank becomes `gantry-events` in the client. | `index` |
| **Elastic API Key (optional)** | Password | Empty | — | `api_key` |

Fields for **Generic Webhook**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **Target Webhook URL** | Text (required) | Empty; placeholder `https://soar.internal/hooks/gantry` | Client: `Webhook URL is required`. Server: URL validator messages as for Sentinel. | `url` and `target` |
| **Secret Header Value (optional)** | Password | Empty | — | `secret_header`; sent on each delivery as the `X-Gantry-Secret` request header (`crates/gantry-core/src/sinks.rs:3003-3016`). |

Fields for **MDE Indicators**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **MDE Geo Endpoint** | Select | `Australia (au.api.security.microsoft.com)` (default), `Global (api.security.microsoft.com)`, `Europe (eu.api.security.microsoft.com)`, `United Kingdom (uk.api.security.microsoft.com)`, `United States (us.api.security.microsoft.com)` | URL validator. | `api_url` and `target` (`https://…`) |
| **Entra ID Tenant ID** | Text (required) | Empty; placeholder `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` | Client: `Entra ID Tenant ID and Client ID are required`. Server: `mde_indicators sink requires 'tenant_id'`. No GUID format check. | `tenant_id` |
| **App Registration Client ID** | Text (required) | Empty; same placeholder | Same client message; server `mde_indicators sink requires 'client_id'`. | `client_id` |
| **Client Secret Env Var (recommended)** | Text | `GANTRY_MDE_CLIENT_SECRET` | Blank becomes the default. Server: must start with `GANTRY_MDE_`, have at least one character after it, be at most 64 characters and contain only `A–Z`, `0–9`, `_`; otherwise `mde_indicators client_secret_env must be an allowlisted GANTRY_MDE_* variable name`. | `client_secret_env` — name of the environment variable on the server holding the Entra ID client secret. |
| **Inline Client Secret (optional)** | Password | Empty; placeholder `Leave blank to read from env var` | — | `client_secret` (stored server-side, redacted in responses). |
| **Indicator Action** | Select | `Block (prevent execution)` (default), `BlockAndRemediate (block + quarantine)`, `Warn (user bypass allowed)`, `Audit (log alert only)` | Server rejects any other value: `Invalid MDE indicator action '{x}'; expected Audit, Warn, Block, or BlockAndRemediate`. | `action` |
| **Expiration (days)** | Number, `min=1`, `max=3650` | `90` | Client clamps to 1–3650; blank becomes `90`. Server also clamps. | `expiration_days` — lifetime of each pushed indicator. |

Only files that analysis found malicious are pushed. A transfer that a reviewer rejects, or a file that a rebuild policy does not allow, is not, and neither is a file on the safelist or one whose alert was marked as not malicious.

The API also accepts `token_url` for MDE, and `sourcetype` and `source` for Splunk, which the UI does not offer.

Regardless of sink type, the server drops events marked `TLP:AMBER+STRICT` / `TLP:RED` (and `PROTECTED` and above under the AU PSPF/ISM preset) unless `GANTRY_SIEM_ALLOW_RESTRICTED=true` (`crates/gantry-core/src/sinks.rs:3851-3880`).

## User flows

### Check platform health

1. Open **System → Status**.
2. Read the telemetry strip: **Status**, **Version**, **Uptime**, **Queue depth**, **Storage size**, **Parser sandbox**.
3. Hover **Parser sandbox** to see the full sandbox mode string.
4. Scroll to **Service health** to see which services are enabled and their run/error counts (administrators).
5. Wait for the 10-second auto-refresh or select **Refresh**.
   - Failure: toast with the server message or `Failed to fetch system status`.

### Read ICAP status

1. Open **System → Status** and find **ICAP server (RFC 3507) & OpenAPI 3.1**.
2. Check the badge: **ICAP Active** means the ICAP listener is bound; **ICAP Standby** means `GANTRY_ICAP_BIND` is not set.
3. Read **ICAP bind** (address and `Policy: {name}`), **ICAP requests** (with `Errors`), **Clean** (`204 / Verified`), **Sanitised** (`200 / Rebuilt`) and **Disallowed** (`403 / Blocked`).
4. Counters update with each refresh. ICAP is configured only through server settings (`GANTRY_ICAP_BIND`, `GANTRY_ICAP_POLICY`, `GANTRY_ICAP_TLS_CERT`, `GANTRY_ICAP_TLS_KEY`); there are no ICAP controls on this page.

### Check MDE integration (administrator)

1. Open **System → Status** and find **Microsoft Defender for Endpoint (MDE)**.
2. Read each layer's status and detail line. For Layer 1, `Set GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` means no local engine command is configured.
3. Layer 3 counts the `MDE Indicators` sinks in the sinks table.

### Add a CEF Syslog sink (administrator)

1. Select **Add sink**.
2. Leave **Sink Type** on **CEF Syslog**.
3. Enter a **Display Name**.
4. Choose **Protocol** `UDP` or `TCP`.
5. Enter **Syslog Host / IP** and **Port** (default `514`).
6. Set **Minimum Score Threshold** (default `500`).
7. Select **Create sink**.
   - Success: toast `Added SIEM sink "{name}"`; dialog closes and resets; the sink appears in the table. Audit action `siem.sink.add`.
   - Failure: toast with the client or server message (see the tables above); the dialog stays open.

### Add a Microsoft Sentinel webhook sink (administrator)

1. Select **Add sink**, then **Sentinel Webhook**.
2. Enter **Display Name** and the DCE/DCR ingestion URL in **Target Webhook URL**.
3. Optionally enter **Bearer Token (optional)**.
4. Set **Minimum Score Threshold** and select **Create sink**.
   - Success and failure as above.

### Add an Elastic ECS sink (administrator)

1. Select **Add sink**, then **Elastic ECS**.
2. Enter **Display Name**.
3. In **Elasticsearch URL or Local NDJSON Path**, enter either the cluster URL (for example `https://elastic.internal:9200`) to post to the `_bulk` API, or a file name ending `.ndjson`, `.jsonl` or `.log` to write NDJSON inside the Gantry data directory.
4. Set **Index / Data Stream Name** (default `gantry-events`).
5. Optionally enter **Elastic API Key (optional)**.
6. Set **Minimum Score Threshold** and select **Create sink**.
   - Failure (path outside the data directory): toast `elastic_ecs ndjson_path must reside inside Gantry's data directory (…)`.

### Add a generic webhook sink (administrator)

1. Select **Add sink**, then **Generic Webhook**.
2. Enter **Display Name** and **Target Webhook URL**.
3. Optionally enter **Secret Header Value (optional)**; the receiver can check the `X-Gantry-Secret` header.
4. Set **Minimum Score Threshold** and select **Create sink**.

### Add an MDE Indicators sink (administrator)

1. Select **Add sink**, then **MDE Indicators**.
2. Enter **Display Name**.
3. Choose **MDE Geo Endpoint** (default Australia).
4. Enter **Entra ID Tenant ID** and **App Registration Client ID**.
5. Either keep **Client Secret Env Var (recommended)** as `GANTRY_MDE_CLIENT_SECRET` (and set that variable on the server) or enter **Inline Client Secret (optional)**.
6. Choose **Indicator Action** and **Expiration (days)**.
7. Set **Minimum Score Threshold** (default `500`) and select **Create sink**.
   - Failure: `mde_indicators client_secret_env must be an allowlisted GANTRY_MDE_* variable name` if the env var name does not match the allowlist.

### Test a sink (administrator)

1. In the sinks table, select **Test** on the row.
2. Wait for the spinner to finish.
   - Success: toast `Successfully delivered test event to {name} ({target})`; **Sent** increments and the last-sent time updates.
   - Failure: error toast with the delivery error; **errors** increments and `Last error: …` appears under the sink name.

### Delete a sink (administrator)

1. Select **Delete** on the row, then **Delete sink** to confirm. Events that still wait to be delivered to it are deleted too.
   - Success: toast `Removed sink "{name}"`; the row disappears.
   - Failure: toast with the server message.
2. Environment-defined sinks (IDs starting `env-`) can be deleted, but behaviour unclear from source: they are rebuilt from environment variables at start-up, so they are likely to reappear after a restart.

### Events that could not be delivered

Events that could not be delivered are kept, also across a restart, and sent again every 30 seconds, less often (up to every 15 minutes) to a receiver that stays down. Each sink keeps its newest 5,000. The table shows how many are waiting. To look at them, or to send them at once, use `GET /api/v4/system/sinks/{id}/dlq` to list up to 200 dead-lettered events and `POST /api/v4/system/sinks/{id}/dlq/replay` to replay up to 200 (administrators only). Replay writes a `siem.dlq.replay` audit entry.

### Read and filter the security audit log (administrator)

1. Scroll to **Security audit log**.
2. Type the start of an action, for example `auth` or `user.update`. The list follows as you type.
   - No matches: `No entries with actions starting "{filter}".`
   - Failure: the error message is shown above the table.
3. Click a row to see what was changed. **Load older entries** goes further back.
4. Clear the field to show all actions again.

### Verify or export the audit log

Not available in the UI. Use `GET /api/v4/system/audit/verify` (hash-chain verification) and `GET /api/v4/system/audit/export` (`format=json|csv`, optional RFC 3339 `from`/`to`), both admin-only.

## States

| State | What is shown |
| --- | --- |
| Loading | The header **Refresh** icon spins. Before the first response the strip shows fallbacks (`ONLINE`, `v0.1.0`, `0s`, `0`, `0 B`, `IN-PROCESS`). The audit **Refresh** button is disabled while the audit log loads. |
| Empty | `No collection metrics reported yet.`; `No SIEM output sinks configured yet.` (with configuration hint); `No service telemetry reported yet.`; `No entries yet.` |
| Error | Status call: toast with server message or `Failed to fetch system status`. Sinks, ICAP and MDE errors are silent and leave the previous data (or the empty/fallback state). Audit errors appear inline in the audit section. |
| Permission denied | No 403 page. Non-administrators see `Read-only · Admin required to manage sinks`, `Read-only` in the sink **Actions** column, no audit section, and fallback values where the server withholds data (see the access table). |

Toasts dismiss automatically after 4.5 seconds; at most five are visible.

## Related API endpoints

- `GET /api/v4/system/status/` — runtime status; reduced fields for non-admins (auth: any signed-in user).
- `GET /api/v4/system/icap/` — ICAP counters (auth: any signed-in user).
- `GET /api/v4/system/smtp/` — mail gateway counters (auth: any signed-in user).
- `GET /api/v4/system/mde/` — MDE three-layer status (auth: admin session, or admin API key with `E`/`C` ACL).
- `GET /api/v4/system/sinks/` — list sinks (auth: admin).
- `POST /api/v4/system/sinks/` — add a sink; kinds `cef_syslog`, `splunk_hec`, `sentinel_webhook`, `elastic_ecs`, `generic_webhook`, `mde_indicators` (auth: admin).
- `DELETE /api/v4/system/sinks/{id}/` — remove a sink (auth: admin).
- `POST /api/v4/system/sinks/{id}/test/` — send a synthetic event (auth: admin).
- `GET /api/v4/system/sinks/{id}/dlq` — list dead-lettered events (auth: admin; no UI).
- `POST /api/v4/system/sinks/{id}/dlq/replay` — replay dead-lettered events (auth: admin; no UI).
- `GET /api/v4/system/audit/?limit=&offset=&action=` — audit log, `limit` clamped to 1–500 (auth: admin).
- `GET /api/v4/system/audit/verify` — verify the audit hash chain (auth: admin; no UI).
- `GET /api/v4/system/audit/export?format=json|csv&from=&to=` — export (auth: admin; no UI).
- `GET /metrics` — Prometheus metrics (auth: admin unless `GANTRY_METRICS_PUBLIC=true`).
- `GET /readyz`, `GET /healthz`, `GET /api/v4/openapi.json` — unauthenticated.
- `WS /api/v4/ws/events` — global event stream behind the side-rail **Stream** indicator.
