# System status

> Route: `/status` · Source: `frontend/src/pages/StatusPage.tsx` · Access: any signed-in user can open the page; SIEM sinks and tests of the antivirus engines are for administrators, and the security audit log is for administrators and auditors

![System status, ICAP telemetry, SIEM sinks and audit log](../../assets/screenshots/06-siem-status.png)

## Purpose and access

The System status page shows the version, uptime, storage and queue of the server, the web and mail gateways, the antivirus engines and threat intelligence services, the SIEM sinks that results go to, the addresses for programs, and the security audit log. Administrators also test engines here, and add, test and delete SIEM sinks.

It is reached from **System → Status** in the nav, and from **Not updating** at the bottom of the side rail, which is there while live updates are cut off.

| Section | Non-administrator | Administrator |
| --- | --- | --- |
| Server | **Version** and **Running for**. **Storage** is empty, and **Files waiting** and **Sandbox** are missing, because the server omits those fields for non-admins (`crates/gantry-server/src/routes/system.rs:684-692`). | All values. |
| Web gateway (ICAP) | Visible, if it runs (`GET /api/v4/system/icap/` accepts any signed-in user). | Visible, if it runs. |
| Mail gateway | Visible, if it runs. | Visible, if it runs. |
| Antivirus and threat intelligence | Names, and **Active**, **Unavailable** or **Not configured**. | Details, **Test**, and the settings of what is not set up. |
| Results go to | Not rendered. | Table, **Add sink**, **Test**, **Delete**. |
| Addresses for programs | Visible. | Visible. |
| Security audit log | Only for auditors. | Visible. |

The page refreshes itself every 10 seconds (`StatusPage.tsx:313-317`), re-requesting status, sinks, ICAP, the mail gateway and the antivirus engines. The audit log looks for new entries by itself.

## Layout

### Header

- Heading: **System status**
- **Refresh** button (icon spins while the status call is loading). Refreshes every section but the audit log, which has its own.

If entries are missing from the audit log, an alert below the header says how many, and that the server log says what is missing. If the audit log cannot be written to, it says "The audit log cannot be written to, so no files are released. Check that the server's disk is not full."

### Server

| Field | Value |
| --- | --- |
| **Version** | Version of the server. |
| **Running for** | Formatted as `{d}d {h}h {m}m`, with seconds only when under an hour (for example `3m 12s`). |
| **Storage** | File store size (`B`, `KB`, `MB`, `GB`, `TB`). |
| **Files waiting** | Dispatcher queue depth. Only shown when files are waiting. |
| **Sandbox** | **On**, or in red **Off: files are opened in the server itself** (tooltip: the server's `sandbox_mode`). |

### Web gateway (ICAP)

Only shown if the gateway runs (`GANTRY_ICAP_BIND`, for example `0.0.0.0:1344`).

The line below the heading says whether uploads are checked: `Uploads must satisfy the "{policy}" transfer policy for {marking}. {n} blocked.`, or in red "Uploads are not checked for protective markings, caveats, dirty words, or DLP, so ICAP will not stop marked files leaving. Set --icap-upload-policy to check them."

| Field | Value |
| --- | --- |
| **Address** | Bind address |
| **CDR policy** | `GANTRY_ICAP_POLICY`, default `default` |
| **Requests** | Total ICAP requests |
| **Cleaned** | Files that were passed on cleaned |
| **Blocked** | Files that the policy does not allow, and how many of them `with malware` |
| **Not scanned** | `{n}: check the antivirus engines`. Only shown when there are any. |
| **Errors** | Only shown when there are any. |

### Mail gateway

Only shown if the gateway runs (`--smtp-bind`). Its address and mail server, whether mail arrives and is passed on encrypted, and since the last start: **Delivered unchanged**, **Delivered, something removed**, **Held**, and **Errors**.

### Antivirus and threat intelligence

One row for each engine or service that is set up: its name, what is known about it (for example the version and age of its definitions), and **Test** (administrators). **Does not answer** in red means that it cannot be reached; **Does not answer, so files are held** that Gantry lets nothing through until it answers. After a test, the row says **Works** or **Failed**, how long it took, and the answer.

Below, **Not set up** opens the list of the others, for administrators with the environment variables that set them up:

| Engine | Settings |
| --- | --- |
| **ClamAV (clamd INSTREAM)** | `GANTRY_CLAMD_ADDR` (+ `GANTRY_CLAMAV_FAIL_CLOSED=true`) |
| **Microsoft Defender Local (mdatp / MpCmdRun)** | `GANTRY_MDE_LOCAL_CMD` (+ `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`) |
| **Microsoft Defender Cloud API (Entra ID)** | `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET` |
| **OPSWAT MetaDefender Core (On-Prem Multi-AV)** | `GANTRY_METADEFENDER_CORE_URL` (+ `GANTRY_METADEFENDER_CORE_API_KEY`) |
| **Commercial ICAP Multi-AV Pool** | `GANTRY_ICAP_AV_ENDPOINTS` (e.g. `eset=icap://host:1344/avscan`) |
| **OPSWAT MetaDefender Cloud v4** | `GANTRY_METADEFENDER_API_KEY` |
| **VirusTotal v3** | `GANTRY_VT_API_KEY` |

**Built-in YARA Scanner** is always active.

### Results go to (administrators only)

The SIEM sinks. Header **Results go to** with **Add sink**.

| Column | Content |
| --- | --- |
| **Name** | Sink name, and below it the type: **CEF Syslog**, **Splunk**, **Sentinel Webhook**, **Elastic ECS**, **MDE Indicators**, or **Generic Webhook**. **Paused** if the sink is disabled. The error in red when the last delivery failed. |
| **Address** | Display target from the server (for syslog `udp://host:port`; Elastic URL with ` (index=…)`; secrets redacted). Full value in tooltip. |
| **What is sent** | `Results from a score of {min_score}`, or `All results`, followed by `, audit log` if the sink gets that too. |
| **Sent** | How many events were sent. Below it, when there are any: `{n} failed`; `{n} waiting`, events that could not be delivered yet and that Gantry keeps sending until they arrive; `{n} kept back for their marking`, events that were not sent because their marking may not leave Gantry. |
| Actions (no visible heading) | **Delete** and **Test**. |

There is no sort, filter or pagination. Sinks created from environment variables appear with IDs such as `env-cef-syslog`, `env-sentinel-webhook`, `env-elastic-ecs`, `env-generic-webhook`, `env-splunk-hec`, `env-mde-indicators` in the API.

Empty state: "Send verdicts, alerts, and the audit log to a SIEM such as Sentinel, Splunk, or Elastic."

### Addresses for programs

Each with a copy button:

| Text | Address | Notes |
| --- | --- | --- |
| **Scan a file and wait for the verdict** | `{origin}/api/v4/ingest/` | |
| **Tools for an AI assistant (MCP)** | `{origin}/api/v4/mcp` | |
| **Description of the API (OpenAPI)** | `{origin}/api/v4/openapi.json` | Unauthenticated. |
| **Metrics (Prometheus)** | `{origin}/metrics` | Admin-only unless `GANTRY_METRICS_PUBLIC=true` (`system.rs:177-185`). |
| **Whether the server is ready** | `{origin}/readyz` | Unauthenticated; returns `{"status":"ready"…}` (200) or `not_ready` (503). |

Copy buttons show a tick for 1.6 seconds; clipboard failures are silently ignored.

### Security audit log (administrators and auditors)

Header **Security audit log** with how many entries there are, a filter field (placeholder `Action starts with, e.g. auth`) and a **Refresh** button. An auditor also needs the highest clearance, because entries can name files of any classification.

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
| **Refresh** (header) | Button | — | Status failure: toast with server message or `Failed to fetch system status`. Failures of the other calls are silent. | Calls `GET /api/v4/system/status/`, `/system/icap/`, `/system/smtp/`, `/av/health` and (admins) `/system/sinks/`. |
| **Test** (engine) | Button (admins) | `Testing…` meanwhile | Failure: toast `{name}: {message}`, and the row says **Failed**. | `POST /api/v4/av/test`. Success: toast `{name}: {message}`, and the row says **Works**. |
| **Not set up** | Fold-out | Closed | — | Lists the engines and services that are not set up. |
| Copy buttons | Icon buttons | — | — | Copy the address next to them. |
| **Add sink** | Button (admins) | — | — | Opens the Add sink dialog. |
| **Test** (sink) | Button (admins) | `Testing…` meanwhile; Test and Delete on that row are disabled meanwhile. | — | `POST /api/v4/system/sinks/{id}/test/`. Delivers one synthetic event. Success toast: the server message `Successfully delivered test event to {name} ({target})`. Delivery failure: error toast with the delivery error (the server returns HTTP 200 with `success: false`). Unknown ID: `sink '{id}' not found`. The row's numbers reload afterwards. |
| **Delete** | Button (admins) | `Deleting…` meanwhile | Asks first (**Delete this sink?**). Failure toast: server message (for example `Sink '{id}' not found`) or `Failed to remove sink {name}`. | `DELETE /api/v4/system/sinks/{id}/`. Removes it from memory and from the persisted `siem_sinks` table. Success toast `Removed sink "{name}"`. Audit action `siem.sink.delete`. |
| Audit action filter | Text input | Empty (all actions) | Applies after a short pause, or at once with Enter. Finds actions that start with the text. | `GET /api/v4/system/audit/?limit=50&offset=&action={text}*` |
| **Refresh** (audit) | Button | Disabled while loading | Failure shows the message inline in the section (or `Unable to load security audit log`). | Reloads the audit log with the current filter. |

### Add SIEM sink dialog

Title **Add SIEM / Telemetry Output Sink**, subtitle `Send verdicts, alerts, and, if chosen, the audit log to a SIEM, syslog, Elastic, or SOAR`. Footer: **Cancel** and **Create sink** (`Saving…` with spinner while busy). Closing the dialog resets every field to its default. Once something was entered, a click on the backdrop does nothing, and X and Escape ask first (**Close without saving?**).

Common fields:

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Sink Type** | Six option tiles | `CEF Syslog` (`RFC 5424 + CEF v0 (Sentinel / QRadar / Splunk)`), `Splunk` (`HTTP Event Collector (HEC)`), `Sentinel Webhook` (`Azure Monitor DCE/DCR JSON ingestion`), `Elastic ECS` (`ECS 8.11 Elasticsearch _bulk or NDJSON file`), `Generic Webhook` (`JSON POST for SOAR / Slack / Teams / Logic Apps`), `MDE Indicators` (`Closed-loop SHA-256 block/audit push to Microsoft Defender`). Default `CEF Syslog`. | — | Sets `kind`: `cef_syslog`, `splunk_hec`, `sentinel_webhook`, `elastic_ecs`, `generic_webhook`, `mde_indicators`. Switching type keeps already-typed values in shared fields. |
| **Display Name** | Text (required) | Empty. Placeholder varies by type: `e.g. Microsoft Sentinel AMA Syslog`, `e.g. SOC Splunk`, `e.g. Azure Monitor Sentinel DCR`, `e.g. SOC Elastic ECS Cluster`, `e.g. AU Government MDE Auto-Block`, `e.g. SOAR Triage Webhook`. | Browser `required`; client toast `Sink name is required`; server `Sink 'name' is required`. | `name` |
| **Minimum Score Threshold** | Number, `min=0`, `max=10000` | `500`. Hint: `0 = all scans · 100 = suspicious and above · 500 = malicious and above` | Negative values clamp to `0`; blank becomes `0`. The max is a browser hint only. | `min_score`. Events below the threshold are not sent. For MDE, a value of `0` is sent as `500` (`StatusPage.tsx:437`). |
| **Also send the audit log** | Checkbox, not for **MDE Indicators** | Off. Help: "Sends every entry, whatever the minimum score, including sign-ins, changes to settings, and transfer reviews. Account names and the addresses that people sign in from are sent. File names are not. To change this later, delete the sink and add it again." | — | `audit_events` |

All sinks are created with `enabled: true`. There is no edit or enable/disable control; to change a sink, delete it and add it again.

Fields for **CEF Syslog**:

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **Protocol** | Select | `TLS` (default), `TCP`, `UDP` | — | `protocol`. The dialog warns that `TCP` and `UDP` are not encrypted. |
| **Syslog Host / IP** | Text (required) | Empty; placeholder `10.0.10.25` | Client: `Syslog host is required`. Server: `cef_syslog host contains forbidden characters` (whitespace, `/`, `\`, `@`, `?`, `#`), and the outbound host checks (`SIEM sink host '{host}' is blocked (cloud metadata / link-local address)` or `… (cloud metadata / non-global special-purpose IP)`). Loopback and private (RFC 1918) addresses are allowed. | `host`; also `target` = `{protocol}://{host}:{port}` |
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
2. Read **Version**, **Running for**, **Storage** and **Sandbox**. **Files waiting** is only there when files are waiting.
3. Read **Antivirus and threat intelligence**. Every engine that is set up should answer.
4. Wait for the 10-second refresh or select **Refresh**.
   - Failure: toast with the server message or `Failed to fetch system status`.

The [Services](services.md) page says which services are on, and how often each ran and failed.

### Read ICAP status

1. Open **System → Status** and find **Web gateway (ICAP)**. If it is not there, `GANTRY_ICAP_BIND` is not set.
2. Check that the line below the heading names a transfer policy, if marked files may not leave over the web.
3. Read **Requests**, **Cleaned** and **Blocked**. **Not scanned** and **Errors** are only there when something went wrong.
4. The numbers update with each refresh. ICAP is configured only through server settings (`GANTRY_ICAP_BIND`, `GANTRY_ICAP_POLICY`, `GANTRY_ICAP_TLS_CERT`, `GANTRY_ICAP_TLS_KEY`); there are no ICAP controls on this page.

### Check MDE integration (administrator)

1. Open **System → Status** and find **Antivirus and threat intelligence**.
2. Read the rows **Microsoft Defender Local (mdatp / MpCmdRun)** and **Microsoft Defender Cloud API (Entra ID)**. If they are under **Not set up**, the environment variables that they need are next to them.
3. Select **Test** on a row to try it out.
4. Indicators that Gantry pushes to Defender are a sink of the type **MDE Indicators** under **Results go to**.

### Add a CEF Syslog sink (administrator)

1. Select **Add sink**.
2. Leave **Sink Type** on **CEF Syslog**.
3. Enter a **Display Name**.
4. Choose **Protocol**. `TLS` also needs the **CA Certificate (PEM)**; `TCP` and `UDP` are not encrypted.
5. Enter **Syslog Host / IP** and **Port** (default `6514` for TLS, otherwise `514`).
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

1. Under **Results go to**, select **Test** on the row.
2. Wait while the button says **Testing…**.
   - Success: toast `Successfully delivered test event to {name} ({target})`, and **Sent** increments.
   - Failure: error toast with the delivery error; `{n} failed` increments and the error appears under the sink name.

### Delete a sink (administrator)

1. Select **Delete** on the row, then **Delete sink** to confirm. Events that still wait to be delivered to it are deleted too.
   - Success: toast `Removed sink "{name}"`; the row disappears.
   - Failure: toast with the server message.
2. Environment-defined sinks (IDs starting `env-`) can be deleted, but come back when Gantry restarts. The dialog says so.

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
| Loading | The header **Refresh** icon spins. Before the first response **Version** and **Storage** are empty, and **Running for** says `0s`. The audit **Refresh** button is disabled while the audit log loads. |
| Empty | `Send verdicts, alerts, and the audit log to a SIEM such as Sentinel, Splunk, or Elastic.`; `No entries yet.` |
| Error | Status call: toast with server message or `Failed to fetch system status`. Errors of the sinks, gateways and engines are silent and leave the previous data, or the section out. Audit errors appear inline in the audit section. |
| Permission denied | No 403 page. Non-administrators do not see the sinks, nor the audit log unless they are auditors, and get fewer details where the server withholds them (see the access table). |

Toasts dismiss automatically after 4.5 seconds; at most five are visible.

## Related API endpoints

- `GET /api/v4/system/status/` — runtime status; reduced fields for non-admins (auth: any signed-in user).
- `GET /api/v4/system/icap/` — ICAP counters (auth: any signed-in user).
- `GET /api/v4/system/smtp/` — mail gateway counters (auth: any signed-in user).
- `GET /api/v4/av/health` — antivirus engines and threat intelligence services (auth: any signed-in user; details for admins only).
- `POST /api/v4/av/test` — test one of them (auth: admin).
- `GET /api/v4/system/mde/` — MDE three-layer status (auth: admin session, or admin API key with `E`/`C` ACL; no UI).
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
- `WS /api/v4/ws/events` — global event stream; while it is cut off, the side rail says **Not updating**.
