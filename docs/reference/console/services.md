# Services

> Route: `/manage/services` · Source: `frontend/src/pages/ServicesPage.tsx` · Access: any signed-in user can view; only administrators can enable, disable or configure services

![Analysis services page](../../assets/screenshots/05-services.png)

## Purpose and access

The Services page lists every analysis service registered with the server, grouped by pipeline stage, with run and error counters. Administrators use it to switch services on or off and to edit a service's timeout, file-type filters and configuration JSON.

| Who | What they can do |
| --- | --- |
| Any signed-in user | View the service list (`GET /api/v4/service/all/`). For non-administrators the server replaces every `config` value with `[REDACTED]`, drops hidden submission parameters and redacts sensitive ones (`crates/gantry-server/src/routes/service.rs:29-46`, `:116-129`). The page does not display `config` to non-administrators anyway. |
| Administrator (`is_admin`) | Everything above, plus the enable/disable switch and the **Configure** dialog (`PUT /api/v4/service/{name}/`, handler requires `AdminUser`, `service.rs:200-206`). An API key also needs the `E` or `C` ACL for the update call. |

The UI decides which controls to render from `user.is_admin` (`ServicesPage.tsx:13`). Non-administrators never see the switch or **Configure** button, so they cannot trigger a 403 from this page.

The nav item is **Services** under **Detection**. The page heading is **Analysis services**.

## Layout

### Header

- Heading: **Analysis services**
- Subheading: `Staged execution order: FILTER → EXTRACT → CORE → SECONDARY → POST.`
- Counter (only when at least one service exists): `{enabled} / {total} enabled`
- **Refresh** button (icon spins while loading).

### Read-only banner (non-administrators only)

`Read-only view — administrator privileges are required to toggle or reconfigure analysis services.` (`ServicesPage.tsx:130-138`)

### Stage sections

One section per stage, in this fixed order: `FILTER`, `EXTRACT`, `CORE`, `SECONDARY`, `POST` (`ServicesPage.tsx:9`). Stages with no services are not shown. A service with no stage is treated as `CORE` (`:44`).

Section header: `Stage 01 · FILTER` (number is the 1-based position, zero-padded) and on the right `{enabled} / {count} active`.

Within each section services appear in the order returned by the server, which is alphabetical by name (`ORDER BY name ASC`, `crates/gantry-store/src/datastore.rs:2482`). There is no sort or filter control.

#### Desktop table (medium screens and wider)

| Column | Content |
| --- | --- |
| **Service** | Service name, `v{version}`, an **Ext** badge (tooltip `External worker service`) when `is_external` is true, and the category underneath. |
| **Description** | Service description, or `Built-in analysis service.` when empty. Truncated; full text in tooltip. |
| **Accepts / timeout** | The `accepts` regex (or `.*` when empty) `·` `{timeout}s`. If a `rejects` regex is set, a second line `! {rejects}` is shown. Tooltip: `accepts: … | rejects: …`. |
| **Runs** | `stats.runs` (or `stats.total_runs`), locale-formatted; `0` when absent. |
| **Errors** | `stats.errors`; shown bold red when greater than 0. |
| **Controls** | Administrators: enable/disable switch and **Configure** button. Others: a dot with `Enabled` or `Disabled`. |

#### Mobile cards (below the medium breakpoint)

Each service is a card with the same information: name, `v{version}`, **Ext** badge, category, switch and **Configure** (administrators) or `Enabled`/`Disabled` (others), description, then a footer line `{accepts}` · `{timeout}s timeout` · `{runs} runs` and, only if errors are above 0, `{errors} errors`.

### Configure dialog (administrators only)

Opened by **Configure**. Title `Configure {service name}`, subtitle `{STAGE} · {category}`. Contains the four fields below and footer buttons **Cancel** and **Save changes** (`Saving…` while the request is in flight). The dialog closes on **Cancel**, the close (X) button, the backdrop, or the Escape key; closing discards edits.

## Controls reference

### Page controls

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | Load failure shows an error toast with the server message, or `Failed to load services`. | `GET /api/v4/service/all/` |
| Enable/disable switch (aria-label `Enable {name}` / `Disable {name}`) | Toggle (`role="switch"`) | Reflects `enabled` | Rendered only for administrators. On failure: error toast with the server message or `Failed to update {name}`. | `PUT /api/v4/service/{name}/` with `{ "enabled": true|false }`. Success toast `{name} enabled` / `{name} disabled`. Takes effect immediately with no confirmation. Disabling also drains that service's pending external-worker queue (`crates/gantry-core/src/registry.rs:703-711`). |
| **Configure** | Button | — | Rendered only for administrators. | Opens the Configure dialog, pre-filled from the current service spec. |

### Configure dialog fields

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Timeout (seconds)** | Number input | Pre-filled with the service timeout, or `60` if unset. HTML `min=5`, `max=600`. | The min/max are HTML hints only: the dialog is not a `<form>`, so they are not enforced on save. An empty or `0` value is replaced with `60` as you type (`ServicesPage.tsx:448`). The server rejects `0` with `Service timeout must be greater than 0` and accepts any other positive integer. | Sent as `timeout`. |
| **Accepts Regex** | Text input | Pre-filled with `accepts`, or `.*` if empty. | Server trims it and rejects an empty value: `Service 'accepts' regex cannot be empty`. The server does **not** check that the pattern compiles on this endpoint. An invalid pattern is saved, and at dispatch time the service is then skipped for every file (`crates/gantry-core/src/dispatcher.rs:1998-2004`). | Sent as `accepts`. Matched against the identified file type (for example `document/pdf`). `.*` or empty means all types. |
| **Rejects Regex** | Text input | Pre-filled with `rejects`, or empty. | None. Blank clears it. An invalid pattern is saved and ignored at dispatch (`dispatcher.rs:2009-2014`). | Sent as `rejects`. File types matching it are skipped. |
| **Service Config JSON** | Textarea (8 rows, monospace) | Pre-filled with the service `config` object, pretty-printed; `{}` when empty. | Client: must parse as JSON, otherwise error toast `Config must be valid JSON.` and nothing is sent. Server: the value must be a JSON object. Valid JSON that is not an object (for example `[]` or `5`) is rejected by request deserialisation; behaviour unclear from source: axum's default JSON rejection is plain text, so the toast probably reads `HTTP 422 Unprocessable Entity`. Each string value is checked for SSRF (`service.rs:60-114`): any value beginning `http://` or `https://`, and any value whose key contains `url`, `uri`, `endpoint`, `webhook`, `proxy`, or equals/ends with `host`, must pass the outbound URL validator. Error texts include `Service config '{key}' must use http:// or https:// scheme`, `Service config '{key}' contains forbidden host characters`, and the validator's messages such as `SIEM sink host '{host}' is blocked (cloud metadata / link-local address)`. | Sent as `config`. **Replaces** the whole config map (not a merge). |
| **Cancel** | Button | — | — | Closes the dialog without saving. |
| **Save changes** | Button | Disabled while saving | On failure: error toast with server message or `Failed to save service config`; the dialog stays open. | `PUT /api/v4/service/{name}/` with `{ timeout, accepts, rejects, config }`. Success toast `Updated {name} configuration`, dialog closes, list reloads. Each update writes a `service.update` audit entry. |

Fields accepted by the API but not editable in the UI: `disable_cache`, `default_result_classification`, `description`, `category`, `stage`, `submission_params` (`service.rs:174-198`).

## User flows

### View services and their health

1. Open **Detection → Services**.
2. Read the per-stage sections. Each row shows version, category, accepted file types, timeout, total runs and errors.
3. Select **Refresh** to reload counters.
   - Failure: error toast with the server message.

### Enable or disable a service (administrator)

1. Open **Detection → Services**.
2. Find the service in its stage section.
3. Select the switch in the **Controls** column (or on the mobile card).
   - Success: toast `{name} enabled` or `{name} disabled`; the switch and the `active` counters update.
   - Failure: toast with the server message, for example `Administrator privileges required` (if your admin status was removed after the page loaded) or `Service '{name}' not found`. The switch stays in its previous state.

Enabling a service only makes it eligible; new submissions still pick services from the **Service selection** on the Submit page, which pre-selects every enabled service.

### Edit a service's timeout, file-type filters and configuration (administrator)

1. Select **Configure** on the service.
2. Change **Timeout (seconds)** to the number of seconds the service may run per file.
3. Change **Accepts Regex** to restrict which file types the service receives (for example `document/.*`). Leave `.*` for all.
4. Optionally enter a **Rejects Regex** to exclude file types (for example `document/office/.*`). Clear it to remove the exclusion.
5. Edit **Service Config JSON**. Keep it a JSON object, for example `{ "addr": "clamav.internal:3310" }` for the ClamAV service (the Status page lists the config keys used by built-in external connectors: ClamAV `addr`, MetaDefender `api_key`, VirusTotal `api_key`).
6. Select **Save changes**.
   - Success: toast `Updated {name} configuration`; dialog closes and the list reloads.
   - Failure (invalid JSON): toast `Config must be valid JSON.`; nothing is sent.
   - Failure (server validation): toast with the message, for example `Service 'accepts' regex cannot be empty` or `Service config 'url' must use http:// or https:// scheme`. The dialog stays open with your edits.
7. To abandon edits, select **Cancel**, the X button, the backdrop, or press Escape.

## States

| State | What is shown |
| --- | --- |
| Loading | The **Refresh** icon spins. No skeleton; sections appear when data arrives. |
| Empty | `No services registered with the server.` (only after loading finishes with zero services). |
| Error | Error toast with the server message or `Failed to load services`. The list keeps any previously loaded data. |
| Permission denied | Non-administrators see the read-only banner and `Enabled`/`Disabled` labels instead of controls. There is no 403 page; the list itself is readable by every signed-in user. |

Toasts dismiss automatically after 4.5 seconds; at most five are visible.

## Related API endpoints

- `GET /api/v4/service/all/` — list all services, sorted by name (auth: any signed-in user; `config` redacted unless effective admin).
- `GET /api/v4/service/{name}/` — one service (auth: any signed-in user; redacted unless admin). Not called by this page.
- `PUT /api/v4/service/{name}/` — partial update: `enabled`, `timeout`, `accepts`, `rejects`, `disable_cache`, `default_result_classification`, `description`, `category`, `stage` (`FILTER|EXTRACT|CORE|SECONDARY|POST`), `config`, `submission_params` (auth: admin session, or admin API key with `E`/`C` ACL).
- `GET /api/v4/service/constants/` — stages, categories (`Antivirus`, `Dynamic Analysis`, `External`, `Extraction`, `Filtering`, `Internet Connected`, `Networking`, `Static Analysis`) and suggested accepted formats (auth: any signed-in user). Not called by this page.
