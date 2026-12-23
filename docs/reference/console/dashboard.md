# Overview (dashboard)

> Route: `/` · Source: `frontend/src/pages/DashboardPage.tsx` · Access: any signed-in user; all data is filtered to the user's classification clearance

![Overview](../../assets/screenshots/01-dashboard.png)

## Purpose and access

**Overview** is the landing page after sign-in. It shows headline counts, the highest-scoring recent submissions, a verdict breakdown, the active alerts queue, pipeline service status, and a **Quick scan** drop zone for one-step file submission.

All four calls behind it need only a signed-in user. Administrators get whole-system counts plus queue depth and storage bytes. Other users get counts limited to their clearance, with the user and session counts set to `0`, and the status payload has no `queue_depth` or `storage_bytes` for them (`routes/system.rs:680-698`). So for non-admins the **Queue** cell always shows `0` and **Stored files** shows no size.

## Layout

### Header

Title **Overview**, subtitle "Recent triage activity, active alerts, and quick intake.", and two buttons: **Refresh** (its icon spins while loading) and **Submit file** (link to `/submit`).

### Telemetry strip

Six clickable cells (`DashboardPage.tsx:113-151`):

| Cell | Value | Extra | Opens |
| --- | --- | --- | --- |
| **Submissions** | `counts.submissions` from system status; falls back to the number of submissions loaded (at most 25) | — | `/submissions` |
| **Active alerts** | `counts.alerts`; falls back to alerts loaded (at most 8). Amber when above 0. | — | `/alerts` |
| **Malicious** | Number of the last 25 submissions scoring 500 or more (Malicious plus Critical). Red when above 0. | — | `/submissions` |
| **Services** | Number of enabled services | `/ <total services>` | `/manage/services` |
| **Stored files** | `counts.files` | Storage size, e.g. `1.2 GB` (admins only) | `/status` |
| **Queue** | `queue_depth` (admins; `0` for others) | — | `/status` |

**Active alerts** counts every alert the user can see, whatever its status. It is not limited to open alerts.

### Recent submissions (left column)

Header **Recent submissions** with a count, and an **All submissions →** link to `/submissions`.

**Verdict distribution bar**: one segment per verdict tier, sized by its share of the last 25 submissions (tooltip `<Tier>: <count>`). Below it is a legend with five tiers and counts, and **Last <n>** on the right. Tiers by `max_score`:

| Tier | Score |
| --- | --- |
| **Critical** | 1000 or more |
| **Malicious** | 500–999 |
| **Suspicious** | 100–499 |
| **Info** | 0–99 |
| **Safe** | below 0 |

**Table**: the 10 highest-scoring of the 25 most recent submissions, sorted by score (highest first), so this is not purely a recency list. Click a row to open `/submission/<sid>`.

| Column | Content |
| --- | --- |
| **Verdict** | Compact verdict badge with the score |
| **Description** | `params.description`, else the first file name, else the SID; the SID below it |
| **Files** | `file_count` |
| **State** | **Analyzing**, **Error**, **Completed** or **Completed (<n> err)** |
| **Submitted** | Relative time (e.g. "5 minutes ago") |

No filters, sorting controls or paging.

### Pipeline services (left column, below)

Header **Pipeline services** with `<enabled>/<total> active`, and a **Manage services** link. Each service is a chip (link to `/manage/services`): a green dot if enabled or grey if disabled, the service name, and its stage.

### Active alerts (right column)

Header **Active alerts** with a count, and a **Triage queue →** link to `/alerts`. Up to 8 alerts, newest first by the server's default sort (`reporting_ts DESC`). Each row links to `/alerts?id=<alert_id>` and shows the file name (or alert ID), a compact verdict badge, a classification badge, the priority if set, and a relative time. The list shows the 8 newest alerts whatever their status; triaged alerts are not filtered out.

### Quick scan (right column)

Header **Quick scan** with an **Advanced options →** link to `/submit`. The drop zone reads "Drop files here to scan immediately" / "Runs automated inspection and CDR preview." and has a **Choose file** button.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Failures are ignored and the panel keeps its previous data | Re-runs all four loads. |
| **Submit file** | link | — | — | `/submit` |
| Telemetry cells | links | — | — | See table. |
| Submission rows | clickable rows | — | — | `/submission/<sid>` |
| **All submissions →** | link | — | — | `/submissions` |
| **Manage services** / service chips | links | — | — | `/manage/services` |
| **Triage queue →** | link | — | — | `/alerts` |
| Alert rows | links | — | — | `/alerts?id=<alert_id>` |
| **Advanced options →** | link | — | — | `/submit` |
| Quick scan drop zone | drag and drop | Multiple files | Server errors appear as a toast (e.g. `Multipart submission exceeds maximum root file count (64)`; bodies over 100 MiB are rejected) | `POST /api/v4/submit/` (multipart): one `bin` part per file plus `json` `{"description":"Quick scan: <names>"}`. |
| **Choose file** | file picker (multiple) | — | Disabled while uploading | Same as the drop zone. |

Quick scan sends only a description. All other options come from the user's saved settings (classification, priority, TTL, deep scan, ignore cache) or server defaults. In particular, **Generate alert is off** (server default `false`) and all enabled services run.

The page also reloads all panels whenever the global event stream delivers any frame, including the 5-second heartbeat ([navigation.md](navigation.md#live-event-stream)).

## User flows

### Quick-scan files from Overview

1. Drag one or more files onto the **Quick scan** zone, or click **Choose file** and select them.
2. The zone shows a spinner and **Submitting sample…**.
   - Success: toast `Submitted <n> file(s) — SID <sid>`, then the submission detail page opens.
   - Failure: error toast with the server message, or `Quick upload failed`. You stay on Overview.

### Open a recent submission

1. In **Recent submissions**, click a row.
   - Success: the submission detail opens ([submission-detail.md](submission-detail.md)).

### Jump to an alert

1. In **Active alerts**, click an alert.
   - Success: Alerts opens with that alert's drawer open ([alerts.md](alerts.md)).

### Check pipeline health

1. Read the **Services** and **Queue** cells and the **Pipeline services** chips.
2. Click **Stored files** or **Queue** for System status, or a chip for Services.

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins; panels are empty or show zeros until data arrives |
| Empty: submissions | "No submissions yet. Drop a file in Quick scan to begin." |
| Empty: services | "No analysis services registered." |
| Empty: alerts | "No active alerts in queue." |
| Error | No message. Each of the four loads fails independently and quietly (`Promise.allSettled`); that panel stays empty or zero. |
| Uploading | Spinner, **Submitting sample…**, **Choose file** disabled |
| Permission denied | Not applicable; non-admins see clearance-filtered data |

## Related API endpoints

- `GET /api/v4/system/status/`: counts, queue depth and storage for admins (auth: any signed-in user).
- `GET /api/v4/submission/?rows=25&offset=0`: recent submissions (auth: any signed-in user).
- `GET /api/v4/alert/?rows=8&offset=0`: recent alerts (auth: any signed-in user).
- `GET /api/v4/service/all/`: services; fields are redacted for non-admins (auth: any signed-in user).
- `POST /api/v4/submit/`: Quick scan upload (auth: any signed-in user; API keys need `W`).
- `GET /api/v4/ws/events` (WebSocket, via the shell): triggers live reloads.
