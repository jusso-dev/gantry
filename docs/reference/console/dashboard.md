# Overview (dashboard)

> Route: `/` · Source: `frontend/src/pages/DashboardPage.tsx` · Access: any signed-in user; all data is filtered to the user's classification clearance

![Overview](../../assets/screenshots/01-dashboard.png)

## Purpose and access

**Overview** is the landing page after sign-in. It shows the most recent submissions, the newest alerts, and a **Quick scan** drop zone for one-step file submission.

Both calls behind it need only a signed-in user.

## Layout

### Header

Title **Overview** and two buttons: **Refresh** (its icon spins during the first load) and **Submit file** (link to `/submit`).

### Recent submissions (left column)

Header **Recent submissions** with an **All submissions →** link to `/submissions`.

**Table**: the 12 most recent submissions, newest first. Click a row to open `/submission/<sid>`.

| Column | Content |
| --- | --- |
| **Verdict** | Verdict with the score. **Info** and **Safe** are plain text, and leave out a score of 0. |
| **Name** | The description, else the first file name, else the SID. The name leaves out the `Inspection of file: ` that Gantry puts before a file name when a submission has no description. After it: **Analysing** while the scan runs, **Error** if it failed, or **1 service failed** / **<n> services failed**. Nothing for a submission that is done. |
| **Submitted** | Relative time (e.g. "5 minutes ago") |

Verdict tiers by `max_score`:

| Tier | Score |
| --- | --- |
| **Critical** | 1000 or more |
| **Malicious** | 500–999 |
| **Suspicious** | 100–499 |
| **Info** | 0–99 |
| **Safe** | below 0 |

No filters, sorting controls or paging.

### Active alerts (right column)

Header **Active alerts** with an **All alerts →** link to `/alerts`. Up to 8 alerts, newest first by the server's default sort (`reporting_ts DESC`). Each row links to `/alerts?id=<alert_id>` and shows the file name (or alert ID), a verdict, a classification badge, and a relative time. The list shows the 8 newest alerts whatever their status; triaged alerts are not filtered out.

### Quick scan (right column)

Header **Quick scan** with a **More options →** link to `/submit`. The drop zone reads "Drop files here" and has a **Choose files** button.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Failures are ignored and the panel keeps its previous data | Re-runs both loads. |
| **Submit file** | link | — | — | `/submit` |
| Submission rows | clickable rows | — | — | `/submission/<sid>` |
| **All submissions →** | link | — | — | `/submissions` |
| **All alerts →** | link | — | — | `/alerts` |
| Alert rows | links | — | — | `/alerts?id=<alert_id>` |
| **More options →** | link | — | — | `/submit` |
| Quick scan drop zone | drag and drop | Multiple files | Server errors appear as a toast (e.g. `Multipart submission exceeds maximum root file count (64)`; bodies over 100 MiB are rejected) | `POST /api/v4/submit/` (multipart): one `bin` part per file plus `json` `{"description":"Quick scan: <names>"}`. |
| **Choose files** | file picker (multiple) | — | Disabled while uploading | Same as the drop zone. |

Quick scan sends only a description. All other options come from the user's saved settings (classification, priority, TTL, deep scan, ignore cache) or server defaults. In particular, no alert is asked for (server default `generate_alert: false`; one is still created if the score reaches the alert threshold), and all enabled services run.

The page also reloads both lists when something happens on the server, at most once every 2 seconds. The server heartbeat does not reload them ([navigation.md](navigation.md#live-event-stream)).

## User flows

### Quick-scan files from Overview

1. Drag one or more files onto the **Quick scan** zone, or click **Choose files** and select them.
2. The zone shows a spinner and **Submitting…**.
   - Success: toast `Submitted <n> file(s) — SID <sid>`, then the submission detail page opens.
   - Failure: error toast with the server message, or `Quick upload failed`. You stay on Overview.

### Open a recent submission

1. In **Recent submissions**, click a row.
   - Success: the submission detail opens ([submission-detail.md](submission-detail.md)).

### Jump to an alert

1. In **Active alerts**, click an alert.
   - Success: Alerts opens with that alert's drawer open ([alerts.md](alerts.md)).

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins; both panels show their empty text until data arrives |
| Empty: submissions | "No submissions yet. Drop a file to scan it." |
| Empty: alerts | "No active alerts." |
| Error | No message. Each of the two loads fails independently and quietly (`Promise.allSettled`); that panel stays empty. |
| Uploading | Spinner, **Submitting…**, **Choose files** disabled |
| Permission denied | Not applicable; users see data filtered to their clearance |

## Related API endpoints

- `GET /api/v4/submission/?rows=25&offset=0`: recent submissions (auth: any signed-in user).
- `GET /api/v4/alert/?rows=8&offset=0`: recent alerts (auth: any signed-in user).
- `POST /api/v4/submit/`: Quick scan upload (auth: any signed-in user; API keys need `W`).
- `GET /api/v4/ws/events` (WebSocket, via the shell): triggers live reloads.
