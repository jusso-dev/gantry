# Alerts

> Route: `/alerts` (deep link `/alerts?id=<alert_id>`) · Source: `frontend/src/pages/AlertsPage.tsx` · Access: any signed-in user; results are filtered to the user's classification clearance

![Alerts triage](../../assets/screenshots/04-alerts-triage.png)

## Purpose and access

**Alerts & triage** is the analyst queue for alerts created from completed submissions. An alert is generated when the submission was made with **Generate alert** ticked (the **Submit** page default), **or** when its score reaches the alert threshold (default `500`, set with `--alert-threshold` / `GANTRY_ALERT_THRESHOLD`) (`crates/gantry-core/src/dispatcher.rs:1236`). As a result, with the default submit settings, low-scoring and safe submissions also create alerts. From this page an analyst can filter the queue, open an alert in a side drawer, claim it, set status and priority, vote on a verdict, add and remove labels, and apply batch changes to several alerts.

Access rules (`crates/gantry-server/src/routes/alert.rs`):

- Every alert endpoint used by the page requires only a signed-in user (`AuthUser`). There is no admin-only action on this page.
- The list and statistics only include alerts whose classification the user is cleared for. Opening, changing or voting on an alert the user is not cleared for returns `404 "Alert '<id>' not found"` rather than 403.
- In batch requests, alerts the user is not cleared for, IDs that do not exist, and duplicate IDs are skipped without error; the response reports only how many alerts were actually changed (`alert.rs:557-575`).
- An API key needs the `W` ACL for the write calls (`POST`/`PUT`/`DELETE`) and `R` for reads.

## Layout

From top to bottom:

### Header

Title **Alerts & triage**, subtitle "Review escalated detections, verdicts, and alert queues.", and a **Refresh** button.

### Telemetry strip

Four cells from `GET /api/v4/alert/statistics/`:

| Cell | Content |
| --- | --- |
| **Total** | `stats.total`, or the list total if the statistics call failed. |
| **By status** | One `<STATUS> <count>` pair per status present (e.g. `ASSESS 12`), or `—`. |
| **By priority** | One `<PRIORITY> <count>` pair per priority present, or `—`. |
| **By verdict** | One `<verdict> <count>` pair, using the raw score verdict keys `safe`, `info`, `suspicious`, `malicious`, `highly_malicious`, or `—`. |

The statistics ignore the filters below; they always describe every alert the user can see.

### Filter bar

In order: free-text search box, **All Statuses** select, **All Priorities** select, **All Verdicts** select (see the controls reference). Filters are combined with AND on the server (`alert.rs:52-80`).

### Batch action bar

Only shown when one or more rows are ticked. Shows `N selected`, then **Set Status…**, **Set Priority…**, an **Add label…** input with **Add**, **Claim ownership**, and **Clear**.

### Alerts table

The page loads a single page of **50 alerts** (`AlertsPage.tsx:102`), sorted by the server default, newest `reporting_ts` first. There is no pagination and no column sorting; the remaining alerts are reachable only by narrowing the filters.

| Column | Content |
| --- | --- |
| (checkbox) | Header checkbox "Select all alerts" ticks or clears all loaded rows. Per-row checkbox "Select alert <id>". Clicking anywhere in the checkbox cell toggles the row without opening the drawer. |
| **Verdict** | Verdict badge for the alert score (`score`, falling back to `al.score`): Safe < 0, Info < 100, Suspicious < 500, Malicious < 1000, Critical ≥ 1000. |
| **Sample & labels** | File name (or alert ID), first 14 characters of the file SHA-256, and up to the first 4 labels. |
| **Priority** | Coloured pill: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `UNSET` when no priority is set. |
| **Status** | Coloured pill: `MALICIOUS`, `NON-MALICIOUS`, `TRIAGED`, or `ASSESS` (also shown when no status is set). |
| **Owner** | Username of the owner, or `—`. |
| **Reported** | Relative time of `reporting_ts` (falls back to `ts`). |

Ticked rows are tinted. Clicking a row (outside the checkbox cell) opens the alert drawer.

### Alert drawer (slide-over)

Title: the file name, or **Alert Details** if the name is unknown. Subtitle: the alert ID. Header: a **Submission** link to `/submission/<sid>` and a close button ("Close drawer"). The drawer closes on Esc, the close button or a backdrop click; closing also removes `?id=` from the URL.

Sections, in order:

1. **Verdict, classification and triage**
   - Verdict badge (with score) and classification badge.
   - Ownership button: **Claim ownership**, or `Owner: <username>` when the alert already has an owner.
   - **Status** select and **Priority** select.
   - **Analyst verdict vote**: **Malicious (N)** and **Non-Malicious (N)** buttons, where N is the number of users who have voted each way.
2. **Labels**: current labels as removable chips (`×`, "Remove label <label>"), then an input "Add label (e.g. PHISHING, RANSOMWARE)…" with **Add**.
3. **File hashes & metadata**: **Type / size** (`<file type> · <size>`, or `unknown`), then `sha256`, `sha1` and `md5` rows (each only when present) with copy buttons.
4. **Indicators & detections**: only shown when the alert has `al` metadata. Groups are shown only when non-empty, with duplicates removed: **Attribution**, **YARA**, **AV / Signatures**, **MITRE ATT&CK** (`attack_patterns` plus `al.attack`), **Heuristics**, **Behaviors**, **Domains** (static and dynamic), **IP Addresses** (static and dynamic), **URLs / URIs** (static and dynamic). The chips are display-only.
5. **Event audit log**: an ordered list, one entry per event: actor (`entity_name`, else `entity_id`, else `system`), timestamp, and any `Status: …`, `Priority: …` and `+Labels: …` changes. Shows "No audit events recorded yet." when empty. Removed labels, ownership changes and verdict votes produce no visible detail line (see the problems list below).

## Controls reference

### Header and filters

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | Re-runs the list and statistics calls. |
| Search box | Text input, submit on Enter | Empty; placeholder "Filter alerts (filename, hash, IOC, label)…" | The text is passed to the server as a Lucene-style query (`alert.rs:53-61`), limited by the query parser's length and token caps. Invalid syntax returns 400 from the server, but the page swallows the failure: the table keeps its previous rows and **no error is shown** (`AlertsPage.tsx:96-111`) | `GET /api/v4/alert/?q=<text>&rows=50&offset=0`. A bare word matches as a case-insensitive substring anywhere in the stored alert JSON; `field:value` uses the alert index fields (`alert_id`/`id`, `sid`, `sha256`/`file.sha256`, `score`/`al.score`, `verdict`, `priority`, `status`, `owner`, `classification`, `reporting_ts`, `ts`, `expiry_ts`, `labels`/`label`). |
| **All Statuses** | Select | `""` (all, default), `ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS` | — | Reloads immediately with `status=<value>`. |
| **All Priorities** | Select | `""` (all, default), `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | — | Reloads immediately with `priority=<value>`. |
| **All Verdicts** | Select | `""` (all, default), **Malicious** (`malicious`), **Suspicious** (`suspicious`), **Info** (`info`), **Safe** (`safe`) | Exact keyword match on the stored verdict. **There is no option for `highly_malicious`**, and **Malicious** does not include it, so alerts scoring 1000 or more (shown as **Critical**) are excluded from every verdict filter except "All" | Reloads immediately with `verdict=<value>`. |

### Table selection and batch actions

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Header checkbox | Checkbox | Unticked | — | Ticks all loaded rows (at most 50), or clears the selection if all are already ticked. |
| Row checkbox cell | Checkbox | Unticked | — | Toggles the row. Selection is kept when filters change, so it can include alerts no longer visible. |
| **Set Status…** | Select (acts on change) | Placeholder, then `ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS` | Toast with the server message, or "Batch update failed" | `POST /api/v4/alert/batch/` `{alert_ids, action: "status", value}`. No confirmation step. |
| **Set Priority…** | Select (acts on change) | Placeholder, then `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | As above | `action: "priority"`. |
| **Add label…** | Text input | Empty | Ignored if blank. Converted to upper case before sending. Server limits: 128 bytes per label ("Alert label exceeds maximum length of 128 bytes") | Used by **Add**. |
| **Add** (batch) | Button | — | As above | `action: "label"`, `value: "<LABEL>"`. Alerts that already have the label are not counted as updated. |
| **Claim ownership** (batch) | Button | — | As above | `action: "ownership"`; sets the owner of every selected alert to the current user, replacing any existing owner. |
| **Clear** | Button | — | — | Clears the selection (no API call). |

After any successful batch action the page shows a toast "Updated N alert(s)" (N is the server's `updated` count), clears the selection and the label input, and reloads. The server rejects more than 200 IDs per request ("Batch request exceeds maximum of 200 alert_ids"); the UI cannot reach this limit because it loads at most 50 rows.

The batch endpoint also accepts `remove_label` and `verdict` (`malicious` / `non_malicious`) actions, but the page offers no control for them (`alert.rs:514-539`).

### Alert drawer

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Submission** | Link | — | — | Opens `/submission/<sid>`. |
| **Claim ownership** / `Owner: <user>` | Button | — | Toast with the server message, or "Failed to claim ownership" | `POST /api/v4/alert/ownership/{id}/`. Always sets the owner to the current user, **including when someone else already owns the alert**; there is no confirmation and no unclaim. Toast "Ownership claimed by <username>". |
| **Status** | Select (acts on change) | Current status; displays `ASSESS` when none is set | Toast with the server message, or "Failed to update status" | `POST /api/v4/alert/status/{id}/` `{status}`. Toast "Status updated to <STATUS>". Values: `ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS` (the server also accepts `TRIAGE` as an alias). |
| **Priority** | Select (acts on change) | Current priority; displays `MEDIUM` when none is set (the table shows `UNSET` for the same alert) | Toast with the server message, or "Failed to update priority" | `POST /api/v4/alert/priority/{id}/` `{priority}`. Toast "Priority updated to <PRIORITY>". Values: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. |
| **Malicious (N)** | Button | — | Toast with the server message, or "Failed to record verdict" | `PUT /api/v4/alert/verdict/{id}/malicious/`. Adds the user to the malicious voters and removes them from the non-malicious voters; the same vote is mirrored onto the parent submission's `verdict_votes` if the user is cleared for it (`alert.rs:349-391`). Voting again is idempotent. Toast "Recorded malicious verdict". Does not change the alert **Status**. |
| **Non-Malicious (N)** | Button | — | As above | `PUT /api/v4/alert/verdict/{id}/non_malicious/`. Toast "Recorded non-malicious verdict". |
| Label `×` | Icon button | — | Toast with the server message, or "Failed to remove label" | `DELETE /api/v4/alert/label/{id}/{label}/`. Exact, case-sensitive match. No success toast. |
| "Add label (e.g. PHISHING, RANSOMWARE)…" | Text input + **Add** (submits on Enter) | Empty | Ignored if blank; converted to upper case. Server: 128 bytes maximum, up to 50 labels per request; duplicates are ignored | `POST /api/v4/alert/label/{id}/` `{labels: ["<LABEL>"]}`. No success toast; the drawer refreshes and the input clears. |
| Hash copy buttons | Icon buttons | — | — | Copy `sha256`, `sha1` or `md5`. |
| Close (`×`), Esc, backdrop | — | — | — | Closes the drawer and removes `?id=` from the URL. |

After each drawer action the page re-fetches the alert (`GET /api/v4/alert/{id}/`) and updates its row in the table. If that re-fetch fails, the whole list is reloaded instead (`AlertsPage.tsx:139-147`).

## User flows

### Review the queue

1. Open **Triage → Alerts** (`/alerts`), or click **Active alerts** / **Triage queue** on **Overview**.
2. Read the **Total**, **By status**, **By priority** and **By verdict** cells.
3. Scan the table: the newest 50 alerts that match the current filters.
   - Empty: "No alerts match your filters."
   - Failure: if the list call fails the table keeps its previous contents (initially empty) with no error message. Press **Refresh** to retry.

### Filter and search

1. Type into "Filter alerts (filename, hash, IOC, label)…" and press Enter. Examples: `emotet`, `labels:PHISHING`, `score:[500 TO *]`, `owner:alice`, `sha256:<hash>`.
2. Optionally choose values in **All Statuses**, **All Priorities** and **All Verdicts**; each change reloads immediately.
3. To clear the filters, empty the search box and press Enter, then set each select back to its "All …" option.
   - Note: to find **Critical** alerts (score ≥ 1000), leave **All Verdicts** on "All" and search `verdict:highly_malicious` or `score:[1000 TO *]`.

### Open an alert

1. Click a row (anywhere except the checkbox cell).
   - Success: the drawer opens with the row's data.
2. Alternatively, open `/alerts?id=<alert_id>` (for example from an **Overview** alert card). The page fetches that alert and opens the drawer.
   - Failure: if the ID does not exist or the user is not cleared for it, the drawer simply does not open; no error is shown (`AlertsPage.tsx:127-137`).
3. Click **Submission** to open the full analysis.

### Claim ownership

1. In the drawer, click **Claim ownership** (or `Owner: <user>` to take over an alert someone else owns).
   - Success: toast "Ownership claimed by <you>"; the button and the **Owner** column update.
   - Failure: toast with the server message (e.g. `Alert '<id>' not found`).

### Triage: set status and priority

1. In the drawer, choose a **Status** (for example `ASSESS` → `TRIAGED` → `MALICIOUS` or `NON-MALICIOUS`).
   - Success: toast "Status updated to <STATUS>"; a status event is added to **Event audit log**.
2. Choose a **Priority**.
   - Success: toast "Priority updated to <PRIORITY>"; a priority event is logged.
   - Caveat: when an alert has no status or priority, the selects display `ASSESS` and `MEDIUM`. Choosing the value already displayed does not fire a change, so to store `MEDIUM` on an unset alert, first pick another value and then `MEDIUM` (or use the batch **Set Priority…**).

### Vote on the verdict

1. In **Analyst verdict vote**, click **Malicious (N)** or **Non-Malicious (N)**.
   - Success: toast "Recorded malicious verdict" or "Recorded non-malicious verdict"; the counts update. Your earlier opposite vote, if any, is removed.
   - Failure: toast "Failed to record verdict" or the server message.
2. Set **Status** separately if the vote should also close the alert; voting does not change it.

### Add and remove labels

1. In **Labels**, type a label and click **Add** or press Enter. The label is stored in upper case.
   - Success: the chip appears and a `+Labels:` entry is added to the audit log.
   - Failure: toast, e.g. "Alert label exceeds maximum length of 128 bytes".
2. Click `×` on a chip to remove it.
   - Success: the chip disappears.
   - Failure: toast "Failed to remove label" or the server message.

### Batch triage

1. Tick rows individually, or use the header checkbox to tick every loaded row.
2. In the batch bar, choose **Set Status…** or **Set Priority…** (applies immediately on selection), or type into **Add label…** and click **Add**, or click **Claim ownership**.
   - Success: toast "Updated N alert(s)"; the selection clears and the table reloads. N can be lower than the number selected when an alert already had the value or label, or was not accessible.
   - Failure: toast with the server message, or "Batch update failed"; the selection is kept.
3. Click **Clear** to deselect without changing anything.

### Live updates

The page does not subscribe to the global event stream. New or changed alerts appear only after **Refresh**, a filter change, or a drawer action (`AlertsPage.tsx` has no `gantry:ws-event` listener, unlike **Overview** and **Submissions**).

### Export an alert as STIX

Not available on this page. The API exposes `GET /api/v4/intel/stix/alert/{id}` (any signed-in user; `routes/tip.rs:464-466`), but no console control calls it.

## States

| State | What is shown |
| --- | --- |
| Loading | No spinner or skeleton. The table keeps its previous rows; on first load it is empty, and the empty-state row is suppressed while loading. |
| Empty | "No alerts match your filters." (spans all 7 columns). Telemetry cells show `—` when a breakdown is empty. |
| Error | List and statistics failures are swallowed silently (both calls use `Promise.allSettled`); the table and strip keep their last values. Drawer and batch errors appear as toasts (auto-dismissed after 4.5 s; at most 5 visible). |
| Permission denied | No separate state. Alerts outside the user's clearance are simply absent from the list and statistics; direct access returns `Alert '<id>' not found`. |
| No indicators | **Indicators & detections** is hidden when the alert has no `al` metadata; empty groups are hidden. |
| No events | "No audit events recorded yet." |

## Related API endpoints

- `GET /api/v4/alert/?q=&status=&priority=&verdict=&label=&rows=&offset=&sort=` — list; `rows` defaults to 25, maximum 500; the page sends `rows=50` (auth: any signed-in user, classification-filtered).
- `GET /api/v4/alert/statistics/` — totals by status, priority and verdict, plus top labels and signatures (auth: any signed-in user).
- `GET /api/v4/alert/{alert_id}/` — single alert (auth: any signed-in user).
- `POST /api/v4/alert/ownership/{alert_id}/` — claim ownership (auth: any signed-in user).
- `POST /api/v4/alert/status/{alert_id}/` — `{status}` (auth: any signed-in user).
- `POST /api/v4/alert/priority/{alert_id}/` — `{priority}` (auth: any signed-in user).
- `PUT|POST /api/v4/alert/verdict/{alert_id}/{malicious|non_malicious}/` — verdict vote (auth: any signed-in user).
- `POST /api/v4/alert/label/{alert_id}/` — `{labels: [...]}` or `{label}` (auth: any signed-in user).
- `DELETE /api/v4/alert/label/{alert_id}/{label}/` — remove a label (auth: any signed-in user).
- `POST /api/v4/alert/batch/` — `{alert_ids, action: status|priority|label|add_label|labels|remove_label|ownership|verdict, value}`; maximum 200 IDs (auth: any signed-in user).
- `GET /api/v4/intel/stix/alert/{id}` — STIX 2.1 bundle export; no console control (auth: any signed-in user).
