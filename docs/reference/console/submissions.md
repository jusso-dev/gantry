# Submissions

> Route: `/submissions` (optional `?q=<query>&verdict=<verdict>`) · Source: `frontend/src/pages/SubmissionsPage.tsx` · Access: any signed-in user; the list is filtered to the user's classification clearance

## Purpose and access

**Submissions** lists past triage submissions with free-text or Lucene filtering, a verdict filter, paging, and per-row **Resubmit** and **Delete**.

- Listing: any signed-in user. Only submissions the user is cleared for are returned.
- **Resubmit**: any signed-in user cleared for the submission (`routes/submission.rs:141-164`).
- **Delete**: an administrator, or the user who made the submission. Otherwise: `Only administrators or the submission owner may delete a submission` (403) (`routes/submission.rs:179-183`). The bin button is shown only to them.

## Layout

### Header

Title **Submissions**, a **Refresh** button and a **Submit file** link to `/submit`.

### Filter bar

- Search field with placeholder `Name, hash, or submitter`. Press **Enter** to apply.
- Verdict filter buttons: **All** (default), **Malicious**, **Suspicious**, **Info**, **Safe**.

Both are kept in the address, so a link opens the same list and a reload keeps it: `?q=<query>` and `?verdict=malicious`, `suspicious`, `info` or `safe`.

### Table

Click a row to open `/submission/<sid>`.

| Column | Content |
| --- | --- |
| **Verdict** | Verdict with the score. **Info** and **Safe** are plain text, and leave out a score of 0. |
| **Name** | The description, else the first file name, else the SID. After it: **Analysing** while the scan runs, **Error** if it failed, or **1 service failed** / **<n> services failed**. Nothing for a submission that is done. |
| **Submitter** | The user who made the submission |
| **Classification** | Classification badge |
| **Submitted** | Relative time; hover for the full timestamp |
| Actions (no visible heading) | **Resubmit** (circular-arrow icon) and **Delete submission** (bin icon; only on your own submissions, or for administrators) |

Order: newest first (server default `created DESC`). The page has no sort controls.

### Pagination footer

`Page <current> of <total pages>, <n> submissions` with **Prev** and **Next**. Each page holds 20 rows.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Failure: toast with the message or `Failed to load submissions` | Reloads the current page. |
| **Submit file** | link | — | — | `/submit` |
| Search field | text + **Enter** | empty | Bad Lucene syntax: error toast (e.g. `unexpected token at position …`). Queries over 4096 bytes or 256 tokens are rejected. | Goes back to page 1 and calls `GET /api/v4/submission/?query=<text>&offset=0&rows=20`. A plain word matches anywhere in the stored submission record. Field queries use the submission index fields (see [search.md](search.md#searchable-fields)). |
| Verdict filter | button group | **All** | — | Goes back to page 1 and asks the server for submissions with that verdict, together with the text of the search field. **Malicious** includes highly malicious. |
| Row | click | — | — | `/submission/<sid>` |
| **Resubmit** | icon button | — | Errors as toast (see flow) | `POST /api/v4/submission/<sid>/resubmit/` |
| **Delete submission** | icon button | — | — | Opens the delete confirmation. |
| **Prev** / **Next** | buttons | — | Disabled on the first or last page | Moves the offset by 20. |

### Delete confirmation dialog

Title **Delete submission**. Message: "Permanently delete submission `<sid>` with its results and files? Files that another submission, a transfer, or an external share uses are kept. This cannot be undone." For a user who is not an administrator it also says "So are files that raised an alert." Buttons **Cancel** and **Delete submission** (shows **Deleting…** while running). **Esc** or a click on the backdrop closes it, except while the delete is running.

## User flows

### Find a submission

1. Type a file name, SID, hash, submitter or Lucene query in the search field and press **Enter**.
   - Success: the table shows matches from page 1.
   - No matches: "No matching submissions found."
   - Invalid query: error toast; the previous rows stay.
2. Optional: click a verdict button to show only submissions with that verdict.
3. Use **Next** and **Prev** to page through.

Query examples, from the submission index fields: `owner:alice`, `max_score:>=500`, `state:completed`, `classification:"TLP:AMBER"`, `created:[2026-12-01 TO *]`, `description:invoice`.

### Resubmit a submission

1. Click the **Resubmit** icon on the row.
   - Success: toast `Resubmitted as <new sid>`, and the new submission opens. The new submission reuses the original root files and parameters, with the resubmitting user as submitter and the original SID as parent (`psid`).
   - Original files no longer stored: toast `blob for root file '<sha>' is no longer present in filestore`.
   - Not cleared for it: toast `Submission '<sid>' not found`.
   - Pipeline full: toast `Gantry is busy: <n> of <cap> places in the queue are taken. Try again in a few seconds.`.

### Delete a submission

1. Click the bin icon on the row.
2. In **Delete submission**, click **Delete submission**.
   - Success: toast `Deleted submission <sid>. Files deleted: <n>.`, and the list reloads. If some files are kept, the toast says how many. Any running analysis is stopped. The submission, its alert, its results, and its files are removed, also those that were unpacked from others.
   - Not the owner and not an admin: toast `Only administrators or the submission owner may delete a submission`.
3. Click **Cancel**, press **Esc**, or click the backdrop to keep it.

### Watch submissions complete

The list reloads when something happens to a submission, at most once every 2 seconds ([navigation.md](navigation.md#live-event-stream)). **Analysing** goes away from a row when its scan is done, without a manual refresh.

## States

| State | What is shown |
| --- | --- |
| Loading | Previous rows stay until new data arrives. No spinner. |
| Empty | "No matching submissions found." (shown after loading when no rows pass the filters) |
| Error | Toast `Failed to load submissions` or the server message |
| Permission denied | Delete by a non-owner: toast. Inaccessible submissions never appear in the list. |

## Related API endpoints

- `GET /api/v4/submission/?query=&offset=&rows=&sort=`: list (auth: any signed-in user; `rows` capped at 500; `q` also accepted).
- `POST /api/v4/submission/{sid}/resubmit/`: resubmit (auth: any signed-in user cleared for the submission).
- `DELETE /api/v4/submission/{sid}/`: delete (auth: admin, or the submission owner).
- `GET /api/v4/ws/events` (WebSocket, via the shell): live reload trigger.
