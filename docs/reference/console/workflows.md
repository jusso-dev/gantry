# Workflows

> Route: `/manage/workflows` · Source: `frontend/src/pages/WorkflowsPage.tsx` · Access: any signed-in user can view; create, edit, run and delete require an administrator

## Purpose and access

A workflow is a saved Lucene query over **alerts**, together with actions to apply to every alert it matches: add labels, set priority, set status. Enabled workflows run automatically against each new alert. They can also be run **retroactively** against existing alerts.

- Viewing (`GET /api/v4/workflow/`): any signed-in user. Only workflows the user is cleared for are listed.
- Create, edit, delete, **Run retroactively**: administrators only (`AdminUser`). With an API key, the key also needs the `E` (or `C`) ACL. Non-admins do not see **Create workflow** or the **Controls** column.

## Layout

### Header

Title **Alert triage workflows**, subtitle "Automated alert labeling, priority, status, and retroactive runs.", and two buttons: **Refresh** and **Create workflow**.

### Table

| Column | Content |
| --- | --- |
| **Name & query** | Name, with the Lucene query in code style below it |
| **Actions applied** | `P:<priority>` chip if set, `S:<status>` chip if set, then one chip per label |
| **State** | **Active** (enabled) or **Paused** (disabled) |
| **Hits** | `hit_count`: how many times the workflow has changed an alert |
| **Last seen** | Relative time of the last change it made |
| **Controls** (administrators only) | **Run retroactively** (shows **Running…** while running), edit (pencil, tooltip `Edit workflow`), delete (bin, tooltip `Delete workflow`) |

Order is the server default, `last_edit DESC`, up to 100 rows. There is no filter, sort or paging.

### Create / Edit dialog

Title **Create Triage Workflow** or **Edit Triage Workflow**. Fields:

1. **Workflow Name**
2. **Match Query (Lucene)**
3. **Labels to Apply (comma-separated)**
4. **Set Priority** and **Set Status**, side by side
5. **Workflow enabled for incoming alerts** checkbox

Footer buttons: **Cancel** and **Save workflow** (shows **Saving…** while saving).

### Delete dialog

Title **Delete Triage Workflow**, message "Permanently delete workflow `<name>`?", buttons **Cancel** and **Delete workflow** (shows **Deleting…** while running).

## Controls reference

### Page

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Failure: toast `Failed to load workflows` or the server message | `GET /api/v4/workflow/` |
| **Create workflow** | button (administrators only) | — | — | Opens the dialog with defaults (below). |
| **Run retroactively** | button (administrators only) | — | Admin rights removed after the page loaded: `Administrator privileges required`. Invalid workflow classification: `workflow '<id>' has missing or invalid classification '<c>'`. | `POST /api/v4/workflow/<id>/run/` |
| Edit (pencil) | icon button (administrators only) | — | — | Opens the dialog with the workflow's values. |
| Delete (bin) | icon button (administrators only) | — | — | Opens the delete dialog. |

### Create / Edit dialog

| Control | Type | Values / default (create) | Validation and errors | Effect (request field) |
| --- | --- | --- | --- | --- |
| **Workflow Name** | text | Empty. Placeholder `Auto-escalate Ransomware` | Blank: toast "Workflow name and query are required." Server: `Workflow 'name' is required`. | `name` (trimmed) |
| **Match Query (Lucene)** | text | `score:>=500`. Placeholder `score:>=800 AND yara:ransom*` | Blank: same toast. The server checks the syntax against the **alert** index; errors such as `unexpected token at position …` appear as a toast. | `query` (trimmed). See [search.md](search.md#searchable-fields) (Alerts row). Other paths fall back to the stored alert JSON, e.g. `al.yara:*`. The placeholder field `yara:` is not an alert field. |
| **Labels to Apply (comma-separated)** | text | `TRIAGED`. Placeholder `RANSOMWARE, ESCALATED` | — | `labels`: split on commas, trimmed, **converted to upper case**, blanks removed. An empty field sends `[]`, which on edit removes every label. |
| **Set Priority** | select | Create: `HIGH`. Options: **No change** (`""`), `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | — | `priority`. **No change** sends `null`. |
| **Set Status** | select | Create: `MALICIOUS`. Options: **No change** (`""`), `ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS` | — | `status`. **No change** sends `null`. |
| **Workflow enabled for incoming alerts** | checkbox | ticked | — | `enabled` |
| **Save workflow** | button | — | Admin rights removed after the page loaded: `Administrator privileges required`. Create with an existing ID: `Workflow '<id>' already exists` (the page never sends an ID). | Create: `POST /api/v4/workflow/`; the server assigns `wf-<uuid>` and records you as creator. Edit: `PUT /api/v4/workflow/<id>/`. |
| **Cancel** | button | — | — | Closes without saving. |

Create defaults: a new workflow pre-fills `score:>=500`, label `TRIAGED`, priority `HIGH`, status `MALICIOUS`. **Saved unchanged, it marks every alert scoring 500 or more as malicious.** Review these values before saving.

Editing caveats:

- On edit, choosing **No change** sends `null`. The server reads that as "not supplied" and **keeps the old priority or status** (`routes/workflow.rs:227-232`). So the console cannot clear a priority or status once set. Delete and recreate the workflow, or call the API with an empty string.
- The page never sends `classification`. New workflows get the system's unrestricted marking; edits keep the existing one.
- If an admin edits a workflow created by someone whose clearance the editor does not cover, the editor becomes its creator (`routes/workflow.rs:186-199`).

### How workflows apply

From `crates/gantry-core/src/workflow.rs`:

- **When**: every enabled workflow is checked against each new alert as it is created. **Run retroactively** runs one workflow against all existing alerts that match its query, within the clearance shared by the workflow, its creator and editor, and you.
- **Order**: workflows that set `MALICIOUS` run first, then `NON-MALICIOUS`, then `ASSESS`, then `TRIAGED`, then those with no status. Ties are ordered by name, then ID.
- **Labels** are added if not already present. Workflows never remove labels.
- **Priority** is set only if no analyst or earlier workflow has already set one on that alert.
- **Status** is set only if the alert's status is not already `MALICIOUS`, `NON-MALICIOUS` or `ASSESS`. `TRIAGED` can still be overwritten.
- Each change is recorded in the alert's event log with the workflow's name, and increases **Hits** and **Last seen**.
- A workflow whose creator has been disabled, or lacks clearance, does not apply.
- When a user is disabled, demoted, loses a role or has their clearance lowered, the enabled workflows they created are set to **Paused** (`routes/user.rs:24-34`).

## User flows

### Create a workflow

1. Click **Create workflow**.
2. Enter a **Workflow Name**.
3. Replace the default **Match Query (Lucene)** with your query, e.g. `labels:PHISHING AND score:>=100`.
4. Enter labels, e.g. `PHISHING, AUTO`.
5. Choose **Set Priority** and **Set Status**, or **No change**.
6. Leave **Workflow enabled for incoming alerts** ticked.
7. Click **Save workflow**.
   - Success: toast `Created workflow "<name>"`; the dialog closes and the table reloads. From now on it applies to new alerts.
   - Missing name or query: toast "Workflow name and query are required."
   - Bad query: toast with the parser message.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.

### Apply a workflow to existing alerts

1. Click **Run retroactively** on the row.
   - Success: toast `Workflow "<name>" ran retroactively: <matched> matched, <updated> updated`, and the table reloads. *matched* is alerts matching the query; *updated* is those actually changed.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.
   - This runs even if the workflow is **Paused**.

### Edit a workflow

1. Click the pencil icon.
2. Change fields and click **Save workflow**.
   - Success: toast `Updated workflow "<name>"`.
   - Changing priority or status to **No change** has no effect (see the editing caveats).

### Pause or resume a workflow

1. Click the pencil icon.
2. Untick, or tick, **Workflow enabled for incoming alerts**.
3. Click **Save workflow**. The **State** column shows **Paused** or **Active**.

### Delete a workflow

1. Click the bin icon.
2. Click **Delete workflow**.
   - Success: toast `Deleted workflow "<name>"`. Changes it already made to alerts are kept.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins |
| Empty | "No triage workflows configured." |
| Error | Toast with the message, or `Failed to load workflows` / `Failed to save workflow` / `Retroactive run failed` / `Delete failed` |
| Permission denied | Non-admins see no **Create workflow** button and no **Controls** column |

## Related API endpoints

- `GET /api/v4/workflow/`: list (auth: any signed-in user; default 100 rows, maximum 500).
- `GET /api/v4/workflow/{id}/`: one workflow (auth: any signed-in user cleared for it).
- `POST /api/v4/workflow/`: create (auth: admin; API keys need `E`/`C`).
- `PUT /api/v4/workflow/{id}/`: update (auth: admin).
- `DELETE /api/v4/workflow/{id}/`: delete (auth: admin).
- `POST /api/v4/workflow/{id}/run/`: retroactive run, returns `{ matched, updated }` (auth: admin).
