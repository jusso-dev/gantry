# Signatures (YARA)

> Route: `/manage/signatures` · Source: `frontend/src/pages/SignaturesPage.tsx` · Access: any signed-in user can view; create, edit, status change and delete require an administrator

## Purpose and access

This page manages the YARA rules stored in Gantry's signature table, which the built-in `YaraScanner` service compiles and runs. Only signatures with status `DEPLOYED` and type `yara` (or no type) go into the ruleset (`gantry-services/src/yara_scanner.rs:240-242`). `NOISY` and `DISABLED` rules are kept but do not run. Any change to a deployed rule changes the ruleset fingerprint, so the scanner rebuilds its cache.

- Viewing: any signed-in user (`GET /api/v4/signature/`), filtered to their clearance.
- Create, edit, change status, delete: administrators only (`AdminUser`; API keys also need `E`/`C`). Non-admins do not see **New signature** or the Actions column (edit, delete), and the status is shown as a plain badge instead of a button.

## Layout

### Header

Title **YARA signatures**, subtitle "Manage detection rules, deployment status, and custom YARA.", and two buttons: **Refresh** and **New signature**.

### Filter

A text field with placeholder `Filter signatures by name, source, status…`. **Each keystroke reloads the list from the server**, with the text as a Lucene query (`query=<text>`). A plain word is a substring match on the stored rule JSON, which includes the rule body. Field queries such as `status:NOISY` or `source:custom` also work (see [search.md](search.md#searchable-fields)). An incomplete query while typing (e.g. `status:`) can produce an error toast for each keystroke.

### Table

At most 100 rows, newest first (`last_modified DESC`). There is no paging and no sort control.

| Column | Content |
| --- | --- |
| **Status** | Button showing `DEPLOYED` (green), `NOISY` (amber) or `DISABLED` (red). Tooltip: `Click to cycle DEPLOYED -> NOISY -> DISABLED`. |
| **Rule name** | Name, with the description below if set |
| **Source** | `source` |
| **Type** | `sig_type`, else `type`, else `yara` |
| **Hits** | How many times a rule of the signature matched (`stats.count`). Matches in files that are marked higher than the signature are not counted, and neither are results from the cache. |
| **Modified** | Relative time of `last_modified` |
| **Actions** | Try on stored files (crosshair, opens [Hunt](hunt.md) with the rule), edit (pencil, tooltip `Edit YARA rule`) and delete (bin, tooltip `Delete signature`) |

### Create / Edit dialog

Title **Create YARA Signature** or **Edit YARA Signature**. Row 1: **Rule Name**, **Source**, **Status**. Then **Description**, then **YARA Rule Definition** (12-row monospace text area, spell-check off). Footer buttons: **Cancel** and **Save signature** (shows **Saving…** while saving).

### Delete dialog

Title **Delete YARA Signature**, message "Permanently delete signature `<name>`?", buttons **Cancel** and **Delete signature** (shows **Deleting…** while running).

## Controls reference

### Page

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Toast `Failed to load signatures` or the server message | `GET /api/v4/signature/?query=<filter>&rows=100` |
| **New signature** | button (administrators only) | — | — | Opens the dialog with defaults. |
| Filter | text | empty | Bad syntax: error toast | Reloads from the server on every change. |
| Status button | button (cycles; a plain badge for non-admins) | the current status | Admin rights removed after the page loaded: `Administrator privileges required` | Next status: `DEPLOYED` → `NOISY` → `DISABLED` → `DEPLOYED`. Calls `PUT /api/v4/signature/change_status/<id>/<status>/`. Success toast: `<name> -> <STATUS>`. |
| Edit | icon button (administrators only) | — | — | Opens the dialog with the rule's values. |
| Delete | icon button (administrators only) | — | — | Opens the delete dialog. |

### Create / Edit dialog

| Control | Type | Values / default (create) | Validation and errors | Effect (request field) |
| --- | --- | --- | --- | --- |
| **Rule Name** | text | Empty. Placeholder `Custom_Suspicious_Rule` | Blank: toast "Rule name and YARA body are required." Server: `Signature 'name' is required`. | `name` (trimmed). Display name only. Each `rule` block inside the body keeps its own name for YARA matching. |
| **Source** | text | `custom` | — | `source` (trimmed; blank becomes `custom`). Part of the generated ID. |
| **Status** | select | `DEPLOYED`. Options `DEPLOYED`, `NOISY`, `DISABLED` | — | `status` |
| **Description** | text | Empty. Placeholder `Short explanation of what this rule detects` | — | `description` (trimmed; on edit an empty value clears it). |
| **YARA Rule Definition** | textarea | A sample rule `Custom_Suspicious_Rule` that matches the string `suspicious_marker` | Blank: same toast as Rule Name. Server checks (`routes/signature.rs:98-127`): over 256 KiB, `Signature body exceeds maximum size of 262144 bytes`; parse failure, `Invalid YARA signature syntax: <detail>`; no rule, `` YARA signature must define at least one `rule` block ``; over 64 rules, `YARA signature exceeds maximum of 64 rules per signature`; over 512 strings in total, `YARA signature exceeds maximum of 512 string definitions`. | `data`. Sent as typed (not trimmed). |
| (hidden) | — | — | — | The page always sends `sig_type: "yara"` and `type: "yara"`. |
| **Save signature** | button | — | Admin rights removed after the page loaded: `Administrator privileges required` | Create: `POST /api/v4/signature/`. The server sets the ID to `yara_<source>_<slugified name>_<8 hex>`, the author to you, `order` to 1 and classification to the unrestricted marking. Edit: `PUT /api/v4/signature/<id>/`. |
| **Cancel** | button | — | — | Closes without saving. |

## User flows

### Add a YARA signature

1. Click **New signature**.
2. Enter a **Rule Name** and, optionally, a **Source** and **Description**.
3. Replace the sample text in **YARA Rule Definition** with your rule or rules.
4. Choose **Status**: `DEPLOYED` to run it now, `NOISY` or `DISABLED` to store it without running.
5. Click **Save signature**.
   - Success: toast `Created signature <name>`; the dialog closes and the list reloads. Deployed rules apply to analyses from now on. Earlier results are not re-scanned; resubmit with **Ignore cache** to re-scan.
   - Syntax error: toast `Invalid YARA signature syntax: …`. The dialog stays open with your text.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.

### Edit a signature

1. Click the pencil icon on the row.
2. Change fields and click **Save signature**.
   - Success: toast `Updated signature <name>`.
   - The body is checked again; errors as above.
   - Rule no longer visible to you: `Signature '<id>' not found`.

### Disable, mark noisy, or redeploy a signature

1. Click the status button on the row. Each click moves to the next status: `DEPLOYED` → `NOISY` → `DISABLED` → `DEPLOYED`.
   - Success: toast `<name> -> <STATUS>`; the badge changes.
   - To jump straight to a particular status, use the edit dialog's **Status** select instead.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.

### Delete a signature

1. Click the bin icon on the row.
2. Click **Delete signature**.
   - Success: toast `Deleted <name>`; the list reloads.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins |
| Empty | Administrators: "No signatures found. Click “New signature” to add a YARA rule." Others: "No signatures found." |
| Error | Toast with the message, or `Failed to load signatures`, `Failed to save signature`, `Failed to change status`, `Delete failed` |
| Permission denied | Non-admins see no write controls; status is a plain badge |

## Related API endpoints

- `GET /api/v4/signature/`: list (auth: any signed-in user; `query`/`q`, `offset`, `rows` default 50 and maximum 500; the page asks for 100).
- `GET /api/v4/signature/{id}/`: one rule (auth: any signed-in user cleared for it).
- `POST /api/v4/signature/`: create (auth: admin; API keys need `E`/`C`). Duplicate ID: `409 Signature '<id>' already exists`.
- `PUT /api/v4/signature/{id}/`: update (auth: admin).
- `PUT /api/v4/signature/change_status/{id}/{status}/`: `DEPLOYED`, `NOISY` or `DISABLED`, case-insensitive. Anything else: `Invalid signature status '<x>'; expected DEPLOYED, NOISY, or DISABLED` (auth: admin).
- `DELETE /api/v4/signature/{id}/`: delete (auth: admin).
