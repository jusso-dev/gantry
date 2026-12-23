# Badlist and Safelist

> Routes: `/manage/badlist`, `/manage/safelist` · Source: `frontend/src/pages/ListsPage.tsx` (one component, `kind="badlist"` or `kind="safelist"`) · Access: any signed-in user can view; add, enable/disable and remove require an administrator

## Purpose and access

The **Badlist** holds known-malicious file hashes and IOC tags. The **Safelist** holds known-benign ones. Both pages use the same component and differ only in name, wording and API path.

How entries affect analysis (`crates/gantry-services/src/safelist_badlist.rs`, `crates/gantry-core/src/dispatcher.rs:2194-2240`):

- **File hash, badlist**: the `SafelistBadlist` service in the FILTER stage adds a +1000 heuristic, so the file reaches **Critical**.
- **File hash, safelist**: −1000 heuristic, and the file is dropped from further analysis unless **Deep scan** was set. A badlist match always wins over a safelist match.
- **Tag, badlist**: any tag produced by any service with this tag type and value is flagged as a badlist hit. The file name is also checked as tag type `file.name.extracted`.
- **Tag, safelist**: matching tags are moved to a "safelisted" set. If every tag in a result section is safelisted, that section's positive heuristic score is suppressed.
- Only **enabled** entries the analysis is cleared for are used.

Access:

- Listing: any signed-in user (`GET /api/v4/badlist/`, `GET /api/v4/safelist/`), filtered to their clearance.
- Add, enable/disable, remove: administrators only (`AdminUser`; API keys also need `E`/`C`). Non-admins do not see **Add entry** or the Actions column, and the **Enabled** switch is shown but disabled (tooltip "Only administrators can change list entries").

## Layout

### Header

- Title **Badlist** or **Safelist**.
- Subtitle:
  - Badlist: "Known-malicious hashes and IOCs triggering immediate malicious verdicts."
  - Safelist: "Known-benign hashes and IOCs suppressing false positives."
- Buttons **Refresh** and **Add entry**.

### Filter

A text field with placeholder `Filter by hash, tag type, or value…`. It filters the loaded rows in the browser as you type (no server call). It matches the entry ID, the SHA-256 and the tag type and value. **It does not match SHA-1 or MD5 values**, except through the entry ID, which for a hash entry is the hash you added.

### Table

At most 100 entries, newest update first (`updated DESC`). There is no paging and no sort control.

| Column | Content |
| --- | --- |
| **Enabled** | Switch, `aria-label` `Disable entry <id>` or `Enable entry <id>` |
| **Type** | `file`, `tag` or `signature` |
| **Indicator (hash / tag)** | `<tag type>: <tag value>` for tags; otherwise the SHA-256, then SHA-1, MD5 or the ID |
| **Sources & reason** | All source reasons joined with `; `, or `—` |
| **Added** | Relative time of `added` |
| **Actions** | Delete (bin icon, tooltip `Delete from Badlist` or `Delete from Safelist`) |

Signature-type entries (safelist only, created through the API) are listed but cannot be created from this page.

### Add entry dialog

Title **Add Badlist Entry** or **Add Safelist Entry**. It has two tabs, **File hash** (default) and **IOC tag**, followed by a **Reason** field. Footer buttons: **Cancel** and **Add to Badlist** or **Add to Safelist** (shows **Adding…** while saving).

### Remove dialog

Title **Remove Badlist Entry** or **Remove Safelist Entry**. Message "Remove entry `<id>` from Badlist?" (or Safelist). Buttons **Cancel** and **Remove entry** (shows **Removing…** while running).

## Controls reference

### Page

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Failure: toast `Failed to load badlist` / `Failed to load safelist` or the server message | `GET /api/v4/<kind>/?rows=100` |
| **Add entry** | button (administrators only) | — | — | Opens the dialog. |
| Filter | text | empty | — | Filters in the browser only. |
| **Enabled** switch | toggle (disabled for non-admins) | the entry's current state | Admin rights removed after the page loaded: `Administrator privileges required`. Entry missing or not visible to you: `Badlist entry '<id>' not found`. | `PUT /api/v4/<kind>/enable/<id>/` with `{ "enabled": <bool> }`. Success toast: `Entry enabled` or `Entry disabled`. |
| Delete | icon button (administrators only) | — | — | Opens the remove dialog. |

### Add entry dialog

| Control | Type | Values / default | Validation and errors | Effect (request field) |
| --- | --- | --- | --- | --- |
| **File hash** / **IOC tag** | tabs | **File hash** | — | Sets `entry_type` and `type` to `file` or `tag`. |
| **File Hash (SHA256 / SHA1 / MD5)** | text | Empty. Placeholder `64-character SHA256 hex digest` | Blank: toast "Enter a SHA256, SHA1, or MD5 hash." There is **no hex or format check** in the page or on the server. | Trimmed and lower-cased. Length 64 → `hashes.sha256`; 40 → `hashes.sha1`; 32 → `hashes.md5`; **any other length is stored as `hashes.sha256` as typed**. The entry ID is the hash. |
| **Tag Type** | text | `network.static.domain` | Blank (with value blank or not): toast "Enter both tag type and tag value." | `tag.type`. Free text; must match the tag type that services emit exactly (e.g. `network.static.domain`, `network.static.ip`, `network.static.uri`, `file.name.extracted`). Matching is case-sensitive on the type. |
| **Tag Value** | text | Empty. Placeholder `evil.example.com` | As above | `tag.value`. The entry ID is the SHA-256 of `"<type>: <value>"`. |
| **Reason** | text | Empty. Placeholder `Analyst justification` | Over 512 bytes: `Source reason exceeds maximum length of 512 bytes` | Sent as `sources[0].reason[0]`. If blank: `Added manually to badlist` (or safelist). The source name is always your username, type `user`. |
| **Add to Badlist** / **Add to Safelist** | button | — | Admin rights removed after the page loaded: `Administrator privileges required`. Classification problems: `Insufficient classification clearance`. Existing entry with the same ID but another type: `Cannot merge badlist entry with mismatched entry_type`. | `POST /api/v4/<kind>/` with `enabled: true`. |
| **Cancel** | button | — | — | Closes the dialog; typed values are kept for next time. |

Adding an entry whose ID already exists **merges** into it (`routes/lists.rs:330-366`):

- your source and reason are appended (up to the source limit);
- the entry is **re-enabled** (the page always sends `enabled: true`);
- its classification is raised if needed.

There is no "already exists" error. The page never sends `classification`, so new entries get the system's unrestricted marking.

## User flows

### Add a file hash to the badlist (or safelist)

1. Open **Badlist** (or **Safelist**) and click **Add entry**.
2. Leave **File hash** selected and paste a SHA-256, SHA-1 or MD5.
3. Enter a **Reason**, e.g. the ticket number.
4. Click **Add to Badlist** (or **Add to Safelist**).
   - Success: toast `Added entry to Badlist`; the dialog closes and the table reloads.
   - Blank hash: toast "Enter a SHA256, SHA1, or MD5 hash."
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.
5. The entry applies to new analyses. Existing results are not re-scored; resubmit with **Ignore cache** to re-evaluate a file.

### Add an IOC tag

1. Click **Add entry**, then **IOC tag**.
2. Keep or change **Tag Type** (default `network.static.domain`).
3. Enter **Tag Value**, e.g. `evil.example.com`.
4. Enter a **Reason** and click **Add to …**.
   - Success: toast `Added entry to <list>`.
   - Missing type or value: toast "Enter both tag type and tag value."

### Add a hash from a submission

The file inspector on the submission detail page has **Badlist** and **Safelist** buttons that add the file's hashes ([submission-detail.md](submission-detail.md)). They are shown only to administrators.

### Disable or re-enable an entry

1. Click the **Enabled** switch on the row.
   - Success: toast `Entry disabled` or `Entry enabled`. The switch changes without reloading the table.
   - Non-admins cannot use the switch (it is disabled).

### Remove an entry

1. Click the bin icon on the row.
2. Click **Remove entry**.
   - Success: toast `Removed entry from Badlist` (or Safelist); the table reloads.
   - Admin rights removed after the page loaded: toast `Administrator privileges required`.

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins |
| Empty | "No badlist entries found." or "No safelist entries found." (also when the filter matches nothing) |
| Error | Toast with the message, or `Failed to load <kind>`, `Failed to update entry`, `Failed to add to <kind>`, `Delete failed` |
| Permission denied | Non-admins see no write controls; the **Enabled** switch is disabled |

## Related API endpoints

- `GET /api/v4/badlist/`, `GET /api/v4/safelist/`: list (auth: any signed-in user; `query`/`q`, `offset`, `rows` up to 500, `sort`).
- `GET /api/v4/badlist/{id}/`, `GET /api/v4/safelist/{id}/`: one entry (auth: any signed-in user cleared for it).
- `POST /api/v4/badlist/`, `POST /api/v4/safelist/`: add or merge (auth: admin; API keys need `E`/`C`).
- `PUT /api/v4/badlist/enable/{id}/`, `PUT /api/v4/safelist/enable/{id}/`: enable or disable (auth: admin).
- `DELETE /api/v4/badlist/{id}/`, `DELETE /api/v4/safelist/{id}/`: remove (auth: admin).
