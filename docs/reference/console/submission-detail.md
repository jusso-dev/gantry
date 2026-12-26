# Submission detail

> Route: `/submission/:sid`, `/submission/:sid/:sha256`, `/submission/detail/:sid`, `/submission/detail/:sid/:sha256` · Source: `frontend/src/pages/SubmissionDetailPage.tsx`, `frontend/src/components/FileInspector.tsx`, `frontend/src/components/ResultSectionRenderer.tsx` · Access: any signed-in user cleared for the submission's classification

![Submission detail](../../assets/screenshots/02-submission-detail.png)

## Purpose and access

The submission detail page is the investigation workspace for one submission (SID). It shows the overall score and verdict, the detection summary (MITRE ATT&CK, heuristics, indicators), the files: a tree of the root file(s) and every extracted child, and a per-file inspector with service results, a hex viewer, a strings viewer, service errors, downloads, a preview of the clean copy and buttons for the badlist and safelist.

All four routes render the same component (`frontend/src/App.tsx:144-147`). When the optional `:sha256` segment is present, that file is preselected in the file tree if it belongs to the submission; otherwise the first root file is selected (`SubmissionDetailPage.tsx:468`, `:477-483`).

Who can do what:

| Action | Who | Backend enforcement |
| --- | --- | --- |
| View the page, results, hex, strings, downloads, CDR preview, ontology | Any signed-in user whose classification clearance covers the submission/file | `AuthUser` + `ensure_accessible_or_not_found` — uncleared users get `404 "Submission '<sid>' not found"` / `"File '<sha256>' not found"` rather than 403 (`routes/submission.rs:65-82`, `routes/file.rs:427-440`) |
| **Scan again** | Any signed-in user cleared for the submission | `CallerAuth` (`routes/submission.rs:141-163`). Non-admins have privileged parameters (`service_spec`, `ignore_size`) stripped (`gantry-core/src/ingester.rs:758-761`) |
| **Delete** | Administrators, or the original submitter | `"Only administrators or the submission owner may delete a submission"` (403) otherwise (`routes/submission.rs:179-183`). The button is shown only to them. |
| **Add to badlist** / **Add to safelist** | Administrators only | `AdminUser` on `POST /api/v4/badlist` and `/api/v4/safelist`; non-admins receive `"Administrator privileges required"` (`crates/gantry-server/src/auth.rs:303-306`). The buttons are shown only to administrators. |

When authenticated with an API key rather than a session, admin-only endpoints also require the `E` (or `C`) ACL.

## Layout

The page is built from four stacked areas, top to bottom.

### 1. Header panel

| Element | Content |
| --- | --- |
| Score block | `max_score` in large type, with a verdict label underneath: `SAFE`, `INFO`, `SUSPICIOUS`, `MALICIOUS` or `HIGHLY MALICIOUS` (`SubmissionDetailPage.tsx:42-76`). Tiers: score < 0 Safe, < 100 Info, < 500 Suspicious, < 1000 Malicious, ≥ 1000 Highly malicious (`lib/verdict.ts`). Note the header uses **HIGHLY MALICIOUS**, while badges elsewhere say **Critical**. |
| Title | The description, falling back to the first file name, then the SID. |
| Classification badge | TLP-style pill (`ClassificationBadge`). |
| State | **Analysing** (state `submitted`, spinner), **Error**, or **1 service failed** / **<n> services failed** when some services errored. Nothing for a submission that is done (`components/VerdictBadge.tsx`). |
| Details | When it was submitted, and `by <submitter>`; then the SID with a copy button. |
| Action buttons | **Scan again**, **Export**, **Delete** (administrators and the submitter only). |
| Progress bar | Only while state is `submitted`: an indeterminate pulsing bar fixed at two-thirds width. It does not represent real progress (`SubmissionDetailPage.tsx:710-717`). |

### 2. Detection summary

Hidden entirely when the submission has no ATT&CK IDs, heuristics or tags (`SubmissionDetailPage.tsx:281-287`). Heading **Detection summary**, hint text "Select an indicator to highlight matching files", and a **Clear highlight** button (shown only when at least one indicator is selected).

| Group | Source | Display and limits |
| --- | --- | --- |
| **MITRE ATT&CK** | `heuristic.attack_ids` and `heuristic.attack[].attack_id` from every result section | One chip per technique; label is the ID, or `<id> <pattern>` when the pattern is known. |
| **Heuristics** | `section.heuristic` from every result section | De-duplicated by heuristic ID, keeping the highest score; sorted by score descending; the first 14 are shown, and **Show all N** shows the rest. Chip text: `+<score> <heur_id> <name>`, score coloured by verdict tier. |
| **Indicators** | `section.tags` (`<tag type>: <value>`) | Capped at 60 tags overall (`:268`). The first 14 are shown; a **Show all N** / **Show fewer** toggle appears when there are more than 14. |

Selecting a chip toggles a highlight. Highlights are additive (several chips can be active) and are expanded through a link map built from the server-provided `summary.map` and from which file produced each heuristic, technique and tag (`SubmissionDetailPage.tsx:194-271`, `context/HighlightContext.tsx`). Highlighted files under **Files** and matching result sections in the inspector get an accent background.

### 3. Files (left pane)

Heading **Files**, and a tree of the root files and everything that was unpacked from them.

Each row shows:

| Element | Detail |
| --- | --- |
| Expand/collapse chevron | Only when the node has children. `aria-label` "Collapse children" / "Expand children". Every node starts expanded. |
| Icon | Code icon for types starting `code/` or `executable/`; generic file icon otherwise. |
| Name | First name of the node; hovering shows all names joined with ` | ` (the same file can appear under several names). |
| Sub-line | `<file type>, <size>` |
| Score | The node's score, coloured by verdict tier. Not shown when it is 0. |

Children are indented 14 px per level. Clicking a row selects that file and loads it in the inspector. If the server returns no `file_tree`, the page falls back to listing the root files, each shown with the submission's `max_score` (`SubmissionDetailPage.tsx:609-618`).

### 4. File inspector (right pane)

When no file is selected: "Select a file."

#### Inspector header

| Element | Detail |
| --- | --- |
| File name | Name chosen in the tree, else the root file name, else the first 16 characters of the SHA-256. |
| Verdict | Verdict for the **sum** of all service scores for the selected file (`FileInspector.tsx:369`). This can differ from the file's score in the tree. |
| Description | The libmagic description, or the file type (e.g. `document/pdf`) when there is none, then the size. Hover for the file type. |
| Action buttons | **Clean file**, **Download**, **Add to badlist**, **Add to safelist** (the last two for administrators only; see the controls reference). |

#### Hashes

**SHA-256** (always), **SHA-1**, **MD5**, **ssdeep** (only when known), each with a copy button.

#### Tabs

`role="tablist"`, label "File inspection views". Default tab: **Analysis Results**. Switching to another file keeps the current tab but resets the hex offset, strings cache and CDR modal (`FileInspector.tsx:251-258`).

| Tab | Label (verbatim) | Badge |
| --- | --- | --- |
| Results | **Analysis Results** | `(N)` results |
| Text | **Text** | none |
| Hex | **Hex Viewer** | none |
| Strings | **Strings Viewer** | none |
| Errors | **Errors** | `(N)`, shown red when N > 0 |

**Analysis Results.** One collapsible card per service result, sorted by score descending and then by service name. A card starts expanded unless it is empty (score 0, no sections, no extracted files, no supplementary files). The card header shows the service name, `v<version>`, a verdict badge for the service score, `N section(s)`, and `+N extracted` when files were extracted. The body shows:

- The result sections. If there are none: "No result sections emitted."
- **Extracted Files (N)**: one row per file with the name (clickable, selects that file in the inspector), description and first 12 characters of the SHA-256.
- **Supplementary Artifacts (N)**: name and a **Download** link (raw encoding).

Each result section (`ResultSectionRenderer.tsx`) has a collapsible header showing the heuristic verdict badge (if any) and `title_text`. Sections with `auto_collapse` start collapsed. Below the body are chips for the heuristic (`+score heur_id name`, clickable to highlight), signature names (`×N` when hit more than once, not clickable), `ATT&CK <id>` chips (clickable) and `<type>: <value>` tag chips (clickable). Subsections nest beneath with a thin left rule.

Supported `body_format` values and how they render: `TEXT` (plain text), `MEMORY_DUMP` / `HEX` (monospace block with a **Copy** button), `KEY_VALUE`, `ORDERED_KEY_VALUE`, `TABLE` (columns derived from the row keys, title-cased), `JSON` (expandable tree), `GRAPH_DATA` (colour-map graph, default domain 0–8), `PROCESS_TREE`, `URL` (shown defanged as `hxxp://` / `hxxps://`, never as a clickable link, with a copy button; other schemes are flagged **Blocked Scheme**), `TIMELINE`, `IMAGE` (fetched inline from `/api/v4/file/download/<sha256>/?encoding=raw`), `MULTI` (each part rendered with its own format) and `DIVIDER`. Unknown or unparseable bodies render as a preformatted text block. Empty bodies render nothing.

If no results exist for the file: "No service results recorded for this file yet."

**Text.** The text of the file as an assistant gets it: what a person sees, without sensitive data. The lines above it say what was left out and blacked out, what could not be read, and which passages give orders to an AI. **Copy text** copies it. Text over 50,000 characters comes in parts (**Show more**), and then **Copy the shown part** copies those that are there. See [Text for an AI](../../AI_TEXT.md).

**Hex Viewer.** Toolbar: `Offset 0x<8-digit hex>` and, once loaded, ` · Total <size>`; buttons **Previous 2 KB** and **Next 2 KB**. The table has three unlabelled columns: offset (hex), hex bytes, ASCII. Each page fetches 2048 bytes (`FileInspector.tsx:265`). While loading: "Loading hex dump…". With no bytes: "Empty binary or no bytes in range."

**Strings Viewer.** Toolbar: filter box (placeholder "Filter extracted strings…"), **Min length** number input, and a count `N strings` after filtering. Table columns: **Offset** (`0x` + 6 hex digits), **Enc** (encoding), **String**. While loading: "Extracting ASCII & UTF-16 strings…". When nothing matches: "No matching strings found." The page requests up to 1000 strings (`FileInspector.tsx:285`).

**Errors.** One block per service error: `<service> — <error_type or ERROR>`, relative time, and the message in a preformatted block. With none: "No service errors for this file."

## Controls reference

### Header actions

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| SID copy | Icon button | — | Clipboard permission required; tooltip changes to "Copied!" for 1.6 s | Copies the SID. |
| **Scan again** | Button | — | Errors are shown as a toast, e.g. `"Submission '<sid>' not found"`, `"submission '<sid>' has no root files to resubmit"`, `"blob for root file '<sha>' is no longer present in filestore"`; fallback text "Resubmit failed" | `POST /api/v4/submission/{sid}/resubmit/`. Creates a new submission with the same root files and parameters, linked to the original by `psid`. Success toast "Resubmitted as <new sid>", then navigates to the new submission. No confirmation step. |
| **Export** | Menu | Closed | — | Opens the three entries below. |
| **All results (JSON)** | Menu entry | — | None (runs in the browser) | Downloads the full response already loaded on the page as `gantry-submission-<sid>.json`. No API call. |
| **Threat intelligence (STIX 2.1)** | Menu entry (link) | — | Shown by the browser, because this is a plain link | Downloads `gantry-<sid>.stix.json` from `GET /api/v4/intel/stix/submission/{sid}`, for threat intelligence platforms. |
| **Ontology** | Menu entry | — | Toast with the server message, or "Ontology export failed" | `GET /api/v4/ontology/submission/{sid}/`; downloads `gantry-ontology-<sid>.json`. Success toast "Exported ontology JSON". Records whose classification the user is not cleared for are filtered out server-side (`routes/file.rs:938`). |
| **Delete** | Button → confirmation modal | — | 403 "Only administrators or the submission owner may delete a submission"; toast fallback "Delete failed" | Opens **Delete submission**: "Permanently delete submission <sid> with its results and files? Files that another submission, a transfer, or an external share uses are kept. This cannot be undone." For a user who is not an administrator it also says "So are files that raised an alert." Buttons **Cancel** and **Delete submission** (shows **Deleting…** while busy; Esc and backdrop clicks are ignored while busy). Calls `DELETE /api/v4/submission/{sid}/`, which stops a running analysis and removes the submission, its alert, its results, and its files. Success toast "Deleted submission <sid>. Files deleted: <n>.", then navigates to `/submissions`. |

### Detection summary

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| ATT&CK chip | Toggle button | Off | — | Highlights files and sections linked to the technique. Client-side only. |
| Heuristic chip | Toggle button | Off | — | Highlights files and sections linked to the heuristic. |
| Indicator chip | Toggle button | Off | — | Highlights files and sections that produced the tag. |
| **Show all N** / **Show fewer** | Toggle button | Collapsed (first 14) | Only shown when there are more than 14 heuristics or indicators | Expands or collapses that list (indicators are still capped at 60). |
| **Clear highlight** | Button | Hidden until a chip is selected | — | Clears all highlights. |

### Files

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Row | Clickable row | First root file selected (or route `:sha256`) | — | Selects the file in the inspector. Does not change the URL. |
| Chevron | Button | Expanded | — | Collapses or expands children (client-side; state is lost on reload). |

### Inspector header

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Clean file** | Button → modal | — | Toast and in-modal error, fallback "Failed to analyze file for CDR disarmament" | `GET /api/v4/file/disarm/{sha256}/info/?name=<file name>`. Runs the file through the **default** CDR policy (`routes/file.rs:762-766`); see the CDR modal below. |
| **Download** | Menu | Closed | — | Opens the three entries below. |
| **ZIP with the password “infected”** | Menu entry (link) | — | As **As it is** | `encoding=zip`; ZIP encrypted with ZipCrypto, password `infected`. |
| **CaRT, which cannot be run** | Menu entry (link) | — | As **As it is** | `encoding=cart`; CaRT v1 container (`<name>.cart`). |
| **As it is** | Menu entry (link) | — | 400 `"Invalid SHA-256 digest: '<value>'"`; 404 `"File '<sha>' not found"` / `"File blob '<sha>' not found"` (shown as raw JSON in the browser, because this is a plain link rather than a fetch) | `GET /api/v4/file/download/{sha256}/?encoding=raw&name=<file name>`. Served as an attachment with `application/octet-stream`, except for PNG, JPEG, GIF, WebP and BMP, which are served inline (`routes/file.rs:167-172`, `:560-575`). Downloads of files with a restricted classification are audit-logged (`file.download.restricted`). |
| **Add to badlist** | Button → modal (administrators only) | — | See the list modal | Opens **Add File to Badlist**. |
| **Add to safelist** | Button → modal (administrators only) | — | See the list modal | Opens **Add File to Safelist**. |
| Hash copy buttons | Icon buttons | — | — | Copy SHA-256, SHA-1, MD5 or ssdeep. |

### Badlist / Safelist modal

Title **Add File to Badlist** or **Add File to Safelist**; subtitle is the SHA-256.

Explanatory text:
- Badlist: "Files matching this hash will be flagged immediately by the SafelistBadlist service with a malicious score."
- Safelist: "Files matching this hash will be marked safe and short-circuited during future scans."

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Analyst Reason** | Text input | Empty; placeholder "e.g. Confirmed Emotet loader / Verified signed vendor binary" | Optional. If blank, the reason sent is `Added from file inspector (<file name or first 12 SHA-256 characters>)` | Sent as `sources[0].reason[0]`. |
| **Cancel** | Button | — | — | Closes the modal. The reason text is kept for the next time the modal opens. |
| **Confirm badlist** / **Confirm safelist** | Button (shows **Saving…**) | — | 403 "Administrator privileges required" if your admin rights were removed after the page loaded; 400 errors from list validation, e.g. "Too many sources in request (maximum …)". Toast fallback "Failed to add to <badlist/safelist>" | `POST /api/v4/badlist/` or `/api/v4/safelist/` with `{entry_type: "file", type: "file", hashes: {sha256, sha1, md5, ssdeep}, sources: [{name: "analyst", type: "user", reason: [...]}], enabled: true}` (`FileInspector.tsx:320-339`). The server replaces the source name `analyst` with the caller's username (`routes/lists.rs`). Success toast "Added <first 12 chars>… to <badlist/safelist>"; the modal closes and the reason is cleared. |

### CDR modal

Title **Content Disarm & Reconstruction**, subtitle the file name or SHA-256. Footer: **Close**, plus **Download clean copy** when a clean copy exists.

While loading: "Inspecting document structure and rebuilding clean copy…".

On error: **CDR reconstruction failed**, the error message, and a **Retry preview** button (repeats the info call).

Outcome banner, one of four:

| Condition | Heading | Body |
| --- | --- | --- |
| Disallowed (`disallowed`, or supported with non-empty input and empty output) | "Disallowed by CDR policy — file blocked" | "This file violated the active CDR policy or could not be safely reconstructed. No clean copy was emitted and download is disabled." |
| Unsupported format | "Format not supported for structural CDR — not sanitized" | "Structural CDR does not reconstruct this format. No clean copy was generated; use the Raw, ZIP, or CaRT actions in the file header only if you intentionally require the original unsanitized bytes." |
| Modified | "Safe copy reconstructed — N active element(s) neutralized" | "Macros, embedded scripts, external templates, and active triggers were stripped from the reconstructed artifact." |
| Clean | "Document structure verified clean — no active content detected" | "The CDR engine parsed this file and confirmed there were no macros, scripts, or unsafe triggers to strip." |

The ledger then shows **Source** (name, size) → **Reconstructed** (sanitised file name, size and byte delta; or "None (blocked by policy)" / "Not rebuilt (unsupported)"), **Engine**, **MIME**, and a count ("N blocking issue(s)" or "N active element(s) neutralized").

A table titled **Neutralized Elements (N)** or **Blocking Issues (N)** has the columns **Code**, **Severity** (critical / high / medium / other), **Location**, and **Action taken** (or **Issue details** when disallowed). With no items: "File was disallowed by CDR policy — no clean copy emitted.", "No active threats found in this document." or "No disarmed elements — unsupported format for structural CDR."

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Download clean copy** | Link with `download` attribute | Only when supported, not disallowed, and the output is non-empty (or the input was empty) | Server fails closed with HTTP 422: "File '<name>' has an unsupported format for CDR and cannot be downloaded as disarmed" or "File '<name>' was disallowed by CDR policy and cannot be downloaded" (`routes/file.rs:813-829`) | `GET /api/v4/file/disarm/{sha256}/?name=<file name>`. **The CDR pipeline runs a second time** on download (`routes/file.rs:799`). |
| **Retry preview** | Button | Shown on error | — | Repeats the info call. |
| **Close** | Button | — | — | Closes the modal. |

### Inspector tabs

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Tab buttons | Tabs | **Analysis Results** | — | Switch the view. Hex and strings data are fetched only when their tab is opened. |
| Service card header | Toggle | Expanded unless the card is empty | — | Collapses or expands the card. |
| Section header | Toggle | Expanded unless `auto_collapse` | — | Collapses or expands the section. |
| Heuristic / ATT&CK / tag chip in a section | Toggle | Off | — | Same highlight behaviour as the detection summary. |
| Extracted file name | Link-style button | — | If the extracted file is not in the submission's file map, the inspector shows only its SHA-256 | Selects that file. |
| Supplementary **Download** | Link | — | As **As it is** | `GET /api/v4/file/download/{sha256}/?encoding=raw&name=<name>`. |
| **Copy** (HEX / MEMORY_DUMP body) | Button | — | — | Copies the section body. |
| URL copy | Icon button | — | — | Copies the original (not defanged) URL. |
| **Previous 2 KB** | Button | Disabled at offset 0 or while loading | — | Offset − 2048; `GET /api/v4/file/hex/{sha256}/?offset=<n>&length=2048`. |
| **Next 2 KB** | Button | Disabled while loading or once offset + 2048 ≥ total size | Toast "Failed to load hex dump" (or the server message) | Offset + 2048. The server caps length at 65 536 bytes and defaults to 4096 (`routes/file.rs:203`). |
| Strings filter | Text input | Empty | — | Client-side, case-insensitive substring filter on the loaded strings. |
| **Min length** | Number input | 4; HTML min 2, max 64 | Values below 2 are raised to 2; an empty or zero value resets to 4. The `max` of 64 applies only to the spinner; typed values above 64 are sent, and the server clamps to 2–128 (`routes/file.rs:318`). Toast "Failed to extract strings" on failure | Re-fetches `GET /api/v4/file/strings/{sha256}/?min_len=<n>&limit=1000` on every change. |

## User flows

### Open a submission

1. Click a row on **Overview**, **Submissions** or **Search**, click **Submission** in an alert drawer, or arrive automatically after **Start analysis** on **Submit**.
   - Success: the header, detection summary, files and inspector render, with the first root file selected.
   - Failure: the error message (for example `Submission '<sid>' not found`) is shown with a **Back to submissions** link. Users without clearance for the submission see the same not-found message.
2. To open a specific child file directly, use `/submission/<sid>/<sha256>`.

### Watch a running analysis (live updates)

1. Open a submission whose state is `submitted` (**Analysing**).
2. The page opens a WebSocket to `/api/v4/ws/submission/<sid>` in the background. Each event (`start`, `result`, `error`, `file_extracted`, `completed`) reloads the full submission.
3. As a fallback, the page also polls `GET /api/v4/submission/full/{sid}/` every 3 seconds while the state remains `submitted` (`SubmissionDetailPage.tsx:515-521`).
4. On a `completed` event a toast "Analysis completed for <sid>" appears; **Analysing** goes away and the socket closes (the WebSocket path is cleared once the state is no longer `submitted`).
   - Failure: if the socket cannot connect it reconnects with exponential backoff (1 s doubling to a 15 s ceiling, plus up to 0.5 s jitter). The server rejects more than 16 concurrent sockets per user ("Too many concurrent WebSocket connections for user (maximum 16)") and cross-origin upgrades. Polling continues regardless.

### Read a result

1. Read the score block and verdict label in the header.
2. In **Detection summary**, select an ATT&CK technique, heuristic or indicator to highlight the files and sections that produced it. Select more chips to widen the highlight; use **Clear highlight** to reset.
3. Under **Files**, click the file to examine. Expand or collapse nodes with the chevrons.
4. In the inspector, review the description, size and hashes.
5. On **Analysis Results**, expand a service card, then expand individual sections. Heuristic, ATT&CK and tag chips inside a section also toggle highlights.
6. Click an extracted file's name to jump to it, or **Download** a supplementary artefact.

### Inspect bytes in the hex viewer

1. Select the file, then open **Hex Viewer**.
2. Page through with **Next 2 KB** and **Previous 2 KB**. The offset is shown as `0x00000000`.
   - Failure: a toast with the server message or "Failed to load hex dump"; for example `File blob '<sha>' not found` when the stored file has expired.

### Search extracted strings

1. Open **Strings Viewer**.
2. Optionally change **Min length** (re-fetches immediately).
3. Type into "Filter extracted strings…" to narrow the list (client-side). Read **Offset**, **Enc** and **String**.
   - Failure: toast "Failed to extract strings" or the server message.

### Review service errors

1. Open **Errors** (the count turns red when it is greater than 0).
2. Read the service name, error type, time and message.

### Download a sample

1. Select the file.
2. Open **Download** and choose **ZIP with the password “infected”**, **CaRT, which cannot be run**, or **As it is** (original bytes; handle on an isolated machine).
   - Success: the browser downloads the file. Safe raster images (PNG, JPEG, GIF, WebP, BMP) open inline with **As it is**.
   - Failure: the browser displays the JSON error envelope (for example a 404 if the blob has expired), because these are direct links.

### Download a clean copy

1. Select the file and click **Clean file**.
2. Wait for "Inspecting document structure and rebuilding clean copy…" to finish.
3. Read the outcome banner, the source → reconstructed ledger and the **Neutralized Elements** / **Blocking Issues** table.
4. If **Download clean copy** is shown, click it.
   - Success: the sanitised file downloads under its sanitised file name.
   - Failure: disallowed or unsupported files have no download button; the API returns 422 if called directly. If the preview itself fails, the modal shows **CDR reconstruction failed** with **Retry preview**.
5. Click **Close**.

The page always applies the policy named `default` (or the built-in default preset). There is no policy selector here; use the [Clean file](clean-file.md) page for that.

### Add a file to the badlist or safelist (administrators)

1. Select the file and click **Add to badlist** or **Add to safelist**.
2. Optionally enter an **Analyst Reason**.
3. Click **Confirm badlist** / **Confirm safelist**.
   - Success: toast "Added <sha prefix>… to badlist" (or safelist); the entry is enabled immediately with the file's SHA-256, SHA-1, MD5 and ssdeep.
   - Failure: validation errors are shown as a toast. (Non-admins do not see the buttons.)

### Scan again

1. Click **Scan again**.
   - Success: toast "Resubmitted as <new sid>" and the page navigates to the new submission, which starts in **Analysing**.
   - Failure: toast with the server message, for example when the original blob has expired from the file store.

### Export the results

1. Open **Export**.
2. Choose **All results (JSON)** to save the full submission document as displayed (no server call), **Threat intelligence (STIX 2.1)** for a threat intelligence platform, or **Ontology** for the ontology records.
   - Success: the browser saves the file. **Ontology** also shows the toast "Exported ontology JSON".
   - Failure of **Ontology**: toast "Ontology export failed" or the server message.

### Delete a submission

1. Click **Delete**.
2. In **Delete submission**, click **Delete submission** (or **Cancel**).
   - Success: toast "Deleted submission <sid>. Files deleted: <n>."; the page navigates to `/submissions`.
   - Failure: toast "Only administrators or the submission owner may delete a submission" (403), or "Delete failed".

## States

| State | What is shown |
| --- | --- |
| Loading | Spinner with "Loading submission <sid>…" |
| Error / not found | Red panel with the error text (e.g. `Submission '<sid>' not found`), or "Submission not found" if the response was empty, plus **Back to submissions**. |
| Permission denied | No separate state. Uncleared users see the not-found panel (the server returns 404 to avoid revealing that the submission exists). **Add to badlist** and **Add to safelist** are shown only to administrators, and **Delete** only to administrators and the submitter. |
| Analysing | **Analysing**, pulsing bar, 3-second polling. |
| No detections | The **Detection summary** section is hidden. |
| No file selected | "Select a file." |
| Empty tabs | "No service results recorded for this file yet." / "Empty binary or no bytes in range." / "No matching strings found." / "No service errors for this file." |
| Empty service card | "No result sections emitted." |

## Related API endpoints

- `GET /api/v4/submission/full/{sid}/` — full submission document: submission, file tree, files, results, errors and summary map (auth: any signed-in user, classification-filtered).
- `POST /api/v4/submission/{sid}/resubmit/` — resubmit with the same files (auth: any signed-in user cleared for the submission).
- `DELETE /api/v4/submission/{sid}/` — delete (auth: admin, or the submitter).
- `GET /api/v4/ontology/submission/{sid}/` — ontology export (auth: any signed-in user).
- `GET /api/v4/intel/stix/submission/{sid}` — STIX 2.1 export (auth: any signed-in user).
- `GET /api/v4/file/hex/{sha256}/?offset=&length=` — hex dump, length up to 65 536 (auth: any signed-in user).
- `GET /api/v4/file/strings/{sha256}/?min_len=&limit=` — strings; `min_len` clamped to 2–128, `limit` to 1–5000 (auth: any signed-in user).
- `GET /api/v4/file/download/{sha256}/?encoding=raw|zip|cart&name=` — download (auth: any signed-in user).
- `GET /api/v4/file/disarm/{sha256}/info/?name=` — CDR report (auth: any signed-in user).
- `GET /api/v4/file/disarm/{sha256}/?name=` — sanitised download; returns 422 when disallowed or unsupported (auth: any signed-in user).
- `POST /api/v4/badlist/`, `POST /api/v4/safelist/` — add list entry (auth: admin (session) or API key with `E`/`C` ACL).
- `GET /api/v4/ws/submission/{sid}` — live submission event stream (auth: any signed-in user; same-origin only).
