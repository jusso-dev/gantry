# Submit

> Route: `/submit` · Source: `frontend/src/pages/SubmitPage.tsx` · Access: any signed-in user (API keys need `W`)

## Purpose and access

**Submit** sends files, a URL, a SHA-256 hash of a file already stored in Gantry, or a text snippet to the malware triage pipeline, with control over classification, priority, retention, extraction depth, scan flags and which services run. A successful submission opens its detail page ([submission-detail.md](submission-detail.md)).

Every signed-in user can submit (`POST /api/v4/submit/`, `CallerAuth`). The server applies these rules to every caller (`routes/submit.rs:240-406`):

- The submitter is always the signed-in user; any submitter value sent by a client is ignored.
- `max_depth` is clamped to 1–10 and `ttl` to 1–365 days.
- Classification is normalised against the active marking scheme, and the user must be cleared for it.
- For non-admins, admin-only fields (`ignore_size`, `service_spec`, `groups`, `type`) are discarded. The page never sends these fields.

## Layout

Title **Submit**, subtitle "Upload files or submit a URL, SHA-256 hash, or snippet." The page has two columns.

**Left column**

1. Intake panel with two tabs: **File upload** (default) and **URL, hash, or text**.
2. **Submission parameters** panel.

**Right column**

1. **Service selection** panel.
2. **Start analysis** button.

### File upload tab

- Drop zone: "Drop files here for analysis" / "Binaries, documents, archives, scripts, or multi-file batches." with a **Choose files** button (multi-select).
- **Queued files** list with a count. Each row shows the file name, its size and a remove (bin) button, `aria-label` `Remove <name>`. A file with the same name and size as one already queued is not added again.

### URL, hash, or text tab

- **URL, SHA-256 hash, or raw snippet**: a 5-row text area. Placeholder: `Paste https://example.invalid/payload, a 64-char SHA256 hash, or a suspicious PowerShell / JS / YARA snippet…`
- **Artifact filename (optional)**: text field. Placeholder: `e.g. stage1.ps1 or invoice.url`

### Submission parameters

Fields, in display order: **Description**, **File / archive password (optional)** (file mode only) with a **Show**/**Hide** button, **Classification (TLP)**, **Priority**, **TTL (days)**, **Max extraction depth**. Below them are three checkboxes: **Deep scan**, **Ignore cache**, **Generate alert**.

### Service selection

Header **Service selection** with `<selected>/<total>`, and **All** and **None** buttons (shown once services have loaded). Services are grouped by `category`, with uncategorised services under **General**, and groups sorted alphabetically. Each group header is a button with a tick-box icon, the category name and `<selected>/<count>`. Under it, each service row has a checkbox, the service name and its stage.

## Controls reference

### Intake

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **File upload** / **URL, hash, or text** | tabs | **File upload** | — | Chooses which submission form is used. Queued files and typed text are kept when you switch tabs. |
| Drop zone / **Choose files** | file input (multiple) | none | No files when submitting: toast "Please select at least one file to submit." Server: `Multipart submission exceeds maximum root file count (64)`; whole request limited to 100 MiB. | Files are queued; nothing is sent until **Start analysis**. |
| Remove file (bin icon) | button | — | — | Removes the file from the queue. |
| **URL, SHA-256 hash, or raw snippet** | textarea | empty | Blank after trimming: toast "Enter a URL, SHA256 hash, or raw text snippet." | The trimmed value is classified in the browser (see below). |
| **Artifact filename (optional)** | text | empty | — | Sent as `name`. If blank: the first 16 characters of the hash, `url-target`, or `snippet.txt`. |

How the payload text is interpreted (`SubmitPage.tsx:162-169`):

| Input matches | Sent as | Server behaviour |
| --- | --- | --- |
| Exactly 64 hex characters | `{ sha256: <lower-case>, name, params }` | Re-analyses a file **already in Gantry's file store**. Unknown hash: `file '<sha>' not found` (404). Nothing is downloaded from outside. |
| `http://` or `https://` followed by non-space text, and nothing else | `{ url, name, params }` | **The URL is not fetched.** The server wraps it in a Windows Internet Shortcut file (`[InternetShortcut]\nURL=<url>`) named after `name` and analyses that file statically (`routes/submit.rs:552-584`). |
| Anything else | `{ content, name, params }` | The text is stored as a file (default name `snippet.txt`) and analysed. |

A 64-character hex string is always treated as a hash. To analyse it as text instead, add any other character to it.

### Submission parameters

| Control | Type | Values / default | Validation and errors | Effect (field in `params`) |
| --- | --- | --- | --- | --- |
| **Description** | text | Empty. Placeholder `Optional case number, ticket ID, or triage context` | Over 4096 bytes: `params.description exceeds maximum length (4096 bytes)` | `description`. If blank: `Inspection of <file names>` in file mode, or `Inspection of <name or first 60 characters>` in payload mode. |
| **File / archive password (optional)** | password with **Show**/**Hide** | Empty. Placeholder `Password for encrypted PDF, ZIP, or 7z files (used in memory only, never saved)` | Passwords over 256 characters are silently dropped by the server. | Sent as a separate multipart `password` part (trimmed), only in file mode. Added to `file_passwords` and used to decrypt the files. |
| **Classification (TLP)** | select | `TLP:CLEAR` (default), `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` | Not cleared: `Insufficient classification clearance` (403). Unknown marking: `Invalid classification: …` (400). | `classification`. The options are fixed in the page (`lib/classification.ts`) and do not follow the server's marking preset (see note). |
| **Priority** | select | `Low (500)`, `Medium (1000)` (default), `High (1500)`, `Critical (2000)` | — | `priority` (number). |
| **TTL (days)** | number, min 1, max 365 | `30` | Typing `0` or clearing the field resets it to `30`. Values outside 1–365 can be typed (the browser's min/max is not enforced because the page submits through JavaScript); the server clamps them to 1–365. | `ttl` |
| **Max extraction depth** | number, min 0, max 10 | `5` | Negative values become `0`. The server clamps to **1–10**, so `0` becomes `1`. | `max_depth` |
| **Deep scan** | checkbox | off | — | `deep_scan` |
| **Ignore cache** | checkbox | off | — | `ignore_cache`: re-run services instead of reusing cached results for the same file. |
| **Generate alert** | checkbox | **on** | — | `generate_alert`. When true, an alert is created for the submission **whatever its score**. When false, an alert is still created if the score reaches the alert threshold (default 500) (`gantry-core/src/dispatcher.rs:1236`). |

The page always sends every field above. User-profile defaults (`settings.priority`, `settings.ttl`, `settings.deep_scan`, `settings.ignore_cache`, `settings.classification`) therefore have no effect here. They apply only to submissions that leave the fields out, such as **Quick scan** on Overview.

Classification note: under the `au_pspf_ism` preset (`GANTRY_CLASSIFICATION_PRESET`), the TLP labels are accepted as aliases. For example `TLP:CLEAR` maps to `OFFICIAL`, `TLP:GREEN` to `OFFICIAL: Sensitive`, `TLP:AMBER` to `PROTECTED`, and `TLP:AMBER+STRICT` and `TLP:RED` to `SECRET` (`gantry-markings/src/pspf.rs`). The page cannot pick PSPF caveats.

### Service selection

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| **All** | button | — | — | Selects every listed service, **including disabled ones**. |
| **None** | button | — | — | Clears the selection. |
| Category header | toggle button | — | — | If every service in the category is selected, clears them all; otherwise selects them all. |
| Service checkbox | checkbox | Ticked for every enabled service when the page loads | — | Adds or removes the service name in `services.selected`. |

Selection behaviour on the server (`gantry-core/src/dispatcher.rs:1959-1990`):

- Disabled services never run, even if selected.
- Services whose classification the submission does not dominate are skipped.
- **An empty selection (after None) means "no filter": every enabled service runs**, not none.

If the service list fails to load, the panel stays on "Loading pipeline services…" with no error message, and the submission is sent with an empty selection (so all enabled services run).

### Start analysis

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Start analysis** | submit button | Shows **Starting analysis…** with a spinner, and is disabled, while sending | Client checks above. Any server error appears as a toast; otherwise `Submission failed`. | File mode: `POST /api/v4/submit/` as `multipart/form-data` with one `bin` part per file, a `json` part with `params`, and an optional `password` part. Payload mode: `POST /api/v4/submit/` with a JSON body. |

## User flows

### Submit one or more files

1. Open **Submit**. **File upload** is selected.
2. Drop files onto the drop zone, or click **Choose files**. Check the **Queued files** list and remove any you do not want.
3. Optional: enter a **Description**.
4. If a file is an encrypted PDF, ZIP or 7z, enter its password in **File / archive password (optional)**. Use **Show** to check what you typed.
5. Set **Classification (TLP)**, **Priority**, **TTL (days)** and **Max extraction depth**.
6. Tick or untick **Deep scan**, **Ignore cache** and **Generate alert**.
7. Adjust **Service selection** if needed.
8. Click **Start analysis**.
   - Success: toast `Submission created (<sid>)`, and `/submission/<sid>` opens and updates live.
   - No files queued: toast "Please select at least one file to submit."
   - Not cleared for the chosen classification: toast `Insufficient classification clearance`.
   - Too many files or request too large: toast with the server message.
   - Pipeline full: toast with the server's back-pressure message (HTTP 429).

### Submit a URL

1. Choose the **URL, hash, or text** tab.
2. Paste a single `http(s)://…` URL with no spaces or other text.
3. Optional: set **Artifact filename (optional)**, e.g. `invoice.url`. Default `url-target`.
4. Set parameters and services, then click **Start analysis**.
   - Success: a submission of a `.url` shortcut file containing the URL. Gantry does not download the URL's content.
   - Text containing spaces or other content is submitted as a snippet instead.

### Re-analyse a stored file by SHA-256

1. Choose **URL, hash, or text**.
2. Paste the 64-character SHA-256 of a file that is already in Gantry's file store (for example from an earlier submission).
3. Optional: set **Artifact filename (optional)**. It is used in the description only if **Description** is blank. Note that the page always fills in a description (`Inspection of <name>`), so the server's own wording `Inspection of <name> (<sha>)` is never used.
4. Click **Start analysis**.
   - Success: a new submission of the stored file.
   - Hash not in the store, or a file the user cannot see: toast `file '<sha>' not found`.
   - Tick **Ignore cache** to force services to run again.

### Submit a text snippet

1. Choose **URL, hash, or text**.
2. Paste the script, macro or other text.
3. Optional: enter **Artifact filename (optional)**, e.g. `stage1.ps1`. The extension can affect file-type identification.
4. Click **Start analysis**.
   - Success: the text is analysed as a file named `snippet.txt` or your filename.

### Run only selected services

1. In **Service selection**, click **None**.
2. Tick the services you want, or click a category header to select the whole category.
3. Click **Start analysis**.
   - If nothing is ticked, every enabled service runs.

## States

| State | What is shown |
| --- | --- |
| Loading services | "Loading pipeline services…" in the service panel |
| Empty queue | No **Queued files** list |
| Submitting | **Starting analysis…** with a spinner; button disabled |
| Error | Error toast; the form keeps its values |
| Permission denied | Server `403` (e.g. classification clearance) shown as a toast |

## Related API endpoints

- `GET /api/v4/service/all/`: service list for the selection panel (auth: any signed-in user).
- `POST /api/v4/submit/`: multipart (files) or JSON (`sha256` / `url` / `content`) submission. Also accepts an `X-File-Password` header (auth: any signed-in user; API keys need `W`; 100 MiB body limit).
