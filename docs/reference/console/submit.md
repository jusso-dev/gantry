# Submit

> Route: `/submit` · Source: `frontend/src/pages/SubmitPage.tsx` · Access: any signed-in user (API keys need `W`)

## Purpose and access

**Submit** sends files, a URL, a SHA-256 hash of a file already stored in Gantry, or a text snippet to the malware triage pipeline, with control over classification, retention, extraction depth, scan flags and which services run. A successful submission opens its detail page ([submission-detail.md](submission-detail.md)).

Every signed-in user can submit (`POST /api/v4/submit/`, `CallerAuth`). The server applies these rules to every caller (`routes/submit.rs:240-406`):

- The submitter is always the signed-in user; any submitter value sent by a client is ignored.
- `max_depth` is clamped to 1–10 and `ttl` to 1–365 days.
- Classification is normalised against the active marking scheme, and the user must be cleared for it.
- For non-admins, admin-only fields (`ignore_size`, `service_spec`, `groups`, `type`) are discarded. The page never sends these fields.

## Layout

Title **Submit**. From top to bottom:

1. Intake panel with two tabs: **File upload** (default) and **URL, hash, or text**.
2. Panel with the parameters, and **More options**, which is closed at first.
3. **Start analysis** button.

### File upload tab

- Drop zone: "Drop files here" with a **Choose files** button (multi-select).
- **Queued files** list with a count. Each row shows the file name, its size and a remove (bin) button, `aria-label` `Remove <name>`. A file with the same name and size as one already queued is not added again.

### URL, hash, or text tab

- **URL, SHA-256, or text**: a 5-row text area.
- **Name (optional)**: text field.

### Submission parameters

Fields, in display order: **Description (optional)**, **File password (optional)** (file mode only) with a **Show**/**Hide** button, **Classification**, **Days to keep it**.

Under **More options**: **Archives in archives to open**, three checkboxes (**Scan files on the safelist too**, **Scan again, even if the result is known**, **Raise an alert if it is malicious**), and **Services**.

### Services

Header **Services** with **All** and **None** buttons. Services are grouped by `category`, with uncategorised services under **General**, and groups sorted alphabetically. Each group header is a button with a tick-box icon and the category name. Under it, each service has a checkbox and its name.

## Controls reference

### Intake

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **File upload** / **URL, hash, or text** | tabs | **File upload** | — | Chooses which submission form is used. Queued files and typed text are kept when you switch tabs. |
| Drop zone / **Choose files** | file input (multiple) | none | No files when submitting: toast "Please select at least one file to submit." Server: `Multipart submission exceeds maximum root file count (64)`; whole request limited to 100 MiB. | Files are queued; nothing is sent until **Start analysis**. |
| Remove file (bin icon) | button | — | — | Removes the file from the queue. |
| **URL, SHA-256, or text** | textarea | empty | Blank after trimming: toast "Enter a URL, SHA256 hash, or raw text snippet." | The trimmed value is classified in the browser (see below). |
| **Name (optional)** | text | empty | — | Sent as `name`. If blank: the first 16 characters of the hash, `url-target`, or `snippet.txt`. |

How the payload text is interpreted (`SubmitPage.tsx:163-170`):

| Input matches | Sent as | Server behaviour |
| --- | --- | --- |
| Exactly 64 hex characters | `{ sha256: <lower-case>, name, params }` | Re-analyses a file **already in Gantry's file store**. Unknown hash: `file '<sha>' not found` (404). Nothing is downloaded from outside. |
| `http://` or `https://` followed by non-space text, and nothing else | `{ url, name, params }` | **The URL is not fetched.** The server wraps it in a Windows Internet Shortcut file (`[InternetShortcut]\nURL=<url>`) named after `name` and analyses that file statically (`routes/submit.rs:552-584`). |
| Anything else | `{ content, name, params }` | The text is stored as a file (default name `snippet.txt`) and analysed. |

A 64-character hex string is always treated as a hash. To analyse it as text instead, add any other character to it.

### Submission parameters

| Control | Type | Values / default | Validation and errors | Effect (field in `params`) |
| --- | --- | --- | --- | --- |
| **Description (optional)** | text | Empty | Over 4096 bytes: `params.description exceeds maximum length (4096 bytes)` | `description`. If blank: `Inspection of <file names>` in file mode, or `Inspection of <name or first 60 characters>` in payload mode. |
| **File password (optional)** | password with **Show**/**Hide** | Empty | Passwords over 256 characters are silently dropped by the server. | Sent as a separate multipart `password` part (trimmed), only in file mode. Added to `file_passwords` and used in memory to decrypt PDF, ZIP or 7z files. |
| **Classification** | select | The deployment's markings, lowest first. Starts at your own default marking. | Not cleared: `Insufficient classification clearance` (403). Unknown marking: `Invalid classification: …` (400). | `classification`. The page cannot pick caveats or groups. |
| **Days to keep it** | number, min 1, max 365 | `30` | Typing `0` or clearing the field resets it to `30`. The browser does not send the form with a value outside 1–365. | `ttl` |
| **Archives in archives to open** | number, min 0, max 10 | `5` | Negative values become `0`. The server clamps to **1–10**, so `0` becomes `1`. | `max_depth` |
| **Scan files on the safelist too** | checkbox | off | — | `deep_scan`: a safelisted file is not dropped early, so every service still runs. |
| **Scan again, even if the result is known** | checkbox | off | — | `ignore_cache`: re-run services instead of reusing cached results for the same file. |
| **Raise an alert if it is malicious** | checkbox | **on** | — | `generate_alert`. When true, an alert is created for the submission **whatever its score**. When false, an alert is still created if the score reaches the alert threshold (default 500) (`gantry-core/src/dispatcher.rs:1236`). |

**Classification** starts at your own default marking (`settings.classification`), which is your clearance unless somebody changed it. The page always sends every field above, so the other defaults in your settings (`ttl`, `deep_scan`, `ignore_cache`) apply only to submissions that leave the fields out, such as **Quick scan** on Overview.

### Service checkboxes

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

### Start analysis

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Start analysis** | submit button | Shows **Starting analysis…** with a spinner, and is disabled, while sending | Client checks above. Any server error appears as a toast; otherwise `Submission failed`. | File mode: `POST /api/v4/submit/` as `multipart/form-data` with one `bin` part per file, a `json` part with `params`, and an optional `password` part. Payload mode: `POST /api/v4/submit/` with a JSON body. |

## User flows

### Submit one or more files

1. Open **Submit**. **File upload** is selected.
2. Drop files onto the drop zone, or click **Choose files**. Check the **Queued files** list and remove any you do not want.
3. Optional: enter a **Description (optional)**.
4. If a file is an encrypted PDF, ZIP or 7z, enter its password in **File password (optional)**. Use **Show** to check what you typed.
5. Set **Classification** and **Days to keep it**.
6. Under **More options**, set **Archives in archives to open** and the three checkboxes if needed.
7. There too, choose the **Services** if not all should run.
8. Click **Start analysis**.
   - Success: toast `Submission created (<sid>)`, and `/submission/<sid>` opens and updates live.
   - No files queued: toast "Please select at least one file to submit."
   - Not cleared for the chosen classification: toast `Insufficient classification clearance`.
   - Too many files or request too large: toast with the server message.
   - Pipeline full: toast with the server's back-pressure message (HTTP 429).

### Submit a URL

1. Choose the **URL, hash, or text** tab.
2. Paste a single `http(s)://…` URL with no spaces or other text.
3. Optional: set **Name (optional)**, e.g. `invoice.url`. Default `url-target`.
4. Set parameters and services, then click **Start analysis**.
   - Success: a submission of a `.url` shortcut file containing the URL. Gantry does not download the URL's content.
   - Text containing spaces or other content is submitted as a snippet instead.

### Re-analyse a stored file by SHA-256

1. Choose **URL, hash, or text**.
2. Paste the 64-character SHA-256 of a file that is already in Gantry's file store (for example from an earlier submission).
3. Optional: set **Name (optional)**. It is used in the description only if **Description (optional)** is blank. Note that the page always fills in a description (`Inspection of <name>`), so the server's own wording `Inspection of <name> (<sha>)` is never used.
4. Click **Start analysis**.
   - Success: a new submission of the stored file.
   - Hash not in the store, or a file the user cannot see: toast `file '<sha>' not found`.
   - Tick **Scan again, even if the result is known** under **More options** to force services to run again.

### Submit a text snippet

1. Choose **URL, hash, or text**.
2. Paste the script, macro or other text.
3. Optional: enter **Name (optional)**, e.g. `stage1.ps1`. The extension can affect file-type identification.
4. Click **Start analysis**.
   - Success: the text is analysed as a file named `snippet.txt` or the name you entered.

### Run only selected services

1. Open **More options** and click **None** next to **Services**.
2. Tick the services you want, or click a category header to select the whole category.
3. Click **Start analysis**.
   - If nothing is ticked, every enabled service runs.

## States

| State | What is shown |
| --- | --- |
| Loading services | "Loading services…" under **Services** |
| Services failed to load | "The list of services could not be loaded. You can submit anyway: every service that is on will run." |
| Empty queue | No **Queued files** list |
| Submitting | **Starting analysis…** with a spinner; button disabled |
| Error | Error toast; the form keeps its values |
| Permission denied | Server `403` (e.g. classification clearance) shown as a toast |

## Related API endpoints

- `GET /api/v4/service/all/`: service list for the checkboxes (auth: any signed-in user).
- `POST /api/v4/submit/`: multipart (files) or JSON (`sha256` / `url` / `content`) submission. Also accepts an `X-File-Password` header (auth: any signed-in user; API keys need `W`; 100 MiB body limit).
