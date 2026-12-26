# Clean file

> Derived from `frontend/src/pages/CleanFilePage.tsx`, `frontend/src/api/client.ts` (`cdrApi.protectFile`, `cdrApi.listPolicies`), `frontend/src/api/types.ts`, `frontend/src/components/CopyButton.tsx`, `frontend/src/lib/format.ts`, `frontend/src/context/ToastContext.tsx`, `crates/gantry-server/src/routes/cdr.rs`, `crates/gantry-server/src/routes/mod.rs`, `crates/gantry-server/src/auth.rs`, `crates/gantry-models/src/cdr.rs` and `crates/gantry-services/src/cdr/mod.rs`.

![Clean file page](../../assets/screenshots/03-cdr-disarm.png)

## Purpose and access

The Clean file page runs **synchronous Content Disarm and Reconstruction (CDR)** on a single file. You:

1. pick a CDR policy;
2. upload a file, with an optional password for encrypted PDF, ZIP or 7z files;
3. get back an outcome, a downloadable rebuilt file (when there is one), and the full analysis report as tables, XML and JSON.

Nothing is stored as a submission. The rebuilt file is returned in the response (base64) and kept only in the browser tab. The server does stream a CDR telemetry event to any configured SIEM sinks (`SinkEvent::from_cdr_report`, source `api_cdr`).

**Navigation:** sidebar group "Sanitize & transfer", item `Clean file`, route `/clean`. The route is not restricted.

**Who can use it:** any signed-in user. Neither the UI nor the backend needs administrator status.

| Call | Backend extractor | Notes |
| --- | --- | --- |
| `GET /api/v4/cdr/policy/` | `AuthUser` | Fills the `Policy` select |
| `POST /api/v4/cdr/protect/?policy=<name>&format=json` | `CallerAuth` (any authenticated user) | With an API key, a POST needs the `W` (or `E`/`C`) ACL, otherwise 403 `API key '<name>' lacks required 'W' ACL for POST requests`. The console uses the session cookie. |

Administrator status matters to this endpoint only for per-request dynamic policies (`policy_json` or `X-Gantry-Policy-Json`). There, non-administrators cannot raise resource limits above the base policy. The page never sends a dynamic policy, so this does not apply in the console.

**Separation of duties:** none. CDR here is self-service.

## Layout

From top to bottom. There are tabs only in the result area.

1. **Page header.** Title `Clean file`, and a `Policies` button on the right (link to `/manage/policies`).
2. **File panel**
   - The drop zone.
   - The `Policy` select, with the policy's description as its tooltip, and the `File password (optional)` box.
   - The action row: `Clear` (only when a file is selected) and `Clean file`.
3. **Outcome report.** Shown only after a successful response.
   - **Outcome card.** The outcome as its heading, `Download clean file` when there is one, and the fields `Name`, `Size`, `SHA-256 before` and `SHA-256 after`.
   - **Report tabs:** `What changed`, `XML report`, `JSON report`.
   - **The active tab panel.**

### Outcomes

| Outcome (`report.outcome`) | Label | Colour |
| --- | --- | --- |
| `sanitised` | `Cleaned` | Teal |
| `clean` | `Nothing to take out` | Green |
| `disallowed` | `Blocked by the policy` | Red |
| `unsupported` (and any other value) | `Gantry cannot clean this kind of file` | Amber |

### Outcome card

| Field | Content |
| --- | --- |
| `Name` | The name of the rebuilt file. If there is none, the original name. |
| `Size` | `<original> → <rebuilt>`. If there is no rebuilt file, only the original size. Sizes use 1024-based units (B, KB, MB, GB, TB). |
| `SHA-256 before` | The hash of the original file, with a copy button. |
| `SHA-256 after` | The hash of the rebuilt file, with a copy button. Only when there is a rebuilt file. It is the same as `SHA-256 before` if nothing in the file changed. |

### `What changed` tab

Panels appear in this order. Each is shown only when it has something to list, so the tab is empty for a file with nothing to report.

1. **`Archive manifest`.** Shown only when the report includes `archive_manifest`. The header shows `<n> rebuilt` and `<n> failed`.
   - Left list, **`Rebuilt entries`**: one row per member showing the member name, and `Path normalised: <original>` when the name was changed. If the list is empty it reads `No rebuilt archive entries.`
   - Right list, **`Failed or disallowed entries`**: one row per member showing the name, outcome, `Original path: <original>` and the reason. If the list is empty it reads `No failed or blocked archive entries.`
   - If both lists are empty, the panel shows `Archive manifest recorded no member entries.` instead.
2. **`Files in the archive`.** Shown only when there are members. The header shows `<n> files`. Columns: `Name`, `Type`, `Result` (one of the labels under [Outcomes](#outcomes)), `Size` (`<original> → <rebuilt>`), `Findings` (the number of things taken out and of issues).
3. Up to four item tables. Each has the columns `What` (the description, followed by `(<n> times)` if there is more than one), `Where`, `Risk` (coloured: high/critical, medium/warn/warning, low, other) and `Code`.

   | Table | Contains |
   | --- | --- |
   | `Taken out` | What was removed, such as macros, scripts and external references. |
   | `Left in, because the policy allows it` | What the policy explicitly permits. |
   | `Repaired` | Repairs to the structure of the file. |
   | `Why it is blocked` | What the policy does not allow, malformed structures, and limits that were hit. |

   `All codes` on the [Policies](policies.md) page explains every code.

### `XML report` tab

A panel titled `XML report`, with a `Copy XML` button, a `Download` button, and the raw XML in a scrollable block. If no XML was returned, the block shows `<!-- No XML report returned -->`.

### `JSON report` tab

A panel titled `JSON report`, with a `Copy JSON` button, a `Download` button, and the pretty-printed `report` object.

Copy buttons change to `Copied` for 1.6 seconds after a click.

The reports have more than the other parts of the page, such as the engine, the processing time, how the file type was detected, and a result code. Possible result codes (`ProcessingResultCode`, `crates/gantry-models/src/cdr.rs`):

| Code | Label |
| --- | --- |
| 0 | No Threat Detected |
| 1 | Infected |
| 2 | Suspicious |
| 3 | Failed |
| 7 | Allowlisted |
| 8 | Blocklisted |
| 9 | Exceeded Archive Depth |
| 12 | Encrypted Archive |
| 13 | Exceeded Archive Size |
| 14 | Exceeded Archive File Number |
| 15 | Password Protected Document |
| 17 | Type Mismatch |
| 21 | YARA Rule Matched |
| 23 | Unsupported File Type |
| 30 | Blocked by CDR |
| 31 | Timeout Exceeded |
| 48 | Sanitised |
| 55 | Rejected |
| 60 | Exceeded Archive Expansion Factor |
| 74 | Structural Limit Exceeded |

## Controls

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Policies` | Link button | — | — | Navigates to `/manage/policies`. |
| `Policy` | Select | Every policy name from `GET /api/v4/cdr/policy/` in server order (built-ins first, then by name). If the list is empty or the request fails: `default`, `strict`, `permissive`. **Default: `default`**, or the policy named in the address (`/clean?policy=<name>`); if the server list does not have it, the first policy. | — | Sent as the `policy` query parameter. Changing it clears an existing result, which is about the other policy. |
| Drop zone | Click, Enter/Space, or drag-and-drop | Text `Drop a file here, or click to choose one`. Once a file is chosen: its name and size. | Single file; only the first dropped file is used. The browse dialog is limited to 76 extensions (see below); drag-and-drop is not filtered. | Choosing a file clears any previous result. |
| `File password (optional)` | Password input, autocomplete off | Empty | The UI trims it and sends it only if non-empty. The backend ignores passwords longer than 256 characters (no error). | Sent as the multipart field `password`. The server holds it in memory only (`decryption_passwords`, never serialised), to unlock PDF, ZIP or 7z files. |
| Show/hide password | Icon button (`Show file password` / `Hide file password`) | Hidden | — | Switches the input between `password` and `text`. |
| `Clear` | Button, visible only when a file is selected | — | Disabled while processing | Clears the file and the result. The password is **not** cleared. |
| `Clean file` / `Cleaning…` | Primary button | — | Disabled with no file selected or while processing. If called without a file, the toast is `Select a file to clean and rebuild.` | `POST /api/v4/cdr/protect/?policy=<name>&format=json` as `multipart/form-data` with a `bin` part, plus `password` if given. |
| `Download clean file` | Primary button | Shown only when the response includes `sanitized_base64` and the outcome is `sanitised` or `clean` | — | Decodes the base64 in the browser and saves it as `report.sanitized_filename` (or `clean_<original name>`), type `application/octet-stream`. |
| `What changed` / `XML report` / `JSON report` | Tabs | `What changed` is selected after each run | — | Switch the panel. |
| `Download` (`XML report` tab) | Button | — | — | Saves `<original name>.analysis-report.xml`. |
| `Download` (`JSON report` tab) | Button | — | — | Saves `<original name>.analysis-report.json` (the `report` object only). |
| Copy (SHA-256), `Copy XML`, `Copy JSON` | Copy buttons | — | — | Copy to the clipboard. |

**Extensions the browse dialog accepts** (76): `.docx .docm .xlsx .xlsm .pptx .pptm .dotx .dotm .xltx .xltm .potx .potm .ppsx .ppsm .vsdx .vsdm .vstx .vstm .vssx .vssm .odt .ods .odp .doc .xls .ppt .msg .rtf .pdf .epub .html .htm .xhtml .xml .svg .svgz .jpg .jpeg .png .gif .bmp .webp .tif .tiff .ico .qoi .tga .pnm .ppm .zip .tar .gz .tgz .7z .bz2 .xz .zst .eml .ics .vcf .csv .tsv .json .txt .md .log .pt .pth .ckpt .pkl .bin .safetensors .gguf .onnx .npy .npz`.

The server identifies the file from its content and name (`gantry_identify::identify_bytes_with_name`), not from this list. Any type can be dropped; for types no engine handles, the page says `Gantry cannot clean this kind of file`.

### Encrypted-file prompt

If the outcome is `disallowed` and an issue item matches any of the following, `The file is locked. Enter its password and try again.` appears under the password box:

- code `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`;
- a description containing "password" or "encrypted" (case-insensitive). This also catches `OOXML-ENCRYPTED` ("Encrypted / password-protected…") and `EPUB-ENCRYPTED`.

## User flows

### 1. Clean a file — Cleaned

1. Open **Sanitize & transfer → Clean file**.
2. Drop a file on the drop zone or click to choose one.
3. Choose a `Policy` (for example `default`). `Policies` at the top opens the page with the rules of each.
4. Click `Clean file`. The button shows `Cleaning…`.
5. Green toast: `Rebuilt "<sanitized filename>". Taken out: <n>`, where `<n>` is the number of rows under `Taken out`.
6. The report is headed `Cleaned`.
7. Click `Download clean file`. Review `Taken out` on the `What changed` tab, and optionally download or copy the XML or JSON report.

### 2. Clean a file — Nothing to take out

Follow steps 1–4 above. Green toast: `Nothing to take out of "<original filename>"`. The report is headed `Nothing to take out`. `Download clean file` is available. The file was still rebuilt, so `SHA-256 after` can differ from `SHA-256 before`.

### 3. Clean a file — Blocked by the policy

1. Run a file whose content hits a `Disallow` rule in the selected policy, for example a macro document under `strict`.
2. Red toast: `The policy "<policy>" does not allow this file`.
3. The report is headed `Blocked by the policy`, and there is no `Download clean file`. No file is returned: the server sends `sanitized_base64: null` for this outcome in all cases.
4. The `Why it is blocked` table shows the cause. Other causes of this outcome:
   - input larger than the policy's `Max Input Size` (`9001 SYS-TOOLARGE`);
   - other engine limits (`9003`–`9005`).
5. To proceed, choose a less restrictive policy and run again. Changing the policy clears the old result.

### 4. Clean a file — a kind that Gantry cannot clean

1. Run a file type that no CDR engine handles, for example a compiled executable.
2. Neutral toast: `Gantry cannot clean this kind of file`.
3. The report has the same words as its heading. No file is returned.
4. To analyse the file instead, use **Submit** (`/submit`).

### 5. Clean a password-protected PDF, ZIP or 7z

1. Run the file without a password. The result is `Blocked by the policy`, with a code such as `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`. `The file is locked. Enter its password and try again.` appears under the password box.
2. Type the password into `File password (optional)`. Optionally use the eye button to check it.
3. Click `Clean file` again. The password goes as the multipart `password` field and is used only in memory.
4. With the right password the file is decrypted and disarmed, giving `Cleaned` or `Nothing to take out`. With a wrong password it stays `Blocked by the policy`.

### 6. Clean an archive

1. Run a `.zip` (or another archive type). The selected policy's `Archives (ZIP)` settings apply: recursion, depth, file count, size, executables, Zip Slip handling, and `On Disallowed Member`.
2. The `What changed` tab adds `Archive manifest` (when the engine returns one) and `Files in the archive`.
3. Members renamed for path safety show `Path normalised: <original>`. Blocked members appear under `Failed or disallowed entries` with a reason.
4. `Download clean file` saves the rebuilt archive. It contains a `manifest.json` and `.txt` placeholders when the policy enables them.

### 7. Start again

Click `Clear` to remove the file and result. The selected policy and password stay.

### Request failures

On any request error a red toast shows the server message (or `The file could not be cleaned`). Messages from `crates/gantry-server/src/routes/cdr.rs`:

| Cause | Status and message |
| --- | --- |
| Policy name not found (for example deleted since the page loaded) | 404 `CDR policy '<name>' not found` |
| Upload over the 100 MiB route body limit | 413. The exact text depends on the framework; the toast may read `HTTP 413 Payload Too Large`. |
| Zero-byte file | 400 `CDR protect payload cannot be empty`. The handler rejects it before the engine runs, so the engine's `9002 SYS-ZEROBYTES` Disallowed outcome is not reached from this page. |
| Malformed multipart | 400 `Invalid multipart CDR payload: …` / `Failed reading multipart field: …` |
| Worker crash or isolation failure | 500 `CDR protect worker task failed: …` |
| Not signed in or session expired | 401, with the server's message |
| Network failure | `Network error — unable to reach Gantry server` (or the browser's message) |

## States and errors

| State | What the user sees |
| --- | --- |
| Initial | Empty drop zone. `Clean file` is disabled. No report. |
| File selected | The file's name and size in the drop zone, `Clear` visible, `Clean file` enabled. |
| Processing | `Cleaning…` with a spinner. `Clean file` and `Clear` are disabled. |
| Result | The outcome report and a toast. Toasts disappear after 4.5 seconds. |
| Policy list unavailable | Silent. The select offers `default`, `strict` and `permissive`, without descriptions. If one of those names does not exist on the server, running returns 404. |
| Permission denied | Not applicable to session users; any authenticated user can run CDR. An API key without `W` gets 403. |

## Related API endpoints

| Method and path | Auth | Used for |
| --- | --- | --- |
| `GET /api/v4/cdr/policy` | `AuthUser` | `Policy` select options and descriptions |
| `POST /api/v4/cdr/protect?policy=<name>&format=json` | `CallerAuth` | `Clean file`. Multipart parts: `bin` (file) and optional `password`. |

The endpoint accepts more than the page uses:

- `format=xml` or `format=binary`;
- `name`;
- the `policy_json` multipart field or `X-Gantry-Policy-Json` header for a per-request policy;
- the `X-File-Password` header;
- raw-body uploads with `X-Filename`.

With `format=binary`, a Disallowed or Unsupported result returns 422 with the JSON report. Responses carry these headers: `X-Gantry-CDR-Outcome`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Gantry-CDR-Sanitised-Count`, `X-Applied-Policy`, `X-Gantry-Result-Code` and `X-Gantry-Result-Label`.
