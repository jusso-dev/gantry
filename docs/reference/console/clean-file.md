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

1. **Page header.** Title `Clean file`, subtitle `Strip active content and rebuild files by policy.`, and a `Manage policies` button on the right (link to `/manage/policies`).
2. **`File sanitization` panel**
   - A header with the `Policy` select on the right.
   - A policy description line, `<name> — <description>`, with an `Inspect rules` link. It is shown only when the selected policy came from the server and has a description.
   - The drop zone.
   - The `File password (optional)` box.
   - The action row: a status sentence on the left; `Clear` (only when a file is selected) and `Clean & rebuild` on the right.
   - The four-stage pipeline strip: `Inspect` "Parse structure & format", `Sanitise` "Apply policy rules", `Rebuild` "Reconstruct clean output", `Deliver` "Emit file & audit ledger". Once a run finishes, `<n> ms` appears on the `Deliver` cell.
3. **Outcome report.** Shown only after a successful response.
   - **Outcome summary card.**
     - A coloured outcome label and headline.
     - The line `Policy <name> · Engine <engine> · <n> sanitised, <n> allowed, <n> remedies, <n> issues`.
     - Download buttons.
     - Metrics row 1, four cells: `Size (original → rebuilt)`, `Rebuilt output & MIME`, `Original SHA-256`, `Rebuilt SHA-256`.
     - Metrics row 2, four cells: `Result code`, `Complexity`, `Applied policy`, `Detection method`.
   - **Report tabs:** `Summary` (with a count badge), `XML report`, `JSON report`.
   - **The active tab panel.**

### Outcomes

| Outcome (`report.outcome`) | Label | Headline | Colour |
| --- | --- | --- | --- |
| `sanitised` | `Sanitised` | `Active content removed and file rebuilt` | Teal |
| `clean` | `Clean` | `File verified structurally clean` | Green |
| `disallowed` | `Disallowed` | `File blocked by active CDR policy` | Red |
| `unsupported` (and any other value) | `Unsupported` | `Format not supported for structural reconstruction` | Amber |

### Outcome summary metrics

| Cell | Content |
| --- | --- |
| `Size (original → rebuilt)` | `<original> → <rebuilt>`, then `Delta: +<n>`, `-<n>` or `0 B`. Sizes use 1024-based units (B, KB, MB, GB, TB). |
| `Rebuilt output & MIME` | The rebuilt file name. For Disallowed it reads `None (blocked by policy)`; for Unsupported, `Not rebuilt (unsupported)`. The MIME type sits underneath (default `application/octet-stream`). |
| `Original SHA-256` | The first 22 characters of the hash followed by `…`, a copy button, and `Elapsed: <n> ms`. |
| `Rebuilt SHA-256` | The truncated hash, with a copy button for Sanitised or Clean only. For Disallowed it reads `None (blocked)`; for Unsupported, `Not rebuilt (unsupported)`. The sub-line is one of `Digest changed (reconstructed)`, `Digest identical (clean)`, `No output emitted (disallowed)`, `Not rebuilt (unsupported)` or `No output emitted`. |
| `Result code` | `<code> · <label>`, for example `48 · Sanitised`. If no code is present, it falls back to the label, then to the outcome label. |
| `Complexity` | `log10(object count)` to 2 decimal places, capped at 10.00, or `—`. |
| `Applied policy` | The policy name followed by the source in brackets: `(Default)`, `(Named)`, `(Dynamic)` or `(Fallback)`. `Named` means a non-default policy chosen by name; `Fallback` means the engine's built-in preset was used because no `default` policy was stored. |
| `Detection method` | The file-type detection method in title case (for example `Content Heuristic`), followed by the detected file type in brackets. |

Possible result codes (`ProcessingResultCode`, `crates/gantry-models/src/cdr.rs`):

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

### `Summary` tab

The tab badge is the sum of all report items plus the archive member count. Panels appear in this order:

1. **`Archive manifest`.** Shown only when the report includes `archive_manifest`. Subtitle "Rebuilt entries, path normalisations, and blocked members."; the header shows `<n> rebuilt` and `<n> failed`.
   - Left list, **`Rebuilt entries`**: one row per member showing the member name, file type and size if present, and `Path normalised: <original>` when the name was changed. If the list is empty it reads `No rebuilt archive entries.`
   - Right list, **`Failed or disallowed entries`**: one row per member showing the name, outcome, `Original path: <original>`, the reason, and `Placeholder written: <name>` if present. If the list is empty it reads `No failed or blocked archive entries.`
   - If both lists are empty, the panel shows `Archive manifest recorded no member entries.` instead.
2. **`Archive members`.** Shown only when there are members. Subtitle "Recursive reconstruction results per archive entry."; the header shows `<n> files`. Columns: `Member path`, `Engine / type`, `Outcome`, `Size (orig → clean)`, `Sanitised / issues`.
3. Five item tables, always shown. Each has the columns `ID` (`#<item_id>`, or `—` when it is 0), `Code`, `Severity` (coloured dot: high/critical, medium/warn/warning, low, other), `Location`, `Description`, `Count` (`×<n>`), and `Action` (the action taken, in title case).

   | Table | Subtitle | Empty text |
   | --- | --- | --- |
   | `Sanitisation items` | "Active threats, macros, scripts, or external references removed." | `No active threat elements required sanitisation.` |
   | `Allowed items` | "Constructs explicitly permitted by the active policy." | `No policy-allowed constructs recorded.` |
   | `Remedy items` | "Structural repairs, metadata stripping, or format normalizations." | `No structural remedies were required.` |
   | `Issue items` | "Policy violations, malformed structures, or blocked elements." | `No policy violations or structural issues recorded.` |
   | `Content items` | "Structural content elements inspected inside the file." | `No additional structural content items reported.` |

   Item IDs are the permanent CDR catalogue IDs; see `Item ID Catalogue` on the [Policies](policies.md) page.

### `XML report` tab

A panel titled `XML analysis report`, with a `Copy XML` button and the raw XML in a scrollable block. If no XML was returned, the block shows `<!-- No XML report returned -->`.

### `JSON report` tab

A panel titled `JSON analysis report`, with a `Copy JSON` button and the pretty-printed `report` object.

Copy buttons change to `Copied` for 1.6 seconds after a click.

## Controls

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Manage policies` | Link button | — | — | Navigates to `/manage/policies`. |
| `Policy` | Select | Every policy name from `GET /api/v4/cdr/policy/` in server order (built-ins first, then by name). If the list is empty or the request fails: `default`, `strict`, `permissive`. **Default: `default`**; if the server list has no `default`, the first policy. | — | Sent as the `policy` query parameter. Each change makes the page fetch the policy list again (the loader depends on the selected policy). Changing it does **not** clear an existing result. |
| `Inspect rules` | Link | — | — | Opens `/manage/policies?policy=<selected>`. |
| Drop zone | Click, Enter/Space, or drag-and-drop | Text `Drop a file here, or click to browse` and `PDF, Office, Visio, OLE2, EPUB, HTML/SVG, images, and ZIP/7z/TAR archives (85 extensions).` Once a file is chosen: its name, then `<size> · <browser MIME or application/octet-stream>`. | Single file; only the first dropped file is used. The browse dialog is limited to 66 extensions (see below); drag-and-drop is not filtered. | Choosing a file clears any previous result and resets the pipeline. |
| `File password (optional)` | Password input, placeholder `Enter document or archive password`, autocomplete off | Empty | The UI trims it and sends it only if non-empty. The backend ignores passwords longer than 256 characters (no error). | Sent as the multipart field `password`. The server holds it in memory only (`decryption_passwords`, never serialised). Help text: `Used only in memory to unlock password-protected PDF, ZIP, or 7z files; never stored.` |
| Show/hide password | Icon button (`Show file password` / `Hide file password`) | Hidden | — | Switches the input between `password` and `text`. |
| `Clear` | Button, visible only when a file is selected | — | Disabled while processing | Clears the file, result, pipeline and elapsed time. The password is **not** cleared. |
| `Clean & rebuild` / `Rebuilding…` | Primary button | — | Disabled with no file selected or while processing. If called without a file, the toast is `Select a file to clean and rebuild.` | `POST /api/v4/cdr/protect/?policy=<name>&format=json` as `multipart/form-data` with a `bin` part, plus `password` if given. |
| `Download clean file` | Primary button | Shown only when the response includes `sanitized_base64` and the outcome is `sanitised` or `clean` | — | Decodes the base64 in the browser and saves it as `report.sanitized_filename` (or `clean_<original name>`), type `application/octet-stream`. |
| `Blocked — download disabled` | Badge, not a button | Disallowed outcome | — | — |
| `Unsupported — not rebuilt` | Badge, not a button | Unsupported outcome | — | — |
| `XML report` (header) | Button | Shown when `xml_report` is present | — | Saves `<original name>.analysis-report.xml`. |
| `JSON report` (header) | Button | Always shown with a result | — | Saves `<original name>.analysis-report.json` (the `report` object only). |
| `Summary` / `XML report` / `JSON report` | Tabs | `Summary` is selected after each run | — | Switch the panel. |
| Copy (SHA-256), `Copy XML`, `Copy JSON` | Copy buttons | — | — | Copy to the clipboard. |

**Extensions the browse dialog accepts** (66): `.docx .docm .xlsx .xlsm .pptx .pptm .dotx .dotm .xltx .xltm .potx .potm .ppsx .ppsm .vsdx .vsdm .vstx .vstm .vssx .vssm .odt .ods .odp .doc .xls .ppt .msg .rtf .pdf .epub .html .htm .xhtml .xml .svg .svgz .jpg .jpeg .png .gif .bmp .webp .tif .tiff .ico .qoi .tga .pnm .ppm .zip .tar .gz .tgz .7z .bz2 .xz .zst .eml .ics .vcf .csv .tsv .json .txt .md .log`.

The server identifies the file from its content and name (`gantry_identify::identify_bytes_with_name`), not from this list. Any type can be dropped; types no engine handles come back `Unsupported`.

### Encrypted-file prompt

If the outcome is `disallowed` and an issue item matches any of the following, the password box gets a focus-coloured border:

- code `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`;
- a description containing "password" or "encrypted" (case-insensitive). This also catches `OOXML-ENCRYPTED` ("Encrypted / password-protected…") and `EPUB-ENCRYPTED`.

The help text then changes to `File is encrypted — enter password and re-run to decrypt & disarm in memory.`

### Pipeline strip states

The strip is **cosmetic and driven by the client**. It does not report server progress.

| Situation | Strip behaviour |
| --- | --- |
| During a run | `Inspect` is active at once, `Sanitise` after 120 ms and `Rebuild` after 280 ms, until the response arrives. |
| Sanitised or Clean | All four stages show a tick. |
| Disallowed | `Inspect` shows a tick, `Sanitise` shows a red block icon, and the rest stay idle. |
| Unsupported | Only `Inspect` shows a tick. |
| Request error | The strip resets to idle. |

Elapsed time is the server's `processing_time_ms` / `elapsed_ms`, falling back to the time measured by the browser.

## User flows

### 1. Clean a file — Sanitised outcome

1. Open **Sanitize & transfer → Clean file**.
2. Choose a `Policy` (for example `default`). Optionally click `Inspect rules` to review it.
3. Drop a file on the drop zone or click to browse. The action row reads `Ready to apply <policy> policy to <file>.`
4. Click `Clean & rebuild`. The button shows `Rebuilding…` and the pipeline animates.
5. Green toast: `Rebuilt "<sanitized filename>" safely (<n> threat elements removed)`, where `<n>` is the number of sanitisation items.
6. The report shows `Sanitised · Active content removed and file rebuilt`. `Rebuilt SHA-256` normally reads `Digest changed (reconstructed)`.
7. Click `Download clean file`. Review `Sanitisation items` on the `Summary` tab, and optionally download or copy the XML or JSON report.

### 2. Clean a file — Clean outcome

Follow steps 1–4 above. Green toast: `Verified "<original filename>" clean — ready for delivery`. The report shows `Clean · File verified structurally clean`. `Download clean file` is available. When the rebuilt digest equals the original, the sub-line reads `Digest identical (clean)`; otherwise it reads `Digest changed (reconstructed)`.

### 3. Clean a file — Disallowed outcome

1. Run a file whose content hits a `Disallow` rule in the selected policy, for example a macro document under `strict`.
2. Red toast: `File disallowed by "<policy>" CDR policy`.
3. The report shows `Disallowed · File blocked by active CDR policy`, the `Blocked — download disabled` badge, `None (blocked by policy)` and `None (blocked)`. No file is returned: the server sends `sanitized_base64: null` for Disallowed in all cases.
4. The `Issue items` table shows the cause. Other causes that produce Disallowed:
   - input larger than the policy's `Max Input Size` (`9001 SYS-TOOLARGE`);
   - other engine limits (`9003`–`9005`).
5. To proceed, choose a less restrictive policy and run again. Changing the policy does not clear the old result until you run again.

### 4. Clean a file — Unsupported outcome

1. Run a file type that no CDR engine handles, for example a compiled executable.
2. Neutral toast: `Format is not supported by structural CDR`.
3. The report shows `Unsupported · Format not supported for structural reconstruction` and the `Unsupported — not rebuilt` badge. No file is returned.
4. To analyse the file instead, use **Submit** (`/submit`).

### 5. Clean a password-protected PDF, ZIP or 7z

1. Run the file without a password. The result is `Disallowed`, with an issue such as `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`. The password box is highlighted and its help text asks for the password.
2. Type the password into `File password (optional)`. Optionally use the eye button to check it.
3. Click `Clean & rebuild` again. The password goes as the multipart `password` field and is used only in memory.
4. With the right password the file is decrypted and disarmed, giving Sanitised or Clean. With a wrong password it stays Disallowed.

### 6. Clean an archive

1. Run a `.zip` (or another archive type). The selected policy's `Archives (ZIP)` settings apply: recursion, depth, file count, size, executables, Zip Slip handling, and `On Disallowed Member`.
2. The `Summary` tab adds `Archive manifest` (when the engine returns one) and `Archive members`.
3. Members renamed for path safety show `Path normalised: <original>`. Blocked members appear under `Failed or disallowed entries` with a reason.
4. `Download clean file` saves the rebuilt archive. It contains a `manifest.json` and `.txt` placeholders when the policy enables them.

### 7. Start again

Click `Clear` to remove the file and result. The selected policy and password stay.

### Request failures

On any request error the pipeline resets and a red toast shows the server message (or `CDR rebuild request failed`). Messages from `crates/gantry-server/src/routes/cdr.rs`:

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
| Initial | Empty drop zone. The action row reads `Select a file to rebuild with the active policy.` `Clean & rebuild` is disabled and the strip is idle. No report. |
| File selected | File details in the drop zone, `Ready to apply …`, `Clear` visible, `Clean & rebuild` enabled. |
| Processing | `Rebuilding…` with a spinner. `Clean & rebuild` and `Clear` are disabled. The strip animates. |
| Result | The outcome report and a toast. Toasts disappear after 4.5 seconds. |
| Policy list unavailable | Silent. The select offers `default`, `strict` and `permissive`, and no policy description line is shown. If one of those names does not exist on the server, running returns 404. |
| Permission denied | Not applicable to session users; any authenticated user can run CDR. An API key without `W` gets 403. |

## Known issues observed in the code

1. **The extension count is wrong.** The drop-zone hint says "85 extensions" but `ACCEPTED_EXTENSIONS` lists 66 (`CleanFilePage.tsx:37, 719`).
2. **`Archive members` always shows `0 B → 0 B` in the `Size (orig → clean)` column.** `ArchiveMemberReport` has no size fields (`crates/gantry-models/src/cdr.rs`), so the server defaults both to 0 (`routes/cdr.rs:145-148`). The `action_taken` suffix in the `Outcome` cell never appears either (`CleanFilePage.tsx:419-423`).
3. **Some manifest details never appear.** `ArchiveManifestEntry` only carries `filename`, `original_filename`, `outcome` and `reason`. So `Placeholder written: …`, and the file type and size in `Rebuilt entries`, are never shown (`CleanFilePage.tsx:276-285, 345-349`).
4. **Changing `Policy` re-fetches the policy list and keeps the old result.** The old report stays on screen under the previous policy's name until you run again (`CleanFilePage.tsx:464-481`).
5. **Over-long passwords fail silently.** The backend ignores passwords over 256 characters without an error (`routes/cdr.rs:776-777`); the UI has no length limit.
6. **`Test in Clean File` on the Policies page does not pre-select the policy**, while `Inspect rules` here does deep-link to it.

## Related API endpoints

| Method and path | Auth | Used for |
| --- | --- | --- |
| `GET /api/v4/cdr/policy` | `AuthUser` | `Policy` select options and descriptions |
| `POST /api/v4/cdr/protect?policy=<name>&format=json` | `CallerAuth` | `Clean & rebuild`. Multipart parts: `bin` (file) and optional `password`. |

The endpoint accepts more than the page uses:

- `format=xml` or `format=binary`;
- `name`;
- the `policy_json` multipart field or `X-Gantry-Policy-Json` header for a per-request policy;
- the `X-File-Password` header;
- raw-body uploads with `X-Filename`.

With `format=binary`, a Disallowed or Unsupported result returns 422 with the JSON report. Responses carry these headers: `X-Gantry-CDR-Outcome`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Gantry-CDR-Sanitised-Count`, `X-Applied-Policy`, `X-Gantry-Result-Code` and `X-Gantry-Result-Label`.
