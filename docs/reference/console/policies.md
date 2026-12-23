# Policies (CDR policies)

> Derived from `frontend/src/pages/PoliciesPage.tsx`, `frontend/src/api/client.ts` (`cdrApi`), `frontend/src/components/Modal.tsx`, `frontend/src/context/ToastContext.tsx`, `crates/gantry-server/src/routes/cdr.rs`, `crates/gantry-server/src/routes/mod.rs`, `crates/gantry-server/src/auth.rs`, `crates/gantry-models/src/cdr.rs` and `crates/gantry-store/src/datastore.rs`.

![CDR policies page](../../assets/screenshots/07-cdr-policies.png)

## Purpose and access

The Policies page lists, inspects and edits the named **Content Disarm and Reconstruction (CDR) policies**. Each policy holds:

- a per-element action (`Allow`, `Sanitise` or `Disallow`) for PDF, Office (OOXML), HTML/SVG and image files;
- archive (ZIP) recursion rules and limits;
- engine resource limits.

**Who uses these policies:** the **Clean file** page (`/clean`), the `?policy=<name>` parameter of the CDR API and ICAP, and Gatekeeper profiles (through their CDR policy name).

**Navigation:** sidebar group "Sanitize & transfer", item `Policies`, route `/manage/policies`. The router does not restrict this route, so any signed-in user can open the page.

**Deep link:** `/manage/policies?policy=<name>` opens the page with that policy selected. The `Inspect rules` link on the Clean file page uses this. Selecting a policy in the rail rewrites the `?policy=` query parameter (history `replace`, so no extra back-button entry).

### Who can do what

The page reads `user.is_admin` from `AuthContext`. The backend enforces each call on its own.

| Capability | UI gating | Backend extractor | Non-admin result if called directly |
| --- | --- | --- | --- |
| List policies, view a policy | All users | `AuthUser` | Allowed |
| Open `Item ID Catalogue` | All users | `AuthUser` | Allowed |
| `New Policy`, `Save Policy`, `Reset to Defaults`, `Delete`, editing any control | Buttons are shown only to administrators. For other users every control is rendered disabled. | `AdminUser` | 403 `Administrator privileges required` |

With an API key, `AdminUser` also requires the `E` (extended) ACL. Otherwise the call returns 403 `API key lacks required 'E' (extended/admin) ACL`. The console uses the session cookie, so this only matters for direct API use.

**Read-only banner:** non-administrators see this banner under the header, with a lock icon:

> Read-only view — administrator privileges are required to create, modify, reset, or delete CDR policies.

**Separation of duties:** none. A single administrator can create, edit and delete policies. There is no approval step. Every save, reset and delete is written to the audit log with the actions `cdr.policy.save`, `cdr.policy.reset` and `cdr.policy.delete`.

## Layout

From top to bottom:

1. **Page header**
   - Title `CDR policies`, with the subtitle `Per-format sanitization rules and engine resource limits.`
   - Buttons on the right: `Item ID Catalogue`, `Test in Clean File`, and `New Policy` (administrators only).
2. **Read-only banner** (non-administrators only).
3. **Two-column workspace.** The columns stack on narrow screens.
   - **Left rail, `Saved policies`:** a count badge, then one button per policy.
   - **Right workspace:** shown once a policy is loaded.
     1. **Active policy header card**, containing:
        - the policy name;
        - a type badge: `Built-in Policy` or `Custom Policy`;
        - `Schema v<n>`;
        - an `Unsaved Changes` badge while the draft is edited;
        - the description input;
        - action buttons;
        - the action distribution strip: `Sanitise rules`, `Disallow rules`, `Allow rules`.
     2. `PDF documents` (10 controls)
     3. `Microsoft Office (OOXML)` (14 controls)
     4. `HTML & SVG` (5 controls)
     5. `Images (JPEG / PNG / GIF / BMP / WebP)` (2 controls)
     6. `Archives (ZIP)` (10 controls)
     7. `Engine resource limits` (5 limits)
4. **Modals** (opened on demand): `Create Custom CDR Policy` and `CDR Item ID Catalogue`.

There are no tabs on this page.

### Saved policies rail

- Each entry shows the policy name, a badge (`Built-in` in grey or `Custom` in teal) and up to two lines of description.
- The selected entry has an accent background and a left bar.
- **Order:** the server sorts built-ins first, then by name (`ORDER BY is_builtin DESC, name ASC`). The rail keeps that order. Newly created policies are appended to the end until the page reloads.
- A policy counts as built-in if the server marks it `builtin`, or its name is `default`, `strict` or `permissive`.

### Action distribution strip

This strip counts the controls in the current draft set to each action:

- all PDF, OOXML, HTML/SVG and image rules;
- archive `Executables Inside Archive`;
- archive `Unsafe Entry Paths / Zip Slip`.

That is 33 controls. `On Disallowed Member` and the toggles are not counted. The counts update live as you edit, before saving.

## Controls

### Page header

| Control | Type | Who sees it | Action |
| --- | --- | --- | --- |
| `Item ID Catalogue` | Button | All users | Opens the `CDR Item ID Catalogue` modal. The first open calls `GET /api/v4/cdr/catalogue/`; after that the result is cached for the page's lifetime, unless the last load failed. |
| `Test in Clean File` | Link | All users | Navigates to `/clean`. It does **not** carry the selected policy across; the Clean file page starts on `default`. |
| `New Policy` | Primary button | Administrators | Opens `Create Custom CDR Policy`. The clone source is pre-set to the currently selected policy. |

### Active policy header card

| Control | Type | Default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| Description | Text input, placeholder `Policy description…` | The policy's stored description | None in the UI; the backend stores any string | Edits the draft and sets `Unsaved Changes`. Disabled for non-administrators. |
| `Reset to Defaults` | Button, built-in policies only, administrators only | — | Backend accepts only `default`, `strict`, `permissive` | `POST /api/v4/cdr/policy/{name}/reset/`. Overwrites the stored policy with the server's shipped preset. **No confirmation prompt.** Disabled while saving or resetting; shows a spinner while running. |
| `Delete` | Danger button, custom policies only, administrators only | — | Backend rejects built-in names (400) and policies still used by a Gatekeeper profile (409) | `DELETE /api/v4/cdr/policy/{name}/`. **No confirmation prompt.** Disabled while saving or deleting. |
| `Save Policy` / `Saving…` | Primary button, administrators only | — | See [Backend validation and clamping](#backend-validation-and-clamping) | `PUT /api/v4/cdr/policy/{name}/` with the full draft. Enabled even when nothing has changed. Disabled only while a save is running. |

### Rule matrices (PDF, OOXML, HTML & SVG, Images)

Every rule row has:

- a label;
- a risk badge (`HIGH`, `MEDIUM` or `LOW`), which is informational only and hard-coded in the page;
- a description;
- a three-way segmented control: **`Allow` | `Sanitise` | `Disallow`**.

The control's accessible name is `<section title> — <rule label>`. Non-administrators see it disabled. If a stored value is missing, the control shows `Sanitise`.

What the three actions mean (from `PolicyAction` in `crates/gantry-models/src/cdr.rs`):

| UI option | Stored value | Effect |
| --- | --- | --- |
| `Allow` | `allow` | The element passes through unchanged and is logged in `allowed_items` or `content_items`. |
| `Sanitise` | `sanitise` | The element is stripped or neutralised and a clean file is rebuilt. |
| `Disallow` | `disallow` | The whole file is rejected (logged in `issue_items`) and the outcome becomes `Disallowed`. |

The backend also accepts `sanitize` and `remove` (meaning sanitise), `pass_through` and `passthrough` (allow), and `disallow_archive` and `block` (disallow), but only in `archive.on_disallowed_member`. Rule fields must be exactly `allow`, `sanitise` or `disallow`; any other value fails JSON deserialisation.

The "Server default" column gives the values in the shipped presets as seeded by the server (`CdrPolicy::preset_*`), as D / S / P = `default` / `strict` / `permissive`. a = Allow, s = Sanitise, d = Disallow.

#### `PDF documents`

Subtitle: "Structural controls for Adobe PDF streams, scripting, forms, links, signatures, and attachments."

| Label | Key | Risk | Server default D / S / P |
| --- | --- | --- | --- |
| `JavaScript` | `pdf.javascript` | High | s / d / s |
| `Active Actions` | `pdf.actions` | High | s / d / s |
| `AcroForm / XFA` | `pdf.acroform` | Medium | s / s / s |
| `Embedded Files` | `pdf.embedded_files` | High | s / d / s |
| `External Links` | `pdf.external_links` | Medium | s / s / a |
| `Internal Hyperlinks` | `pdf.internal_hyperlinks` | Low | s / s / a |
| `Embedded Images` | `pdf.embedded_images` | Low | a / s / a |
| `Digital Signatures` | `pdf.digital_signatures` | Medium | s / s / a |
| `Out-of-Range Values` | `pdf.value_outside_reasonable_limits` | Medium | s / d / s |
| `Metadata` | `pdf.metadata` | Low | s / s / a |

#### `Microsoft Office (OOXML)`

Subtitle: "Reconstruction controls for Word (.docx/.docm), Excel (.xlsx/.xlsm), and PowerPoint (.pptx/.pptm)."

| Label | Key | Risk | Server default D / S / P |
| --- | --- | --- | --- |
| `VBA Macros` | `ooxml.macros` | High | s / d / s |
| `ActiveX Controls` | `ooxml.activex` | High | s / d / s |
| `Embedded OLE Files` | `ooxml.embedded_files` | High | s / d / s |
| `External Links & Templates` | `ooxml.external_links` | High | s / s / a |
| `Internal Hyperlinks` | `ooxml.internal_hyperlinks` | Low | s / s / a |
| `DDE & Data Connections` | `ooxml.dde` (saved as both `dde` and `dde_connections`) | High | s / d / s |
| `Field Codes` | `ooxml.field_codes` | High | s / s / a |
| `Embedded Images` | `ooxml.embedded_images` | Low | a / s / a |
| `Embedded Fonts` | `ooxml.embedded_fonts` | Medium | s / s / a |
| `Review Comments` | `ooxml.review_comments` | Low | s / s / a |
| `Tracked Changes` | `ooxml.tracked_changes` | Low | s / s / a |
| `Hidden Data & Sheets` | `ooxml.hidden_data` | Medium | s / s / a |
| `Digital Signatures` | `ooxml.digital_signatures` | Medium | s / s / a |
| `Document Metadata` | `ooxml.metadata` | Low | s / s / a |

#### `HTML & SVG`

Subtitle: "DOM & vector markup sanitisation for web documents, email bodies, and scalable vector graphics."

| Label | Key | Risk | Server default D / S / P |
| --- | --- | --- | --- |
| `Scripts` | `html_svg.scripts` | High | s / d / s |
| `Embedded Objects / Iframes` | `html_svg.embedded_objects` | High | s / d / s |
| `Inline Event Handlers` | `html_svg.event_handlers` | High | s / s / s |
| `External / JS URIs` | `html_svg.external_uris` | Medium | s / s / s |
| `XML Entities / DTD` | `html_svg.xml_entities` | High | s / d / s |

#### `Images (JPEG / PNG / GIF / BMP / WebP)`

Subtitle: "Binary segment reconstruction stripping metadata chunks and appended polyglot payloads."

| Label | Key | Risk | Server default D / S / P |
| --- | --- | --- | --- |
| `EXIF / XMP / Text Metadata` | `images.metadata` (saved as both `images` and `image`) | Low | s / s / a |
| `Trailing Polyglot Data` | `images.trailing_data` | High | s / d / s |

### `Archives (ZIP)`

Subtitle: "Recursive unpacking limits, Zip Slip containment, manifest generation, and nested member rules." The header reads `10 controls`.

| Control | Type | UI range / options | Server default D / S / P | Backend clamp | Notes |
| --- | --- | --- | --- | --- | --- |
| `Recursive CDR` (High) | Toggle showing `Enabled` / `Disabled` | on / off | on / on / on | — | Saved as both `recursive` and `recursive_cdr`. "Unpack archive members, apply this CDR policy recursively to every supported file, and rebuild a clean ZIP." |
| `Max Depth` (Medium) | Number | 1–16 | 3 / 3 / 3 | 1–16 | "Maximum nested archive depth before halting recursion (zip-bomb guard)." |
| `Max Files` (Medium) | Number | 1–5000 | 64 / 64 / 64 | 1–5000 | "Maximum member count processed per archive submission." |
| `Max Uncompressed (MB)` (High) | Number, in MiB (×1,048,576) | 1–4096 | 500 / 500 / 500 | 1 KiB – 4 GiB | Shown rounded to the nearest whole MB. "Cumulative decompressed byte ceiling across all archive entries." |
| `Max Nested Archives` (Medium) | Number | 1–256 | 50 / 50 / 50 | 1–1000 | "Total nested archive containers unpacked within a single top-level archive." |
| `Executables Inside Archive` (High) | Allow / Sanitise / Disallow | three-way | s / d / s | — | Saved as both `executables` and `strip_executables`. Covers PE, ELF, Mach-O, script and installer binaries. |
| `Unsafe Entry Paths / Zip Slip` (High) | Allow / Sanitise / Disallow | three-way | s / d / s | — | Covers directory traversal (`../`), absolute paths, drive prefixes and null-byte paths. |
| `On Disallowed Member` (High) | Select | `Remove disallowed member` (`sanitise`), `Disallow entire archive` (`disallow`), `Pass through unchanged` (`allow`) | Remove / Disallow / Remove | Must parse as an action (see below) | "Action when a nested member violates policy: strip the offending member or block the entire archive." |
| `Write manifest.json` (Low) | Toggle | on / off | on / on / on | — | Adds a `manifest.json` to the rebuilt archive, listing every rebuilt and failed member. |
| `Write .txt Placeholders` (Low) | Toggle | on / off | on / on / on | — | Replaces removed or disallowed members with explanatory `.txt` notice files. |

Allowed values for `on_disallowed_member`:

- `sanitise`, `sanitize`, `remove`
- `allow`, `pass_through`, `passthrough`
- `disallow`, `disallow_archive`, `block`

Anything else returns 400 `Invalid CDR policy action '<value>'; expected 'sanitise', 'allow', or 'disallow'`. The UI only ever sends `sanitise`, `disallow` or `allow`.

### `Engine resource limits`

Subtitle: "Parser guardrails protecting worker threads against zip bombs, stream inflation, object floods, and stalls." The header reads `5 limits`.

| Control | UI range | Server default (all three presets) | Backend clamp | Help text |
| --- | --- | --- | --- | --- |
| `Max Input Size (MB)` | 1–2048 MiB | 100 MiB | 1 KiB – 2 GiB | "Maximum raw file size accepted by the CDR engine." |
| `Max Stream Size (MB)` | 1–2048 MiB | 50 MiB | 1 KiB – 2 GiB | "Decompressed byte limit for individual PDF/OOXML streams." |
| `Max Objects` | 100–2,000,000 | 100,000 | 10 – 5,000,000 | "Maximum indirect PDF objects or XML nodes parsed per file." |
| `Max Expansion Ratio` | 2–10,000 | 100 | 1.0 – 10,000; must be finite and ≥ 1.0, otherwise 400 `sys.max_expansion_ratio must be a finite number >= 1.0` | "Abort inflation if uncompressed-to-compressed ratio exceeds this threshold." |
| `Wall-Clock Timeout (secs)` | 1–600 | 30 | 1–600 | "Hard wall-clock budget for completing reconstruction of a single file." |

Every server preset uses the same `sys` limits (`SysPolicyLimits::default()`). The HTTP upload cap for `/api/v4/cdr/protect` is separate, at 100 MiB. A file larger than `Max Input Size` is not refused at upload. Instead the engine returns outcome `Disallowed` with item `9001 SYS-TOOLARGE`.

### Number-field behaviour

All numeric inputs clamp **on every keystroke** (`Math.max(min, Math.min(max, Number(value) || min))`):

- Clearing a field snaps it straight back to its minimum.
- Typing a value that is briefly below the minimum while you type (for example the first digit of `500` in `Max Objects`) is replaced by the minimum.

To enter a value, select the existing number and overtype it, or use the spinner arrows. The browser's `min` and `max` attributes never produce a validation message here, because the value is always already clamped.

### `Create Custom CDR Policy` modal

Subtitle: "Clone an existing baseline policy and tailor per-format Allow / Sanitise / Disallow rules". It closes on `Cancel`, the `×` button (`Close modal`), a backdrop click or `Escape`.

| Control | Type | Default | Validation | Notes |
| --- | --- | --- | --- | --- |
| `Policy Name` | Text, required, placeholder `e.g. finance-ingress` | empty | Browser `required`. On submit the name is trimmed and lower-cased, and every run of characters outside `a-z 0-9 _ -` is replaced with one `-`. If the result is empty: toast `Enter a valid policy name (letters, numbers, hyphens, underscores).` If it matches an existing name in the rail: toast `Policy "<name>" already exists.` | Help: "Lowercase identifier used in `?policy=<name>` API and ICAP URLs." The cleaned name is what gets saved, so `Finance Ingress!` becomes `finance-ingress-`. |
| `Clone Baseline From` | Select listing every policy in the rail | The policy selected when the modal opened | — | The new policy copies the clone source's **current draft in the rail list**, that is, the last loaded or saved state, not unsaved edits. |
| `Description` | Textarea, 2 rows, placeholder `e.g. Strictly blocks VBA macros and external templates for inbound vendor invoices.` | empty | — | If left blank, the description is set to `Custom CDR policy cloned from <source>.` |
| `Cancel` | Button | — | — | Closes the modal and keeps what was typed. |
| `Create Policy` / `Creating…` | Submit button | — | — | `PUT /api/v4/cdr/policy/{cleaned-name}/` with the cloned rules and `builtin: false`. |

The backend accepts letters, digits, `-`, `_` and `.` (lower-cased). The UI turns `.` into `-`, so a dotted name can be created only through the API.

### `CDR Item ID Catalogue` modal

Subtitle: "Permanent numeric item identifiers emitted in XML/JSON CDR reports for SIEM correlation and alerting". It is wider than the other modals (`max-w-4xl`).

| Control | Type | Behaviour |
| --- | --- | --- |
| Search | Text, placeholder `Search by numeric ID (#2001), code, category, or description…` | Client-side filter, not case-sensitive. Matches the numeric ID (with or without `#`), code, category, risk level or description. |
| Category | Select: `All Categories` plus every distinct category, sorted | Shown only once entries have loaded. Filters by exact category, for example `pdf.javascript`, `archive.unsafe_entry_paths` or `sys.limits`. |
| Footer count | Text | `Showing <n> of <total> items` |
| `Close` | Button | Closes the modal. Search and category stay set if you reopen it. |

Table columns, in order:

| Column | Shows |
| --- | --- |
| `ID` | Shown as `#<id>` |
| `Code` | For example `PDF-JS` |
| `Category` | Badge |
| `Risk` | Badge: high, medium or low |
| `Description` | Text |

The server catalogue holds 64 entries (`crates/gantry-models/src/cdr.rs`):

| ID range | Area | Entries |
| --- | --- | --- |
| 1001–1013 | PDF | 13 |
| 2001–2017 | OOXML / Office | 17 |
| 3001–3005 | HTML / SVG | 5 |
| 4001–4004 | Images | 4 |
| 5001–5006 | Archives | 6 |
| 6001–6013 | Email, CSV, RTF, OpenDocument and watermark | 13 |
| 9001–9006 | System limits and unsupported type | 6 |

## User flows

### 1. Inspect a policy (any user)

1. Open **Sanitize & transfer → Policies**. The rail shows `Loading policies…` with a spinner, then lists the policies.
2. The selected policy is chosen in this order:
   1. the `?policy=` query parameter;
   2. otherwise `default`;
   3. if that name is not in the list, the first policy.
3. Click a policy in the rail. The workspace loads that policy and any unsaved edits to the previous one are **discarded without warning**. The URL changes to `?policy=<name>`.
4. Read the distribution strip and each section. Non-administrators see all controls disabled.

### 2. Tune a built-in policy (administrator)

1. Select `default`, `strict` or `permissive`. The header shows `Built-in Policy`, and the buttons are `Reset to Defaults` and `Save Policy`.
2. Change any rule, toggle, select, number or the description. An `Unsaved Changes` badge appears and the distribution counts update.
3. Click `Save Policy`. The button shows `Saving…`.
4. **Success:** toast `Saved CDR policy "<name>"`. The server's response replaces the draft, so any clamped values now show the stored value, and `Unsaved Changes` clears.
5. **Failure:** red toast with the server message. The draft and `Unsaved Changes` stay. Common messages:
   - 403 `Administrator privileges required` (session no longer admin)
   - 400 `sys.max_expansion_ratio must be a finite number >= 1.0`
   - 400 `Invalid CDR policy action '…'`
   - a JSON deserialisation error
   - if there is no server message, `Failed to save policy "<name>"`

The change applies to subsequent CDR runs, ICAP requests and Gatekeeper evaluations that name this policy.

### 3. Reset a built-in policy to shipped defaults (administrator)

1. Select a built-in policy.
2. Click `Reset to Defaults`. There is no confirmation.
3. **Success:** toast `Reset "<name>" policy to built-in defaults`. The draft is replaced with the server preset.
4. **Failure:** toast with the server message, or `Failed to reset policy "<name>"`.

Reset discards unsaved edits as well as stored changes.

### 4. Create a policy by cloning (administrator)

1. Optionally select the policy you want as the baseline first.
2. Click `New Policy`.
3. Enter `Policy Name`. Optionally change `Clone Baseline From` and enter a `Description`.
4. Click `Create Policy`.
5. **Validation failures (no request sent):**
   - empty after cleaning: `Enter a valid policy name (letters, numbers, hyphens, underscores).`
   - name already in the rail: `Policy "<name>" already exists.`
6. **Success:**
   - the modal closes and clears its name and description fields;
   - toast `Created CDR policy "<name>"`;
   - the new policy is appended to the rail with a `Custom` badge, selected, and written into the URL.
7. **Failure:** toast with the server message (for example 400 `CDR policy name must be non-empty and contain only alphanumeric, '-', '_', or '.' characters`) or `Failed to create policy "<name>"`. The modal stays open.
8. Edit the new policy's rules and click `Save Policy` (flow 2).

### 5. Edit a custom policy (administrator)

This is the same as flow 2, except the header shows `Custom Policy` and the secondary button is `Delete` instead of `Reset to Defaults`.

### 6. Delete a custom policy (administrator)

1. Select a policy with a `Custom` badge.
2. Click `Delete`. There is no confirmation.
3. **Success:** toast `Deleted custom policy "<name>"`. The policy leaves the rail and the first remaining policy is selected.
4. **Failure:**
   - 409 `Cannot delete CDR policy '<name>': still referenced by Gatekeeper profile(s): <list>`. Change those profiles' CDR policy on the Gatekeeper page first.
   - 404 `CDR policy '<name>' not found`.
   - 400 `Cannot delete built-in CDR policy '<name>'`. The UI hides `Delete` for built-ins, so this only occurs through the API.

### 7. Look up a CDR item ID

1. Click `Item ID Catalogue`. The modal shows `Loading CDR item ID catalogue…` the first time.
2. Type an ID (`2001` or `#2001`), a code (`PDF-JS`), a category or words from the description, or pick a category.
3. If nothing matches: `No catalogue items match your search.`
4. If loading fails, the modal shows the error, or `Unable to load CDR item ID catalogue from server.` Closing and reopening the modal retries.

### 8. Test a policy

1. Click `Test in Clean File`.
2. On `/clean`, pick the policy in `Policy` (it is not pre-selected) and run a file. See [Clean file](clean-file.md).

## States and errors

| State | What the user sees |
| --- | --- |
| Loading | The rail shows a spinner and `Loading policies…`. The workspace is empty until a draft is set. |
| Server returns an empty list | The page substitutes three **client-side** presets (`default`, `strict`, `permissive`) from `createDefaultPolicy` in `PoliciesPage.tsx`. The server normally seeds the built-ins at start-up, so this should be rare. |
| List request fails | The same client-side presets are shown, plus a red toast with the error or `Failed to load CDR policies from server`. Their values differ from the server presets; see Known issues. |
| Non-administrator | Read-only banner. `New Policy`, `Save Policy`, `Reset to Defaults` and `Delete` are hidden. Every input, toggle, select and segmented button is disabled. |
| Unsaved edits | `Unsaved Changes` badge. Nothing warns before switching policy or leaving the page. |
| Toasts | They disappear after 4.5 seconds and can be dismissed. |

### Backend validation and clamping

`PUT /api/v4/cdr/policy/{name}` (`put_policy`, `merge_policy_input` in `cdr.rs`):

- **Name:** trimmed and lower-cased. It must be non-empty and contain only ASCII letters and digits, `-`, `_` or `.`.
- **Base:** the stored policy, or the built-in preset for that name, or the `default` preset. Any field missing from the request keeps its base value.
- **`builtin` flag:** set by the server from the name (`default`, `strict`, `permissive`). The client's value is ignored.
- **Clamping:** numeric values are silently clamped to the backend ranges in the tables above. Out-of-range values are clamped, not rejected (apart from `max_expansion_ratio` below 1, which is rejected).
- **`schema_version`:** at least 1.
- **Response:** the stored policy, plus the compatibility aliases `builtin`, `images`, `ooxml.dde`, `archive.recursive` and `archive.executables`.

### Known issues observed in the code

1. **The client-side fallback presets do not match the server presets.** For example:
   - The fallback `strict` sets `sys.max_input_bytes` to 25 MiB, `max_files` to 100 and `field_codes` to Disallow.
   - The server `strict` uses 100 MiB, 64 and Sanitise.
   - The fallback `default` uses `max_files` 256 and `max_stream_bytes` 64 MiB; the server uses 64 and 50 MiB.

   See `PoliciesPage.tsx:249-442` and `crates/gantry-models/src/cdr.rs:880-1025`. If the list request fails and an administrator clicks `Save Policy`, the fallback values are written over the stored policy.
2. `normalizePolicy` fills fields missing from a server response with those same fallback values (`PoliciesPage.tsx:464-509`), not the server defaults.
3. The UI's number ranges are narrower than the backend's:
   - `Max Nested Archives`: UI maximum 256, backend 1000.
   - `Max Objects`: UI 100–2,000,000, backend 10–5,000,000.
   - `Max Expansion Ratio`: UI minimum 2, backend 1.

   A policy stored outside the UI range through the API is shown clamped once someone edits it (`PoliciesPage.tsx:1430, 1655-1656, 1678`).
4. `Delete` and `Reset to Defaults` act immediately, with no confirmation (`PoliciesPage.tsx:1151, 1165`).
5. Switching policy discards unsaved edits silently (`PoliciesPage.tsx:840-845`).
6. The keystroke clamping on number fields makes some values hard to type (`PoliciesPage.tsx:1340, 1372, 1400, 1437, 1615, 1637, 1660, 1683, 1706`).

## Related API endpoints

| Method and path | Auth | Used for |
| --- | --- | --- |
| `GET /api/v4/cdr/policy` | `AuthUser` | Rail list |
| `PUT /api/v4/cdr/policy/{name}` | `AdminUser` | `Save Policy`, `Create Policy` |
| `DELETE /api/v4/cdr/policy/{name}` | `AdminUser` | `Delete` |
| `POST /api/v4/cdr/policy/{name}/reset` | `AdminUser` | `Reset to Defaults` |
| `GET /api/v4/cdr/catalogue` | `AuthUser` | `Item ID Catalogue` |
| `GET /api/v4/cdr/policy/{name}` | `AuthUser` | Not called by this page; available for direct use |

The client sends these paths with a trailing `/`. The server strips trailing slashes before routing (`NormalizePath::trim_trailing_slash`).
