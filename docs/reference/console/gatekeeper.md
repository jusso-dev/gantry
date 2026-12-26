# Gatekeeper

> Derived from `frontend/src/pages/GatekeeperPage.tsx`, `frontend/src/api/client.ts`, `frontend/src/context/AuthContext.tsx`, `frontend/src/context/ToastContext.tsx`, `frontend/src/lib/format.ts`, `crates/gantry-server/src/routes/gatekeeper.rs`, `crates/gantry-server/src/routes/mod.rs`, `crates/gantry-server/src/auth.rs`, `crates/gantry-core/src/gatekeeper.rs`, `crates/gantry-models/src/gatekeeper.rs` and `crates/gantry-store/src/datastore.rs`.

![Gatekeeper page](../../assets/screenshots/08-gatekeeper.png)

## Purpose and access

The Gatekeeper page is one workbench for four related jobs:

- managing **Gatekeeper channel profiles** and testing files against them (true file type, threat score, DLP, CDR, and SBOM/CVE checks run as one pipeline);
- running on-demand **Proactive DLP** scans and inline redaction;
- extracting an **SBOM** (CycloneDX 1.5) from a manifest, archive or PE binary and matching it against the offline OSV advisory database;
- checking the **MetaDefender Cloud** quota, connecting **threat intelligence platforms**, **importing threat feeds**, and **looking up indicators**.

**Navigation:** sidebar group "Sanitize & transfer", item `Gatekeeper` (route `/gatekeeper`). The router does not gate this route by admin status. Any logged-in user can open it.

**Address:** the tab is kept in it, so a link opens the same tab and a reload keeps it: `/gatekeeper` for `Profiles`, `?tab=dlp` for `Sensitive data`, `?tab=sbom` for `Vulnerabilities` and `?tab=feeds` for `Threat feeds`.

**Who can do what**

The UI reads `user?.is_admin` from `AuthContext` (`isAdmin = Boolean(user?.is_admin)`). The backend enforces access separately on each endpoint:

| Capability | UI gating | Backend extractor | Backend result for non-admin |
| --- | --- | --- | --- |
| List profiles, run evaluations | All users | `AuthUser` | Allowed |
| Create or edit a profile (`New profile`, `Edit`, `Save profile`) | Shown only when `is_admin` | `AdminUser` | 403 `Administrator privileges required` |
| Delete a profile (`Delete`) | Shown only when `is_admin`, and only for non-built-in profiles other than `default` | `AdminUser` | 403 `Administrator privileges required` |
| List DLP policies, run DLP scans | All users | `AuthUser` | Allowed |
| SBOM assessment | All users | `AuthUser` | Allowed |
| MetaDefender status | All users | `CallerAuth` (live probe only if `is_effective_admin()`) | Gets a cached snapshot or a placeholder (see [MetaDefender Cloud quota](#flow-check-metadefender-cloud-quota)) |
| Threat feed import | Form shown only when `is_admin`. Other users see "Only administrators can import feeds." | `AdminUser` | 403 `Administrator privileges required` |
| IOC reputation lookup | All users | `AuthUser` | Allowed |

`AdminUser` requires `user.is_admin`. When the caller authenticates with an API key, the key also needs the `E` ACL, otherwise the response is 403 `API key lacks required 'E' (extended/admin) ACL`. `CallerAuth::is_effective_admin()` applies the same rule: `is_admin`, plus the `E` ACL for API keys. The console uses session cookies, so the ACL rule affects only API clients.

None of these handlers enforces a Separation-of-Duties rule. The admin actions write audit-log entries: `gatekeeper_profile.save`, `gatekeeper_profile.delete` and `threat_feed.import`.

## Layout

From top to bottom:

1. **Page header**: the title "Gatekeeper".
2. **Tab bar** (`role="tablist"`, `aria-label="Gatekeeper sections"`). It has four tabs, in this order: `Profiles`, `Sensitive data`, `Vulnerabilities` and `Threat feeds`.

   `Profiles` is selected by default. Only the active tab is mounted. Switching tabs unmounts the previous tab and discards its inputs and results. Profiles and DLP policies are the exception: they are held by the page and survive tab switches.

### Profiles tab

1. **"Profiles"** panel.
   - Header buttons: `Refresh`, and `New profile` for admins only.
   - A table with one row for each profile:

     | Column | Value shown |
     | --- | --- |
     | `Name` | The profile name. Its description is the tooltip. |
     | `Wrong file type` | `Allow` if `verify_true_type` is false. Otherwise `Block` if `block_on_type_mismatch` is true, else `Warn`. |
     | `Threat score from` | `{max_threat_score}: {on_threat_action}`, for example `500: Block` |
     | `Sensitive data` | `As {dlp_policy_name} says` if `dlp_mode` is `policy`. Otherwise `dlp_mode` in title case (`Off`, `Detect`, `Redact`, `Block`). |
     | `Vulnerabilities` | `Allow` if `cve_gate` is `none`, else `Block from {cve_gate}` |
     | `Locked archives` | `encrypted_archive_action` in title case (`Quarantine`, `Block`, `Allow`) |
     | `Cleaned with` | `cdr_policy_name` if `cdr_enabled`, else `Not cleaned`, followed by `, watermark` if `cdr_watermark` |
     | Actions (no visible heading, admins only) | `Delete`, unless the profile is built-in or named `default`, and `Edit` |

   - **Inline profile editor** (admins only). It appears under the table when an admin clicks `New profile` or `Edit`. Its header reads "New profile" or "Edit profile: {name}" and has a close (X) button.
2. **"Try a file"** panel.
   - `Profile` select in the header.
   - Segmented input-mode toggle: `Paste text` (default) or `Upload file`.
   - In paste mode: three buttons with samples, a `Filename` input, and a textarea.
   - In upload mode: `No file chosen` or the name of the file, with `Select file` and `Clear` buttons. There is no drag-and-drop.
   - The `Check file` button.
   - An error banner (red) when the last check failed.
   - Results, shown after a successful check:
     - **Verdict banner**: `Allow`, `Sanitize`, `Quarantine` or `Block`, with the headline:
       - Allow: "File passed all Gatekeeper checks."
       - Sanitize: "File was disarmed or redacted and is ready for delivery."
       - Quarantine: "File isolated for analyst review; direct delivery withheld."
       - Block (any other value): "File blocked by profile policy."

       Under the headline are `Type {detected_type}`, with `not what its name says` in red when there is a mismatch, `Threat score {n}`, `Sensitive data {n}`, and `Vulnerabilities {n}` if there are any. A red bullet list of `blocked_reasons` follows if there are any. A `Download clean output` or `Download redacted output` button appears in some cases (see below).
     - A table with one row for each check, in fixed order:

       | Check | Backend stage key |
       | --- | --- |
       | `File type` | `true_type` |
       | `Threat score` | `malware_scan` |
       | `Sensitive data` | `proactive_dlp` |
       | `Cleaning` | `deep_cdr` |
       | `Vulnerabilities` | `vuln_sbom` |

       Each row shows the status in title case with a coloured dot and the `detail` text of the stage. If the backend returned no outcome for a stage, the row shows `Skipped`. Statuses the backend can emit: `pass`, `warn`, `blocked`, `quarantined`, `redacted`, `sanitized`, `unsupported`, `error`, `skipped`. The dot is green for `pass`, teal for `sanitized` and `redacted`, amber for `warn` and `quarantined`, red for `blocked`, and grey for `skipped`, `unsupported` and `error`.

### Sensitive data tab

1. **"DLP policies"** panel. The header has a `Refresh` button, and `New policy` for admins.
   - A table with one row for each policy:

     | Column | Value shown |
     | --- | --- |
     | `Name` | The policy name. Its description is the tooltip. While the policy is off, `Off: nothing is looked for where it is used.` is below it. |
     | `Keys and passwords` | `secrets_action`: `Allow`, `Detect`, `Redact` or `Block` |
     | `Card and bank numbers` | `financial_action` |
     | `Government IDs` | `gov_id_action` (AU TFN, Medicare and US SSN) |
     | `Personal data` | `pii_action` |
     | `Own rules` | How many custom rules the policy has. Empty if there are none. |
     | Actions (no visible heading, admins only) | `Reset` (built-in) or `Delete` (others), and `Edit` |

2. **"Look for sensitive data"** panel, for plain text, CSV, HTML, DOCX, XLSX, or PDF files.
   - Header: `Policy` select and the `Black out what is found` checkbox.
   - Segmented toggle: `Paste text` (default) or `Upload file`. Paste mode also shows a `Load sample` button.
   - In paste mode: a `Filename` input and a textarea.
   - In upload mode: `No file chosen` or the name of the file, with `Choose file` and `Clear` buttons.
   - The primary button: `Scan`.
   - An error banner.
   - Results:
     - A line that says `Nothing found` or `{n} found`, followed by `, and the file is blocked` if the policy blocks it. If there is redacted output: `Show result`/`Hide result` and `Download` buttons.
     - The redacted text, after `Show result`.
     - A table of what was found, if there is anything:

       | Column | Content |
       | --- | --- |
       | `Rule` | `rule_name`, with `rule_id` as its tooltip |
       | `Category` | `Secret`, `Financial`, `Government Id`, `Pii` or `Custom` |
       | `Severity` | `Low`, `Medium`, `High` or `Critical` |
       | `Action` | `action_taken`: `Allow`, `Detect`, `Redact` or `Block` |
       | `Where` | `location`, or `body` if empty |
       | `Match` | `masked_match` (already masked by the server) |
       | `Count` | `{count}` |

### Vulnerabilities tab

1. **"List the packages in a file, and their known vulnerabilities"** panel. It takes lock files, archives (.zip/.jar/.tar.gz) and Windows programs (.exe/.dll).
   - Segmented toggle in the header: `Upload file` (default) or `Paste manifest`.
   - In upload mode: a drag-and-drop zone with the text "Drop a lock file, an archive, or a Windows program here", or the selected file's name and size once one is chosen, then the `Select file` and `Clear` buttons.
   - In paste mode: a `Filename` input, three buttons with samples, and a textarea.
   - The `Check file` button.
   - An error banner.
2. Results, shown after a successful check:
   - **"Vulnerabilities"** table, with a `Download as CycloneDX` button in its header. When there are none it shows "None of the packages has a known vulnerability."

     | Column | Content |
     | --- | --- |
     | `Advisory` | `advisory_id` |
     | `Severity` | `Unknown`, `Low`, `Medium`, `High` or `Critical` |
     | `Package` | package name, with the ecosystem in muted text |
     | `Installed` | installed version |
     | `Fixed` | fixed version, or `—` |
     | `Summary` | advisory summary |

   - **"Packages"** table with a filter box (placeholder "Package"). The table scrolls at a maximum height of 24rem and has a sticky header. When nothing matches the filter it shows "No components match your filter."

     | Column | Content |
     | --- | --- |
     | `Name` | component name |
     | `Version` | version |
     | `Ecosystem` | ecosystem |
     | `PURL` | package URL |
     | `Source path` | path inside the input where the component was found |

### Threat feeds tab

1. **"MetaDefender Cloud"** panel. Shown only if an API key is configured, or if its status could not be loaded. Local scanning works without it.
   - Header status:
     - `Connected`, `Unreachable`, or `Configured` when the server has not said more;
     - `Tier: {license_type}`. If `license_type` is empty it shows `commercial` or `community`, depending on `paid_user`;
     - `Private scan` (lock icon) when `enforce_private_scan` is true.
   - `Check` button.
   - Body: one of loading, error text, or five **quota bars** (`Reputation`, `Prevention`, `Sandbox`, `Feed`, `Threat intel search`). Each bar shows `{remaining} left`, `Used: {used}` and `Limit: {limit}`. The bar is red at 90 % or more used, amber at 70 % or more, and accent-coloured otherwise.
2. **"Threat intelligence platforms"** (administrators only): the OpenCTI, MISP, and TAXII 2.1 servers that fill the badlist. Each row has the name, kind, and address, when it was last synced and how often that happens, and the error if the last sync failed.
   - **Add platform** and **Edit** ask for the kind, name, address (for TAXII also the collection), how to sign in, how often to sync, the marking for indicators that have none, and, for MISP, which tags to fetch.
   - **Test** signs in without fetching anything. **Sync** fetches what is new. **Delete** removes the connection; indicators that it brought stay on the badlist.
3. Below that, a two-column grid (stacked on narrower screens):
   - **"Import a threat feed"**.
     - Non-admins see a lock icon and "Only administrators can import feeds."
     - Admins see the `Format` select, `Source` input, `Content` textarea with a `Load from file` button, and the `Import feed` button.
     - After a successful import: `{n} imported from {source}`, followed by how many were skipped and had an error, if any, and a list of error lines.
   - **"Look up an indicator"**. It asks the local badlist and the cache first, then outside services if any are configured.
     - `Kind` segmented buttons, `Classification` select, `Indicator` input, and the `Look up` button.
     - For a marking that Gantry keeps away from outside services, a red banner reads: "Nothing marked {marking} is sent to outside services. Only the local badlist is checked."
     - Results:
       - the verdict in title case with a dot (for example `Malicious`, `Unknown`, `Blocked Tlp`);
       - the indicator;
       - `{detected_by} of {total_sources} sources know it as malicious ({provider}).`;
       - the optional `raw_summary.reason` text;
       - the categories, if there are any, separated by commas.

## Controls

### Profiles tab: Profiles panel

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Refresh` | Button | Disabled and spinning while profiles load | None | `GET /api/v4/gatekeeper/profile` (`AuthUser`). The backend returns `{ items, total }`, ordered built-ins first, then by name. Errors are swallowed and the existing list is kept. |
| `New profile` | Button (admin only) | — | None | Opens the inline editor with an empty draft (defaults below). |
| `Edit` (`aria-label="Edit {name}"`) | Button (admin only) | Shown on every row, built-ins included | None | Opens the inline editor pre-filled with that profile. The name field is locked. |
| `Delete` (`aria-label="Delete {name}"`) | Button (admin only) | Hidden when `is_builtin` is true or the name is `default` | Asks first (**Delete this profile?**) | `DELETE /api/v4/gatekeeper/profile/{name}` (`AdminUser`). Success toast: `Deleted Gatekeeper profile "{name}"`. Failure toast: the server message, or `Failed to delete Gatekeeper profile`. If the deleted profile was open in the editor, the editor closes. The list then refreshes. |

### Profiles tab: Inline profile editor (admin only)

| Control | Type | Options / default (new profile) | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Profile name` | Text (monospace), `required`, placeholder `e.g. partner-sftp` | Empty. Disabled when editing an existing profile. | Browser blocks an empty value (`required`). On submit the value is trimmed and lowercased, then must match `^[a-z0-9][a-z0-9_-]{0,63}$`, otherwise toast `Profile name must use lowercase letters, digits, hyphens, or underscores.` The server rule is 1–64 ASCII alphanumerics, `-` or `_` after trimming and lowercasing, otherwise 400 `Gatekeeper profile name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters`. The server allows a leading `-` or `_`; the UI does not. | Used as `{name}` in the PUT path. |
| `Channel` | Text, placeholder `general, web_upload, email, kiosk` | `general` | Free text. If it is empty after trimming, the server keeps the existing or base channel. | Stored as `channel`. |
| `Max threat score` | Number, `min=0`, `max=5000`, `step=50` | `500` | Browser constraint validation (the field is inside a `<form>`) blocks values below 0, above 5000, or not a multiple of 50. An empty field becomes `0`. The server rejects values below 0 with 400 `max_threat_score must be >= 0`. | `max_threat_score`. The threat stage trips when `threat_score >= max_threat_score`. |
| `On threat action` | Select | `Block` (`block`, default), `Quarantine` (`quarantine`), `Sanitize` (`sanitize`), `Allow` (`allow`) | Enum only | `on_threat_action`. This action applies when the score cap is hit. `Block` and `Quarantine` both hold the file. With `Quarantine`, a reviewer gets the cleaned copy and can release that; with `Block`, only an administrator can release the file, as it was sent. `Sanitize` lets the cleaned file go. It also sets the fail-closed action for DLP, CDR and SBOM failures: `quarantine` if this field is `quarantine`, otherwise `block`. |
| `Description` | Text, placeholder `Describe the channel risk posture and controls` | Empty | None | `description`. An empty string is stored as empty. |
| `DLP mode` | Select | `As the DLP policy says` (`policy`, default), `Off` (`off`), `Report only, even what the policy blocks` (`detect`), `Redact everything that is found` (`redact`), `Block everything that is found` (`block`) | Enum only | `dlp_mode`. Any mode but `policy` comes before the actions of the DLP policy. |
| `DLP policy` | Select | The DLP policies; `default` | A policy that is no longer there stays in the list. The API does not check the name. | `dlp_policy_name`. If the policy does not exist, evaluation fails with 404 `DLP policy '{name}' not found`. |
| `CDR policy` | Select | The CDR policies; `default` | As above | `cdr_policy_name`. If the policy does not exist, evaluation fails with 404 `CDR policy '{name}' not found`. |
| `CVE severity gate` | Select | `None (report only)` (`none`, default), `Block critical` (`critical`), `Block high & critical` (`high`), `Block medium+` (`medium`), `Block low+` (`low`) | Enum only | `cve_gate`. |
| `Encrypted archives` | Select | `Quarantine` (`quarantine`, default), `Block` (`block`), `Allow` (`allow`) | Enum only | `encrypted_archive_action`. Applied when CDR reports an encrypted archive or a password-protected document. |
| `Verify true file type` | Checkbox | Ticked | — | `verify_true_type`. When unticked, `File type` shows `Skipped` ("Disabled by profile"). |
| `Block type mismatch` | Checkbox | Unticked | — | `block_on_type_mismatch`. When ticked and a mismatch is found, the verdict escalates to Block. When unticked, a mismatch only produces `warn`. This setting has no effect unless `Verify true file type` is ticked. |
| `Enable CDR` | Checkbox | Ticked | — | `cdr_enabled`. When unticked, `Cleaning` shows `Skipped`. |
| `Apply watermark` | Checkbox | Unticked | — | `cdr_watermark`. |
| Close (X, `aria-label="Close editor"`) / `Cancel` | Buttons | — | — | Close the editor without saving. |
| `Save profile` | Submit button | Disabled and spinning while saving | The name and browser checks above | `PUT /api/v4/gatekeeper/profile/{name}` (`AdminUser`), with the whole draft as a JSON body. The server ignores `name`, `is_builtin` and `updated` in the body. `is_builtin` is true only for `default`, `zero-trust`, `email-gateway` and `kiosk`. Success toast: `Saved Gatekeeper profile "{name}"`. The editor then closes, the list refreshes, and **Try a file** selects the saved profile. Failure toast: the server message, or `Failed to save Gatekeeper profile`. |

The built-in profiles are seeded at server start with `INSERT OR IGNORE`:

| Profile | Channel | Score cap | Type mismatch | DLP mode (policy) | CDR policy (watermark) | CVE gate | Encrypted | On threat |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `default` | `general` | 500 | Warn | `policy` (`default`); `detect` where an older version made it | `default` (off) | `none` | `quarantine` | `block` |
| `zero-trust` | `web_upload` | 300 | Block | `redact` (`strict`) | `strict` (on) | `critical` | `block` | `block` |
| `email-gateway` | `email` | 500 | Block | `block` (`default`) | `default` (off) | `high` | `quarantine` | `quarantine` |
| `kiosk` | `kiosk` | 100 | Block | `block` (`strict`) | `strict` (on) | `high` | `block` | `block` |

### Profiles tab: Try a file

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Profile` (`#gk-eval-profile`) | Select (monospace) | Names of the loaded profiles. If none have loaded, a fallback list: `default`, `zero-trust`, `email-gateway`, `kiosk`. Initial value `default`. If the current value is not in the loaded list, it resets to the first profile. | — | Sent as `profile` in both the query string and the form data. |
| `Paste text` / `Upload file` | Segmented toggle | `Paste text` | — | Switches the input mode. |
| `Clean CSV` / `Formula + PII CSV` / `Spoofed .pdf` | Buttons (paste mode only) | The textarea starts with `Formula + PII CSV` and the filename with `report.csv` | — | Fill the filename and textarea. `Clean CSV` sets `report.csv` with plain revenue data. `Formula + PII CSV` sets `report.csv` containing a `=CMD|...` formula, an email address and an AWS example key. `Spoofed .pdf` sets `invoice.pdf` containing HTML and `<script>`. |
| `Filename` (`#gk-sample-filename`) | Text | `report.csv` | If empty after trimming, `sample.txt` is used | The pasted text is sent as a file part with this name. The extension affects true-type detection. |
| Text | Textarea, 4 rows | The `Formula + PII CSV` content | Must not be blank, otherwise toast `Paste sample text or switch to file upload.` | Sent as multipart part `bin` (`application/octet-stream`). |
| `Select file` | Button opening a hidden `<input type="file">` (no `accept` filter) | — | — | Sets the file. Its name is shown instead of `No file chosen`. |
| `Clear` | Button (upload mode, after a file is chosen) | — | — | Clears the file. |
| `Check file` | Button. Reads `Checking…` and is disabled while running. | — | Upload mode with no file: toast `Select a file to evaluate through the Gatekeeper pipeline.` | `POST /api/v4/gatekeeper/evaluate?profile={p}&name={filename}` (`AuthUser`) as `multipart/form-data` with the fields `bin`, `profile`, `name` and `run_scan`. The UI does not send `classification` or `run_scan`. See [Try a file](#flow-try-a-file) for the outcome toasts. |
| `Download clean output` / `Download redacted output` | Button in the verdict banner | Label is `redacted` when `decision.redacted` is true, otherwise `clean` | Shown only when `decision.allowed` is true (verdict Allow or Sanitize) and the server returned `output_base64` | Decodes the base64 in the browser and downloads it. The response has no filename field, so the file keeps the name that was submitted. With an `Allow` verdict, this is the working copy of the input, which may be the original bytes or CDR output. |

### Sensitive data tab: controls

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Refresh` | Button | Disabled and spinning while loading | — | `GET /api/v4/dlp/policy` (`AuthUser`). Returns the built-ins `default`, `strict` and `redact` first, then custom policies stored in the database. A stored policy with a built-in name overrides that built-in. Errors: `The DLP policies could not be loaded: …` and `Try again`. |
| `Policy` (`#dlp-policy-select`) | Select | Loaded policy names. If none have loaded, the fallback is `default`, `strict`, `redact`. Initial value `default`. | — | Sent as `policy`. |
| `Black out what is found` | Checkbox | Ticked | — | Sent as `redact=true` or `false`. When true, the server upgrades every `detect` action in the policy (all four categories and custom rules) to `redact` for this scan. Redacted output is also produced when the policy itself already contains a `redact` or `block` action, even if the box is unticked. |
| `Paste text` / `Upload file` | Segmented toggle | `Paste text` | — | — |
| `Load sample` | Button (paste mode) | — | — | Sets the filename to `customer-export.csv` and loads synthetic CSV content (example emails, the AWS example key `AKIAIOSFODNN7EXAMPLE`, the test SSN `123-45-6789`, and an AU mobile number). |
| `Filename` (`#dlp-filename`) | Text | `customer-export.csv` | If empty, `sample.txt` is used | Name of the multipart part. It affects format detection. |
| Text | Textarea, 5 rows | Synthetic sample | Must not be blank, otherwise toast `Enter text to scan or upload a file.` | Sent as `bin` (`text/plain;charset=utf-8`). |
| `Choose file` | Button opening a file picker with `accept=".txt,.csv,.html,.htm,.docx,.xlsx,.pdf"` | — | The `accept` filter is advisory only; the server accepts any bytes | Shows the file name instead of `No file chosen`. |
| `Clear` | Button | — | — | Clears the file. |
| `Scan` | Button. Reads `Scanning…` while running. | — | Upload mode with no file: toast `Select a file to scan with Proactive DLP.` | `POST /api/v4/dlp/scan?policy={p}&redact={bool}&name={filename}` (`AuthUser`), multipart with the fields `bin`, `policy`, `redact` and `name`. |
| `Download` | Button | Shown only when `redacted_base64` is present | — | Downloads the decoded bytes. The server returns `filename` set to the submitted name, so the download keeps that name. The `redacted_` prefix in the code is only a fallback and is not used in practice. |
| `Show result` / `Hide result` | Toggle button | Shown only when the redacted bytes decode as UTF-8 text of 16 KiB or less with no NUL bytes | — | Shows or hides the redacted text (maximum height 12rem, scrolls). |

Administrators see **New policy** in the header, and **Edit** and **Reset** (built-in) or **Delete** (others) in each row.

| Part of the form | Settings (field of the API) |
| :--- | :--- |
| Name and description | Name (only when it is made; it starts as a copy of another policy), description, and **This policy is on** (`enabled`). While it is off, nothing is looked for where it is used. |
| **What Gantry knows by itself** | What happens with secrets, financial data, government IDs, and personal data (`secrets_action`, `financial_action`, `gov_id_action`, `pii_action`), and the text that replaces what is redacted (`redaction_marker`) |
| **Custom rules** | Name, pattern, action, and severity of up to 64 rules (`custom_rules`). A pattern that cannot be used is refused with the reason next to it. |

The form names the profiles that use the policy, and says so if the DLP mode of a profile comes before the policy.

### Vulnerabilities tab: controls

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Upload file` / `Paste manifest` | Segmented toggle | `Upload file` | — | — |
| Drop zone | Drag-and-drop target | Highlights while a file is dragged over it | Takes the first dropped file. The `accept` list does not apply to dropped files. | Sets the file. |
| `Select file` | Button opening a picker with `accept=".lock,.json,.txt,.xml,.mod,.zip,.jar,.tar,.gz,.tgz,.exe,.dll"` | — | Advisory only | Sets the file. |
| `Clear` | Button | — | — | Clears the file. |
| `Filename` (`#sbom-manifest-name`) | Text | `package-lock.json` | If empty, `package-lock.json` is used | The server picks the parser from this name (for example `package-lock.json`, `npm-shrinkwrap.json`, `requirements.txt`, `requirements-*.txt`, `go.mod`, `pom.xml`, `composer.lock`, `Cargo.lock`). |
| `package-lock.json` / `requirements.txt` / `Cargo.lock` | Buttons (paste mode) | The textarea starts with the `package-lock.json` sample | — | Fill the filename and textarea with synthetic manifests that contain old, vulnerable versions (for example lodash 4.17.20, urllib3 1.26.4, openssl 0.10.38). |
| Text | Textarea, 6 rows | Sample | Must not be blank, otherwise toast `Paste manifest content or switch to file upload.` | Sent as `bin`. |
| `Check file` | Button. Reads `Checking…` while running. | — | Upload mode with no file: toast `Drop or select a lockfile, archive, or PE binary to assess.` | `POST /api/v4/sbom/assess?name={filename}` (`AuthUser`), multipart with the fields `bin` and `name`. Success toast: `Extracted {n} component(s) and matched {m} CVE(s)`. Failure toast: the server message, or `SBOM & CVE assessment failed`. |
| `Download as CycloneDX` | Button | — | — | Downloads `report.cyclonedx_json` (CycloneDX 1.5) as `sbom.cdx.json`, built in the browser. No API call. |
| Packages filter | Search input, placeholder `Package` | Empty | — | Case-insensitive substring match on name, version, ecosystem or PURL. Runs in the browser. |

### Threat feeds tab: controls

| Control | Type | Options / default | Validation | Action / API |
| --- | --- | --- | --- | --- |
| `Check` | Button | Runs automatically when the tab mounts. Disabled and spinning while loading. | — | `GET /api/v4/intel/metadefender/status` (`CallerAuth`). |
| `Format` (`#feed-kind`) | Select (admin only) | `MalwareBazaar SHA-256` (`malware_bazaar_sha256`, default), `ThreatFox IOC JSON` (`threat_fox_ioc`), `YARA Ruleset Bundle` (`yara_ruleset`), `OSV Advisory Bundle` (`osv_advisory_bundle`), `STIX 2.1 Bundle` (`stix2`) | — | Changing the format resets `Source` to that format's default and changes the textarea placeholder and the file `accept` list. |
| `Source` (`#feed-source`) | Text | Per-format default: `abuse.ch-malwarebazaar`, `abuse.ch-threatfox`, `local-yara-bundle`, `osv-offline-bundle`, `stix2_bundle` | If empty, the UI sends the format default | Sent as `source`. |
| `Load from file` | Ghost button opening a picker. `accept` is `.txt,.csv` (MalwareBazaar), `.json,.txt` (ThreatFox), `.yar,.yara,.txt` (YARA) or `.json` (OSV and STIX). | — | Read failure: toast `Failed to read selected feed file` | Reads the file as text into `Content`. If `Source` is empty, it is set to the file name. Toast: `Loaded "{name}" ({size}) into feed importer`. |
| `Content` (`#feed-content`) | Textarea, 6 rows, with a format-specific placeholder | Empty | Must not be blank, otherwise toast `Paste feed content or upload a feed file before importing.` | Sent as `data`. |
| `Import feed` | Submit button. Reads `Importing…` while running. | — | — | `POST /api/v4/feeds/import` (`AdminUser`), JSON body `{ kind, source, data }`. Success: toast `Imported {n} indicator(s) from "{source}" ({skipped} skipped)` and the result below the form. Failure: red error box and error toast with the server message. The server also accepts `content` as an alias for `data`. |
| `Kind` | Segmented buttons | `IP` (`ip`), `Domain` (`domain`), `URL` (`url`), `Hash` (`hash`, default) | — | `ioc_type`. Changes the placeholder: `198.51.100.42`, `malicious.example.invalid`, `https://example.invalid/payload.bin`, or `44d88612fea8a8f36de82e1278abb02f (MD5 / SHA-1 / SHA-256)`. |
| `Classification` (`#ioc-tlp`) | Select with a colour dot | The deployment's markings; the unrestricted one is the default | — | `classification`. A marking that Gantry keeps away from outside services shows a red banner. |
| `Indicator` (`#ioc-value`) | Text (monospace) | Empty | Blank: toast `Enter an IP, domain, URL, or file hash to look up.` Server rules are listed below the table. | `value`, trimmed. |
| `Look up` | Submit button, disabled while running | — | — | `POST /api/v4/intel/ioc` (`AuthUser`), JSON `{ ioc_type, value, classification }`. A verdict of `blocked_tlp` shows the info toast `Nothing marked {marking} is sent to outside services. The local badlist has no match.`. Failure toast: the server message, or `IOC reputation lookup failed`. |

Server-side IOC validation, in `validate_and_normalize_ioc`:

- value must be non-empty, 2,048 characters or fewer, and free of control characters, otherwise `IOC value must be non-empty, <= 2048 characters, and contain no control characters`;
- `ip` must parse as an IPv4 or IPv6 address, otherwise `Invalid IP address IOC '{v}'`;
- `domain` has its trailing dot removed and is lowercased. It must not contain `/`, `?`, `#` or whitespace, otherwise `Invalid domain IOC '{v}'`;
- `url` is accepted as is;
- `hash` must be 32, 40 or 64 hex characters, otherwise `Invalid hash IOC '{v}'; expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex characters`.

## User flows

### Flow: try a file

1. Open `Gatekeeper`. The `Profiles` tab is selected.
2. Under **Try a file**, choose the profile in the `Profile` select.
3. Choose an input:
   - **Paste:** keep `Paste text`, optionally click a sample (`Clean CSV`, `Formula + PII CSV`, `Spoofed .pdf`), and edit `Filename` and the textarea.
   - **Upload:** click `Upload file`, then `Select file`, and pick a file.
4. Click `Check file`. The button reads `Checking…` and any previous result is cleared.
5. **On success** the verdict banner and the table of checks appear, along with a toast:
   - Allow: success toast `Gatekeeper ALLOWED "{file}" under "{profile}"`;
   - Sanitize: success toast `Gatekeeper SANITIZED "{file}" — safe output ready`;
   - Quarantine: info toast `Gatekeeper QUARANTINED "{file}" for analyst review`;
   - Block: error toast `Gatekeeper BLOCKED "{file}"`.

   The verdict is the most severe action reached by any stage, ranked allow < sanitize < quarantine < block. Each stage `detail` explains what happened. Examples: "Threat score {n} meets/exceeds profile threshold {cap}", "Proactive DLP blocked {n} sensitive match(es) under policy '{p}'", "Encrypted archive or password-protected document quarantined".
6. If the verdict is Allow or Sanitize and output bytes were returned, click `Download clean output` or `Download redacted output`.
7. **Failure paths:** the red banner and an error toast show the server message.
   - No file selected (upload mode): toast `Select a file to evaluate through the Gatekeeper pipeline.` No request is sent.
   - Blank paste: toast `Paste sample text or switch to file upload.` No request is sent.
   - Profile not found, for example deleted, or a fallback name shown while the profile list failed to load: 404 `Gatekeeper profile '{name}' not found`. Evaluation fails closed.
   - The profile references a missing policy: 404 `CDR policy '{name}' not found` or `DLP policy '{name}' not found`.
   - Empty upload: 400 `Gatekeeper evaluate payload cannot be empty`.
   - Payload above `max_file_size` (100 MiB by default): 413 `Payload size {n} bytes exceeds maximum allowed {max} bytes`.
      - Classification not accessible to the user: 403. The console sends no classification, so the system's unrestricted marking is used.
   - Network failure: the browser error text, or `Network error — unable to reach Gantry server`.
   - Server error: `Internal server error` (the server hides details for 5xx responses).

### Flow: create a Gatekeeper profile (admin)

1. On the `Profiles` tab, click `New profile`. The editor opens below the table with the defaults listed in [Inline profile editor](#profiles-tab-inline-profile-editor-admin-only).
2. Enter a `Profile name` (lowercase letters, digits, `-` or `_`, starting with a letter or digit, up to 64 characters).
3. Set `Channel`, `Max threat score` (a multiple of 50 from 0 to 5000), `On threat action`, `Description`, `DLP mode`, `DLP policy`, `CDR policy`, `CVE severity gate` and `Encrypted archives`, and tick or untick the four checkboxes.
4. Click `Save profile`.
5. **On success:** toast `Saved Gatekeeper profile "{name}"`. The editor closes, the table refreshes, and the new profile is selected under **Try a file**.
6. **Failure paths:**
   - Empty name: the browser's native "required" prompt.
   - Invalid name: toast `Profile name must use lowercase letters, digits, hyphens, or underscores.`
   - Score out of range or not a multiple of 50: the browser's native number validation prompt.
   - Not an admin (for example, admin rights revoked mid-session): toast `Administrator privileges required`.
   - Server validation: toast with the server message, for example `max_threat_score must be >= 0`.

   Saving an existing name overwrites that profile. The UI does not warn about this, because the name field is editable only in create mode.
7. Optional: try a file with the new profile.

### Flow: edit a Gatekeeper profile (admin)

1. Click `Edit` in a row, built-ins included. The editor opens with the name locked.
2. Change fields and click `Save profile`. Feedback is the same as when creating.
3. Clearing `Channel` does not clear the stored value: the server keeps the previous one. Clearing `Description` stores an empty description.
4. A built-in profile stays built-in when it is edited.

### Flow: delete a Gatekeeper profile (admin)

1. Click `Delete` in the row of a custom profile. The button is not shown for built-ins or `default`.
2. Select **Delete profile** to confirm.
3. **On success:** toast `Deleted Gatekeeper profile "{name}"`. The table refreshes. If the profile was selected under **Try a file**, that switches to the first remaining profile.
4. **Failure paths:**
   - Not an admin: `Administrator privileges required`.
   - Attempting to delete `default` through the API: 400 `cannot delete built-in 'default' Gatekeeper profile`.

   The server reports success with `deleted: false` when the name does not exist. The UI still shows the success toast in that case.
5. Notes:
   - The server does not check whether other features, such as transfers or external shares, still reference the profile.
   - Built-in profiles other than `default` can be deleted through the API but not from the UI. They are re-inserted at the next server start.

### Flow: run a DLP scan, with or without redaction

1. Open the `Sensitive data` tab.
2. Under **Look for sensitive data**, choose a policy in `Policy` (the default selection is `default`).
3. Tick or untick `Black out what is found`.
4. Provide input:
   - **Paste:** keep `Paste text`, optionally click `Load sample`, and set `Filename`.
   - **Upload:** click `Upload file`, then `Choose file`.
5. Click `Scan`. The button reads `Scanning…`, and the previous result is cleared.
6. **On success** one toast appears:
   - blocked: error `DLP blocked "{file}" ({n} sensitive match(es))`;
   - redacted: success `DLP redacted {n} sensitive match(es) inline`;
   - matches but no redaction: info `DLP detected {n} sensitive match(es) (masked preview only)`;
   - no matches: success `No sensitive DLP patterns detected in "{file}"`.

   Below, it says how much was found, with a table of the findings.
7. If redacted output exists, click `Show result` to view it inline (UTF-8 text of 16 KiB or less only), or `Download` to save it.
8. **Failure paths:**
   - Missing input: toast `Select a file to scan with Proactive DLP.` or `Enter text to scan or upload a file.`
   - Unknown policy: 404 `DLP policy '{name}' not found`.
   - Empty payload: 400 `DLP scan payload cannot be empty`.
   - Payload too large: 413 `Payload size {n} bytes exceeds maximum allowed {max} bytes`.
   - Stored policy that cannot be parsed: 500, shown as `Internal server error`.

### Flow: assess an SBOM and export CycloneDX

1. Open the `Vulnerabilities` tab.
2. Choose an input:
   - **Upload (default):** drag a file onto the drop zone, or click `Select file`.
   - **Paste:** click `Paste manifest`, pick a sample or paste content, and set `Filename` to match the format.
3. Click `Check file`.
4. **On success:** toast `Extracted {n} component(s) and matched {m} CVE(s)`. The `Vulnerabilities` and `Packages` tables appear.
5. Optionally type in the filter of `Packages` to narrow the list.
6. Click `Download as CycloneDX` to download `sbom.cdx.json`.
7. **Failure paths:**
   - Missing input: toast `Drop or select a lockfile, archive, or PE binary to assess.` or `Paste manifest content or switch to file upload.`
   - Empty payload: 400 `SBOM assess payload cannot be empty`.
   - Too large: 413.
   - Server task failure: `Internal server error`.

   An unrecognised format returns an empty report, with no error raised.

### Flow: check MetaDefender Cloud quota

1. Open the `Threat feeds` tab. The status loads automatically.
2. Read the result:
   - **No API key configured** (`GANTRY_METADEFENDER_API_KEY` / `GANTRY_METADEFENDER_APIKEY` unset): the panel is not shown. Everything else on the page runs locally without external requests.
   - **Configured, admin:** a live probe runs. Results are cached for 60 seconds, and failures for 15 seconds. The panel shows `Connected` with the tier, optional `Private scan`, and the five quota bars. On failure it shows `Unreachable` with an amber banner that has the error.
   - **Configured, non-admin:** the cached snapshot is shown if there is one. Error text in it is replaced with "MetaDefender status check failed". Without a cache entry, the server returns a placeholder (`reachable: false`, `license_type: "unknown"`, zero quotas). The panel then shows `Configured` and `Tier: unknown` with empty bars, even if the service is healthy.
3. Click `Check` to refresh. For non-admins this never triggers a live probe.
4. **Failure path:** if the request itself fails, the panel shows "MetaDefender Cloud does not answer: {error}".

### Flow: import a threat feed (admin)

1. Open the `Threat feeds` tab. Non-admins see "Only administrators can import feeds." in place of the form and cannot continue.
2. Choose a `Format`. `Source` resets to that format's default.
3. Optionally change `Source`.
4. Paste the feed into `Content`, or click `Load from file` (toast `Loaded "{name}" ({size}) into feed importer`).
5. Click `Import feed`.
6. On success, the toast and the result appear:
   - MalwareBazaar, ThreatFox and STIX 2 entries are merged into the local badlist;
   - YARA rules are merged into the signature store;
   - OSV bundles are only validated. Import counts are reported, and the bundle must be placed at `GANTRY_OSV_BUNDLE_PATH` to persist.

   Up to 5,000 entries are imported by default (`max_entries` is clamped to 1–10,000; the UI cannot set it). Up to 50 error lines are kept. Re-imports keep existing disabled or expiry state, the higher classification, and signature status and statistics.
7. Failure paths (shown in the red error box and an error toast):
   - Blank payload (client side): toast `Paste feed content or upload a feed file before importing.`
   - Not an admin: 403 `Administrator privileges required`.
   - Empty `data` (server side): 400 `Threat feed 'data' payload cannot be empty`.
   - Invalid OSV bundle: success response with 1 skipped and the error `invalid OSV advisory bundle: …`.

### Flow: look up IOC reputation

1. Open the `Threat feeds` tab.
2. Under **Look up an indicator**, choose a `Kind`: `IP`, `Domain`, `URL` or `Hash`.
3. Choose a `Classification`. One that Gantry keeps away from outside services shows a banner.
4. Enter the `Indicator` and click `Look up`.
5. The server resolves the lookup in this order:
   1. **Local badlist.** A match the user can access returns verdict `malicious`, provider `local_badlist`, the number of sources as detections, and the source reasons as categories.
   2. **Guardrail.** If the classification is restricted for egress (TLP:RED, TLP:AMBER+STRICT, `PROTECTED` and above, or a marking with caveats or groups), the server stops here with verdict `blocked_tlp` and provider `tlp_guardrail`. Nothing has been sent anywhere. The UI shows `Blocked Tlp` and the info toast.
   3. If a matching local badlist entry, or a stored file with the same hash, carries a restricted classification, the server returns `unknown` / `local_badlist` and makes no outbound call.
   4. **Local intel cache.**
   5. **Enabled OpenCTI/MISP TIP connectors** with live lookup turned on.
   6. **MetaDefender Cloud**, if configured. This step is limited to 30 lookups per minute per user.
   7. **Fallback:** verdict `unknown`, provider `local_badlist`, and none of 1 source knows it.
6. **Failure paths:**
   - Blank value (client side): toast `Enter an IP, domain, URL, or file hash to look up.`
   - Validation errors (400): see [Threat feeds tab: controls](#threat-feeds-tab-controls).
   - Rate limit: 429 `External threat intelligence lookup rate limit exceeded; retry later`.
   - MetaDefender failure: 500, shown as `Internal server error`.

## States and errors

**Loading**

- Profiles: "Loading profiles..." with a spinner, only while the list is empty. `Refresh` spins during reloads.
- DLP policies: "Loading DLP policies..." while the list is empty.
- Action buttons switch to `Checking…`, `Scanning…` or `Importing…` and are disabled while running. `Look up` and `Save profile` show a spinner only.

**Empty states**

- Profiles: "No profiles returned by the server." The `Profile` select then falls back to the four built-in names.
- DLP policies: no message. The table is just empty, and the `Policy` select falls back to `default`, `strict`, `redact`.
- Sensitive data: "Nothing found".
- Vulnerabilities: "None of the packages has a known vulnerability."
- Packages filter: "No components match your filter."

**Errors**

- `apiRequest` throws the envelope's `api_error_message` (or `Request failed ({code})`). For responses that are not JSON it throws `HTTP {status} {statusText}`, and for fetch failures `Network error — unable to reach Gantry server` or the browser's message. The server hides details for 5xx responses as `Internal server error`.
- `Check file`, `Scan`, `Import feed` and `Look up` show the error twice: in an inline red box and as an error toast.
- A failure to load the profiles is silent: the previous data or the fallback names stay visible. For the DLP policies, the panel says so.
- Toasts disappear after 4.5 seconds.

**Permission denied**

- Non-admins never see `New profile`, `New policy`, `Edit`, `Delete` or `Reset`, the threat intelligence platforms, or the feed import form. The feed panel says that only administrators can import feeds.
- If an admin-only call is made without admin rights, the toast or inline error reads `Administrator privileges required`.
- Unauthenticated requests return 401 `Authentication required`. This page has no handling of its own for 401 beyond showing the message.

**State lifetime**

- Inputs, results and selections inside a tab are lost when you switch tabs. Profiles and DLP policies are the exception.
- The MetaDefender status reloads every time the `Threat feeds` tab is opened.

## Related API endpoints

| Method | Path | Auth | Used by |
| --- | --- | --- | --- |
| GET | `/api/v4/gatekeeper/profile` | `AuthUser` | Profiles table, `Profile` select |
| PUT | `/api/v4/gatekeeper/profile/{name}` | `AdminUser` | `Save profile` |
| DELETE | `/api/v4/gatekeeper/profile/{name}` | `AdminUser` | `Delete` |
| GET | `/api/v4/gatekeeper/profile/{name}` | `AuthUser` | Not used by this page |
| POST | `/api/v4/gatekeeper/evaluate` | `AuthUser` | `Check file` (body limit 100 MiB) |
| GET | `/api/v4/dlp/policy` | `AuthUser` | DLP policies table and select |
| PUT / DELETE | `/api/v4/dlp/policy/{name}` | `AdminUser` | **New policy**, **Edit**, **Reset**, **Delete** |
| GET / POST | `/api/v4/intel/tip` | `AdminUser` | List, **Add platform**, **Edit** |
| DELETE | `/api/v4/intel/tip/{id}` | `AdminUser` | **Delete** |
| POST | `/api/v4/intel/tip/{id}/test`, `/sync` | `AdminUser` | **Test**, **Sync** |
| POST | `/api/v4/dlp/scan` | `AuthUser` | `Scan` |
| POST | `/api/v4/sbom/assess` | `AuthUser` | `Check file` (Vulnerabilities) |
| POST | `/api/v4/feeds/import` | `AdminUser` | `Import feed` (payload in `data`; `content` accepted as an alias) |
| GET | `/api/v4/intel/metadefender/status` | `CallerAuth` | MetaDefender Cloud panel, `Check` |
| POST | `/api/v4/intel/ioc` | `AuthUser` | `Look up` |
