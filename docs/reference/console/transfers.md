# Transfers

> Derived from `frontend/src/pages/TransfersPage.tsx`, `frontend/src/api/client.ts`, `frontend/src/context/AuthContext.tsx`, `frontend/src/context/ToastContext.tsx`, `frontend/src/lib/format.ts`, `frontend/src/App.tsx`, `frontend/src/components/Layout.tsx`, `crates/gantry-server/src/routes/transfers.rs`, `crates/gantry-server/src/routes/mod.rs`, `crates/gantry-server/src/routes/gatekeeper.rs`, `crates/gantry-server/src/auth.rs`, `crates/gantry-server/src/state.rs`, `crates/gantry-core/src/directional.rs` and `crates/gantry-models/src/transfer.rs`.

![Transfers page](../../assets/screenshots/09-transfers.png)

## Purpose and access

The Transfers page (`/transfers`) is where you move files between security domains under a transfer policy, review transfers held in quarantine, create tokenised external share links and dropboxes, enrol your own TOTP two-factor authentication, and (as an administrator) configure watched-folder connectors and single sign-on.

- **Navigation:** left sidebar, group **Sanitize & transfer**, item **Transfers**.
- **Router gating:** none. Any signed-in user can open the page (`App.tsx` registers `transfers` inside the authenticated layout with no admin check). Unauthenticated visitors see the login page.
- **Address:** `/transfers?id=<transfer ID>` opens the **Quarantine** tab with that transfer selected, however old it is. `/transfers?tab=identity` opens **Folders & identity**.
- **Page header:** "Transfers".

Access is decided per action, partly by the UI and finally by the backend. The backend extractors are:

- `AuthUser` / `CallerAuth`: any signed-in user (session cookie or API key).
- `AdminUser`: `user.is_admin` must be true, otherwise `403 "Administrator privileges required"`. With an API key the key also needs the `E` ACL (`"API key lacks required 'E' (extended/admin) ACL"`).
- "Effective admin" (`CallerAuth::is_effective_admin()`): `is_admin`, and, for API keys, the `E` ACL.
- "Can approve": effective admin, or an explicit `approver` role (case-insensitive).
- "Can audit": effective admin, or an explicit `auditor` role.

| Capability | Who | Enforced by |
| --- | --- | --- |
| View the page and all four tabs | Any signed-in user | Router |
| List transfer policies | Any signed-in user (non-admins get `decryption_passwords`, `dirty_words` and `blocked_caveats` emptied) | `CallerAuth` |
| Submit a transfer | Any signed-in user, but source classification must be within the user's clearance | `AuthUser` + clearance check |
| See quarantine items | Approvers, auditors and admins see every item within their clearance; everyone else sees only items they submitted. Items above the caller's clearance (source or target) are hidden. | `list_quarantine` filter |
| Approve, remediate or reject a quarantined transfer | Approver or admin who is not the submitter or sponsor | UI does not show the controls to others; backend returns 403 |
| Use the urgent override on a review | Effective admin only, and only if the transfer policy allows it | UI shows the checkbox to admins only; backend returns 403 |
| Download a released file | Submitter, approver, auditor or admin, within clearance | Backend |
| Create a write-only dropbox | Any signed-in user (non-admins limited to 50 active shares) | Backend |
| Create a read-only or read/write share | Approver or admin (API keys also need `R`) | Backend only (UI does not gate it) |
| List shares | Admins and auditors see all shares within clearance; others see only shares they created | Backend |
| Revoke a share | Share creator or admin | Backend only |
| TOTP enrol / verify / disable | The signed-in user for their own account; interactive session only (API keys rejected) | Backend |
| Watched folders, single sign-on providers | Admin | UI hides the panels for non-admins; backend `AdminUser` |

## Layout

Top to bottom:

1. Page header ("Transfers").
2. Tab bar (`role="tablist"`, label "Transfers workbench tabs"). Four tabs in this order; the page opens on **Quarantine**, unless the address says otherwise:

   | Tab label | Counter badge |
   | --- | --- |
   | `Quarantine` | Number of loaded items with status `pending_review` (hidden when 0) |
   | `Policies & submit` | Number of transfer policies loaded (hidden when 0) |
   | `External shares` | Number of loaded shares that are not revoked and not past `expires_at` (hidden when 0; shares that are used up are still counted) |
   | `Folders & identity` | None |

3. Page load-error banner (only when a page-level load fails), with a **Retry** button.
4. The active tab's panel.

On first render the page loads, in parallel and regardless of the active tab: the transfers, the transfer policies, the external shares and the Gatekeeper profiles. Folders & identity data loads only when that tab is opened.

### Quarantine tab

1. **Filter bar:** six status filter buttons, each with a count unless it is 0; a text filter box; a **Refresh** button.
2. Two-column split (stacked below the `xl` breakpoint):
   - Left (7/12): the list of transfers. Those that wait for a decision come first, then the newest. Each row shows:
     - Line 1: filename, status, and `Urgent` when the transfer was marked urgent.
     - Line 2: `source_domain → target_domain`, the marking (`classification → target_classification`, or one of them if they are the same), and `from <username>` (`from you` when you are the submitter).
     - Line 3, only while it waits for a decision: why it is held, in words, and `Expires <relative time>` (when set).
     - A **Download** button on rows with status `approved_released`.
     - Below the list, when there are more: **Load older transfers**, and "Filters and counts cover the transfers loaded so far."
   - Right (5/12, sticky): the selected transfer.

Status labels: `pending_review` → "Pending review"; `approved_released` → "Released"; `rejected` → "Rejected"; `remediated` → "Remediated"; `expired` → "Expired".

Why a transfer is held, in the list (`lib/holdReasons.ts`):

| Code | Words |
| --- | --- |
| `high_to_low_release` | Goes to a lower marking |
| `threat_score_exceeded` | May be malicious |
| `dlp_violation` | Has sensitive data |
| `cdr_disallowed` | Could not be cleaned |
| `encrypted_archive` | Locked with a password |
| `unsupported_file_type` | Unknown kind of file |
| `type_mismatch` | Not what its name says |
| `cve_gate_blocked` | Has a known vulnerability |
| `directional_blocked` | Direction not allowed |
| `manual_hold` | Needs approval |
| `marking_mismatch` | The marking does not fit |
| `mip_label_mismatch` | The Purview label does not fit |
| `rms_protected` | Protected by rights management |
| `dirty_word_match` | Has a word on the list |
| `caveat_blocked` | Has a caveat that is not allowed |
| `structured_data_invalid` | Data does not fit its schema |

The panel on the right shows, for the selected transfer:

- Filename.
- A details list: `Submitter`, `Direction`, `Domains`, `Marking` (`source → target`), `Policy`, `Gatekeeper profile`, `Transfer ID` (`tx-…`), `SHA-256` (first 16 characters, full hash on hover), and, if there are any, `Purpose` and `Kept until` (absolute timestamp).
- **Why it is held** (when there are reasons): the reason details as a bullet list, or the words from the table above if there are no details. For non-admin submitters the backend replaces any dirty-word detail with "File matched one or more restricted policy keywords (details restricted to administrators)".
- For `pending_review` items: who may decide (see [States and errors](#states-and-errors)). For reviewers, what leaves if they approve ("If you approve it, the cleaned copy leaves", with its new name if that changes, or "It was not cleaned. If you approve it, the file leaves as it was sent."), **Look at the content**, **Reason for your decision**, how many approvals are needed and who has approved, if it is more than one, **Urgent override** (administrators), and the three decision buttons.
- **Look at the content**, for reviewers: opens the text of the file as it would leave. Markings, sensitive data, and (for administrators) words that the policy names are highlighted, and a click on one in the list goes to the next place. Next to the text are the security labels, what the file hides or hid before it was cleaned, orders for an AI, and what the text does not have. Cleaned pictures are shown. Each look is written to the audit log.
- For every other status: the status, who decided and when (`Released by <name>, <timestamp>`), for each reviewer when they read the content to the end or "decided without a record of reading the content", "Released with an urgent override" when that is so, and the reason that was given. The name, time and reason are from the last entry in the item's `approvals` list.

`Direction` is in words: `low_to_high` and `one_way_low_to_high` → "To higher"; `high_to_low` → "To lower"; `lateral` → "Same level"; `bi_directional` → "Both ways"; `external_ingress` → "From outside"; `external_egress` → "To outside".

Selection: clicking a row or its filename selects it. If nothing is selected, or the selected ID is not in the loaded list, the panel shows the first item in the current filtered list.

### Policies & submit tab

1. **Transfer policies** panel: header with **Refresh**, and **New policy** for administrators. Built-in policies are listed first (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`), then custom policies by name.

   | Column | Content |
   | --- | --- |
   | `Name` | Policy name, with the description as its tooltip |
   | `Domains` | `<source> → <target>`, with `Any` for one that the policy does not name |
   | `May go to` | The directions that the policy allows, for example `Higher, same classification`, or `Nothing may go`, followed by `, up to <max_target_classification>` if there is a limit |
   | `Before release` | What the policy asks for, if anything: approval to go lower, approval to go higher, `<n> approvers`, cleaned, no sensitive data. Below it, in a line that starts with `Weak:`, what it leaves out. |
   | Actions (no visible heading, administrators only) | **Reset** (built-in) or **Delete** (others), and **Edit** |

2. **Send a file** form. After a file was sent, the outcome is next to it.

**New policy** and **Edit** open a form for a policy:

| Part of the form | Settings (field of the API) |
| :--- | :--- |
| Name and description | Name (only when it is made; it starts as a copy of another policy), description, **Source domain** and **Target domain**, which the form **Send a file** suggests |
| **Which way files may go** | Higher, lower, same classification (`allow_low_to_high`, `allow_high_to_low`, `allow_lateral`), and the highest classification of the destination (`max_target_classification`) |
| **Approval** | Whether files that go down or up need approval, how many people have to approve (`required_approvals`, 1 to 10), whether they have to look at the content first (`require_look_before_approval`), and **Administrators may release files against this policy** (`allow_urgent_override`) |
| **What has to be true of a file** | It was cleaned (`require_cdr_before_release`), has no sensitive data (`require_dlp_clean`), and is not marked too high (`enforce_content_marking_match`) |
| **What holds a file for review** | Words and phrases (`dirty_words`), caveats (`blocked_caveats`), and files that Purview encrypted (`rms_encrypted_policy`) |
| **Security labels** | Which marking a label of Microsoft Purview (by name or ID) or STANAG 4774 (such as `NATO RESTRICTED`) stands for (`mip_label_map`). See [Security labels](../../SECURITY_LABELS.md) |
| **Locked files** | Passwords to try (`decryption_passwords`); shown only after **Show and change** |

Changes also count for transfers that are waiting for approval. The built-in `one-way-low-to-high` cannot be opened for the other direction.

### External shares tab

1. **Link for `<entity>`** banner (only after a successful create, until dismissed).
2. Two-column split:
   - Left (5/12): **Create share** form.
   - Right (7/12): **External shares** list with filter buttons **All**, **Active**, **Revoked** and an icon-only refresh button (accessible label "Refresh external shares").

Each share row shows:

- Entity name, folder label, and in priority order `Revoked`, `Expired` (now past `expires_at`) or `Used up` (`use_count >= max_uses`). Nothing for a share that still works.
- What they can do (`Can send files`, `Can download a file` or `Can send and download`), `Used <count> of <max> times` (without `of <max>` when the share has no limit), `Expires <timestamp>`, and `With a passphrase` (if set).
- **Revoke** button (on every share that is not revoked, including expired ones and those that are used up).
- **Files they sent** when the external party has sent any: filename, size and the Gatekeeper action, with the SHA-256 as its tooltip.
- Below the list, when there are more: **Load more shares**.

### Folders & identity tab

Three stacked sections, preceded by a section error banner when any load fails:

1. **Two-factor authentication**. Available to every user.
2. **Watched folders**. Admin only. Left (7/12): the result of the last run (after **Run now**), then the connector list. Right (5/12): the **Add watched folder** / **Edit `<id>`** form.
3. **Single sign-on**. Admin only. The list of providers, then the **Configure OIDC provider** form.

## Controls

All API calls go through `apiRequest` (same-origin cookies, `X-XSRF-TOKEN` header from the `XSRF-TOKEN` cookie). Error toasts show the backend's `api_error_message` verbatim. Toasts disappear after 4.5 seconds; at most five are shown at once.

### Page level

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| Tab buttons | Tabs | `Quarantine` (default), `Policies & submit`, `External shares`, `Folders & identity` | — | Switches panel. The address does not change with it. |
| **Retry** (load-error banner) | Button | — | — | Re-runs `GET /api/v4/transfer/quarantine`, `GET /api/v4/transfer/policy`, `GET /api/v4/shares`. Does not reload Gatekeeper profiles. |
| (implicit) Gatekeeper profile list | Data load | Fallback list if the call fails or returns nothing: `default`, `zero-trust`, `email-gateway`, `kiosk` | — | `GET /api/v4/gatekeeper/profile` (`AuthUser`) |
| (implicit) Classification options | Data | Built from `user.classification_definition.levels` sorted by level (name, else short name). Default is the definition's `unrestricted` value, else the first level. If the definition has no levels: `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`. | — | From `/api/v4/user/whoami/` via `AuthContext` |

### Quarantine tab

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| Status filter | Button group | `All` (default), `Pending review`, `Released`, `Rejected`, `Remediated`, `Expired`; each shows a count of loaded items, unless it is 0 | — | Client-side filter only |
| Filter box | Text, placeholder "Name, submitter, or domain" | Empty | — | Case-insensitive substring match on filename, transfer ID, submitter, source domain, target domain and reason codes. Client-side. |
| **Refresh** | Button | Disabled and spinning while loading | — | `GET /api/v4/transfer/quarantine` twice: everything that waits for a decision (`status=pending_review&limit=500`), and the newest transfers, as many as were shown (at first `limit=100`) |
| **Load older transfers** | Button | Only when there are more | "Could not load older transfers (<reason>). Try again." | `GET /api/v4/transfer/quarantine?offset=<n>` |
| Row | Clickable row | — | — | Shows the transfer in the panel on the right |
| **Download** (row) | Button | Only on `approved_released` rows | — | `GET /api/v4/transfer/quarantine/{id}/download`; saves under the name that the file left with |
| **Look at the content** | Button | Reviewers only | — | Opens the text of the file. Next to it: "You read it to the end.", or "The policy asks for this before you approve." |
| **Reason for your decision** | Textarea (3 rows), only shown to those who may decide | Empty; cleared when you select a different item | Required. UI: "Provide an audit justification before recording a review decision." Backend: `400 "Review justification must not be empty"`. | Sent as `justification` (trimmed) |
| **Urgent override** | Checkbox; only shown to administrators; "Releases the file even if checks failed, if the policy allows that. The audit log is flagged for a security officer." | Unchecked; cleared on item change | Backend: non-admins get `403 "Only an administrator with extended (E) privileges may use urgent_override"` for any action; on approve, `403 "Policy '<name>' does not permit urgent_override"` if the policy forbids it. | Sent as `urgent_override` |
| **Approve and release** | Primary button | — | Shown only when the item is `pending_review`, you are admin or have the `approver` role, and you are neither submitter nor sponsor | `POST /api/v4/transfer/quarantine/{id}/review` body `{"action":"approve","justification":…,"urgent_override":…}` |
| **Mark remediated** | Secondary button | — | Same as above | Same endpoint, `"action":"remediate"` → status `remediated` |
| **Reject** | Danger button | — | Same as above | Same endpoint, `"action":"reject"` → status `rejected` |

Every decision asks first. **Approve and release** says which file goes where, and whether this releases it (**Release this file?**) or more approvals are needed (**Record your approval?**). **Reject** and **Mark remediated** say that the held copy is deleted.

### Policies & submit tab

**Transfer policies panel**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/transfer/policy` |
| **New policy**, **Edit** | Buttons, administrators only | — | See the form above | `PUT /api/v4/transfer/policy/{name}` |
| **Reset** / **Delete** | Button per policy, administrators only | Asks first | — | `DELETE /api/v4/transfer/policy/{name}` |

**Send a file form**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **File** mode | Two-button toggle | `Upload file` (default), `Paste text` | — | Switches the input below |
| **Choose file** | Button opening a hidden file input | Single file. Shows "No file selected" or `"<name> (<size>)"`. | In upload mode: "Select a file to transfer or switch to text paste mode." if none. Backend: empty → `400 "Transfer payload cannot be empty"`; larger than the engine's `max_file_size` → `413`; request body limit is 100 MiB. | Sent as multipart part `bin` |
| Samples | Buttons (paste mode) | `Clean Briefing` (`briefing-summary.txt`), `DLP Sensitive Draft` (`entity-export.csv`, contains test e-mail, AWS key and SSN-style values), `Spoofed PDF Payload` (`clearance-form.pdf`, HTML with a script tag) | — | Fills filename and content |
| Filename (paste) | Text, placeholder "briefing.txt" | `briefing-summary.txt` | Blank → `transfer-payload.txt`. Backend keeps the last path segment, strips control characters, caps at 255 bytes. | Sent as `filename` field and as the `bin` part name |
| Text (paste) | Textarea | Clean Briefing sample text | Blank: "Enter text content to submit." | Sent as the `bin` part |
| **Transfer policy** | Select | Policies from the API. Default `one-way-low-to-high` (or the first loaded policy if that name is absent). | Backend: unknown name → `404 "Directional policy '<name>' not found"` | `policy`. If the policy has domains, they are filled in under **From** and **To**. |
| **Gatekeeper profile** | Select | Loaded profiles (or fallback list). Default `default`. | Backend: unknown → `404 "Gatekeeper profile '<name>' not found"` | `profile` |
| **From** | Text | `unclassified-net` | Blank → `low-domain` | `source_domain`. A free-text label; direction is decided from classifications, not domains. |
| **To** | Text | `secret-enclave` | Blank → `high-domain` | `target_domain` |
| **File password (optional)** | Password field with **Show**/**Hide** button | Empty | Trimmed; sent only if non-empty | Sent both as the `password` form field and the `x-file-password` header (the header wins). Up to 8 passwords (this one plus the policy's) of ≤ 256 characters are tried. |
| **Marking of the file** | Select | Classification options; default the unrestricted level | Backend normalises it and checks it against your clearance (`400 "Invalid classification: …"` or `403 "Insufficient classification clearance"`). If the same file is already in Gantry, the source classification is raised to the stored file's classification; failures return `403 "Transfer rejected: insufficient classification clearance for artifact"` or `403 "Transfer rejected: artifact classification is incompatible with requested source classification"`. | `classification` |
| **Marking where it goes** | Select | Same options and default | Backend: `400 "Invalid target_classification: …"` | `target_classification` |
| **Why the file is needed** | Text | `Cross-domain operational exchange` | Sent only if non-empty | `retention_purpose` |
| **Urgent** | Checkbox | Unchecked | — | `urgent` = `true`/`false`. `true` always holds the transfer in quarantine with reason `manual_hold` ("Urgent transfer flagged for expedited human review"). |
| **Idempotency key** (under **For programs**) | Text | Empty | Backend: max 128 characters (`400 "Idempotency-Key must be at most 128 characters"`), ASCII (`400 "Idempotency-Key header must be valid ASCII"`), no control characters | Sent as the `Idempotency-Key` header. Keys are scoped per user and cached for 24 hours. |
| **UUID** (under **For programs**) | Button (title "Generate UUID Idempotency-Key") | — | — | Fills the key with `crypto.randomUUID()` (fallback `tx-<time>-<random>`) |
| **Callback URL** (under **For programs**) | Text | Empty | Backend requires `https://`, no embedded credentials, no trailing-dot host, not `localhost`/`*.local`/`*.internal`/metadata hosts, not a non-global IP, and the host must be listed in `GANTRY_CALLBACK_ALLOWED_HOSTS` (callbacks are refused if that variable is unset). Failure: `403 "Transfer callback_url rejected: <reason>"`. | `callback_url`. For `high_to_low` transfers no callback is sent at submit time, only after the final review. |
| **Send file** | Submit button | Disabled and spinning while submitting | See above | `POST /api/v4/transfer/submit` (multipart) |

The form does not expose `retention_days`, `urgent_justification` or `run_scan`, which the API accepts. Because `retention_days` is never sent, transfers submitted from this form have no retention expiry (`expires_at` is empty).

**Outcome** (after a file was sent)

| Element | Content |
| --- | --- |
| Verdict banner | **Released** (green), **Held for review** (amber) or **Blocked** (red), then the filename. "It was sent before. This is the decision from then." when the backend replayed a cached result. |
| **Open transfer** | Shown when the transfer was held or blocked. Switches to the Quarantine tab with that item selected. |
| `Threat score` | The score |
| `Sensitive data` | `None found`, or `<n> found`, followed by `and blacked out` if it was redacted |
| `Cleaned` | `Yes` or `No` |
| `Vulnerabilities` | How many. Only shown when there are any. |
| **Why it is held** | Union of transfer reason details, transfer reason codes, directional reasons and Gatekeeper blocked reasons |
| **Checks** | One row per Gatekeeper stage: stage name (`True type`, `Malware scan`, `Proactive dlp`, `Deep cdr`, `Vuln sbom`), detail, and status (`Pass`, `Sanitized`, `Redacted`, `Warn`, `Blocked`, `Quarantined`, `Skipped`) |
| **Download cleaned file** | Shown when the response contains `clean_base64` (only for released transfers that produced CDR output or were decrypted). Saves the decoded bytes under the name that the file left with. Not available on an idempotent replay because cached responses never store file bytes. |

How the outcome is derived: `released` if the backend says `released: true`; `quarantined` if the stored item's status is `pending_review`; otherwise `blocked` (in practice, status `rejected`, which the backend sets when content inspection recommends a block).

### External shares tab

**Create share form**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Who it is for** | Text, HTML `required` | Empty | Browser blocks empty submit; whitespace-only: "Enter an external entity name (e.g. "ACME Regulated Entity")." Backend: 1–128 characters (`400 "entity_name must be between 1 and 128 characters"`). | `entity_name` |
| **Title (optional)** | Text | Empty | Blank → `"<entity name> Dropbox"` | `folder_label` |
| **They can** | Select | `send files` (`write_only`, default), `download a file` (`read_only`), `do both` (`read_write`) | Backend: `read_only`/`read_write` need approver or admin (`403 "Approver or administrator role required to create read-capable external shares"`); API keys also need `R` (`403 "API key lacks required 'R' ACL to create read-capable external shares"`) | `mode` |
| **Gatekeeper profile** | Select | Loaded profiles; default `default` | Backend: `404 "Gatekeeper profile '<name>' not found"` | `profile_name` |
| **SHA-256 of the file** (`(optional)` for `do both`) | Text; shown only for `download a file` and `do both` | Empty | Read-only with blank hash: "Read-only Download Shares require a target file SHA-256." Backend: must be 64 hex characters (`400 "Invalid SHA-256 digest: '<value>'"`); for read-capable modes the file must exist (`404 "File '<sha>' not found"`) and be within your clearance. Files above the unrestricted level must have an unexpired, approved `high_to_low` or `external_egress` transfer that you did not submit or sponsor, approved by someone other than its submitter/sponsor, and with a CDR-clean artefact if the policy requires it; otherwise `403 "Classified files must complete an unexpired, human-approved cross-domain/external transfer release satisfying Separation of Duties before being shared externally"`. The share is then bound to the CDR-clean hash and cannot outlive that release. | `file_sha256` (only if non-empty) |
| **Hours until it expires** | Number, min 1, max 8760 | `24` | Browser enforces 1–8760 on submit; non-numeric → 24. Backend clamps to 1–8760. | `expires_in_hours` |
| **How often it can be used** | Number, min 1, max 10000 | `1` | Browser enforces 1–10000; non-numeric → 1 | `max_uses`. The form cannot create an unlimited share. |
| **Passphrase (optional)** | Password field with eye icon (labels "Show passphrase"/"Hide passphrase") | Empty | Trimmed; sent only if non-empty | `passphrase`; stored as an Argon2id hash |
| **Days to keep files** | Number, min 1, max 3650 | `30` | Browser enforces 1–3650; backend clamps | `retention_days` |
| **Why they are kept** | Text | `Regulated entity intake` | Blank → `External entity exchange` | `retention_purpose` |
| **Create share** | Submit button | Disabled and spinning while creating | Backend: non-admins with 50 active shares get `429 "Active external share limit (50) reached; revoke unused shares first"` | `POST /api/v4/shares` (JSON) |

The form does not send `classification` (the backend uses the unrestricted level) or `filename`. After a successful create, **Who it is for**, **Title (optional)**, **SHA-256 of the file** and **Passphrase (optional)** are cleared; the other fields keep their values.

**Link for `<entity>` banner**

"Copy it now. Gantry does not keep it, and cannot show it again."

| Control | Type | Action |
| --- | --- | --- |
| `Token` | Read-only text | Raw token (32 random bytes, base64url). Only shown once; the server keeps a SHA-256 hash. |
| **Copy token** | Button | Copies the token. Toast "Copied one-time share token"; the icon becomes a tick for 2 seconds. |
| `Link` | Read-only text | `<browser origin>/share/<token>` |
| **Copy link** | Button | Copies the link. Toast "Copied public share URL". |
| Dismiss (×) | Icon button, label "Dismiss token banner" | Hides the banner permanently; the token cannot be shown again. |

If the clipboard write fails: "Clipboard write blocked by browser permissions."

**External shares list**

| Control | Type | Options/default | Action/API |
| --- | --- | --- | --- |
| Filter | Buttons | `All` (default), `Active` (not revoked and not expired; shares that are used up are included), `Revoked` (revoked or expired) | Client-side |
| Refresh | Icon button | — | `GET /api/v4/shares` (backend default `limit` 100, maximum 500) |
| **Load more shares** | Button | Only when there are more | `GET /api/v4/shares?offset=<n>` |
| **Revoke** | Danger button per share | Asks first | `DELETE /api/v4/shares/{id}` |

### Folders & identity tab

**Section error banner:** shows the latest load error from this tab with a **Retry** button that reloads the two-factor status and, for admins, connectors and SSO providers.

**Two-factor authentication**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| Status line | Display | `On`, `Enter a code from the app to finish` (status response has `pending: true`), or `Off`; `Remaining recovery codes: <n>`; `Enrolled <timestamp>` when known. People who use single sign-on see "Handled by your identity provider" + `Accepted at this sign-in` or `Not confirmed at this sign-in`, and no buttons | — | `GET /api/v4/auth/mfa/status` when the tab opens |
| **Set up** / **Set up again** | Button, shown when two-factor authentication is not on; reads **Set up again** while it waits for the first code | — | — | With authentication on, toggles the password form below. With `--no-auth`, calls `POST /api/v4/auth/mfa/enroll` with body `{}` directly. |
| **Confirm your current password** + **Generate secret** | Password field and submit button, shown only with authentication on | Empty | UI: blank → "Enter your current password to start MFA enrollment." Backend: API keys rejected; `409` if MFA already enabled; `401 "Invalid current password"`; rate-limited (5 attempts) | `POST /api/v4/auth/mfa/enroll` body `{"current_password":"…"}`. **Cancel** hides the form and clears the password. |
| Base32 secret + **Copy** | Display + button | — | — | Copies the secret; toast "Copied" |
| Provisioning URI + **Copy URI** | Display + button | `otpauth://` URI, issuer `Gantry` | — | Copies; toast "Copied otpauth:// URI" |
| Recovery codes (shown once) + **Copy all codes** | 8 codes + button | — | — | Copies codes one per line; toast "Copied" |
| **2. Verify 6-digit authenticator code** | Text, numeric, max 6, placeholder `000000`; non-digits are stripped as you type | Empty | UI: "Enter the 6 digits that the app shows." Backend: `400 "MFA enrollment has not been started for this user"`, `409 "MFA is already enabled for this account"`, `401 "Invalid TOTP verification code"`, `401 "TOTP code has already been used; wait for the next 30-second window"`, `429 "Too many MFA verification attempts; please wait before retrying"` | — |
| **Verify & activate** | Submit button | — | As above | `POST /api/v4/auth/mfa/verify` body `{"totp_code":"123456"}` |
| **Disable MFA** | Danger button, shown when MFA is enabled or verification is pending | — | — | Toggles the disable form |
| **Confirm disable MFA (enter current 6-digit code or recovery code)** | Text, placeholder "123456". Label reads "Cancel pending enrollment (no code required)" while verification is pending | Empty | UI (MFA enabled): blank → "Enter the 6 digits that the app shows, or a recovery code." Six digits are sent as `totp_code`, anything else as `recovery_code`. Backend (MFA enabled): `401 "Valid totp_code or recovery_code is required to disable MFA"`; `429 "Too many MFA disable attempts; please wait before retrying"` | — |
| **Current password** | Password field, shown only when MFA is enabled and authentication is on | Empty | UI: blank → "Enter your current password to disable MFA." Backend: `401 "Invalid current password"` | Sent as `current_password` |
| **Confirm disable** | Danger submit | — | As above | `POST /api/v4/auth/mfa/disable`. Toast "Two-factor authentication is off." or, for a pending enrolment, "Cancelled." |
| **Cancel** | Button | — | — | Hides the disable form and clears the password |

After a page reload, a pending (unverified) enrolment shows "Enter a code from the app to finish" with the verify form, so you can still finish it. The secret and recovery codes are not shown again; use **Set up again** to issue new ones, or **Disable MFA** to cancel the pending enrolment.

**Watched folders (admin)**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/transfer/connectors` |
| Result of the last run + dismiss (×, "Dismiss sweep result") | Display | `<id> <n> files, <n> released and <n> held`, then `<filename>: <status>. <reason>` per file. Statuses: `Released`, `Quarantined`, `Skipped`, `Error`. | — | Hides the block |
| Connector row | Display | Name (`Paused` when it is not enabled), `/<folder to watch> → /<folder for released files>`, kind (`Local folder`, `SFTP`, `SMB`, `S3`, `Azure Blob`, `SharePoint`), transfer policy, `<n> files, <n> held`, `Last run <relative time>`, and the last error in red | — | — |
| **Run now** | Button per connector | — | Backend: `404` unknown connector; `409 "Transfer connector '<id>' is currently disabled"` for paused connectors (the button is still shown); `409 "Transfer connector '<id>' sweep is already in progress"` | `POST /api/v4/transfer/connectors/{id}/run` body `{}`. Processes up to 32 files. |
| Edit (pencil, label "Edit `<id>`") | Icon button | — | — | Loads the connector into the form |
| Delete (bin, label "Delete `<id>`") | Icon button, asks first | — | — | `DELETE /api/v4/transfer/connectors/{id}` |
| **Reset** | Button | — | — | Clears the form to defaults |
| **ID** | Text, `required` | Empty | Lower-cased by the UI, then must match `^[a-z0-9][a-z0-9_-]{0,63}$`: "Connector ID must use lowercase letters, digits, hyphens, or underscores." Backend: 1–64 ASCII alphanumerics, `-`, `_`. | Path parameter and `id` |
| **Name** | Text | Empty | Blank → the ID | `name` |
| **Folder to watch** | Text | `inbox` | UI: no `..` ("Subdirectories must remain confined under the watch root (no ".." traversal)."). Backend: non-empty relative POSIX path under `<data_dir>/transfers/`, no `.`/`..` components, no null bytes, no symlinked root (`400 "Invalid watch_subdir: …"`). | `watch_subdir` |
| **Folder for released files** | Text | `released` | Same; also all three directories must be distinct and not nested (`400 "<a> and <b> must be distinct and non-nested directories"`) | `output_subdir` |
| **Folder for held files** | Text | `quarantine` | Same | `quarantine_subdir` |
| **Transfer policy** | Select | Loaded policies (or the three built-in names); default `one-way-low-to-high` | — | `directional_policy_name` |
| **Gatekeeper profile** | Select | Loaded profiles; default `default` | — | `profile_name` |
| **Seconds between checks** | Number, min 5, max 86400 | `30` | UI floors at 5; backend clamps 5–86400 | `poll_interval_secs`. Enabled connectors run on this interval, at most every 10 seconds |
| **Marking of the files** | Select | Classification options; default unrestricted | — | `classification` |
| **Marking where they go** | Select | Same | — | `target_classification` |
| **Enabled** | Checkbox | Checked | — | `enabled`; the list shows `Paused` when it is off |
| **Delete files that were taken** | Checkbox | Checked | — | `delete_source_after_ingest` |
| **Save folder** | Submit | — | Backend errors above | `PUT /api/v4/transfer/connectors/{id}` |

The form always sends `kind: "watched_folder"` for new connectors. There is no kind selector.

**Single sign-on (admin)**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/auth/sso/providers` |
| Provider row | Display | Name, ID, `Enabled`/`Disabled`, issuer URL, client ID, group claim, whether new people get an account, and whether the provider always asks for a second factor | — | A SAML provider saved by an earlier version shows `SAML is not available` |
| Edit (pencil) / Delete (bin) | Icon buttons, delete asks first | — | — | Edit loads the provider into the form; delete calls `DELETE /api/v4/auth/sso/providers/{id}` |
| **Reset** | Button | — | — | Clears the form |
| **Provider ID \*** | Text, `required` | Empty | Lower-cased, then `^[a-z0-9][a-z0-9_-]{0,63}$` | Path parameter and `id` |
| **Display name** | Text | Empty | Blank → ID | `name`, shown on the sign-in button |
| **Issuer URL \*** | Text, `required` | Empty | Must be a public `https://` address | `issuer_url`. The provider's other addresses are looked up from it. |
| **Client ID \*** | Text, `required` | Empty | — | `client_id` |
| **Client secret variable (blank keeps the saved one)** | Text | Empty | Must start with `GANTRY_OIDC_`, ≤ 128 characters, only `A–Z`, `0–9`, `_` | `client_secret_env`. The server never returns it, so when you edit a provider, leave this blank to keep the saved one. |
| **Group claim** | Text | `groups` | — | `group_claim` |
| **Scopes** | Text | `openid, profile, email` | Split on commas and whitespace | `scopes`. Add `groups` only if the provider needs it. Entra ID rejects it. |
| **Provider protocol** | Select | `OIDC (PKCE S256)` (default), `OAuth 2.0` | — | `kind`. Both use OpenID Connect. |
| **Redirect URI (absolute)** | Text | `<browser origin>/api/v4/auth/oidc/callback` | Backend URL validation when non-empty | `redirect_uri`. Register the same address with the provider. |
| **Group → role mappings** | Row editor | No rows | Rows with a blank group or no roles are dropped; roles split on commas | `role_mappings` |
| **Group → clearance mappings** | Row editor | No rows | Rows with blank group or value are dropped | `clearance_mappings` |
| **Allowed Entra tenant IDs** | Text | Empty | — | `allowed_tenant_ids`. Only needed when the issuer URL covers several tenants. |
| **Create an account when someone first signs in** | Checkbox | Off | — | `allow_jit_provisioning`. While it is off, nobody new can sign in with this provider. |
| **This provider always asks for a second factor** | Checkbox | Off | — | `enforces_mfa`. Lets people from this provider review transfers under `GANTRY_REQUIRE_MFA`. Not needed if its tokens say so (`mfa` in `amr`). |
| **Enable OIDC provider** | Checkbox | Checked | — | `enabled`. Enabled providers appear on the sign-in page. |
| **Save OIDC provider** | Submit | — | As above | `PUT /api/v4/auth/sso/providers/{id}` |

## User flows

### 1. Submit a low-to-high transfer

1. Open **Policies & submit**.
2. Under **Send a file**, click **Choose file** and pick the file, or switch to **Paste text**.
3. Leave the **Transfer policy** at `one-way-low-to-high`, and enter the domains under **From** and **To**. Choosing another policy fills them in, if that policy has domains.
4. Choose a **Gatekeeper profile**.
5. Set **Marking of the file** lower than **Marking where it goes**. Direction is computed from the two classifications by lattice dominance: target dominates source → `low_to_high`; equal → `lateral`; source dominates target or incomparable markings → `high_to_low`.
6. Optionally fill in the password and **Why the file is needed**, and tick **Urgent**. **For programs** has the idempotency key and the callback URL.
7. Click **Send file**.
8. Results:
   - Released: success toast `Transfer "<file>" passed directional & Gatekeeper gates and was released.`; the outcome says **Released** and, if CDR produced output, has **Download cleaned file**. The transfer is also stored with status `approved_released`.
   - Held: info toast `Transfer "<file>" placed in quarantine (<tx-id>).`; the outcome says **Held for review** and has **Open transfer**.
   - Blocked: error toast `Transfer "<file>" was blocked by policy.`; the outcome says **Blocked**. The item is stored as `rejected`.
   - Request error: error toast with the backend message, and the same message in a red box above **Send file**.

A transfer is held (not released) when any of these is true: the transfer policy does not allow it; the policy requires human approval for this direction; Gatekeeper does not allow it; **Urgent** is ticked; the malware scan did not read all of the file; decryption failed; or content inspection found marking, MIP label, RMS, dirty-word, caveat or structured-data issues. Under `one-way-low-to-high` (CDR and DLP required), a file that CDR cannot clean or sanitise, or that has a DLP match, is held.

After a file was sent, the list of transfers is reloaded in the background.

### 2. Submit a high-to-low transfer

1. Pick a policy that allows high-to-low (`bidirectional-controlled` or `external-exchange`, or a custom policy). Under `one-way-low-to-high` a high-to-low transfer is held as `directional_blocked` and can never be approved or downloaded.
2. Set **Marking of the file** higher than **Marking where it goes**.
3. Submit as in flow 1. With the built-in policies, high-to-low always requires human approval, so the outcome is **Held for review**. Any `callback_url` is not notified until the final review.
4. Ask a different person with the `approver` role (or an admin) to review it (flow 5).

### 3. Retry safely with an idempotency key

1. Under **For programs**, click **UUID** next to **Idempotency key** before the first submit.
2. Submit. If you submit again with the same key and identical inputs within 24 hours, the backend returns the cached decision and the outcome says "It was sent before. This is the decision from then." No download of the cleaned file is offered on a replay.
3. Same key with any different input (file, policy, profile, classifications, domains, urgent, callback, retention purpose, password): `409 "Idempotency-Key already used with different request payload"`.
4. Same key while the first request is still running: `409 "Transfer with this Idempotency-Key is currently in progress; retry shortly"`.

### 4. Find a held transfer

1. Open **Quarantine** (or click **Open transfer** in the outcome, which opens the tab with the item selected).
2. Click a status filter, type in the filter box, or both.
3. Click a row to see it on the right. If the transfer is an old one, click **Load older transfers** first.

### 5. Approve a transfer (single approver)

Requirements: you are an admin or have the `approver` role; you are not the transfer's submitter or sponsor; you have the clearance for its source, target and any detected marking; and, if the server sets `GANTRY_REQUIRE_MFA`, you signed in with a second factor.

1. Select a `Pending review` item.
2. Read the details and **Why it is held**. Click **Look at the content** to read the file; some policies ask for that.
3. Type a **Reason for your decision**.
4. Click **Approve and release**, then **Approve and release** again to confirm.
5. On success: toast `Transfer "<file>" approved and released.`, the list reloads, and the item shows `Released` with **Download** in its row (if the policy needs only one approval; see flow 6).

The backend refuses approval (403) when:

- The governing policy has been deleted: "Directional policy '<name>' no longer exists; transfer cannot be approved".
- The file is RMS-protected: "RMS-encrypted files cannot be inspected by the gateway and cannot be approved for release; remove RMS protection and resubmit".
- The transfer is high-to-low and the policy forbids it: "Policy '<name>' prohibits high-to-low release; this unidirectional block cannot be approved".
- The transfer fails the live policy evaluation or was held as `directional_blocked`, and there is no permitted admin urgent override: "Transfer violates current directional policy and cannot be approved without an administrator urgent_override permitted by policy".
- There is no CDR-clean artefact while hazards are present or the policy requires CDR, or there are content-policy hazards, and there is no permitted admin urgent override: "Cannot approve transfer with unresolved security or content-policy hazards without a permitted administrator urgent_override".

Other review failures: `409 "Transfer '<id>' is in status '<status>' and cannot be reviewed"`; `409 "Transfer '<id>' has expired and cannot be reviewed"`; `409 "Transfer '<id>' was already reviewed, updated, or expired concurrently"`; `403 "Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA)…"`, which goes on to say what to do.

### 6. Approve as a second (or further) approver

A transfer policy's `required_approvals` (1–10, default 1 for all built-ins) sets how many distinct people must approve. The stricter of the value stored on the transfer and the current policy value applies.

1. The first approver completes flow 5. The question is **Record your approval?**, and the button **Record approval**. The toast says `Transfer "<file>" approved (1 of <n>). It is released once all have approved.`, and the item stays in `Pending review`.
2. A different approver selects the same item, enters a reason and clicks **Approve and release**.
3. When the count of distinct approvers reaches the requirement, the status changes to `approved_released`.
4. If the same person approves twice: `409 "Reviewer '<name>' has already approved transfer '<id>'; a distinct approver is required to satisfy quorum"`.

The panel says `Needs <n> approvals from different people.` and who has approved so far.

### 7. Reject a transfer

1. Select a `Pending review` item you are allowed to review.
2. Enter a **Reason for your decision**.
3. Click **Reject**, then **Reject transfer**. Toast: `Transfer "<file>" rejected.` The status becomes `Rejected`. Any external shares bound to this transfer are revoked.

### 8. Mark a transfer remediated

1. Select a `Pending review` item, enter a reason and click **Mark remediated**, then **Mark remediated** again to confirm.
2. Toast: `Transfer "<file>" marked remediated.` The status becomes `Remediated`; the held payload is not released, and any bound external shares are revoked.

### 9. Use the urgent override (administrators)

1. As an admin (session login, or API key with `E`), select a `Pending review` item whose policy has `allow_urgent_override` on (`bidirectional-controlled`, `external-exchange`; not `one-way-low-to-high`).
2. Enter a reason, tick **Urgent override**, and click **Approve and release**.
3. The override allows approval past policy and hazard checks (but never a high-to-low release under a policy that forbids high-to-low, and never an RMS-protected file). The decision is logged with `urgent_override: true` and the panel later shows "Released with an urgent override".

Non-admin approvers do not see the box. Through the API they get `403 "Only an administrator with extended (E) privileges may use urgent_override"`.

### 10. Download a released file

1. In **Quarantine**, click **Download** on a `Released` row.
2. On success the browser saves the file and shows `Downloaded released file "<file>"`. The CDR-clean artefact is served when one exists.
3. Failures (error toast with the message, or `Download failed (<status>)` if the response has no JSON):
   - `403 "Insufficient permissions to download this transfer"` (not submitter, approver, auditor or admin).
   - `403 "Transfer '<id>' has expired and is no longer available for download"`.
   - `403 "Directional policy '<name>' no longer exists; transfer download is blocked"`.
   - `403 "Policy '<name>' prohibits high-to-low release; download is blocked"`.
   - `403 "Current directional policy '<name>' prohibits releasing this transfer"` (policy changed since approval).
   - `403 "Transfer policy requires a CDR-cleaned artifact; raw original download is blocked"`.
   - `403 "Insufficient classification clearance"`.

### 11. Let somebody send files (write-only)

1. Open **External shares**.
2. Enter **Who it is for** and optionally a **Title (optional)**.
3. Leave **They can** at `send files` and choose the **Gatekeeper profile** that will screen uploads.
4. Set **Hours until it expires**, **How often it can be used**, optionally a **Passphrase (optional)**, **Days to keep files** and **Why they are kept**.
5. Click **Create share**.
6. Toast `Created external share for "<entity>".` The **Link for `<entity>`** banner shows the token and the link. Click **Copy link** (and **Copy token** if needed) before dismissing. Send any passphrase by a different channel.
7. The new share appears in the list.

Uploads through the public page are evaluated under the `external-exchange` policy, recorded with submitter `external:<entity name>` and sponsor = the share creator. The creator therefore cannot review those uploads.

### 12. Let somebody download a file (read-only or read/write)

1. You must be an approver or admin.
2. Under **They can**, choose `download a file` or `do both`, and enter the 64-character **SHA-256 of the file** (required for `download a file`, optional for `do both`).
3. For files above the unrestricted classification, first complete an approved `high_to_low` or `external_egress` transfer of that file that someone else submitted and someone other than its submitter/sponsor approved (see the validation in Controls). The share expiry is cut short to the release's retention expiry if that is earlier.
4. Click **Create share** and copy the token or link as in flow 11.

### 13. Revoke a share

1. In the **External shares** list, click **Revoke** on the share, then **Revoke share**.
2. Success: toast `Revoked external share for "<entity>".` and the share shows `Revoked`.
3. Failure: `403 "Only the share creator or an administrator may revoke this share"`, or `404 "External share '<id>' not found"`.

The backend also revokes a share automatically after 10 failed passphrase attempts.

### 14. Set up two-factor authentication

1. Open **Folders & identity**.
2. In **Two-factor authentication**, click **Set up**. With authentication on, enter your password in **Confirm your current password** and click **Generate secret**.
3. On success: toast "MFA secret generated. Add it to your authenticator app and verify with a 6-digit code." The block **Add this to your app, and keep the recovery codes** shows the Base32 secret, the provisioning URI and 8 recovery codes. Copy them now; they are not shown again.
4. Enter the current code under **2. Verify 6-digit authenticator code** and click **Verify & activate**.
5. On success: toast "Two-factor authentication is on." The status becomes `On`. The backend also revokes all of your API keys, deletes all your sessions and issues a new session cookie.

### 15. Turn off two-factor authentication

1. Click **Disable MFA**.
2. Enter a current 6-digit code or a recovery code and, with authentication on, your **Current password**, then click **Confirm disable**.
3. On success: toast "Two-factor authentication is off."; other sessions are signed out.

For a pending (unverified) enrolment, **Confirm disable** cancels it without a code or password (toast "Cancelled.").

### 16. Add a watched folder (administrators)

1. In **Folders & identity → Watched folders**, fill in **ID**, and optionally **Name**.
2. Set **Folder to watch**, **Folder for released files** and **Folder for held files**. These are relative to `<data_dir>/transfers/` and must be distinct and not nested.
3. Choose **Transfer policy**, **Gatekeeper profile**, **Seconds between checks**, **Marking of the files** and **Marking where they go**.
4. Leave **Enabled** and **Delete files that were taken** ticked unless you have a reason not to.
5. Click **Save folder**. Toast: `Saved watched folder connector "<id>".` The form resets and the list reloads.

### 17. Take the files now

1. Click **Run now** on an enabled connector.
2. The backend creates the three directories if needed and processes up to 32 files from the **Folder to watch**. Released files go to the **Folder for released files**; held files go to the **Folder for held files** and the **Quarantine** tab, with submitter `connector:<id>` and sponsor = the admin who ran the sweep (so that admin cannot review them).
3. Toast `Sweep "<id>": <n> processed, <n> released, <n> quarantined.`, and the result with each file is shown above the list.

### 18. Edit or delete a watched folder

1. Click the pencil to load a connector; the heading changes to `Edit <id>`. Change fields and click **Save folder**.
2. Click the bin, then **Delete connector**. Toast `Deleted watched folder connector "<id>".`

Settings that the form does not show, such as those of a remote server, are kept.

### 19. Set up single sign-on (administrators)

1. Register Gantry with your identity provider as a web application, with the redirect URI `https://<your-gantry-host>/api/v4/auth/oidc/callback`.
2. Put the client secret on the Gantry host in a variable whose name starts with `GANTRY_OIDC_`, and restart Gantry.
3. In **Configure OIDC provider**, fill in the provider ID, display name, issuer URL, client ID and client secret variable.
4. Add group → role and group → clearance mappings. For Entra ID, use group object IDs.
5. Tick **Create an account when someone first signs in**, unless everyone already has an account from this provider. Someone in none of the mapped groups gets the `user` role and the lowest clearance.
6. Click **Save OIDC provider**, sign out, and try the new button on the sign-in page.

### Not on this page

Diode bundle packaging/ingest, structured-payload validation, signed release receipts, transfer status lookup, the monthly transfer report, and domain/route/rule management are not exposed in this page's UI. Some have API endpoints (listed below) but no controls here. Audit log export is not part of this page.

## States and errors

### Loading

- Transfers: "Loading transfers…" with a spinner, only while loading with no items yet. Afterwards the **Refresh** icon spins.
- Transfer policies: "Loading policies…".
- External shares: "Loading external shares…".
- Connectors: "Loading connectors…".
- Two-factor authentication: "Checking two-factor status…". Single sign-on: only the **Refresh** icon spins.
- Buttons that send requests show a spinner and are disabled while the request runs (**Send file**, decision buttons, **Download**, **Create share**, **Revoke**, **Run now**, delete icons, the various Save buttons, **Verify & activate**, **Confirm disable**). **Set up** and **Generate secret** are disabled while enrolling.

### Empty states

| Where | Text |
| --- | --- |
| Transfers | "Transfers show up here. Those that need a decision wait for a reviewer." |
| Transfers, when the filter matches nothing | "No transfer matches.", or, when there are older ones, "No match in the transfers loaded so far." / "Load older transfers to keep looking." |
| Panel of the selected transfer | "Select a transfer to see it." (only when the filtered list is empty and nothing is selected) |
| Transfer policies | "No transfer policy yet. A file can only go where a policy allows it." |
| External shares | "With a share, somebody outside can send or download files without an account." |
| External shares, when the filter matches nothing | "No share matches.", or, when there are more, "No match in the shares loaded so far. Load more to keep looking." |
| Watched folders | "Gantry takes files from a watched folder or server by itself, and delivers what may leave." |
| Mapping editors | "No group mappings configured." |
| OIDC providers | No message; the list is simply not shown when there are none. |

### Errors

- **Page-level banner** (red, with **Retry**): shows the most recent failure from loading the transfers ("Failed loading quarantine queue" if no message), policies ("Failed loading directional policies") or shares ("Failed loading external shares"). All three loaders share one slot, and any successful load clears it, so one failure can be hidden by another call succeeding.
- **Folders & identity banner** (red, with **Retry**): same behaviour for "Failed loading MFA status", "Failed loading connectors" and "Failed loading SSO providers".
- Gatekeeper profile load failures are silent; the fallback list is used.
- Action failures appear as error toasts containing the backend message, or the fallback texts: "Failed to submit quarantine review", "Unable to download released file", "Cross-domain transfer submission failed", "Failed to create external share", "Failed to revoke external share", "Two-factor authentication could not be set up", "MFA verification code rejected", "Failed to disable MFA", "Failed to save watched folder connector", "Failed to execute connector sweep", "Failed to delete connector", "Failed to save OIDC provider", "Failed to delete OIDC provider".
- Network failure: "Network error — unable to reach Gantry server" (or the browser's message).

### Permission-denied behaviour

- **Quarantine, you submitted or sponsored the item:** "You sent this file, so somebody else has to approve it." The reason, the override and the three buttons are not shown. The comparison is case-insensitive and covers the sponsor too. If the backend is reached anyway (for example by API), it returns `403 "Separation of duties violation: submitter cannot review or approve their own transfer"` or `403 "Separation of duties violation: share or connector sponsor cannot review or approve transfers they sponsored"` and writes a `transfer.sod_blocked` audit entry. Admins are not exempt.
- **Quarantine, you are not an approver or admin:** "Only an approver or an administrator can decide." The controls are not shown. Backend: `403 "Approver or administrator role required to review quarantined transfers"`. Users without approver, auditor or admin roles only see their own transfers in the list.
- **Folders & identity, non-admin:** **Watched folders** shows "Only administrators can change these."; **Single sign-on** shows "Only administrators can set up single sign-on." No admin API calls are made. The section on two-factor authentication still works.
- **External shares, non-approver choosing a read-capable mode:** the form submits and the backend returns 403 (see Controls).
- **Clearance:** items above your clearance are omitted from the quarantine and share lists; direct actions on them return `403 "Insufficient classification clearance"`.

## Related API endpoints

| Method | Path | Auth | Used by |
| --- | --- | --- | --- |
| GET | `/api/v4/transfer/quarantine` | Signed in (results filtered) | Quarantine list |
| GET | `/api/v4/transfer/quarantine/{id}` | Signed in (filtered) | A transfer that the address names (`?id=`) |
| POST | `/api/v4/transfer/quarantine/{id}/review` | Approver or admin | **Approve and release**, **Mark remediated**, **Reject** |
| GET | `/api/v4/transfer/quarantine/{id}/download` | Submitter, approver, auditor or admin | **Download** |
| GET | `/api/v4/transfer/policy` | Signed in | Transfer policies, selects |
| PUT/DELETE | `/api/v4/transfer/policy/{name}` | Admin | **New policy**, **Edit**, **Reset**, **Delete** |
| POST | `/api/v4/transfer/submit` | Signed in | **Send file** |
| GET | `/api/v4/gatekeeper/profile` | Signed in | Profile selects |
| GET, POST | `/api/v4/shares` | Signed in | Share list, Create share |
| DELETE | `/api/v4/shares/{id}` | Creator or admin | Revoke |
| GET | `/api/v4/public/share/{token}` (+ `/upload`, `/download`) | Token (+ passphrase) | Public share page `/share/:token`, not this page |
| GET | `/api/v4/auth/mfa/status` | Signed in | Two-factor status |
| POST | `/api/v4/auth/mfa/enroll`, `/verify`, `/disable` | Signed in, interactive session | Two-factor controls |
| GET | `/api/v4/transfer/connectors` | Admin | Watched folders list |
| PUT/DELETE | `/api/v4/transfer/connectors/{id}` | Admin | **Save folder**, delete |
| POST | `/api/v4/transfer/connectors/{id}/run` | Admin | **Run now** |
| GET | `/api/v4/auth/sso/providers` | Public (admins get full config) | OIDC provider list |
| PUT/DELETE | `/api/v4/auth/sso/providers/{id}` | Admin | Save / delete OIDC provider |
| GET | `/api/v4/auth/oidc/{id}/authorize`, `/api/v4/auth/oidc/callback` | Public | SSO login, not this page |
| GET | `/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`; POST `/api/v4/transfer/receipt/verify` | Various | Not in UI |
