# Transfers

> Derived from `frontend/src/pages/TransfersPage.tsx`, `frontend/src/api/client.ts`, `frontend/src/context/AuthContext.tsx`, `frontend/src/context/ToastContext.tsx`, `frontend/src/lib/format.ts`, `frontend/src/App.tsx`, `frontend/src/components/Layout.tsx`, `crates/gantry-server/src/routes/transfers.rs`, `crates/gantry-server/src/routes/mod.rs`, `crates/gantry-server/src/routes/gatekeeper.rs`, `crates/gantry-server/src/auth.rs`, `crates/gantry-server/src/state.rs`, `crates/gantry-core/src/directional.rs` and `crates/gantry-models/src/transfer.rs`.

![Transfers page](../../assets/screenshots/09-transfers.png)

## Purpose and access

The Transfers page (`/transfers`) is where you move files between security domains under a directional policy, review transfers held in quarantine, create tokenised external share links and dropboxes, enrol your own TOTP two-factor authentication, and (as an administrator) configure watched-folder connectors, OIDC/SSO providers and the AD/LDAPS directory.

- **Navigation:** left sidebar, group **Sanitize & transfer**, item **Transfers**.
- **Router gating:** none. Any signed-in user can open the page (`App.tsx` registers `transfers` inside the authenticated layout with no admin check). Unauthenticated visitors see the login page.
- **Page header:** "Transfers", subtitle "Quarantine approvals, directional policies, external shares, and identity."

Access is decided per action, partly by the UI and finally by the backend. The backend extractors are:

- `AuthUser` / `CallerAuth`: any signed-in user (session cookie or API key).
- `AdminUser`: `user.is_admin` must be true, otherwise `403 "Administrator privileges required"`. With an API key the key also needs the `E` ACL (`"API key lacks required 'E' (extended/admin) ACL"`).
- "Effective admin" (`CallerAuth::is_effective_admin()`): `is_admin`, and, for API keys, the `E` ACL.
- "Can approve": effective admin, or an explicit `approver` role (case-insensitive).
- "Can audit": effective admin, or an explicit `auditor` role.

| Capability | Who | Enforced by |
| --- | --- | --- |
| View the page and all four tabs | Any signed-in user | Router |
| List directional policies | Any signed-in user (non-admins get `decryption_passwords`, `dirty_words` and `blocked_caveats` emptied) | `CallerAuth` |
| Submit a transfer | Any signed-in user, but source classification must be within the user's clearance | `AuthUser` + clearance check |
| See quarantine items | Approvers, auditors and admins see every item within their clearance; everyone else sees only items they submitted. Items above the caller's clearance (source or target) are hidden. | `list_quarantine` filter |
| Approve, remediate or reject a quarantined transfer | Approver or admin who is not the submitter or sponsor | UI disables controls; backend returns 403 |
| Use the urgent override on a review | Effective admin only, and only if the directional policy allows it | Backend only (UI does not gate it) |
| Download a released file | Submitter, approver, auditor or admin, within clearance | Backend |
| Create a write-only dropbox | Any signed-in user (non-admins limited to 50 active shares) | Backend |
| Create a read-only or read/write share | Approver or admin (API keys also need `R`) | Backend only (UI does not gate it) |
| List shares | Admins and auditors see all shares within clearance; others see only shares they created | Backend |
| Revoke a share | Share creator or admin | Backend only |
| TOTP enrol / verify / disable | The signed-in user for their own account; interactive session only (API keys rejected) | Backend |
| Watched folders, OIDC/SSO providers, AD/LDAPS directory | Admin | UI hides the panels for non-admins; backend `AdminUser` |

## Layout

Top to bottom:

1. Page header ("Transfers" and subtitle).
2. Tab bar (`role="tablist"`, label "Transfers workbench tabs"). Four tabs in this order; the page always opens on **Quarantine**:

   | Tab label | Counter badge |
   | --- | --- |
   | `Quarantine` | Number of loaded items with status `pending_review` (hidden when 0) |
   | `Policies & submit` | Number of directional policies loaded (hidden when 0) |
   | `External shares` | Number of loaded shares that are not revoked and not past `expires_at` (hidden when 0; exhausted shares are still counted) |
   | `Folders & identity` | None |

3. Page load-error banner (only when a page-level load fails), with a **Retry** button.
4. The active tab's panel.

On first render the page loads, in parallel and regardless of the active tab: the quarantine queue, the directional policies, the external shares and the Gatekeeper profiles. Folders & identity data loads only when that tab is opened.

### Quarantine tab

1. **Filter bar:** six status filter buttons, each with a count; a text filter box; a **Refresh** button.
2. Two-column split (stacked below the `xl` breakpoint):
   - Left (7/12): **Quarantine queue** panel. Header shows `"<shown> / <total>"`. Each row shows:
     - Line 1: filename, status dot and label, and `· Urgent` when the transfer was marked urgent.
     - Line 2: direction label (see below), `source_domain → target_domain`, `classification → target_classification`.
     - Line 3: `Submitter <username>` (with `(you)` when you are the submitter), size (when > 0), retention purpose (when set), `Expires <relative time>` (when set).
     - Line 4: hold reason codes joined with ` · ` (when any).
     - A **Download** button on rows with status `approved_released`.
   - Right (5/12, sticky): **Review decision** panel. Header shows the status dot for the selected item.

Direction labels in the queue: `low_to_high` and `one_way_low_to_high` → "Low → High"; `high_to_low` → "High → Low"; `lateral` → "Lateral"; `bi_directional` → "Bi-directional"; `external_ingress` → "Ext → Internal"; `external_egress` → "Internal → Ext".

Status labels: `pending_review` → "Pending review"; `approved_released` → "Approved & released"; `rejected` → "Rejected"; `remediated` → "Remediated"; `expired` → "Expired".

The **Review decision** panel shows, for the selected item:

- Filename and transfer ID (`tx-…`).
- A two-column details list: `Submitter`, `Direction` (raw value, for example `high_to_low`), `Domains`, `Classification` (`source → target`), `Policy / profile`, `SHA-256` (first 16 characters, full hash on hover), `Retention purpose` (or `—`), `Retention expiry` (absolute timestamp or `—`).
- **Hold reasons** (when any): reason codes on one line, then the reason details as a bullet list. For non-admin submitters the backend replaces any dirty-word detail with "File matched one or more restricted policy keywords (details restricted to administrators)".
- For `pending_review` items: SoD and authorisation notices (see [States and errors](#states-and-errors)), **Audit justification**, **Urgent / out-of-hours override**, and the three decision buttons.
- For every other status: a **Recorded decision** block (`Reviewer: <name>`, decision timestamp, "Urgent / out-of-hours override logged" when applicable, and the justification or "No justification recorded."). The reviewer, time and justification shown are from the last entry in the item's `approvals` list. Approved items also get a full-width **Download released file** button.

Selection: clicking a row (or pressing Enter/Space on it) selects it. If nothing is selected, or the selected ID is not in the loaded list, the panel shows the first item in the current filtered list.

### Policies & submit tab

1. **Directional policies** panel: header with **Refresh**; a grid of policy cards (three per row from the `md` breakpoint). Built-in policies are listed first (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`), then custom policies by name. Each card shows:
   - Policy name, and `Built-in` for built-ins.
   - A flow line: `"<source> → <target> · One-way"` (low-to-high allowed, high-to-low not), `"<source> ⇄ <target> · Bi-directional"` (both allowed), `"<source> ↔ <target> · Lateral"` (lateral only), or `"<source> × <target> · Restricted"`. Missing domains show as `SOURCE` / `TARGET`.
   - Description.
   - Control tags (any that apply): `High→Low approval`, `Low→High approval`, `Deep CDR`, `Proactive DLP`, `Blocks High→Low`.
   - Footer: `Max target: <max_target_classification>` (or `Unbounded` when empty) and a **Use policy** button (reads **Selected** for the policy currently chosen in the form). The selected card has a tinted background.
2. Two-column split:
   - Left (7/12): **Submit transfer** form, subtitle "Evaluates directional policy and Gatekeeper rules with optional idempotency key."
   - Right (5/12): **Transfer outcome** panel.

The page does not offer create, edit or delete for directional policies. Those exist only as admin API calls (`PUT`/`DELETE /api/v4/transfer/policy/{name}`).

### External shares tab

1. **Share token created** banner (only after a successful create, until dismissed).
2. Two-column split:
   - Left (5/12): **Create share** form, subtitle "Time-bounded upload dropboxes or read-only download links."
   - Right (7/12): **External shares** list with filter buttons **All**, **Active**, **Revoked** and an icon-only refresh button (accessible label "Refresh external shares").

Each share row shows:

- Entity name · folder label · status dot. Status is, in priority order: `Revoked`, `Expired` (now past `expires_at`), `Exhausted` (`use_count >= max_uses`), else `Active`.
- Mode label (`Upload dropbox`, `Download share` or `Read / write`), `Passphrase` (if set), `Profile: <name>`, `ID: shr-…`, `Expires <timestamp>`, `Retention <n>d (<purpose>)`.
- **Revoke** button (on every share that is not revoked, including expired and exhausted ones).
- `Uses: <count> / <max>` (`∞` when the share has no limit) with a usage bar, and `File: <first 12 hex>…` when the share is bound to a file.
- **Uploaded files (n)** list when the external party has uploaded anything: filename, size, truncated SHA-256 and the Gatekeeper action.

### Folders & identity tab

Three stacked sections, preceded by a section error banner when any load fails:

1. **Two-factor authentication (TOTP)** — subtitle "Authenticator app enrollment and offline recovery codes." Available to every user.
2. **Watched folders** — subtitle "Confined-root directories routed through Gatekeeper and directional policies." Admin only. Left (7/12): optional **Last sweep** result block, then the connector list. Right (5/12): the **Add watched folder** / **Edit connector: `<id>`** form.
3. **OIDC & LDAPS** — subtitle "Map SSO claims and directory groups to roles and clearances. Secrets reference environment variables only." Admin only. Left half: **OIDC / SSO providers (n)** list and **Configure OIDC provider** form. Right half: **Active Directory / LDAPS** form.

## Controls

All API calls go through `apiRequest` (same-origin cookies, `X-XSRF-TOKEN` header from the `XSRF-TOKEN` cookie). Error toasts show the backend's `api_error_message` verbatim. Toasts disappear after 4.5 seconds; at most five are shown at once.

### Page level

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| Tab buttons | Tabs | `Quarantine` (default), `Policies & submit`, `External shares`, `Folders & identity` | — | Switches panel. Tab state is not in the URL. |
| **Retry** (load-error banner) | Button | — | — | Re-runs `GET /api/v4/transfer/quarantine`, `GET /api/v4/transfer/policy`, `GET /api/v4/shares`. Does not reload Gatekeeper profiles. |
| (implicit) Gatekeeper profile list | Data load | Fallback list if the call fails or returns nothing: `default`, `zero-trust`, `email-gateway`, `kiosk` | — | `GET /api/v4/gatekeeper/profile` (`AuthUser`) |
| (implicit) Classification options | Data | Built from `user.classification_definition.levels` sorted by level (name, else short name). Default is the definition's `unrestricted` value, else the first level. If the definition has no levels: `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`. | — | From `/api/v4/user/whoami/` via `AuthContext` |

### Quarantine tab

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| Status filter | Button group | `All` (default), `Pending review`, `Approved & released`, `Rejected`, `Remediated`, `Expired`; each shows a count of loaded items | — | Client-side filter only |
| Filter box | Text, placeholder "Filter filename, submitter, domain, reason…" | Empty | — | Case-insensitive substring match on filename, transfer ID, submitter, source domain, target domain and reason codes. Client-side. |
| **Refresh** | Button | Disabled and spinning while loading | — | `GET /api/v4/transfer/quarantine` (no query parameters; backend default `limit` is 100) |
| Queue row | Clickable row | — | — | Selects the item for the Review decision panel |
| **Download** (row) | Button | Only on `approved_released` rows | — | `GET /api/v4/transfer/quarantine/{id}/download`; saves as the transfer's filename |
| **Audit justification** \* | Textarea (3 rows), placeholder "Document manual inspection verification, declassification authority, or rejection rationale…" | Empty; cleared when you select a different item | Required. UI: "Provide an audit justification before recording a review decision." Backend: `400 "Review justification must not be empty"`. Disabled when you lack the approver role or are the submitter/sponsor. | Sent as `justification` (trimmed) |
| **Urgent / out-of-hours override** | Checkbox; hint "Flags the audit log for post-release security officer review." | Unchecked; cleared on item change | Disabled when you lack the approver role or are the submitter/sponsor. Backend: non-admins get `403 "Only an administrator with extended (E) privileges may use urgent_override"` for any action; on approve, `403 "Policy '<name>' does not permit urgent_override"` if the policy forbids it. | Sent as `urgent_override` |
| **Approve & release** | Primary button | — | Enabled only when the item is `pending_review`, you are admin or have the `approver` role, and you are neither submitter nor sponsor | `POST /api/v4/transfer/quarantine/{id}/review` body `{"action":"approve","justification":…,"urgent_override":…}` |
| **Mark remediated** | Secondary button | — | Same as above | Same endpoint, `"action":"remediate"` → status `remediated` |
| **Reject** | Danger button | — | Same as above | Same endpoint, `"action":"reject"` → status `rejected` |
| **Download released file** | Primary button | Only for `approved_released` items | — | `GET /api/v4/transfer/quarantine/{id}/download` |

There is no confirmation dialog for any review decision.

### Policies & submit tab

**Directional policies panel**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/transfer/policy` |
| **Use policy** / **Selected** | Button per card | — | — | Sets **Directional policy** to this policy and, if the policy has them, copies its `source_domain` and `target_domain` into the form. Info toast: `Applied directional policy "<name>" to transfer form.` Does not change classifications. |

**Submit transfer form**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Transfer payload** mode | Two-button toggle | `Upload file` (default), `Paste text` | — | Switches the input below |
| **Choose file** | Button opening a hidden file input | Single file. Shows "No file selected" or `"<name> (<size>)"`. | In upload mode: "Select a file to transfer or switch to text paste mode." if none. Backend: empty → `400 "Transfer payload cannot be empty"`; larger than the engine's `max_file_size` → `413`; request body limit is 100 MiB. | Sent as multipart part `bin` |
| Samples | Buttons (paste mode) | `Clean Briefing` (`briefing-summary.txt`), `DLP Sensitive Draft` (`entity-export.csv`, contains test e-mail, AWS key and SSN-style values), `Spoofed PDF Payload` (`clearance-form.pdf`, HTML with a script tag) | — | Fills filename and content |
| Filename (paste) | Text, placeholder "Filename (e.g. briefing.txt)" | `briefing-summary.txt` | Blank → `transfer-payload.txt`. Backend keeps the last path segment, strips control characters, caps at 255 bytes. | Sent as `filename` field and as the `bin` part name |
| Content (paste) | Textarea, placeholder "Paste document text payload…" | Clean Briefing sample text | Blank: "Enter text content to submit." | Sent as the `bin` part |
| **Directional policy** | Select | Policies from the API; if none loaded: `one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`. Default `one-way-low-to-high` (or the first loaded policy if that name is absent). | Backend: unknown name → `404 "Directional policy '<name>' not found"` | `policy` |
| **Gatekeeper profile** | Select | Loaded profiles (or fallback list). Default `default`. | Backend: unknown → `404 "Gatekeeper profile '<name>' not found"` | `profile` |
| **Source domain** | Text, placeholder "e.g. corporate-net" | `unclassified-net` | Blank → `low-domain` | `source_domain`. A free-text label; direction is decided from classifications, not domains. |
| **Target domain** | Text, placeholder "e.g. secret-enclave" | `secret-enclave` | Blank → `high-domain` | `target_domain` |
| **File decryption password (optional)** | Password field with **Show**/**Hide** button; placeholder "Unlock password-protected ZIP, 7z, or PDF in memory before scanning" | Empty | Trimmed; sent only if non-empty | Sent both as the `password` form field and the `x-file-password` header (the header wins). Up to 8 passwords (this one plus the policy's) of ≤ 256 characters are tried. |
| **Source classification** | Select | Classification options; default the unrestricted level | Backend normalises it and checks it against your clearance (`400 "Invalid classification: …"` or `403 "Insufficient classification clearance"`). If the same file is already in Gantry, the source classification is raised to the stored file's classification; failures return `403 "Transfer rejected: insufficient classification clearance for artifact"` or `403 "Transfer rejected: artifact classification is incompatible with requested source classification"`. | `classification` |
| **Target classification** | Select | Same options and default | Backend: `400 "Invalid target_classification: …"` | `target_classification` |
| **Idempotency-Key header (optional)** | Text, placeholder "Prevents duplicate transfer submissions" | Empty | Backend: max 128 characters (`400 "Idempotency-Key must be at most 128 characters"`), ASCII (`400 "Idempotency-Key header must be valid ASCII"`), no control characters | Sent as the `Idempotency-Key` header. Keys are scoped per user and cached for 24 hours. |
| **UUID** | Button (title "Generate UUID Idempotency-Key") | — | — | Fills the key with `crypto.randomUUID()` (fallback `tx-<time>-<random>`) |
| **Callback URL (optional)** | Text, placeholder "https://workflow.agency.internal/hooks/transfer" | Empty | Backend requires `https://`, no embedded credentials, no trailing-dot host, not `localhost`/`*.local`/`*.internal`/metadata hosts, not a non-global IP, and the host must be listed in `GANTRY_CALLBACK_ALLOWED_HOSTS` (callbacks are refused if that variable is unset). Failure: `403 "Transfer callback_url rejected: <reason>"`. | `callback_url`. For `high_to_low` transfers no callback is sent at submit time, only after the final review. |
| **Retention purpose** | Text, placeholder "Statutory or mission retention justification" | `Cross-domain operational exchange` | Sent only if non-empty | `retention_purpose` |
| **Mark urgent** | Checkbox | Unchecked | — | `urgent` = `true`/`false`. `true` always holds the transfer in quarantine with reason `manual_hold` ("Urgent transfer flagged for expedited human review"). |
| **Submit transfer** | Submit button | Disabled and spinning while submitting | See above | `POST /api/v4/transfer/submit` (multipart) |

The form does not expose `retention_days`, `urgent_justification` or `run_scan`, which the API accepts. Because `retention_days` is never sent, transfers submitted from this form have no retention expiry (`expires_at` is empty).

**Transfer outcome panel**

| Element | Content |
| --- | --- |
| Verdict banner | `Outcome: released` (green), `Outcome: quarantined` (amber) or `Outcome: blocked` (red), then `<filename> · <direction>`. Shows "Idempotent replay (cached decision)" when the backend replayed a cached result. |
| **Inspect queue →** | Shown when the outcome has a quarantine ID (quarantined or blocked). Switches to the Quarantine tab with that item selected. |
| `Quarantine ID` | Transfer ID, or "None (released)" |
| `SHA-256` | First 14 characters (full hash on hover) of the original file |
| `Domains`, `Classification` | `source → target` |
| `Threat / DLP / CVE` | `<threat score> / <DLP matches> / <CVE count>` |
| `Sanitized / redacted` | `CDR yes`/`CDR no` · `DLP redacted`/`No redaction` |
| **Reasons** | Union of transfer reason details, transfer reason codes, directional reasons and Gatekeeper blocked reasons |
| **Stage breakdown** | One row per Gatekeeper stage: stage name (`true_type`, `malware_scan`, `proactive_dlp`, `deep_cdr`, `vuln_sbom`), detail, and status (`pass`, `sanitized`, `redacted`, `warn`, `blocked`, `quarantined`, `skipped`) |
| **Download sanitized output** | Shown when the response contains `clean_base64` (only for released transfers that produced CDR output or were decrypted). Saves the decoded bytes under the original filename. Not available on an idempotent replay because cached responses never store file bytes. |

How the outcome is derived: `released` if the backend says `released: true`; `quarantined` if the stored item's status is `pending_review`; otherwise `blocked` (in practice, status `rejected`, which the backend sets when content inspection recommends a block).

### External shares tab

**Create share form**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Entity name** \* | Text, placeholder "ACME Regulated Entity", HTML `required` | Empty | Browser blocks empty submit; whitespace-only: "Enter an external entity name (e.g. "ACME Regulated Entity")." Backend: 1–128 characters (`400 "entity_name must be between 1 and 128 characters"`). | `entity_name` |
| **Folder label** | Text, placeholder "Q4 Compliance Submissions" | Empty | Blank → `"<entity name> Dropbox"` | `folder_label` |
| **Access mode** | Select | `Upload dropbox (write_only)` (default), `Download share (read_only)`, `Read / write (read_write)` | Backend: `read_only`/`read_write` need approver or admin (`403 "Approver or administrator role required to create read-capable external shares"`); API keys also need `R` (`403 "API key lacks required 'R' ACL to create read-capable external shares"`) | `mode` |
| **Gatekeeper profile** | Select | Loaded profiles; default `default` | Backend: `404 "Gatekeeper profile '<name>' not found"` | `profile_name` |
| **File SHA-256** (\* for read-only) | Text, placeholder "64-character hex digest of file to share"; shown only for `read_only` and `read_write` | Empty | Read-only with blank hash: "Read-only Download Shares require a target file SHA-256." Backend: must be 64 hex characters (`400 "Invalid SHA-256 digest: '<value>'"`); for read-capable modes the file must exist (`404 "File '<sha>' not found"`) and be within your clearance. Files above the unrestricted level must have an unexpired, approved `high_to_low` or `external_egress` transfer that you did not submit or sponsor, approved by someone other than its submitter/sponsor, and with a CDR-clean artefact if the policy requires it; otherwise `403 "Classified files must complete an unexpired, human-approved cross-domain/external transfer release satisfying Separation of Duties before being shared externally"`. The share is then bound to the CDR-clean hash and cannot outlive that release. | `file_sha256` (only if non-empty) |
| **Expires in (hours)** | Number, min 1, max 8760 | `24` | Browser enforces 1–8760 on submit; non-numeric → 24. Backend clamps to 1–8760. | `expires_in_hours` |
| **Max uses (1 = one-time)** | Number, min 1, max 10000 | `1` | Browser enforces 1–10000; non-numeric → 1 | `max_uses`. The form cannot create an unlimited share. |
| **Passphrase (optional)** | Password field with eye icon (labels "Show passphrase"/"Hide passphrase"), placeholder "Leave blank for token-only access" | Empty | Trimmed; sent only if non-empty | `passphrase`; stored as an Argon2id hash |
| **Retention (days)** | Number, min 1, max 3650 | `30` | Browser enforces 1–3650; backend clamps | `retention_days` |
| **Retention purpose** | Text, placeholder "Audit / regulatory basis" | `Regulated entity intake` | Blank → `External entity exchange` | `retention_purpose` |
| **Create share & generate token** | Submit button | Disabled and spinning while creating | Backend: non-admins with 50 active shares get `429 "Active external share limit (50) reached; revoke unused shares first"` | `POST /api/v4/shares` (JSON) |

The form does not send `classification` (the backend uses the unrestricted level) or `filename`. After a successful create, **Entity name**, **Folder label**, **File SHA-256** and **Passphrase** are cleared; the other fields keep their values.

**Share token created banner**

| Control | Type | Action |
| --- | --- | --- |
| `Share token` | Read-only text | Raw token (32 random bytes, base64url). Only shown once; the server keeps a SHA-256 hash. |
| **Copy token** | Button | Copies the token. Toast "Copied one-time share token"; the icon becomes a tick for 2 seconds. |
| `Public URL` | Read-only text | `<browser origin>/share/<token>` |
| **Copy URL** | Button | Copies the URL. Toast "Copied public share URL". |
| Dismiss (×) | Icon button, label "Dismiss token banner" | Hides the banner permanently; the token cannot be shown again. |

If the clipboard write fails: "Clipboard write blocked by browser permissions."

**External shares list**

| Control | Type | Options/default | Action/API |
| --- | --- | --- | --- |
| Filter | Buttons | `All` (default), `Active` (not revoked and not expired; exhausted shares are included), `Revoked` (revoked or expired) | Client-side |
| Refresh | Icon button | — | `GET /api/v4/shares` (backend default `limit` 100, maximum 500; the page sends no paging parameters) |
| **Revoke** | Danger button per share | No confirmation | `DELETE /api/v4/shares/{id}` |

### Folders & identity tab

**Section error banner:** shows the latest load error from this tab with a **Retry** button that reloads TOTP status and, for admins, connectors, SSO providers and directory configuration.

**Two-factor authentication (TOTP)**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/auth/mfa/status` |
| Status line | Display | "TOTP enabled" + `Protected`, "Verification pending" + `Not enabled` (status response has `pending: true`), or "TOTP not enrolled" + `Not enabled`; `Remaining recovery codes: <n>`; `Enrolled <timestamp>` when known | — | — |
| **Enroll TOTP MFA** / **Re-enroll TOTP secret** | Primary button, shown when MFA is not enabled; reads **Re-enroll TOTP secret** while verification is pending | — | — | With authentication on, toggles the password form below. With `--no-auth`, calls `POST /api/v4/auth/mfa/enroll` with body `{}` directly. |
| **Confirm your current password** + **Generate secret** | Password field and submit button, shown only with authentication on | Empty | UI: blank → "Enter your current password to start MFA enrollment." Backend: API keys rejected; `409` if MFA already enabled; `401 "Invalid current password"`; rate-limited (5 attempts) | `POST /api/v4/auth/mfa/enroll` body `{"current_password":"…"}`. **Cancel** hides the form and clears the password. |
| Base32 secret + **Copy** | Display + button | — | — | Copies the secret; toast "Copied Base32 TOTP secret" |
| Provisioning URI + **Copy URI** | Display + button | `otpauth://` URI, issuer `Gantry` | — | Copies; toast "Copied otpauth:// URI" |
| Recovery codes (shown once) + **Copy all codes** | 8 codes + button | — | — | Copies codes one per line; toast "Copied all recovery codes" |
| **2. Verify 6-digit authenticator code** | Text, numeric, max 6, placeholder `000000`; non-digits are stripped as you type | Empty | UI: "Enter a valid 6-digit TOTP authenticator code." Backend: `400 "MFA enrollment has not been started for this user"`, `409 "MFA is already enabled for this account"`, `401 "Invalid TOTP verification code"`, `401 "TOTP code has already been used; wait for the next 30-second window"`, `429 "Too many MFA verification attempts; please wait before retrying"` | — |
| **Verify & activate** | Submit button | — | As above | `POST /api/v4/auth/mfa/verify` body `{"totp_code":"123456"}` |
| **Disable MFA** | Danger button, shown when MFA is enabled or verification is pending | — | — | Toggles the disable form |
| **Confirm disable MFA (enter current 6-digit code or recovery code)** | Text, placeholder "6-digit TOTP or recovery code". Label reads "Cancel pending enrollment (no code required)" while verification is pending | Empty | UI (MFA enabled): blank → "Enter a current 6-digit TOTP code or recovery code to disable MFA." Six digits are sent as `totp_code`, anything else as `recovery_code`. Backend (MFA enabled): `401 "Valid totp_code or recovery_code is required to disable MFA"`; `429 "Too many MFA disable attempts; please wait before retrying"` | — |
| **Current password** | Password field, shown only when MFA is enabled and authentication is on | Empty | UI: blank → "Enter your current password to disable MFA." Backend: `401 "Invalid current password"` | Sent as `current_password` |
| **Confirm disable** | Danger submit | — | As above | `POST /api/v4/auth/mfa/disable`. Toast "TOTP MFA has been disabled for your account." or, for a pending enrolment, "Pending TOTP enrollment cancelled." |
| **Cancel** | Button | — | — | Hides the disable form and clears the password |

After a page reload, a pending (unverified) enrolment shows "Verification pending" with the verify form, so you can still finish it. The secret and recovery codes are not shown again; use **Re-enroll TOTP secret** to issue new ones, or **Disable MFA** to cancel the pending enrolment.

**Watched folders (admin)**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/transfer/connectors` |
| Last sweep block + dismiss (×, "Dismiss sweep result") | Display | `Last sweep (<id>): processed=… · released=… · quarantined=…`, then `<filename>: <status> (<reason>)` per file. Statuses: `released`, `quarantined`, `skipped`, `error`. | — | Hides the block |
| **Sweep now** | Button per connector | — | Backend: `404` unknown connector; `409 "Transfer connector '<id>' is currently disabled"` for paused connectors (the button is still shown); `409 "Transfer connector '<id>' sweep is already in progress"` | `POST /api/v4/transfer/connectors/{id}/run` body `{}`. Processes up to 32 files. |
| Edit (pencil, label "Edit `<id>`") | Icon button | — | — | Loads the connector into the form |
| Delete (bin, label "Delete `<id>`") | Icon button, no confirmation | — | — | `DELETE /api/v4/transfer/connectors/{id}` |
| **Reset** | Button | — | — | Clears the form to defaults |
| **Connector ID \*** | Text, placeholder "diode-inbox-01", `required` | Empty | Lower-cased by the UI, then must match `^[a-z0-9][a-z0-9_-]{0,63}$`: "Connector ID must use lowercase letters, digits, hyphens, or underscores." Backend: 1–64 ASCII alphanumerics, `-`, `_`. | Path parameter and `id` |
| **Display name** | Text, placeholder "Low-to-High Dropzone" | Empty | Blank → the ID | `name` |
| `watch_subdir` | Text | `inbox` | UI: no `..` ("Subdirectories must remain confined under the watch root (no ".." traversal)."). Backend: non-empty relative POSIX path under `<data_dir>/transfers/`, no `.`/`..` components, no null bytes, no symlinked root (`400 "Invalid watch_subdir: …"`). | `watch_subdir` |
| `output_subdir` | Text | `released` | Same; also all three directories must be distinct and not nested (`400 "<a> and <b> must be distinct and non-nested directories"`) | `output_subdir` |
| `quarantine_subdir` | Text | `quarantine` | Same | `quarantine_subdir` |
| **Directional policy** | Select | Loaded policies (or the three built-in names); default `one-way-low-to-high` | — | `directional_policy_name` |
| **Gatekeeper profile** | Select | Loaded profiles; default `default` | — | `profile_name` |
| **Poll interval (s)** | Number, min 5, max 86400 | `30` | UI floors at 5; backend clamps 5–86400 | `poll_interval_secs` (see known issues: no automatic polling found) |
| **Source classification** | Select | Classification options; default unrestricted | — | `classification` |
| **Target classification** | Select | Same | — | `target_classification` |
| **Enabled** | Checkbox | Checked | — | `enabled`; list shows `Enabled` or `Paused` |
| **Remove source file after ingest** | Checkbox | Checked | — | `delete_source_after_ingest` |
| **Save connector** | Submit | — | Backend errors above | `PUT /api/v4/transfer/connectors/{id}` |

The form always sends `kind: "watched_folder"` for new connectors. There is no kind selector.

**OIDC & LDAPS (admin): OIDC / SSO providers**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | — | `GET /api/v4/auth/sso/providers` |
| Provider row | Display | Name, ID, `Enabled`/`Disabled`, issuer URL, `Client: <id>`, `Secret env: $<name>`, `Claim: <group claim>` | — | — |
| Edit (pencil) / Delete (bin) | Icon buttons, delete has no confirmation | — | — | Edit loads the provider into the form; delete calls `DELETE /api/v4/auth/sso/providers/{id}` |
| **Reset** | Button | — | — | Clears the form |
| **Provider ID \*** | Text, placeholder "keycloak-gov", `required` | Empty | Lower-cased, then `^[a-z0-9][a-z0-9_-]{0,63}$`: "Provider ID must use lowercase letters, digits, hyphens, or underscores." | Path parameter and `id` |
| **Display name** | Text, placeholder "Agency OIDC" | Empty | Blank → ID | `name` |
| **Issuer URL \*** | Text, placeholder "https://idp.agency.internal/realms/gantry", `required` | Empty | UI: "Issuer URL and Client ID are required." Backend validates by building a test authorise URL; failures return `400` with the validator's message. | `issuer_url` |
| **Client ID \*** | Text, placeholder "gantry-web", `required` | Empty | As above | `client_id` |
| **Client secret env var** | Text, placeholder "GANTRY_OIDC_CLIENT_SECRET" | `GANTRY_OIDC_CLIENT_SECRET` | Backend: must start with `GANTRY_OIDC_`, ≤ 128 characters, only `A–Z`, `0–9`, `_` (`400 "client_secret_env must start with 'GANTRY_OIDC_' and contain only uppercase ASCII letters, digits, and underscores"`) | `client_secret_env` |
| **Group claim** | Text, placeholder "groups" | `groups` | — | `group_claim` |
| **Scopes** | Text, placeholder "openid, profile, email, groups" | `openid, profile, email, groups` | Split on commas and whitespace; empty → `openid`, `profile`, `email` | `scopes` |
| **Provider protocol** | Select | `OIDC (PKCE S256)` = `oidc` (default), `OAuth 2.0` = `oauth2`, `SAML 2.0` = `saml` | Backend accepts only these three | `kind` |
| **Redirect URI (absolute)** | Text, placeholder "https://gantry.agency.gov.au/api/v4/auth/oidc/callback" | `<browser origin>/api/v4/auth/oidc/callback` | Backend URL validation when non-empty | `redirect_uri` |
| **Group → role mappings** | Row editor (**Add mapping**, two text fields "Directory / IdP group" and value placeholder "approver, admin", remove ×) | No rows ("No group mappings configured.") | Rows with a blank group or no roles are dropped; roles split on commas | `role_mappings` |
| **Group → clearance mappings** | Row editor, value placeholder "SECRET" | No rows | Rows with blank group or value are dropped | `clearance_mappings` |
| **Enable OIDC provider** | Checkbox | Checked | — | `enabled` |
| **Save OIDC provider** | Submit | — | As above | `PUT /api/v4/auth/sso/providers/{id}` |

**OIDC & LDAPS (admin): Active Directory / LDAPS**

| Control | Type | Options/default | Validation | Action/API |
| --- | --- | --- | --- | --- |
| **Reload** | Button | — | — | `GET /api/v4/auth/directory` |
| **Enable LDAPS / AD directory integration** | Checkbox + status (`Active`/`Disabled`, reflects the unsaved checkbox) | Server value (default off) | Backend: enabled with blank host → `400 "Directory host is required when directory synchronization is enabled"` | `enabled` |
| **Transport** | Select | `LDAPS (TLS 636)` = `ldaps` (default), `LDAP + StartTLS` = `ldap_starttls` | Backend rejects anything else: `400 "Directory protocol must be 'ldaps' or 'ldap_starttls' (plaintext LDAP is not permitted)"` | `protocol`. Changing it does not change the port. |
| **Directory host** | Text, placeholder "ad.agency.internal" | Server value | See Enable | `host` |
| **Port** | Number, 1–65535 | Server value (default 636) | Non-numeric → 636 | `port` |
| **Base DN** | Text | Server value; UI placeholder default `DC=agency,DC=internal` only if the server omits the field | — | `base_dn` |
| **Bind DN** | Text | Server value; fallback `CN=svc-gantry,OU=ServiceAccounts,DC=agency,DC=internal` | — | `bind_dn` |
| **Bind password env var** | Text | Server value; fallback `GANTRY_LDAP_BIND_PASSWORD` | Blank is stored as unset; no format check | `bind_password_env` |
| **User search filter** | Text | Server value (server default `(objectClass=person)`) | — | `user_filter` |
| **Group search filter** | Text | Server value | — | `group_filter` |
| **Sync interval (min)** | Number, 1–1440 | Server value (default 15) | Non-numeric → 15; backend clamps 1–1440 | `sync_interval_mins` |
| **AD group DN → role mappings** | Row editor, value placeholder "approver, user" | Server mappings | As OIDC | `role_mappings` |
| **AD group DN → clearance mappings** | Row editor, value placeholder "PROTECTED" | Server mappings | As OIDC | `clearance_mappings` |
| **Save directory configuration** | Submit | — | As above | `PUT /api/v4/auth/directory` |

Static notes in this panel: "TLS required (`ldaps` or `ldap_starttls`); plaintext LDAP is rejected." and "Bind passwords are read from the host environment variable at runtime and never stored in SQLite."

## User flows

### 1. Submit a low-to-high transfer

1. Open **Policies & submit**.
2. Click **Use policy** on `one-way-low-to-high` (or pick it in **Directional policy**). The source and target domains change to `PROTECTED` and `SECRET`. Toast: `Applied directional policy "one-way-low-to-high" to transfer form.`
3. Under **Transfer payload**, click **Choose file** and pick the file, or switch to **Paste text**.
4. Choose a **Gatekeeper profile**.
5. Set **Source classification** lower than **Target classification**. Direction is computed from the two classifications by lattice dominance: target dominates source → `low_to_high`; equal → `lateral`; source dominates target or incomparable markings → `high_to_low`.
6. Optionally fill the password, idempotency key, callback URL, retention purpose and **Mark urgent**.
7. Click **Submit transfer**.
8. Results:
   - Released: success toast `Transfer "<file>" passed directional & Gatekeeper gates and was released.`; the outcome panel shows `Outcome: released` and, if CDR produced output, **Download sanitized output**. The transfer is also stored with status `approved_released`.
   - Held: info toast `Transfer "<file>" placed in quarantine (<tx-id>).`; `Outcome: quarantined` with **Inspect queue →**.
   - Blocked: error toast `Transfer "<file>" was blocked by policy.`; `Outcome: blocked`. The item is stored as `rejected`.
   - Request error: error toast with the backend message, and the same message in a red box above **Submit transfer**.

A transfer is held (not released) when any of these is true: the directional policy does not allow it; the policy requires human approval for this direction; Gatekeeper does not allow it; **Mark urgent** is ticked; the inline malware scan was skipped (payload larger than 10 MiB); decryption failed; or content inspection found marking, MIP label, RMS, dirty-word, caveat or structured-data issues. Under `one-way-low-to-high` (CDR and DLP required), a file that CDR cannot clean or sanitise, or that has a DLP match, is held.

After a successful submit the queue is reloaded in the background.

### 2. Submit a high-to-low transfer

1. Pick a policy that allows high-to-low (`bidirectional-controlled` or `external-exchange`, or a custom policy). Under `one-way-low-to-high` a high-to-low transfer is held as `directional_blocked` and can never be approved or downloaded.
2. Set **Source classification** higher than **Target classification**.
3. Submit as in flow 1. With the built-in policies, high-to-low always requires human approval, so the outcome is `quarantined`. Any `callback_url` is not notified until the final review.
4. Ask a different person with the `approver` role (or an admin) to review it (flow 5).

### 3. Retry safely with an idempotency key

1. Click **UUID** next to **Idempotency-Key header (optional)** before the first submit.
2. Submit. If you submit again with the same key and identical inputs within 24 hours, the backend returns the cached decision and the panel shows "Idempotent replay (cached decision)". No sanitised download is offered on a replay.
3. Same key with any different input (file, policy, profile, classifications, domains, urgent, callback, retention purpose, password): `409 "Idempotency-Key already used with different request payload"`.
4. Same key while the first request is still running: `409 "Transfer with this Idempotency-Key is currently in progress; retry shortly"`.

### 4. Find a held transfer

1. Open **Quarantine** (or click **Inspect queue →** in the outcome panel, which opens the tab with the item selected).
2. Click a status filter, type in the filter box, or both.
3. Click a row to load it in **Review decision**.

### 5. Approve a transfer (single approver)

Requirements: you are an admin or have the `approver` role; you are not the transfer's submitter or sponsor; you have the clearance for its source, target and any detected marking; and, if the server sets `GANTRY_REQUIRE_MFA`, you have active TOTP MFA.

1. Select a `Pending review` item.
2. Read the details and **Hold reasons**.
3. Type an **Audit justification**.
4. Click **Approve & release**.
5. On success: toast `Transfer "<file>" approved and released.`, the queue reloads, and the item shows `Approved & released` with **Download released file** (if the policy needs only one approval; see flow 6).

The backend refuses approval (403) when:

- The governing policy has been deleted: "Directional policy '<name>' no longer exists; transfer cannot be approved".
- The file is RMS-protected: "RMS-encrypted files cannot be inspected by the gateway and cannot be approved for release; remove RMS protection and resubmit".
- The transfer is high-to-low and the policy forbids it: "Policy '<name>' prohibits high-to-low release; this unidirectional block cannot be approved".
- The transfer fails the live policy evaluation or was held as `directional_blocked`, and there is no permitted admin urgent override: "Transfer violates current directional policy and cannot be approved without an administrator urgent_override permitted by policy".
- There is no CDR-clean artefact while hazards are present or the policy requires CDR, or there are content-policy hazards, and there is no permitted admin urgent override: "Cannot approve transfer with unresolved security or content-policy hazards without a permitted administrator urgent_override".

Other review failures: `409 "Transfer '<id>' is in status '<status>' and cannot be reviewed"`; `409 "Transfer '<id>' has expired and cannot be reviewed"`; `409 "Transfer '<id>' was already reviewed, updated, or expired concurrently"`; `403 "Organization policy (GANTRY_REQUIRE_MFA) requires active TOTP MFA enrollment before approving or reviewing cross-domain transfers"`.

### 6. Approve as a second (or further) approver

A directional policy's `required_approvals` (1–10, default 1 for all built-ins) sets how many distinct people must approve. The stricter of the value stored on the transfer and the current policy value applies.

1. The first approver completes flow 5. If more approvals are needed, the backend records the approval but leaves the item `pending_review`. The page still shows the success toast `… approved and released.` (see known issues); the item stays in **Pending review** after the reload.
2. A different approver selects the same item, enters a justification and clicks **Approve & release**.
3. When the count of distinct approvers reaches the requirement, the status changes to `approved_released`.
4. If the same person approves twice: `409 "Reviewer '<name>' has already approved transfer '<id>'; a distinct approver is required to satisfy quorum"`.

The page does not show how many approvals have been collected or are still needed.

### 7. Reject a transfer

1. Select a `Pending review` item you are allowed to review.
2. Enter an **Audit justification**.
3. Click **Reject**. Toast: `Transfer "<file>" rejected.` The status becomes `Rejected`. Any external shares bound to this transfer are revoked.

### 8. Mark a transfer remediated

1. Select a `Pending review` item, enter a justification and click **Mark remediated**.
2. Toast: `Transfer "<file>" marked remediated.` The status becomes `Remediated`; the held payload is not released, and any bound external shares are revoked.

### 9. Use the urgent override (administrators)

1. As an admin (session login, or API key with `E`), select a `Pending review` item whose policy has `allow_urgent_override` on (`bidirectional-controlled`, `external-exchange`; not `one-way-low-to-high`).
2. Enter a justification, tick **Urgent / out-of-hours override**, and click **Approve & release**.
3. The override allows approval past directional and hazard checks (but never a high-to-low release under a policy that forbids high-to-low, and never an RMS-protected file). The decision is logged with `urgent_override: true` and the panel later shows "Urgent / out-of-hours override logged".

Non-admin approvers can tick the box, but every review then fails with `403 "Only an administrator with extended (E) privileges may use urgent_override"`.

### 10. Download a released file

1. In **Quarantine**, click **Download** on an `Approved & released` row, or select it and click **Download released file**.
2. On success the browser saves the file and shows `Downloaded released file "<file>"`. The CDR-clean artefact is served when one exists.
3. Failures (error toast with the message, or `Download failed (<status>)` if the response has no JSON):
   - `403 "Insufficient permissions to download this transfer"` (not submitter, approver, auditor or admin).
   - `403 "Transfer '<id>' has expired and is no longer available for download"`.
   - `403 "Directional policy '<name>' no longer exists; transfer download is blocked"`.
   - `403 "Policy '<name>' prohibits high-to-low release; download is blocked"`.
   - `403 "Current directional policy '<name>' prohibits releasing this transfer"` (policy changed since approval).
   - `403 "Transfer policy requires a CDR-cleaned artifact; raw original download is blocked"`.
   - `403 "Insufficient classification clearance"`.

### 11. Create an upload dropbox (write-only)

1. Open **External shares**.
2. Enter **Entity name** and optionally **Folder label**.
3. Leave **Access mode** as `Upload dropbox (write_only)` and choose the **Gatekeeper profile** that will screen uploads.
4. Set **Expires in (hours)**, **Max uses (1 = one-time)**, optionally a **Passphrase**, **Retention (days)** and **Retention purpose**.
5. Click **Create share & generate token**.
6. Toast `Created external share for "<entity>".` The **Share token created — <entity>** banner shows the token and public URL. Click **Copy URL** (and **Copy token** if needed) before dismissing. Send any passphrase by a different channel.
7. The new share appears in the list.

Uploads through the public page are evaluated under the `external-exchange` policy, recorded with submitter `external:<entity name>` and sponsor = the share creator. The creator therefore cannot review those uploads.

### 12. Create a download share (read-only) or read/write share

1. You must be an approver or admin.
2. Choose `Download share (read_only)` or `Read / write (read_write)` and enter the 64-character **File SHA-256** (required for read-only, optional for read/write).
3. For files above the unrestricted classification, first complete an approved `high_to_low` or `external_egress` transfer of that file that someone else submitted and someone other than its submitter/sponsor approved (see the validation in Controls). The share expiry is cut short to the release's retention expiry if that is earlier.
4. Click **Create share & generate token** and copy the token or URL as in flow 11.

### 13. Revoke a share

1. In the **External shares** list, click **Revoke** on the share. There is no confirmation.
2. Success: toast `Revoked external share for "<entity>".` and the share shows `Revoked`.
3. Failure: `403 "Only the share creator or an administrator may revoke this share"`, or `404 "External share '<id>' not found"`.

The backend also revokes a share automatically after 10 failed passphrase attempts.

### 14. Enrol TOTP MFA

1. Open **Folders & identity**.
2. In **Two-factor authentication (TOTP)**, click **Enroll TOTP MFA**. With authentication on, enter your password in **Confirm your current password** and click **Generate secret**.
3. On success: toast "MFA secret generated. Add it to your authenticator app and verify with a 6-digit code." The **1. Save secret and recovery codes** block shows the Base32 secret, the provisioning URI and 8 recovery codes. Copy them now; they are not shown again.
4. Enter the current code under **2. Verify 6-digit authenticator code** and click **Verify & activate**.
5. On success: toast "TOTP MFA verified and activated." Status becomes "TOTP enabled" / `Protected`. The backend also revokes all of your API keys, deletes all your sessions and issues a new session cookie.

### 15. Disable TOTP MFA

1. Click **Disable MFA**.
2. Enter a current 6-digit code or a recovery code and, with authentication on, your **Current password**, then click **Confirm disable**.
3. On success: toast "TOTP MFA has been disabled for your account."; other sessions are signed out.

For a pending (unverified) enrolment, **Confirm disable** cancels it without a code or password (toast "Pending TOTP enrollment cancelled.").

### 16. Add a watched folder (administrators)

1. In **Folders & identity → Watched folders**, fill **Connector ID**, optionally **Display name**.
2. Set `watch_subdir`, `output_subdir` and `quarantine_subdir`. These are relative to `<data_dir>/transfers/` and must be distinct and not nested.
3. Choose **Directional policy**, **Gatekeeper profile**, **Poll interval (s)**, **Source classification** and **Target classification**.
4. Leave **Enabled** and **Remove source file after ingest** ticked unless you have a reason not to.
5. Click **Save connector**. Toast: `Saved watched folder connector "<id>".` The form resets and the list reloads.

### 17. Run a sweep

1. Click **Sweep now** on an enabled connector.
2. The backend creates the three directories if needed and processes up to 32 files from `watch_subdir`. Released files go to `output_subdir`; held files go to `quarantine_subdir` and the quarantine queue, with submitter `connector:<id>` and sponsor = the admin who ran the sweep (so that admin cannot review them).
3. Toast `Sweep "<id>": <n> processed, <n> released, <n> quarantined.` and the **Last sweep** block lists per-file results.

### 18. Edit or delete a watched folder

1. Click the pencil to load a connector; the heading changes to `Edit connector: <id>`. Change fields and click **Save connector**.
2. Click the bin to delete. Toast `Deleted watched folder connector "<id>".` There is no confirmation.

Editing through this form can drop fields the form does not show; see known issues.

### 19. Configure an OIDC/SSO provider (administrators)

1. Export the client secret on the Gantry host in a variable whose name starts with `GANTRY_OIDC_`.
2. In **Configure OIDC provider**, fill **Provider ID**, **Display name**, **Issuer URL**, **Client ID**, **Client secret env var**, **Group claim**, **Scopes**, **Provider protocol** and **Redirect URI (absolute)**.
3. Add group → role and group → clearance mappings.
4. Leave **Enable OIDC provider** ticked to make it available at login.
5. Click **Save OIDC provider**. Toast `Saved OIDC/SSO provider "<id>".` The form resets and the list reloads.
6. To change a provider, click its pencil, edit, and save. To remove it, click the bin (toast `Deleted OIDC provider "<id>".`).

Login starts at `GET /api/v4/auth/oidc/{id}/authorize`, which only works for enabled providers. Whether `oauth2` and `saml` providers have a working login flow is not clear from the code reviewed; the authorise and callback handlers are OIDC-oriented.

### 20. Configure AD/LDAPS (administrators)

1. Export the bind password on the Gantry host (for example `GANTRY_LDAP_BIND_PASSWORD`).
2. In **Active Directory / LDAPS**, tick **Enable LDAPS / AD directory integration**.
3. Choose **Transport**, then set **Port** to match (636 for LDAPS, typically 389 for StartTLS; the port does not change automatically).
4. Fill **Directory host**, **Base DN**, **Bind DN**, **Bind password env var**, both search filters, **Sync interval (min)** and the group mappings.
5. Click **Save directory configuration**. Toast "Saved AD/LDAP directory sync configuration." and the form reloads from the server.

### Not on this page

Diode bundle packaging/ingest, structured-payload validation, signed release receipts, transfer status lookup, the monthly transfer report, directional policy editing, and domain/route/rule management are not exposed in this page's UI. Some have API endpoints (listed below) but no controls here. Audit log export is not part of this page.

## States and errors

### Loading

- Quarantine queue: "Loading quarantine queue…" with a spinner, only while loading with no items yet. Afterwards the **Refresh** icon spins.
- Directional policies: "Loading directional policies…".
- External shares: "Loading external shares…".
- Connectors: "Loading connectors…".
- TOTP, SSO and directory: only the Refresh/Reload icon spins.
- Buttons that send requests show a spinner and are disabled while the request runs (**Submit transfer**, decision buttons, **Download**, **Create share & generate token**, **Revoke**, **Sweep now**, delete icons, the various Save buttons, **Verify & activate**, **Confirm disable**). **Enroll TOTP MFA** and **Generate secret** are disabled while enrolling.

### Empty states

| Where | Text |
| --- | --- |
| Quarantine queue | "No quarantined transfers match this filter." / "Held high-to-low releases, encrypted archives, and DLP holds appear here." |
| Review decision | "Select a transfer to inspect metadata and record a decision." (only when the filtered list is empty and nothing is selected) |
| Directional policies | "No directional policies returned from `/api/v4/transfer/policy`." |
| Transfer outcome | "Submit a transfer to inspect its release or quarantine verdict." |
| External shares | "No external shares found for this filter." |
| Watched folders | "No watched folders configured. Create one using the form." |
| Mapping editors | "No group mappings configured." |
| OIDC providers | No message; the list is simply not shown when there are none. |

### Errors

- **Page-level banner** (red, with **Retry**): shows the most recent failure from loading the queue ("Failed loading quarantine queue" if no message), policies ("Failed loading directional policies") or shares ("Failed loading external shares"). All three loaders share one slot, and any successful load clears it, so one failure can be hidden by another call succeeding.
- **Folders & identity banner** (red, with **Retry**): same behaviour for "Failed loading MFA status", "Failed loading connectors", "Failed loading SSO providers", "Failed loading directory config".
- Gatekeeper profile load failures are silent; the fallback list is used.
- Action failures appear as error toasts containing the backend message, or the fallback texts: "Failed to submit quarantine review", "Unable to download released file", "Cross-domain transfer submission failed", "Failed to create external share", "Failed to revoke external share", "Failed to enroll TOTP MFA", "MFA verification code rejected", "Failed to disable MFA", "Failed to save watched folder connector", "Failed to execute connector sweep", "Failed to delete connector", "Failed to save OIDC provider", "Failed to delete OIDC provider", "Failed to save directory configuration".
- Network failure: "Network error — unable to reach Gantry server" (or the browser's message).

### Permission-denied behaviour

- **Quarantine, you submitted or sponsored the item:** red alert "Separation of duties: submitter cannot self-approve" — "Signed in as `<you>`, who submitted this transfer. Another authorized reviewer (`approver` or `admin`) must review and release it." Justification, override and all three buttons are disabled. The comparison is case-insensitive and covers the sponsor too. If the backend is reached anyway (for example by API), it returns `403 "Separation of duties violation: submitter cannot review or approve their own transfer"` or `403 "Separation of duties violation: share or connector sponsor cannot review or approve transfers they sponsored"` and writes a `transfer.sod_blocked` audit entry. Admins are not exempt.
- **Quarantine, you are not an approver or admin:** amber notice "Reviewer authorization required" — "Only accounts with `approver` or `admin` privileges may approve, remediate, or reject quarantined transfers." Controls are disabled. Backend: `403 "Approver or administrator role required to review quarantined transfers"`. Users without approver, auditor or admin roles only see their own submissions in the queue.
- **Folders & identity, non-admin:** **Watched folders** shows "Administrator privileges are required to manage watched folders."; **OIDC & LDAPS** shows "Administrator privileges are required to configure OIDC and LDAPS identity providers." No admin API calls are made. The TOTP section still works.
- **External shares, non-approver choosing a read-capable mode:** the form submits and the backend returns 403 (see Controls).
- **Clearance:** items above your clearance are omitted from the quarantine and share lists; direct actions on them return `403 "Insufficient classification clearance"`.

### Known issues observed in the code

These are behaviours of the current code, not intended usage:

1. **Urgent override checkbox is offered to non-admin approvers**, but any review with it ticked fails with 403.
2. **Partial-quorum approvals show a "approved and released" toast** even though the item stays `pending_review` until enough distinct approvers have approved.
3. **Callback URL placeholder uses a forbidden host.** `*.internal` hosts are always rejected by the backend.
4. **Editing a connector can drop fields.** The page keeps only the fields it shows; `mft_config`, `retention_days` and `retention_purpose` are lost on save, and any kind other than `scheduled_pull` (for example `sftp`, `s3`) is rewritten to `watched_folder`.
5. **Editing an OIDC provider resets hidden settings.** The backend never returns `client_secret_env` in the list, so the page shows `$GANTRY_OIDC_CLIENT_SECRET` for every provider and saves that default on edit. `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `allowed_tenant_ids` and `allow_jit_provisioning` are also dropped on save.
6. **No automatic connector polling found.** `poll_interval_secs` is stored, but no server task that runs connectors on a schedule was found (`is_connector_due` is only referenced by tests). Sweeps appear to run only via **Sweep now**.
7. **No LDAP client found.** The directory configuration is stored and returned, but no code that connects to the directory or syncs users was found in the server crates.
8. Upper-case connector or provider IDs created through the API are lower-cased by the page on save, which creates a new record instead of updating the original.

## Related API endpoints

| Method | Path | Auth | Used by |
| --- | --- | --- | --- |
| GET | `/api/v4/transfer/quarantine` | Signed in (results filtered) | Quarantine list |
| GET | `/api/v4/transfer/quarantine/{id}` | Signed in (filtered) | Not called by the page |
| POST | `/api/v4/transfer/quarantine/{id}/review` | Approver or admin | Approve / Mark remediated / Reject |
| GET | `/api/v4/transfer/quarantine/{id}/download` | Submitter, approver, auditor or admin | Download, Download released file |
| GET | `/api/v4/transfer/policy` | Signed in | Directional policies, selects |
| PUT/DELETE | `/api/v4/transfer/policy/{name}` | Admin | Not in UI |
| POST | `/api/v4/transfer/submit` | Signed in | Submit transfer |
| GET | `/api/v4/gatekeeper/profile` | Signed in | Profile selects |
| GET, POST | `/api/v4/shares` | Signed in | Share list, Create share |
| DELETE | `/api/v4/shares/{id}` | Creator or admin | Revoke |
| GET | `/api/v4/public/share/{token}` (+ `/upload`, `/download`) | Token (+ passphrase) | Public share page `/share/:token`, not this page |
| GET | `/api/v4/auth/mfa/status` | Signed in | TOTP status |
| POST | `/api/v4/auth/mfa/enroll`, `/verify`, `/disable` | Signed in, interactive session | TOTP controls |
| GET | `/api/v4/transfer/connectors` | Admin | Watched folders list |
| PUT/DELETE | `/api/v4/transfer/connectors/{id}` | Admin | Save connector, delete |
| POST | `/api/v4/transfer/connectors/{id}/run` | Admin | Sweep now |
| GET | `/api/v4/auth/sso/providers` | Public (admins get full config) | OIDC provider list |
| PUT/DELETE | `/api/v4/auth/sso/providers/{id}` | Admin | Save / delete OIDC provider |
| GET | `/api/v4/auth/oidc/{id}/authorize`, `/api/v4/auth/oidc/callback` | Public | SSO login, not this page |
| GET/PUT | `/api/v4/auth/directory` | Admin | Active Directory / LDAPS |
| GET | `/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`; POST `/api/v4/transfer/receipt/verify` | Various | Not in UI |
