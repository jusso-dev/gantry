import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // How-to: cross-domain transfers & external dropboxes
  // ---------------------------------------------------------------------------
  {
    slug: 'cross-domain-transfers',
    group: 'How-to guides',
    title: 'Cross-domain transfers & external dropboxes',
    summary:
      'Submit files across security domains under a directional policy, review held transfers under two-person Separation of Duties, share upload dropboxes and download links with external parties, and set up watched folders and identity providers.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'who-can-do-what',
        heading: 'Who can do what',
        paragraphs: [
          'Any signed-in user can open Transfers (`/transfers`). Each action is then checked by the server. An "approver" is an account with the `approver` role or an administrator; an "auditor" is an account with the `auditor` role or an administrator. API keys used as an administrator also need the `E` (extended) ACL.',
        ],
        table: {
          headers: ['Task', 'Who can do it'],
          rows: [
            { cells: ['Submit a transfer', 'Any signed-in user, for a source classification within their clearance'] },
            {
              cells: [
                'See the quarantine queue',
                'Approvers, auditors and admins see every item within their clearance; everyone else sees only their own submissions',
              ],
            },
            {
              cells: [
                'Approve, remediate or reject a held transfer',
                'An approver or admin who is neither the submitter nor the sponsor of that transfer',
              ],
            },
            { cells: ['Use the urgent override', 'Administrators only, and only where the directional policy allows it'] },
            { cells: ['Download a released file', 'The submitter, an approver, an auditor or an admin, within clearance'] },
            { cells: ['Create an upload dropbox (`write_only`)', 'Any signed-in user (non-admins are limited to 50 active shares)'] },
            { cells: ['Create a download (`read_only`) or `read_write` share', 'Approvers and admins'] },
            { cells: ['Revoke a share', 'The share’s creator or an admin'] },
            { cells: ['Enrol or disable TOTP', 'Each user for their own account, from an interactive session (not an API key)'] },
            { cells: ['Watched folders, OIDC/SSO providers, AD/LDAPS', 'Administrators only'] },
          ],
        },
      },
      {
        id: 'submit-transfer',
        heading: '1. Submit a low-to-high transfer',
        callout: {
          tone: 'info',
          title: 'Direction comes from classifications, not domains',
          body: 'Source and target domains are free-text labels. Gantry decides the direction by comparing the two classifications: target higher than source is `low_to_high`; equal is `lateral`; source higher than target, or markings that cannot be compared, is `high_to_low`.',
        },
        steps: [
          {
            title: 'Open Transfers → Policies & submit',
            body: 'The tab lists the directional policies as cards. The built-ins are `one-way-low-to-high` (high-to-low is blocked; CDR and DLP required), `bidirectional-controlled` and `external-exchange` (both allow high-to-low, but only after human approval). Directional policies cannot be created or edited on this page; that is an admin API call (`PUT /api/v4/transfer/policy/{name}`).',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Pick a policy',
            body: 'Click Use policy on a card, or choose it in Directional policy. Use policy also copies the policy’s source and target domains into the form (for `one-way-low-to-high` they become `PROTECTED` and `SECRET`). It does not change the classifications.',
          },
          {
            title: 'Add the payload',
            body: 'Under Transfer payload, click Choose file, or switch to Paste text and type or paste content (the samples `Clean Briefing`, `DLP Sensitive Draft` and `Spoofed PDF Payload` fill the form for testing). If you submit with nothing selected you see "Select a file to transfer or switch to text paste mode." An empty payload is rejected with `Transfer payload cannot be empty`; files over the engine’s maximum size are rejected with `413`.',
          },
          {
            title: 'Choose the profile and classifications',
            body: 'Pick the Gatekeeper profile that screens the file, and set Source classification lower than Target classification. A source classification above your clearance is rejected with `Insufficient classification clearance`. If the same file is already stored in Gantry at a higher classification, the source classification is raised to match.',
          },
          {
            title: 'Fill the optional fields',
            body: 'File decryption password unlocks a password-protected ZIP, 7z or PDF in memory. Idempotency-Key makes retries safe (see below). Callback URL must be `https://` and its host must be listed in `GANTRY_CALLBACK_ALLOWED_HOSTS`, otherwise the submit fails with `Transfer callback_url rejected: <reason>`. Retention purpose defaults to `Cross-domain operational exchange`. Mark urgent always holds the transfer for human review.',
          },
          {
            title: 'Click Submit transfer and read the outcome',
            body: 'Released: toast `Transfer "<file>" passed directional & Gatekeeper gates and was released.` and, if CDR produced output, Download sanitized output. Held: toast `Transfer "<file>" placed in quarantine (<tx-id>).` with Inspect queue →. Blocked: toast `Transfer "<file>" was blocked by policy.`; the item is stored as `Rejected`. A request error shows the server message as a toast and in a red box above the button.',
          },
        ],
      },
      {
        id: 'why-held',
        heading: 'Why a transfer is held',
        paragraphs: ['A transfer goes to the quarantine queue instead of being released when any of these is true:'],
        bullets: [
          'The directional policy does not allow this direction, or requires human approval for it.',
          'The Gatekeeper profile does not allow the file.',
          'Mark urgent was ticked (reason `manual_hold`).',
          'The inline malware scan was skipped because the payload is larger than 10 MiB.',
          'Decryption failed.',
          'Content inspection found classification marking, MIP label, RMS, dirty-word, caveat or structured-data issues.',
          'Under `one-way-low-to-high`, CDR could not clean or sanitise the file, or DLP found a match.',
        ],
      },
      {
        id: 'high-to-low',
        heading: '2. Submit a high-to-low transfer',
        steps: [
          {
            title: 'Pick a policy that allows high-to-low',
            body: 'Use `bidirectional-controlled`, `external-exchange` or a custom policy. Under `one-way-low-to-high` a high-to-low transfer is held as `directional_blocked` and can never be approved or downloaded.',
          },
          {
            title: 'Set source above target and submit',
            body: 'With the built-in policies, high-to-low always needs human approval, so the outcome is `quarantined`. A callback URL is not notified until the final review.',
          },
          {
            title: 'Ask a second person to review it',
            body: 'A different account with the `approver` role (or an admin) reviews it in the Quarantine tab. You cannot review your own transfer.',
          },
        ],
      },
      {
        id: 'idempotency',
        heading: 'Retry safely with an idempotency key',
        steps: [
          {
            title: 'Generate a key before the first submit',
            body: 'Click UUID next to Idempotency-Key header (optional). Keys are up to 128 ASCII characters, scoped to your account and kept for 24 hours.',
          },
          {
            title: 'Resubmit with the same key',
            body: 'Identical inputs within 24 hours return the cached decision, and the outcome panel shows "Idempotent replay (cached decision)". No sanitised download is offered on a replay, because cached responses never store file bytes.',
          },
          {
            title: 'Know the two conflict errors',
            body: 'Same key with any different input: `409 "Idempotency-Key already used with different request payload"`. Same key while the first request is still running: `409 "Transfer with this Idempotency-Key is currently in progress; retry shortly"`.',
          },
        ],
      },
      {
        id: 'quarantine-sod',
        heading: '3. Review a held transfer (Separation of Duties)',
        callout: {
          tone: 'warn',
          title: 'Two-person Separation of Duties is enforced for everyone',
          body: 'The submitter of a transfer, and the sponsor (the creator of the share or the admin who ran the watched-folder sweep that produced it), can never review it, even as an administrator. The console disables the controls and shows "Separation of duties: submitter cannot self-approve"; the server returns `403` and writes a `transfer.sod_blocked` audit entry.',
        },
        steps: [
          {
            title: 'Open Transfers → Quarantine',
            body: 'The page always opens on this tab. Use the status filter (`All`, `Pending review`, `Approved & released`, `Rejected`, `Remediated`, `Expired`) and the text filter (filename, transfer ID, submitter, domains, reason codes). From a submit result, Inspect queue → opens the tab with the item selected.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Select the item and read its hold reasons',
            body: 'The Review decision panel shows submitter, direction, domains, classifications, policy and profile, SHA-256, retention and the Hold reasons. Non-admin submitters see dirty-word details replaced by "File matched one or more restricted policy keywords (details restricted to administrators)".',
          },
          {
            title: 'Enter an Audit justification',
            body: 'It is required for every decision. Without it you see "Provide an audit justification before recording a review decision." The field clears when you select a different item.',
          },
          {
            title: 'Record the decision',
            body: 'Approve & release, Mark remediated or Reject. There is no confirmation dialog. Approve shows `Transfer "<file>" approved and released.`; Reject sets `Rejected`; Mark remediated sets `Remediated` without releasing the payload. Reject and remediate also revoke any external shares bound to that transfer. Every decision is written to the audit log.',
          },
          {
            title: 'If approval is refused',
            body: 'The server refuses with `403` when the policy no longer exists, the file is RMS-protected, the policy prohibits high-to-low release, the transfer fails the live policy check or was `directional_blocked`, or security or content hazards remain unresolved (the last two can be passed only by a permitted admin urgent override). `409` errors mean the item is no longer `pending_review`, has expired, or was reviewed by someone else at the same moment. If the server sets `GANTRY_REQUIRE_MFA`, reviewers need active TOTP MFA.',
          },
        ],
      },
      {
        id: 'quorum',
        heading: 'Policies that need more than one approver',
        callout: {
          tone: 'warn',
          title: 'Partial approvals show a misleading toast',
          body: 'When more approvals are still needed, the first approver still sees `… approved and released.`, but the item stays in Pending review. The page does not show how many approvals have been collected.',
        },
        steps: [
          {
            title: 'First approver approves',
            body: 'A directional policy’s `required_approvals` (1–10; 1 for all built-ins) sets how many distinct people must approve. The stricter of the value stored on the transfer and the current policy value applies.',
          },
          {
            title: 'A different approver approves',
            body: 'When the number of distinct approvers reaches the requirement, the status changes to `Approved & released`. The same person approving twice gets `409 "Reviewer \'<name>\' has already approved transfer \'<id>\'; a distinct approver is required to satisfy quorum"`.',
          },
        ],
      },
      {
        id: 'urgent-override',
        heading: 'Urgent / out-of-hours override (administrators)',
        callout: {
          tone: 'warn',
          title: 'The checkbox is shown to non-admin approvers, but fails for them',
          body: 'Any review with Urgent / out-of-hours override ticked by a non-admin fails with `403 "Only an administrator with extended (E) privileges may use urgent_override"`.',
        },
        steps: [
          {
            title: 'Select an item under a policy that allows the override',
            body: '`bidirectional-controlled` and `external-exchange` allow it; `one-way-low-to-high` does not (`403 "Policy \'<name>\' does not permit urgent_override"`).',
          },
          {
            title: 'Tick the override and approve',
            body: 'Enter a justification, tick Urgent / out-of-hours override and click Approve & release. The override passes directional and hazard checks, but never allows a high-to-low release under a policy that forbids it, and never an RMS-protected file. The decision is logged with `urgent_override: true` and later shows "Urgent / out-of-hours override logged".',
          },
        ],
      },
      {
        id: 'download-released',
        heading: 'Download a released file',
        steps: [
          {
            title: 'Find the released item',
            body: 'In Quarantine, click Download on an `Approved & released` row, or select it and click Download released file. The CDR-clean copy is served when one exists.',
          },
          {
            title: 'If the download is refused',
            body: 'You see the server message: not the submitter, an approver, an auditor or an admin; the transfer has expired; the policy was deleted or now prohibits the release; the policy requires a CDR-cleaned copy and only the original exists; or you lack the clearance.',
          },
        ],
      },
      {
        id: 'external-shares',
        heading: '4. Create an external upload dropbox',
        steps: [
          {
            title: 'Open Transfers → External shares',
            body: 'The Create share form is on the left, the list of shares on the right.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Describe the share',
            body: 'Enter Entity name (1–128 characters, required) and optionally Folder label (default `<entity name> Dropbox`). Leave Access mode as `Upload dropbox (write_only)` and choose the Gatekeeper profile that screens uploads.',
          },
          {
            title: 'Set the limits',
            body: 'Expires in (hours): 1–8760, default 24. Max uses (1 = one-time): 1–10000, default 1 (the form cannot create an unlimited share). Passphrase (optional), stored as an Argon2id hash. Retention (days): 1–3650, default 30. Retention purpose: default `Regulated entity intake`.',
          },
          {
            title: 'Click Create share & generate token',
            body: 'The Share token created banner shows the token and the public URL `<origin>/share/<token>`. Click Copy URL before dismissing: the server stores only a SHA-256 of the token, so it cannot be shown again. Send any passphrase by a different channel. Non-admins with 50 active shares get `429 "Active external share limit (50) reached; revoke unused shares first"`.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'You cannot review uploads to your own dropbox',
          body: 'Uploads are evaluated under the `external-exchange` policy and recorded with submitter `external:<entity name>` and you, the share creator, as sponsor. Separation of Duties therefore stops you reviewing them.',
        },
      },
      {
        id: 'download-shares',
        heading: 'Share a file for download (approvers and admins)',
        steps: [
          {
            title: 'Choose a read-capable mode',
            body: 'Pick `Download share (read_only)` or `Read / write (read_write)`. Other users get `403 "Approver or administrator role required to create read-capable external shares"`; API keys also need the `R` ACL.',
          },
          {
            title: 'Enter the file’s SHA-256',
            body: 'File SHA-256 (64 hex characters) is required for `read_only` and optional for `read_write`. The file must exist and be within your clearance.',
          },
          {
            title: 'Release classified files first',
            body: 'A file above the unrestricted level must first have an unexpired, approved `high_to_low` or `external_egress` transfer that you did not submit or sponsor, approved by someone other than its submitter or sponsor. The share is bound to the CDR-clean copy and cannot outlive that release.',
          },
          {
            title: 'Create and copy the link',
            body: 'Click Create share & generate token and copy the URL as for a dropbox.',
          },
        ],
      },
      {
        id: 'revoke-share',
        heading: 'Revoke a share',
        steps: [
          {
            title: 'Click Revoke on the share',
            body: 'There is no confirmation. Success shows `Revoked external share for "<entity>".` and the status becomes `Revoked`. Only the creator or an admin can revoke; others get `403 "Only the share creator or an administrator may revoke this share"`.',
          },
        ],
        paragraphs: ['Gantry also revokes a share automatically after 10 wrong passphrase attempts.'],
      },
      {
        id: 'external-recipient',
        heading: '5. What the external party sees',
        steps: [
          {
            title: 'They open the link',
            body: 'The `/share/<token>` page needs no Gantry account. It shows Checking share link…, then the share, or Share link unavailable with a reason (revoked, expired, used up, or the creator’s account is no longer active).',
          },
          {
            title: 'They enter the passphrase, if one was set',
            body: 'A wrong passphrase shows `Invalid share passphrase`. After 10 wrong attempts the link is revoked.',
          },
          {
            title: 'They upload or download',
            body: 'For a dropbox: Select file, then Upload file. The receipt reads Received and cleared, or Received — held for review with a `tx-…` receipt ID, plus the file name, size and the first 16 characters of the SHA-256. The uploader never receives the cleaned file. For a download share: Download.',
          },
        ],
        callout: {
          tone: 'warn',
          title: 'Passphrase-protected downloads are saved as shared-file.bin',
          body: 'The page loads the share details before the passphrase is entered and never reloads them, so the heading stays blank and a downloaded file is saved as `shared-file.bin`. The content is correct; the recipient should rename it. See the External share page reference.',
        },
      },
      {
        id: 'totp',
        heading: '6. Two-factor authentication (TOTP)',
        callout: {
          tone: 'info',
          title: 'Your password is required',
          body: 'With authentication on, enrolling and disabling TOTP ask for your current password, which the page sends as `current_password`. With `--no-auth` no password field is shown.',
        },
        steps: [
          {
            title: 'Open Transfers → Folders & identity',
            body: 'The Two-factor authentication (TOTP) section is available to every user. It shows "TOTP enabled" / `Protected`, "Verification pending" (a secret was issued but not verified) or "TOTP not enrolled" / `Not enabled`, and the remaining recovery codes.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Click Enroll TOTP MFA',
            body: 'Enter your current password in "Confirm your current password" and click Generate secret. On success the Base32 secret, an `otpauth://` URI (issuer `Gantry`) and 8 recovery codes appear once. Copy them now. API keys cannot enrol; an already enabled account gets `409`; a wrong password gets `401 Invalid current password`.',
          },
          {
            title: 'Verify a 6-digit code',
            body: 'Enter the current code and click Verify & activate. Errors: `Invalid TOTP verification code`, `TOTP code has already been used; wait for the next 30-second window`, or `429` after too many attempts. On success all your API keys are revoked, all your sessions are deleted and a new session cookie is issued.',
          },
          {
            title: 'Disable MFA if needed',
            body: 'Click Disable MFA, enter a current 6-digit code or a recovery code and your current password, then Confirm disable. Other sessions are signed out. For a pending (unverified) enrolment, Confirm disable cancels it without a code or password.',
          },
        ],
      },
      {
        id: 'watched-folders',
        heading: '7. Watched folders (administrators)',
        callout: {
          tone: 'warn',
          title: 'Sweeps run only when you click Sweep now',
          body: 'Poll interval (s) is stored, but no server task that runs connectors on a schedule was found. Run each sweep manually, or by calling `POST /api/v4/transfer/connectors/{id}/run`.',
        },
        steps: [
          {
            title: 'Fill the Add watched folder form',
            body: 'Connector ID (lower-case letters, digits, `-`, `_`; up to 64 characters), optional Display name, and the three subdirectories `watch_subdir` (default `inbox`), `output_subdir` (`released`) and `quarantine_subdir` (`quarantine`). They are relative to `<data-dir>/transfers/`, must be distinct and must not be nested or contain `..`.',
          },
          {
            title: 'Choose policy, profile and classifications',
            body: 'Set Directional policy (default `one-way-low-to-high`), Gatekeeper profile (`default`), Source classification and Target classification. Leave Enabled and Remove source file after ingest ticked unless you have a reason not to.',
          },
          {
            title: 'Click Save connector',
            body: 'Toast `Saved watched folder connector "<id>".` Invalid paths return `400 "Invalid watch_subdir: …"` or `400 "<a> and <b> must be distinct and non-nested directories"`.',
          },
          {
            title: 'Click Sweep now',
            body: 'Up to 32 files from the watch folder are processed. Released files go to the output folder; held files go to the quarantine folder and the quarantine queue with submitter `connector:<id>` and you as sponsor (so you cannot review them). A paused connector returns `409 "Transfer connector \'<id>\' is currently disabled"`.',
          },
        ],
      },
      {
        id: 'identity-providers',
        heading: '8. OIDC/SSO and AD/LDAPS (administrators)',
        callout: {
          tone: 'warn',
          title: 'Stored configuration only',
          body: 'SSO cannot be started from the browser: the sign-in page has no SSO button and the authorise endpoint returns JSON instead of redirecting. No code that connects to an LDAP directory or syncs users was found; the AD/LDAPS settings are stored and returned only.',
        },
        steps: [
          {
            title: 'Export secrets on the Gantry host',
            body: 'Put the OIDC client secret in an environment variable whose name starts with `GANTRY_OIDC_`, and the directory bind password in a variable such as `GANTRY_LDAP_BIND_PASSWORD`. Gantry stores only the variable names, never the secrets.',
          },
          {
            title: 'Save an OIDC provider',
            body: 'In Configure OIDC provider fill Provider ID, Issuer URL and Client ID (required), plus secret variable, Group claim (`groups`), Scopes, Provider protocol (`OIDC (PKCE S256)`, `OAuth 2.0`, `SAML 2.0`), Redirect URI and group → role and group → clearance mappings, then Save OIDC provider.',
          },
          {
            title: 'Save the directory configuration',
            body: 'In Active Directory / LDAPS tick Enable, choose Transport (`LDAPS (TLS 636)` or `LDAP + StartTLS`; plaintext LDAP is rejected), set Port to match (it does not change automatically), fill host, DNs, filters, Sync interval (min) and mappings, then Save directory configuration.',
          },
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Transfers (Quarantine, Policies & submit, External shares)
  // ---------------------------------------------------------------------------
  {
    slug: 'console-transfers',
    group: 'Console reference',
    title: 'Transfers: quarantine, submit & shares',
    summary:
      'Every control on the Quarantine, Policies & submit and External shares tabs of the Transfers page (`/transfers`), with defaults, validation, user flows, states and known issues. The Folders & identity tab has its own page.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Transfers moves files between security domains under a directional policy, holds transfers in quarantine for review, creates tokenised external share links and dropboxes, and (on Folders & identity) manages TOTP, watched folders and identity providers. Open it from the left rail: Sanitize & transfer → Transfers. The header reads "Transfers" with the subtitle "Quarantine approvals, directional policies, external shares, and identity."',
          'Any signed-in user can open the page. Permissions are checked per action by the server; administrators using an API key also need the `E` ACL.',
        ],
        table: {
          headers: ['Capability', 'Who', 'Enforced by'],
          rows: [
            { cells: ['View the page and all four tabs', 'Any signed-in user', 'Router'] },
            {
              cells: [
                'List directional policies',
                'Any signed-in user (non-admins get `decryption_passwords`, `dirty_words` and `blocked_caveats` emptied)',
                'Server',
              ],
            },
            { cells: ['Submit a transfer', 'Any signed-in user, source classification within clearance', 'Server'] },
            {
              cells: [
                'See quarantine items',
                'Approvers, auditors and admins see all items within clearance; others only their own',
                'Server filter',
              ],
            },
            {
              cells: [
                'Approve, remediate or reject',
                'Approver or admin who is not the submitter or sponsor',
                'UI disables controls; server returns 403',
              ],
            },
            { cells: ['Urgent override', 'Effective admin, where the policy allows it', 'Server only'] },
            { cells: ['Download a released file', 'Submitter, approver, auditor or admin, within clearance', 'Server'] },
            { cells: ['Create a write-only dropbox', 'Any signed-in user (non-admins: 50 active shares)', 'Server'] },
            { cells: ['Create a read-only or read/write share', 'Approver or admin (API keys also need `R`)', 'Server only'] },
            { cells: ['List shares', 'Admins and auditors see all within clearance; others their own', 'Server'] },
            { cells: ['Revoke a share', 'Share creator or admin', 'Server only'] },
            { cells: ['TOTP enrol, verify, disable', 'Each user for their own account, interactive session only', 'Server'] },
            { cells: ['Watched folders, OIDC/SSO, AD/LDAPS', 'Admin', 'UI hides panels; server'] },
          ],
        },
      },
      {
        id: 'layout',
        heading: 'Layout and tabs',
        paragraphs: [
          'Below the header is a tab bar with four tabs. The page always opens on Quarantine; the active tab is not kept in the URL. A red load-error banner with Retry appears above the panel when a page-level load fails.',
          'On first load the page fetches the quarantine queue, directional policies, external shares and Gatekeeper profiles in parallel. Folders & identity data loads only when that tab is opened.',
        ],
        table: {
          headers: ['Tab', 'Counter badge (hidden when 0)'],
          rows: [
            { cells: ['`Quarantine`', 'Loaded items with status `pending_review`'] },
            { cells: ['`Policies & submit`', 'Directional policies loaded'] },
            { cells: ['`External shares`', 'Loaded shares that are not revoked and not expired (exhausted shares are counted)'] },
            { cells: ['`Folders & identity`', 'None'], actionLabel: 'Folders & identity reference', actionTo: '/docs/console-transfers-identity' },
          ],
        },
      },
      {
        id: 'page-controls',
        heading: 'Page-level controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Tab buttons',
                '`Quarantine` (default), `Policies & submit`, `External shares`, `Folders & identity`',
                'Switches the panel.',
              ],
            },
            {
              cells: [
                'Retry (load-error banner)',
                '—',
                'Reloads the quarantine queue, policies and shares. Does not reload Gatekeeper profiles.',
              ],
            },
            {
              cells: [
                'Gatekeeper profile list (implicit)',
                'Fallback if the load fails or is empty: `default`, `zero-trust`, `email-gateway`, `kiosk`',
                'Fills every Gatekeeper profile select. Load failures are silent.',
              ],
            },
            {
              cells: [
                'Classification options (implicit)',
                'Levels from your session’s classification definition, sorted; default the unrestricted level. If none: `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`',
                'Fills every classification select.',
              ],
            },
          ],
        },
      },
      {
        id: 'quarantine-layout',
        heading: 'Quarantine tab: layout',
        paragraphs: [
          'A filter bar (six status buttons with counts, a text filter, Refresh) sits above two columns: the Quarantine queue (left, header `<shown> / <total>`) and the sticky Review decision panel (right). Below the `xl` breakpoint they stack.',
        ],
        bullets: [
          'Row line 1: filename, status dot and label, and `· Urgent` when the transfer was marked urgent.',
          'Row line 2: direction label, `source_domain → target_domain`, `classification → target_classification`.',
          'Row line 3: `Submitter <username>` (with `(you)`), size, retention purpose and `Expires <relative time>` when set.',
          'Row line 4: hold reason codes joined with ` · `.',
          'A Download button on `approved_released` rows.',
          'Clicking a row, or pressing Enter or Space on it, selects it. With nothing selected, the panel shows the first item in the filtered list.',
        ],
      },
      {
        id: 'quarantine-labels',
        heading: 'Quarantine tab: direction and status labels',
        table: {
          headers: ['Stored value', 'Label shown'],
          rows: [
            { cells: ['`low_to_high`, `one_way_low_to_high`', 'Low → High'] },
            { cells: ['`high_to_low`', 'High → Low'] },
            { cells: ['`lateral`', 'Lateral'] },
            { cells: ['`bi_directional`', 'Bi-directional'] },
            { cells: ['`external_ingress`', 'Ext → Internal'] },
            { cells: ['`external_egress`', 'Internal → Ext'] },
            { cells: ['`pending_review`', 'Pending review'] },
            { cells: ['`approved_released`', 'Approved & released'] },
            { cells: ['`rejected`', 'Rejected'] },
            { cells: ['`remediated`', 'Remediated'] },
            { cells: ['`expired`', 'Expired'] },
          ],
        },
      },
      {
        id: 'review-panel',
        heading: 'Quarantine tab: Review decision panel',
        bullets: [
          'Filename and transfer ID (`tx-…`).',
          'Details: `Submitter`, `Direction` (raw value), `Domains`, `Classification` (`source → target`), `Policy / profile`, `SHA-256` (first 16 characters; full hash on hover), `Retention purpose`, `Retention expiry` (or `—`).',
          'Hold reasons: reason codes, then the details as bullets. Non-admin submitters see dirty-word details replaced by "File matched one or more restricted policy keywords (details restricted to administrators)".',
          'For `pending_review` items: Separation of Duties and authorisation notices, Audit justification, Urgent / out-of-hours override and the three decision buttons.',
          'For other statuses: a Recorded decision block (`Reviewer: <name>`, time, "Urgent / out-of-hours override logged" when used, and the justification or "No justification recorded."), taken from the last approval entry. Approved items also get Download released file.',
        ],
        callout: {
          tone: 'info',
          title: 'No confirmation dialog',
          body: 'Approve & release, Mark remediated and Reject act immediately.',
        },
      },
      {
        id: 'quarantine-controls',
        heading: 'Quarantine tab: controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Status filter',
                '`All` (default), `Pending review`, `Approved & released`, `Rejected`, `Remediated`, `Expired`, each with a count',
                'Filters the loaded list in the browser.',
              ],
            },
            {
              cells: [
                'Filter box',
                'Empty; placeholder "Filter filename, submitter, domain, reason…"',
                'Case-insensitive match on filename, transfer ID, submitter, domains and reason codes.',
              ],
            },
            { cells: ['Refresh', 'Spins while loading', '`GET /api/v4/transfer/quarantine` (server default limit 100).'] },
            { cells: ['Download (row)', 'Only on `approved_released` rows', 'Downloads the released file under its filename.'] },
            {
              cells: [
                'Audit justification (required)',
                'Empty; cleared on item change',
                'Sent trimmed as `justification`. Blank: "Provide an audit justification before recording a review decision." (server: `Review justification must not be empty`). Disabled if you cannot review this item.',
              ],
            },
            {
              cells: [
                'Urgent / out-of-hours override',
                'Unchecked; cleared on item change. Hint: "Flags the audit log for post-release security officer review."',
                'Sent as `urgent_override`. Admin only on the server; non-admins get 403 for any action with it ticked.',
              ],
            },
            {
              cells: [
                'Approve & release',
                'Enabled for `pending_review` items when you are admin or `approver` and not submitter or sponsor',
                '`POST /api/v4/transfer/quarantine/{id}/review` with `"action":"approve"`.',
              ],
            },
            { cells: ['Mark remediated', 'Same', 'Same endpoint, `"action":"remediate"` → `Remediated`.'] },
            { cells: ['Reject', 'Same', 'Same endpoint, `"action":"reject"` → `Rejected`.'] },
            { cells: ['Download released file', 'Only for `approved_released` items', '`GET /api/v4/transfer/quarantine/{id}/download`.'] },
          ],
        },
      },
      {
        id: 'policies-panel',
        heading: 'Policies & submit tab: Directional policies',
        paragraphs: [
          'Policy cards (three per row from `md`) list the built-ins first (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`), then custom policies by name.',
        ],
        bullets: [
          'Name, and `Built-in` for built-ins.',
          'Flow line: `<source> → <target> · One-way`, `<source> ⇄ <target> · Bi-directional`, `<source> ↔ <target> · Lateral` or `<source> × <target> · Restricted` (missing domains show as `SOURCE` / `TARGET`).',
          'Description and control tags: `High→Low approval`, `Low→High approval`, `Deep CDR`, `Proactive DLP`, `Blocks High→Low`.',
          'Footer: `Max target: <classification>` (or `Unbounded`) and Use policy (reads Selected for the current policy). Use policy sets Directional policy, copies the policy’s domains into the form and shows `Applied directional policy "<name>" to transfer form.` It does not change classifications.',
          'Refresh reloads `GET /api/v4/transfer/policy`.',
        ],
        callout: {
          tone: 'info',
          title: 'Policies are read-only here',
          body: 'There is no create, edit or delete for directional policies in the console. Administrators use `PUT` / `DELETE /api/v4/transfer/policy/{name}`.',
        },
      },
      {
        id: 'submit-form',
        heading: 'Policies & submit tab: Submit transfer form',
        paragraphs: ['Subtitle: "Evaluates directional policy and Gatekeeper rules with optional idempotency key." Submits `POST /api/v4/transfer/submit` as multipart.'],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Transfer payload mode', '`Upload file` (default), `Paste text`', 'Switches the input below.'] },
            {
              cells: [
                'Choose file',
                'One file; shows "No file selected" or `<name> (<size>)`',
                'Sent as part `bin`. None: "Select a file to transfer or switch to text paste mode." Empty: `Transfer payload cannot be empty`. Over the engine maximum: `413`. Request body limit 100 MiB.',
              ],
            },
            {
              cells: [
                'Samples (paste mode)',
                '`Clean Briefing`, `DLP Sensitive Draft`, `Spoofed PDF Payload`',
                'Fill the filename and content with test data.',
              ],
            },
            {
              cells: [
                'Filename (paste)',
                '`briefing-summary.txt`',
                'Blank becomes `transfer-payload.txt`. Server keeps the last path segment, strips control characters, caps at 255 bytes.',
              ],
            },
            { cells: ['Content (paste)', 'Clean Briefing sample text', 'Blank: "Enter text content to submit."'] },
            {
              cells: [
                'Directional policy',
                'Loaded policies (fallback the three built-ins); default `one-way-low-to-high`',
                '`policy`. Unknown: `404 "Directional policy \'<name>\' not found"`.',
              ],
            },
            {
              cells: [
                'Gatekeeper profile',
                'Loaded profiles; default `default`',
                '`profile`. Unknown: `404 "Gatekeeper profile \'<name>\' not found"`.',
              ],
            },
            { cells: ['Source domain', '`unclassified-net`; blank becomes `low-domain`', '`source_domain`; a label only.'] },
            { cells: ['Target domain', '`secret-enclave`; blank becomes `high-domain`', '`target_domain`; a label only.'] },
            {
              cells: [
                'File decryption password (optional)',
                'Empty; Show / Hide button',
                'Sent as `password` and the `x-file-password` header (header wins). Up to 8 passwords (this one plus the policy’s), each up to 256 characters, are tried.',
              ],
            },
            {
              cells: [
                'Source classification',
                'Unrestricted level',
                '`classification`. Checked against your clearance; raised to the stored file’s classification if the file already exists. Errors: `Invalid classification`, `Insufficient classification clearance`, `Transfer rejected: …`.',
              ],
            },
            { cells: ['Target classification', 'Unrestricted level', '`target_classification`. Invalid: `400 "Invalid target_classification: …"`.'] },
            {
              cells: [
                'Idempotency-Key header (optional)',
                'Empty',
                'Sent as `Idempotency-Key`; up to 128 ASCII characters, no control characters; scoped per user and cached 24 hours.',
              ],
            },
            { cells: ['UUID', '—', 'Fills the key with a random UUID.'] },
            {
              cells: [
                'Callback URL (optional)',
                'Empty',
                '`callback_url`. Must be `https://`, no credentials, not `localhost`, `*.local`, `*.internal`, metadata or non-global IP, and the host must be in `GANTRY_CALLBACK_ALLOWED_HOSTS` (refused if unset). High-to-low callbacks fire only after the final review.',
              ],
            },
            { cells: ['Retention purpose', '`Cross-domain operational exchange`', '`retention_purpose`, sent if not blank.'] },
            {
              cells: [
                'Mark urgent',
                'Unchecked',
                '`urgent`. When ticked the transfer is always held with reason `manual_hold`.',
              ],
            },
            { cells: ['Submit transfer', 'Spins while submitting', 'Submits the form.'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Fields the form does not send',
          body: '`retention_days`, `urgent_justification` and `run_scan` are accepted by the API but not offered here. Because `retention_days` is never sent, transfers submitted from this form have no retention expiry.',
        },
      },
      {
        id: 'outcome-panel',
        heading: 'Policies & submit tab: Transfer outcome panel',
        paragraphs: [
          'The outcome is `released` when the server says so, `quarantined` when the stored item is `pending_review`, and otherwise `blocked` (in practice status `rejected`, set when content inspection recommends a block). After a successful submit the queue reloads in the background.',
        ],
        table: {
          headers: ['Element', 'Content'],
          rows: [
            {
              cells: [
                'Verdict banner',
                '`Outcome: released` (green), `Outcome: quarantined` (amber) or `Outcome: blocked` (red), then `<filename> · <direction>`. "Idempotent replay (cached decision)" on a replay.',
              ],
            },
            { cells: ['Inspect queue →', 'When there is a quarantine ID; opens Quarantine with the item selected.'] },
            { cells: ['`Quarantine ID`', 'Transfer ID, or "None (released)".'] },
            { cells: ['`SHA-256`', 'First 14 characters of the original file (full hash on hover).'] },
            { cells: ['`Domains`, `Classification`', '`source → target`.'] },
            { cells: ['`Threat / DLP / CVE`', 'Threat score / DLP matches / CVE count.'] },
            { cells: ['`Sanitized / redacted`', '`CDR yes` or `CDR no` · `DLP redacted` or `No redaction`.'] },
            { cells: ['Reasons', 'All transfer, directional and Gatekeeper reasons.'] },
            {
              cells: [
                'Stage breakdown',
                'One row per Gatekeeper stage (`true_type`, `malware_scan`, `proactive_dlp`, `deep_cdr`, `vuln_sbom`) with detail and status (`pass`, `sanitized`, `redacted`, `warn`, `blocked`, `quarantined`, `skipped`).',
              ],
            },
            {
              cells: [
                'Download sanitized output',
                'Only for released transfers that produced CDR output or were decrypted; not on an idempotent replay.',
              ],
            },
          ],
        },
      },
      {
        id: 'shares-create',
        heading: 'External shares tab: Create share form',
        paragraphs: [
          'Subtitle: "Time-bounded upload dropboxes or read-only download links." Submits `POST /api/v4/shares`. The form does not send a classification (the server uses the unrestricted level) or a filename. After a successful create, Entity name, Folder label, File SHA-256 and Passphrase are cleared; the rest keep their values.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Entity name (required)',
                'Empty; placeholder "ACME Regulated Entity"',
                '`entity_name`, 1–128 characters. Whitespace only: "Enter an external entity name (e.g. "ACME Regulated Entity")."',
              ],
            },
            { cells: ['Folder label', 'Empty; blank becomes `<entity name> Dropbox`', '`folder_label`.'] },
            {
              cells: [
                'Access mode',
                '`Upload dropbox (write_only)` (default), `Download share (read_only)`, `Read / write (read_write)`',
                '`mode`. Read-capable modes need approver or admin (`403`); API keys also need `R`.',
              ],
            },
            { cells: ['Gatekeeper profile', 'Loaded profiles; default `default`', '`profile_name`; screens uploads.'] },
            {
              cells: [
                'File SHA-256',
                'Shown only for `read_only` and `read_write`; required for `read_only`',
                '`file_sha256`, 64 hex characters. Blank for read-only: "Read-only Download Shares require a target file SHA-256." Classified files need an approved, unexpired high-to-low or external-egress release satisfying Separation of Duties.',
              ],
            },
            { cells: ['Expires in (hours)', '`24`; 1–8760', '`expires_in_hours`; server clamps to the same range.'] },
            { cells: ['Max uses (1 = one-time)', '`1`; 1–10000', '`max_uses`. The form cannot create an unlimited share.'] },
            {
              cells: [
                'Passphrase (optional)',
                'Empty; placeholder "Leave blank for token-only access"',
                '`passphrase`, trimmed; stored as an Argon2id hash.',
              ],
            },
            { cells: ['Retention (days)', '`30`; 1–3650', '`retention_days`; server clamps.'] },
            { cells: ['Retention purpose', '`Regulated entity intake`; blank becomes `External entity exchange`', '`retention_purpose`.'] },
            {
              cells: [
                'Create share & generate token',
                'Spins while creating',
                'Non-admins with 50 active shares: `429 "Active external share limit (50) reached; revoke unused shares first"`.',
              ],
            },
          ],
        },
      },
      {
        id: 'shares-banner',
        heading: 'External shares tab: Share token created banner',
        paragraphs: [
          'Shown after a successful create until dismissed. The token is 32 random bytes (base64url); the server keeps only its SHA-256, so it is shown once. If the clipboard is blocked: "Clipboard write blocked by browser permissions."',
        ],
        table: {
          headers: ['Control', 'What it does'],
          rows: [
            { cells: ['`Share token`', 'Read-only raw token.'] },
            { cells: ['Copy token', 'Copies the token; toast "Copied one-time share token".'] },
            { cells: ['`Public URL`', 'Read-only `<browser origin>/share/<token>`.'] },
            { cells: ['Copy URL', 'Copies the URL; toast "Copied public share URL".'] },
            { cells: ['Dismiss (×)', 'Hides the banner for good; the token cannot be shown again.'] },
          ],
        },
      },
      {
        id: 'shares-list',
        heading: 'External shares tab: External shares list',
        bullets: [
          'Line 1: entity name · folder label · status. Status in priority order: `Revoked`, `Expired`, `Exhausted` (uses used up), `Active`.',
          'Line 2: mode (`Upload dropbox`, `Download share`, `Read / write`), `Passphrase` if set, `Profile: <name>`, `ID: shr-…`, `Expires <timestamp>`, `Retention <n>d (<purpose>)`.',
          '`Uses: <count> / <max>` (`∞` with no limit) with a usage bar, and `File: <first 12 hex>…` for bound files.',
          'Uploaded files (n): filename, size, truncated SHA-256 and the Gatekeeper action for each external upload.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Filter',
                '`All` (default), `Active` (not revoked or expired; exhausted included), `Revoked` (revoked or expired)',
                'Filters in the browser.',
              ],
            },
            { cells: ['Refresh (icon)', '—', '`GET /api/v4/shares` (server default limit 100, maximum 500).'] },
            {
              cells: [
                'Revoke',
                'On every share not already revoked; no confirmation',
                '`DELETE /api/v4/shares/{id}`.',
              ],
            },
          ],
        },
      },
      {
        id: 'flow-submit',
        heading: 'Flow: submit a transfer',
        steps: [
          { title: 'Open Policies & submit', body: 'Click Use policy on a card, or choose it in Directional policy.', actionLabel: 'Open Transfers', actionTo: '/transfers' },
          { title: 'Add the file or text', body: 'Choose file, or Paste text.' },
          { title: 'Pick profile and classifications', body: 'Target above source gives `low_to_high`; equal gives `lateral`; source above target or incomparable gives `high_to_low`.' },
          { title: 'Add optional fields', body: 'Password, idempotency key, callback URL, retention purpose, Mark urgent.' },
          {
            title: 'Click Submit transfer',
            body: 'Released: success toast and outcome `released` (stored as `approved_released`). Held: info toast with the `tx-…` ID and Inspect queue →. Blocked: error toast; stored as `rejected`. Request error: error toast plus a red box above the button.',
          },
        ],
      },
      {
        id: 'flow-review',
        heading: 'Flow: review a held transfer',
        steps: [
          { title: 'Find the item', body: 'Open Quarantine (or Inspect queue →), filter by status or text, and click the row.' },
          { title: 'Read the hold reasons', body: 'Check details and Hold reasons in Review decision.' },
          { title: 'Enter an Audit justification', body: 'Required for every decision.' },
          {
            title: 'Choose a decision',
            body: 'Approve & release: `Transfer "<file>" approved and released.` Reject: `Transfer "<file>" rejected.` Mark remediated: `Transfer "<file>" marked remediated.` Reject and remediate revoke bound external shares. The queue reloads.',
          },
          {
            title: 'Handle a refusal',
            body: '`403` for a deleted policy, RMS-protected file, prohibited high-to-low release, live policy violation or unresolved hazards (the last two need a permitted admin urgent override), missing MFA under `GANTRY_REQUIRE_MFA`, or Separation of Duties. `409` when the item is no longer pending, has expired, was reviewed concurrently, or you already approved it.',
          },
        ],
      },
      {
        id: 'flow-download',
        heading: 'Flow: download a released file',
        steps: [
          { title: 'Click Download', body: 'On the row, or Download released file in the panel. Success: `Downloaded released file "<file>"`.' },
          {
            title: 'Read the failure message',
            body: '`Insufficient permissions to download this transfer`; transfer expired; policy deleted or now prohibits the release; `Transfer policy requires a CDR-cleaned artifact; raw original download is blocked`; `Insufficient classification clearance`. Without a JSON body: `Download failed (<status>)`.',
          },
        ],
      },
      {
        id: 'flow-share',
        heading: 'Flow: create and revoke a share',
        steps: [
          { title: 'Fill Create share', body: 'Entity name, mode, profile, limits, optional passphrase and retention.' },
          {
            title: 'Click Create share & generate token',
            body: 'Toast `Created external share for "<entity>".` Copy the URL from the banner before dismissing it.',
          },
          {
            title: 'Revoke when finished',
            body: 'Click Revoke. Success: `Revoked external share for "<entity>".` Failure: `403 "Only the share creator or an administrator may revoke this share"` or `404 "External share \'<id>\' not found"`. Shares are also revoked automatically after 10 wrong passphrases.',
          },
        ],
      },
      {
        id: 'states-loading',
        heading: 'Loading and empty states',
        bullets: [
          'Loading: "Loading quarantine queue…", "Loading directional policies…", "Loading external shares…". After the first load only the Refresh icon spins. Action buttons spin and are disabled while their request runs.',
        ],
        table: {
          headers: ['Where', 'Empty text'],
          rows: [
            {
              cells: [
                'Quarantine queue',
                '"No quarantined transfers match this filter." / "Held high-to-low releases, encrypted archives, and DLP holds appear here."',
              ],
            },
            { cells: ['Review decision', '"Select a transfer to inspect metadata and record a decision."'] },
            { cells: ['Directional policies', '"No directional policies returned from `/api/v4/transfer/policy`."'] },
            { cells: ['Transfer outcome', '"Submit a transfer to inspect its release or quarantine verdict."'] },
            { cells: ['External shares', '"No external shares found for this filter."'] },
          ],
        },
      },
      {
        id: 'states-errors',
        heading: 'Errors and permission messages',
        bullets: [
          'Page banner (red, with Retry): the latest failure from loading the queue, policies or shares ("Failed loading quarantine queue", "Failed loading directional policies", "Failed loading external shares"). The three loaders share one slot, so a later successful load can hide an earlier failure.',
          'Action failures appear as error toasts with the server message, or a fallback such as "Failed to submit quarantine review" or "Cross-domain transfer submission failed". Network failure: "Network error — unable to reach Gantry server".',
          'You submitted or sponsored the item: red notice "Separation of duties: submitter cannot self-approve"; all review controls are disabled.',
          'You are not an approver or admin: amber notice "Reviewer authorization required" — "Only accounts with `approver` or `admin` privileges may approve, remediate, or reject quarantined transfers."',
          'Non-approver choosing a read-capable share mode: the form submits and the server returns 403.',
          'Items above your clearance are left out of the lists; direct actions on them return `403 "Insufficient classification clearance"`.',
        ],
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'Current behaviour that differs from the labels',
          body: 'These are defects in the current code, documented so you are not surprised by them.',
        },
        bullets: [
          'The Urgent / out-of-hours override checkbox is offered to non-admin approvers, but any review with it ticked fails with 403.',
          'A partial-quorum approval shows "approved and released" although the item stays `pending_review` until enough distinct approvers approve. The page does not show the approval count.',
          'The Callback URL placeholder uses a `.internal` host, which the server always rejects.',
          'See the Folders & identity page for TOTP, watched-folder and identity-provider issues.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        table: {
          headers: ['Method', 'Path', 'Auth', 'Used by'],
          rows: [
            { cells: ['GET', '`/api/v4/transfer/quarantine`', 'Signed in (filtered)', 'Quarantine list'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}`', 'Signed in (filtered)', 'Not called by the page'] },
            { cells: ['POST', '`/api/v4/transfer/quarantine/{id}/review`', 'Approver or admin', 'Decision buttons'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}/download`', 'Submitter, approver, auditor or admin', 'Download'] },
            { cells: ['GET', '`/api/v4/transfer/policy`', 'Signed in', 'Policy cards and selects'] },
            { cells: ['PUT, DELETE', '`/api/v4/transfer/policy/{name}`', 'Admin', 'Not in the console'] },
            { cells: ['POST', '`/api/v4/transfer/submit`', 'Signed in', 'Submit transfer'] },
            { cells: ['GET', '`/api/v4/gatekeeper/profile`', 'Signed in', 'Profile selects'] },
            { cells: ['GET, POST', '`/api/v4/shares`', 'Signed in', 'Share list, Create share'] },
            { cells: ['DELETE', '`/api/v4/shares/{id}`', 'Creator or admin', 'Revoke'] },
            { cells: ['GET, POST', '`/api/v4/public/share/{token}` (+ `/upload`, `/download`)', 'Token (+ passphrase)', 'External share page'] },
            {
              cells: [
                'GET, POST',
                '`/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`, `/api/v4/transfer/receipt/verify`',
                'Various',
                'Not in the console',
              ],
            },
          ],
        },
        paragraphs: [
          'Diode bundle packaging and ingest, structured-payload validation, signed release receipts, transfer status lookup, the monthly report, directional policy editing and domain/route/rule management have no controls on this page.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Transfers → Folders & identity
  // ---------------------------------------------------------------------------
  {
    slug: 'console-transfers-identity',
    group: 'Console reference',
    title: 'Transfers: folders & identity',
    summary:
      'Every control on the Folders & identity tab of Transfers: TOTP two-factor authentication, watched-folder connectors, OIDC/SSO providers and AD/LDAPS directory settings, with flows, states and known issues.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'overview',
        heading: 'Layout and access',
        paragraphs: [
          'The tab has three sections: Two-factor authentication (TOTP), available to every user; Watched folders (admin only); and OIDC & LDAPS (admin only). Non-admins see "Administrator privileges are required to manage watched folders." and "Administrator privileges are required to configure OIDC and LDAPS identity providers." and no admin calls are made.',
          'A red section error banner with Retry appears when any load on this tab fails ("Failed loading MFA status", "Failed loading connectors", "Failed loading SSO providers", "Failed loading directory config"). Retry reloads TOTP status and, for admins, connectors, providers and directory settings. As with the page banner, a later successful load can hide an earlier failure.',
        ],
      },
      {
        id: 'totp-controls',
        heading: 'Two-factor authentication (TOTP): controls',
        callout: {
          tone: 'info',
          title: 'Password confirmation',
          body: 'With authentication on, the page sends your current password as `current_password` to `/api/v4/auth/mfa/enroll` and to `/api/v4/auth/mfa/disable` (when MFA is enabled). With `--no-auth` the password fields are hidden and nothing is sent.',
        },
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Refresh', '—', '`GET /api/v4/auth/mfa/status`.'] },
            {
              cells: [
                'Status line',
                '"TOTP enabled" + `Protected`, "Verification pending" + `Not enabled`, or "TOTP not enrolled" + `Not enabled`',
                'Pending comes from `pending: true` in the status response. Also shows `Remaining recovery codes: <n>` and `Enrolled <timestamp>` when known.',
              ],
            },
            {
              cells: [
                'Enroll TOTP MFA / Re-enroll TOTP secret',
                'Shown when MFA is not enabled; reads Re-enroll TOTP secret while verification is pending',
                'With authentication on, reveals the password form. With `--no-auth`, calls `POST /api/v4/auth/mfa/enroll` directly.',
              ],
            },
            {
              cells: [
                'Confirm your current password + Generate secret',
                'Empty password; shown only with authentication on',
                'Blank: "Enter your current password to start MFA enrollment." `POST /api/v4/auth/mfa/enroll` with `current_password`. API keys rejected; `409` if already enabled; `401 Invalid current password`; rate-limited to 5 attempts. Cancel hides the form and clears the password.',
              ],
            },
            { cells: ['Base32 secret + Copy', 'Shown once', 'Toast "Copied Base32 TOTP secret".'] },
            { cells: ['Provisioning URI + Copy URI', '`otpauth://`, issuer `Gantry`', 'Toast "Copied otpauth:// URI".'] },
            { cells: ['Recovery codes + Copy all codes', '8 codes, shown once', 'Copies one per line; toast "Copied all recovery codes".'] },
            {
              cells: [
                '2. Verify 6-digit authenticator code',
                'Empty; digits only, max 6',
                'Blank or short: "Enter a valid 6-digit TOTP authenticator code."',
              ],
            },
            {
              cells: [
                'Verify & activate',
                '—',
                '`POST /api/v4/auth/mfa/verify`. Errors: `MFA enrollment has not been started for this user`, `MFA is already enabled for this account`, `Invalid TOTP verification code`, `TOTP code has already been used; wait for the next 30-second window`, `429` too many attempts.',
              ],
            },
            { cells: ['Disable MFA', 'Shown when MFA is enabled or verification is pending', 'Shows the disable form.'] },
            {
              cells: [
                'Confirm disable MFA (enter current 6-digit code or recovery code)',
                'Empty. Reads "Cancel pending enrollment (no code required)" while verification is pending',
                'Six digits are sent as `totp_code`, anything else as `recovery_code`. Blank with MFA enabled: "Enter a current 6-digit TOTP code or recovery code to disable MFA."',
              ],
            },
            {
              cells: [
                'Current password',
                'Empty; shown only when MFA is enabled and authentication is on',
                'Blank: "Enter your current password to disable MFA." Sent as `current_password`.',
              ],
            },
            {
              cells: [
                'Confirm disable',
                '—',
                '`POST /api/v4/auth/mfa/disable`. Toast "TOTP MFA has been disabled for your account." or, for a pending enrolment, "Pending TOTP enrollment cancelled." Errors include `Invalid current password`, `Valid totp_code or recovery_code is required to disable MFA` and `429` too many attempts.',
              ],
            },
            { cells: ['Cancel', '—', 'Hides the disable form and clears the password.'] },
          ],
        },
      },
      {
        id: 'totp-flow',
        heading: 'Flow: enrol and disable TOTP',
        steps: [
          { title: 'Click Enroll TOTP MFA', body: 'With authentication on, enter your current password and click Generate secret. Success toast: "MFA secret generated. Add it to your authenticator app and verify with a 6-digit code."' },
          { title: 'Save the secret and recovery codes', body: 'The 1. Save secret and recovery codes block is shown once. Add the secret to your authenticator app and store the 8 codes offline.' },
          {
            title: 'Verify and activate',
            body: 'Enter the current code and click Verify & activate. Toast "TOTP MFA verified and activated." All your API keys are revoked, all sessions deleted and a new session cookie issued.',
          },
          {
            title: 'Disable later if needed',
            body: 'Click Disable MFA, enter a current code or recovery code and your current password, click Confirm disable. Toast "TOTP MFA has been disabled for your account."; other sessions are signed out.',
          },
        ],
        paragraphs: [
          'After a reload, a pending enrolment shows "Verification pending" with the verify form, so you can still finish with your authenticator app. The secret and recovery codes are not shown again; use Re-enroll TOTP secret to issue new ones, or Disable MFA to cancel the pending enrolment.',
        ],
      },
      {
        id: 'folders-controls',
        heading: 'Watched folders: controls',
        paragraphs: [
          'Left: optional Last sweep result block and the connector list (`Enabled` or `Paused`). Right: the Add watched folder form, which becomes Edit connector: `<id>` when editing. New connectors are always `kind: "watched_folder"`; there is no kind selector.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Refresh', '—', '`GET /api/v4/transfer/connectors`.'] },
            {
              cells: [
                'Last sweep block + dismiss (×)',
                '—',
                '`Last sweep (<id>): processed=… · released=… · quarantined=…`, then `<filename>: <status> (<reason>)` per file (`released`, `quarantined`, `skipped`, `error`).',
              ],
            },
            {
              cells: [
                'Sweep now',
                'Per connector (also shown for paused ones)',
                '`POST /api/v4/transfer/connectors/{id}/run`; up to 32 files. `409` if paused or already running.',
              ],
            },
            { cells: ['Edit (pencil)', '—', 'Loads the connector into the form.'] },
            { cells: ['Delete (bin)', 'No confirmation', '`DELETE /api/v4/transfer/connectors/{id}`.'] },
            { cells: ['Reset', '—', 'Clears the form to defaults.'] },
            {
              cells: [
                'Connector ID (required)',
                'Empty; placeholder "diode-inbox-01"',
                'Lower-cased, then must match `^[a-z0-9][a-z0-9_-]{0,63}$`: "Connector ID must use lowercase letters, digits, hyphens, or underscores."',
              ],
            },
            { cells: ['Display name', 'Empty; blank becomes the ID', '`name`.'] },
            {
              cells: [
                '`watch_subdir`',
                '`inbox`',
                'Relative path under `<data_dir>/transfers/`; no `..`, `.`, null bytes or symlinked root.',
              ],
            },
            { cells: ['`output_subdir`', '`released`', 'Same rules; the three folders must be distinct and not nested.'] },
            { cells: ['`quarantine_subdir`', '`quarantine`', 'Same rules.'] },
            { cells: ['Directional policy', 'Default `one-way-low-to-high`', '`directional_policy_name`.'] },
            { cells: ['Gatekeeper profile', 'Default `default`', '`profile_name`.'] },
            { cells: ['Poll interval (s)', '`30`; 5–86400', '`poll_interval_secs`. Enabled connectors run on this interval, at most every 10 seconds.'] },
            { cells: ['Source classification', 'Unrestricted level', '`classification`.'] },
            { cells: ['Target classification', 'Unrestricted level', '`target_classification`.'] },
            { cells: ['Enabled', 'Checked', '`enabled`.'] },
            { cells: ['Remove source file after ingest', 'Checked', '`delete_source_after_ingest`.'] },
            { cells: ['Save connector', '—', '`PUT /api/v4/transfer/connectors/{id}`.'] },
          ],
        },
      },
      {
        id: 'folders-flow',
        heading: 'Flow: add, sweep, edit and delete a watched folder',
        steps: [
          { title: 'Fill the form', body: 'Connector ID, Display name, the three subdirectories, policy, profile, poll interval and classifications.' },
          { title: 'Click Save connector', body: 'Toast `Saved watched folder connector "<id>".` The form resets and the list reloads. Path errors return `400`.' },
          {
            title: 'Click Sweep now',
            body: 'The three folders are created if needed and up to 32 files processed. Released files go to `output_subdir`; held files go to `quarantine_subdir` and the quarantine queue with submitter `connector:<id>` and you as sponsor. Toast `Sweep "<id>": <n> processed, <n> released, <n> quarantined.`',
          },
          {
            title: 'Edit or delete',
            body: 'The pencil loads the connector for editing; save as above. The bin deletes it immediately: `Deleted watched folder connector "<id>".`',
          },
        ],
      },
      {
        id: 'oidc-controls',
        heading: 'OIDC / SSO providers: controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Refresh', '—', '`GET /api/v4/auth/sso/providers`.'] },
            {
              cells: [
                'Provider row',
                '—',
                'Name, ID, `Enabled`/`Disabled`, issuer, `Client: <id>`, `Secret env: $<name>`, `Claim: <claim>`; pencil to edit, bin to delete (no confirmation).',
              ],
            },
            { cells: ['Reset', '—', 'Clears the form.'] },
            {
              cells: [
                'Provider ID (required)',
                'Empty; placeholder "keycloak-gov"',
                'Lower-cased, then `^[a-z0-9][a-z0-9_-]{0,63}$`.',
              ],
            },
            { cells: ['Display name', 'Empty; blank becomes the ID', '`name`.'] },
            {
              cells: [
                'Issuer URL (required)',
                'Empty',
                '`issuer_url`. Missing: "Issuer URL and Client ID are required." Server validates by building a test authorise URL.',
              ],
            },
            { cells: ['Client ID (required)', 'Empty; placeholder "gantry-web"', '`client_id`.'] },
            {
              cells: [
                'Client secret env var',
                '`GANTRY_OIDC_CLIENT_SECRET`',
                '`client_secret_env`; must start with `GANTRY_OIDC_`, upper-case letters, digits and `_`, up to 128 characters.',
              ],
            },
            { cells: ['Group claim', '`groups`', '`group_claim`.'] },
            { cells: ['Scopes', '`openid, profile, email, groups`', 'Split on commas and spaces; empty becomes `openid`, `profile`, `email`.'] },
            {
              cells: [
                'Provider protocol',
                '`OIDC (PKCE S256)` (default), `OAuth 2.0`, `SAML 2.0`',
                '`kind` = `oidc`, `oauth2` or `saml`. Whether `oauth2` and `saml` have a working login flow is unclear.',
              ],
            },
            { cells: ['Redirect URI (absolute)', '`<browser origin>/api/v4/auth/oidc/callback`', '`redirect_uri`.'] },
            {
              cells: [
                'Group → role mappings',
                'None ("No group mappings configured.")',
                'Add mapping rows; roles comma-separated (e.g. `approver, admin`). Blank rows are dropped.',
              ],
            },
            { cells: ['Group → clearance mappings', 'None', 'Group to clearance (e.g. `SECRET`). Blank rows are dropped.'] },
            { cells: ['Enable OIDC provider', 'Checked', '`enabled`; only enabled providers can be used at login.'] },
            { cells: ['Save OIDC provider', '—', '`PUT /api/v4/auth/sso/providers/{id}`. Toast `Saved OIDC/SSO provider "<id>".`'] },
          ],
        },
      },
      {
        id: 'ldaps-controls',
        heading: 'Active Directory / LDAPS: controls',
        paragraphs: [
          'Static notes: "TLS required (`ldaps` or `ldap_starttls`); plaintext LDAP is rejected." and "Bind passwords are read from the host environment variable at runtime and never stored in SQLite."',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Reload', '—', '`GET /api/v4/auth/directory`.'] },
            {
              cells: [
                'Enable LDAPS / AD directory integration',
                'Server value (default off); status `Active`/`Disabled`',
                '`enabled`. Enabled with no host: `400 "Directory host is required when directory synchronization is enabled"`.',
              ],
            },
            {
              cells: [
                'Transport',
                '`LDAPS (TLS 636)` (default), `LDAP + StartTLS`',
                '`protocol` = `ldaps` or `ldap_starttls`. Does not change the port.',
              ],
            },
            { cells: ['Directory host', 'Server value; placeholder "ad.agency.internal"', '`host`.'] },
            { cells: ['Port', 'Server value (default 636); 1–65535', '`port`; non-numeric becomes 636.'] },
            { cells: ['Base DN', 'Server value; fallback `DC=agency,DC=internal`', '`base_dn`.'] },
            { cells: ['Bind DN', 'Server value; fallback `CN=svc-gantry,OU=ServiceAccounts,DC=agency,DC=internal`', '`bind_dn`.'] },
            { cells: ['Bind password env var', 'Server value; fallback `GANTRY_LDAP_BIND_PASSWORD`', '`bind_password_env`; blank is stored as unset.'] },
            { cells: ['User search filter', 'Server value (default `(objectClass=person)`)', '`user_filter`.'] },
            { cells: ['Group search filter', 'Server value', '`group_filter`.'] },
            { cells: ['Sync interval (min)', 'Server value (default 15); 1–1440', '`sync_interval_mins`.'] },
            { cells: ['AD group DN → role mappings', 'Server mappings', '`role_mappings`.'] },
            { cells: ['AD group DN → clearance mappings', 'Server mappings', '`clearance_mappings`.'] },
            {
              cells: [
                'Save directory configuration',
                '—',
                '`PUT /api/v4/auth/directory`. Toast "Saved AD/LDAP directory sync configuration."',
              ],
            },
          ],
        },
      },
      {
        id: 'identity-flow',
        heading: 'Flow: configure OIDC and AD/LDAPS',
        steps: [
          { title: 'Export the secrets on the host', body: 'OIDC client secret in a `GANTRY_OIDC_…` variable; bind password in, for example, `GANTRY_LDAP_BIND_PASSWORD`.' },
          { title: 'Save the OIDC provider', body: 'Fill the form, add mappings, keep Enable OIDC provider ticked and click Save OIDC provider. To remove it, click the bin: `Deleted OIDC provider "<id>".`' },
          { title: 'Save the directory settings', body: 'Tick Enable, choose Transport and set Port to match (636 for LDAPS, typically 389 for StartTLS), fill the rest and click Save directory configuration. The form reloads from the server.' },
        ],
        callout: {
          tone: 'warn',
          title: 'Saved but not used for sign-in',
          body: 'SSO cannot be started from the browser (the sign-in page has no SSO button and `GET /api/v4/auth/oidc/{id}/authorize` returns JSON instead of redirecting). No LDAP client that connects to the directory or syncs users was found.',
        },
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'Defects in the current code',
          body: 'Plan around these until they are fixed.',
        },
        bullets: [
          'Editing a connector drops fields the form does not show (`mft_config`, `retention_days`, `retention_purpose`) and rewrites any kind other than `scheduled_pull` (for example `sftp`, `s3`) to `watched_folder`.',
          'No automatic connector polling was found; sweeps run only via Sweep now or the API.',
          'Editing an OIDC provider resets hidden settings: `client_secret_env` is never returned, so `$GANTRY_OIDC_CLIENT_SECRET` is shown and saved; `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `allowed_tenant_ids` and `allow_jit_provisioning` are dropped.',
          'No LDAP client was found; directory settings are stored only.',
          'Upper-case connector or provider IDs created through the API are lower-cased on save, creating a new record instead of updating the original.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        table: {
          headers: ['Method', 'Path', 'Auth'],
          rows: [
            { cells: ['GET', '`/api/v4/auth/mfa/status`', 'Signed in'] },
            { cells: ['POST', '`/api/v4/auth/mfa/enroll`, `/verify`, `/disable`', 'Signed in, interactive session'] },
            { cells: ['GET', '`/api/v4/transfer/connectors`', 'Admin'] },
            { cells: ['PUT, DELETE', '`/api/v4/transfer/connectors/{id}`', 'Admin'] },
            { cells: ['POST', '`/api/v4/transfer/connectors/{id}/run`', 'Admin'] },
            { cells: ['GET', '`/api/v4/auth/sso/providers`', 'Public (admins get full config)'] },
            { cells: ['PUT, DELETE', '`/api/v4/auth/sso/providers/{id}`', 'Admin'] },
            { cells: ['GET', '`/api/v4/auth/oidc/{id}/authorize`, `/api/v4/auth/oidc/callback`', 'Public'] },
            { cells: ['GET, PUT', '`/api/v4/auth/directory`', 'Admin'] },
          ],
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: External share recipient page
  // ---------------------------------------------------------------------------
  {
    slug: 'console-public-share',
    group: 'Console reference',
    title: 'External share page (/share/:token)',
    summary:
      'The public page an external party sees when they open a share link or dropbox created under Transfers → External shares. No Gantry account is needed; the link (and passphrase, if set) is the credential.',
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The page runs outside the console shell and needs no session. Depending on the share’s mode the recipient can upload a file into Gantry, download the file shared with them, or both.',
        ],
        bullets: [
          'The token in the URL is the credential. The server stores only its SHA-256.',
          'The link must not be revoked, expired or used up, and its creator must still be an active user.',
          'For a download tied to a released transfer, that release must still be valid.',
          'If a passphrase was set, uploads and downloads need it (sent in the `X-Share-Passphrase` header). After 10 wrong passphrases the link is revoked automatically.',
          'Each successful upload or download uses up one use when the share has a limit.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Theme toggle (top right), then the Gantry logo with "Gantry / File exchange".',
          'Loading: spinner and "Checking share link…".',
          'Unavailable: "Share link unavailable" and a reason.',
          'Share details: entity name with a mode chip (`write only`, `read only`, `read write`); `Folder: <label>`; `Expires <timestamp>` and `Uses remaining: <n>` (or `Unlimited`); Passphrase field (only if set); error box after a failed action; Available file with Download (read-only and read-write); Select file and Upload file (write-only and read-write); the receipt after an upload.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Theme toggle', 'Light', 'Switches theme for this browser.'] },
            {
              cells: [
                'Passphrase',
                'Empty; placeholder "Enter passphrase provided by sender"',
                'Sent trimmed on upload and download. Blank: "This dropbox requires a passphrase." or "This share link requires a passphrase."',
              ],
            },
            {
              cells: [
                'Download',
                'Shows "Downloading…" while running',
                '`GET /api/v4/public/share/<token>/download`. The browser saves the file and the details reload. Failure: server message, else `Download failed (HTTP <status>)`.',
              ],
            },
            {
              cells: [
                'Select file',
                'One file',
                'Shows `<name> (<size>)`. Upload file is disabled until a file is chosen ("Select a file to upload.").',
              ],
            },
            {
              cells: [
                'Upload file',
                'Shows "Uploading…" while running',
                '`POST /api/v4/public/share/<token>/upload` (multipart, 100 MiB limit). Failure: server message, else `Upload rejected (HTTP <status>)`.',
              ],
            },
          ],
        },
      },
      {
        id: 'server-messages',
        heading: 'Server messages',
        table: {
          headers: ['Message', 'When'],
          rows: [
            { cells: ['`Share link not found or invalid`', 'Unknown token.'] },
            { cells: ['`Share link has been revoked`', 'Revoked by the sender or an administrator.'] },
            { cells: ['`Share link has expired`', 'Past its expiry time.'] },
            { cells: ['`Share link usage limit has been reached`', 'All uses consumed.'] },
            { cells: ['`Share link is no longer active`', 'The creator’s account is disabled or deleted.'] },
            {
              cells: [
                '`Underlying transfer release is no longer valid` / `Underlying transfer release has expired or been revoked`',
                'Download share tied to a release that is no longer approved.',
              ],
            },
            { cells: ['`This share link requires a valid X-Share-Passphrase header`', 'Passphrase missing (normally caught by the page).'] },
            { cells: ['`Invalid share passphrase`', 'Wrong passphrase.'] },
            { cells: ['`Too many passphrase attempts; please wait before retrying`', 'Temporarily locked out.'] },
            { cells: ['`Share link has been revoked after repeated failed passphrase attempts`', 'After 10 wrong passphrases.'] },
            {
              cells: [
                '`This share link does not permit uploads` / `This share link does not permit downloads`',
                'Mode mismatch (normally not reachable from the page).',
              ],
            },
            { cells: ['`Share link has no file attached for download`', 'Read share with no file.'] },
            { cells: ['`Share link is revoked, expired, or usage limit has been reached`', 'Lost a race for the last use.'] },
            { cells: ['Multipart share upload requires a `bin` or `file` part', 'No file sent.'] },
          ],
        },
      },
      {
        id: 'receipt',
        heading: 'Receipt after upload',
        paragraphs: [
          'Uploads are screened by the share’s Gatekeeper profile, the `external-exchange` directional policy, content markings and decryption where applicable. A file is held for internal review if any check blocks it, needs human approval, cannot be scanned or decrypted, or has content reasons to hold it. A file whose content recommends blocking is stored as `Rejected`, but the page still shows "Received — held for review". The uploader never receives the cleaned file.',
        ],
        table: {
          headers: ['Field', 'Content'],
          rows: [
            { cells: ['Heading', '"Received — held for review" when quarantined; otherwise "Received and cleared".'] },
            { cells: ['File:', 'Stored file name.'] },
            { cells: ['Size:', 'Size.'] },
            { cells: ['SHA-256:', 'First 16 characters of the original file’s SHA-256.'] },
            { cells: ['Receipt:', 'Quarantine ID such as `tx-…` (only when held).'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Open the link',
            body: 'Open the `/share/<token>` URL. "Checking share link…" is followed by the share details, or "Share link unavailable" with the server’s reason (or "This link is invalid, expired, or revoked.").',
          },
          {
            title: 'Upload to a dropbox',
            body: 'Enter the passphrase if shown, click Select file, choose one file and click Upload file. A receipt appears; "Received — held for review" includes a Receipt ID to give your contact. Uses remaining updates from the response. Upload again for more files while uses remain.',
          },
          {
            title: 'Download a shared file',
            body: 'Enter the passphrase if shown and click Download. The browser saves the file and Uses remaining refreshes. On failure the server message appears in the red box.',
          },
        ],
      },
      {
        id: 'passphrase-shares',
        heading: 'Passphrase-protected shares',
        callout: {
          tone: 'warn',
          title: 'Downloads are saved as shared-file.bin',
          body: 'Until a correct passphrase is sent, the server hides identifying details. The page loads the details without the passphrase and never reloads them with it, so the heading (entity name) stays blank, no folder is shown, the file is listed as `shared-file.bin`, and a download is saved under that name. The content is correct; rename the file after saving.',
        },
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', '"Checking share link…"'] },
            { cells: ['Error (load)', '"Share link unavailable" and the reason'] },
            { cells: ['Error (action)', 'Red box with the message'] },
            { cells: ['Uploading / downloading', '"Uploading…" / "Downloading…"; button disabled'] },
            { cells: ['Success (upload)', 'Receipt panel'] },
            { cells: ['Revoked, expired or used up', '"Share link unavailable"'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        paragraphs: ['All public; no session needed.'],
        bullets: [
          '`GET /api/v4/public/share/{token}`: share details. Identifying fields are blank unless a valid `X-Share-Passphrase` is sent.',
          '`POST /api/v4/public/share/{token}/upload`: upload (multipart `bin` or `file`, or a raw body); 100 MiB limit.',
          '`GET /api/v4/public/share/{token}/download`: download.',
        ],
      },
    ],
  },
];
