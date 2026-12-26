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
      'Send files across security domains under a transfer policy, review held transfers under two-person Separation of Duties, let external parties send and download files, and set up watched folders and identity providers.',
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
            { cells: ['Send a file', 'Any signed-in user, for a source classification within their clearance'] },
            {
              cells: [
                'See the transfers under Quarantine',
                'Approvers, auditors and admins see every item within their clearance; everyone else sees only their own submissions',
              ],
            },
            {
              cells: [
                'Approve, remediate or reject a held transfer',
                'An approver or admin who is neither the submitter nor the sponsor of that transfer',
              ],
            },
            { cells: ['Use the urgent override', 'Administrators only, and only where the transfer policy allows it'] },
            { cells: ['Download a released file', 'The submitter, an approver, an auditor or an admin, within clearance'] },
            { cells: ['Create a share to send files (`write_only`)', 'Any signed-in user (non-admins are limited to 50 active shares)'] },
            { cells: ['Create a share to download a file (`read_only`), or for both (`read_write`)', 'Approvers and admins'] },
            { cells: ['Revoke a share', 'The share’s creator or an admin'] },
            { cells: ['Set up or disable two-factor authentication', 'Each user for their own account, from an interactive session (not an API key)'] },
            { cells: ['Watched folders and single sign-on', 'Administrators only'] },
          ],
        },
      },
      {
        id: 'submit-transfer',
        heading: '1. Send a file from low to high',
        callout: {
          tone: 'info',
          title: 'Direction comes from classifications, not domains',
          body: 'The domains under From and To are free-text labels. Gantry decides the direction by comparing the two markings: target higher than source is `low_to_high`; equal is `lateral`; source higher than target, or markings that cannot be compared, is `high_to_low`.',
        },
        steps: [
          {
            title: 'Open Transfers → Policies & submit',
            body: 'The tab lists the transfer policies in a table, and has the form Send a file below. The built-ins are `one-way-low-to-high` (high-to-low is blocked; CDR and DLP required), `bidirectional-controlled` and `external-exchange` (both allow high-to-low, but only after human approval). Administrators can make and change policies here with New policy and Edit.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Add the file',
            body: 'Under Send a file, click Choose file, or switch to Paste text and type or paste text (the samples `Clean Briefing`, `DLP Sensitive Draft` and `Spoofed PDF Payload` fill the form for testing). If you send with nothing selected you see "Select a file to transfer or switch to text paste mode." An empty payload is rejected with `Transfer payload cannot be empty`; files over the engine’s maximum size are rejected with `413`.',
          },
          {
            title: 'Pick a policy',
            body: 'Choose it under Transfer policy. If the policy has domains, they are filled in under From and To. It does not change the markings.',
          },
          {
            title: 'Choose the profile and markings',
            body: 'Pick the Gatekeeper profile that screens the file, and set Marking of the file lower than Marking where it goes. A source classification above your clearance is rejected with `Insufficient classification clearance`. If the same file is already stored in Gantry at a higher classification, the source classification is raised to match.',
          },
          {
            title: 'Fill the optional fields',
            body: 'File password unlocks a password-protected ZIP, 7z or PDF in memory. Why the file is needed defaults to `Cross-domain operational exchange`. Urgent always holds the transfer for human review. Under For programs, Idempotency key makes retries safe (see below), and Callback URL must be `https://` and its host must be listed in `GANTRY_CALLBACK_ALLOWED_HOSTS`, otherwise the server answers `Transfer callback_url rejected: <reason>`.',
          },
          {
            title: 'Click Send file and read the outcome',
            body: 'Released: toast `Transfer "<file>" passed directional & Gatekeeper gates and was released.` and, if CDR produced output, Download cleaned file. Held for review: toast `Transfer "<file>" placed in quarantine (<tx-id>).` with Open transfer. Blocked: toast `Transfer "<file>" was blocked by policy.`; the item is stored as `Rejected`. A request error shows the server message as a toast and in a red box above the button.',
          },
        ],
      },
      {
        id: 'why-held',
        heading: 'Why a transfer is held',
        paragraphs: ['A transfer waits under Quarantine instead of being released when any of these is true:'],
        bullets: [
          'The transfer policy does not allow this direction, or requires human approval for it.',
          'The Gatekeeper profile does not allow the file.',
          'Urgent was ticked (reason `manual_hold`).',
          'The malware scan did not read all of the file.',
          'Decryption failed.',
          'Content inspection found classification marking, MIP label, RMS, dirty-word, caveat or structured-data issues.',
          'Under `one-way-low-to-high`, CDR could not clean or sanitise the file, or DLP found a match.',
        ],
      },
      {
        id: 'high-to-low',
        heading: '2. Send a file from high to low',
        steps: [
          {
            title: 'Pick a policy that allows high-to-low',
            body: 'Use `bidirectional-controlled`, `external-exchange` or a custom policy. Under `one-way-low-to-high` a high-to-low transfer is held as `directional_blocked` and can never be approved or downloaded.',
          },
          {
            title: 'Set the marking of the file above the marking where it goes',
            body: 'With the built-in policies, high-to-low always needs human approval, so the outcome is Held for review. A callback URL is not notified until the final review.',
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
            body: 'Open For programs and click UUID next to Idempotency key. Keys are up to 128 ASCII characters, scoped to your account and kept for 24 hours.',
          },
          {
            title: 'Send again with the same key',
            body: 'Identical inputs within 24 hours return the cached decision, and the outcome says "It was sent before. This is the decision from then." The cleaned file cannot be downloaded from it, because cached responses never store file bytes.',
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
          body: 'The submitter of a transfer, and the sponsor (the creator of the share or the admin who ran the watched folder that produced it), can never review it, even as an administrator. The console shows no controls then, and says "You sent this file, so somebody else has to approve it."; the server returns `403` and writes a `transfer.sod_blocked` audit entry.',
        },
        steps: [
          {
            title: 'Open Transfers → Quarantine',
            body: 'The page opens on this tab. Use the status filter (`All`, `Pending review`, `Released`, `Rejected`, `Remediated`, `Expired`) and the text filter (name, submitter, or domain). Load older transfers shows more. After sending a file, Open transfer opens the tab with the transfer selected.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Select the transfer and read why it is held',
            body: 'The panel on the right shows submitter, direction, domains, marking, policy and profile, SHA-256, purpose and Why it is held. Non-admin submitters see dirty-word details replaced by "File matched one or more restricted policy keywords (details restricted to administrators)".',
          },
          {
            title: 'Look at the content',
            body: 'Click `Look at the content` to read the file as it would leave. Markings, sensitive data, and words that the policy names are highlighted, and the list next to the text leads to each. Above it is the text that the file hides, if there is any. An archive shows each of its files, and pictures follow the text. The rest of a long text appears as you scroll. A policy can ask reviewers to read to the end before they approve a file.',
          },
          {
            title: 'Enter a Reason for your decision',
            body: 'It is required for every decision. Without it you see "Provide an audit justification before recording a review decision." The field clears when you select a different transfer.',
          },
          {
            title: 'Record the decision',
            body: 'Approve and release, Mark remediated or Reject. Each asks first, and approving says which file goes where. Then it shows `Transfer "<file>" approved and released.`; Reject sets `Rejected`; Mark remediated sets `Remediated` without releasing the payload. Reject and remediate also revoke any external shares bound to that transfer. Every decision is written to the audit log.',
          },
          {
            title: 'If approval is refused',
            body: 'The server refuses with `403` when the policy no longer exists, the file is RMS-protected, the policy prohibits high-to-low release, the transfer fails the live policy check or was `directional_blocked`, or security or content hazards remain unresolved (the last two can be passed only by a permitted admin urgent override). `409` errors mean the item is no longer `pending_review`, has expired, or was reviewed by someone else at the same moment. If the server sets `GANTRY_REQUIRE_MFA`, reviewers must have signed in with a second factor.',
          },
        ],
      },
      {
        id: 'quorum',
        heading: 'Policies that need more than one approver',
        steps: [
          {
            title: 'First approver approves',
            body: 'A transfer policy’s `required_approvals` (1–10; 1 for all built-ins) sets how many distinct people must approve. The stricter of the value stored on the transfer and the current policy value applies. The panel says how many approvals are needed and who has approved. After the first one, the transfer stays in Pending review, and the toast says how many approvals there are.',
          },
          {
            title: 'A different approver approves',
            body: 'When the number of distinct approvers reaches the requirement, the status changes to `Released`. The same person approving twice gets `409 "Reviewer \'<name>\' has already approved transfer \'<id>\'; a distinct approver is required to satisfy quorum"`.',
          },
        ],
      },
      {
        id: 'urgent-override',
        heading: 'Urgent override (administrators)',
        callout: {
          tone: 'warn',
          title: 'Only for administrators',
          body: 'The console only offers it to administrators. Through the API, a review with it by anybody else fails with `403 "Only an administrator with extended (E) privileges may use urgent_override"`.',
        },
        steps: [
          {
            title: 'Select an item under a policy that allows the override',
            body: '`bidirectional-controlled` and `external-exchange` allow it; `one-way-low-to-high` does not (`403 "Policy \'<name>\' does not permit urgent_override"`).',
          },
          {
            title: 'Tick the override and approve',
            body: 'Enter a reason, tick Urgent override and click Approve and release. The override passes policy and hazard checks, but never allows a high-to-low release under a policy that forbids it, and never an RMS-protected file. The decision is logged with `urgent_override: true` and the transfer later says "Released with an urgent override".',
          },
        ],
      },
      {
        id: 'download-released',
        heading: 'Download a released file',
        steps: [
          {
            title: 'Find the released item',
            body: 'In Quarantine, click Download on a `Released` row. The CDR-clean copy is served when one exists.',
          },
          {
            title: 'If the download is refused',
            body: 'You see the server message: not the submitter, an approver, an auditor or an admin; the transfer has expired; the policy was deleted or now prohibits the release; the policy requires a CDR-cleaned copy and only the original exists; or you lack the clearance.',
          },
        ],
      },
      {
        id: 'external-shares',
        heading: '4. Let somebody outside send files',
        steps: [
          {
            title: 'Open Transfers → External shares',
            body: 'The Create share form is on the left, the list of shares on the right.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Describe the share',
            body: 'Enter Who it is for (1–128 characters, required) and optionally a Title (default `<name> Dropbox`). Leave They can at `send files` and choose the Gatekeeper profile that screens uploads.',
          },
          {
            title: 'Set the limits',
            body: 'Hours until it expires: 1–8760, default 24. How often it can be used: 1–10000, default 1 (the form cannot create an unlimited share). Passphrase (optional), stored as an Argon2id hash. Days to keep files: 1–3650, default 30. Why they are kept: default `Regulated entity intake`.',
          },
          {
            title: 'Click Create share',
            body: 'The banner Link for `<name>` shows the token and the link `<origin>/share/<token>`. Click Copy link before dismissing: the server stores only a SHA-256 of the token, so it cannot be shown again. Send any passphrase by a different channel. Non-admins with 50 active shares get `429 "Active external share limit (50) reached; revoke unused shares first"`.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'You cannot review files that come through your own share',
          body: 'Uploads are evaluated under the `external-exchange` policy and recorded with submitter `external:<entity name>` and you, the share creator, as sponsor. Separation of Duties therefore stops you reviewing them.',
        },
      },
      {
        id: 'download-shares',
        heading: 'Share a file for download (approvers and admins)',
        steps: [
          {
            title: 'Choose what they can do',
            body: 'Under They can, pick `download a file` or `do both`. Other users get `403 "Approver or administrator role required to create read-capable external shares"`; API keys also need the `R` ACL.',
          },
          {
            title: 'Enter the file’s SHA-256',
            body: 'SHA-256 of the file (64 hex characters) is required for `download a file` and optional for `do both`. The file must exist and be within your clearance.',
          },
          {
            title: 'Release classified files first',
            body: 'A file above the unrestricted level must first have an unexpired, approved `high_to_low` or `external_egress` transfer that you did not submit or sponsor, approved by someone other than its submitter or sponsor. The share is bound to the CDR-clean copy and cannot outlive that release.',
          },
          {
            title: 'Create and copy the link',
            body: 'Click Create share and copy the link as above.',
          },
        ],
      },
      {
        id: 'revoke-share',
        heading: 'Revoke a share',
        steps: [
          {
            title: 'Click Revoke on the share',
            body: 'Click Revoke share to confirm. Success shows `Revoked external share for "<entity>".` and the status becomes `Revoked`. Only the creator or an admin can revoke; others get `403 "Only the share creator or an administrator may revoke this share"`.',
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
        heading: '6. Two-factor authentication',
        callout: {
          tone: 'info',
          title: 'Your password is required',
          body: 'With authentication on, enrolling and disabling TOTP ask for your current password, which the page sends as `current_password`. With `--no-auth` no password field is shown.',
        },
        steps: [
          {
            title: 'Open Transfers → Folders & identity',
            body: 'The Two-factor authentication section is available to every user. It shows `On`, `Enter a code from the app to finish` (a secret was issued but not verified) or `Off`, and the remaining recovery codes. If you use single sign-on, it shows "Handled by your identity provider" instead, and there is nothing to set up.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Click Set up',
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
        steps: [
          {
            title: 'Fill in the Add watched folder form',
            body: 'ID (lower-case letters, digits, `-`, `_`; up to 64 characters), optional Name, Folder to watch (default `inbox`), Folder for released files (`released`) and Folder for held files (`quarantine`). They are relative to `<data-dir>/transfers/`, must be distinct and must not be nested or contain `..`.',
          },
          {
            title: 'Choose policy, profile and markings',
            body: 'Set Transfer policy (default `one-way-low-to-high`), Gatekeeper profile (`default`), Marking of the files and Marking where they go. Leave Enabled and Delete files that were taken ticked unless you have a reason not to. Seconds between checks (30) says how often Gantry looks for files, at most every 10 seconds.',
          },
          {
            title: 'Click Save folder',
            body: 'Toast `Saved watched folder connector "<id>".` Invalid paths return `400 "Invalid watch_subdir: …"` or `400 "<a> and <b> must be distinct and non-nested directories"`.',
          },
          {
            title: 'Click Run now if you do not want to wait',
            body: 'Up to 32 files from the watched folder are processed. Released files go to the folder for released files; held files go to the folder for held files and to Quarantine with submitter `connector:<id>` and you as sponsor (so you cannot review them). A paused connector returns `409 "Transfer connector \'<id>\' is currently disabled"`.',
          },
        ],
      },
      {
        id: 'identity-providers',
        heading: '8. Single sign-on (administrators)',
        steps: [
          {
            title: 'Register Gantry with the provider',
            body: 'Add it as a web application with the redirect URI `https://<your-gantry-host>/api/v4/auth/oidc/callback`. For Entra ID, also add a groups claim if you want to map groups.',
          },
          {
            title: 'Put the client secret on the Gantry host',
            body: 'Use an environment variable whose name starts with `GANTRY_OIDC_`, then restart Gantry. Gantry stores the name of the variable, not the secret.',
          },
          {
            title: 'Save the provider',
            body: 'Fill in Provider ID, Issuer URL, Client ID and the client secret variable, and map groups to roles and clearances. Tick "Create an account when someone first signs in" unless everyone already has an account from this provider.',
          },
          {
            title: 'Try it',
            body: 'Sign out and click Continue with your provider on the sign-in page. If it fails, the reason is in the audit log, under `auth.oidc.authorize` if the provider’s page never opened and `auth.oidc.callback` if it did.',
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
      'Every control on the Quarantine, Policies & submit and External shares tabs of the Transfers page (`/transfers`), with defaults, validation, user flows and states. The Folders & identity tab has its own page.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Transfers moves files between security domains under a transfer policy, holds transfers in quarantine for review, creates tokenised external share links and dropboxes, and (on Folders & identity) manages TOTP, watched folders and identity providers. Open it from the left rail: Sanitize & transfer → Transfers.',
          'Any signed-in user can open the page. Permissions are checked per action by the server; administrators using an API key also need the `E` ACL.',
        ],
        table: {
          headers: ['Capability', 'Who', 'Enforced by'],
          rows: [
            { cells: ['View the page and all four tabs', 'Any signed-in user', 'Router'] },
            {
              cells: [
                'List transfer policies',
                'Any signed-in user (non-admins get `decryption_passwords`, `dirty_words` and `blocked_caveats` emptied)',
                'Server',
              ],
            },
            { cells: ['Send a file', 'Any signed-in user, source classification within clearance', 'Server'] },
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
                'UI does not show the controls to others; server returns 403',
              ],
            },
            { cells: ['Urgent override', 'Effective admin, where the policy allows it', 'UI shows it to admins only; server'] },
            { cells: ['Download a released file', 'Submitter, approver, auditor or admin, within clearance', 'Server'] },
            { cells: ['Create a write-only dropbox', 'Any signed-in user (non-admins: 50 active shares)', 'Server'] },
            { cells: ['Create a read-only or read/write share', 'Approver or admin (API keys also need `R`)', 'Server only'] },
            { cells: ['List shares', 'Admins and auditors see all within clearance; others their own', 'Server'] },
            { cells: ['Revoke a share', 'Share creator or admin', 'Server only'] },
            { cells: ['TOTP enrol, verify, disable', 'Each user for their own account, interactive session only', 'Server'] },
            { cells: ['Watched folders, single sign-on', 'Admin', 'UI hides panels; server'] },
          ],
        },
      },
      {
        id: 'layout',
        heading: 'Layout and tabs',
        paragraphs: [
          'Below the header is a tab bar with four tabs. The page opens on Quarantine. `/transfers?id=<transfer ID>` opens it with that transfer selected, and `/transfers?tab=identity` opens Folders & identity; choosing a tab does not change the address. A red load-error banner with Retry appears above the panel when a page-level load fails.',
          'On first load the page fetches the transfers, transfer policies, external shares and Gatekeeper profiles in parallel. Folders & identity data loads only when that tab is opened.',
        ],
        table: {
          headers: ['Tab', 'Counter badge (hidden when 0)'],
          rows: [
            { cells: ['`Quarantine`', 'Loaded items with status `pending_review`'] },
            { cells: ['`Policies & submit`', 'Transfer policies loaded'] },
            { cells: ['`External shares`', 'Loaded shares that are not revoked and not expired (shares that are used up are counted)'] },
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
                'Reloads the transfers, policies and shares. Does not reload Gatekeeper profiles.',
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
          'A filter bar (six status buttons with counts, a text filter, Refresh) sits above two columns: the list of transfers (left) and the selected transfer (right). Below the `xl` breakpoint they stack. Transfers that wait for a decision come first, then the newest.',
        ],
        bullets: [
          'Row line 1: filename, status, and `Urgent` when the transfer was marked urgent.',
          'Row line 2: `source_domain → target_domain`, the marking, and `from <username>` (`from you` for your own).',
          'Row line 3, while it waits for a decision: why it is held, in words, and `Expires <relative time>` when set.',
          'A Download button on `Released` rows.',
          'Load older transfers, when there are more. Filters and counts cover the transfers loaded so far.',
          'Clicking a row or its filename selects it. With nothing selected, the panel shows the first item in the filtered list.',
        ],
      },
      {
        id: 'quarantine-labels',
        heading: 'Quarantine tab: words for direction, status and reasons',
        table: {
          headers: ['Stored value', 'Shown as'],
          rows: [
            { cells: ['`low_to_high`, `one_way_low_to_high`', 'To higher'] },
            { cells: ['`high_to_low`', 'To lower'] },
            { cells: ['`lateral`', 'Same level'] },
            { cells: ['`bi_directional`', 'Both ways'] },
            { cells: ['`external_ingress`', 'From outside'] },
            { cells: ['`external_egress`', 'To outside'] },
            { cells: ['`pending_review`', 'Pending review'] },
            { cells: ['`approved_released`', 'Released'] },
            { cells: ['`rejected`', 'Rejected'] },
            { cells: ['`remediated`', 'Remediated'] },
            { cells: ['`expired`', 'Expired'] },
            { cells: ['`high_to_low_release`', 'Goes to a lower marking'] },
            { cells: ['`threat_score_exceeded`', 'May be malicious'] },
            { cells: ['`dlp_violation`', 'Has sensitive data'] },
            { cells: ['`cdr_disallowed`', 'Could not be cleaned'] },
            { cells: ['`encrypted_archive`', 'Locked with a password'] },
            { cells: ['`unsupported_file_type`', 'Unknown kind of file'] },
            { cells: ['`type_mismatch`', 'Not what its name says'] },
            { cells: ['`cve_gate_blocked`', 'Has a known vulnerability'] },
            { cells: ['`directional_blocked`', 'Direction not allowed'] },
            { cells: ['`manual_hold`', 'Needs approval'] },
            { cells: ['`marking_mismatch`', 'The marking does not fit'] },
            { cells: ['`mip_label_mismatch`', 'The Purview label does not fit'] },
            { cells: ['`rms_protected`', 'Protected by rights management'] },
            { cells: ['`dirty_word_match`', 'Has a word on the list'] },
            { cells: ['`caveat_blocked`', 'Has a caveat that is not allowed'] },
            { cells: ['`structured_data_invalid`', 'Data does not fit its schema'] },
          ],
        },
      },
      {
        id: 'review-panel',
        heading: 'Quarantine tab: the selected transfer',
        bullets: [
          'Filename, `Submitter`, `Direction`, `Domains`, `Marking` (`source → target`), `Policy`, `Gatekeeper profile`, `Transfer ID` (`tx-…`), `SHA-256` (first 16 characters; full hash on hover), and `Purpose` and `Kept until` if there are any.',
          'Why it is held: the details as bullets. Non-admin submitters see dirty-word details replaced by "File matched one or more restricted policy keywords (details restricted to administrators)".',
          'For `Pending review`, for reviewers: whether the cleaned copy or the file as it was sent leaves, Look at the content, Reason for your decision, how many approvals are needed if it is more than one, Urgent override (administrators) and the three decision buttons.',
          'For other statuses: the status, who decided and when, whether each reviewer read the content to the end, "Released with an urgent override" when that is so, and the reason that was given.',
        ],
        callout: {
          tone: 'info',
          title: 'Every decision asks first',
          body: 'A released file cannot be called back, and the held copy of a rejected or remediated transfer is deleted.',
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
                '`All` (default), `Pending review`, `Released`, `Rejected`, `Remediated`, `Expired`, each with a count unless it is 0',
                'Filters the loaded list in the browser.',
              ],
            },
            {
              cells: [
                'Filter box',
                'Empty; placeholder "Name, submitter, or domain"',
                'Case-insensitive match on filename, transfer ID, submitter, domains and reason codes.',
              ],
            },
            { cells: ['Refresh', 'Spins while loading', '`GET /api/v4/transfer/quarantine`: everything that waits for a decision, and the newest transfers.'] },
            { cells: ['Load older transfers', 'Only when there are more', '`GET /api/v4/transfer/quarantine?offset=<n>`.'] },
            { cells: ['Download (row)', 'Only on `Released` rows', '`GET /api/v4/transfer/quarantine/{id}/download`. Saves the file under the name that it left with.'] },
            { cells: ['Look at the content', 'Reviewers only', 'Opens the text of the file as it would leave. Next to it: "You read it to the end.", or "The policy asks for this before you approve."'] },
            {
              cells: [
                'Reason for your decision (required)',
                'Empty; cleared on item change',
                'Sent trimmed as `justification`. Blank: "Provide an audit justification before recording a review decision." (server: `Review justification must not be empty`).',
              ],
            },
            {
              cells: [
                'Urgent override',
                'Administrators only. Unchecked; cleared on item change',
                'Sent as `urgent_override`. "Releases the file even if checks failed, if the policy allows that. The audit log is flagged for a security officer."',
              ],
            },
            {
              cells: [
                'Approve and release',
                'Shown for `Pending review` when you are admin or `approver` and not submitter or sponsor',
                '`POST /api/v4/transfer/quarantine/{id}/review` with `"action":"approve"`.',
              ],
            },
            { cells: ['Mark remediated', 'Same', 'Same endpoint, `"action":"remediate"` → `Remediated`.'] },
            { cells: ['Reject', 'Same', 'Same endpoint, `"action":"reject"` → `Rejected`.'] },
          ],
        },
      },
      {
        id: 'policies-panel',
        heading: 'Policies & submit tab: Transfer policies',
        paragraphs: [
          'The table lists the built-ins first (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`), then custom policies by name. Refresh reloads `GET /api/v4/transfer/policy`.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['`Name`', 'Policy name, with the description as its tooltip.'] },
            { cells: ['`Domains`', '`<source> → <target>`, with `Any` for one that the policy does not name.'] },
            {
              cells: [
                '`May go to`',
                'The directions that the policy allows, for example `Higher, same classification`, or `Nothing may go`, and `, up to <classification>` if there is a limit.',
              ],
            },
            {
              cells: [
                '`Before release`',
                'What the policy asks for (such as approval to go lower, or cleaned), and a `Weak:` line for what it leaves out.',
              ],
            },
            { cells: ['Actions (no visible heading)', 'Administrators: Reset (built-in) or Delete (others), and Edit.'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Changing policies',
          body: 'Administrators make a policy with New policy, change one with Edit, and put a built-in one back with Reset. The form has the directions, approvals, checks, words and caveats that hold a file, security labels, and passwords for locked files. Changes also count for transfers that are waiting for approval.',
        },
      },
      {
        id: 'submit-form',
        heading: 'Policies & submit tab: Send a file',
        paragraphs: ['Submits `POST /api/v4/transfer/submit` as multipart.'],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['File mode', '`Upload file` (default), `Paste text`', 'Switches the input below.'] },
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
            { cells: ['Text (paste)', 'Clean Briefing sample text', 'Blank: "Enter text content to submit."'] },
            {
              cells: [
                'Transfer policy',
                'Loaded policies; default `one-way-low-to-high`',
                '`policy`. If the policy has domains, they are filled in under From and To. Unknown: `404 "Directional policy \'<name>\' not found"`.',
              ],
            },
            {
              cells: [
                'Gatekeeper profile',
                'Loaded profiles; default `default`',
                '`profile`. Unknown: `404 "Gatekeeper profile \'<name>\' not found"`.',
              ],
            },
            { cells: ['From', '`unclassified-net`; blank becomes `low-domain`', '`source_domain`; a label only.'] },
            { cells: ['To', '`secret-enclave`; blank becomes `high-domain`', '`target_domain`; a label only.'] },
            {
              cells: [
                'File password (optional)',
                'Empty; Show / Hide button',
                'Sent as `password` and the `x-file-password` header (header wins). Up to 8 passwords (this one plus the policy’s), each up to 256 characters, are tried.',
              ],
            },
            {
              cells: [
                'Marking of the file',
                'Unrestricted level',
                '`classification`. Checked against your clearance; raised to the stored file’s classification if the file already exists. Errors: `Invalid classification`, `Insufficient classification clearance`, `Transfer rejected: …`.',
              ],
            },
            { cells: ['Marking where it goes', 'Unrestricted level', '`target_classification`. Invalid: `400 "Invalid target_classification: …"`.'] },
            {
              cells: [
                'Idempotency key (under For programs)',
                'Empty',
                'Sent as `Idempotency-Key`; up to 128 ASCII characters, no control characters; scoped per user and cached 24 hours.',
              ],
            },
            { cells: ['UUID (under For programs)', '—', 'Fills the key with a random UUID.'] },
            {
              cells: [
                'Callback URL (under For programs)',
                'Empty',
                '`callback_url`. Must be `https://`, no credentials, not this machine or a cloud metadata service, and the host must be in `GANTRY_CALLBACK_ALLOWED_HOSTS` (refused if unset). It can be on your own network. High-to-low callbacks fire only after the final review.',
              ],
            },
            { cells: ['Why the file is needed', '`Cross-domain operational exchange`', '`retention_purpose`, sent if not blank.'] },
            {
              cells: [
                'Urgent',
                'Unchecked',
                '`urgent`. When ticked the transfer is always held with reason `manual_hold`.',
              ],
            },
            { cells: ['Send file', 'Spins while sending', 'Submits the form.'] },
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
        heading: 'Policies & submit tab: outcome',
        paragraphs: [
          'After a file was sent, the outcome is next to the form. It is Released when the server says so, Held for review when the stored item is `pending_review`, and otherwise Blocked (in practice status `rejected`, set when content inspection recommends a block). The list under Quarantine reloads in the background.',
        ],
        table: {
          headers: ['Element', 'Content'],
          rows: [
            {
              cells: [
                'Verdict banner',
                'Released (green), Held for review (amber) or Blocked (red), then the filename. "It was sent before. This is the decision from then." on a replay.',
              ],
            },
            { cells: ['Open transfer', 'When it was held or blocked; opens Quarantine with the transfer selected.'] },
            { cells: ['`Threat score`', 'The score.'] },
            { cells: ['`Sensitive data`', '`None found`, or `<n> found` and `and blacked out` if it was redacted.'] },
            { cells: ['`Cleaned`', '`Yes` or `No`.'] },
            { cells: ['`Vulnerabilities`', 'How many. Only shown when there are any.'] },
            { cells: ['Why it is held', 'All transfer, policy and Gatekeeper reasons.'] },
            {
              cells: [
                'Checks',
                'One row per Gatekeeper stage with its detail and status (`Pass`, `Sanitized`, `Redacted`, `Warn`, `Blocked`, `Quarantined`, `Skipped`).',
              ],
            },
            {
              cells: [
                'Download cleaned file',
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
          'Submits `POST /api/v4/shares`. The form does not send a classification (the server uses the unrestricted level) or a filename. After a successful create, Who it is for, Title, SHA-256 of the file and Passphrase are cleared; the rest keep their values.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Who it is for (required)',
                'Empty',
                '`entity_name`, 1–128 characters. Whitespace only: "Enter an external entity name (e.g. "ACME Regulated Entity")."',
              ],
            },
            { cells: ['Title (optional)', 'Empty; blank becomes `<entity name> Dropbox`', '`folder_label`.'] },
            {
              cells: [
                'They can',
                '`send files` (default), `download a file`, `do both`',
                '`mode` = `write_only`, `read_only` or `read_write`. Read-capable modes need approver or admin (`403`); API keys also need `R`.',
              ],
            },
            { cells: ['Gatekeeper profile', 'Loaded profiles; default `default`', '`profile_name`; screens uploads.'] },
            {
              cells: [
                'SHA-256 of the file',
                'Shown only for `download a file` and `do both`; required for `download a file`',
                '`file_sha256`, 64 hex characters. Blank for read-only: "Read-only Download Shares require a target file SHA-256." Classified files need an approved, unexpired high-to-low or external-egress release satisfying Separation of Duties.',
              ],
            },
            { cells: ['Hours until it expires', '`24`; 1–8760', '`expires_in_hours`; server clamps to the same range.'] },
            { cells: ['How often it can be used', '`1`; 1–10000', '`max_uses`. The form cannot create an unlimited share.'] },
            {
              cells: [
                'Passphrase (optional)',
                'Empty',
                '`passphrase`, trimmed; stored as an Argon2id hash.',
              ],
            },
            { cells: ['Days to keep files', '`30`; 1–3650', '`retention_days`; server clamps.'] },
            { cells: ['Why they are kept', '`Regulated entity intake`; blank becomes `External entity exchange`', '`retention_purpose`.'] },
            {
              cells: [
                'Create share',
                'Spins while creating',
                'Non-admins with 50 active shares: `429 "Active external share limit (50) reached; revoke unused shares first"`.',
              ],
            },
          ],
        },
      },
      {
        id: 'shares-banner',
        heading: 'External shares tab: Link for … banner',
        paragraphs: [
          'Shown after a successful create until dismissed. The token is 32 random bytes (base64url); the server keeps only its SHA-256, so it is shown once. If the clipboard is blocked: "Clipboard write blocked by browser permissions."',
        ],
        table: {
          headers: ['Control', 'What it does'],
          rows: [
            { cells: ['`Token`', 'Read-only raw token.'] },
            { cells: ['Copy token', 'Copies the token; toast "Copied one-time share token".'] },
            { cells: ['`Link`', 'Read-only `<browser origin>/share/<token>`.'] },
            { cells: ['Copy link', 'Copies the link; toast "Copied public share URL".'] },
            { cells: ['Dismiss (×)', 'Hides the banner for good; the token cannot be shown again.'] },
          ],
        },
      },
      {
        id: 'shares-list',
        heading: 'External shares tab: External shares list',
        bullets: [
          'Line 1: entity name, folder label, and in priority order `Revoked`, `Expired` or `Used up`. Nothing for a share that still works.',
          'Line 2: what they can do (`Can send files`, `Can download a file`, `Can send and download`), `Used <count> of <max> times`, `Expires <timestamp>`, and `With a passphrase` if set.',
          'Files they sent: filename, size and the Gatekeeper action for each, with the SHA-256 as its tooltip.',
          'Load more shares, when there are more.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Filter',
                '`All` (default), `Active` (not revoked or expired; those that are used up included), `Revoked` (revoked or expired)',
                'Filters in the browser.',
              ],
            },
            { cells: ['Refresh (icon)', '—', '`GET /api/v4/shares` (server default limit 100, maximum 500).'] },
            {
              cells: [
                'Revoke',
                'On every share not already revoked; asks first',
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
          { title: 'Open Policies & submit', body: 'The form Send a file is below the policies.', actionLabel: 'Open Transfers', actionTo: '/transfers' },
          { title: 'Add the file or text', body: 'Choose file, or Paste text.' },
          { title: 'Pick policy, profile and markings', body: 'Target above source gives `low_to_high`; equal gives `lateral`; source above target or incomparable gives `high_to_low`.' },
          { title: 'Add optional fields', body: 'Password, why the file is needed, Urgent. For programs has the idempotency key and the callback URL.' },
          {
            title: 'Click Send file',
            body: 'Released: success toast (stored as `approved_released`). Held for review: info toast with the `tx-…` ID and Open transfer. Blocked: error toast; stored as `rejected`. Request error: error toast plus a red box above the button.',
          },
        ],
      },
      {
        id: 'flow-review',
        heading: 'Flow: review a held transfer',
        steps: [
          { title: 'Find the item', body: 'Open Quarantine (or click Open transfer in the outcome), filter by status or text, and click the row.' },
          { title: 'Read why it is held', body: 'Check the details and Why it is held. Click Look at the content to read the file.' },
          { title: 'Enter a Reason for your decision', body: 'Required for every decision.' },
          {
            title: 'Choose a decision',
            body: 'Each asks first. Approve and release: `Transfer "<file>" approved and released.`, or how many approvals there are if more are needed. Reject: `Transfer "<file>" rejected.` Mark remediated: `Transfer "<file>" marked remediated.` Reject and remediate revoke bound external shares. The list reloads.',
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
          { title: 'Click Download', body: 'On the row. Success: `Downloaded released file "<file>"`.' },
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
          { title: 'Fill Create share', body: 'Who it is for, what they can do, profile, limits, optional passphrase and how long files are kept.' },
          {
            title: 'Click Create share',
            body: 'Toast `Created external share for "<entity>".` Copy the link from the banner before dismissing it.',
          },
          {
            title: 'Revoke when finished',
            body: 'Click Revoke, then Revoke share. Success: `Revoked external share for "<entity>".` Failure: `403 "Only the share creator or an administrator may revoke this share"` or `404 "External share \'<id>\' not found"`. Shares are also revoked automatically after 10 wrong passphrases.',
          },
        ],
      },
      {
        id: 'states-loading',
        heading: 'Loading and empty states',
        bullets: [
          'Loading: "Loading transfers…", "Loading policies…", "Loading external shares…". After the first load only the Refresh icon spins. Action buttons spin and are disabled while their request runs.',
        ],
        table: {
          headers: ['Where', 'Empty text'],
          rows: [
            { cells: ['Transfers', '"Transfers show up here. Those that need a decision wait for a reviewer."'] },
            {
              cells: [
                'Transfers, when the filter matches nothing',
                '"No transfer matches.", or, when there are older ones, "No match in the transfers loaded so far."',
              ],
            },
            { cells: ['Selected transfer', '"Select a transfer to see it."'] },
            { cells: ['Transfer policies', '"No transfer policy yet. A file can only go where a policy allows it."'] },
            {
              cells: [
                'External shares',
                '"With a share, somebody outside can send or download files without an account."',
              ],
            },
            {
              cells: [
                'External shares, when the filter matches nothing',
                '"No share matches.", or, when there are more, "No match in the shares loaded so far. Load more to keep looking."',
              ],
            },
          ],
        },
      },
      {
        id: 'states-errors',
        heading: 'Errors and permission messages',
        bullets: [
          'Page banner (red, with Retry): the latest failure from loading the transfers, policies or shares ("Failed loading quarantine queue", "Failed loading directional policies", "Failed loading external shares"). The three loaders share one slot, so a later successful load can hide an earlier failure.',
          'Action failures appear as error toasts with the server message, or a fallback such as "Failed to submit quarantine review" or "Cross-domain transfer submission failed". Network failure: "Network error — unable to reach Gantry server".',
          'You submitted or sponsored the item: "You sent this file, so somebody else has to approve it."; the review controls are not shown.',
          'You are not an approver or admin: "Only an approver or an administrator can decide."',
          'Non-approver choosing a read-capable share mode: the form submits and the server returns 403.',
          'Items above your clearance are left out of the lists; direct actions on them return `403 "Insufficient classification clearance"`.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        table: {
          headers: ['Method', 'Path', 'Auth', 'Used by'],
          rows: [
            { cells: ['GET', '`/api/v4/transfer/quarantine`', 'Signed in (filtered)', 'Quarantine list'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}`', 'Signed in (filtered)', 'A transfer that the address names (`?id=`)'] },
            { cells: ['POST', '`/api/v4/transfer/quarantine/{id}/review`', 'Approver or admin', 'Decision buttons'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}/download`', 'Submitter, approver, auditor or admin', 'Download'] },
            { cells: ['GET', '`/api/v4/transfer/policy`', 'Signed in', 'Policies table and selects'] },
            { cells: ['PUT, DELETE', '`/api/v4/transfer/policy/{name}`', 'Admin', 'New policy, Edit, Reset, Delete'] },
            { cells: ['POST', '`/api/v4/transfer/submit`', 'Signed in', 'Send file'] },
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
          'Diode bundle packaging and ingest, structured-payload validation, signed release receipts, transfer status lookup, the monthly report and domain/route/rule management have no controls on this page.',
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
      'Every control on the Folders & identity tab of Transfers: TOTP two-factor authentication, watched-folder connectors, and single sign-on, with flows and states.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'overview',
        heading: 'Layout and access',
        paragraphs: [
          'The tab has three sections: Two-factor authentication, available to every user; Watched folders (admin only); and Single sign-on (admin only). Non-admins see "Only administrators can change these." and "Only administrators can set up single sign-on." and no admin calls are made.',
          'A red section error banner with Retry appears when any load on this tab fails ("Failed loading MFA status", "Failed loading connectors", "Failed loading SSO providers"). Retry reloads the two-factor status and, for admins, connectors and providers. As with the page banner, a later successful load can hide an earlier failure.',
        ],
      },
      {
        id: 'totp-controls',
        heading: 'Two-factor authentication: controls',
        callout: {
          tone: 'info',
          title: 'Password confirmation',
          body: 'With authentication on, the page sends your current password as `current_password` to `/api/v4/auth/mfa/enroll` and to `/api/v4/auth/mfa/disable` (when MFA is enabled). With `--no-auth` the password fields are hidden and nothing is sent.',
        },
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Status line',
                '`On`, `Enter a code from the app to finish`, or `Off`. With single sign-on: "Handled by your identity provider" + `Accepted at this sign-in` or `Not confirmed at this sign-in`',
                'From `GET /api/v4/auth/mfa/status` when the tab opens. Also shows `Remaining recovery codes: <n>` and `Enrolled <timestamp>` when known.',
              ],
            },
            {
              cells: [
                'Set up / Set up again',
                'Shown when it is not on; reads Set up again while it waits for the first code',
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
            { cells: ['Base32 secret + Copy', 'Shown once', 'Toast "Copied".'] },
            { cells: ['Provisioning URI + Copy URI', '`otpauth://`, issuer `Gantry`', 'Toast "Copied otpauth:// URI".'] },
            { cells: ['Recovery codes + Copy all codes', '8 codes, shown once', 'Copies one per line; toast "Copied".'] },
            {
              cells: [
                '2. Verify 6-digit authenticator code',
                'Empty; digits only, max 6',
                'Blank or short: "Enter the 6 digits that the app shows."',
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
                'Six digits are sent as `totp_code`, anything else as `recovery_code`. Blank with MFA enabled: "Enter the 6 digits that the app shows, or a recovery code."',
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
                '`POST /api/v4/auth/mfa/disable`. Toast "Two-factor authentication is off." or, for a pending enrolment, "Cancelled." Errors include `Invalid current password`, `Valid totp_code or recovery_code is required to disable MFA` and `429` too many attempts.',
              ],
            },
            { cells: ['Cancel', '—', 'Hides the disable form and clears the password.'] },
          ],
        },
      },
      {
        id: 'totp-flow',
        heading: 'Flow: set up and disable two-factor authentication',
        steps: [
          { title: 'Click Set up', body: 'With authentication on, enter your current password and click Generate secret. Success toast: "MFA secret generated. Add it to your authenticator app and verify with a 6-digit code."' },
          { title: 'Save the secret and recovery codes', body: 'The block "Add this to your app, and keep the recovery codes" is shown once. Add the secret to your authenticator app and store the 8 codes offline.' },
          {
            title: 'Verify and activate',
            body: 'Enter the current code and click Verify & activate. Toast "Two-factor authentication is on." All your API keys are revoked, all sessions deleted and a new session cookie issued.',
          },
          {
            title: 'Disable later if needed',
            body: 'Click Disable MFA, enter a current code or recovery code and your current password, click Confirm disable. Toast "Two-factor authentication is off."; other sessions are signed out.',
          },
        ],
        paragraphs: [
          'After a reload, a pending enrolment shows "Enter a code from the app to finish" with the verify form, so you can still finish with your authenticator app. The secret and recovery codes are not shown again; use Set up again to issue new ones, or Disable MFA to cancel the pending enrolment.',
        ],
      },
      {
        id: 'folders-controls',
        heading: 'Watched folders: controls',
        paragraphs: [
          'Left: the result of the last run, after Run now, and the connector list (`Paused` for those that are off). Right: the Add watched folder form, which becomes Edit `<id>` when editing. New connectors are always `kind: "watched_folder"`; there is no kind selector.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Refresh', '—', '`GET /api/v4/transfer/connectors`.'] },
            {
              cells: [
                'Result of the last run + dismiss (×)',
                '—',
                '`<id> <n> files, <n> released and <n> held`, then `<filename>: <status>. <reason>` per file (`Released`, `Quarantined`, `Skipped`, `Error`).',
              ],
            },
            {
              cells: [
                'Run now',
                'Per connector (also shown for paused ones)',
                '`POST /api/v4/transfer/connectors/{id}/run`; up to 32 files. `409` if paused or already running.',
              ],
            },
            { cells: ['Edit (pencil)', '—', 'Loads the connector into the form.'] },
            { cells: ['Delete (bin)', 'Asks first', '`DELETE /api/v4/transfer/connectors/{id}`.'] },
            { cells: ['Reset', '—', 'Clears the form to defaults.'] },
            {
              cells: [
                'ID (required)',
                'Empty',
                'Lower-cased, then must match `^[a-z0-9][a-z0-9_-]{0,63}$`: "Connector ID must use lowercase letters, digits, hyphens, or underscores."',
              ],
            },
            { cells: ['Name', 'Empty; blank becomes the ID', '`name`.'] },
            {
              cells: [
                'Folder to watch',
                '`inbox`',
                '`watch_subdir`. Relative path under `<data_dir>/transfers/`; no `..`, `.`, null bytes or symlinked root.',
              ],
            },
            { cells: ['Folder for released files', '`released`', '`output_subdir`. Same rules; the three folders must be distinct and not nested.'] },
            { cells: ['Folder for held files', '`quarantine`', '`quarantine_subdir`. Same rules.'] },
            { cells: ['Transfer policy', 'Default `one-way-low-to-high`', '`directional_policy_name`.'] },
            { cells: ['Gatekeeper profile', 'Default `default`', '`profile_name`.'] },
            { cells: ['Seconds between checks', '`30`; 5–86400', '`poll_interval_secs`. Enabled connectors run on this interval, at most every 10 seconds.'] },
            { cells: ['Marking of the files', 'Unrestricted level', '`classification`.'] },
            { cells: ['Marking where they go', 'Unrestricted level', '`target_classification`.'] },
            { cells: ['Enabled', 'Checked', '`enabled`.'] },
            { cells: ['Delete files that were taken', 'Checked', '`delete_source_after_ingest`.'] },
            { cells: ['Save folder', '—', '`PUT /api/v4/transfer/connectors/{id}`.'] },
          ],
        },
      },
      {
        id: 'folders-flow',
        heading: 'Flow: add, run, edit and delete a watched folder',
        steps: [
          { title: 'Fill in the form', body: 'ID, name, the three folders, policy, profile, seconds between checks and markings.' },
          { title: 'Click Save folder', body: 'Toast `Saved watched folder connector "<id>".` The form resets and the list reloads. Path errors return `400`.' },
          {
            title: 'Click Run now',
            body: 'The three folders are created if needed and up to 32 files processed. Released files go to the folder for released files; held files go to the folder for held files and to Quarantine with submitter `connector:<id>` and you as sponsor. Toast `Sweep "<id>": <n> processed, <n> released, <n> quarantined.`',
          },
          {
            title: 'Edit or delete',
            body: 'The pencil loads the connector for editing; save as above. The bin asks first, then: `Deleted watched folder connector "<id>".`',
          },
        ],
      },
      {
        id: 'oidc-controls',
        heading: 'Single sign-on: controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Refresh', '—', '`GET /api/v4/auth/sso/providers`.'] },
            {
              cells: [
                'Provider row',
                '—',
                'Name, ID, `Enabled`/`Disabled`, issuer, `Client: <id>`, `Claim: <claim>`, whether new people get an account, and whether the provider always asks for a second factor; pencil to edit, bin to delete (asks first).',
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
                'Client secret variable (blank keeps the saved one)',
                'Empty; never shown for a saved provider',
                '`client_secret_env`; must start with `GANTRY_OIDC_`, upper-case letters, digits and `_`, up to 128 characters. Leave it blank to keep the saved one.',
              ],
            },
            { cells: ['Group claim', '`groups`', '`group_claim`.'] },
            { cells: ['Scopes', '`openid, profile, email`', 'Split on commas and spaces. Add `groups` only if the provider needs it; Entra ID rejects it.'] },
            {
              cells: [
                'Provider protocol',
                '`OIDC (PKCE S256)` (default), `OAuth 2.0`',
                '`kind` = `oidc` or `oauth2`. Both use OpenID Connect. SAML is not available.',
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
            { cells: ['Allowed Entra tenant IDs', 'Empty', 'Only needed when the issuer URL covers several tenants.'] },
            { cells: ['Create an account when someone first signs in', 'Off', '`allow_jit_provisioning`. While it is off, nobody new can sign in with this provider.'] },
            { cells: ['This provider always asks for a second factor', 'Off', '`enforces_mfa`. Lets people from this provider review transfers under `GANTRY_REQUIRE_MFA`. Not needed if its tokens say so (`mfa` in `amr`).'] },
            { cells: ['Enable OIDC provider', 'Checked', '`enabled`; enabled providers appear on the sign-in page.'] },
            { cells: ['Save OIDC provider', '—', '`PUT /api/v4/auth/sso/providers/{id}`. Toast `Saved OIDC/SSO provider "<id>".`'] },
          ],
        },
      },
      {
        id: 'identity-flow',
        heading: 'Flow: set up single sign-on',
        steps: [
          {
            title: 'Register Gantry with the provider',
            body: 'Add it as a web application with the redirect URI `https://<your-gantry-host>/api/v4/auth/oidc/callback`. For Entra ID, also add a groups claim if you want to map groups.',
          },
          {
            title: 'Put the client secret on the Gantry host',
            body: 'Use an environment variable whose name starts with `GANTRY_OIDC_`, then restart Gantry. Gantry stores the name of the variable, not the secret.',
          },
          {
            title: 'Save the provider',
            body: 'Fill in Provider ID, Issuer URL, Client ID and the client secret variable, and map groups to roles and clearances. Tick "Create an account when someone first signs in" unless everyone already has an account from this provider.',
          },
          {
            title: 'Try it',
            body: 'Sign out and click Continue with your provider on the sign-in page. If it fails, the reason is in the audit log, under `auth.oidc.authorize` if the provider’s page never opened and `auth.oidc.callback` if it did.',
          },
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
