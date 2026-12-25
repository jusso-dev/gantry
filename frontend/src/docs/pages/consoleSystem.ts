import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // Navigation and app shell
  // ---------------------------------------------------------------------------
  {
    slug: 'console-navigation',
    group: 'Console reference',
    title: 'Navigation and app shell',
    summary:
      'The frame around every signed-in console page: the left navigation rail, the top bar, the user menu, the live event-stream indicator and toasts. Also lists every console route and what happens when a session expires.',
    primaryAction: { label: 'Open Overview', to: '/' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The app shell wraps every signed-in page. It contains the left navigation rail, the top bar (global search, **Docs**, theme toggle, user menu), the live event-stream indicator and the toast area. It also decides what to show before sign-in: a connection check, the sign-in page, or an API error panel.',
          'Three routes sit outside the shell and work without a session: `/docs` and `/docs/:slug` (this Knowledge Centre) and `/share/:token` (the external share recipient page). Every other route goes through the session gate.',
        ],
      },
      {
        id: 'session-gate',
        heading: 'Start-up and session gate',
        paragraphs: [
          'On first load the console calls `GET /api/v4/user/whoami/`. The result decides what you see:',
        ],
        table: {
          headers: ['whoami result', 'What is shown'],
          rows: [
            { cells: ['Pending', 'Full-screen spinner with the text Connecting to Gantry…'] },
            { cells: ['`200`', 'The signed-in shell with the requested page.'] },
            {
              cells: [
                '`401` or `403`',
                'The sign-in page. The URL does not change; after you sign in, the same URL loads.',
              ],
            },
            {
              cells: [
                'Any other error (network failure, `5xx`)',
                'A Gantry cannot be reached panel with the error message. It repeats the `whoami` call every 10 seconds, or at Try now. After too many requests from one network address, it says so instead.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'If a page crashes',
          body: 'If a page throws an error while rendering, it is replaced by a Runtime error panel ("This view encountered an error") showing the message, with Return to Dashboard and Reload Page buttons.',
        },
      },
      {
        id: 'routes',
        heading: 'Route list',
        paragraphs: [
          'Every console route. Routes with a parameter (such as `:sid`) are opened from links inside the console. Any unknown URL redirects to `/`.',
        ],
        table: {
          headers: ['Route', 'Page', 'Access'],
          rows: [
            { cells: ['`/`', 'Overview', 'Signed in'], actionLabel: 'Open', actionTo: '/' },
            { cells: ['`/clean`', 'Clean file', 'Signed in'], actionLabel: 'Open', actionTo: '/clean' },
            { cells: ['`/gatekeeper`', 'Gatekeeper', 'Signed in'], actionLabel: 'Open', actionTo: '/gatekeeper' },
            { cells: ['`/transfers`', 'Transfers', 'Signed in'], actionLabel: 'Open', actionTo: '/transfers' },
            { cells: ['`/submit`', 'Submit', 'Signed in'], actionLabel: 'Open', actionTo: '/submit' },
            { cells: ['`/submissions`', 'Submissions', 'Signed in'], actionLabel: 'Open', actionTo: '/submissions' },
            { cells: ['`/storage`', 'Storage', 'Signed in'], actionLabel: 'Open', actionTo: '/storage' },
            { cells: ['`/look-back`', 'Look back', 'Approvers, auditors, and administrators'], actionLabel: 'Open', actionTo: '/look-back' },
            { cells: ['`/hunt`', 'Hunt', 'Signed in'], actionLabel: 'Open', actionTo: '/hunt' },
            { cells: ['`/submission/:sid`', 'Submission detail', 'Signed in'] },
            { cells: ['`/submission/:sid/:sha256`', 'Submission detail with a file pre-selected', 'Signed in'] },
            { cells: ['`/submission/detail/:sid`', 'Alias of `/submission/:sid`', 'Signed in'] },
            { cells: ['`/submission/detail/:sid/:sha256`', 'Alias of `/submission/:sid/:sha256`', 'Signed in'] },
            {
              cells: ['`/alerts` (optional `?id=<alert_id>`)', 'Alerts', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/alerts',
            },
            {
              cells: ['`/search` (optional `?q=…&index=…`)', 'Search', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/search',
            },
            { cells: ['`/manage/policies`', 'Policies', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/policies' },
            { cells: ['`/manage/services`', 'Services', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/services' },
            {
              cells: ['`/manage/signatures`', 'Signatures', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/signatures',
            },
            {
              cells: ['`/manage/heuristics`', 'Heuristics', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/heuristics',
            },
            {
              cells: ['`/manage/workflows`', 'Workflows', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/workflows',
            },
            { cells: ['`/manage/badlist`', 'Badlist', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/badlist' },
            { cells: ['`/manage/safelist`', 'Safelist', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/safelist' },
            { cells: ['`/status`', 'System status', 'Signed in'], actionLabel: 'Open', actionTo: '/status' },
            {
              cells: ['`/admin/users`', 'Users', 'Signed in and administrator'],
              actionLabel: 'Open',
              actionTo: '/admin/users',
            },
            { cells: ['`/account`', 'Account & API keys', 'Signed in'], actionLabel: 'Open', actionTo: '/account' },
            { cells: ['`*` (anything else)', 'Redirects to `/`', 'Signed in'] },
            { cells: ['`/docs`, `/docs/:slug`', 'Knowledge Centre', 'Public'], actionLabel: 'Open', actionTo: '/docs' },
            { cells: ['`/share/:token`', 'External share recipient page', 'Public'] },
          ],
        },
      },
      {
        id: 'admin-guard',
        heading: 'Admin-only pages and the route guard',
        paragraphs: [
          'Only `/admin/users` is guarded in the browser. A non-administrator who opens it sees a panel headed Access restricted with `403`, the heading Administrator access required, the text "This page is restricted to administrator accounts." and a Back to overview button.',
        ],
        callout: {
          tone: 'info',
          title: 'Admin-only controls are hidden from other users',
          body: 'Services, Signatures, Workflows, Badlist, Safelist and the file inspector render for every user, but only administrators see their write controls (on Badlist and Safelist the Enabled switch is shown but disabled). The SIEM sinks on System status still render for every user; for a non-administrator those writes fail with `403 Administrator privileges required`, shown as an error toast.',
        },
      },
      {
        id: 'left-rail',
        heading: 'Left navigation rail',
        paragraphs: [
          'The Gantry logo at the top links to `/`. Below it are four sections. The current page’s item is highlighted; Overview is highlighted only on `/` itself, while other items stay highlighted on their sub-paths.',
        ],
        table: {
          headers: ['Section', 'Item', 'Route', 'Visible to'],
          rows: [
            { cells: ['Sanitize & transfer', 'Clean file', '`/clean`', 'Everyone'], actionLabel: 'Open', actionTo: '/clean' },
            { cells: ['Sanitize & transfer', 'Gatekeeper', '`/gatekeeper`', 'Everyone'], actionLabel: 'Open', actionTo: '/gatekeeper' },
            { cells: ['Sanitize & transfer', 'Transfers', '`/transfers`', 'Everyone'], actionLabel: 'Open', actionTo: '/transfers' },
            { cells: ['Sanitize & transfer', 'Policies', '`/manage/policies`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/policies' },
            { cells: ['Triage', 'Overview', '`/`', 'Everyone'], actionLabel: 'Open', actionTo: '/' },
            { cells: ['Triage', 'Submit', '`/submit`', 'Everyone'], actionLabel: 'Open', actionTo: '/submit' },
            { cells: ['Triage', 'Submissions', '`/submissions`', 'Everyone'], actionLabel: 'Open', actionTo: '/submissions' },
            { cells: ['Triage', 'Storage', '`/storage`', 'Everyone'], actionLabel: 'Open', actionTo: '/storage' },
            { cells: ['Triage', 'Alerts', '`/alerts`', 'Everyone'], actionLabel: 'Open', actionTo: '/alerts' },
            { cells: ['Triage', 'Look back', '`/look-back`', 'Approvers, auditors, administrators'], actionLabel: 'Open', actionTo: '/look-back' },
            { cells: ['Triage', 'Search', '`/search`', 'Everyone'], actionLabel: 'Open', actionTo: '/search' },
            { cells: ['Detection', 'Services', '`/manage/services`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/services' },
            { cells: ['Detection', 'Signatures', '`/manage/signatures`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/signatures' },
            { cells: ['Detection', 'Hunt', '`/hunt`', 'Everyone'], actionLabel: 'Open', actionTo: '/hunt' },
            { cells: ['Detection', 'Heuristics', '`/manage/heuristics`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/heuristics' },
            { cells: ['Detection', 'Workflows', '`/manage/workflows`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/workflows' },
            { cells: ['Detection', 'Badlist', '`/manage/badlist`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/badlist' },
            { cells: ['Detection', 'Safelist', '`/manage/safelist`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/safelist' },
            { cells: ['System', 'Status', '`/status`', 'Everyone'], actionLabel: 'Open', actionTo: '/status' },
            { cells: ['System', 'Users', '`/admin/users`', 'Administrators only'], actionLabel: 'Open', actionTo: '/admin/users' },
            { cells: ['System', 'Account', '`/account`', 'Everyone'], actionLabel: 'Open', actionTo: '/account' },
            { cells: ['System', 'Documentation', '`/docs`', 'Everyone'], actionLabel: 'Open', actionTo: '/docs' },
          ],
        },
        bullets: [
          'Event-stream indicator (bottom of the rail, hidden when collapsed): a coloured dot, a status word and the word Stream, linked to `/status`. Live means the socket is open; Syncing means connecting or reconnecting; Offline means idle or closed. The tooltip shows the raw state (`idle`, `connecting`, `open`, `reconnecting`, `closed`).',
          'Collapse button (large screens only): narrows the rail to icons, with each label as a tooltip. The tooltip changes between Collapse sidebar and Expand sidebar. The collapsed state is not saved and resets on reload.',
          'On screens narrower than `lg` the rail is a drawer. Open it with the Toggle navigation (menu) button in the top bar; close it with Close navigation (X), the backdrop, Esc, or by choosing an item.',
        ],
      },
      {
        id: 'top-bar',
        heading: 'Top bar and user menu',
        bullets: [
          'Toggle navigation button (small screens only).',
          'Global search field, placeholder `Search hashes, submissions, alerts, YARA…`, with a `/` key hint on wider screens.',
          'Docs link to `/docs` (hidden on the smallest screens).',
          'Theme toggle (sun or moon icon; tooltip Switch to light theme or Switch to dark theme).',
          'User menu button: a circle with the first two letters of your username in upper case, then your display name on medium and wider screens.',
        ],
        table: {
          headers: ['User menu element', 'Shown when', 'Action'],
          rows: [
            { cells: ['Display name, then `@username`', 'Always', '—'] },
            { cells: ['` · local lab` after the username', 'Server runs with `--no-auth`', '—'] },
            { cells: ['Account & API keys', 'Always', 'Opens `/account`.'], actionLabel: 'Open', actionTo: '/account' },
            { cells: ['Users & roles', 'Administrators only', 'Opens `/admin/users`.'], actionLabel: 'Open', actionTo: '/admin/users' },
            { cells: ['Sign out', 'Not in `--no-auth` mode', 'Signs out.'] },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Nav items', 'See the rail table', 'Client-side navigation.'] },
            {
              cells: [
                'Global search (Enter)',
                'Empty',
                'Opens `/search?q=<trimmed query>`, or `/search` if blank. No index is passed, so Search opens on the All tab. A blank query still navigates.',
              ],
            },
            {
              cells: [
                '`/` shortcut',
                '—',
                'Focuses the global search field. Ignored while typing in an input, textarea, select or editable element, or when Ctrl, Cmd or Alt is held.',
              ],
            },
            {
              cells: [
                'Esc',
                '—',
                'Closes the user menu and the mobile drawer. Open dialogs also close, except a confirmation dialog whose action is running.',
              ],
            },
            { cells: ['Docs', '—', 'Opens `/docs`.'] },
            {
              cells: [
                'Theme toggle',
                '`light` (default) or `dark`',
                'Switches theme and saves it in the browser (`localStorage` key `gantry.theme`).',
              ],
            },
            { cells: ['User menu', 'Closed', 'Opens the dropdown. Closes on an outside click, Esc, or choosing an item.'] },
            {
              cells: [
                'Sign out',
                '—',
                'Calls `POST /api/v4/auth/logout/`, then shows the sign-in page. Errors from the logout call are ignored.',
              ],
            },
            { cells: ['Collapse / Expand sidebar', 'Expanded', 'Local to this page load; not saved.'] },
            { cells: ['Stream indicator', '—', 'Opens `/status`.'] },
            { cells: ['Toast Dismiss notification (X)', '—', 'Removes that toast.'] },
          ],
        },
      },
      {
        id: 'toasts-stream',
        heading: 'Toasts and the live event stream',
        paragraphs: [
          'Success, error and info messages appear at the bottom right. Each closes by itself after 4.5 seconds, and at most five are shown; a new toast pushes out the oldest.',
          'The shell opens one WebSocket to `/api/v4/ws/events` for the whole session. Overview and Submissions reload their data on every frame, including the server heartbeat, which is sent every 5 seconds by default. Other pages do not listen to it.',
          'Reconnects back off exponentially: 1 s, 2 s, 4 s and so on, capped at 15 s, plus up to 0.5 s of random jitter. The server re-checks the session every 5 seconds and closes the socket if the session is no longer valid.',
        ],
      },
      {
        id: 'flow-move',
        heading: 'Flow: move between pages',
        steps: [
          {
            title: 'Choose a page in the left rail',
            body: 'Click an item. On a small screen, open the drawer with the menu button first. The page opens and its item is highlighted.',
          },
          {
            title: 'If you land somewhere unexpected',
            body: 'A non-administrator opening `/admin/users` directly sees the Access restricted panel; use Back to overview. An unknown URL redirects to `/`.',
          },
        ],
      },
      {
        id: 'flow-search',
        heading: 'Flow: search from anywhere',
        steps: [
          {
            title: 'Focus the search field',
            body: 'Press `/` (when you are not typing in a field) or click the search field in the top bar.',
          },
          {
            title: 'Enter a query and press Enter',
            body: 'Type a hash, keyword or Lucene query. Search opens with the query on the All tab. If the Lucene syntax is invalid, Search shows an error toast with the server’s message, for example `unexpected token at position …`.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
        ],
      },
      {
        id: 'flow-theme',
        heading: 'Flow: change theme',
        steps: [
          {
            title: 'Click the sun or moon icon',
            body: 'The theme changes at once and is saved for this browser. It applies to every Gantry page in the browser. The sign-in page, Knowledge Centre, share page and Account → Console theme have the same control.',
          },
        ],
      },
      {
        id: 'flow-sign-out',
        heading: 'Flow: sign out',
        steps: [
          {
            title: 'Open the user menu',
            body: 'Click your initials at the top right. In `--no-auth` mode there is no Sign out item.',
          },
          {
            title: 'Click Sign out',
            body: 'The server deletes the session, the `gantry_session` cookie is cleared, and the sign-in page appears at the current URL. Signing in again returns you to that URL. If the server could not be reached, the console still shows the sign-in page, but the session cookie may stay valid until it expires.',
          },
        ],
      },
      {
        id: 'session-expiry',
        heading: 'Session expiry',
        paragraphs: [
          'Sessions last 24 hours. The cookie is `HttpOnly; SameSite=Lax`, and `Secure` over HTTPS. No setting changes the session length. A session can also end early after a password change, account disablement or removal of admin rights.',
        ],
        steps: [
          {
            title: 'The console does not notice straight away',
            body: 'There is no global `401` handler; the session is checked only at page load and after sign-in.',
          },
          {
            title: 'Calls from the open page start failing',
            body: 'Most pages show an error toast such as `Authentication required` or `User account is disabled`. Some pages ignore failed background loads.',
          },
          {
            title: 'The event stream drops',
            body: 'Within about 5 seconds the server closes the event socket. Reconnects are rejected, so the indicator stays on Syncing.',
          },
          {
            title: 'Reload the page',
            body: '`whoami` returns `401` and the sign-in page appears at the same URL.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading (initial)', 'Connecting to Gantry…'] },
            { cells: ['API unreachable', 'Gantry cannot be reached, the error message, Try now'] },
            { cells: ['Unauthenticated', 'Sign-in page'] },
            { cells: ['Permission denied (`/admin/users` as non-admin)', 'Access restricted / `403` / Administrator access required'] },
            { cells: ['Render error', 'Runtime error panel with Return to Dashboard and Reload Page'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/user/whoami/`: current user, `is_admin`, `no_auth` and the classification definition (any signed-in user).',
          '`POST /api/v4/auth/logout/`: delete the session and clear the cookie (no authentication required).',
          '`GET /api/v4/ws/events` (WebSocket): live events and heartbeat, filtered to your clearance; the Origin header is checked (any signed-in user).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Sign in
  // ---------------------------------------------------------------------------
  {
    slug: 'console-sign-in',
    group: 'Console reference',
    title: 'Sign in',
    summary:
      'The sign-in page: password sign-in, the TOTP or recovery-code second step, every error message, the first administrator sign-in, and how OIDC single sign-on currently works.',
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The sign-in page appears whenever `GET /api/v4/user/whoami/` returns `401` or `403`. It has no route of its own: it replaces the page at whatever URL you opened, and after you sign in that page loads. It handles password sign-in and the second step for TOTP or a recovery code.',
          'In `--no-auth` lab mode, `whoami` always succeeds as `admin`, so this page never appears.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Theme toggle (fixed, top right).',
          'Gantry logo and the word Gantry.',
          'A card headed Sign in, subtitle "Use your operator credentials to continue."',
          'An error box, shown only when there is an error.',
          'Username and Password fields.',
          'After the server asks for MFA: a divider, then the Authenticator code (or Recovery code) field with a switch link and help text.',
          'Submit button: Sign in, Verify and sign in, or Signing in… while the request runs.',
          'Footer: "Bootstrap password: `GANTRY_ADMIN_PASSWORD`" and a Documentation → link to `/docs`.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Username',
                'Default `admin`; placeholder `admin`',
                'Sent trimmed as `user`. Matching is case-sensitive. Blank: "Enter both username and password." Over 256 bytes: `Username exceeds maximum allowed length of 256 bytes`.',
              ],
            },
            {
              cells: [
                'Password',
                'Empty; placeholder `Enter password`',
                'Sent as typed (not trimmed). Over 1024 bytes: `Password exceeds maximum allowed length of 1024 bytes`. Typing in this field while the MFA step is showing hides the MFA step and clears the code.',
              ],
            },
            {
              cells: [
                'Authenticator code',
                'Placeholder `123456`; numeric keypad; autofocused',
                'Whitespace is removed and the code is sent as `totp_code`. The server accepts exactly 6 digits within ±1 time step (30 s) and rejects a step it has already accepted. Blank: "Enter your 6-digit authenticator code."',
              ],
            },
            {
              cells: [
                'Recovery code',
                'Placeholder `XXXX-XXXX-XXXX`',
                'Sent trimmed as `recovery_code`. Spaces, hyphens and letter case are ignored. Each code works once. Blank: "Enter one of your single-use recovery codes."',
              ],
            },
            {
              cells: [
                'Use recovery code / Use 6-digit code',
                'Starts on the 6-digit code',
                'Switches the MFA field type and clears the code and any error.',
              ],
            },
            {
              cells: [
                'Sign in / Verify and sign in',
                'Shows Signing in… and is disabled while running',
                'Calls `POST /api/v4/auth/login/` with `{ user, password, totp_code?, recovery_code? }`, then `GET /api/v4/user/whoami/`.',
              ],
            },
            { cells: ['Theme toggle', '`light` / `dark`', 'Switches theme (saved in `localStorage` `gantry.theme`).'] },
            { cells: ['Documentation →', '—', 'Opens `/docs` without signing in.'] },
          ],
        },
      },
      {
        id: 'errors',
        heading: 'Server error messages',
        paragraphs: ['These appear in the red error box exactly as the server returns them:'],
        table: {
          headers: ['Message', 'Cause'],
          rows: [
            { cells: ['`Username and password are required`', 'A blank field (normally caught first by the page).'] },
            {
              cells: [
                '`Invalid username or password`',
                'Unknown user, wrong password, or a disabled account (the server does not say which). Also if the account changed while sign-in was in progress.',
              ],
            },
            {
              cells: [
                '`Too many failed login attempts; please wait before retrying`',
                'More than 60 failed attempts from one IP address, or 15 for one IP address and username, within 5 minutes. Also more than 1,000 attempts of any kind from one IP address.',
              ],
            },
            {
              cells: [
                '`Authentication service is busy; please retry shortly`',
                'All password-hashing workers are busy (HTTP 429).',
              ],
            },
            {
              cells: [
                '`Invalid MFA verification or recovery code`',
                'Wrong, expired or already-used TOTP code, or an unknown or used recovery code.',
              ],
            },
            {
              cells: [
                '`Too many failed MFA attempts; please wait before retrying`',
                'More than 5 MFA attempts for one IP address and username within 5 minutes.',
              ],
            },
            {
              cells: [
                '`MFA verification code exceeds maximum allowed length`',
                'TOTP code over 32 bytes or recovery code over 64 bytes.',
              ],
            },
            {
              cells: [
                '`Network error — unable to reach Gantry server` (or the browser’s fetch error)',
                'Network failure.',
              ],
            },
          ],
        },
      },
      {
        id: 'flow-first-sign-in',
        heading: 'Flow: first sign-in (bootstrap administrator)',
        callout: {
          tone: 'info',
          title: 'Where the first password comes from',
          body: 'The bootstrap `admin` account uses `GANTRY_ADMIN_PASSWORD`. There is no built-in default password. If the variable is unset and the server binds to loopback only, Gantry writes a random password to `bootstrap-admin-password.txt` in the data directory; on any other bind address it refuses to start.',
        },
        steps: [
          {
            title: 'Open the console URL',
            body: 'The page shows Sign in with Username already set to `admin`.',
          },
          {
            title: 'Enter the bootstrap password',
            body: 'Use the value of `GANTRY_ADMIN_PASSWORD`, or the contents of `bootstrap-admin-password.txt` if the server generated one.',
          },
          {
            title: 'Click Sign in',
            body: 'Success: the server creates a 24-hour session, sets the `gantry_session` cookie, records `auth.login` in the audit log, and the requested page loads. Failure: `Invalid username or password`; check the deployment’s bootstrap password.',
          },
          {
            title: 'Secure the account',
            body: 'Change the password on Account, then enrol TOTP. TOTP enrolment is on Transfers → Folders & identity, not on Account.',
            actionLabel: 'Open Account',
            actionTo: '/account',
          },
        ],
      },
      {
        id: 'flow-password',
        heading: 'Flow: sign in with username and password',
        steps: [
          { title: 'Enter Username and Password', body: 'Use your operator credentials.' },
          {
            title: 'Click Sign in or press Enter',
            body: 'Success: the console loads at the current URL. Failure: one of the server messages above appears in the error box. The password is kept so you can correct it and try again.',
          },
        ],
      },
      {
        id: 'flow-totp',
        heading: 'Flow: sign in with TOTP',
        steps: [
          { title: 'Enter your username and password', body: 'Click Sign in.' },
          {
            title: 'The MFA step appears',
            body: 'The server replies `401` with `mfa_required: true`. No error is shown; the Authenticator code field appears, focused, and the button changes to Verify and sign in.',
          },
          {
            title: 'Enter the 6-digit code',
            body: 'Use the current code from your authenticator app. Spaces are allowed and removed.',
          },
          {
            title: 'Click Verify and sign in',
            body: 'Success: the console loads. Wrong or reused code: `Invalid MFA verification or recovery code`; wait for the next code and try again. After 5 failures in 5 minutes: `Too many failed MFA attempts; please wait before retrying`. Editing the password field at this point hides the MFA step; click Sign in again to bring it back.',
          },
        ],
      },
      {
        id: 'flow-recovery',
        heading: 'Flow: sign in with a recovery code',
        steps: [
          { title: 'Reach the MFA step', body: 'Enter your username and password and click Sign in.' },
          {
            title: 'Click Use recovery code',
            body: 'The field becomes Recovery code with the help text "Enter one of the single-use recovery codes saved during enrollment."',
          },
          { title: 'Enter one unused code', body: 'Hyphens, spaces and letter case do not matter.' },
          {
            title: 'Click Verify and sign in',
            body: 'Success: the console loads and that code is used up. Failure: `Invalid MFA verification or recovery code` (wrong or already used). To go back, click Use 6-digit code.',
          },
          {
            title: 'If you have no codes and no authenticator',
            body: 'An administrator must reset your MFA with `DELETE /api/v4/user/{username}/mfa`. The Users page has no button for this.',
          },
        ],
      },
      {
        id: 'flow-sso',
        heading: 'Single sign-on',
        steps: [
          {
            title: 'Click Continue with your provider',
            body: 'There is one button for each provider that an administrator has enabled under Transfers → Folders & identity. Gantry opens the provider’s own sign-in page.',
          },
          {
            title: 'Sign in there',
            body: 'The provider sends you back, and the console opens with the roles and clearance that your groups give you.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'If it does not work',
          body: '"You do not have access to Gantry" means you have no usable account here, so ask an administrator. "Single sign-on did not work" covers everything else, and the reason is in the audit log under `auth.oidc.callback`.',
        },
      },
      {
        id: 'signed-out',
        heading: 'Being signed out',
        paragraphs: [
          'You are signed out after 15 minutes without activity, or 24 hours after signing in, and the sign-in page says so. An administrator can change the first with `GANTRY_SESSION_IDLE_MINUTES`.',
          'Moving the mouse or typing counts as activity, and so does another Gantry tab you are using. A page refreshing itself does not. Anything typed but not saved is lost.',
        ],
      },
      {
        id: 'flow-unreachable',
        heading: 'Flow: recover from Gantry cannot be reached',
        steps: [
          {
            title: 'Check the server',
            body: 'This panel appears instead of the sign-in page when `whoami` fails with anything other than `401` or `403`. Make sure the server is running and reachable.',
          },
          {
            title: 'Click Try now',
            body: 'If the server responds, the sign-in page or the console appears.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Checking session', 'Connecting to Gantry…'] },
            { cells: ['Submitting', 'The button reads Signing in… and is disabled'] },
            { cells: ['MFA required', 'Authenticator code field and Verify and sign in'] },
            { cells: ['Error', 'Red box with the message'] },
            { cells: ['API unreachable', 'Gantry cannot be reached'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`POST /api/v4/auth/login/`: password and optional `totp_code` or `recovery_code`. Returns `{ username, privileges, session_duration }` and sets `gantry_session` (no authentication; 8 KiB body limit).',
          '`GET /api/v4/user/whoami/`: session check (any signed-in user).',
          '`GET /api/v4/auth/sso/providers`: enabled SSO providers (no authentication; administrators also see disabled ones).',
          '`GET /api/v4/auth/oidc/{id}/authorize`: start OIDC with PKCE (no authentication).',
          '`GET /api/v4/auth/oidc/callback`, `GET /api/v4/auth/sso/callback`: finish OIDC sign-in (no authentication).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Overview (dashboard)
  // ---------------------------------------------------------------------------
  {
    slug: 'console-overview',
    group: 'Console reference',
    title: 'Overview (dashboard)',
    summary:
      'The landing page after sign-in: headline counts, the highest-scoring recent submissions, a verdict breakdown, the newest alerts, pipeline services and the Quick scan drop zone.',
    primaryAction: { label: 'Open Overview', to: '/' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Any signed-in user can open Overview. All data is filtered to your classification clearance.',
          'Administrators get whole-system counts, queue depth and storage size. Other users get counts limited to their clearance, with user and session counts set to `0`. The server does not send queue depth or storage size to non-administrators, so for them the Queue cell always shows `0` and Stored files shows no size.',
        ],
      },
      {
        id: 'header',
        heading: 'Header',
        paragraphs: [
          'Title Overview, subtitle "Recent triage activity, active alerts, and quick intake.", a Refresh button (its icon spins while loading) and a Submit file button that opens `/submit`.',
        ],
      },
      {
        id: 'telemetry',
        heading: 'Telemetry strip',
        paragraphs: ['Six cells. Each one is a link.'],
        table: {
          headers: ['Cell', 'Value', 'Opens'],
          rows: [
            {
              cells: [
                'Submissions',
                'Total submissions from system status; falls back to the number loaded (at most 25).',
                '`/submissions`',
              ],
              actionLabel: 'Open',
              actionTo: '/submissions',
            },
            {
              cells: [
                'Active alerts',
                'Total alerts you can see, whatever their status (not only open ones); falls back to the number loaded (at most 8). Amber when above 0.',
                '`/alerts`',
              ],
              actionLabel: 'Open',
              actionTo: '/alerts',
            },
            {
              cells: [
                'Malicious',
                'How many of the last 25 submissions scored 500 or more (Malicious plus Critical). Red when above 0.',
                '`/submissions`',
              ],
              actionLabel: 'Open',
              actionTo: '/submissions',
            },
            {
              cells: ['Services', 'Enabled services, with `/ <total services>`.', '`/manage/services`'],
              actionLabel: 'Open',
              actionTo: '/manage/services',
            },
            {
              cells: ['Stored files', 'File count, with storage size (for example `1.2 GB`) for administrators.', '`/status`'],
              actionLabel: 'Open',
              actionTo: '/status',
            },
            {
              cells: ['Queue', 'Dispatcher queue depth (administrators; `0` for others).', '`/status`'],
              actionLabel: 'Open',
              actionTo: '/status',
            },
          ],
        },
      },
      {
        id: 'recent-submissions',
        heading: 'Recent submissions',
        paragraphs: [
          'The header shows a count and an All submissions → link. A verdict distribution bar shows one segment per tier, sized by its share of the last 25 submissions (tooltip `<Tier>: <count>`), with a legend and Last <n> on the right.',
          'The table lists the 10 highest-scoring of the 25 most recent submissions, sorted by score, so it is not purely a recency list. Columns: Verdict (badge with score), Description (the description, else the first file name, else the SID, with the SID underneath), Files, State (Analyzing, Error, Completed or Completed (<n> err)) and Submitted (relative time). Click a row to open the submission. There are no filters, sorting controls or paging.',
        ],
        table: {
          headers: ['Tier', 'Score'],
          rows: [
            { cells: ['Critical', '1000 or more'] },
            { cells: ['Malicious', '500–999'] },
            { cells: ['Suspicious', '100–499'] },
            { cells: ['Info', '0–99'] },
            { cells: ['Safe', 'Below 0'] },
          ],
        },
      },
      {
        id: 'services-alerts',
        heading: 'Pipeline services and Active alerts',
        bullets: [
          'Pipeline services: header with `<enabled>/<total> active` and a Manage services link. Each service is a chip with a green dot (enabled) or grey dot (disabled), its name and its stage; every chip links to `/manage/services`.',
          'Active alerts: header with a count and a Triage queue → link. Shows the 8 newest alerts whatever their status (triaged alerts are not filtered out). Each row shows the file name or alert ID, a verdict badge, a classification badge, the priority if set and a relative time, and opens `/alerts?id=<alert_id>`.',
        ],
      },
      {
        id: 'quick-scan',
        heading: 'Quick scan',
        paragraphs: [
          'Header Quick scan with an Advanced options → link to `/submit`. The drop zone reads "Drop files here to scan immediately" / "Runs automated inspection and CDR preview." and has a Choose file button.',
          'Quick scan sends one `bin` part per file plus a description `Quick scan: <names>`. Everything else comes from your saved settings (classification, priority, TTL, deep scan, ignore cache) or server defaults. In particular Generate alert is off and all enabled services run. Use Submit for other options.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Refresh',
                '—',
                'Re-runs all four loads. Failures are ignored and each panel keeps its previous data.',
              ],
            },
            { cells: ['Submit file', '—', 'Opens `/submit`.'], actionLabel: 'Open', actionTo: '/submit' },
            { cells: ['Telemetry cells', '—', 'Open the page listed in the telemetry table.'] },
            { cells: ['Submission rows', '—', 'Open `/submission/<sid>`.'] },
            { cells: ['All submissions →', '—', 'Opens `/submissions`.'], actionLabel: 'Open', actionTo: '/submissions' },
            {
              cells: ['Manage services / service chips', '—', 'Open `/manage/services`.'],
              actionLabel: 'Open',
              actionTo: '/manage/services',
            },
            { cells: ['Triage queue →', '—', 'Opens `/alerts`.'], actionLabel: 'Open', actionTo: '/alerts' },
            { cells: ['Alert rows', '—', 'Open `/alerts?id=<alert_id>` with that alert’s drawer open.'] },
            { cells: ['Advanced options →', '—', 'Opens `/submit`.'], actionLabel: 'Open', actionTo: '/submit' },
            {
              cells: [
                'Quick scan drop zone',
                'Multiple files',
                'Calls `POST /api/v4/submit/` (multipart). Server limits: at most 64 root files, and bodies over 100 MiB are rejected.',
              ],
            },
            { cells: ['Choose file', 'Multiple files', 'Same as the drop zone. Disabled while uploading.'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Live reloads',
          body: 'Overview reloads every panel whenever the global event stream delivers a frame, including the 5-second heartbeat.',
        },
      },
      {
        id: 'flow-quick-scan',
        heading: 'Flow: quick-scan files',
        steps: [
          {
            title: 'Drop files or click Choose file',
            body: 'Drag one or more files onto the Quick scan zone, or select them with Choose file.',
          },
          {
            title: 'Wait for the upload',
            body: 'The zone shows a spinner and Submitting sample….',
          },
          {
            title: 'Review the result',
            body: 'Success: toast `Submitted <n> file(s) — SID <sid>`, then the submission detail page opens. Failure: an error toast with the server message (for example `Multipart submission exceeds maximum root file count (64)`), or `Quick upload failed`; you stay on Overview.',
          },
        ],
      },
      {
        id: 'flow-navigate',
        heading: 'Flow: open a submission, an alert or pipeline health',
        steps: [
          { title: 'Open a recent submission', body: 'Click a row in Recent submissions to open its detail page.' },
          { title: 'Jump to an alert', body: 'Click an alert in Active alerts. Alerts opens with that alert’s drawer open.' },
          {
            title: 'Check pipeline health',
            body: 'Read the Services and Queue cells and the Pipeline services chips. Click Stored files or Queue for System status, or a chip for Services.',
            actionLabel: 'Open System status',
            actionTo: '/status',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', 'The Refresh icon spins; panels are empty or zero until data arrives.'] },
            { cells: ['No submissions', '"No submissions yet. Drop a file in Quick scan to begin."'] },
            { cells: ['No services', '"No analysis services registered."'] },
            { cells: ['No alerts', '"No active alerts in queue."'] },
            {
              cells: [
                'Error',
                'No message. Each of the four loads fails independently and quietly; that panel stays empty or zero.',
              ],
            },
            { cells: ['Uploading', 'Spinner, Submitting sample…, Choose file disabled'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/system/status/`: counts, plus queue depth and storage for administrators (any signed-in user).',
          '`GET /api/v4/submission/?rows=25&offset=0`: recent submissions (any signed-in user).',
          '`GET /api/v4/alert/?rows=8&offset=0`: recent alerts (any signed-in user).',
          '`GET /api/v4/service/all/`: services; some fields are redacted for non-administrators (any signed-in user).',
          '`POST /api/v4/submit/`: Quick scan upload (any signed-in user; API keys need `W`).',
          '`GET /api/v4/ws/events` (WebSocket, via the shell): triggers live reloads.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // System status
  // ---------------------------------------------------------------------------
  {
    slug: 'console-status',
    group: 'Console reference',
    title: 'System status',
    summary:
      'Runtime health, parser sandbox mode, ICAP counters, Microsoft Defender for Endpoint (MDE) status, datastore counts, SIEM output sinks, ingress and MCP endpoints, service health and the security audit log.',
    primaryAction: { label: 'Open System status', to: '/status' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open it from System → Status in the rail, or from the Live / Syncing / Offline · Stream indicator at the bottom of the rail. Any signed-in user can open the page. SIEM sink management, MDE status and full telemetry are for administrators. The audit log is for administrators, and for auditors with the highest clearance.',
          'The page refreshes itself every 10 seconds, re-requesting status, sinks, ICAP, MDE and (for those who may read it) the audit log.',
        ],
        table: {
          headers: ['Section', 'Non-administrator', 'Administrator'],
          rows: [
            {
              cells: [
                'Telemetry strip',
                'Status, Version and Uptime are filled in. Queue depth, Storage size and Parser sandbox show fallback values (`0`, `0 B`, `IN-PROCESS` / `Sandbox disabled`) because the server withholds them.',
                'All values.',
              ],
            },
            { cells: ['ICAP server & OpenAPI', 'Visible.', 'Visible.'] },
            {
              cells: [
                'Microsoft Defender for Endpoint (MDE)',
                'Shown, but every layer reads "not configured" even when MDE is configured (the admin-only call fails silently).',
                'Live status.',
              ],
            },
            {
              cells: [
                'Collection inventory',
                'Counts limited to your clearance; `users` and `sessions` are `0`.',
                'Full counts.',
              ],
            },
            {
              cells: [
                'SIEM / Sentinel output sinks',
                'Header reads `Read-only · Admin required to manage sinks`; the table always shows the empty-state text.',
                'List, Add sink, Test, Delete.',
              ],
            },
            { cells: ['Fast-path ingress & MCP endpoints', 'Visible.', 'Visible.'] },
            { cells: ['Service health', 'Name, stage and status; Runs and Errors show `0`.', 'Full.'] },
            { cells: ['Security audit log', 'Shown to auditors only.', 'Visible.'] },
          ],
        },
      },
      {
        id: 'telemetry',
        heading: 'Header and telemetry strip',
        paragraphs: [
          'Heading System status, subheading "Runtime health, datastore inventory, SIEM sinks, and endpoints.", and a Refresh button that refreshes every section.',
        ],
        table: {
          headers: ['Cell', 'Value'],
          rows: [
            { cells: ['Status', 'Server status in upper case (the server always sends `online`); `ONLINE` before data arrives.'] },
            { cells: ['Version', '`v{version}`; `v0.1.0` before data arrives.'] },
            { cells: ['Uptime', '`{d}d {h}h {m}m`, with seconds only when under an hour (for example `3m 12s`); `0s` if unknown.'] },
            { cells: ['Queue depth', 'Dispatcher queue depth.'] },
            { cells: ['Storage size', 'File store size in `B`, `KB`, `MB`, `GB` or `TB`.'] },
            {
              cells: [
                'Parser sandbox',
                '`SECCOMP-BPF` with `CDR + 5 parsers isolated` (Linux x86_64/aarch64, sandbox on); `RLIMITS` with `OS rlimits + cleared env` (sandbox on, other platforms); or `IN-PROCESS` with `Sandbox disabled`. Green dot when out-of-process, amber otherwise. Hover for the raw mode string.',
              ],
            },
          ],
        },
      },
      {
        id: 'icap',
        heading: 'ICAP server (RFC 3507) & OpenAPI 3.1',
        paragraphs: [
          'A badge reads ICAP Active when the ICAP listener is bound, or ICAP Standby when `GANTRY_ICAP_BIND` is not set. ICAP is configured only through server settings (`GANTRY_ICAP_BIND`, `GANTRY_ICAP_POLICY`, `GANTRY_ICAP_TLS_CERT`, `GANTRY_ICAP_TLS_KEY`); this page has no ICAP controls.',
        ],
        table: {
          headers: ['Item', 'Value', 'Notes'],
          rows: [
            { cells: ['OpenAPI 3.1 JSON (link)', '`/api/v4/openapi.json`', 'Opens in a new tab. No authentication.'] },
            {
              cells: [
                'Prometheus /metrics (link)',
                '`/metrics`',
                'Administrators only unless `GANTRY_METRICS_PUBLIC=true`; others get an error response.',
              ],
            },
            {
              cells: ['Readiness /readyz (link)', '`/readyz`', 'No authentication. `ready` (200) or `not_ready` (503).'],
            },
            {
              cells: [
                'ICAP bind',
                'Bind address, or `—` when disabled',
                'Caption `Policy: {name}` (`GANTRY_ICAP_POLICY`, default `default`).',
              ],
            },
            { cells: ['ICAP requests', 'Total requests', 'Caption `Errors: {n}`.'] },
            { cells: ['Clean', 'Count', 'Caption `204 / Verified`.'] },
            { cells: ['Sanitised', 'Count', 'Caption `200 / Rebuilt`.'] },
            { cells: ['Disallowed', 'Count (red when above 0)', 'Caption `403 / Blocked`.'] },
            {
              cells: [
                'OpenAPI spec',
                'Copy button and link',
                'The copy button copies the absolute spec URL. Caption `REST v4 & CDR Schema`.',
              ],
            },
          ],
        },
      },
      {
        id: 'mde',
        heading: 'Microsoft Defender for Endpoint (MDE)',
        paragraphs: [
          'Description: "On-prem mdatp/MpCmdRun engine, geo-pinned cloud reputation, and closed-loop indicator blocking." An overall badge reads Active (local engine healthy, cloud configured, or at least one enabled indicator sink) or Standby (unconfigured).',
        ],
        table: {
          headers: ['Layer', 'Status text', 'Detail line'],
          rows: [
            {
              cells: [
                'Layer 1 · Local AV engine',
                '`Healthy`, `Degraded` (configured but unhealthy) or `Not configured`',
                '`Defs {version} · Engine {version}`, else the error text, else `Set GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp`.',
              ],
            },
            {
              cells: [
                'Layer 2 · Cloud reputation & fleet',
                '`Configured` or `Not configured`',
                'Cloud API URL, default `https://au.api.security.microsoft.com`.',
              ],
            },
            {
              cells: [
                'Layer 3 · Indicator push sinks',
                '`{enabled} active`, plus ` / {total} total` when some are disabled',
                '"Auto-blocks detected SHA-256 hashes across tenant endpoints (TLP:RED safe)." Counts the MDE Indicators sinks in the sinks table.',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Non-administrators always see “not configured”',
          body: 'The MDE status call is administrator-only and its `403` is ignored, so for other users every layer shows the fallback text even when MDE is set up.',
        },
      },
      {
        id: 'inventory',
        heading: 'Collection inventory and service health',
        paragraphs: [
          'Collection inventory shows `{n} collections` and one tile per datastore collection, in server order: `submissions`, `files`, `results`, `errors`, `alerts`, `workflows`, `services`, `heuristics`, `signatures`, `badlist`, `safelist`, `users`, `sessions`, `ontologies`. Empty state: "No collection metrics reported yet."',
          'Service health shows `{n} services` and a table with Service, Stage (`FILTER`, `EXTRACT`, `CORE`, `SECONDARY` or `POST`), Status (`Enabled` / `Disabled`), Runs (administrators only; `0` otherwise) and Errors (red when above 0). Rows are alphabetical by service name. Empty state: "No service telemetry reported yet."',
        ],
      },
      {
        id: 'mail-gateway',
        heading: 'Mail gateway',
        paragraphs: [
          'Only shown if the gateway runs (`--smtp-bind`). Its address and mail server, whether mail arrives and is passed on encrypted, and since the last start: Delivered unchanged; Delivered, something removed; Held; and Errors.',
        ],
      },
      {
        id: 'sinks',
        heading: 'SIEM / Sentinel output sinks',
        paragraphs: [
          'Description: "Forward verdicts, alerts, and, if chosen, the audit log to Sentinel, Syslog, Elastic, or webhooks." Administrators see Add sink; others see `Read-only · Admin required to manage sinks`. There is no sort, filter or paging, and no edit or enable/disable control: to change a sink, delete it and add it again.',
          'Sinks created from environment variables appear with IDs such as `env-cef-syslog`, `env-sentinel-webhook`, `env-elastic-ecs`, `env-generic-webhook`, `env-splunk-hec` and `env-mde-indicators`.',
          'Empty state: "No SIEM output sinks configured yet. Click Add sink above or configure via `GANTRY_SYSLOG_ADDR`, `GANTRY_SENTINEL_WEBHOOK_URL`, `GANTRY_ELASTIC_URL`, or `GANTRY_WEBHOOK_URL`."',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            {
              cells: [
                'Sink',
                'Green (Enabled) or grey (Disabled) dot, the sink name, and `Last error: {message}` in red when the last delivery failed.',
              ],
            },
            {
              cells: [
                'Type',
                '`CEF Syslog`, `Splunk`, `Sentinel Webhook`, `Elastic ECS`, `MDE Indicators` or `Generic Webhook`.',
              ],
            },
            {
              cells: [
                'Target',
                'Display target from the server (for syslog `udp://host:port`; Elastic URL with ` (index=…)`). Secrets are redacted. Full value in the tooltip.',
              ],
            },
            { cells: ['Sends', '`Scans ≥ {min_score}`, and `Audit log` if the sink gets that too'] },
            {
              cells: [
                'Sent / errors',
                '`{sent} / {errors}` (errors red when above 0), plus the time of the last send. `{n} waiting` counts events that could not be delivered yet; Gantry keeps sending them until they arrive. `{n} withheld (marking)` counts events that were not sent because their marking may not leave Gantry.',
              ],
            },
            {
              cells: [
                'Actions',
                'Administrators: Test (tooltip "Send synthetic test event to this sink") and Delete (tooltip "Delete sink"). Others: `Read-only`.',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Sinks are invisible to non-administrators',
          body: 'Listing sinks is administrator-only and the `403` is ignored, so for other users the table always shows the empty-state text even when sinks exist.',
        },
      },
      {
        id: 'ingress-mcp',
        heading: 'Fast-path ingress & MCP endpoints',
        paragraphs: [
          'The header shows a static `TLP:RED Outbound Guard Active` badge; it is always shown and is not driven by configuration.',
          'Synchronous scan ingress: a Copy URL button and `POST {origin}/api/v4/ingest/`. The description mentions `persist=malicious|always|never`; the server accepts `malicious_only` (alias `malicious`), `always` and `never`.',
          'Model Context Protocol (MCP): a Copy URL button and `POST {origin}/api/v4/mcp`, with the JSON-RPC 2.0 methods `initialize`, `tools/list` and `tools/call`.',
          'Four text-only reference cards describe external engines: ClamAV (`clamd` INSTREAM, `GANTRY_CLAMD_ADDR`), OPSWAT MetaDefender Cloud v4 (`GANTRY_METADEFENDER_API_KEY`), VirusTotal v3 (`GANTRY_VT_API_KEY`) and CAPEv2 Sandbox (`GANTRY_CAPE_URL` / `GANTRY_CAPE_TOKEN`). Configure these on Services or with environment variables.',
          'Copy buttons show a tick and Copied for 1.6 seconds; clipboard failures are ignored.',
        ],
      },
      {
        id: 'audit-log',
        heading: 'Security audit log (administrators and auditors)',
        paragraphs: [
          'The table shows the 50 most recent matching entries, newest first. Load older entries adds 50 more. Entries that are written in the meantime wait behind Show {n} new entries, so that rows stay in place while you read.',
          'Click a row to see its details: the exact time, the entry number, and what else was recorded. For a changed setting, that is each field with its value before and after. That a secret changed is shown, but not what it is.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['Time', 'Exact time; relative time in the tooltip.'] },
            { cells: ['Actor', 'Username, or `system`.'] },
            {
              cells: [
                'Action',
                'Action code, for example `auth.login`, `auth.logout`, `auth.apikey.create`, `user.create`, `user.update`, `user.password_change`, `user.delete`, `user.mfa.reset`, `service.update`, `siem.sink.add`, `siem.sink.delete`, `siem.dlq.replay`.',
              ],
            },
            { cells: ['Target', 'Target identifier, or `—`.'] },
            {
              cells: [
                'Outcome',
                'Green for `ok`, `success`, `allowed`, `created`, `updated`; red for `denied`, `failed`, `failure`, `error`, `blocked`; blue for anything else (for example `mfa_challenge`, `rate_limited`).',
              ],
            },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Refresh (header)',
                '—',
                'Reloads status, sinks, ICAP, MDE and (administrators) the audit log. A status failure shows a toast with the server message or `Failed to fetch system status`; failures of the other calls are silent.',
              ],
            },
            { cells: ['OpenAPI, /metrics and /readyz links', '—', 'Open the endpoint in a new tab.'] },
            { cells: ['OpenAPI copy button', '—', 'Copies `{origin}/api/v4/openapi.json`.'] },
            { cells: ['Copy URL (ingress)', '—', 'Copies `{origin}/api/v4/ingest/`.'] },
            { cells: ['Copy URL (MCP)', '—', 'Copies `{origin}/api/v4/mcp`.'] },
            { cells: ['Add sink', 'Administrators', 'Opens the Add sink dialog.'] },
            {
              cells: [
                'Test',
                'Administrators; spinner while testing, and Test and Delete on that row are disabled',
                'Calls `POST /api/v4/system/sinks/{id}/test/` and delivers one synthetic event, then reloads the counters.',
              ],
            },
            {
              cells: [
                'Delete',
                'Administrators; asks first',
                'Calls `DELETE /api/v4/system/sinks/{id}/` once confirmed. Removes the sink, its secret and the events that still wait for it, and writes `siem.sink.delete` to the audit log.',
              ],
            },
            {
              cells: [
                'Audit action filter',
                'Empty (all actions)',
                'Applies after a short pause, or at once with Enter. Finds actions that start with the text (for example `auth`).',
              ],
            },
            {
              cells: [
                'Refresh (audit)',
                'Disabled while loading',
                'Reloads the audit log with the current filter. Errors appear inline, or `Unable to load security audit log`.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Sinks from the environment come back',
          body: 'Sinks defined by environment variables (IDs starting `env-`) can be deleted, but they are rebuilt from the environment at start-up and are likely to reappear after a restart.',
        },
      },
      {
        id: 'add-sink-common',
        heading: 'Add sink dialog: common fields',
        paragraphs: [
          'Title Add SIEM / Telemetry Output Sink. Footer: Cancel and Create sink (Saving… while busy). Once something is entered, a click outside does nothing, and Esc and X ask before they discard it. All sinks are created enabled.',
        ],
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Sink Type',
                '`CEF Syslog` (default), `Sentinel Webhook`, `Elastic ECS`, `Generic Webhook`, `MDE Indicators`',
                'Sets the kind (`cef_syslog`, `splunk_hec`, `sentinel_webhook`, `elastic_ecs`, `generic_webhook`, `mde_indicators`). Switching type keeps values already typed into shared fields.',
              ],
            },
            {
              cells: [
                'Display Name',
                'Required; placeholder varies by type',
                'Blank: toast `Sink name is required` (server: `Sink \'name\' is required`).',
              ],
            },
            {
              cells: [
                'Minimum Score Threshold',
                '`500`; hint "0 = all scans · 100 = suspicious and above · 500 = malicious and above"',
                'Events below this score are not sent. Negative or blank becomes `0`. For MDE Indicators, `0` is sent as `500`.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Restricted markings are never exported by default',
          body: 'Whatever the sink type, the server drops events marked `TLP:AMBER+STRICT` or `TLP:RED` (and `PROTECTED` and above under the AU PSPF/ISM preset) unless `GANTRY_SIEM_ALLOW_RESTRICTED=true`.',
        },
      },
      {
        id: 'add-sink-cef',
        heading: 'Add sink dialog: CEF Syslog fields',
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Protocol',
                '`TLS` (default), `TCP`, `UDP`',
                'The dialog warns that TCP and UDP are not encrypted.',
              ],
            },
            {
              cells: [
                'Syslog Host / IP',
                'Required; default `127.0.0.1`; placeholder `10.0.10.25`',
                'Blank: `Syslog host is required`. Whitespace, `/`, `\\`, `@`, `?` or `#`: `cef_syslog host contains forbidden characters`. Cloud metadata, link-local and other non-global special-purpose addresses are blocked. Loopback and private (RFC 1918) addresses are allowed.',
              ],
            },
            {
              cells: [
                'Port',
                'Required; `6514` for TLS, otherwise `514`; 1–65535',
                'Out-of-range values are clamped; blank becomes the default.',
              ],
            },
            {
              cells: [
                'CA Certificate (PEM)',
                'TLS only; required',
                'The authority that issued the certificate of the syslog server. Nothing is sent to a server that cannot be verified with it. Click Test on the new sink to check it.',
              ],
            },
            {
              cells: [
                'Name in the Certificate (optional)',
                'TLS only; empty',
                'Only needed if the certificate has another name than Syslog Host / IP.',
              ],
            },
          ],
        },
      },
      {
        id: 'add-sink-splunk',
        heading: 'Add sink dialog: Splunk fields',
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Splunk URL',
                'Required; placeholder `https://splunk.internal:8088`',
                'Blank: `Splunk URL is required`. `/services/collector/event` is added if the URL does not have it.',
              ],
            },
            { cells: ['Index (optional)', 'Empty', 'Blank uses the default index of the token.'] },
            { cells: ['HEC Token', 'Required', 'Stored server-side and redacted in responses.'] },
          ],
        },
      },
      {
        id: 'add-sink-sentinel',
        heading: 'Add sink dialog: Sentinel Webhook fields',
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Target Webhook URL',
                'Required; placeholder is an Azure Monitor DCE/DCR ingestion URL',
                'Blank: `Sentinel webhook URL is required`. The server requires an `https://` or `http://` URL with a valid host, no whitespace or control characters, no backslashes and no trailing dot, and blocks cloud metadata and link-local hosts.',
              ],
            },
            {
              cells: [
                'Bearer Token (optional)',
                'Empty',
                'Stored server-side and redacted in API responses. Omitted if blank.',
              ],
            },
          ],
        },
      },
      {
        id: 'add-sink-elastic',
        heading: 'Add sink dialog: Elastic ECS fields',
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Elasticsearch URL or Local NDJSON Path',
                'Required; placeholder `https://elastic.internal:9200 or /var/log/gantry-ecs.ndjson`',
                'A value starting `http://` or `https://` is posted to the `_bulk` API (URL checks apply). Anything else is an NDJSON file path, which must end `.ndjson`, `.jsonl` or `.log`, sit inside the Gantry data directory, contain no `..`, not be a symlink and not be the SQLite database. A bare file name is written to `{data_dir}/sinks/{name}`.',
              ],
            },
            { cells: ['Index / Data Stream Name', '`gantry-events`', 'Blank becomes `gantry-events`.'] },
            { cells: ['Elastic API Key (optional)', 'Empty', 'Sent as the API key.'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'The placeholder path is rejected',
          body: '`/var/log/gantry-ecs.ndjson` fails with `elastic_ecs ndjson_path must reside inside Gantry\'s data directory (…)` unless `/var/log` is inside the data directory. Use a bare file name instead.',
        },
      },
      {
        id: 'add-sink-webhook',
        heading: 'Add sink dialog: Generic Webhook fields',
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Target Webhook URL',
                'Required; placeholder `https://soar.internal/hooks/gantry`',
                'Blank: `Webhook URL is required`. Same URL checks as Sentinel.',
              ],
            },
            {
              cells: [
                'Secret Header Value (optional)',
                'Empty',
                'Sent on every delivery as the `X-Gantry-Secret` request header so the receiver can verify it.',
              ],
            },
          ],
        },
      },
      {
        id: 'add-sink-mde',
        heading: 'Add sink dialog: MDE Indicators fields',
        paragraphs: [
          'Only files that analysis found malicious are pushed. A transfer that a reviewer rejects, or a file that a rebuild policy does not allow, is not, and neither is a file on the safelist or one whose alert was marked as not malicious.',
        ],
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'MDE Geo Endpoint',
                '`Australia (au.api.security.microsoft.com)` (default), `Global`, `Europe`, `United Kingdom`, `United States`',
                'Sets the API URL.',
              ],
            },
            {
              cells: [
                'Entra ID Tenant ID',
                'Required; placeholder `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`',
                'Blank: `Entra ID Tenant ID and Client ID are required`. No GUID format check.',
              ],
            },
            { cells: ['App Registration Client ID', 'Required', 'Same check as the tenant ID.'] },
            {
              cells: [
                'Client Secret Env Var (recommended)',
                '`GANTRY_MDE_CLIENT_SECRET`',
                'Name of the server environment variable holding the client secret. Must start with `GANTRY_MDE_`, be at most 64 characters and use only `A–Z`, `0–9` and `_`; otherwise `mde_indicators client_secret_env must be an allowlisted GANTRY_MDE_* variable name`.',
              ],
            },
            {
              cells: [
                'Inline Client Secret (optional)',
                'Empty; placeholder `Leave blank to read from env var`',
                'Stored server-side and redacted in responses.',
              ],
            },
            {
              cells: [
                'Indicator Action',
                '`Block (prevent execution)` (default), `BlockAndRemediate (block + quarantine)`, `Warn (user bypass allowed)`, `Audit (log alert only)`',
                'Any other value is rejected by the server.',
              ],
            },
            { cells: ['Expiration (days)', '`90`; 1–3650', 'Lifetime of each pushed indicator. Clamped to the range; blank becomes `90`.'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'API-only sink options',
          body: 'The API also accepts `token_url` for MDE, and `sourcetype` and `source` for Splunk.',
        },
      },
      {
        id: 'flow-health',
        heading: 'Flow: check platform health',
        steps: [
          {
            title: 'Read the telemetry strip',
            body: 'Check Status, Version, Uptime, Queue depth, Storage size and Parser sandbox. Hover Parser sandbox for the full mode string.',
          },
          {
            title: 'Check service health',
            body: 'Scroll to Service health to see which services are enabled and (administrators) their run and error counts.',
          },
          {
            title: 'Refresh',
            body: 'Wait for the 10-second auto-refresh or click Refresh. On failure a toast shows the server message or `Failed to fetch system status`.',
          },
        ],
      },
      {
        id: 'flow-icap-mde',
        heading: 'Flow: read ICAP and MDE status',
        steps: [
          {
            title: 'Check the ICAP badge',
            body: 'ICAP Active means the listener is bound; ICAP Standby means `GANTRY_ICAP_BIND` is not set.',
          },
          {
            title: 'Read the ICAP counters',
            body: 'ICAP bind (address and `Policy: {name}`), ICAP requests (with errors), Clean (`204 / Verified`), Sanitised (`200 / Rebuilt`) and Disallowed (`403 / Blocked`). Counters update on each refresh.',
          },
          {
            title: 'Read the MDE layers (administrators)',
            body: 'For Layer 1, `Set GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` means no local engine command is configured. Layer 3 counts the MDE Indicators sinks.',
          },
        ],
      },
      {
        id: 'flow-add-sink',
        heading: 'Flow: add a SIEM sink (administrator)',
        steps: [
          { title: 'Click Add sink', body: 'The Add SIEM / Telemetry Output Sink dialog opens.' },
          {
            title: 'Choose the Sink Type',
            body: 'CEF Syslog, Splunk, Sentinel Webhook, Elastic ECS, Generic Webhook or MDE Indicators.',
          },
          { title: 'Enter a Display Name', body: 'Required for every type.' },
          {
            title: 'Fill in the type’s fields',
            body: 'CEF Syslog: Protocol, Syslog Host / IP, Port and, for TLS, the CA certificate. Splunk: URL and HEC Token. Sentinel: Target Webhook URL and optional Bearer Token. Elastic: URL or NDJSON file name, Index / Data Stream Name and optional API key. Generic Webhook: URL and optional Secret Header Value. MDE: Geo Endpoint, Tenant ID, Client ID, either the secret env var name (set that variable on the server) or an inline secret, Indicator Action and Expiration (days).',
          },
          { title: 'Set the Minimum Score Threshold', body: 'Default `500`.' },
          { title: 'Tick Also send the audit log if you want it', body: 'Sends who signed in, changed a setting or reviewed a transfer, whatever the minimum score. File names and other details stay in Gantry. Not available for Defender.' },
          {
            title: 'Click Create sink',
            body: 'Success: toast `Added SIEM sink "{name}"`, the dialog closes and resets, the sink appears in the table, and `siem.sink.add` is written to the audit log. Failure: a toast with the client or server message, and the dialog stays open.',
          },
        ],
      },
      {
        id: 'flow-test-delete',
        heading: 'Flow: test or delete a sink (administrator)',
        steps: [
          {
            title: 'Click Test on the row',
            body: 'Success: toast `Successfully delivered test event to {name} ({target})`; Sent increases and the last-sent time updates. Failure: an error toast with the delivery error (the server returns HTTP 200 with `success: false`); errors increases and `Last error: …` appears under the name. Unknown sink: `sink \'{id}\' not found`.',
          },
          {
            title: 'Click Delete on the row, then Delete sink',
            body: 'Success: toast `Removed sink "{name}"` and the row disappears. Failure: a toast with the server message, or `Failed to remove sink {name}`.',
          },
        ],
      },
      {
        id: 'flow-audit',
        heading: 'Flow: read and filter the audit log (administrator or auditor)',
        steps: [
          { title: 'Scroll to Security audit log', body: 'Only administrators and auditors see this section. An auditor also needs the highest clearance, because entries can name files of any classification.' },
          {
            title: 'Type the start of an action',
            body: 'For example `auth` or `user.update`. The list follows as you type, and the header says how many match.',
          },
          {
            title: 'Click a row',
            body: 'It opens and shows what was recorded, and for a setting what was changed from what to what. Load older entries goes further back.',
          },
          { title: 'Clear the filter', body: 'Empty the field to show all actions again.' },
        ],
      },
      {
        id: 'api-only',
        heading: 'Tasks without console controls',
        bullets: [
          'Undelivered events are sent again by themselves. `GET /api/v4/system/sinks/{id}/dlq` lists up to 200 of them, and `POST /api/v4/system/sinks/{id}/dlq/replay` sends up to 200 at once (administrators; writes `siem.dlq.replay`).',
          'Audit integrity and export: `GET /api/v4/system/audit/verify` checks the hash chain; `GET /api/v4/system/audit/export?format=json|csv` exports up to 50,000 entries, with optional RFC 3339 `from` and `to`. If `truncated` is true there are more: ask again with `after_id` set to `next_after_id` (administrators and auditors).',
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            {
              cells: [
                'Loading',
                'The Refresh icon spins. Before the first response the strip shows fallbacks (`ONLINE`, `v0.1.0`, `0s`, `0`, `0 B`, `IN-PROCESS`).',
              ],
            },
            {
              cells: [
                'Empty',
                '"No collection metrics reported yet."; "No SIEM output sinks configured yet."; "No service telemetry reported yet."; "No audit events recorded."',
              ],
            },
            {
              cells: [
                'Error',
                'Status: toast. Sinks, ICAP and MDE: silent, keeping previous or fallback data. Audit: inline in the audit section.',
              ],
            },
            {
              cells: [
                'Permission denied',
                'No `403` page. Non-administrators see read-only labels, no audit section (unless they are auditors) and fallback values where data is withheld.',
              ],
            },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/system/status/`: runtime status; fewer fields for non-administrators (any signed-in user).',
          '`GET /api/v4/system/icap/`: ICAP counters (any signed-in user).',
          '`GET /api/v4/system/mde/`: MDE three-layer status (administrator session, or administrator API key with `E` or `C`).',
          '`GET /api/v4/system/sinks/`, `POST /api/v4/system/sinks/`: list and add sinks (administrators).',
          '`DELETE /api/v4/system/sinks/{id}/`, `POST /api/v4/system/sinks/{id}/test/`: remove and test a sink (administrators).',
          '`GET /api/v4/system/audit/?limit=&offset=&action=`: audit log, `limit` clamped to 1–500 (administrators and auditors).',
          '`GET /metrics`: Prometheus metrics (administrators unless `GANTRY_METRICS_PUBLIC=true`).',
          '`GET /readyz`, `GET /healthz`, `GET /api/v4/openapi.json`: no authentication.',
          '`WS /api/v4/ws/events`: the event stream behind the rail’s Stream indicator.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Users
  // ---------------------------------------------------------------------------
  {
    slug: 'console-users',
    group: 'Console reference',
    title: 'Users',
    summary:
      'List, create, change, deactivate and delete accounts, and set their clearance and roles.',
    primaryAction: { label: 'Open Users', to: '/admin/users' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Users is the only user-management screen in the console. It is for administrators only: the Users item (under System) and Users & roles in the user menu are shown only to administrators, and the route shows an Access restricted panel to anyone else. Every API call on the page also requires an administrator on the server; an API key needs the `E` or `C` ACL.',
          'The page does not set clearances with caveats or groups, or the groups of a user. Use the API for those.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        paragraphs: [
          'Heading Users, subheading "Manage operator accounts, roles, and clearance levels.", a Refresh button and a Create user button. Rows are in username order. There is no search, filter, sort or paging.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['Username', 'Login name.'] },
            { cells: ['Name & email', 'Display name, with the email underneath or `—`.'] },
            { cells: ['Clearance', 'Badge showing the user’s maximum classification (for example `TLP:AMBER`).'] },
            {
              cells: [
                'Roles',
                'An admin badge (shield icon) for administrators, and `approver` and `auditor`. `Analyst` if they have none of these. The tooltip lists every role that is stored.',
              ],
            },
            { cells: ['Status', '`Active` (green) or `Disabled` (red), and how they sign in: `Two-factor on`, `Password only` or `Single sign-on`.'] },
            {
              cells: [
                'Last login',
                'Relative time of the last sign-in, or `Never`.',
              ],
            },
            {
              cells: [
                'Actions',
                'Edit (pencil) and Delete (bin icon; disabled on your own row).',
              ],
            },
          ],
        },
      },
      {
        id: 'create-dialog',
        heading: 'Create user dialog',
        paragraphs: [
          'Footer: Cancel and Create user (Creating… while saving). Once something is entered, a click outside does nothing, and Esc and X ask before they discard it.',
        ],
        table: {
          headers: ['Field', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Username',
                'Empty; placeholder `jdoe`',
                'Required: toast "Username and password are required." Max 256 bytes. A username that was deleted before cannot be reused: `Username \'{name}\' was previously deleted and cannot be reused`. An existing username is rejected with `User \'{name}\' already exists` (409).',
              ],
            },
            { cells: ['Full Name', 'Empty; placeholder `Jane Doe`', 'Blank uses the username.'] },
            {
              cells: [
                'Email',
                'Empty; placeholder `analyst@example.org`',
                'Format is not checked by the browser or the server. Blank is stored as no email.',
              ],
            },
            {
              cells: [
                'Initial Password',
                'Empty',
                'Required. Max 1024 bytes. With `GANTRY_ISM_PASSWORD_POLICY=true`, needs at least 14 characters, or at least 10 with 3 of 4 character classes (messages begin `ISM-0421 password policy requires …`). Without that setting at least 8 characters. Hashed with Argon2id.',
              ],
            },
            {
              cells: [
                'Clearance',
                'Your deployment’s markings, lowest first; the unrestricted one is the default',
                'The user’s clearance ceiling; items above it are hidden or refused. Caveats and groups cannot be chosen here.',
              ],
            },
            { cells: ['Administrator', 'Unchecked', 'Can change every setting and account, and review transfers.'] },
            { cells: ['Approver', 'Unchecked', 'Approves or rejects transfers that somebody else submitted.'] },
            { cells: ['Auditor', 'Unchecked', 'Sees all transfers and, with the highest clearance, the audit log. Cannot approve.'] },
            {
              cells: [
                'Ask for a new password at first sign-in',
                'Checked',
                'The user has to choose a new password before anything else. Sent as `must_change_password`.',
              ],
            },
            {
              cells: [
                'Create user',
                'Disabled while saving',
                'Calls `POST /api/v4/user/{username}/` with `create_only: true`. Success: toast `Created user {username}`, the dialog closes and the table reloads (audit `user.create`). Failure: toast with the server message or `Failed to create user`; the dialog stays open.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Existing usernames are rejected',
          body: 'Create user sends `create_only: true`, so the server never overwrites an existing account. If the username is taken, the toast shows `User \'{username}\' already exists` (HTTP 409), the dialog stays open and nothing changes.',
        },
      },
      {
        id: 'edit-dialog',
        heading: 'Edit dialog',
        paragraphs: [
          'Click the pencil on a row. The dialog has the fields of the create dialog, and those below. For your own account it only has the name and email, so that nobody takes away their own access by accident.',
          'If a change takes access away or sets a password, Save asks first, because it signs the user out everywhere, deletes their API keys, revokes their share links and turns off their workflows. The last active administrator cannot be demoted or deactivated.',
          'For people who use single sign-on, the group mappings of the provider, if there are any, set roles and clearance again at each sign-in.',
        ],
        table: {
          headers: ['Field', 'Values / default', 'Effect'],
          rows: [
            { cells: ['New Password (optional)', 'Empty', 'They keep their password if this is empty. Not shown for people who use single sign-on.'] },
            { cells: ['Two-factor authentication', '`on` or `not set up`', 'Reset is for somebody who lost their device. It asks first, signs them out everywhere and deletes their API keys.'] },
            { cells: ['Account is active', 'What it is now', 'Somebody whose account is not active cannot sign in. Their files and history stay.'] },
          ],
        },
      },
      {
        id: 'delete-dialog',
        heading: 'Delete Operator Account confirmation',
        paragraphs: [
          'Message: "Permanently delete operator account {username} and revoke all active sessions and API keys?" Buttons Cancel and Delete user (Deleting… while busy; both buttons and Esc are inactive meanwhile).',
          'Delete user calls `DELETE /api/v4/user/{username}/`. It removes the account with its sessions, API keys and MFA enrolment, and disables workflows it created (audit `user.delete`). The username can never be reused. Errors: `You cannot delete your own account` (400), `User \'{username}\' not found` (404), or `Delete failed`.',
        ],
      },
      {
        id: 'controls',
        heading: 'Page controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Refresh',
                '—',
                'Calls `GET /api/v4/user/list/`. Failure: toast with the server message or `Failed to load users`.',
              ],
            },
            { cells: ['Create user', '—', 'Opens the Create user dialog with defaults.'] },
            {
              cells: [
                'Delete (bin icon)',
                'Disabled on your own row',
                'Opens the delete confirmation. If somehow triggered for yourself: toast "You cannot delete your own account."',
              ],
            },
          ],
        },
      },
      {
        id: 'flow-create',
        heading: 'Flow: create an analyst or administrator account',
        steps: [
          {
            title: 'Open Users',
            body: 'Use System → Users, or Users & roles in the user menu.',
            actionLabel: 'Open Users',
            actionTo: '/admin/users',
          },
          { title: 'Open the Create user dialog', body: 'Click Create user. The dialog opens.' },
          {
            title: 'Enter the account details',
            body: 'Enter Username (check it is not already in the table), Full Name and Email.',
          },
          {
            title: 'Set the initial password',
            body: 'Enter Initial Password and give it to the user through a secure channel. They can change it on Account.',
          },
          { title: 'Choose the clearance', body: 'Set the highest marking the user may see.' },
          {
            title: 'Decide on administrator rights',
            body: 'Tick Approver or Auditor for somebody who works with transfers, or Administrator. An analyst needs none of them.',
          },
          {
            title: 'Click Create user',
            body: 'Success: toast `Created user {username}`; the row shows `Active`, the clearance badge, its roles, and `Never` under Last login. Failure: "Username and password are required.", an ISM-0421 password policy message, `User \'{name}\' already exists`, or `Username \'{name}\' was previously deleted and cannot be reused`.',
          },
        ],
      },
      {
        id: 'flow-delete',
        heading: 'Flow: delete a user',
        steps: [
          { title: 'Click the bin icon on the row', body: 'Not available on your own row.' },
          {
            title: 'Click Delete user',
            body: 'Success: toast `Deleted user {username}`; the row disappears and the user’s sessions, API keys and MFA enrolment are removed at once. Failure: toast with the server message. To abandon, click Cancel or press Esc.',
          },
        ],
      },
      {
        id: 'api-only',
        heading: 'Tasks without console controls',
        paragraphs: [
          'Do these through the API as an administrator: a session cookie with the `X-XSRF-TOKEN` header, or an API key with the `E` or `C` ACL.',
        ],
        table: {
          headers: ['Task', 'Request', 'Notes'],
          rows: [
            {
              cells: [
                'Set a clearance with caveats or groups',
                '`POST /api/v4/user/{username}` with `{"classification": "SECRET//REL AUS, NZ"}`',
                'Only the fields that you send change.',
              ],
            },
            { cells: ['Set the groups of a user', '`POST /api/v4/user/{username}` with `{"groups": ["…"]}`', '—'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Which roles matter',
          body: 'The server checks the role names `approver` and `auditor` (cross-domain transfer review and audit). Administrator rights come from the administrator flag; `administration` is also implied by it. `submission_create`, `submission_view` and the other `*_view`/`*_manage` names are stored labels.',
        },
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', 'The Refresh icon spins; the table is empty until data arrives.'] },
            { cells: ['Empty', '"No operator accounts found."'] },
            { cells: ['Error', 'Toast with the server message or `Failed to load users`.'] },
            {
              cells: [
                'Permission denied',
                'Access restricted panel with `403`, Administrator access required, "This page is restricted to administrator accounts." and Back to overview. If your rights are removed while the page is open, the next call fails with `Administrator privileges required`.',
              ],
            },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/user/list`: all users (administrator session, or administrator API key with `E` or `C`).',
          '`GET /api/v4/user/{username}`: one user (administrator, or the user themself).',
          '`POST /api/v4/user/{username}`: create or update (upsert). With `create_only: true` it only creates and returns 409 if the user exists. Creating or changing another user requires an administrator; others may update only their own name, email, password (with `current_password`) and settings.',
          '`DELETE /api/v4/user/{username}`: delete; you cannot delete yourself (administrators).',
          '`DELETE /api/v4/user/{username}/mfa`: reset MFA (administrators; no console control).',
          '`GET` / `POST /api/v4/user/settings/{username}`: submission defaults (administrator or self).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Account and API keys
  // ---------------------------------------------------------------------------
  {
    slug: 'console-account',
    group: 'Console reference',
    title: 'Account and API keys',
    summary:
      'Your profile, console theme, password change and personal API keys: every field, what each ACL allows, and what a password change revokes.',
    primaryAction: { label: 'Open Account', to: '/account' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open it from System → Account, or Account & API keys in the user menu. Any signed-in user can use it for their own account; the server refuses changes to another user’s account unless you are an administrator. Creating `E` (extended) keys needs administrator rights.',
          'TOTP enrolment is not on this page; it is on Transfers → Folders & identity.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Title Account & API keys, subtitle "Profile, clearance, theme preference, and API credentials."',
          'Operator profile: Username, Display Name (falls back to the username; not editable here), Clearance (classification badge) and Roles (comma-separated; `user` if none).',
          'Console theme: "Switch between the light stone and dark graphite themes." with Dark Console and Light Mode buttons.',
          'Change password: a Local no-auth mode tag in no-auth mode, three fields, the note "Other active sessions are revoked automatically upon password change." and Update password.',
          'API keys: `<n> active`, a note on how to send keys, the generator (Key Name, What the key may do, Generate key) and a table with Key name, Permissions and Revoke.',
          'Dialogs: API Key Created — Copy Now, and Revoke API Key.',
        ],
      },
      {
        id: 'theme',
        heading: 'Console theme',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Dark Console', '—', 'Sets the theme to `dark`.'] },
            { cells: ['Light Mode', '`light` is the default', 'Sets the theme to `light`.'] },
          ],
        },
        paragraphs: [
          'The active button is highlighted. The choice is saved in this browser (`localStorage` key `gantry.theme`), not on the server, so it does not follow you to another browser.',
        ],
      },
      {
        id: 'password',
        heading: 'Change password',
        table: {
          headers: ['Control', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Current Password',
                'Placeholder `Enter current password`',
                'Any field blank: "Complete all password fields." Wrong: `Current password is incorrect`. Too many attempts: `Too many password verification attempts; please wait before retrying`.',
              ],
            },
            {
              cells: [
                'New Password',
                'The rule is shown below the fields',
                'Under 8 characters: "New password must be at least 8 characters." Over 1024 bytes: server error. With `GANTRY_ISM_PASSWORD_POLICY=true`, also needs 14 or more characters, or 10 or more with 3 of 4 character classes (`ISM-0421 password policy requires …`).',
              ],
            },
            {
              cells: [
                'Confirm New Password',
                'Placeholder `Re-enter new password`',
                'Mismatch: "New password and confirmation do not match." Checked in the browser only.',
              ],
            },
            {
              cells: [
                'Update password',
                'Shows Updating… while saving',
                'Calls `POST /api/v4/user/<username>/` with `{ current_password, password }`. Other errors appear as a toast or `Failed to update password`; a concurrent change gives `Account credentials changed concurrently; please re-authenticate and retry`.',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Changing your password revokes your API keys',
          body: 'The toast says "Password updated. Your other sessions and all of your API keys have been revoked." You stay signed in on this browser; every other session is signed out and every API key you own stops working. Create new API keys if you need them.',
        },
      },
      {
        id: 'api-keys',
        heading: 'API keys',
        paragraphs: [
          'Send a key as `Authorization: Bearer gnt_…`, or as `X-User: <username>` plus `X-Apikey: gnt_…`. A key acts as you, with your clearance.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'Validation and effect'],
          rows: [
            {
              cells: [
                'Key Name',
                'Empty; placeholder `e.g. mcp_agent_key`',
                'Blank: "Enter an API key name." Over 128 bytes or with control characters: `API key name must be at most 128 bytes without control characters`. Sent trimmed. A name already in your table: "An API key named \"<name>\" already exists. Revoke it first or choose another name." (the server also returns 409).',
              ],
            },
            {
              cells: [
                'What the key may do',
                'Read (`R`), Write (`W`), Full access (`E`); Read is ticked',
                'None selected: "Choose what the key may do." Full access is only offered to administrators. `E` as a non-administrator: `Administrator privileges with extended (\'E\') ACL are required to mint E/C API keys`.',
              ],
            },
            {
              cells: [
                'Generate key',
                'Shows Generating… while running',
                'Calls `POST /api/v4/auth/apikey/`. Errors appear as a toast or `Failed to create API key`.',
              ],
            },
            { cells: ['Revoke', 'Per row', 'Opens the revoke dialog.'] },
          ],
        },
      },
      {
        id: 'acl',
        heading: 'What each ACL allows',
        table: {
          headers: ['ACL', 'Allows'],
          rows: [
            { cells: ['`R`', '`GET`, `HEAD` and `OPTIONS` requests. A key without `R` cannot even list submissions.'] },
            { cells: ['`W`', 'All other methods: `POST`, `PUT`, `DELETE`, `PATCH`.'] },
            {
              cells: [
                '`E`',
                'Treated as allowing everything (`R` and `W` included). Also required, with an administrator account, for administrator-only endpoints.',
              ],
            },
            { cells: ['`C`', 'Same as `E`. Accepted by the server, but this page has no toggle for it.'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Key names must be unique',
          body: 'A name already in the table is refused: the page shows "An API key named \"{name}\" already exists. Revoke it first or choose another name." and the server returns 409 `An API key named \'{name}\' already exists; delete it first or choose another name`. The existing key keeps working.',
        },
      },
      {
        id: 'dialogs',
        heading: 'Key dialogs',
        bullets: [
          'API Key Created — Copy Now: subtitle is the key name; body "This secret will only be displayed once. Store it securely before closing this dialog."; shows the key (`gnt_` followed by 48 hex characters) with Copy (shows Copied for 1.6 s) and Done. Closing it by any means discards the secret; the server keeps only a hash.',
          'Revoke API Key: "Revoke API key `<name>`? Any CLI, CI pipeline, or MCP integration using this credential will immediately fail authentication." Buttons Cancel and Revoke key (Revoking… while running).',
        ],
      },
      {
        id: 'flow-password',
        heading: 'Flow: change your password',
        steps: [
          {
            title: 'Open Account',
            body: 'Use System → Account, or the user menu → Account & API keys.',
            actionLabel: 'Open Account',
            actionTo: '/account',
          },
          { title: 'Fill in the three fields', body: 'Current Password, New Password and Confirm New Password.' },
          {
            title: 'Click Update password',
            body: 'Success: toast "Password updated. Your other sessions and all of your API keys have been revoked." You stay signed in here; other sessions and all your API keys are revoked. Wrong current password: `Current password is incorrect`. Mismatch, too short or blank: the browser toasts above. Weak password under the ISM policy: a toast starting `ISM-0421 password policy requires …`.',
          },
        ],
      },
      {
        id: 'flow-create-key',
        heading: 'Flow: create an API key',
        steps: [
          {
            title: 'Enter a new Key Name',
            body: 'Use a name that is not already in the table; a name in use is refused and the existing key is left alone.',
          },
          {
            title: 'Choose what the key may do',
            body: 'Read for a key that only looks things up, Write too if it submits files or triages alerts, or Full access for administration (administrators only).',
          },
          {
            title: 'Click Generate key',
            body: 'Success: toast `API key "<name>" generated` and the API Key Created — Copy Now dialog opens. Non-administrator with `E` selected: `Administrator privileges with extended (\'E\') ACL are required to mint E/C API keys`.',
          },
          {
            title: 'Copy and store the key',
            body: 'Click Copy, store the key in a secrets manager, then click Done. The key cannot be shown again.',
          },
        ],
      },
      {
        id: 'flow-revoke-key',
        heading: 'Flow: revoke an API key',
        steps: [
          { title: 'Click Revoke on the row', body: 'The Revoke API Key dialog opens.' },
          {
            title: 'Click Revoke key',
            body: 'Success: toast `Revoked API key "<name>"` and the table reloads. Key already gone: `API key \'<name>\' not found`.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', 'The profile shows at once from the session; the key table is empty until your profile loads.'] },
            { cells: ['Empty', '"No active API keys."'] },
            { cells: ['Error', 'Profile load errors are ignored and the key table stays empty. Action errors appear as toasts.'] },
            { cells: ['No-auth mode', 'Local no-auth mode tag; password fields disabled.'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/user/{username}/`: your profile with API key names and ACLs; key hashes are never returned (self or administrator).',
          '`POST /api/v4/user/{username}/`: change password with `{ current_password, password }` (self or administrator).',
          '`POST /api/v4/auth/apikey/`: create a key `{ name, acl }`; returns `{ apikey, name, acl }` once (any signed-in user; `E` and `C` need an administrator).',
          '`DELETE /api/v4/auth/apikey/{name}/`: revoke a key (your own keys; a lower-privilege key cannot revoke a higher-privilege key).',
          '`GET /api/v4/user/whoami/`: the fields shown in Operator profile.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Knowledge Centre
  // ---------------------------------------------------------------------------
  {
    slug: 'console-knowledge-centre',
    group: 'Console reference',
    title: 'Knowledge Centre',
    summary:
      'How this built-in documentation works: where to open it, the sidebar, search, links into the console, code copying and page navigation.',
    primaryAction: { label: 'Open Knowledge Centre', to: '/docs' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The Knowledge Centre is bundled with the console and works without a session. Open it from the sign-in page (Documentation →), the rail (System → Documentation) or the top bar (Docs). It makes no API calls apart from the session check every page load makes.',
          'All content is static and changes only when the console is rebuilt.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Top bar: Toggle documentation menu (small screens), the logo with Gantry / Docs linked to `/docs`, the search field (placeholder `Search docs (CDR, MDE, quarantine, ICAP, TOTP…)`, with a Clear search button once you type), the theme toggle, and a button to `/` labelled Open console when signed in or Sign in when not.',
          'Left sidebar: pages listed by group (Start here, How-to guides, Administration & integrations, Console reference, Reference). The current page is highlighted. On small screens it is a drawer, closed with Close menu (X), the backdrop, or by choosing a page.',
          'Reading column: group name, title, an optional primary action button, a summary, then sections. A section can hold paragraphs, a diagram, a callout (normal or warning), bullets, numbered steps with an optional link and code block, a table with an optional Action column of links, and a code block.',
          'Previous / Next links with the neighbouring page titles at the bottom, followed by a one-line note: Gantry is open source · Apache-2.0 (opens Open source & licensing) · GitHub (opens the repository in a new tab).',
          'Links to external sites, such as the GitHub repository and the full Markdown references, open in a new browser tab. All other links stay in the app.',
          'On this page: links to each section, shown on extra-large screens only.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Sidebar page links',
                'First page (`overview`)',
                'Opens `/docs/<slug>`, scrolls to the top and closes the mobile drawer.',
              ],
            },
            {
              cells: [
                'Unknown slug in the URL',
                '—',
                'Shows the first page (What is Gantry?) and keeps the unknown slug in the URL. No error is shown.',
              ],
            },
            {
              cells: [
                'Search field',
                'Empty; needs at least 2 characters',
                'Searches every page in the browser, ignoring case: titles, summaries, section headings, paragraphs, bullets, steps, table headers and cells, callouts and code. Shows up to 12 hits with the page title, `· <section heading>` and a snippet. Page-title matches are listed first, then summary and heading matches, then body matches.',
              ],
            },
            {
              cells: [
                'Search hit',
                '—',
                'Opens the page, clears the search, then scrolls smoothly to the section.',
              ],
            },
            { cells: ['Clear search', '—', 'Empties the field.'] },
            { cells: ['Theme toggle', '—', 'Same setting as the console toggle.'] },
            { cells: ['Open console / Sign in', '—', 'Goes to `/`, which shows the console or the sign-in page.'] },
            {
              cells: [
                'Primary action, step, table and diagram links',
                '—',
                'Open console routes. When signed out they go through the sign-in page; `/admin/users` also goes through the administrator guard.',
              ],
            },
            {
              cells: [
                'Copy (code blocks)',
                '—',
                'Copies the block and shows Copied for 1.6 s. Clipboard errors are ignored (for example on plain-HTTP pages where the browser blocks clipboard access).',
              ],
            },
            { cells: ['Previous / Next', 'Hidden at the ends', 'Open the neighbouring page.'] },
            { cells: ['On this page links', '—', 'Jump to a section.'] },
          ],
        },
      },
      {
        id: 'flow-find',
        heading: 'Flow: find a topic',
        steps: [
          { title: 'Type in the search field', body: 'Enter at least two characters, for example `TOTP`.' },
          {
            title: 'Click a hit',
            body: 'The page opens and scrolls to the matching section. If nothing matches, no dropdown appears.',
          },
        ],
      },
      {
        id: 'flow-follow',
        heading: 'Flow: follow a guide into the console',
        steps: [
          { title: 'Open a guide', body: 'For example Scan & investigate a suspicious file.' },
          {
            title: 'Click a step link or the primary action',
            body: 'Signed in: the console page opens. Signed out: the sign-in page appears, and the target page loads after you sign in.',
          },
        ],
      },
      {
        id: 'flow-copy',
        heading: 'Flow: copy a command',
        steps: [
          {
            title: 'Click Copy on a code block',
            body: 'The label changes to Copied for 1.6 s. If the clipboard is blocked nothing happens; select the text by hand.',
          },
        ],
      },
      {
        id: 'flow-before-sign-in',
        heading: 'Flow: read the docs before signing in',
        steps: [
          { title: 'Click Documentation →', body: 'The link is at the bottom of the sign-in page.' },
          { title: 'Return to sign in', body: 'Click Sign in in the top bar.' },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', 'None (static content).'] },
            { cells: ['Empty search', 'No dropdown.'] },
            { cells: ['Error', 'None. Unknown slugs show the first page.'] },
            { cells: ['Permission denied', 'Not applicable (public).'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        paragraphs: [
          'None. The page uses only the session state already loaded by `GET /api/v4/user/whoami/` to choose between Open console and Sign in.',
        ],
      },
    ],
  },
];
