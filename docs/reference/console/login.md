# Sign in

> Route: any console URL when there is no valid session · Source: `frontend/src/pages/LoginPage.tsx` (rendered by `AuthGate` in `frontend/src/App.tsx:103-105`) · Access: public

![Sign-in page](../../assets/screenshots/00-login.png)

## Purpose and access

The sign-in page appears when `GET /api/v4/user/whoami/` returns `401` or `403`. It has no route of its own: it replaces the page at whatever URL you opened, and after you sign in that URL's page loads. It handles password sign-in and the second step for TOTP or a recovery code.

The page has no SSO button. OIDC sign-in exists on the server (see [SSO sign-in](#sso-sign-in-oidc)) but the console does not link to it.

In `--no-auth` lab mode, `whoami` always succeeds as `admin`, so this page never appears.

## Layout

From top to bottom:

1. **Theme toggle** (fixed, top right; sun or moon icon).
2. Gantry logo and the word **Gantry**.
3. Card headed **Sign in** with the subtitle "Use your operator credentials to continue."
4. An error box, shown only when there is an error.
5. **Username** and **Password** fields.
6. After the server asks for MFA: a divider, then the **Authenticator code** (or **Recovery code**) field with a switch link and help text.
7. Submit button: **Sign in**, **Verify and sign in**, or **Signing in…**.
8. Footer: "Bootstrap password: `GANTRY_ADMIN_PASSWORD`" and a **Documentation →** link to `/docs`.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Username** | text, `autocomplete=username` | Default `admin`; placeholder `admin` | Blank after trimming: "Enter both username and password." Longer than 256 bytes: `Username exceeds maximum allowed length of 256 bytes` (server). | Sent as `user`, trimmed. Matching is case-sensitive; rate-limit buckets use the lower-case form. |
| **Password** | password | Empty; placeholder `Enter password` | Empty: "Enter both username and password." Longer than 1024 bytes: `Password exceeds maximum allowed length of 1024 bytes`. | Sent as is (not trimmed). **Typing in this field while the MFA step is showing hides the MFA step and clears the code** (`LoginPage.tsx:146-152`). |
| **Authenticator code** | text, `inputmode=numeric`, `autocomplete=one-time-code`, autofocus | Placeholder `123456` | Blank: "Enter your 6-digit authenticator code." | All whitespace is removed and the code is sent as `totp_code`. The server accepts exactly 6 digits within ±1 time step (30 s) and rejects reuse of a step it has already accepted. |
| **Recovery code** | text | Placeholder `XXXX-XXXX-XXXX` | Blank: "Enter one of your single-use recovery codes." | Trimmed and sent as `recovery_code`. The server ignores spaces, hyphens and letter case. Each code works once. |
| **Use recovery code** / **Use 6-digit code** | link button | Starts on the 6-digit code | — | Switches the MFA field type and clears the code and any error. |
| **Sign in** / **Verify and sign in** | submit | Shows **Signing in…** and is disabled while the request runs | See flows | `POST /api/v4/auth/login/` with `{ user, password, totp_code? , recovery_code? }`, then `GET /api/v4/user/whoami/`. |
| Theme toggle | button | — | — | Switches light/dark theme (stored in `localStorage` `gantry.theme`). |
| **Documentation →** | link | — | — | Opens `/docs` without signing in. |

### Server error messages

These appear in the red error box exactly as the server returns them (`crates/gantry-server/src/routes/auth.rs:103-345`):

| Message | Cause |
| --- | --- |
| `Username and password are required` | Blank field (normally caught first by the page). |
| `Invalid username or password` | Unknown user, wrong password, **or a disabled account** (the server does not reveal which). Also if the account changed while the sign-in was in progress. |
| `Too many failed login attempts; please wait before retrying` | More than 60 attempts from one IP address, or 15 for one IP address and username, within a 5-minute window. |
| `Authentication service is busy; please retry shortly` | All password-hashing workers are busy (HTTP 429). |
| `Invalid MFA verification or recovery code` | Wrong, expired or already-used TOTP code, or an unknown or used recovery code. |
| `Too many failed MFA attempts; please wait before retrying` | More than 5 MFA attempts for one IP address and username within 5 minutes. |
| `MFA verification code exceeds maximum allowed length` | TOTP code over 32 bytes or recovery code over 64 bytes. |
| `Network error — unable to reach Gantry server` or the browser's fetch error | Network failure. |

## User flows

### First sign-in (bootstrap administrator)

1. Open the console URL. The page shows **Sign in** with **Username** already set to `admin`.
2. Enter the password set by the operator in `GANTRY_ADMIN_PASSWORD` when the server was first started.
3. Click **Sign in**.
   - Success: the server creates a 24-hour session, sets the `gantry_session` cookie (`HttpOnly; SameSite=Lax`, `Secure` over HTTPS), records `auth.login success` in the audit log, and the requested page loads.
   - Failure: `Invalid username or password`. Check the deployment's bootstrap password.
4. Recommended next steps: change the password ([account.md](account.md)) and enrol TOTP. TOTP enrolment is on **Transfers → Folders & identity**, not on Account.

### Sign in with username and password (no MFA)

1. Enter **Username** and **Password**.
2. Click **Sign in** or press **Enter**.
   - Success: the shell loads at the current URL.
   - Failure: one of the server messages above, in the error box. The password is kept; correct it and try again.

### Sign in with TOTP

1. Enter **Username** and **Password** and click **Sign in**.
2. The server replies `401` with `mfa_required: true`. The page shows no error; instead the **Authenticator code** field appears, focused, and the button changes to **Verify and sign in**.
3. Enter the 6-digit code from your authenticator app. Spaces are allowed and removed.
4. Click **Verify and sign in**.
   - Success: the session is created and the console loads.
   - Wrong or reused code: `Invalid MFA verification or recovery code`. Wait for the next code and try again. After 5 failures within 5 minutes: `Too many failed MFA attempts; please wait before retrying`.
   - Changing the password field at this point hides the MFA step; click **Sign in** again to bring it back.

### Sign in with a recovery code

1. Complete steps 1–2 of the TOTP flow.
2. Click **Use recovery code**. The field becomes **Recovery code** (placeholder `XXXX-XXXX-XXXX`) with the help text "Enter one of the single-use recovery codes saved during enrollment."
3. Enter one unused recovery code. Hyphens, spaces and case do not matter.
4. Click **Verify and sign in**.
   - Success: the session is created and that code is used up.
   - Failure: `Invalid MFA verification or recovery code` (wrong or already used).
   - No codes left and no authenticator: an administrator must reset your MFA with `DELETE /api/v4/user/{username}/mfa`. The Users page has no button for this ([users.md](users.md)).
5. To go back to the authenticator code, click **Use 6-digit code**.

### SSO sign-in (OIDC)

The sign-in page has no SSO control. The server supports OIDC Authorization Code with PKCE:

1. An administrator configures and enables a provider under **Transfers → Folders & identity** (see [transfers.md](transfers.md)).
2. A client calls `GET /api/v4/auth/oidc/{provider_id}/authorize`. The server returns JSON `{ authorize_url, state }` and sets a short-lived browser-binding cookie.
3. The browser goes to `authorize_url` at the identity provider and signs in there.
4. The provider redirects to `/api/v4/auth/oidc/callback` (or `/api/v4/auth/sso/callback`). The server checks the state, binding cookie and ID token, creates or updates the user with mapped roles and clearance, sets `gantry_session`, and redirects with `302` to `/`.
   - Failure: `401 OIDC authentication failed` (shown as raw JSON in the browser, since this is not a console page). An unknown or disabled provider returns `404 SSO provider '<id>' not found`.

Because `authorize` returns JSON rather than a redirect, opening that URL directly in a browser shows the JSON. A user then has to open `authorize_url` by hand, or the operator must put an external link or portal in front of it. Behaviour unclear from source: no console page starts this flow.

### Recover from "Gantry API unreachable"

This screen appears instead of the sign-in page when `whoami` fails with anything other than 401/403.

1. Check that the server is running and reachable.
2. Click **Retry connection**.
   - Success: the sign-in page or the console appears.

## States

| State | What is shown |
| --- | --- |
| Loading (session check) | **Connecting to Gantry…** (from `App.tsx`, before this page) |
| Submitting | Button reads **Signing in…** and is disabled |
| MFA required | **Authenticator code** field and **Verify and sign in** |
| Error | Red box with the message |
| API unreachable | **Gantry API unreachable** (from `App.tsx`) |
| Empty / permission denied | Not applicable |

## Related API endpoints

- `POST /api/v4/auth/login/`: password and optional `totp_code` or `recovery_code`. Returns `{ username, privileges, session_duration }` and sets `gantry_session` (auth: none; 8 KiB body limit).
- `GET /api/v4/user/whoami/`: current session check (auth: any signed-in user).
- `GET /api/v4/auth/sso/providers`: enabled SSO providers (auth: none; admins see disabled ones too).
- `GET /api/v4/auth/oidc/{id}/authorize`: start OIDC PKCE (auth: none).
- `GET /api/v4/auth/oidc/callback`, `GET /api/v4/auth/sso/callback`: finish OIDC sign-in (auth: none).
