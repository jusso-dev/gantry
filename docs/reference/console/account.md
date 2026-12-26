# Account and API keys

> Route: `/account` (also from the user menu: **Account & API keys**) · Source: `frontend/src/pages/AccountPage.tsx` · Access: any signed-in user, for their own account

## Purpose and access

**Account** shows your profile, lets you pick the console theme, change your password, and create or revoke personal API keys.

Every call is scoped to your own username. The server rejects reads or changes to another user's account unless you are an administrator (`routes/user.rs:55-59, 122-128`). Creating `E` (extended) keys needs administrator rights.

TOTP enrolment is **not** on this page; it is on **Transfers → Folders & identity** (`docs/USER_GUIDE.md:48-50`).

## Layout

Title **Account**.

1. Two panels side by side:
   - **Profile**: **Username**, **Name**, **Clearance** (classification badge), **Role**, **Two-factor authentication**.
   - **Theme**: **Dark** and **Light** buttons.
2. **Change password** panel. A **Local no-auth mode** tag is shown in no-auth mode. Below the explanation ("A new password signs you out on your other devices, deletes all of your API keys, stops your share links, and turns off workflows that you made.") are three fields, the rule for passwords, and **Update password**.
3. **API keys** panel:
   - header with `<n> active`;
   - a note on how to use keys (`X-User` + `X-Apikey`, or `Authorization: Bearer <key>`);
   - the generator: **Name**, **What the key may do**, **Generate key**;
   - a table with columns **Key name**, **Permissions**, **Revoke**.
4. Dialogs: **API Key Created — Copy Now** and **Revoke API Key**.

The profile panel reads from the session (`whoami`). The API key table reads from `GET /api/v4/user/<username>/`.

## Controls reference

### Profile

| Field | Source | Notes |
| --- | --- | --- |
| **Username** | `user.username` | — |
| **Name** | `user.name`, else the username | Not editable here. |
| **Clearance** | `user.classification` | Badge colours follow TLP-style names (`RED`/`SECRET`, `AMBER`/`RESTRICTED`, `GREEN`, otherwise clear). |
| **Role** | `user.is_admin` and `user.roles` | `Administrator`, `Approver` and `Auditor`, separated by commas. `Analyst` for somebody who has none of these. |
| **Two-factor authentication** | `GET /api/v4/auth/mfa/status` | **On** or **Off**, with a link **Change** or **Set up** to **Transfers → Folders & identity**. **Up to your identity provider** for people who use single sign-on. |

### Theme

| Control | Type | Values / default | Effect |
| --- | --- | --- | --- |
| **Dark** | button | — | Sets the theme to `dark`. |
| **Light** | button | `light` is the default theme | Sets the theme to `light`. |

The active button is highlighted. The choice is saved in the browser's `localStorage` (`gantry.theme`) and is **not** stored on the server, so it does not follow you to another browser.

### Change password

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Current password** | password | Empty | Any field blank: toast "Complete all password fields." Wrong password: `Current password is incorrect`. Too many attempts: `Too many password verification attempts; please wait before retrying`. | Sent as `current_password`. |
| **New password** | password | The rule that applies is shown below the fields | Shorter than 8 characters: toast "New password must be at least 8 characters." Over 1024 bytes: server error. With `GANTRY_ISM_PASSWORD_POLICY=true`, the server also requires either 14 or more characters, or 10 or more with 3 of the 4 character classes. Its messages begin `ISM-0421 password policy requires …`. | Sent as `password`. |
| **New password again** | password | Empty | Different from the new password: toast "New password and confirmation do not match." | Checked in the browser only. |
| **Update password** | submit | Shows **Updating…** while saving | Other server errors as a toast, or `Failed to update password`. Concurrent change: `Account credentials changed concurrently; please re-authenticate and retry`. | Asks first (**Change your password?**), then `POST /api/v4/user/<username>/` with `{ current_password, password }`. |

All three fields and the button are disabled in `--no-auth` mode.

What a successful password change does on the server (`routes/user.rs`):

- keeps the browser session that made the change, so you stay signed in;
- deletes all your other sessions;
- deletes **all** your API keys.

The success toast says "Password updated. Your other sessions and all of your API keys have been revoked." Create new API keys if you need them. The audit entry `user.password_change` records `current_session_kept: true`.

### API keys

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Name** | text | Empty | Blank: toast "Enter an API key name." Name already in the table: toast "An API key named "<name>" already exists. Revoke it first or choose another name." Server: name in use, 409 `An API key named '<name>' already exists; delete it first or choose another name`; over 128 bytes or containing control characters, `API key name must be at most 128 bytes without control characters`. | Sent as `name` (trimmed). |
| **What the key may do** | checkboxes: **Read** (`R`), **Write** (`W`), **Full access** (`E`; administrators only) | **Read** on | None selected: toast "Choose what the key may do." `E` as a non-admin: `Administrator privileges with extended ('E') ACL are required to mint E/C API keys`. | Sent as `acl`. |
| **Generate key** | submit | Shows **Generating…** while running | Server errors as a toast, or `Failed to create API key` | `POST /api/v4/auth/apikey/` |
| **Revoke** | button per row | — | — | Opens the revoke dialog. |

What each ACL allows (`crates/gantry-server/src/auth.rs:78-112, 295-317`):

| ACL | Allows |
| --- | --- |
| `R` | `GET`, `HEAD` and `OPTIONS` requests. |
| `W` | All other methods: `POST`, `PUT`, `DELETE`, `PATCH`. |
| `E` | Treated as allowing everything (`R` and `W` included). Also required, together with an admin account, for admin-only endpoints. |
| `C` | Same as `E`. The server accepts it, but this page has no toggle for it. |

A key acts as your user, with your clearance. A key without `R` cannot even list submissions.

**Key names must be unique.** A name already in use is refused (by the page, and by the server with 409); the existing key keeps working. Revoke it first to reuse the name.

### API Key Created — Copy Now dialog

The dialog subtitle is the key name. The body reads "This secret will only be displayed once. Store it securely before closing this dialog." It shows the key (`gnt_` followed by 48 hex characters) with a **Copy** button (shows **Copied** for 1.6 s), and **Done** closes the dialog. A click on the backdrop does nothing, and **Esc** and X ask first. Closing it discards the secret; the server keeps only a hash.

### Revoke API Key dialog

Message: "Revoke API key `<name>`? Any CLI, CI pipeline, or MCP integration using this credential will immediately fail authentication." Buttons **Cancel** and **Revoke key** (shows **Revoking…** while running).

## User flows

### Change your password

1. Open **Account** (nav **System → Account**, or the user menu → **Account & API keys**).
2. Enter **Current password**, **New password** and **New password again**.
3. Click **Update password**, then **Change password**.
   - Success: toast "Password updated. Your other sessions and all of your API keys have been revoked." You stay signed in here; your other sessions and all your API keys are revoked.
   - Wrong current password: toast `Current password is incorrect`.
   - Mismatch, too short, or blank: browser toasts as listed above.
   - ISM policy on and password too weak: toast starting `ISM-0421 password policy requires …`.

### Create an API key

1. In **API keys**, enter a **Name** that is not already in the table (a name in use is refused).
2. Tick **Read** for a key that only looks things up, **Write** too if it submits files or triages alerts, or **Full access** for administration (administrators only).
3. Click **Generate key**.
   - Success: toast `API key "<name>" generated`, and the **API Key Created — Copy Now** dialog opens.
   - Not an admin and `E` selected: toast `Administrator privileges with extended ('E') ACL are required to mint E/C API keys`.
4. Click **Copy**, store the key in a secrets manager, then click **Done**.
5. Use it as `Authorization: Bearer gnt_…`, or as `X-User: <username>` plus `X-Apikey: gnt_…`.

### Revoke an API key

1. In the API keys table, click **Revoke** on the row.
2. Click **Revoke key**.
   - Success: toast `Revoked API key "<name>"`; the table reloads.
   - Key already gone: toast `API key '<name>' not found`.

### Switch theme

1. Click **Dark** or **Light**.
   - The change is immediate and saved for this browser.

## States

| State | What is shown |
| --- | --- |
| Loading | Profile comes from the session at once; the key table is empty until the profile loads |
| Empty | "No active API keys." |
| Error | Profile load errors are ignored, and the key table stays empty. Action errors appear as toasts. |
| No-auth mode | **Local no-auth mode** tag; password fields disabled |
| Permission denied | Not applicable (own account only) |

## Related API endpoints

- `GET /api/v4/user/{username}/`: own profile, including API key names and ACLs; key hashes are never returned (auth: self, or admin).
- `POST /api/v4/user/{username}/`: change password with `{ current_password, password }` (auth: self, or admin).
- `POST /api/v4/auth/apikey/`: create a key `{ name, acl }`; returns `{ apikey, name, acl }` once; 409 if the name is in use (auth: any signed-in user; `E`/`C` need an effective admin).
- `DELETE /api/v4/auth/apikey/{name}/`: revoke (auth: any signed-in user for their own keys; a lower-privilege key cannot revoke a higher-privilege key).
- `GET /api/v4/user/whoami/`: profile fields shown in **Profile**.
