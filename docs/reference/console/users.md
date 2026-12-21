# Users

> Route: `/admin/users` · Source: `frontend/src/pages/UsersPage.tsx` · Access: administrators only

## Purpose and access

The Users page lists local operator accounts and lets an administrator create and delete them. It is the only user-management screen in the console.

- The route is wrapped in `AdminRoute` (`frontend/src/App.tsx:31-70`). A signed-in user whose `is_admin` is false who opens `/admin/users` sees an **Access restricted** panel instead of the page (see [States](#states)).
- The **Users** nav item (under **System**) and the **Users & roles** entry in the account menu are shown only to administrators (`frontend/src/components/Layout.tsx:84`, `:379-388`).
- Every API call on this page requires an administrator on the server: `GET /api/v4/user/list` and `DELETE /api/v4/user/{username}` use `AdminUser`; `POST /api/v4/user/{username}` lets only an effective administrator create accounts or change another user (`crates/gantry-server/src/routes/user.rs:37-46`, `:120-134`, `:451-473`). An API key also needs the `E` or `C` ACL.

What the page does **not** do: edit an existing user, change another user's password, disable or re-enable a user, assign roles other than `admin`/`user`, set groups, or reset MFA. The API supports all of these (see [Tasks without UI controls](#tasks-without-ui-controls)).

## Layout

### Header

- Heading: **Users**
- Subheading: `Manage operator accounts, roles, and TLP clearance levels.`
- **Refresh** button (icon spins while loading).
- **Create user** button.

### Users table

Rows are in username order (`ORDER BY username ASC`, `crates/gantry-store/src/datastore.rs:3431`). There is no search, filter, sort control or pagination.

| Column | Content |
| --- | --- |
| **Username** | Login name. |
| **Name & email** | Display name; email underneath, or `—`. |
| **Clearance** | Classification badge showing the user's maximum classification (for example `TLP:AMBER`). Colour follows the TLP level. |
| **Roles** | An **admin** badge (shield icon) when `is_admin` is true, followed by each entry in `roles` except `admin` (for example `user`, `administration`, `approver`). |
| **Status** | `Active` (green) or `Disabled` (red). |
| **Last login** | Relative time of the last login. If the user has never signed in, the account creation time is shown instead, with no indication that it is a creation time (`UsersPage.tsx:217`). |
| **Actions** | Delete (bin icon, tooltip `Delete user`, aria-label `Delete {username}`). Disabled on your own row. |

### Create Operator Account dialog

Title **Create Operator Account**. Footer: **Cancel** and **Create user** (`Creating…` while saving). Closing the dialog by **Cancel**, X, backdrop or Escape clears every field.

### Delete Operator Account confirmation

Title **Delete Operator Account**. Message: `Permanently delete operator account {username} and revoke all active sessions and API keys?` Buttons **Cancel** and **Delete user** (`Deleting…` with spinner while busy; both buttons and Escape are inactive while busy).

## Controls reference

### Page controls

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | Failure: toast with server message or `Failed to load users`. | `GET /api/v4/user/list/` |
| **Create user** | Button | — | — | Opens the Create Operator Account dialog with defaults. |
| Delete (bin icon) | Icon button | Disabled on your own row | If triggered for yourself: toast `You cannot delete your own account.` (client guard, `UsersPage.tsx:99-105`). | Opens the delete confirmation. |

### Create Operator Account fields

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Username** | Text | Empty; placeholder `jdoe` | Required (trimmed): toast `Username and password are required.` Server: max 256 bytes (`Username exceeds maximum allowed length of 256 bytes`). A username that was previously deleted cannot be reused: `Username '{name}' was previously deleted and cannot be reused`. **An existing username is not rejected** — see the warning below. | URL path segment and `username` in the body. |
| **Full Name** | Text | Empty; placeholder `Jane Doe` | None. Blank uses the username. | `name` |
| **Email** | Email input | Empty; placeholder `analyst@example.org` | The dialog is not a form, so the browser does not validate the email format; the server stores any string. Blank is stored as no email. | `email` |
| **Initial Password** | Password | Empty | Required: toast `Username and password are required.` Server: max 1024 bytes. When the server runs with `GANTRY_ISM_PASSWORD_POLICY=true`, passwords must be at least 14 characters, or at least 10 characters with 3 of 4 character classes; errors: `ISM-0421 password policy requires either a passphrase of at least 14 characters or a password of at least 10 characters with 3 of 4 character classes (uppercase, lowercase, digit, symbol)` or `ISM-0421 password policy requires passwords shorter than 14 characters to include at least 3 of 4 character classes (uppercase, lowercase, digit, symbol)`. Without that setting there is no minimum length. | `password` (hashed with Argon2id on the server) |
| **Max Classification** | Select | `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`. Default is the deployment's unrestricted marking if it is one of these, otherwise `TLP:CLEAR`. | Server normalises the value against the active classification preset; invalid values return the markings error as a 400. Under the `au_pspf_ism` preset the TLP options are aliases: `TLP:CLEAR` → `OFFICIAL`, `TLP:GREEN` → `OFFICIAL: Sensitive`, `TLP:AMBER` → `PROTECTED`, `TLP:RED` and `TLP:AMBER+STRICT` → `SECRET` (`crates/gantry-markings/src/pspf.rs`). `TOP SECRET` cannot be selected in the UI. | `classification` — the user's clearance ceiling; items above it are hidden or refused. |
| **Grant Administrator privileges** | Checkbox | Unchecked | — | `is_admin`. Also sets `roles` to `["admin", "user"]` when checked, `["user"]` when not (`UsersPage.tsx:87`). |
| **Cancel** | Button | — | — | Closes and clears the dialog. |
| **Create user** | Button | Disabled while saving | Failure: toast with server message or `Failed to create user`; dialog stays open. | `POST /api/v4/user/{username}/` with `{ username, name, email, password, classification, is_admin, is_active: true, roles }`. Success toast `Created user {username}`; dialog closes; table reloads. Audit action `user.create`. |

> **Warning — existing usernames are overwritten.** `POST /api/v4/user/{username}` is an upsert. If you enter a username that already exists, the server updates that account instead of reporting a conflict: it replaces the name, email, password (an administrator is not asked for the current password), clearance, admin flag and roles, and sets the account active. Because the password changes, all of that user's sessions and API keys are revoked; if admin status, a role or clearance is reduced, their shares are revoked and their workflows disabled (`crates/gantry-server/src/routes/user.rs:137-354`). The audit entry is `user.password_change`, and the UI still shows `Created user {username}`. Check the table before creating an account.

### Delete confirmation

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Cancel** | Button | — | — | Closes without deleting. |
| **Delete user** | Button (danger) | — | Server: `You cannot delete your own account` (400), `User '{username}' not found` (404). Failure toast shows the message or `Delete failed`. | `DELETE /api/v4/user/{username}/`. Deletes the account and its sessions, API keys and MFA enrolment, and disables workflows it created. Success toast `Deleted user {username}`; table reloads. Audit action `user.delete`. The username can never be reused. |

## User flows

### Create an analyst account

1. Open **System → Users** (or **Users & roles** in the account menu).
2. Select **Create user**.
3. Enter **Username** (check it is not already in the table), **Full Name** and **Email**.
4. Enter **Initial Password**. Give it to the user through a secure channel; they can change it on the **Account** page.
5. Choose **Max Classification**.
6. Leave **Grant Administrator privileges** unchecked.
7. Select **Create user**.
   - Success: toast `Created user {username}`; the new row shows `Active`, the clearance badge, role `user`, and **Last login** showing the creation time.
   - Failure (missing fields): toast `Username and password are required.`
   - Failure (password policy): toast with the ISM-0421 message.
   - Failure (deleted username): toast `Username '{name}' was previously deleted and cannot be reused`.

### Create an administrator account

1. Follow the steps above, but tick **Grant Administrator privileges** before selecting **Create user**.
   - Success: the row shows the **admin** badge and role `user`.

### Delete a user

1. Select the bin icon on the user's row (not available on your own row).
2. Read the confirmation and select **Delete user**.
   - Success: toast `Deleted user {username}`; the row disappears; their sessions, API keys and MFA enrolment are removed immediately.
   - Failure: toast with the server message.
3. To abandon, select **Cancel** or press Escape.

### Tasks without UI controls

The following must be done through the API as an administrator (session cookie with the `X-XSRF-TOKEN` header, or an API key with the `E`/`C` ACL). None of them is available on this page.

| Task | Request | Notes |
| --- | --- | --- |
| Edit a user (name, email, clearance, roles, groups, settings) | `POST /api/v4/user/{username}` with only the fields to change, for example `{"classification": "TLP:GREEN", "roles": ["user", "approver"]}` | Omitted fields are left unchanged. Removing a role, removing admin or lowering clearance revokes the user's sessions, API keys and shares, and disables their workflows. |
| Change another user's password | `POST /api/v4/user/{username}` with `{"password": "…"}` | An administrator need not send `current_password` for another user. If `current_password` is supplied it is checked (`Current password is incorrect`). Revokes the user's sessions and API keys. ISM-0421 policy applies when enabled. |
| Disable a user | `POST /api/v4/user/{username}` with `{"is_active": false}` | The user cannot sign in (`Invalid username or password`; the server does not reveal that the account is disabled). Their sessions, API keys and shares are revoked and their workflows disabled. |
| Re-enable a user | `POST /api/v4/user/{username}` with `{"is_active": true}` | Revoked API keys and shares are not restored. |
| Reset a user's MFA | `DELETE /api/v4/user/{username}/mfa` | Removes TOTP enrolment and recovery codes, signs the user out everywhere and revokes their API keys. Response `{"success": true, "mfa_removed": true|false}`. `User '{username}' not found` if absent. Audit action `user.mfa.reset`. Users enrol again from **Transfers → Folders & identity**. |

Role names checked by the server: `approver` and `auditor` (cross-domain transfer review and audit, `crates/gantry-server/src/routes/transfers.rs:843-853`). Administrator rights come from `is_admin`, not from a role name; the roles `admin`, `user` and `administration` are labels only.

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins; the table is empty until data arrives. |
| Empty | `No operator accounts found.` (after loading finishes with no users). |
| Error | Toast with the server message or `Failed to load users`. |
| Permission denied | For non-administrators the route renders a panel headed **Access restricted** with `403`, the heading **Administrator access required**, the text `This page is restricted to administrator accounts.` and a **Back to overview** button linking to `/`. No API call is made. If an administrator's rights are removed while the page is open, the next call returns `Administrator privileges required`, shown as an error toast. |

Toasts dismiss automatically after 4.5 seconds; at most five are visible.

## Related API endpoints

- `GET /api/v4/user/list` — list all users (auth: admin session, or admin API key with `E`/`C` ACL).
- `GET /api/v4/user/{username}` — one user (auth: admin, or the user themself).
- `POST /api/v4/user/{username}` — create or update (upsert). Creating, or changing another user, requires admin; non-admins may update only their own name, email, password (with `current_password`) and settings.
- `DELETE /api/v4/user/{username}` — delete; cannot delete yourself (auth: admin).
- `DELETE /api/v4/user/{username}/mfa` — reset MFA (auth: admin; no UI).
- `GET`/`POST /api/v4/user/settings/{username}` — submission defaults (auth: admin or self; used by the Account page).
