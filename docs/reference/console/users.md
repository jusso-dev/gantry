# Users

> Route: `/admin/users` · Source: `frontend/src/pages/UsersPage.tsx` · Access: administrators only

## Purpose and access

The Users page lists local operator accounts and lets an administrator create, change, and delete them. It is the only user-management screen in the console.

- The route is wrapped in `AdminRoute` (`frontend/src/App.tsx:44-83`). A signed-in user whose `is_admin` is false who opens `/admin/users` sees an **Access restricted** panel instead of the page (see [States](#states)).
- The **Users** nav item (under **System**) and the **Users & roles** entry in the account menu are shown only to administrators (`frontend/src/components/Layout.tsx:97`, `:397-406`).
- Every API call on this page requires an administrator on the server: `GET /api/v4/user/list` and `DELETE /api/v4/user/{username}` use `AdminUser`; `POST /api/v4/user/{username}` lets only an effective administrator create accounts or change another user (`crates/gantry-server/src/routes/user.rs:37-46`, `:120-134`, `:451-473`). An API key also needs the `E` or `C` ACL.

What the page does not do: set clearances with caveats or groups, and set the groups of a user. Use the API for those (see [Tasks without UI controls](#tasks-without-ui-controls)).

## Layout

### Header

- Heading: **Users**
- `Sign in with a second factor to change accounts.`, if the server needs one and you did not use one. **Create user** and the buttons in the rows are then disabled.
- **Refresh** button (icon spins while loading).
- **Create user** button.

### Users table

Rows are in username order (`ORDER BY username ASC`, `crates/gantry-store/src/datastore.rs:3431`). There is no search, filter, sort control or pagination.

| Column | Content |
| --- | --- |
| **Username** | Login name. **Disabled** next to it if the account is not active. |
| **Name** | Display name; email underneath, if there is one. |
| **Clearance** | Classification badge showing the user's maximum classification (for example `TLP:AMBER`). Colour follows the TLP level. |
| **Roles** | `Administrator`, `Approver` and `Auditor`, separated by commas. `Analyst` if they have none of these. The tooltip lists every role that is stored. |
| **Signs in with** | `Password and code`, `Password only`, or `Single sign-on`. |
| **Last sign-in** | Relative time of the last sign-in, or `Never`. |
| Actions (no visible heading) | Edit (pencil, aria-label `Edit {username}`) and Delete (bin icon, aria-label `Delete {username}`; disabled on your own row). |

### Create user dialog

Title **Create user**. Footer: **Cancel** and **Create user** (`Creating…` while saving). Once something is entered, a click outside does nothing, and Escape and X ask before they discard it. **Cancel** discards it at once.

### Edit dialog

Title **Edit {username}**. Footer: **Cancel** and **Save**. For your own account it only has the name and email, so that nobody takes away their own access by accident.

### Delete Operator Account confirmation

Title **Delete Operator Account**. Message: `Permanently delete operator account {username} and revoke all active sessions and API keys?` Buttons **Cancel** and **Delete user** (`Deleting…` with spinner while busy; both buttons and Escape are inactive while busy).

## Controls reference

### Page controls

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | Button | — | Failure: toast with server message or `Failed to load users`. | `GET /api/v4/user/list/` |
| **Create user** | Button | — | — | Opens the Create user dialog with defaults. |
| Delete (bin icon) | Icon button | Disabled on your own row | If triggered for yourself: toast `You cannot delete your own account.` (client guard, `UsersPage.tsx:41-47`). | Opens the delete confirmation. |

### Create user fields

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Username** | Text | Empty; placeholder `jdoe` | Required: the browser asks for it. Only blanks: toast `Username and password are required.` Server: max 256 bytes (`Username exceeds maximum allowed length of 256 bytes`). A username that was previously deleted cannot be reused: `Username '{name}' was previously deleted and cannot be reused`. An existing username is rejected: 409 `User '{name}' already exists`. | URL path segment and `username` in the body. |
| **Full Name** | Text | Empty; placeholder `Jane Doe` | None. Blank uses the username. | `name` |
| **Email** | Email input | Empty; placeholder `analyst@example.org` | The browser checks the format; the server stores any string. Blank is stored as no email. | `email` |
| **Initial Password** | Password | Empty | Required: the browser asks for it. Server: max 1024 bytes. When the server runs with `GANTRY_ISM_PASSWORD_POLICY=true`, passwords must be at least 14 characters, or at least 10 characters with 3 of 4 character classes; errors: `ISM-0421 password policy requires either a passphrase of at least 14 characters or a password of at least 10 characters with 3 of 4 character classes (uppercase, lowercase, digit, symbol)` or `ISM-0421 password policy requires passwords shorter than 14 characters to include at least 3 of 4 character classes (uppercase, lowercase, digit, symbol)`. Without that setting at least 8 characters: `The password must have at least 8 characters`. | `password` (hashed with Argon2id on the server) |
| **Ask for a new password at first sign-in** | Checkbox | Checked | — | `must_change_password`. The account can do nothing but choose a new password until it has. |
| **Clearance** | Select | The deployment's markings, lowest first. Default is the unrestricted one. | Server normalises the value against the active classification preset; invalid values return the markings error as a 400. Caveats and groups cannot be chosen here; set those through the API. | `classification` — the user's clearance ceiling; items above it are hidden or refused. |
| **Administrator** | Checkbox | Unchecked | — | `is_admin`, and the label `administration` in `roles`. |
| **Approver**, **Auditor** | Checkboxes | Unchecked | — | `approver` and `auditor` in `roles`. |
| **Cancel** | Button | — | — | Closes and clears the dialog. |
| **Create user** | Button | Disabled while saving | Failure: toast with server message or `Failed to save the user`; dialog stays open. | `POST /api/v4/user/{username}/` with `{ username, name, email, password, classification, is_admin, is_active: true, roles, create_only: true }`. Success toast `Created user {username}`; dialog closes; table reloads. Audit action `user.create`. |

> **Existing usernames are rejected.** The page sends `create_only: true`, so the server refuses to overwrite an existing account and returns 409 `User '{username}' already exists`; the toast shows that message and the dialog stays open. The insert is atomic, so two simultaneous creates of the same name cannot overwrite each other either.

### Edit dialog fields

| Control | Values / default | Effect |
| --- | --- | --- |
| **Full Name**, **Email**, **Clearance**, **Administrator**, **Approver**, **Auditor** | What the account has now | As in the create dialog. Roles that the dialog does not show are kept. A clearance with caveats or groups is offered as it is. |
| **New Password (optional)** | Empty: they keep their password | `password`. Not shown for people who use single sign-on. |
| **Ask for a new password at the next sign-in** | Checked; appears with a new password | `must_change_password` |
| **Two-factor authentication** | `on` or `not set up` | **Reset** asks first, then calls `DELETE /api/v4/user/{username}/mfa`: for somebody who lost their device. It signs them out everywhere and deletes their API keys. |
| **Account is active** | What it is now | `is_active`. Somebody whose account is not active cannot sign in; the server answers `Invalid username or password` and does not say why. |

If a change takes access away or sets a password, **Save** asks first (**Save and sign {username} out?**), because it signs the user out everywhere, deletes their API keys, revokes their share links, and turns off their workflows. The last active administrator cannot be demoted or deactivated: `This is the only active administrator; promote another user first`.

For people who use single sign-on, the group mappings of the provider, if there are any, set roles and clearance again at each sign-in.

### Delete confirmation

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Cancel** | Button | — | — | Closes without deleting. |
| **Delete user** | Button (danger) | — | Server: `You cannot delete your own account` (400), `User '{username}' not found` (404). Failure toast shows the message or `Delete failed`. | `DELETE /api/v4/user/{username}/`. Deletes the account and its sessions, API keys and MFA enrolment, and disables workflows it created. Success toast `Deleted user {username}`; table reloads. Audit action `user.delete`. The username can never be reused. |

## User flows

### Create an analyst account

1. Open **System → Users** (or **Users & roles** in the account menu).
2. Select **Create user**.
3. Enter a new **Username**, **Full Name** and **Email**.
4. Enter **Initial Password**. Give it to the user through a secure channel; they can change it on the **Account** page.
5. Choose **Clearance**.
6. Tick **Approver** or **Auditor** if they need it.
7. Select **Create user**.
   - Success: toast `Created user {username}`; the new row shows the clearance badge, the roles, and `Never` under **Last sign-in**.
   - Failure (missing fields): the browser says which one.
   - Failure (password policy): toast with the ISM-0421 message.
   - Failure (deleted username): toast `Username '{name}' was previously deleted and cannot be reused`.
   - Failure (username taken): toast `User '{name}' already exists`.

### Create an administrator account

1. Follow the steps above, but tick **Administrator** before selecting **Create user**.
   - Success: the row shows `Administrator` under **Roles**.

### Make somebody an approver, or close an account

1. Select the pencil on the user's row.
2. Tick **Approver**, or untick **Account is active**.
3. Select **Save**. Toast: `Saved {username}`.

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
| Set a clearance with caveats or groups | `POST /api/v4/user/{username}` with `{"classification": "SECRET//REL AUS, NZ"}` | Only the fields that you send change. |
| Set the groups of a user | `POST /api/v4/user/{username}` with `{"groups": ["…"]}` | |

Role names checked by the server: `approver` and `auditor` (cross-domain transfer review and audit, `crates/gantry-server/src/routes/transfers.rs:843-853`). Administrator rights come from `is_admin`, which also implies `administration`. `submission_create`, `submission_view` and the other `*_view`/`*_manage` names are stored labels.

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
- `POST /api/v4/user/{username}` — create or update (upsert). With `create_only: true` it only creates, returning 409 if the user exists. Creating, or changing another user, requires admin; non-admins may update only their own name, email, password (with `current_password`) and settings.
- `DELETE /api/v4/user/{username}` — delete; cannot delete yourself (auth: admin).
- `DELETE /api/v4/user/{username}/mfa` — reset MFA (auth: admin).
- `GET`/`POST /api/v4/user/settings/{username}` — submission defaults (auth: admin or self; used by the Account page).
