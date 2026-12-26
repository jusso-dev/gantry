# Navigation and app shell

> Route: every signed-in route · Source: `frontend/src/App.tsx`, `frontend/src/components/Layout.tsx`, `frontend/src/context/{AuthContext,ThemeContext,ToastContext}.tsx`, `frontend/src/hooks/useWebSocket.ts` · Access: any signed-in user (some items are admin-only)

![Overview inside the app shell](../../assets/screenshots/01-dashboard.png)

## Purpose and access

The app shell is the frame around every signed-in console page: the left navigation rail, the top bar (search, **Docs**, theme, user menu), the notice that live updates have stopped, and the toast area. It also decides what to render before sign-in (connection check, sign-in page, API error page) and which routes exist.

Three routes sit outside the shell and do not need a session (`App.tsx:183-185`):

- `/docs` and `/docs/:slug`: the Knowledge Centre ([docs-page.md](docs-page.md)).
- `/share/:token`: the external recipient page ([public-share.md](public-share.md)).

Everything else goes through `AuthGate` (`App.tsx:85-172`).

## Start-up and session gate

On first load `AuthProvider` calls `GET /api/v4/user/whoami/` (`AuthContext.tsx:27-47`). The result picks one of four screens:

| `whoami` result | What is shown |
| --- | --- |
| Pending | Full-screen spinner with the text **Connecting to Gantry…** |
| `200` | The signed-in shell (`Layout`) with the requested route. |
| `401` or `403` | The sign-in page ([login.md](login.md)). The URL is not changed; after sign-in the same URL renders. |
| Too many requests from this network address (`429`) | **Too many requests** panel. It repeats the `whoami` call when the server says so, or at **Try now**. |
| Any other error (network failure, `5xx`) | **Gantry cannot be reached** panel with the error message. It repeats the `whoami` call every 10 seconds, or at **Try now**. |

If a page throws while rendering, `ErrorBoundary` replaces it with **Runtime error** / **This view encountered an error** / "Reload the page or return to the overview to continue.", the error message, and two buttons: **Return to Dashboard** and **Reload Page** (`ErrorBoundary.tsx:44-93`).

## Route list

All routes from `App.tsx:132-186`.

| Route | Page | Guard | Reference |
| --- | --- | --- | --- |
| `/` | Overview (`DashboardPage`) | signed in | [dashboard.md](dashboard.md) |
| `/clean` (optional `?policy=<name>`) | Clean file | signed in | [clean-file.md](clean-file.md) |
| `/gatekeeper` (optional `?tab=<tab>`) | Gatekeeper | signed in | [gatekeeper.md](gatekeeper.md) |
| `/transfers` (optional `?tab=<tab>` or `?id=<transfer_id>`) | Transfers | signed in | [transfers.md](transfers.md) |
| `/drives` (optional `?id=<import_id>`) | Drives | signed in | [drives.md](drives.md) |
| `/submit` | Submit | signed in | [submit.md](submit.md) |
| `/submissions` (optional `?q=…&verdict=…`) | Submissions | signed in | [submissions.md](submissions.md) |
| `/storage` | Storage | signed in | [storage.md](storage.md) |
| `/submission/:sid` | Submission detail | signed in | [submission-detail.md](submission-detail.md) |
| `/submission/:sid/:sha256` | Submission detail, file pre-selected | signed in | [submission-detail.md](submission-detail.md) |
| `/submission/detail/:sid` | Alias of `/submission/:sid` | signed in | [submission-detail.md](submission-detail.md) |
| `/submission/detail/:sid/:sha256` | Alias of `/submission/:sid/:sha256` | signed in | [submission-detail.md](submission-detail.md) |
| `/look-back` (optional `?check=<hash>`) | Look back | signed in; its content only for approvers, auditors, and administrators | [look-back.md](look-back.md) |
| `/alerts` (optional `?id=<alert_id>`, `?q=…&status=…&priority=…&verdict=…`) | Alerts | signed in | [alerts.md](alerts.md) |
| `/search` (optional `?q=…&index=…`) | Search | signed in | [search.md](search.md) |
| `/manage/policies` (optional `?policy=<name>`) | Policies | signed in | [policies.md](policies.md) |
| `/manage/services` | Services | signed in | [services.md](services.md) |
| `/manage/signatures` | Signatures | signed in | [signatures.md](signatures.md) |
| `/hunt` (optional `?id=<hunt_id>`) | Hunt | signed in | [hunt.md](hunt.md) |
| `/manage/heuristics` | Heuristics | signed in | [heuristics.md](heuristics.md) |
| `/manage/workflows` | Workflows | signed in | [workflows.md](workflows.md) |
| `/manage/badlist` | Badlist (`ListsPage kind="badlist"`) | signed in | [lists.md](lists.md) |
| `/manage/safelist` | Safelist (`ListsPage kind="safelist"`) | signed in | [lists.md](lists.md) |
| `/status` (optional `?tab=<tab>`) | System status | signed in | [status.md](status.md) |
| `/admin/users` (optional `?tab=sign-on`) | Users | signed in **and** `is_admin` (`AdminRoute`) | [users.md](users.md) |
| `/account` | Account | signed in | [account.md](account.md) |
| `*` (anything else) | Redirects to `/` (`<Navigate replace>`) | signed in | — |
| `/docs`, `/docs/:slug` | Knowledge Centre | public | [docs-page.md](docs-page.md) |
| `/share/:token` | External share recipient page | public | [public-share.md](public-share.md) |

Only `/admin/users` is guarded as a route in the browser. Other pages render for every user. Services, Signatures, Workflows, Badlist, Safelist and the file inspector hide their admin-only write controls from non-admins (on Badlist and Safelist the **Enabled** switch is shown but disabled). **Watched folders** on Transfers is shown to everybody, but its calls fail with `403 Administrator privileges required` for others than administrators. Each page reference lists which controls are affected.

### Admin-only route guard

A non-admin who opens `/admin/users` (by URL or an old link) sees a panel headed **Access restricted** with `403`, the heading **Administrator access required**, the text "This page is restricted to administrator accounts." and a **Back to overview** button to `/` (`App.tsx:44-83`).

## Layout

### Left navigation rail

The rail is full height. At the top is the brand row: the Gantry logo and the word **Gantry**, linked to `/`. Below it are four sections, each with a heading and its items (`Layout.tsx:58-102`):

| Section | Item label | Route | Visible to |
| --- | --- | --- | --- |
| **Clean & transfer** | **Clean file** | `/clean` | everyone |
| | **Gatekeeper** | `/gatekeeper` | everyone |
| | **Transfers** | `/transfers` | everyone |
| | **Drives** | `/drives` | everyone |
| | **Policies** | `/manage/policies` | everyone |
| **Triage** | **Overview** | `/` (exact match) | everyone |
| | **Submit** | `/submit` | everyone |
| | **Submissions** | `/submissions` | everyone |
| | **Storage** | `/storage` | everyone |
| | **Alerts** | `/alerts` | everyone |
| | **Look back** | `/look-back` | approvers, auditors, administrators |
| | **Search** | `/search` | everyone, on small screens |
| **Detection** | **Services** | `/manage/services` | everyone |
| | **Signatures** | `/manage/signatures` | everyone |
| | **Hunt** | `/hunt` | everyone |
| | **Heuristics** | `/manage/heuristics` | everyone |
| | **Workflows** | `/manage/workflows` | everyone |
| | **Badlist** | `/manage/badlist` | everyone |
| | **Safelist** | `/manage/safelist` | everyone |
| **System** | **Status** | `/status` | everyone |
| | **Users** | `/admin/users` | administrators only (`adminOnly`) |
| | **Account** | `/account` | everyone, on small screens |
| | **Documentation** | `/docs` | everyone, on small screens |

On larger screens (`lg` and wider), **Search**, **Account**, and **Documentation** are only in the top bar.

The current route's item is highlighted. **Overview** is highlighted only on `/` itself; other items are also highlighted on sub-paths (React Router `NavLink` default).

At the bottom of the rail:

- **Not updating**, linked to `/status`: shown only while the event socket is cut off (state `reconnecting` or `closed`), and not when the rail is collapsed. Its tooltip is "New results do not show up by themselves until the connection is back".
- **Collapse** button (screens `lg` and wider only). It narrows the rail to icons, with each item's label as its tooltip. When collapsed the button shows only a chevron, and its tooltip changes from **Collapse sidebar** to **Expand sidebar**. The collapsed state is not saved; it resets on reload.

On screens narrower than `lg` the rail is a drawer. It opens from the **Toggle navigation** (menu) button in the top bar and closes with the **Close navigation** (X) button, the backdrop, **Esc**, or by choosing an item.

### Top bar

From left to right (`Layout.tsx:307-424`):

1. **Toggle navigation** button (small screens only).
2. **Global search** field, placeholder `Search hashes, submissions, alerts, YARA…`, with a `/` key hint on screens `sm` and wider.
3. **Docs** link to `/docs` (hidden below `sm`).
4. **Theme toggle** (sun or moon icon, tooltip `Switch to light theme` or `Switch to dark theme`).
5. **User menu** button: a circle with the first two letters of the username (upper case), followed by the display name (or username) on screens `md` and wider.

### User menu

Clicking the user menu button opens a dropdown (`Layout.tsx:378-421`):

| Element | Shown when | Action |
| --- | --- | --- |
| Display name, then `@username` | always | — |
| ` (no sign-in)` after the username | server runs with `--no-auth` | — |
| **Account** | always | Opens `/account`. |
| **Sign out** | not in `--no-auth` mode | Signs out (see below). |

The menu closes when you click outside it, press **Esc**, or choose an item.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Nav items | links | see table above | — | Client-side navigation. |
| Global search | text input + Enter | empty | None. A blank query still navigates. | Navigates to `/search?q=<trimmed, URL-encoded>`, or `/search` if blank. No index is passed, so Search opens on **All**. |
| `/` keyboard shortcut | key | — | Ignored while focus is in an `input`, `textarea`, `select` or editable element, or when Ctrl, Cmd or Alt is held. | Focuses the global search field. |
| **Esc** | key | — | — | Closes the user menu and the mobile drawer. Open modals also close on **Esc** (`Modal.tsx`), except a confirmation dialog whose action is in progress. |
| **Docs** | link | — | — | `/docs` |
| Theme toggle | button | `light` (default) / `dark` | — | Switches theme. Saved to `localStorage` key `gantry.theme`; applied by toggling the `dark` class on `<html>`. |
| User menu | button + dropdown | closed | — | See above. |
| **Sign out** | menu item | — | Logout errors are ignored. | `POST /api/v4/auth/logout/`, then the sign-in page. |
| **Collapse** / **Expand sidebar** | button | expanded | — | Local, not saved. |
| **Not updating** | link | shown only while the event socket is cut off | — | `/status` |
| Toast **Dismiss notification** (X) | button | — | — | Removes that toast. |

### Toasts

Success, error and info messages from every page appear at the bottom right. Each closes by itself after 4.5 seconds; at most five are shown (a new toast pushes out the oldest) (`ToastContext.tsx:30-37`).

### Live event stream

`Layout` opens one WebSocket to `/api/v4/ws/events` for the whole session (`Layout.tsx:126`). Each frame is re-dispatched as a browser `gantry:ws-event` event. Overview reloads its data on every event, Submissions on events about submissions, and Alerts on events about alerts, each at most once every 2 seconds (`useLiveReload.ts`). The server heartbeat, which is sent every 5 seconds by default (`gantry-core/src/config.rs:39`), does not reload anything. Other pages do not listen.

Reconnects use exponential back-off: 1 s, 2 s, 4 s … capped at 15 s, plus up to 0.5 s of random jitter (`useWebSocket.ts:65-72`). The server re-checks the session every 5 seconds and closes the socket if it is no longer valid (`routes/ws.rs:24`).

## User flows

### Move between pages

1. Click an item in the left rail. On a small screen, open the drawer first with the menu button.
   - Success: the page opens and its item is highlighted.
   - Non-admin opening `/admin/users` directly: the **Access restricted** panel. Use **Back to overview**.
   - Unknown URL: redirected to `/`.

### Search from anywhere

1. Press `/` (when not typing in a field) or click the search field.
2. Type a hash, keyword or Lucene query, then press **Enter**.
   - Success: Search opens with the query in the **All** tab ([search.md](search.md)).
   - Invalid Lucene syntax: Search shows an error toast with the server's message (for example `unexpected token at position …`).

### Change theme

1. Click the sun or moon icon in the top bar. The sign-in page, Knowledge Centre, share page and **Account → Theme** have the same control.
   - Success: the theme changes at once. It is saved per browser and applies to all Gantry pages in that browser.

### Sign out

1. Click the user menu (initials, top right).
2. Click **Sign out**.
   - Success: the server deletes the session, the `gantry_session` cookie is cleared (`Max-Age=0`), and the sign-in page appears at the current URL. Signing in again returns to that URL.
   - Failure: the logout call's errors are ignored and the console always shows the sign-in page. If the server could not be reached, the session cookie may stay valid until it expires.
   - In `--no-auth` mode there is no **Sign out** item.

### Session expiry

Sessions last 24 hours (`DEFAULT_SESSION_DURATION_SECS = 86_400`, `state.rs:18`). The cookie is `HttpOnly; SameSite=Lax`, with `Secure` over HTTPS. No command-line flag or environment variable to change this was found in `config.rs`.

What happens when the session expires or is revoked (for example after a password change, account disablement or an admin demotion):

1. The console does not notice straight away. There is no global `401` handler; `AuthContext` checks the session only at page load and after sign-in.
2. API calls made by the open page fail. Most pages show an error toast with the server message, for example `Authentication required` or `User account is disabled`. Some pages ignore failed background loads.
3. Within about 5 seconds the server closes the event socket. Reconnects are rejected, so **Not updating** stays at the bottom of the rail.
4. Reload the page. `whoami` returns `401` and the sign-in page appears at the same URL.

## States

| State | What is shown |
| --- | --- |
| Loading (initial) | **Connecting to Gantry…** |
| Error (API unreachable) | **Gantry cannot be reached**, the error message, **Try now** |
| Unauthenticated | Sign-in page |
| Permission denied (`/admin/users` as non-admin) | **Access restricted** / `403` / **Administrator access required** |
| Render error | **Runtime error** panel with **Return to Dashboard** and **Reload Page** |
| Empty | Not applicable |

## Related API endpoints

- `GET /api/v4/user/whoami/`: current user, `is_admin`, `no_auth`, classification definition (auth: any signed-in user).
- `POST /api/v4/auth/logout/`: delete the session and clear the cookie (auth: none required).
- `GET /api/v4/ws/events` (WebSocket): live events and heartbeat, filtered to the user's clearance (auth: any signed-in user; Origin is checked).
