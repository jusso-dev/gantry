# External share recipient page

> Route: `/share/:token` · Source: `frontend/src/pages/PublicSharePage.tsx` · Access: public (no Gantry account); possession of the link, plus the passphrase if one was set

## Purpose and access

This is the page an external recipient sees when they open a share link or dropbox link created under **Transfers → External shares** (see [transfers.md](transfers.md)). It does not use the console shell or a session. Depending on the share's mode, the recipient can upload a file into Gantry, download the file shared with them, or both.

Access rules enforced by the server (`crates/gantry-server/src/routes/transfers.rs:1107-1240, 3144-3620`):

- The token in the URL is the credential. The server stores only its SHA-256.
- The link must not be revoked, expired or used up, and the user who created it must still be active.
- For a download of a released transfer, that release must still be valid.
- If the share has a passphrase, uploads and downloads need it in the `X-Share-Passphrase` header. After **10 wrong passphrases the link is revoked automatically**.
- Each successful upload or download uses up one use, if the share has a use limit.

## Layout

1. **Theme toggle** (top right).
2. Gantry logo, **Gantry**, and **/ File exchange**.
3. A card that shows one of:
   - loading: spinner and **Checking share link…**;
   - unavailable: **Share link unavailable** and a reason;
   - the share details:
     - heading: the entity name, with a mode chip (`write only`, `read only` or `read write`);
     - `Folder: <label>` if a folder label is set;
     - `Expires <timestamp>` and `Uses remaining: <n>` (or `Unlimited`);
     - **Passphrase** field (only if the share has one);
     - error box (after a failed action);
     - **Available file** block with the file name and a **Download** button (read-only and read-write shares);
     - **Select file** picker and **Upload file** button (write-only and read-write shares);
     - receipt (after a successful upload).

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Theme toggle | button | light | — | Switches theme for this browser. |
| **Passphrase** | password | Empty. Placeholder `Enter passphrase provided by sender` | Blank on upload: "This dropbox requires a passphrase." Blank on download: "This share link requires a passphrase." Wrong: `Invalid share passphrase`. Locked out: `Too many passphrase attempts; please wait before retrying`. After 10 failures: `Share link has been revoked after repeated failed passphrase attempts`. | Sent, trimmed, in the `X-Share-Passphrase` header on upload and download only. |
| **Download** | button | Shows **Downloading…** while running | Server message in the error box, else `Download failed (HTTP <status>)`. See the server messages table. | `GET /api/v4/public/share/<token>/download`. The browser saves the file; then the share details are reloaded. |
| **Select file** | file input (one file) | none | No file: "Select a file to upload." (the button is also disabled until a file is chosen) | Shows `<name> (<size>)`. |
| **Upload file** | submit | Shows **Uploading…** while running; disabled with no file | Server message in the error box, else `Upload rejected (HTTP <status>)`. See below. | `POST /api/v4/public/share/<token>/upload` (multipart, `file` part). |

### Server messages

| Message | When |
| --- | --- |
| `Share link not found or invalid` | Unknown token. |
| `Share link has been revoked` | Revoked by the sender or an administrator. |
| `Share link has expired` | Past `expires_at`. |
| `Share link usage limit has been reached` | Uses used up. |
| `Share link is no longer active` | The creator's account is disabled or deleted. |
| `Underlying transfer release is no longer valid` / `Underlying transfer release has expired or been revoked` | Download share tied to a quarantine release that is no longer approved. |
| `This share link requires a valid X-Share-Passphrase header` | Passphrase missing (normally caught by the page). |
| `Invalid share passphrase` | Wrong passphrase. |
| `This share link does not permit uploads` / `This share link does not permit downloads` | Mode mismatch (normally not reachable from the page). |
| `Share link has no file attached for download` | Read share with no file. |
| `Share link is revoked, expired, or usage limit has been reached` | Lost a race for the last use. |
| `Multipart share upload requires a \`bin\` or \`file\` part` | No file sent. |

### Receipt after upload

| Field | Content |
| --- | --- |
| Heading | **Received — held for review** if the server put the file in quarantine; otherwise **Received and cleared**. |
| **File:** | Stored file name |
| **Size:** | Size |
| **SHA-256:** | First 16 characters of the original file's SHA-256 |
| **Receipt:** | Quarantine ID, e.g. `tx-…` (only when held) |

Uploads are screened before being accepted: Gatekeeper profile, directional transfer policy, content markings, and decryption where applicable. The file is held in quarantine for internal review if any check blocks it, needs human approval, cannot be scanned or decrypted, or has content reasons to hold it. A file whose content recommends blocking is put in quarantine with status `Rejected`; the page still shows **Received — held for review** (`transfers.rs:3404-3460`). The uploader never receives the cleaned file.

**Uses remaining** is updated after an upload from the server's response, and after a download by reloading the share.

## User flows

### Open a share link

1. Open the `/share/<token>` URL you were sent.
2. The page shows **Checking share link…**, then the share details.
   - Unavailable: **Share link unavailable** with the server's reason (see the table), or "This link is invalid, expired, or revoked."

### Upload a file to a dropbox (write-only or read-write)

1. Open the link.
2. If **Passphrase** is shown, enter the passphrase the sender gave you.
3. Click **Select file** and choose one file.
4. Click **Upload file**.
   - Success: a receipt. **Received and cleared** means the file passed the checks; **Received — held for review** means it is waiting for internal review, and the **Receipt** ID identifies it. Give that ID to your contact if asked.
   - Wrong passphrase: `Invalid share passphrase`. The link is revoked after 10 wrong attempts.
   - Link used up or expired: the matching message.
5. To send another file, choose it and upload again (if uses remain).

### Download a shared file (read-only or read-write)

1. Open the link.
2. If **Passphrase** is shown, enter it.
3. Click **Download**.
   - Success: the browser saves the file, and **Uses remaining** is refreshed.
   - Failure: the server message appears in the error box.

### Open a passphrase-protected share

Until a correct passphrase is sent, the server hides the share's identifying details (`transfers.rs:3161-3199`):

1. The page loads the share details **without** the passphrase. For a passphrase-protected share the heading (entity name) is therefore **blank**, no folder is shown, and the available file appears as `shared-file.bin`.
2. Enter the passphrase and click **Download** or **Upload file**.
3. The page never fetches the details again with the passphrase, so the heading stays blank and **a downloaded file is saved as `shared-file.bin`** rather than under its real name. The content is correct; rename the file after saving.

## States

| State | What is shown |
| --- | --- |
| Loading | **Checking share link…** |
| Error (load) | **Share link unavailable** and the reason |
| Error (action) | Red box with the message |
| Uploading / downloading | **Uploading…** / **Downloading…**; button disabled |
| Success (upload) | Receipt panel |
| Empty | Not applicable |
| Permission denied | Revoked, expired or used-up links, shown as **Share link unavailable** |

## Related API endpoints

All public; no session needed.

- `GET /api/v4/public/share/{token}`: share details. Identifying fields are blank unless a valid `X-Share-Passphrase` is sent.
- `POST /api/v4/public/share/{token}/upload`: upload (multipart `bin` or `file`, or a raw body); 100 MiB limit.
- `GET /api/v4/public/share/{token}/download`: download.
