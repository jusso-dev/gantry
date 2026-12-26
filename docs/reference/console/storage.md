# Storage

> Route: `/storage` · Source: `frontend/src/pages/StoragePage.tsx`, `frontend/src/components/StoreDialog.tsx`

## Purpose and access

S3 buckets and Azure containers whose files are scanned where they are, for malware and for files whose marking is too high for the store. [Scanning files where they are stored](../../STORAGE_SCANNING.md) has the permissions to set up in the cloud, and what the tags are good for.

Everybody sees the stores whose **Highest marking allowed** is within their clearance, and the files in them that are too. Adding, changing, and scanning stores is for administrators.

## Layout

1. **Header:** the title, and **Add store** (administrators).
2. **Stores:** one row for each. The one whose files are shown below has a grey background. At first that is the one with the most problems.
3. **Files in …:** what was found in the chosen store, worst first, 25 on a page.

The page refreshes every 20 seconds, and every 2 seconds while a store is being scanned.

## Controls

### Store rows

| Control | Who sees it | Action |
| --- | --- | --- |
| Name | All users | Shows the files of this store |
| **Malicious**, **Data spill**, **Not scanned** | All users | How many files that are still there. A click shows them. `–` means that nobody knows, because no scan has succeeded yet. |
| **Delete** | Administrators | Asks first (**Delete this store from Gantry?**). The files and their tags stay. |
| **Rescan everything** | Administrators | Asks first. Scans files again that did not change. |
| **Edit** | Administrators | Opens the settings |
| **Scan now** / **Resume** | Administrators | Scans new and changed files. **Resume** goes on with a run that was stopped. |
| **Stop** | Administrators, while it runs | Finishes the files in hand. The store is then **Paused**: nothing is scanned, on schedule or not, until somebody resumes it. |

The second line says how often the store is scanned, and how the last run went. If it failed, the reason is below, such as `could not list the objects: AccessDenied: Access Denied (HTTP 403)`.

### Files

| Control | Type | Default | Notes |
| --- | --- | --- | --- |
| Search | Text | empty | Part of a name, capital or small. Press Enter. |
| Verdict | One of seven | `All` | `Malicious`, `Data spill`, `Suspicious`, `Not scanned`, `Clean`, and `Dealt with`: files that were moved, deleted, or removed by somebody else. A file with malware that is also a spill is in both lists, and has both badges. |
| **Open** | Link | — | The submission with the full report. Gantry keeps one for malware. For a spill it says **No copy kept**, because that would be another spill. |

Below the name is what the file scored on, what happened to it, and what went wrong. If files are marked higher than your clearance, a line above the table says how many.

### `Add a store` / `Edit …`

| Field | Default | Notes |
| --- | --- | --- |
| `Kind` | `Amazon S3 or compatible` | Cannot be changed later |
| `Name` | — | |
| `Bucket` / `Container` | — | |
| `Folder, or start of the names` | empty | Empty for all files |
| `Region` (S3) | `ap-southeast-2` | |
| `Address` | empty for S3 | Only for S3-compatible services. Required for Azure. |
| `Sign in with` | the role or managed identity of the server | Or an access key, an account key, or a SAS token, in an environment variable of Gantry |
| `Environment variable with the secret` | — | Starts with `GANTRY_MFT_` |
| `Access key ID`, `Storage account`, or `Client ID` | — | Depends on the kind and on how Gantry signs in |
| `Highest marking allowed` | the lowest marking | A file that is marked higher counts as a data spill |
| `Scan new and changed files` | `Every hour` | Or `Only by hand` |
| `Scan unchanged files again` | `After 30 days` | |
| `Write the verdict on each file` | on | The tag `gantry-verdict` |
| `If a file is malicious` | `Leave it, and report it` | Or move it to quarantine, or delete it |
| `If a file is marked too high` | `Leave it, and report it` | Or move it to quarantine |
| `Quarantine` | `gantry-quarantine` | Shown if files are moved |

- **Test connection** tries the settings out without saving them.
- Gantry asks before you save settings that let it move or delete files, and before it forgets what it found because the store is in another place now.
- While a store is being scanned, its settings cannot be changed.

## API

| Method | Path | Who | Used by |
| --- | --- | --- | --- |
| GET | `/api/v4/storage` | `AuthUser` | The list |
| POST | `/api/v4/storage`, `/api/v4/storage/test` | `AdminUser` | **Add store**, **Test connection** |
| PUT, DELETE | `/api/v4/storage/{id}` | `AdminUser` | **Edit**, **Delete** |
| POST | `/api/v4/storage/{id}/run`, `/stop` | `AdminUser` | **Scan now**, **Rescan everything**, **Stop** |
| GET | `/api/v4/storage/{id}/objects` | `AuthUser` | The files |

The [API reference](../API_REFERENCE.md#storage-scans) has all fields.
