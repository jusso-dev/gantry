# Drives

> Route: `/drives` (optional `?id=<import_id>`) · Source: `frontend/src/pages/DrivesPage.tsx`, `frontend/src/context/DriveWorkContext.tsx`, `frontend/src/lib/drives.ts`

## Purpose and access

Check every file on a USB drive, memory card, or disc, and copy what was released to another drive. [Files from USB drives](../../DRIVES.md) explains the whole way, the signed list, and what a browser cannot see.

For everybody who can sign in. Everybody sees their own imports. Approvers, auditors, and administrators see all, within their clearance. Only whoever brought the drive can go on with its import and copy the files.

The page needs the File System Access API of Chrome and Edge, and a secure address. In other browsers it shows the imports, and says why it cannot do more.

## Check a drive

| Field | What it does |
| --- | --- |
| **What is written on it, or where it is from** | The label of the import. It is also on the signed list. |
| **Why the files are needed** | For the record. It is not on the list. |
| **Transfer policy** | Fills in **From** and **To**, which can be changed |
| **Marking of the files**, **Marking where they go** | Have to be chosen |
| **Choose the drive** | Asks the browser for a folder, and counts the files in it |

**Check** notes all files first, and then sends three at a time as transfers. If the server asks to slow down, the page waits. A line on all other pages shows how far it is.

## An import

**Released**, **Waits for a reviewer**, **Rejected**, **Left out**, **Not checked**, and **Deleted since** filter the list, and each result leads to its transfer. The page loads the import again when somebody comes back to the window.

| Button | When it is there |
| --- | --- |
| **Go on with this drive** | Some files were not checked. Files that were checked are not sent again, unless their size is another one. |
| **Copy … to another drive** | Released files have not been copied yet |
| **Copy all … to a new drive** | Files were copied before |
| **Stop** | While files are checked or copied. What is done stays, and copied files get their list. |

The page refuses the drive that the files came from, as long as it knows that one. If the other drive has files that are on no list, it asks first.
