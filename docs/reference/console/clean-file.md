# Clean file

> Route: `/clean` (optional `?policy=<name>`) · Source: `frontend/src/pages/CleanFilePage.tsx`, `crates/gantry-server/src/routes/cdr.rs`, `crates/gantry-services/src/cdr/mod.rs` · Access: any signed-in user (API keys need `W`)

![Clean file page](../../assets/screenshots/03-cdr-disarm.png)

## Purpose and access

Get a safe copy of one file. Gantry takes it apart, leaves out macros, scripts, hidden data, and whatever else the policy says, and builds a new file from the rest (content disarm and reconstruction, CDR). The page is in the group **Clean & transfer**.

Neither the file nor the copy is stored as a submission. If a SIEM is connected, it gets an event about what was found.

## Clean a file

1. Drop a file on the page, or click to choose one. A file of any kind can be dropped; the window to choose one shows only kinds that Gantry can clean.
2. Choose the **Policy**. `default` takes out active content and hidden details, and keeps the pictures and the text. `strict` blocks files with macros, scripts, or other active content instead. `permissive` keeps links, pictures, and document details. **Policies** at the top leads to [all their rules](policies.md).
3. If a PDF, ZIP, or 7z file is locked, enter its **File password (optional)**. It is only kept in memory. One of more than 256 bytes is refused with `400`.
4. Click **Clean file**.

| Result | API | What it means | Is there a copy? |
| --- | --- | --- | --- |
| **Cleaned** | `sanitised` | Something was taken out | Yes |
| **Nothing to take out** | `clean` | The file has nothing that the policy removes. It was built again all the same, so its SHA-256 can be different. | Yes |
| **Blocked by the policy** | `disallowed` | It has something that the policy does not allow, is locked, or is over a limit. **Why it is blocked** says which. | No |
| **Gantry cannot clean this kind of file** | `unsupported` | Such as a program. [Submit](submit.md) it to have it analysed. | No |

Click **Download clean file** to save the copy. Its name can be another one: `plan.docm` becomes `plan.docx`.

If it says "The file is locked. Enter its password and try again.", do that. With the wrong password, the file stays blocked.

**Clear** takes the file away, and keeps the policy and the password.

## What the report says

**What changed** has these tables, each only if there is something in it.

| Table | Content |
| --- | --- |
| **Taken out** | What is not in the copy |
| **Left in, because the policy allows it** | What the policy lets through |
| **Repaired** | What was wrong with the structure of the file |
| **Why it is blocked** | What the policy does not allow, and limits that were reached |

Each row says what it was, where, how risky it is, and its code. **All codes** on [Policies](policies.md#codes-in-the-reports) explains them.

For an archive, **Files in the archive** has the result of each file, and **Archive manifest** lists those that are in the new archive and those that are not, with the reason. A name that would have led out of the folder is changed, and marked with **Path normalised**.

**XML report** and **JSON report** have the same and more, for other programs, such as the result code:

| Code | Label |
| --- | --- |
| 0 | No Threat Detected |
| 1 | Infected |
| 2 | Suspicious |
| 3 | Failed |
| 7 | Allowlisted |
| 8 | Blocklisted |
| 9 | Exceeded Archive Depth |
| 12 | Encrypted Archive |
| 13 | Exceeded Archive Size |
| 14 | Exceeded Archive File Number |
| 15 | Password Protected Document |
| 17 | Type Mismatch |
| 21 | YARA Rule Matched |
| 23 | Unsupported File Type |
| 30 | Blocked by CDR |
| 31 | Timeout Exceeded |
| 48 | Sanitised |
| 55 | Rejected |
| 60 | Exceeded Archive Expansion Factor |
| 74 | Structural Limit Exceeded |

## Messages

| Message | Meaning |
| --- | --- |
| `CDR policy '<name>' not found` | The policy was deleted. Choose another one. |
| `CDR protect payload cannot be empty` | The file has no content |
| `The file password is longer than 256 bytes` | Check the password |

A file that is larger than [`--max-file-mib`](../CONFIGURATION.md) allows is refused before it is sent. One that is larger than the policy allows is **Blocked by the policy**, with the code `SYS-TOOLARGE`.

## API

- `GET /api/v4/cdr/policy`: the policies
- `POST /api/v4/cdr/protect?policy=<name>&format=json`: clean a file, as `multipart/form-data` with the parts `bin` and `password`

The API can do more: `format=xml` or `format=binary` (then a file without a copy gives `422`), a policy for one request in `policy_json` or `X-Gantry-Policy-Json`, the password in `X-File-Password`, and the file as the body with `X-Filename`. The answer has headers such as `X-Gantry-CDR-Outcome` and `X-Gantry-Result-Code`. See the [API reference](../API_REFERENCE.md).
