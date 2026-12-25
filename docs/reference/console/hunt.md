# Hunt

> Route: `/hunt` · Source: `frontend/src/pages/HuntPage.tsx`

## Purpose and access

Try YARA rules on the files that Gantry still has. A [signature](signatures.md) only looks at files that come in from now on. A hunt finds the ones that came before, and shows whether a rule catches harmless files too before it is used on everything.

For everybody who can sign in. A hunt only looks at files that whoever starts it may see: within their clearance, and of transfers only their own, unless they are an approver, auditor, or administrator. Everybody sees their own hunts, and administrators can look at all.

## What is searched

- Files of submissions, with the files that were taken out of archives and documents.
- Files of transfers, as they came in. Archives, documents, and mails are opened for it, up to five levels deep.

Gantry searches the latest files first, up to 200,000. It does not go through [storage](storage.md) in the cloud, and not through files whose contents have been deleted since.

## Start a hunt

| Field | What it does |
| --- | --- |
| **YARA rules** | One or more rules, up to 256 KiB. The same rules as for signatures are possible, and a mistake is refused with the reason. |
| **Files** | From the last 7, 30, or 90 days, the last year, or all that are stored |

One hunt runs at a time, so that new files do not have to wait. **Stop** ends it, and what it has found stays.

## What was found

The first line says how many files match, and of how many. If something was not searched, the lines below say so:

| It says | Meaning |
| --- | --- |
| **2 files could only be searched in part, because of the size, a password, or the time it takes.** | They may match. Only the first 32 MiB of a file are searched, and archives with a password stay closed. |
| **1 file could not be searched, because of the size or damage.** | It has more than 128 MiB, or cannot be read |
| **5 files could not be searched, because Gantry does not have the contents any more.** | They were deleted after the time for which submissions are kept |
| **There are more files. Only the latest were searched.** | There are more than 200,000. Choose a shorter time. |
| **You may not see 1 of the matches.** | An administrator looks at a hunt of somebody with a higher clearance, or your rights changed since |

Each match has its name, what the rule matched on with the text around it, its marking, and where it came from. The name leads to the submission or the transfer. If the rule matched a file in an archive, its name is there too. Up to 500 matches are listed, with five strings for each rule.

**It went out once** is for approvers, auditors, and administrators. It means what matched: if that was a file in an archive, it also counts archives that Gantry cleaned and packed again. **See who got it** asks [Look back](look-back.md).

- **Copy hashes** copies the SHA-256 of all matches that are listed, to put them on the badlist or to send them to somebody.
- **Edit and hunt again** puts the rules into the form.
- **Save as signature** opens a new signature with the rules (administrators). If the rules came from a signature, it is **Update the signature**, and opens that one.
- **Delete** forgets the hunt. Gantry also forgets each hunt after 30 days, because it quotes from files.

The [Signatures](signatures.md) page has **Try on stored files** next to each rule, and in the dialog where rules are written. Nothing that was typed there gets lost. The form of a hunt keeps its rules until the browser tab is closed.

The audit log has `hunt.start`, `hunt.end`, and `hunt.delete`, with the names of the rules and the numbers, and nothing from the files.

## API

| Method | Path | Used by |
| --- | --- | --- |
| GET | `/api/v4/hunt` | The list |
| POST | `/api/v4/hunt` | **Start hunt** |
| GET | `/api/v4/hunt/{id}` | What was found |
| POST | `/api/v4/hunt/{id}/stop` | **Stop** |
| DELETE | `/api/v4/hunt/{id}` | **Delete** |

The [API reference](../API_REFERENCE.md#hunt) has all fields.
