# Look back

> Route: `/look-back` · Source: `frontend/src/pages/LookBackPage.tsx`

## Purpose and access

Files that went out through Gantry, and became known as malicious later. Reviewers see who got such a file and what exactly they got, tell them, and note what was done. The same page answers whether the files in an advisory went out.

For approvers, auditors, and administrators, within their clearance. The menu item is hidden from everybody else, because the record names senders, receivers, and files.

## How Gantry knows

Gantry remembers each file that goes out:

| Way out | Counts when | Receiver |
| --- | --- | --- |
| Transfer | It is released, by itself or by a reviewer. Also transfers of connectors and diodes, and files that external parties upload to a share. | The target domain |
| Mail | The gateway passes the message on. Each attachment counts. | The addresses |
| Web | The ICAP gateway lets a download or an upload through. Pages, pictures, style sheets, and scripts of web pages do not count. | The person, or else the address, that the proxy names; for an upload, the web site |
| Share | Somebody downloads the file | The name of the external party |

With the file, it remembers the SHA-256, SHA-1, and MD5 of everything in it, and of everything in the copy that went out if cleaning changed something. So an advisory that names a program finds the archive that it was in.

A file becomes known as malicious when

- one of its hashes gets on the badlist, by hand, from a feed, or from a threat intelligence platform, or
- a later scan of the same file gets 500 points or more from one service.

Gantry looks every 15 seconds. The first time it runs with this version, it also looks at transfers that were released before; for those it knows only the SHA-256 of the whole file.

Files in [storage](storage.md) with a SHA-256 that gets on the badlist are scanned again by the next scan of their store.

## Findings

The first line says what happened:

| It says | Meaning |
| --- | --- |
| **2 receivers got the malicious file: …** | They have it, on its own or in an archive or mail that was packed again |
| **It is not known what 1 receiver got: …** | They got a changed copy, and Gantry does not know what is in it. That is so for transfers from before an upgrade. |
| **Only cleaned copies went out, to …** | The malicious file is in none of them |

- **Copy details** has the names, hashes, and deliveries, to send to those who have the file.
- **Mark as dealt with** asks what was done. **Open again** asks what changed. All notes stay with the finding, and in the audit log.
- **deliveries** opens the list of each time that the file went out, the latest 25.
- With more than five findings, a list narrows them by what happened.

The number in the menu is how many findings wait for somebody.

## Did these files go out?

Paste an advisory as it is. Gantry picks out hashes with 32, 40, and 64 digits, up to 1,000. It also names those that look cut off, because it did not check them. The answer says since when deliveries are on record: nobody can tell about the time before.

Questions are in the audit log, with how many hashes were asked for, and not which.

## Who is told

- Approvers, auditors, and administrators who have an email address get a mail, if `GANTRY_NOTIFY_SMTP_ADDR` is set. It has only findings within their clearance, and their marking.
- `GANTRY_NOTIFY_WEBHOOK_URL` gets a `lookback.finding` event.
- The audit log and the SIEM get `lookback.finding`. In the SIEM it has the hashes, but no names. Its score is 1000, or 500 if only cleaned copies went out.

## Settings

`GANTRY_LOOK_BACK_DAYS` (365) is how long a delivery is remembered. `0` remembers nothing. Findings stay.

## API

| Method | Path | Used by |
| --- | --- | --- |
| GET | `/api/v4/look-back` | The findings |
| GET | `/api/v4/look-back/open` | The number in the menu |
| POST | `/api/v4/look-back/{id}` | **Mark as dealt with**, **Open again** |
| POST | `/api/v4/look-back/ask` | **Check hashes** |

The [API reference](../API_REFERENCE.md#look-back) has all fields.
