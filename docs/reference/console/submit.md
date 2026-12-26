# Submit

> Route: `/submit` · Source: `frontend/src/pages/SubmitPage.tsx` · Access: any signed-in user (API keys need `W`)

## Purpose and access

Send files, an address, the hash of a file that Gantry has, or a piece of text to be analysed. The result opens on its own page ([Submission detail](submission-detail.md)). If you only want a safe copy of a file, use [Clean file](clean-file.md).

## Submit files

1. On the tab **File**, drop files, or click **Choose files**. Up to 64 files can go together. The bin takes one out of the list.
2. Enter a **Description (optional)**, such as a case number, so that others know what it is about.
3. If a PDF, ZIP, or 7z file is locked, enter its **File password (optional)**. It is only kept in memory. One of more than 256 bytes is refused with `400`.
4. Choose the **Classification**. It starts at your own default.
5. Set **Days to keep it** (1 to 365, 30 at first).
6. Click **Start analysis**.

## Submit an address, a hash, or text

On the tab **URL, hash, or text**, paste one thing, and give it a **Name (optional)**. A name with an extension, such as `stage1.ps1`, helps Gantry to tell what it is.

| What you paste | What happens |
| --- | --- |
| An address that starts with `http://` or `https://`, and nothing else | The address itself is analysed, as a shortcut file. Gantry does **not** open it or download anything from it. |
| A SHA-256 (64 digits) | The file with this hash is analysed again. It has to be in Gantry already, otherwise the answer is `file '<sha>' not found`. |
| Anything else | The text is analysed as a file, called `snippet.txt` unless you give it a name |

## More options

| Option | What it does |
| --- | --- |
| **Archives in archives to open** | How deep Gantry unpacks (5 at first, at most 10) |
| **Scan files on the safelist too** | Otherwise a file on the safelist is not looked at further |
| **Scan again, even if the result is known** | Otherwise Gantry reuses results for the same file. Tick it after you added signatures or feeds. |
| **Raise an alert even if nothing is found** | Otherwise only a score from 500 on raises an [alert](alerts.md) (`GANTRY_ALERT_THRESHOLD`) |
| **Services** | Which services look at it. All that are on are ticked. A category name ticks or clears the whole category. If you clear all, every service that is on runs. |

Services that are off on the [Services](services.md) page never run, even if you tick them.

## Messages

| Message | Meaning |
| --- | --- |
| `Insufficient classification clearance` | Choose a marking within your clearance |
| `The file password is longer than 256 bytes` | Check the password |
| `Multipart submission exceeds maximum root file count (64)` | Send fewer files at once |
| `Gantry is busy: …` | Try again in a few seconds |

A file that is larger than [`--max-file-mib`](../CONFIGURATION.md) allows is refused before it is sent.

## API

- `POST /api/v4/submit`: as `multipart/form-data` with a `bin` part for each file, a `json` part with `params`, and a `password` part, or as JSON with `sha256`, `url`, or `content`. `generate_alert` is `false` unless a request sets it. The submitter is always whoever signed in.
- `GET /api/v4/service/all`: the list of services
