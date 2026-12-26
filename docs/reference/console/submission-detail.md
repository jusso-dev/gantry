# Submission detail

> Route: `/submission/:sid`, or `/submission/:sid/:sha256` with one file selected (also under `/submission/detail/…`) · Source: `frontend/src/pages/SubmissionDetailPage.tsx`, `frontend/src/components/{FileInspector,ResultSectionRenderer,SafeText}.tsx` · Access: any signed-in user whose clearance covers the submission

![Submission detail](../../assets/screenshots/02-submission-detail.png)

## Purpose and access

Everything that Gantry found in one submission: the verdict, what led to it, and every file with its results, text, and bytes.

Somebody without the clearance gets "Submission '<sid>' not found", as if it did not exist. **Delete** is for administrators and whoever submitted it. **Add to badlist** and **Add to safelist** are for administrators.

## The top

The number is the highest score of a file in the submission.

| Verdict | Score |
| --- | --- |
| **Safe** | below 0 |
| **Info** | 0 to 99 |
| **Suspicious** | 100 to 499 |
| **Malicious** | 500 to 999 |
| **Critical** | 1,000 or more |

**Analysing** means that services are still at work. The page follows along, and says when it is done. **1 service failed** means that the result may be incomplete; the tab **Errors** of the file says why.

| Button | What it does |
| --- | --- |
| **Scan again** | Makes a new submission of the same files with the same settings, and opens it |
| **Export** | **All results (JSON)**, **Threat intelligence (STIX 2.1)** for threat intelligence platforms, or **Ontology** |
| **Delete** | Asks first. Removes the submission, its alert, its results, and its files. Files that another submission, a transfer, or a share uses are kept, and so are files that raised an alert, unless an administrator deletes it. |

## Detection summary

The techniques (MITRE ATT&CK), heuristics, and indicators of all files together. Click one to highlight the files and results that it comes from. Several can be on. **Clear highlight** turns them off. The section is not there if nothing was found.

## Files

The files that were submitted, and what was unpacked from them, with type, size, and score. Click one to see it on the right. A file with several names shows them all when you hover over it.

## The selected file

Its name, verdict, type, size, and hashes, which can be copied. The verdict adds up the scores of all services for this file.

| Button | What it does |
| --- | --- |
| **Clean file** | Shows what cleaning would take out with the `default` policy, and has **Download clean copy**. For another policy, use [Clean file](clean-file.md). |
| **Download** | The file as a **ZIP with the password “infected”**, as **CaRT, which cannot be run**, or **As it is**. Open malware only on a computer that is made for it. |
| **Add to badlist** | From now on, every file with this hash is malicious |
| **Add to safelist** | From now on, a file with this hash is safe, and is not looked at further |

Both lists ask for a **Reason**. See [Badlist and Safelist](lists.md).

### Results

One part for each service that found something, with the highest score first. Below them, one line names the services that found nothing.

A result can have text, tables, a picture, a process tree, or bytes. Addresses are written as `hxxp://`, so that nobody opens one by mistake; the button next to them copies the real one. Click a heuristic, a technique, or a tag to highlight where else it shows up. **Extracted Files** lead to the files that the service unpacked, and **Also made** has files that it wrote, such as a cleaned copy.

### Text

What a person sees of the file, without sensitive data. An assistant that asks Gantry for the file gets the same. The lines above say what was left out or blacked out, what could not be read, and what gives orders to an AI. See [Text for an AI](../../AI_TEXT.md).

### Hex

The bytes, 2 KB at a time.

### Strings

Readable text in the file, up to 1,000 pieces. **Min length** leaves out short ones, and the field narrows the list.

### Errors

Only there if a service failed on this file, with what it said.

## API

- `GET /api/v4/submission/full/{sid}`: everything on the page
- `POST /api/v4/submission/{sid}/resubmit`, `DELETE /api/v4/submission/{sid}`
- `GET /api/v4/intel/stix/submission/{sid}`, `GET /api/v4/ontology/submission/{sid}`: exports
- `GET /api/v4/file/hex/{sha256}`, `/strings/{sha256}`, `/download/{sha256}?encoding=raw|zip|cart`
- `GET /api/v4/file/disarm/{sha256}/info`, `/disarm/{sha256}`: the report on the clean copy, and the copy (`422` if there is none)
- `POST /api/v4/text`: the text
- `GET /api/v4/ws/submission/{sid}`: progress while it runs, as a WebSocket
