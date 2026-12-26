# Submissions

> Route: `/submissions` (optional `?q=<query>&verdict=<verdict>`) · Source: `frontend/src/pages/SubmissionsPage.tsx` · Access: any signed-in user, within their clearance

## Purpose and access

Everything that was submitted, newest first, 20 on a page. Click one to [open it](submission-detail.md). The list follows along while submissions are analysed.

| Column | Content |
| --- | --- |
| **Verdict** | With the score, if it is not 0 |
| **Name** | The description or the name of the file. Next to it, **Analysing** while it runs, **Error**, or how many services failed. |
| **Submitter**, **Classification**, **Submitted** | Hover over the time for the exact one |

## Find a submission

- Type a name, a hash, or a submitter, and press **Enter**. Queries work too, such as `owner:alice`, `max_score:>=500`, or `created:>now-7d`. See [Search](search.md#query-syntax).
- **Malicious**, **Suspicious**, **Info**, and **Safe** show only submissions with that verdict. **Malicious** includes critical ones.

Both are in the address, so you can send somebody a link to the same list.

## Scan again

The arrow at the end of a row makes a new submission of the same files with the same settings, and opens it. That is not possible any more if the files were deleted: `blob for root file '<sha>' is no longer present in filestore`.

## Delete

The bin is there for administrators, and on your own submissions. It asks first. The submission, its alert, its results, and its files are removed, also those that were unpacked from others. Files that another submission, a transfer, or a share uses are kept, and so are files that raised an alert, unless an administrator deletes it.

## API

- `GET /api/v4/submission?query=&offset=&rows=&sort=`: the list, at most 500 at a time
- `POST /api/v4/submission/{sid}/resubmit`
- `DELETE /api/v4/submission/{sid}`: administrators and whoever submitted it
