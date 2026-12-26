# Badlist and Safelist

> Routes: `/manage/badlist`, `/manage/safelist` · Source: `frontend/src/pages/ListsPage.tsx`, `crates/gantry-services/src/safelist_badlist.rs` · Access: any signed-in user can look; only administrators can change the lists

## Purpose and access

A file with a hash on the **Badlist** is malicious, and one on the **Safelist** is safe, whatever the scanners say. Both pages are under **Detection** and work the same.

| Entry | On the badlist | On the safelist |
| --- | --- | --- |
| Hash of a file | The score goes up by 1,000, so the file is **Critical** | The score goes down by 1,000, and the file is not looked at further, unless somebody ticks **Scan files on the safelist too** |
| Tag, such as a domain | Counts as a hit wherever a service finds it | Findings that only have such tags do not count |

If a file is on both lists, the badlist wins.

Entries also come from [threat feeds](gatekeeper.md#threat-feeds) and from the page of a [submission](submission-detail.md#the-selected-file). When a hash gets on the badlist, [Look back](look-back.md) says whether such a file went out before.

## Add an entry

1. Click **Add entry**.
2. On the tab **File hash**, paste a SHA-256, SHA-1, or MD5. Check it: Gantry does not notice if a digit is missing.
3. For something else, choose **IOC tag**, and enter the **Kind of tag** (such as `network.static.domain`, `network.static.ip`, or `network.static.uri`) and the **Value**. The kind has to be spelled as the services write it.
4. Enter a **Reason**, such as a case number.
5. Click **Add to Badlist** or **Add to Safelist**.

If the entry exists already, your reason is added to it, and it is turned on again.

An entry counts for files that are analysed from then on. For an earlier file, submit it again with **Scan again, even if the result is known**.

## Turn off or remove an entry

The switch turns an entry off and keeps it. The bin removes it after a question.

The page shows the newest 100 entries, and the filter only looks at those. For older ones, use [Search](search.md).

## API

- `GET /api/v4/badlist`, `/{id}`: any signed-in user, within their clearance
- `POST /api/v4/badlist`, `PUT /api/v4/badlist/enable/{id}`, `DELETE /api/v4/badlist/{id}`: administrators
- The same with `safelist`
