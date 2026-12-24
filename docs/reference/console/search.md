# Search

> Route: `/search` (query string `?q=<query>&index=<index>`; `?query=` is also read) · Source: `frontend/src/pages/SearchPage.tsx` · Access: any signed-in user; results are filtered to the user's classification clearance

## Purpose and access

**Search** runs a Lucene-style query across one Gantry index, or across all of them, and lists the matches with links to the relevant page. Any signed-in user can search. Every index only returns records whose classification the user is cleared for (`routes/search.rs`).

The page can be opened from the global search field in the top bar, or with `/` ([navigation.md](navigation.md)).

## Layout

1. Title **Search**, subtitle "Query submissions, files, alerts, signatures, and lists."
2. Search bar: the query field (placeholder `Lucene query e.g. score:>=500 AND type:executable/*`), a help (`?`) button inside its right edge (tooltip `Lucene syntax cheat-sheet`), and a **Search** button.
3. The **Lucene query cheat-sheet** panel, shown when the help button is toggled on. Its header reads "Click an example to execute".
4. Index tabs: **All**, **Submissions**, **Files**, **Results**, **Alerts**, **Signatures**, **Heuristics**, **Badlist**, **Safelist**, **Workflows**.
5. Two columns:
   - **Facets** sidebar on the left.
   - Results on the right. The header reads `<n> result(s) in <index>` (or **Searching…**) with the current query on the right, followed by the result list.

### Result rows

Each result is a link. The row shows:

- the index name (`submission`, `file`, `alert` …; on **All** this is the index the record came from);
- a compact verdict badge if the record has `max_score` or `score`;
- a title, from the first field present of: `params.description`, `file.name`, `name`, `title_text`, `heur_id`, `sha256`, `sid`, `alert_id`, `id`;
- a classification badge;
- a relative time from `times.submitted`, `reporting_ts`, `created` or `added`;
- a second line with `description`, `sha256`, `sid`, `service_name` or `query`.

Where a row links (`SearchPage.tsx:31-41`):

| Record has | Opens |
| --- | --- |
| `sid` | `/submission/<sid>`. This includes alerts and anything else carrying a SID. |
| `alert_id` and no `sid` | `/alerts?id=<alert_id>` |
| index `signature` | `/manage/signatures`, the list only, not the rule |
| index `heuristic` | `/manage/heuristics` |
| index `badlist` / `safelist` | `/manage/badlist` / `/manage/safelist` |
| index `workflow` | `/manage/workflows` |
| anything else (files, results without `sid`) | `/submissions` |

At most 40 results are shown. There is no paging and no sort control.

### Facets

Only the **All** tab returns facets from the server: a facet named `index` with the number of matches in each index. Each facet shows up to 8 values with counts. Other tabs show "No facet aggregations for this query. Try filtering by index tab or Lucene field."

Clicking a facet value adds `<facet>:"<value>"` to the query (joined with `AND`) and runs it. On **All**, clicking `index` → `alert` produces `index:"alert"`. `index` is not a column in any index, so the clause compiles to a substring test on the stored JSON property `$.index` (`query.rs:855`). No stored record type has that property, so a facet click on **All** returns no results and does not switch index. Use the index tabs instead.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Query field | text | From `?q=` or `?query=`, else empty (meaning `*`) | Over 4096 bytes: `query exceeds maximum length of 4096 bytes`. Over 256 tokens: `query exceeds maximum token count of 256`. Syntax errors, e.g. `unexpected token at position <n>: …`, `expected 'TO' in range query for '<field>', got …`. All appear as an error toast. | — |
| **Search** / **Enter** | submit | — | — | Sets the active query (blank becomes `*`), writes `?q=&index=` to the URL, and calls `GET /api/v4/search/<index>/?query=<q>&rows=40&offset=0`. |
| Help (`?`) button | toggle | closed | — | Shows or hides the cheat-sheet. |
| Cheat-sheet examples | buttons | `score:>=500`, `type:executable/*`, `labels:ransomware`, `service_name:YaraScanner AND score:>100`, `sha256:e3b0c442*` | — | Puts the example in the field and runs it **without updating the URL**. |
| Index tabs | tabs | From `?index=`, else **All** | Unknown index in the URL: `unknown search index: "<name>"` | Switches index and re-runs the current query. |
| Facet values | buttons | — | — | Adds `AND <facet>:"<value>"` and runs the query. |
| Result rows | links | — | — | See the routing table. |

### What each tab searches

| Tab | Index | Default order |
| --- | --- | --- |
| **All** | Submissions, files, alerts, signatures, heuristics, badlist, safelist, workflows, in that order. **Results are not included.** | Each index's default order, then concatenated. The first 40 rows of the combined list are shown, so usually only submissions appear. |
| **Submissions** | `submission` | `created DESC` |
| **Files** | `file` | `seen_last DESC` |
| **Results** | `result` | `created DESC` |
| **Alerts** | `alert` | `reporting_ts DESC` |
| **Signatures** | `signature` | `last_modified DESC` |
| **Heuristics** | `heuristic` | `heur_id ASC` |
| **Badlist** | `badlist` | `updated DESC` |
| **Safelist** | `safelist` | `updated DESC` |
| **Workflows** | `workflow` | `last_edit DESC` |

On **All**, an index in which the query makes no sense, for example because the field is a number there, is left out. If that is so for all of them, the message is shown. The total is the sum of the per-index totals.

## Query syntax

Parsed by `crates/gantry-store/src/query.rs` and compiled to parameterised SQL.

| Syntax | Meaning |
| --- | --- |
| `word` | Case-insensitive substring match anywhere in the stored record (the JSON `data` column). |
| `"two words"` | Phrase as a substring. |
| `*` or `*:*` or blank | Match everything. |
| `field:value` | Exact case-insensitive match on keyword fields; substring on text fields (see below). |
| `field:val*`, `field:v?l` | Wildcards: `*` is any run of characters, `?` is one character. |
| `field:>=500`, `>`, `<`, `<=` | Comparison. |
| `field:[a TO b]`, `field:{a TO b}`, `field:[a TO *]` | Inclusive `[ ]` or exclusive `{ }` range; `*` leaves an end open. |
| `created:2026-12-24`, `created:[2026-12-01 TO 2026-12-24]`, `created:>now-7d` | Dates, in UTC. A day means all of it, so this range includes the 24th. `now` can be moved by `h`, `d`, `w`, `M` (months), and `y`. |
| `_exists_:field` | Field is present and not empty. |
| `AND`, `OR`, `NOT`, `-term`, `( … )` | Boolean logic. Adjacent clauses with no operator are joined with `AND`. Keywords are case-insensitive. |
| `dotted.path:value` on a field not in the tables below | Falls back to the stored JSON at that path. Dotted alphanumeric paths only, e.g. `al.yara:*`, `params.submitter:alice`. Equality on such a path is a **substring** match. |

### Searchable fields

Fields with dedicated columns (`crates/gantry-store/src/datastore.rs:277-930`). Aliases are separated by `/`. Types: K = exact keyword, S = substring, N = number, D = date (ISO-8601), B = boolean, T = label list.

| Index | Fields |
| --- | --- |
| Submissions | `sid`/`id` K, `state` K, `max_score`/`score` N, `verdict` K, `classification` K, `owner`/`submitter`/`params.submitter` K, `description`/`params.description` S, `created`/`submitted`/`times.submitted` D, `completed`/`times.completed` D, `expiry_ts` D, `file_count` N |
| Files | `sha256`/`id` K, `sha1` K, `md5` K, `ssdeep` S, `type`/`file_type` K, `size` N, `entropy` N, `classification` K, `seen_first`/`seen.first` D, `seen_last`/`seen.last` D, `seen_count`/`seen.count` N, `expiry_ts` D |
| Results | `key`/`id` K, `sha256` K, `service_name`/`service`/`response.service_name` K, `service_version`/`version` K, `score`/`result.score` N, `classification` K, `created` D, `expiry_ts` D |
| Alerts | `alert_id`/`id` K, `sid` K, `sha256`/`file.sha256` K, `score`/`al.score` N, `verdict` K, `priority` K, `status` K, `owner` K, `classification` K, `reporting_ts` D, `ts` D, `expiry_ts` D, `labels`/`label`/`labels_text` T |
| Workflows | `workflow_id`/`id` K, `name` S, `enabled` B, `priority` K, `status` K, `classification` K, `hit_count` N, `last_edit` D |
| Heuristics | `heur_id`/`id` K, `service_name`/`service` K, `name` S, `score` N, `classification` K |
| Signatures | `id` K, `signature_id` K, `name` S, `source` K, `sig_type`/`type` K, `status` K, `classification` K, `last_modified` D |
| Badlist | `id` K, `entry_type`/`type` K, `hash_sha256`/`sha256`/`hashes.sha256` K, `hash_sha1`/`sha1` K, `hash_md5`/`md5` K, `tag_type`/`tag.type` K, `tag_value`/`tag.value` S, `enabled` B, `classification` K, `updated` D, `expiry_ts` D |
| Safelist | As Badlist, plus `sig_name`/`signature.name` K |

`GET /api/v4/search/fields/` returns this list as JSON.

On the **All** tab a field query runs against every index, using each index's own meaning of that field. For example, `type:` means file type in Files but entry type in Badlist.

## User flows

### Run a search

1. Open **Search** from the nav, or press `/` and type in the top bar.
2. Enter a query and press **Enter** or click **Search**.
   - Success: `<n> result(s) in <index>` and the list.
   - No matches: "No results matched `<query>`."
   - Syntax error: error toast; the previous results stay.
3. Click a result to open it.

### Narrow to one index

1. Run a query on **All**.
2. Read the `index` facet to see where matches are.
3. Click the matching tab (e.g. **Alerts**). The same query runs against that index only.

### Use the cheat-sheet

1. Click the `?` button in the query field.
2. Click an example. It runs at once and the panel closes. The URL is not updated, so copying the URL at this point will not reproduce the result; run **Search** once to update it.

### Share or bookmark a search

1. Run a query with **Search** or a facet click.
2. Copy the address bar, e.g. `/search?q=max_score%3A%3E%3D500&index=submission`.
   - Opening it later runs the same search.

### "Save and run a search"

Search has no saved-search feature. Bookmark the URL instead. To act on alerts that match a query automatically, create a workflow ([workflows.md](workflows.md)).

## States

| State | What is shown |
| --- | --- |
| Loading | Header reads **Searching…**; list area shows a spinner and **Executing query…** |
| Empty | "No results matched `<query>`." |
| No facets | "No facet aggregations for this query. Try filtering by index tab or Lucene field." |
| Error | Toast with the server message, or `Search failed` |
| Permission denied | Records above the user's clearance are left out silently |

## Related API endpoints

- `GET /api/v4/search/{index}/?query=&offset=&rows=&sort=`: search one index, or `all` (auth: any signed-in user; `rows` default 25, capped at 500; `q` is an alias of `query`; `sort` is not available on `all`).
- `GET /api/v4/search/fields/`: field list per index (auth: any signed-in user).
