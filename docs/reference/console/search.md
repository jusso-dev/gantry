# Search

> Route: `/search` (optional `?q=<query>&index=<index>`) · Source: `frontend/src/pages/SearchPage.tsx` · Access: any signed-in user, within their clearance

## Purpose and access

Look for anything that Gantry has stored: submissions, files, results, alerts, signatures, heuristics, lists, and workflows. Everybody finds only what their clearance covers.

The field at the top of every page leads here, and `/` puts the cursor in it.

## Search

1. Enter words, a hash, or a [query](#query-syntax), and press **Enter**.
2. Choose where to search with the tabs: **All**, **Submissions**, **Files**, **Results**, **Alerts**, **Signatures**, **Heuristics**, **Badlist**, **Safelist**, or **Workflows**.
3. Click a result to open it.

The question mark in the field shows examples. A click on one runs it.

What you look for and the tab are in the address, so you can send somebody a link to the same search, or keep it as a bookmark. To act on alerts that match a query by itself, make a [workflow](workflows.md).

At most 40 results are shown. Make the query narrower to find the rest.

| Result | Opens |
| --- | --- |
| A submission or an alert | The submission |
| A file or a result | [Submissions](submissions.md) with this file |
| A signature, heuristic, list entry, or workflow | The page that has them all |

## What each tab searches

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

## Messages

| Message | Meaning |
| --- | --- |
| `unexpected token at position <n>: …` | The query has a mistake at this place |
| `query exceeds maximum length of 4096 bytes`, `query exceeds maximum token count of 256` | Make the query shorter |

## API

- `GET /api/v4/search/{index}/?query=&offset=&rows=&sort=`: search one index, or `all` (auth: any signed-in user; `rows` default 25, capped at 500; `q` is an alias of `query`; `sort` is not available on `all`).
- `GET /api/v4/search/fields/`: field list per index (auth: any signed-in user).
