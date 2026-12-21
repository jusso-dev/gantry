# Heuristics

> Route: `/manage/heuristics` · Source: `frontend/src/pages/HeuristicsPage.tsx` · Access: any signed-in user (read-only)

## Purpose and access

**Detection heuristics** is a read-only catalogue of the scoring rules that analysis services can raise: each heuristic's ID, owning service, description, score, score cap, MITRE ATT&CK mappings and hit count. Services register their heuristics when they register, so the list reflects the installed and registered services.

Any signed-in user can view it. Records are filtered to the user's clearance. The page has no create, edit or delete controls, and the API has no write endpoints for heuristics.

## Layout

### Header

Title **Detection heuristics**, subtitle "Scoring rules, caps, ATT&CK mappings, and hit counts.", and a **Refresh** button.

### Filter

A text field with placeholder `Filter by heuristic ID, service, ATT&CK ID, or description…`.

The filter is applied twice (`HeuristicsPage.tsx:14-40`):

1. Each keystroke reloads from the server with the text as a Lucene query.
2. The returned rows are then filtered in the browser. A row is kept only if the text appears, ignoring case, in the heuristic ID, name, service name, description or an ATT&CK ID.

Because of the second step, field queries such as `score:>=500` or `service:YaraScanner` return results from the server but are then hidden, since the literal text `score:>=500` does not appear in any of those fields. **Use plain text only in this filter.** For field queries, use **Search → Heuristics** ([search.md](search.md)).

### Table

At most 200 rows, in heuristic ID order (`heur_id ASC`). There is no paging and no sort control.

| Column | Content |
| --- | --- |
| **ID** | `heur_id` |
| **Service** | `service_name`, or the part of the ID before the first `.` |
| **Name & description** | Name, with the description below |
| **Score** | Score pill, coloured by verdict tier |
| **Max** | `max_score` (cap on the total this heuristic can contribute), or `—` |
| **ATT&CK** | One chip per ATT&CK technique ID, or `—` |
| **Hits** | `stats.count`, or `0` |

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| **Refresh** | button | — | Toast `Failed to load heuristics` or the server message | `GET /api/v4/heuristic/?query=<filter>&rows=200` |
| Filter | text | empty | Bad Lucene syntax: error toast on that keystroke | Server reload, then browser filter (see above). |

## User flows

### Look up what a heuristic means

1. Type part of its ID (e.g. `YARA`), service name or description in the filter.
2. Read the **Name & description**, **Score** and **Max** columns.
   - No matches: "No heuristics registered or matching filter."

### Find heuristics for an ATT&CK technique

1. Type the technique ID, e.g. `T1059`, in the filter.
   - Rows whose **ATT&CK** column contains that ID are shown.

### See which heuristics fire most

1. Scan the **Hits** column. The console has no sort control. Hit count is not a sortable index field either: the API's `sort=` parameter accepts only `heur_id`, `service_name`, `name`, `score` and `classification` for heuristics.

## States

| State | What is shown |
| --- | --- |
| Loading | **Refresh** icon spins |
| Empty | "No heuristics registered or matching filter." |
| Error | Toast with the message or `Failed to load heuristics` |
| Permission denied | Not applicable; out-of-clearance rows are left out |

## Related API endpoints

- `GET /api/v4/heuristic/`: list (auth: any signed-in user; `query`/`q`, `offset`, `rows` default 100 and maximum 500, `sort`).
- `GET /api/v4/heuristic/{id}/`: one heuristic (auth: any signed-in user cleared for it).
