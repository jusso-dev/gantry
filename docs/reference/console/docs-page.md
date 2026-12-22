# Knowledge Centre (in-app documentation)

> Routes: `/docs`, `/docs/:slug` · Source: `frontend/src/pages/DocsPage.tsx`, content in `frontend/src/docs/docsData.ts` · Access: public (works signed in or out)

## Purpose and access

The Knowledge Centre is the built-in documentation, bundled with the console. It works without a session, so it can be opened from the sign-in page (**Documentation →**), the nav rail (**System → Documentation**) or the top bar (**Docs**). It does not call the API, apart from the session check that every page load makes.

All content is static. Pages, headings, steps, tables and code blocks come from `docsData.ts`, so they change only when the console is rebuilt.

## Layout

### Top bar

1. **Toggle documentation menu** button (small screens only).
2. Logo, **Gantry** and **/ Docs**, linked to `/docs`.
3. Search field. Placeholder: `Search docs (CDR, MDE, quarantine, ICAP, TOTP…)`. A **Clear search** (X) button appears once you type.
4. Theme toggle.
5. A button to `/`, labelled **Open console** when signed in or **Sign in** when not.

### Left sidebar

Heading **Documentation**. Pages are grouped and listed in this order (`docsData.ts`):

| Group | Page title | Slug |
| --- | --- | --- |
| **Start here** | What is Gantry? | `overview` |
| | Positioning, integrations & assurance | `positioning` |
| | How Gantry works | `how-it-works` |
| **How-to guides** | Clean an untrusted file (CDR) | `clean-a-file` |
| | Scan & investigate a suspicious file | `investigate-malware` |
| | Use Gatekeeper, DLP & SBOM checks | `gatekeeper-dlp-sbom` |
| | Cross-domain transfers & external dropboxes | `cross-domain-transfers` |
| **Administration & integrations** | Admin & deployment runbook | `admin-deployment` |
| | Microsoft Defender (MDE), ICAP, API & MCP | `mde-and-integrations` |
| **Reference** | Glossary & shortcuts | `glossary` |

The current page is highlighted. On small screens the sidebar is a drawer, closed with **Close menu** (X), the backdrop, or by choosing a page.

### Reading column

- Group name, page title, an optional primary action button (e.g. **Open Submit**), and a summary.
- Sections, each with a heading and an anchor `id`. A section can contain:
  - paragraphs (text in backticks is shown as inline code);
  - a diagram: *architecture*, four cards each with an **Open →** link, or *verdict scale*, the five score tiers;
  - a callout (normal, or a warning style);
  - bullets;
  - numbered steps with an optional `<label> →` link and code block;
  - a table with an optional **Action** column of links;
  - a code block.
- Pagination: **Previous** / **Next** links with the neighbouring page titles.

### Right sidebar

**On this page**: links to each section anchor. Shown on extra-large screens only (`xl`).

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect |
| --- | --- | --- | --- | --- |
| Sidebar page links | links | first page (`overview`) | — | Opens `/docs/<slug>`, scrolls to the top, closes the mobile drawer. |
| Unknown slug | URL | — | No error | Shows the first page (**What is Gantry?**) while keeping the unknown slug in the URL (`docsData.ts:844-847`). |
| Search field | text | empty | Fewer than 2 characters: no results | Searches all pages in the browser, ignoring case. Matches page titles and summaries, and section headings, paragraphs, bullets, step titles and bodies, table cells, callouts and code. Shows up to 8 hits, each with the page title, `· <section heading>`, and a snippet. |
| Search hit | button | — | — | Opens the page, clears the search, then scrolls smoothly to the section (after 60 ms). |
| **Clear search** | button | — | — | Empties the field. |
| Theme toggle | button | — | — | Same as the console toggle; shared `localStorage` setting. |
| **Open console** / **Sign in** | link | — | — | Goes to `/`, which shows the console or the sign-in page. |
| Primary action button | link | per page | — | Opens a console route, e.g. `/submit`. |
| Step / table / diagram links | links | — | — | Open console routes. |
| **Copy** (code blocks) | button | — | Clipboard errors are ignored (e.g. on plain-HTTP pages where the browser blocks clipboard access) | Copies the block. Shows **Copied** for 1.6 s. |
| **Previous** / **Next** | links | — | Hidden at the ends | Neighbouring page. |
| **On this page** links | anchors | — | — | Jump to a section. |

Links into the console go through the sign-in page when you are signed out, and through the admin guard for `/admin/users`.

## User flows

### Find a topic

1. Type at least two characters in the search field, e.g. `TOTP`.
2. Click a hit.
   - Success: the page opens and scrolls to the matching section.
   - No hits: no dropdown appears.

### Follow a how-to into the console

1. Open a how-to page, e.g. **Scan & investigate a suspicious file**.
2. Click a step link or the primary action, e.g. **Open Submit**.
   - Signed in: the console page opens.
   - Signed out: the sign-in page appears; after sign-in the target page loads.

### Copy a command

1. Click **Copy** on a code block.
   - Success: the label changes to **Copied** for 1.6 s.
   - If the clipboard is blocked, nothing happens. Select the text by hand.

### Read docs before signing in

1. On the sign-in page, click **Documentation →**.
2. Read; then click **Sign in** in the top bar to go back.

## States

| State | What is shown |
| --- | --- |
| Loading | None (static content) |
| Empty search | No dropdown |
| Error | None. Unknown slugs show the first page. |
| Permission denied | Not applicable (public) |

## Related API endpoints

None. The page uses only the session state that `AuthProvider` already loaded (`GET /api/v4/user/whoami/`) to choose between **Open console** and **Sign in**.

## Known content issues

- The **Positioning, integrations & assurance** page's primary action **View System & Sandbox Status** links to `/manage/status` (`docsData.ts:181`). That route does not exist, so the console redirects to Overview. The System status page is `/status`.
