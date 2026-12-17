# Gantry Research Specification 05: Frontend UI (`assemblyline-ui-frontend`)

> **Upstream Baseline:** `CybercentreCanada/assemblyline-ui-frontend` v4.1.0 (commit `87a9889`, ~39,107 LOC across 258 TypeScript/JavaScript source files).  
> **Target System:** `gantry/frontend/` — standalone React + TypeScript + Tailwind CSS SPA talking to `gantry-server` (Axum REST API v4 + native WebSockets).

---

## 1. Complete Directory & Route Inventory

### 1.1 Tech Stack & Dependencies (`package.json`)

Upstream `assemblyline-ui-frontend` is a Create React App (`react-scripts` 4.0.3) + React 17 + Material-UI v4 (`@material-ui/core` 4.12.3, `@material-ui/lab`) application:

| Category | Upstream Package(s) | Purpose | Gantry Replacement |
| :--- | :--- | :--- | :--- |
| Build / Tooling | `react-scripts` 4.0.3, `typescript` 4.4.3 | CRA Webpack build | **Vite 6** + **TypeScript 5** (strict) |
| UI / Styling | `@material-ui/core` 4.12, `@material-ui/lab`, `@material-ui/icons`, `react-icons`, `clsx`, `material-ui-chip-input` | MUI v4 JSS components & icons | **Tailwind CSS v4** + headless primitives + **`lucide-react`** |
| Routing | `react-router-dom` 5.3.0 | SPA `<Switch>` routing | **React Router v7** (or v6.28+) |
| Realtime | `socket.io-client` 4.2.0 | `/live_submission` and `/status` Socket.IO namespaces | **Native `WebSocket`** (`useWebSocket` hook -> Axum WS) |
| Upload | `@flowjs/flow.js` 2.14.1, `react-dropzone` 11.4.0 | Chunked file upload + drag-and-drop | Native HTML5 drag-drop + `fetch` multipart/chunked upload (`ReadableStream`/slice) |
| Data Viz | `chart.js` 3.5.1, `react-chartjs-2`, `d3-scale`, `d3-shape` | 30-day histograms, arc gauges, verdict gauges, entropy colormaps | Lightweight custom SVG components (zero Chart.js/D3 runtime bloat) |
| Code / JSON / MD | `@monaco-editor/react`, `react-json-view`, `react-markdown` | Tag safelist YAML/diff editor, JSON section tree, ToS markdown | Custom collapsible JSON tree, lightweight markdown renderer, lazy-loaded code/diff editor |
| Dates / i18n / Toast | `moment`, `react-moment`, `date-fns`, `i18next`, `react-i18next`, `notistack` | Timestamps, EN/FR i18n, snackbar notifications | Native `Intl.DateTimeFormat` / `Intl.RelativeTimeFormat`, lightweight toast store |
| Crypto / Binary | `cbor.js`, `md5`, `node-forge`, `selfsigned` | WebAuthn CBOR decoding (`helpers/cbor.js`), misc helpers | Browser WebCrypto API (`crypto.subtle`) |

### 1.2 Complete Source Directory Inventory (`src/`)

> **Architectural note on v4.1.0 layout:** Unlike later AL 4.2+ refactors, v4.1.0 has no standalone `src/components/providers/` or `src/components/models/` directories. Context providers live in `src/commons/components/*` and `src/components/visual/{DrawerProvider,HighlightProvider}.tsx`, and TypeScript domain models are colocated inside hooks (`useMyUser.tsx`, `useAlerts.ts`), routes (`service_detail.tsx`, `signature_detail.tsx`, `safelist_detail.tsx`, `workflow_detail.tsx`), and visual components (`FileDetail.tsx`, `ResultCard.tsx`, `result_section.tsx`, `SearchResult/*.tsx`).

| Directory | Files | Responsibility |
| :--- | :--- | :--- |
| `src/` | `index.tsx`, `index.css`, `i18n.ts`, `setupTests.ts`, `react-app-env.d.ts` | Entry point, i18next initialization (`en`/`fr`), global print styles |
| `src/components/app/` | `app.tsx` | Provider composition tree (`AppContextProvider` -> `BrowserRouter` -> `UserProvider` -> `SiteMapProvider` -> `HighlightProvider` -> `DrawerProvider` -> `AppLayoutProvider` -> `MyApp`), `/api/v4/user/whoami/` bootstrap state machine (`load` / `locked` / `login` / `tos` / `routes`) |
| `src/components/hooks/` | `useALContext.tsx`, `useMyAPI.tsx`, `useMyUser.tsx`, `useMyLayout.tsx`, `useMySitemap.tsx`, `useDrawer.tsx`, `useHighlighter.tsx`, `useMySnackbar.tsx` | Core application hooks: authenticated user & system config context, API envelope fetch wrapper, left-nav/top-nav menu config, breadcrumb sitemap, right-drawer control, cross-component tag/heuristic highlighter, snackbar toasts |
| `src/components/layout/` | `linkgrid.tsx`, `serviceTree.tsx`, `serviceSpec.tsx` | Hub card grid (used by `/admin`, `/manage`, `/help`), hierarchical category->service checkbox tree, dynamic per-service parameter form renderer |
| `src/components/routes/` | `routes.tsx`, `submit.tsx`, `submissions.tsx`, `search.tsx`, `dashboard.tsx`, `account.tsx`, `user.tsx`, `settings.tsx`, `admin.tsx`, `manage.tsx`, `help.tsx`, `authorize.tsx`, `login.tsx`, `logout.tsx`, `locked.tsx`, `loading.tsx`, `tos.tsx`, `403.tsx`, `404.tsx`, `404_dl.tsx`, `alert.tsx` *(unused)*, `under_construction.tsx` *(unused)* | Top-level route table and root pages |
| `src/components/routes/submission/` | `detail.tsx`, `report.tsx`, `detail/{attack,errors,file_tree,heuristics,info,meta,tags}.tsx` | Interactive submission detail (live & completed), executive printable report, collapsible summary sections & interactive file tree |
| `src/components/routes/file/` | `detail.tsx`, `viewer.tsx` | Standalone file detail route wrapper, 3-tab ASCII/Strings/Hex viewer |
| `src/components/routes/alerts/` | `alerts.tsx`, `alert-details.tsx`, `alert-list-item.tsx`, `alert-list-item-actions.tsx`, `alert-actions-menu.tsx`, `alert-card.tsx`, `alert-priority.tsx`, `alert-status.tsx`, `alerts-filters.tsx`, `alerts-filters-favorites.tsx`, `alerts-filters-selected.tsx`, `alerts-workflow-actions.tsx`, `legacy-alert.tsx`, `hooks/{useAlerts.ts,useFavorites.tsx,usePromiseAPI.tsx}` | Infinite-scroll grouped/ungrouped alert queue, alert triage detail drawer, SpeedDial actions, filters/favorites/batch workflow drawers |
| `src/components/routes/manage/` | `heuristics.tsx`, `heuristic_detail.tsx`, `signatures.tsx`, `signature_detail.tsx`, `signature_sources.tsx`, `safelist.tsx`, `safelist_detail.tsx`, `workflows.tsx`, `workflow_detail.tsx` | Detection & automation management CRUD + 30-day hit statistics |
| `src/components/routes/admin/` | `services.tsx`, `service_detail.tsx`, `service_detail/{general,container,container_card,container_dialog,updater,source_dialog,parameters,multi_type_param,multi_type_config}.tsx`, `users.tsx`, `error_viewer.tsx`, `site_map.tsx`, `tag_safelist.tsx` | Admin service lifecycle & config, user directory & creation drawer, error viewer, API sitemap, Monaco YAML tag safelist editor |
| `src/components/routes/user/` | `api_keys.tsx`, `apps.tsx`, `otp.tsx`, `disable_otp.tsx`, `token.tsx` | Drawers inside `User` (`/account` & `/admin/users/:id`): API key management, OAuth apps, 2FA TOTP, WebAuthn security tokens |
| `src/components/routes/login/` | `userpass.tsx`, `oauth.tsx`, `otp.tsx`, `sectoken.tsx`, `signup.tsx`, `reset.tsx` | Auth flows: username/password, OAuth callback confirmation, TOTP challenge, WebAuthn challenge, self-signup, password reset |
| `src/components/routes/help/` | `api.tsx`, `classification.tsx`, `configuration.tsx`, `search.tsx`, `services.tsx` | Self-documenting API explorer, classification guide, system constants/config viewer, Lucene search cheat-sheet with live index field tables, service catalog cards |
| `src/components/routes/statistics/` | `heuristics.tsx`, `signatures.tsx` | *(Unmounted in `routes.tsx` in v4.1.0; stats folded into `manage/*_detail.tsx`)* |
| `src/components/visual/` | `FileDetail.tsx`, `FileDetail/{ident,frequency,metadata,childrens,parents,attacks,heuristics,tags,results,emptys,errors}.tsx`, `ResultCard.tsx`, `ResultCard/{result_section,extracted,extracted_file,supplementary}.tsx`, `SearchBar/{search-bar,search-textfield,search-query,simple-search-query}.tsx`, `SearchResult/{alerts,errors,files,heuristics,results,safelist,service,signatures,submissions,users,workflow}.tsx`, `Classification.tsx`, `Verdict.tsx`, `TextVerdict.tsx`, `VerdictBar.tsx`, `VerdictGauge.tsx`, `ArcGauge.tsx`, `Histogram.tsx`, `Tag.tsx`, `Heuristic.tsx`, `Attack.tsx`, `SectionHighlight.tsx`, `FileDropper.tsx`, `DrawerProvider.tsx`, `HighlightProvider.tsx`, `NotificationArea.tsx`, `DivTable.tsx`, `Table/enhanced_table.tsx`, `SearchPager.tsx`, `SearchResultCount.tsx`, `CustomChip.tsx`, `ChipList.tsx`, `ConfirmationDialog.tsx`, `InputDialog.tsx`, `ErrorCard.tsx`, `SignatureStatus.tsx`, `SubmissionState.tsx`, `ExtendedScan.tsx`, `InformativeAlert.tsx`, `TextDivider.tsx`, `TitleKey.tsx`, `Empty.tsx` | All reusable domain-specific visual widgets, result renderers, search tables, dialogs, and badges |
| `src/helpers/` | `classificationParser.ts`, `utils.ts`, `errors.js`, `xsrf.tsx`, `uuid.js`, `cbor.js`, `toArrayBuffer.tsx` | Classification parser/normalizer/rule-engine, `scoreToVerdict`, `bytesToSize`, error key parsing, XSRF cookie reader, UUIDv4, CBOR/ArrayBuffer for WebAuthn |
| `src/commons/` | `components/{app,hooks,layout,sitemap,user}/*`, `addons/elements/{carousel,layout,lists,mui,search,toc,utils}/*` | Shared CCCS template UI shell: theme provider, left/top nav, breadcrumbs, quick search, user profile menu, keyboard-navigable infinite `SimpleList` / `ListCarousel` / `ListNavigator`, TOC wrapper |
| `src/locales/` | `en/*.json` (39 files), `fr/*.json` (39 files) | Full English & French i18next translation namespaces |

### 1.3 Complete Route Table (`src/components/routes/routes.tsx`)

#### Pre-Route Application Gate (`src/components/app/app.tsx`)
Before `<Routes />` mounts, `MyApp` calls `GET /api/v4/user/whoami/`:
- **Loading (`load`)** -> `<LoadingScreen />`
- **403 (`locked`)** -> `<LockedPage />` (account disabled / pending ToS lockout)
- **401 (`login`)** -> `<LoginScreen />` (caches `loginParams` in `localStorage`)
- **200 + `!agrees_with_tos && configuration.ui.tos` (`tos`)** -> `<Tos />`
- **200 (`routes`)** -> `<Routes />`

#### Mounted Routes (`<Switch>` in `routes.tsx`)

| Route Pattern | Component | Access / Guard | Drawers / Modals Triggered |
| :--- | :--- | :--- | :--- |
| `/` and `/submit` | `Submit` | Authenticated | Classification Picker Dialog; External-Service Warning `ConfirmationDialog` |
| `/submissions` | `Submissions` | Authenticated | — |
| `/submission/:id` | `<Redirect>` | Authenticated | Redirects to `/submission/detail/:id` if `settings.submission_view === 'details'`, else `/submission/report/:id` |
| `/submission/detail/:id` | `SubmissionDetail` | Authenticated | Delete `ConfirmationDialog`; Outstanding Services `Snackbar`; Global Right Drawer (`FileDetail`) |
| `/submission/detail/:id/:fid` | `SubmissionDetail` | Authenticated | Auto-opens Global Right Drawer with `<FileDetail sha256={fid} sid={id} />`; closing drawer navigates back to `/submission/detail/:id` |
| `/submission/report/:id` | `SubmissionReport` | Authenticated | Print-optimized view (`window.print()`); 425 redirects to `/submission/detail/:id` |
| `/file/detail/:id` | `FileFullDetail` | Authenticated | Add-to-Safelist `InputDialog` (from `FileDetail` & `Tag`/`Heuristic` context menus) |
| `/file/viewer/:id` | `FileViewer` | Authenticated | Hash-synced tabs `#ascii`, `#strings`, `#hex` |
| `/alerts` | `Alerts` | Authenticated | Global Right Drawer (`AlertDetails` inside `ListCarousel` + `ListNavigator` + vertical `AlertListItemActions`); Local Right Drawer (`filter` \| `favorites` \| `actions` workflow batch); Take-Ownership `ConfirmationDialog` |
| `/alerts/legacy` | `AlertsLegacy` | Authenticated | Legacy alert redirector |
| `/alerts/:id` | `AlertDetails` | Authenticated | Standalone full-width alert view |
| `/search` | `Search` | Authenticated | Multi-index tabbed search (`#submission`, `#file`, `#result`, `#signature`, `#alert`) |
| `/search/:id` | `Search` | Authenticated | Single-index focused search (`submission`, `file`, `result`, `signature`, `alert`) |
| `/dashboard` | `Dashboard` | Authenticated | Fullscreen realtime Socket.IO `/status` monitor |
| `/manage` | `Manage` | Authenticated | Hub `LinkGrid` to manage sub-routes |
| `/manage/heuristics` | `ManageHeuristics` | Authenticated | Global Right Drawer (`HeuristicDetail`) |
| `/manage/heuristic/:id` | `HeuristicDetail` | Authenticated | Standalone heuristic detail |
| `/manage/signatures` | `ManageSignatures` | Authenticated | Global Right Drawer (`SignatureDetail`) |
| `/manage/signature/:id` | `SignatureDetail` | Authenticated | Change-Status `Dialog`; Delete `ConfirmationDialog` |
| `/manage/signature/:type/:source/:name` | `SignatureDetail` | Authenticated | Resolves signature ID via `/api/v4/search/signature/` then renders `SignatureDetail` |
| `/manage/sources` | `ManageSignatureSources` | `is_admin` or `signature_manager` | Global Right Drawer (`SourceDetail` add/edit); Delete `ConfirmationDialog` |
| `/manage/safelist` | `ManageSafelist` | Authenticated | Global Right Drawer (`SafelistDetail`) |
| `/manage/safelist/:id` | `SafelistDetail` | Authenticated | Enable/Disable/Delete `ConfirmationDialog`s |
| `/manage/workflows` | `ManageWorkflows` | Authenticated | Global Right Drawer (`WorkflowDetail` create/edit) |
| `/manage/workflow/:id` | `WorkflowDetail` | Authenticated | Classification Picker Dialog; Delete `ConfirmationDialog` |
| `/admin` | `Admin` | `is_admin` | Hub `LinkGrid` |
| `/admin/errors` | `AdminErrorViewer` | `is_admin` | Global Right Drawer (`ErrorDetail`) |
| `/admin/services` | `AdminServices` | `is_admin` | Add-Service YAML `Dialog`; Restore-Backup YAML `Dialog` + `ConfirmationDialog`; Global Right Drawer (`Service`) |
| `/admin/services/:svc` | `Service` | `is_admin` | `ContainerDialog`, `SourceDialog`, Delete `ConfirmationDialog` |
| `/admin/sitemap` | `AdminSiteMap` | `is_admin` | — |
| `/admin/tag_safelist` | `AdminTagSafelist` | `is_admin` | Save Diff Confirmation `Dialog` (Monaco `DiffEditor`) |
| `/admin/users` | `AdminUsers` | `is_admin` | Local Right Drawer (Add New User form + Classification Picker) |
| `/admin/users/:id` | `User` | `is_admin` | Local Right Drawer (`name`, `groups`, `api_quota`, `submission_quota`, `change_password`); Delete `ConfirmationDialog` |
| `/account` | `Account` (`User`) | Authenticated | Local Right Drawer (`name`, `groups`, `change_password`, `otp`, `disable_otp`, `token`, `api_key`, `apps`) |
| `/settings` | `Settings` | Authenticated | Local Right Drawer (`ttl`, `view`, `encoding`, `score`); Classification Picker |
| `/help` | `Help` | Authenticated | Hub `LinkGrid` |
| `/help/api` | `HelpApiDoc` | Authenticated | Accordion blueprint/endpoint explorer |
| `/help/classification` | `HelpClassification` | `c12nDef.enforce` | Classification reference |
| `/help/configuration` | `HelpConfiguration` | Authenticated | Tag types, priorities, file-type-to-service map, system config |
| `/help/search` | `HelpSearch` | Authenticated | Lucene docs + TOC + dynamic per-index field tables |
| `/help/services` | `HelpServices` | Authenticated | Card grid of all installed services |
| `/authorize` | `AppRegistration` | Authenticated | OBO OAuth consent backdrop (`client_id`, `redirect_url`, `scope` in `r\|w\|rw`, `server`) |
| `/tos` | `Tos` | `configuration.ui.tos` | Terms of Service Markdown + Accept/Logout |
| `/logout` | `Logout` | Authenticated | Calls `/api/v4/auth/logout/`, redirects `/` |
| `/forbidden` | `ForbiddenPage` (403) | Any | — |
| `/notfound` | `NotFoundPage` (404) | Any | Fallback `<Redirect to="/notfound" />` |

#### Global Shell Overlays (Always Mounted)
- **Global Right Drawer (`DrawerProvider.tsx`):** Responsive width (`xl`: `45vw` persistent; `lg`/`md`: `85%` temporary; `sm`/`xs`: `100%` temporary), sticky close header (`id="drawerTop"`), `zIndex: drawer + 100`.
- **System Notification Area (`NotificationArea.tsx`):** Top-bar bell icon; Popper showing active system message (`severity`, `title`, `message`, `user`), admin Edit `Dialog` (`PUT /api/v4/system/system_message/`) and Delete `ConfirmationDialog` (`DELETE /api/v4/system/system_message/`).
- **Non-Production Watermark (`routes.tsx:134-150`):** Sticky bottom-left badge showing `Assemblyline <version> :: <type>` when `configuration.system.type !== 'production'`.

---

## 2. Key Page UX & Data-Flow Specifications

### 2.1 Submit Page (`src/components/routes/submit.tsx`)

#### Initial Data Load
1. `GET /api/v4/user/settings/{username}/` populates local `settings` state (user's default classification, priority, TTL, flags, `services` category tree, and `service_spec` parameter definitions).
2. Generates a client upload UUID (`generateUUID()`) and initializes a `Flow` instance targeting `/api/v4/ui/flowjs/` (`simultaneousUploads: 4`, `maxChunkRetries: 1`, `chunkRetryInterval: 500`, `permanentErrors: [412, 500, 501]`).

#### Layout & UX Flow
- **Top Banner & System Alert:** Renders app banner SVG; if `configuration.ui.banner` is set, displays localized MUI `<Alert severity={configuration.ui.banner_level}>`.
- **Classification Picker:** When `c12nDef.enforce` is `true`, renders `<Classification format="long" type="picker" />` full-width above the tabs.
- **3-Tab Interface (`TabContext`):**
  1. **Tab 0 — File Upload:**
     - `<FileDropper />` (`react-dropzone`): dashed drop zone displaying scan icon, filename, and byte size.
     - Once a file is selected: optional **"Malicious" hint toggle** (`settings.malicious`, shown only if `configuration.ui.allow_malicious_hinting` is true), primary **"Scan"** button (shows `{uploadProgress}%` while uploading), and secondary **"Cancel"** button (aborts Flow.js upload and resets UUID).
     - Optional Terms of Service notice linking to `/tos`.
  2. **Tab 1 — URL / Hash Submission** *(visible when `configuration.ui.allow_url_submissions` is true)*:
     - Single outlined `<TextField type="url" />` + **"Scan"** button.
     - Extracts trailing filename via regex (`matches[15] || 'file'`), posts `{ name, url, ui_params: settings }` to `POST /api/v4/submit/`.
     - *Gantry enhancement:* Support auto-detecting MD5 (32 hex), SHA1 (40 hex), or SHA256 (64 hex) pasted into the URL/Hash tab to submit `{ md5|sha1|sha256, ui_params }` to `POST /api/v4/submit/` (which AL v4 `/api/v4/submit/` already supports natively on the backend!).
  3. **Tab 2 — Options (2-column responsive grid):**
     - **Left Column — Service Selection Tree (`ServiceTree.tsx`):**
       - Categories sorted alphabetically; each category has a tri-state checkbox (`checked`: `some(selected)`, `indeterminate`: mixed). Toggling category toggles all child services; toggling a service recalculates `cat.selected = every(selected)`.
       - External services display an external-link icon (`is_external: true`).
     - **Right Column — Submission Parameters:**
       - `description` (text input)
       - `priority` (select: `500` Low, `1000` Medium, `1500` High)
       - 5 boolean checkboxes:
         - `ignore_filtering` (Bypass filtering services)
         - `ignore_cache` (Ignore cached results)
         - `ignore_dynamic_recursion_prevention` (Allow dynamic analysis on children of dynamic services)
         - `profile` (Collect profiling/timing telemetry)
         - `deep_scan` (Deep analysis mode)
       - `ttl` (Days-to-Live number input, bounded `min: max_dtl ? 1 : 0`, `max: max_dtl || 365`)
     - **Right Column (below params) — Service Specific Parameters (`ServiceSpec.tsx`):**
       - Only renders services that are currently selected in `ServiceTree` and have `service_spec` entries.
       - Parameter widget types: `bool` -> Checkbox, `list` -> Select dropdown, `int` -> Number TextField, `str` -> Text TextField.
       - Parameters with `hide: true` are collapsed behind a `"..."` (`MoreHorizIcon`) reveal button per service.

#### External Service Confirmation Gate & Submission Handshake
1. Clicking Scan runs `validateServiceSelection('file' | 'url')`: scans `settings.services` for any `srv.selected && srv.is_external`.
2. If any external service is selected, opens `ConfirmationDialog`:
   - **Accept:** proceeds with external services enabled.
   - **Cancel/Close (`cleanupServiceSelection`):** unchecks all `is_external` services, recalculates category states, and proceeds without them.
3. **File Flow:**
   - Uploads chunks via Flow.js (`POST /api/v4/ui/flowjs/`) with unique ID `${uuid}_${file.size}_${sanitizedPath}`.
   - On `complete`, calls `POST /api/v4/ui/start/${uuid}/` with `{ ...settings, filename: file.path }`.
   - On `200`, shows toast with `sid` and navigates to `/submission/detail/${sid}` after 500ms.
4. **URL/Hash Flow:** `POST /api/v4/submit/` -> on `200`, navigates to `/submission/detail/${sid}`.

---

### 2.2 Submissions List, Submission Detail, Report, File Detail & File Viewer

#### A. Submissions List (`src/components/routes/submissions.tsx` & `SearchResult/submissions.tsx`)
- **API:** `POST /api/v4/search/submission/` with `{ query: '*', rows: 25, offset: 0, sort }`.
- **Sticky SearchBar:** Lucene autocomplete from `indexes.submission` + `DEFAULT_SUGGESTION`.
- **3 Quick-Filter Buttons:**
  1. My Submissions -> `params.submitter:"{username}"`
  2. Completed -> `state:completed`
  3. Malicious -> `max_score:>=1000` *(Gantry: update to match Gantry's malicious threshold `>=500` or configurable)*
- **Table Columns (`SubmissionsTable`):**
  - `times.submitted` (relative time + ISO tooltip, sortable)
  - `max_score` (`<Verdict score={...} fullWidth />`, sortable)
  - `params.description` (truncated to 150 chars)
  - `params.submitter` (sortable)
  - `file_count` (sortable)
  - `classification` (if enforced, short text, sortable)
  - `error_count` / `state` (`<SubmissionState />`: red X if `error_count > 0`, primary check if `completed`, clock icon if `submitted`)
- **Row Navigation:** Completed submissions link to `/submission/{id}` (which redirects to detail or report per user preference); in-progress submissions link directly to `/submission/detail/{id}`.

#### B. Submission Detail (`src/components/routes/submission/detail.tsx`)
- **Header & Actions:**
  - Full-width classification pill (`size="tiny"`), page title + `sid`, and live progress bar (`PlayCircleOutlineIcon` + `<LinearProgress />`) while `socket` is active.
  - Action icon buttons: **Delete** (`DELETE /api/v4/submission/{sid}/` with confirmation), **Download Bundle** (`/api/v4/bundle/{sid}/?XSRF_TOKEN=...`), **Resubmit** (`GET /api/v4/submit/resubmit/{sid}/` -> navigates to new `sid`), **Report View** (`/submission/report/{sid}`).
  - **Verdict Voting Widget:** `<VerdictBar verdicts={submission.verdict} />` (164px wide SVG split bar: red left bar for `malicious.length * 5%`, green right bar for `non_malicious.length * 5%`, center divider) with **Malicious** (`BugReportOutlinedIcon`) and **Non-Malicious** (`VerifiedUserOutlinedIcon`) vote buttons calling `PUT /api/v4/submission/verdict/{sid}/{malicious|non_malicious}/`.
- **Collapsible Sections (top to bottom):**
  1. **Information (`detail/info.tsx`):** description, groups, selected services, service_spec overrides, 4 boolean flags (`deep_scan`, `ignore_cache`, `ignore_dynamic_recursion_prevention`, `ignore_filtering`), submitter, `<Verdict score={max_score} />`, DTL/TTL, submitted & completed timestamps.
  2. **Filtered / Partial Warnings:** Displays banner text if `summary.filtered` (classification-hidden results) or `summary.partial` (missing/expired results).
  3. **Metadata (`detail/meta.tsx`):** Key-value grid of `submission.metadata` (hidden if empty).
  4. **ATT&CK Matrix (`detail/attack.tsx`):** Grouped by tactic/category (`cat.replace(/-/g, ' ')`), rendering `<Attack />` chips with `highlight_key="attack_pattern__{attack_id}"`.
  5. **Heuristics (`detail/heuristics.tsx`):** Grouped by verdict level (`malicious`, `suspicious`, `info`, `safe`), rendering `<Heuristic />` chips with `highlight_key="heuristic__{heur_id}"`.
  6. **Tags (`detail/tags.tsx`):** One collapsible section per `tag_group` (`attribution`, `behavior`, `ioc`), sub-grouped by `tag_type`, rendering `<Tag />` chips with `highlight_key="{tag_type}__{value}"`.
  7. **Errors (`detail/errors.tsx`):** Splits `submission.errors` keys into:
     - **Aggregated ("futile") errors** by error code suffix parsed from key (`helpers/errors.js`): `20` (`busy`), `21` (`down`), `12` (`retry`), `10` (`depth`), `11` (`files`) — listed as deduplicated service names per error type.
     - **Listed ("relevant") errors** (`1` `exception`, `30` `preempted`, or unknown): links directly to `/submission/detail/{sid}/{sha256}`.
  8. **Interactive File Tree (`detail/file_tree.tsx`):** Recursive tree indented `theme.spacing(3)` per level. Each node shows `<Verdict score={item.score} mono short /> :: {item.name.join(' | ')} [{item.type}]`.
     - Highlights row background (`#343a44` dark / `#d8e3ea` light) when `isHighlighted(sha256)` is true via `HighlightProvider`!
     - Clicking a node pushes `/submission/detail/{sid}/{sha256}?name={encodeURI(name[0])}`, opening the Global Right Drawer with `<FileDetail />`.

#### C. Cross-Component Bidirectional Highlighting (`HighlightProvider.tsx`)
- Completed summary returns `summary.map: Record<string, string[]>` mapping every `sha256` <-> `heuristic__{id}`, `attack_pattern__{id}`, `{tag.type}__{tag.value}` (and live mode builds `liveTagMap` identically client-side).
- Clicking any `Tag`, `Heuristic`, or `Attack` chip dispatches `CustomEvent('tiggerHighlight', { detail: key })`.
- `HighlightProvider` toggles `key` in `highlighted` Set and expands `relatedHighlighted` using `highlightMap[key]`.
- Immediately highlights: matching chips (turn `primary`), matching rows in `FileTree`, matching `ResultCard` headers, and matching `ResultSection` rows + left gutter bars.

#### D. Live WebSocket Progress Updates (`detail.tsx:549-741`)
When `submission.state !== 'completed'`:
1. Fetches `/api/v4/help/configuration/` (for `submission.tag_types.{attribution,behavior,ioc}` client-side summary grouping).
2. Connects Socket.IO client to namespace `/live_submission`.
3. Calls `GET /api/v4/live/setup_watch_queue/{sid}/` -> receives `{ wq_id }`.
4. Emits `socket.emit('listen', { wq_id, from_start: true })`.
5. Starts a 5-second (`MESSAGE_TIMEOUT = 5000`) interval incrementing `loadTrigger`.
6. **Socket Events Handled:**
   - `start`: triggers an early fetch after 500ms (`incrementLoadTrigger(1)`).
   - `cachekey`: appends result key (`<sha256>.<service>.v<ver>.c<cfg>`) to `liveResultKeys` reducer (deduplicated).
   - `cachekeyerr`: appends error key to `liveErrorKeys` reducer.
   - `error`: shows toast (`dispatcher.not_responding`) and re-calls `setup_watch_queue` to recover.
   - `stop`: waits 2000ms, clears interval & outstanding snackbar, re-fetches `GET /api/v4/submission/{sid}/` which now has `state === 'completed'`, triggering `resetLiveMode()` and fetching final `/summary/{sid}/` and `/tree/{sid}/`.
7. **Batched Hydration Loop (`useEffect` on `loadTrigger`):**
   - Computes diff `newResults = liveResultKeys - processedKeys` and `newErrors = liveErrorKeys - processedKeys`.
   - If non-empty: calls `POST /api/v4/result/multiple_keys/` with `{ result: newResults, error: newErrors }`.
   - Incrementally updates `liveResults`, `updateLiveFileTree()` (reconciling out-of-order extracted children via a temporary `TBD: "Undetermined Parent"` bucket until their parent result arrives), and `updateLiveSummary()` (updating heuristics, ATT&CK matrix, tags, and `highlightMap`).
   - If idle for `OUTSTANDING_TRIGGER_COUNT = 4` ticks (20s), polls `GET /api/v4/live/outstanding_services/{sid}/` and displays a top-right `<Snackbar>` listing pending `{ serviceName: fileCount }` (or error if empty dict = stuck/orphaned submission).

#### E. Executive Submission Report (`src/components/routes/submission/report.tsx`)
- **API:** `GET /api/v4/submission/report/{id}/` (425 Too Early -> warning toast + redirect to `/submission/detail/{id}`).
- **Attribution Banner (`AttributionBanner`):** Score-colored bordered box with large icon (`HelpOutline` info, `VerifiedUser` safe, `MoodBad` suspicious, `BugReport` malicious), verdict title, extracted `attribution.implant` / `attribution.family` / `attribution.actor` rows, and right-aligned `<VerdictGauge />` (100x100px dual-arc D3 donut showing malicious vs non-malicious vote counts).
- **Sections:** General Info + File Info hashes, Metadata, multi-column ATT&CK Matrix, color-coded Heuristics columns (`malicious`, `suspicious`, `info`, `safe`), grouped Tag tables (`attributions`, `behaviors`, `iocs`), and Important Files Tree (`important_files` filter). Includes `@media print` CSS and print-only header/footer classification markings.

#### F. File Detail Panel (`src/components/visual/FileDetail.tsx` & `FileDetail/*`)
- **APIs:**
  - Inside submission context (`sid` provided): `GET` (or `POST` with `{ extra_result_keys }` in live mode) `/api/v4/submission/{sid}/file/{sha256}/`.
  - Standalone (`/file/detail/:id`): `GET /api/v4/file/result/{sha256}/`.
- **Header Actions:**
  1. Related Submissions (`/search/submission?query=files.sha256:{sha256} OR results:{sha256}*`)
  2. Download File (`/api/v4/file/download/{sha256}/?XSRF_TOKEN=...`)
  3. Open File Viewer (`/file/viewer/{sha256}`)
  4. Resubmit for Dynamic Analysis (`GET /api/v4/submit/dynamic/{sha256}/` -> navigates to new `sid`)
  5. Add to Safelist (`InputDialog` for reason -> `PUT /api/v4/safelist/` with `{ type: 'file', hashes, file, sources }`)
  - *Gantry addition:* 6. Add to Badlist (`InputDialog` -> `PUT /api/v4/badlist/`).
- **11 Collapsible Sections:**
  1. `IdentificationSection`: MD5, SHA1, SHA256, SSDEEP, Size (`bytes (human)`), Type, MIME, Magic, Entropy
  2. `FrequencySection`: First seen, Last seen (relative + exact), Seen count
  3. `MetadataSection`: Submission metadata aggregated per level
  4. `ChildrenSection` / `ParentSection`: Clickable links to child/parent file details
  5. `AttackSection`, `HeuristicSection`, `TagSection` (includes `signatures` + `tags`)
  6. `ResultSection`: Non-empty `ResultCard`s sorted alphabetically by `service_name`
  7. `EmptySection`: Collapsed `ResultCard`s where `score === 0 && sections.length === 0 && extracted.length === 0 && supplementary.length === 0`
  8. `ErrorSection`: `ErrorCard`s (red collapsible cards showing service, error type, version, tool version, relative time, `<pre>` stack trace/message)

#### G. ResultCard & All 8 Result Section Body Renderers (`ResultCard.tsx` & `result_section.tsx`)
- **`ResultCard` Behavior:**
  - Auto-expands if `!empty && score >= settings.expand_min_score`.
  - Header bar shows classification (if enforced), bold `service_name`, `<Verdict mono short />`, `service_version`, `service_context`, and in standalone file view an **Alternates Popper** allowing switching between historical service runs (`GET /api/v4/result/{alt.id}/`).
  - Renders nested sections via `section_hierarchy` tree (with legacy flat `section.depth` fallback), followed by `SupplementarySection` (direct download links) and `ExtractedSection` (links to `/submission/detail/{sid}/{sha256}` or `/file/detail/{sha256}` plus viewer icon).
- **`ResultSection` Visual Structure:**
  - Left vertical color bar `<SectionHighlight />` (`0.5rem` wide) colored by section heuristic score (or highlight blue-gray when highlighted).
  - Clickable title row (`auto_collapse` sets initial collapsed state): classification :: verdict badge :: `title_text`.
  - Body renderer switch on `section.body_format`, followed by inline `<Heuristic />`, `<Attack />`, `<Heuristic signature />`, and `<Tag />` chips, then recursive child `ResultSection`s.

**Complete `BODY_FORMAT` Renderer Specification** (verified against both `result_section.tsx:556-575` and `assemblyline-base/assemblyline/odm/models/result.py:7`):

| `body_format` | Expected `section.body` Payload | Upstream Renderer (`result_section.tsx`) | Notes & Gantry Enhancements |
| :--- | :--- | :--- | :--- |
| `TEXT` | `string` | `<div style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>` | Plain text preserving newlines and wrapping long tokens |
| `MEMORY_DUMP` | `string` | `<pre>` with subtle tinted background (`#ffffff05` dark / `#00000005` light), `1px solid divider` border, `pre-wrap` | Monospace code/dump block |
| `KEY_VALUE` | `Record<string, string \| number \| boolean \| string[] \| object>` | 2-column `<table>`: `<TitleKey title={key} />` (converts `snake_case` to Title Case) and value (`Array` joined by `' \| '`, booleans stringified, nested objects `JSON.stringify`) | Clean Tailwind `dl` / grid table |
| `JSON` | `object \| array` | `react-json-view` (collapsed by default, `groupArraysAfterLength={10}`, custom light/dark syntax theme) | Lightweight custom recursive JSON viewer (expand/collapse + copy path/value) |
| `TABLE` | JSON-encoded `string` parsing to `Array<Record<string, any>>` | Sticky-header `<Table size="small">` (`maxHeight: 500px`, striped odd rows). Dynamically collects non-empty column headers across all rows; nested objects render recursively via `<KVBody />`; arrays joined by `' \| '` | Accept both JSON string and parsed array; add horizontal scroll |
| `URL` | `{ url: string; name?: string }` or array of same | Unstyled `<ul>` of clickable `<Link href={item.url}>{item.name \|\| item.url}</Link>` | Render with `rel="noopener noreferrer" target="_blank"` + defang/copy button option for malware URLs |
| `GRAPH_DATA` | `{ type: 'colormap', data: { domain: [min, max], values: number[] } }` | Inline `<svg width="100%" height="70">` with min/max legend swatches and D3 `scaleLinear` color ramp (`#87c6fb` -> `#111920`) bar strip (used e.g. for file entropy maps) | Pure TS linear color interpolation into inline SVG (no D3 dependency) |
| `PROCESS_TREE` | JSON-encoded `string` parsing to `ProcessNode[]` (`{ process_pid, process_name, command_line, signatures: Record<string, number>, children: ProcessNode[] }`) | MUI `<TreeView>` auto-expanding first 2 levels. Each node card displays PID badge, bold `process_name`, `<samp>` `command_line`, signature count + fingerprint tooltip, and card tint (`suspicious` amber / `malicious` red) derived from `scoreToVerdict(sum(signatures))` | Custom recursive Tailwind tree with expand/collapse all + search filter |
| *(AL 4.2+ forward compat)* | `ORDERED_KEY_VALUE`, `MULTI`, `IMAGE`, `TIMELINE`, `DIVIDER`, `MARKDOWN` | Not in v4.1.0 (`INVALID SECTION TYPE` fallback) | Gantry should also support `ORDERED_KEY_VALUE` (`[k,v][]`), `MULTI` (array of `[format, body]`), `IMAGE`, `TIMELINE`, `DIVIDER`, and `MARKDOWN` gracefully with safe JSON/text fallback |

#### H. Tag / Heuristic / Attack Context Menus (`Tag.tsx`, `Heuristic.tsx`, `Attack.tsx`)
All three chip components share a consistent interactive model:
- **Left-click:** Toggles cross-component highlight via `triggerHighlight(highlight_key)` (highlighted chips switch to `primary` color).
- **Right-click (`onContextMenu`):** Anchored context menu at pointer `(clientX, clientY)`:
  - **Copy to clipboard** (`value` / `text`)
  - **Find instances / Related** -> navigates to `/search/result?query=...`:
    - Tag: `result.sections.tags.{type}:"{value}"`
    - Heuristic: `result.sections.heuristic.name:"{text}"`
    - Signature: `result.sections.heuristic.signature.name:"{text}"`
    - ATT&CK: `result.sections.heuristic.attack.pattern:"{text}"`
  - **Toggle highlight**
  - **Safelist** (on `Tag` and `Heuristic` when `signature=true`): opens `InputDialog` -> `PUT /api/v4/safelist/` (`type: 'tag'` or `type: 'signature'`).
  - **Go to Signature** (on `Tag` when `type.startsWith('file.rule.')`): links to `/manage/signature/{type.substring(10)}/{source}/{name}`.
  - *Gantry addition:* **Badlist** menu item on `Tag` -> `PUT /api/v4/badlist/`.

#### I. File Viewer (`src/components/routes/file/viewer.tsx`)
- **Route:** `/file/viewer/:id` with URL hash `#ascii` (default), `#strings`, or `#hex`.
- **Header:** Title + SHA256 + action icons (File Detail `/file/detail/{id}`, Related Submissions, Download `/api/v4/file/download/{id}/`).
- **3 Lazy-Loaded Viewers:**
  - **ASCII:** `GET /api/v4/file/ascii/{sha256}/` -> `<pre>` monospace viewer.
  - **Strings:** `GET /api/v4/file/strings/{sha256}/` -> `<pre>` extracted printable strings.
  - **Hex:** `GET /api/v4/file/hex/{sha256}/` -> `<pre>` with `minWidth: 580px` horizontal-scrollable hex + ASCII dump.
  - Each viewer displays `<LinearProgress />` while loading and `<Alert severity="error">` on failure.

---

### 2.3 Alerts & Workflows (`src/components/routes/alerts/*`, `manage/workflows.tsx`)

#### A. Alerts List & Query Engine (`alerts.tsx`, `useAlerts.ts`, `search-query.ts`)
- **Query Model (`SearchQuery`):**
  - URL params: `q` (Lucene query), `tc` (time constraint: `''`, `24h`, `4d` default, `1w`, `1M`), `group_by` (`''`, `file.md5`, `file.name`, `file.sha256` default, `priority`, `status`), repeated `fq` (filter queries parsed into `status:*`, `priority:*`, `label:*`, or generic `QUERY`), plus internal `rows=50`, `offset`, `tc_start` (pinned on initial load to keep infinite-scroll pagination consistent!).
- **Endpoints Called on Query Change (5 parallel calls):**
  1. Grouped: `GET /api/v4/alert/grouped/{group_by}/?{apiQuery}` or Ungrouped: `GET /api/v4/alert/list/?{apiQuery}`
  2. Facets: `GET /api/v4/alert/statuses/?...`, `/priorities/?...`, `/labels/?...`, `/statistics/?...`
- **Infinite Scroll & Keyboard Navigation:**
  - `SimpleList` loads 50 items per page (`scrollLoadNextThreshold={75}` on `#app-scrollct`) while `countedTotal < total`.
  - Arrow keys / J-K move cursor and automatically update the open `AlertDetails` drawer (`ListNavigator` + `ListCarousel` with swipe support).
- **Row Card (`AlertListItem`):**
  - Row 1: `<AlertPriority />` arrow icon, optional `{group_count}x`, `file.name` | Majority verdict icon (`BugReport` or `VerifiedUser`) + ownership icon (`PersonOutline` owned, `GroupOutline` hint_owner) | Relative `reporting_ts`.
  - Row 2: `<AlertStatus size="tiny" />` | `label` chips + red `al.attrib` chips | Outlined IOC count badges (`Nx AV` warning, `Nx IP` primary, `Nx DOM` success) | `<Verdict score={item.al.score} />`.
- **Per-Item Action Menu (`AlertListItemActions`):**
  - Expanding `SpeedDial` (left-expanding on list rows, down-expanding inside detail drawer):
    1. Vote **Malicious** (`PUT /api/v4/alert/verdict/{alert_id}/malicious/`)
    2. Vote **Non-Malicious** (`PUT /api/v4/alert/verdict/{alert_id}/non_malicious/`)
    3. **Workflow Action** (opens `AlertsWorkflowActions` drawer scoped to `alert_id:{id}` or `{groupBy}:{val}`)
    4. **View Submission** (`/submission/{sid}`)
    5. **Take Ownership** (when `!item.owner`; confirmation dialog -> `GET /api/v4/alert/ownership/batch/?{actionQuery}`)
    6. **Focus Group** (when `item.group_count` present -> opens `/alerts/?` with `group_by=''` and `fq={groupBy}:{val}`)
  - Mutations optimistically update list state (`updateAlert`) and dispatch `CustomEvent('alertUpdate', { detail: { id, changes } })` so an open `AlertDetails` drawer updates instantaneously without refetching.

#### B. Alert Detail Drawer & Page (`alert-details.tsx`)
- Renders inside `DrawerProvider` (from `/alerts`) or standalone at `/alerts/:id` (`GET /api/v4/alert/{id}/`).
- Displays: Classification outlined badge, warning alert if `item.filtered`, Alert ID, Score `<Verdict />`, User Verdict counts + majority icon, Priority chip, Status chip, Labels `ChipList`, Received (`ts`) & Alerted (`reporting_ts`) UTC dates, Alert Type, Owner, File Info (name, type chip, size, MD5/SHA1/SHA256 with clipboard copy icons), Metadata `<pre>` grid, Attributions (error chips), AV Hits (warning chips), Dynamic/Static IPs (primary chips), Dynamic/Static Domains (success chips), ATT&CK Categories & Patterns, Heuristics, Behaviors, and YARA hits.

#### C. Alert Side Drawers (Filters, Favorites, Batch Workflow Actions)
1. **Filters Drawer (`alerts-filters.tsx`):** Selects for Time Constraint (`tc`) and Group By (`groupBy`); multi-select `Autocomplete`s with count chips for Status, Priority, Labels, Saved Favorites, and Statistics/Other facet filters (`valueFilters`). Active filters render as removable chips under the search bar (`AlertsFiltersSelected`).
2. **Favorites Drawer (`alerts-filters-favorites.tsx`, `useFavorites.tsx`):**
   - Create private (`PUT /api/v4/user/favorites/{username}/alert/`) or public/global (`PUT /api/v4/user/favorites/__global__/alert/`, with Classification Picker if enforced) named Lucene queries.
   - Click chip to append via `searchQuery.addFq(fav.query)`; delete chip with confirmation (`DELETE`).
3. **Batch Workflow Actions Drawer (`alerts-workflow-actions.tsx`, `usePromiseAPI.tsx`):**
   - Shows impact alert (`info` for single alert, `warning` for batch/grouped query) + read-only summary of active filters.
   - Selectable `status` (`ASSESS`, `MALICIOUS`, `NON-MALICIOUS`), `priority` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and free-solo uppercase `labels` (seeded with `DEFAULT_LABELS`: `PHISHING`, `CRIME`, `ATTRIBUTED`, `WHITELISTED`, `FALSE_POSITIVE`, `REPORTED`, `MITIGATED`, `PENDING` + existing label facets).
   - Executes up to 3 parallel batch POSTs:
     - `POST /api/v4/alert/status/batch/?{query}`
     - `POST /api/v4/alert/priority/batch/?{query}`
     - `POST /api/v4/alert/label/batch/?{query}`

#### D. Workflows Management (`manage/workflows.tsx`, `manage/workflow_detail.tsx`)
- **List:** `POST /api/v4/search/workflow/` with quick filters (`hit_count:0` Never Used, `last_seen:[* TO now-3m]` Old) and green `+` Add Workflow button.
- **Create/Edit Drawer (`WorkflowDetail`):**
  - Fields: Classification Picker, `name`, `query` (Lucene), `labels` (free-solo uppercase multi-select), `priority` (empty/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), `status` (empty/`MALICIOUS`/`NON-MALICIOUS`/`ASSESS`).
  - Displays `creator`/`creation_date` and `edited_by`/`last_edit` metadata.
  - Endpoints: `GET /api/v4/workflow/{id}/`, `PUT /api/v4/workflow/` (create), `POST /api/v4/workflow/{id}/` (update), `DELETE /api/v4/workflow/{id}/`.

---

### 2.4 Global Search (`src/components/routes/search.tsx` & `SearchBar/*`)

- **Routes:** `/search` (all 5 indexes) and `/search/:id` (single index: `submission`, `file`, `result`, `signature`, `alert`).
- **Lucene Autocomplete (`SearchTextField.tsx`):**
  - Parses the token immediately left of the text caret (`selectionStart`).
  - Suggests all `indexed: true` fields from `indexes[index]` + `DEFAULT_SUGGESTION` (`['OR', 'AND', 'NOT', 'TO', 'now', 'd', 'M', 'y', 'h', 'm']`).
  - Selecting a field inserts `{field}:` at the caret; selecting a keyword inserts `{keyword}` without colon.
  - Keyboard: `ArrowDown`/`ArrowUp` cycle dropdown, `Enter` selects or executes search, `Escape` closes dropdown or clears query.
- **Multi-Index Fan-Out:**
  - On `/search?query=...`, fires 5 parallel `POST /api/v4/search/{submission|file|result|signature|alert}/` calls with `{ query, rows: 25, offset: 0, use_archive? }`.
  - Tabs display live hit counts (`searchResultsDisplay`: appends `+` when `count === 10000` or `track_total_hits`).
  - Right-aligned **Focus Search** icon jumps from `/search?query=...#file` to `/search/file?query=...` (enabling column sorting via `?sort={field} asc|desc`).
  - **Archive Toggle** button in `SearchBar` toggles `use_archive=true|false` query parameter.
- **Pagination (`SearchPager.tsx`):** Caps tracked pages at `MAX_TRACKED_RECORDS = 10000`, calls `POST /api/v4/search/{index}/` with updated `offset = (page - 1) * pageSize`, scrolls to top.
- **Gantry Facets & Saved Filters Enhancement:** Extend Global Search with collapsible left-side facet counts (by score/verdict bucket, file type, service, classification, date range) and reuse the Favorites store for saved searches across all indexes (not just Alerts).

---

### 2.5 Services, Signatures, Heuristics, Safelist/Badlist, Admin, Dashboard & Account/Settings

#### A. Services Management (`admin/services.tsx`, `admin/service_detail.tsx`, `help/services.tsx`)
- **Admin List (`/admin/services`):**
  - Fetches `GET /api/v4/service/all/` and `GET /api/v4/service/updates/`.
  - Header actions: **Add Service** (paste YAML manifest -> `PUT /api/v4/service/` with `Content-Type: text/plain`), **Backup Config** (`/api/v4/service/backup/`), **Restore Config** (paste YAML + confirmation -> `PUT /api/v4/service/restore/`).
  - Table columns: Name, Version, Category, Stage, Accepts regex, Enabled check/X, and per-row **Update** button (`PUT /api/v4/service/update/`) when `update_available`.
- **Service Detail Drawer/Page (`/admin/services/:svc`):**
  - Fetches `GET /api/v4/service/{svc}/`, `GET /api/v4/service/versions/{svc}/`, `GET /api/v4/service/constants/`.
  - Top bar: Delete button (`DELETE /api/v4/service/{svc}/`) + full-width **Enabled/Disabled** toggle chip.
  - **4 Tabs:**
    1. **General:** Version selector, default result classification picker, description, stage, category, `accepts`/`rejects` regexes, timeout (s), licence count, External/Internal radio, Caching Enabled/Disabled radio.
    2. **Docker:** Update channel (`stable`/`dev`), primary `ContainerCard` (image, CPU cores, RAM min/max, internet access, command, env vars, ports, registry creds), dependency containers + volumes (`ContainerDialog`).
    3. **Updater** *(if `service.update_config` exists)*: Update method (`run`), interval (s), updater container options, `generates_signatures` & `wait_for_update` radios, signature sources CRUD (`SourceDialog`).
    4. **Parameters:** Dynamic `submission_params` (`bool`/`str`/`int`/`list`, default, value, hide) and `config` key-value pairs (`MultiTypeParam`, `MultiTypeConfig`).
  - Sticky bottom **Save** bar appears whenever `modified === true` (`POST /api/v4/service/{svc}/`).
- **Public Services Help (`/help/services`):** Read-only responsive card grid (`GET /api/v4/service/all/`); disabled services highlighted in red tint.

#### B. Signatures & Heuristics (`manage/{signatures,signature_detail,signature_sources,heuristics,heuristic_detail}.tsx`)
- **Signatures List (`/manage/signatures`):** `POST /api/v4/search/signature/`, Download matching rules (`/api/v4/signature/download/?query=...`), quick filters (`status:NOISY`, `status:DISABLED`), opens `SignatureDetail` in global drawer.
- **Signature Detail (`/manage/signature/:id` or `/:type/:source/:name`):**
  - Displays rule body (`signature.data`) in `<pre>`, usage search link, and for `is_admin || signature_manager`: Delete (`DELETE /api/v4/signature/{id}/`) and clickable `<SignatureStatus />` badge opening status-change dialog (`DEPLOYED`, `NOISY`, `DISABLED` -> `GET /api/v4/signature/change_status/{id}/{status}/`).
  - **Analytics Block (shared with Heuristic Detail):**
    - Hit stats (`count`, `first_hit`, `last_hit`) & score contribution (`min`, `avg`, `max`) — from `stats` or `POST /api/v4/search/stats/result/result.score/`.
    - 30-day daily `<Histogram />` (`POST /api/v4/search/histogram/result/created/`, `start: 'now-30d/d'`, `end: 'now+1d/d-1s'`, `gap: '+1d'`).
    - Last 10 matching results (`GET /api/v4/search/result/?query=...&rows=10`).
- **Signature Sources (`/manage/sources`, admin / `signature_manager`):**
  - `GET /api/v4/signature/sources/` grouped by service; `SourceCard` displays URI, pattern, credentials, classification, headers, and badges for private key / CA cert / proxy / ignore SSL.
  - Drawer CRUD: `PUT /api/v4/signature/sources/{svc}/`, `POST` & `DELETE /api/v4/signature/sources/{svc}/{name}/`.
- **Heuristics (`/manage/heuristics`, `/manage/heuristic/:id`):**
  - Read-only searchable table + drawer/page showing `heur_id`, `name`, `filetype`, `description`, `score`, `max_score`, `attack_id[]`, `signature_score_map`, plus the same Stats + 30-day Histogram + Last 10 Results block.

#### C. Safelist, Tag Safelist & Gantry Badlist (`manage/safelist*.tsx`, `admin/tag_safelist.tsx`)
- **Safelist (`/manage/safelist`, `/manage/safelist/:id`):**
  - `POST /api/v4/search/safelist/`, quick filters (`sources.type:user`, `type:tag`, `enabled:false`).
  - Supports 3 entry types: `file` (MD5/SHA1/SHA256 + filenames/size/type), `signature` (`signature.name`), and `tag` (`tag.type` + `tag.value`).
  - Detail drawer/page: usage search link, Delete (`DELETE /api/v4/safelist/{id}/` if admin, `signature_manager`, or source creator), clickable Enabled/Disabled chip (`PUT /api/v4/safelist/enable/{id}/` with boolean body), sources list with reasons, added/updated timestamps, and 30-day hit `<Histogram />`.
- **Admin Tag Safelist YAML Editor (`/admin/tag_safelist`):**
  - Full-height Monaco YAML editor (`GET` / `PUT /api/v4/system/tag_safelist/`), Reset button, and Save confirmation modal rendering Monaco `DiffEditor` comparing original vs modified YAML.
- **Badlist Specification for Gantry (`/manage/badlist`, `/manage/badlist/:id`):**
  - *Note:* Upstream AL v4.1.0 does not yet include Badlist (introduced in AL 4.2+); Gantry includes full Badlist parity mirroring Safelist:
    - Routes: `/manage/badlist` (table + drawer), `/manage/badlist/:id` (standalone detail).
    - Entry types: `file` (hashes + SSDEEP/TLSH + filenames), `tag` (`tag.type` + `tag.value`).
    - Fields: `attribution` (`actor`, `campaign`, `category`, `exploit`, `family`, `implant`, `network`), `sources[]` (`classification`, `name`, `reason[]`, `type`), `enabled`, `added`, `updated`, `expiry_ts`, `classification`.
    - Actions: Create drawer (`PUT /api/v4/badlist/`), toggle enabled (`PUT /api/v4/badlist/enable/{id}/`), delete (`DELETE /api/v4/badlist/{id}/`), quick filters (`sources.type:user`, `type:file`, `type:tag`, `enabled:false`), 30-day match histogram, and "Add to Badlist" action in `FileDetail` header and `Tag` right-click menu.

#### D. Admin: Users, Errors & Site Map (`admin/{users,error_viewer,site_map}.tsx`, `user.tsx`, `user/api_keys.tsx`)
- **Users Directory (`/admin/users`):** `GET /api/v4/user/list/?...`, quick filters (`type:admin`, `is_active:false`), Add User right drawer (`PUT /api/v4/user/{uname}/`) with Classification Picker (`isUser`), username, full name, groups chip input, password, email, role toggle chips (`user`, `admin`, `signature_manager`, `signature_importer`), `api_quota` (default 10), `submission_quota` (default 5).
- **User / Account Profile (`/account`, `/admin/users/:id`):**
  - `GET /api/v4/user/{uname}/?load_avatar`, saves via sticky bottom Save bar (`POST /api/v4/user/{uname}/`), admin Delete (`DELETE /api/v4/user/{uname}/`).
  - Left column: Delete button (admin only), clickable Avatar upload (FileReader DataURL), username, Enabled/Disabled toggle chip (cannot disable self).
  - Right column: Classification (`picker` for admin, `pill` for user), **Profile** table (uname, editable name, editable groups, email), **Options** table (role chips, admin-editable API & submission quotas), **Security** table (Change Password, Enable/Disable 2FA OTP, WebAuthn Security Tokens, **API Keys**, OAuth Apps).
- **API Keys Drawer (`user/api_keys.tsx`):**
  - Lists existing key names as deletable chips (`DELETE /api/v4/auth/apikey/{name}/`).
  - Create form: key name (validated `^[a-zA-Z][a-zA-Z0-9_]*$`) + privilege select (`READ`, `READ_WRITE`, `WRITE`, and `EXTENDED` when `configuration.auth.allow_extended_apikeys`).
  - Calls `GET /api/v4/auth/apikey/{name}/{priv}/` -> displays generated secret once in a modal dialog with copyable monospace card.
- **Error Viewer (`/admin/errors`):** `GET /api/v4/error/list/?...`, quick filters (`type:(EXCEPTION OR UNKNOWN)`, `type:(SERVICE* OR TASK*)`, `type:MAX*`), row click opens `ErrorDetail` drawer showing service, version, error type icon, status, `<pre>` message, debug info, and copyable `sha256`.
- **Site Map (`/admin/sitemap`):** `GET /api/site_map/` rendering table of all backend endpoints with URL, handler function, HTTP methods, protected lock icon, privilege chips (`R` green, `W` amber, `E` red), and required role chips (`user`, `signature_importer`, `signature_manager`, `admin`).

#### E. Dashboard / System Status (`src/components/routes/dashboard.tsx`)
- Fullscreen page connecting Socket.IO to namespace `/status` and emitting `socket.emit('monitor', { status: 'start' })`.
- Listens to 8 heartbeat events: `IngestHeartbeat`, `DispatcherHeartbeat`, `ExpiryHeartbeat`, `ArchiveHeartbeat`, `AlerterHeartbeat`, `ScalerHeartbeat`, `ScalerStatusHeartbeat`, `ServiceHeartbeat`.
- **Core Cards (with 10-second heartbeat timeout -> red error border + tooltip):**
  1. **Ingester Card:** Instance count, ingest queue (`Q`), priority queues (`C`/`H`/`M`/`L` with drop/processing_chance % when `< 1`), inflight (`I`), busyness % (`B`), cache hits/misses, throughput (`F`/`C`/`W`/`S`/`D`/`E`) and Mbps completed/ingested. Errors if any `processing_chance !== 1`, `bytes_completed === 0 && bytes_ingested > 0`, or `ingest > 100000`.
  2. **Dispatcher Card:** Instance count, up/down service list, outstanding/max inflight submissions (`O`), queues (`I`/`F`/`S`/`R`/`C`), busyness %, files/submissions completed. Errors if any queue `>= max/10` or `outstanding/max > 0.9`.
  3. **Expiry Card:** Queues, Expired counts, and Archived counts across Alert (`A`), Error (`E`), File (`F`), Result (`R`), Submission (`S`).
  4. **Alerter Card:** Alert queue (`A`), created/error/received/updated throughput (`C`/`E`/`R`/`U`). Errors if `metrics.error > 0`.
  5. **Scaler Resources Card:** Two `<ArcGauge />` semi-circular SVG gauges for CPU cores used/total and RAM GB used/total.
- **Dynamic Service Cards (one per service):** Shows `{service_name} :: {instances} / {target}`, queue (`Q`), busy (`B`), processed (`P`), non-recoverable fail (`F`), recoverable retry (`R`). Errors if `target !== 0 && instances === 0`, `fail_nonrecoverable > 0`, or `queue > max_inflight / 4`.

#### F. Settings, Theme & Personalization (`settings.tsx`, `AppContextProvider.tsx`, `ThemeSelection.tsx`)
- **Settings (`/settings`):** Loads/saves `/api/v4/user/settings/{username}/`:
  - **Submission defaults:** Dynamic recursion prevention, Filtering, Result caching, Deep scan, Profile (all Switches; note first 3 are inverted `ignore_*` booleans), Default TTL drawer, Default Classification picker.
  - **Interface defaults:** Default Submission View (`report` \| `details`), Download Encoding (`raw` \| `cart`), Expand Minimum Score (`-1000000`, `0`, `100`, `500`, `2000`, `100000000`).
  - **Default Services:** Multi-column compressed `<ServiceTree />` and `<ServiceSpec />`.
- **Theme & Layout (`AppContextProvider.tsx`, `ThemeSelection.tsx`):**
  - Dark/Light theme persisted in `localStorage.darkMode`, falling back to `prefers-color-scheme: dark`, then default `light`.
  - Upstream brand palette (`app.tsx:165-170`): light primary `#0b65a1`, light secondary `#939dac`, dark primary `#7c93b9`, dark secondary `#929cad`.
  - Profile menu popover toggles: Language (`en` / `fr`), Dark Mode, Sticky Topbar vs Side Nav, Quick Search bar visibility, Auto-hide Appbar, Breadcrumbs visibility.

---

## 3. Verdict, Score & Classification Color Semantics

### 3.1 Score-to-Verdict Ranges: Upstream v4.1.0 vs. Gantry Specification

**Important Discrepancy Captured from Source:**
In upstream `assemblyline-ui-frontend` v4.1.0 (`src/helpers/utils.ts:8-31`), `scoreToVerdict` uses 5 buckets with malicious starting at `1000`:
- `score < 0` -> `'safe'` (green / `success`)
- `0 <= score <= 299` -> `'info'` (neutral gray / `default`)
- `300 <= score <= 699` -> `'suspicious'` (amber-orange / `warning`)
- `700 <= score <= 999` -> `'highly_suspicious'` (amber-orange / `warning` — visually identical color to `suspicious`!)
- `score >= 1000` -> `'malicious'` (red / `error`)

> Note also that `detail.tsx:126-134` collapses `300..999` into a single `'suspicious'` key for summary heuristics, while `settings.tsx:316-321` offers expand score cutoffs at `-1000000`, `0`, `100`, `500`, `2000`, `100000000`.

**Gantry Standardized 5-Tier Score Scale** (distinct visual escalation from `100` to `>= 1000`, aligning with Gantry's scoring specification):

| Score Range | Verdict Key | Label (Short / Long) | Semantic Color | Tailwind Light Classes (Badge / Text / Tint) | Tailwind Dark Classes (Badge / Text / Tint) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `< 0` | `safe` | `S` / `Safe` | **Green** | `bg-emerald-600 text-white` / `text-emerald-700` / `bg-emerald-50 border-emerald-300` | `bg-emerald-500 text-white` / `text-emerald-400` / `bg-emerald-950/40 border-emerald-700` |
| `0 .. 99` | `info` | `N` / `Non-Malicious` (Info) | **Neutral** | `bg-slate-500 text-white` / `text-slate-600` / `bg-slate-100 border-slate-300` | `bg-slate-600 text-white` / `text-slate-400` / `bg-slate-800/60 border-slate-700` |
| `100 .. 499` | `suspicious` | `S` / `Suspicious` | **Amber** | `bg-amber-500 text-white` / `text-amber-700` / `bg-amber-50 border-amber-300` | `bg-amber-600 text-white` / `text-amber-400` / `bg-amber-950/40 border-amber-700` |
| `500 .. 999` | `malicious` | `M` / `Malicious` | **Red** | `bg-red-600 text-white` / `text-red-700` / `bg-red-50 border-red-300` | `bg-red-600 text-white` / `text-red-400` / `bg-red-950/40 border-red-700` |
| `>= 1000` | `highly_malicious` | `HM` / `Highly Malicious` | **Crimson** | `bg-rose-800 text-white` / `text-rose-800` / `bg-rose-100 border-rose-400` | `bg-rose-700 text-white` / `text-rose-300` / `bg-rose-950/60 border-rose-600` |

> **Compatibility tip:** `gantry/frontend` should read optional threshold overrides from `/api/v4/help/configuration/` if present, defaulting to the Gantry 5-tier scale (`<0`, `0..99`, `100..499`, `500..999`, `>=1000`), and support mapping string verdicts (`safe`, `info`, `suspicious`, `highly_suspicious`, `malicious`, `highly_malicious`).

### 3.2 Domain Status, Priority & Highlight Colors (from Upstream Source)

| Component | State / Value | Upstream Color Token / Hex | Gantry Tailwind Equivalent |
| :--- | :--- | :--- | :--- |
| `CustomChip` (filled) | `default` / `info` / `warning` / `error` / `success` | `#999` (`#616161` dark) / `#00baf1` (`#28abd2` dark) / `#ff9d12` (`#ed8b00` dark) / `error.dark` / `success.main` | `slate` / `sky` / `amber` / `red` / `emerald` |
| `SectionHighlight` (gutter) | `info` / `safe` / `suspicious` / `malicious` / `highlighted` | Light: `#f0f0f0`, `#9ae99d`, `#ffd395`, `#ffa1a1`, `#d8e3ea` — Dark: `#393939`, `#2a492b`, `#654312`, `#6e2b2b`, `#343a44` | `bg-slate-200`, `bg-emerald-300`, `bg-amber-300`, `bg-red-300`, `bg-sky-200` (+ dark equivalents) |
| `VerdictBar` | Malicious / Non-Malicious | `#d9534f` (red) / `#5cb85c` (green) | `bg-red-500` / `bg-emerald-500` |
| `AlertPriority` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / unset | `hsl(0,100%,40%)` (↑ error) / `hsl(39,100%,40%)` (↑ warning) / `hsl(39,100%,40%)` (↓ warning) / `hsl(120,100%,30%)` (↓ success) / inherit (— default) | `text-red-600` (↑) / `text-amber-600` (↑) / `text-amber-500` (↓) / `text-emerald-600` (↓) / `text-slate-400` (—) |
| `AlertStatus` | `MALICIOUS` / `NON-MALICIOUS` / `ASSESS` / `TRIAGE` | `error` / `success` / `primary` / `default` | `red` / `emerald` / `blue` / `slate` |
| `SignatureStatus` | `DEPLOYED` / `NOISY` / `DISABLED` | `success` / `info` / `error` | `emerald` / `sky` / `red` |
| `SiteMap` / `HelpApi` | `R` / `W` / `E` privs; `GET`/`POST`/`PUT`/`DELETE` | `R`=success, `W`=warning, `E`=error; `GET`=info, `POST`=success, `PUT`=warning, `DELETE`=error | Same semantic mapping |

### 3.3 Classification Color Badges & Rule Engine (`classificationParser.ts`, `Classification.tsx`)

When `c12nDef.enforce === true`:
1. **Color Resolution (`Classification.tsx:187-193`):**
   - Looks up `c12nDef.levels_styles_map[validated.parts.lvl]`.
   - Reads `levelStyles.color` (or strips `label-` prefix from legacy `levelStyles.label`) and maps via `ColorMap` to one of 7 semantic badge colors: `default`, `primary`, `secondary`, `info`, `success`, `warning`, `error`.
   - **Default TLP Scheme (`assemblyline-base/assemblyline/common/classification.yml`):**
     - `TLP:WHITE` (`TLP:W`, lvl `100`, aliases `UNRESTRICTED`, `UNCLASSIFIED`, `U`) -> `default` (neutral slate)
     - `TLP:GREEN` (`TLP:G`, lvl `110`) -> `success` (emerald green)
     - `TLP:AMBER` (`TLP:A`, lvl `120`, alias `RESTRICTED`) -> `warning` (amber)
     - *(Custom schemes typically add `TLP:RED` / `SECRET` -> `error` crimson/red, `PROTECTED` -> `info` sky/blue.)*
2. **Parsing & Formatting (`getParts` & `normalizedClassification`):**
   - Splits classification string on `//` and `/`, handles `REL TO ` prefix and comma-separated groups, resolves short/long/alias maps (`levels_map`, `access_req_map_*`, `groups_map_*`, `subgroups_map_*`), and falls back to `dynamic_groups` (user email domain) if enabled.
   - Format order: `{LEVEL}[//{REQ...}][//{REQ_GRP...}][// or /]{REL TO G1, G2 or solitary_display_name}[// or /]{SUBGROUPS...}`.
   - Mobile viewports (`<= sm`) automatically force `short` format.
3. **Interactive Picker Rules (`applyClassificationRules`):**
   - Non-admin / non-`isUser` pickers hide levels `> user.lvlIdx` and restrict required/groups/subgroups to those present in `currentUser.classification`.
   - `require_lvl`: auto-raises `lvlIdx` to minimum required level and disables lower levels.
   - `require_group`: auto-adds required group (+ `groups_auto_select` groups).
   - `limited_to_group`: disables and removes all other groups.
   - `auto_select` (on groups): when any group is chosen on a non-user item, auto-includes all `groups_auto_select` groups; when deselecting leaves only an `auto_select` group, clears it automatically.

---

## 4. React + TypeScript + Tailwind Architecture Blueprint (`gantry/frontend/`)

### 4.1 Stack & Build Configuration
- **Runtime:** React 18/19 + TypeScript 5 (`strict: true`) + Vite 6
- **Routing:** `react-router-dom` v7 (`createBrowserRouter` with lazy-loaded route chunks)
- **Styling:** Tailwind CSS v4 (CSS-first `@theme` tokens, `dark:` class strategy synced with `localStorage.theme` + `prefers-color-scheme`)
- **Icons:** `lucide-react` (single tree-shakeable icon set)
- **Server State / Caching:** Lightweight custom typed API client + optional `@tanstack/react-query` v5 (ideal for search/detail caching, background invalidation, and infinite scroll on Alerts)
- **Zero Bloat Decisions:**
  - Replace `@flowjs/flow.js` with a ~60-line chunked `fetch` uploader (or direct multipart `POST /api/v4/submit/` for files under chunk threshold, chunked upload for large files).
  - Replace `socket.io-client` with a ~90-line native `WebSocket` hook matching `gantry-server` Axum WS routes (`/ws/submission/:sid`, `/ws/status`).
  - Replace `chart.js` + `d3-*` with 3 tiny pure-SVG React components (`HistogramSvg`, `ArcGaugeSvg`, `VerdictGaugeSvg`, `ColormapSvg` — ~250 LOC total, zero runtime dependencies).
  - Replace `moment` with native `Intl.RelativeTimeFormat` / `Intl.DateTimeFormat`.
  - Replace `react-json-view` with a ~70-line recursive collapsible `<JsonTree />`.
  - Lazy-load CodeMirror 6 (or Monaco) *only* on `/admin/tag_safelist` and YAML manifest modals.

### 4.2 Target Directory Structure

```text
gantry/frontend/
├── index.html
├── package.json
├── tsconfig.json
├── vite.config.ts                # Dev proxy /api -> http://127.0.0.1:8080, /ws -> ws://127.0.0.1:8080
└── src/
    ├── main.tsx
    ├── index.css                 # Tailwind v4 @import + @theme semantic tokens + @media print rules
    ├── App.tsx                   # Auth/WhoAmI gate -> AppShell -> RouterProvider
    ├── api/
    │   ├── client.ts             # Typed fetch wrapper for AL v4 envelope + XSRF + 401 handling
    │   ├── types.ts              # Strict TypeScript interfaces mirroring gantry-models
    │   ├── endpoints/            # Domain modules: submit, submissions, files, alerts, search,
    │   │                         # manage (heuristics, signatures, safelist, badlist, workflows),
    │   │                         # admin (services, users, errors, system), auth, help
    │   └── websocket.ts          # Typed native WebSocket client with reconnect & heartbeat
    ├── context/
    │   ├── AuthContext.tsx       # user, c12nDef, configuration, indexes, settings, systemMessage
    │   ├── ThemeContext.tsx      # light | dark | system
    │   ├── DrawerContext.tsx     # Global slide-over right drawer stack
    │   ├── HighlightContext.tsx  # Cross-component tag/heuristic/attack/file highlighter
    │   └── ToastContext.tsx      # Lightweight bottom-center toast notifications
    ├── hooks/
    │   ├── useWebSocket.ts       # Generic auto-reconnecting typed WS hook
    │   ├── useLiveSubmission.ts  # WS live progress, incremental file tree & summary builder
    │   ├── useDashboardStream.ts # WS /ws/status heartbeat reducer + 10s stale timers
    │   ├── useSearchQuery.ts     # URL-synced Lucene query, sort, pagination, filters
    │   └── useClipboard.ts
    ├── lib/
    │   ├── verdict.ts            # scoreToVerdict (5-tier Gantry scale) + Tailwind class maps
    │   ├── classification.ts     # Ported strict-TS classification parser, normalizer & rule engine
    │   ├── format.ts             # bytesToSize, relativeTime, formatUtc, parseErrorKey
    │   └── lucene.ts             # Token-at-caret autocomplete parser for Lucene search bars
    ├── components/
    │   ├── layout/
    │   │   ├── AppShell.tsx      # Collapsible left sidebar + sticky topbar + quick search + notifications
    │   │   ├── Breadcrumbs.tsx
    │   │   ├── GlobalDrawer.tsx  # Responsive slide-over panel (45vw xl / 85% md-lg / 100% sm)
    │   │   └── NotificationBell.tsx
    │   ├── ui/                   # Headless Tailwind primitives: Button, Badge, Modal, ConfirmDialog,
    │   │                         # InputDialog, Tabs, DataTable, Skeleton, Pagination, ContextMenu
    │   ├── domain/
    │   │   ├── VerdictBadge.tsx  # Score & text verdicts + VerdictBar + VerdictGaugeSvg
    │   │   ├── ClassificationBadge.tsx  # Pill/text + interactive ClassificationPickerModal
    │   │   ├── SearchBar.tsx     # Lucene autocomplete input + quick filter icon buttons
    │   │   ├── ServiceTree.tsx   # Tri-state category/service selector
    │   │   ├── ServiceSpecForm.tsx
    │   │   ├── FileDropzone.tsx
    │   │   ├── InteractiveChips.tsx # TagChip, HeuristicChip, AttackChip with context menu
    │   │   ├── HistogramSvg.tsx  # 30-day SVG bar/area chart
    │   │   └── ArcGaugeSvg.tsx   # Semi-circular SVG resource gauge
    │   ├── file/
    │   │   ├── FileDetailPanel.tsx
    │   │   ├── ResultCard.tsx
    │   │   ├── ResultSection.tsx
    │   │   └── bodies/           # TextBody, MemDumpBody, KeyValueBody, JsonTreeBody,
    │   │                         # TableBody, UrlBody, ColormapBody, ProcessTreeBody, MultiBody
    └── pages/
        ├── LoginPage.tsx
        ├── SubmitPage.tsx
        ├── SubmissionsPage.tsx
        ├── SubmissionDetailPage.tsx
        ├── SubmissionReportPage.tsx
        ├── FileDetailPage.tsx
        ├── FileViewerPage.tsx
        ├── AlertsPage.tsx
        ├── AlertDetailPage.tsx
        ├── SearchPage.tsx
        ├── DashboardPage.tsx
        ├── AccountPage.tsx
        ├── SettingsPage.tsx
        ├── manage/               # HeuristicsPage, SignaturesPage, SignatureSourcesPage,
        │                         # SafelistPage, BadlistPage, WorkflowsPage (+ detail drawers/pages)
        ├── admin/                # ServicesPage, ServiceDetailPage, UsersPage, UserDetailPage,
        │                         # ErrorsPage, TagSafelistPage, SiteMapPage
        └── help/                 # HelpApiPage, HelpSearchPage, HelpServicesPage,
                                  # HelpClassificationPage, HelpConfigPage
```

### 4.3 Typed API Client (`src/api/client.ts`)

Matches `gantry-server`'s Assemblyline v4 JSON envelope cleanly:

```ts
export interface ApiEnvelope<T> {
  api_response: T;
  api_error_message: string;
  api_server_version: string;
  api_status_code: number;
}

export class ApiError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
    public readonly raw?: unknown
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  body?: unknown;
  contentType?: 'application/json' | 'text/plain' | 'multipart/form-data';
  signal?: AbortSignal;
  reloadOn401?: boolean;
}

function getXsrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

export async function apiRequest<T>(url: string, opts: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, contentType = 'application/json', signal, reloadOn401 = true } = opts;

  const headers: Record<string, string> = { 'X-XSRF-TOKEN': getXsrfToken() };
  let payload: BodyInit | undefined;

  if (body !== undefined && body !== null) {
    if (body instanceof FormData) {
      payload = body; // Browser sets multipart boundary
    } else if (contentType === 'application/json') {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    } else {
      headers['Content-Type'] = contentType;
      payload = String(body);
    }
  }

  const res = await fetch(url, { method, credentials: 'same-origin', headers, body: payload, signal });

  let data: ApiEnvelope<T>;
  try {
    data = (await res.json()) as ApiEnvelope<T>;
  } catch {
    throw new ApiError(res.status || 503, 'API server unreachable or returned invalid JSON');
  }

  if (data.api_status_code === 401 && reloadOn401) {
    window.location.reload();
    throw new ApiError(401, 'Unauthorized');
  }

  if (data.api_status_code < 200 || data.api_status_code >= 300) {
    throw new ApiError(data.api_status_code, data.api_error_message || `HTTP ${data.api_status_code}`, data);
  }

  return data.api_response;
}
```

### 4.4 Native WebSocket Hook (`src/hooks/useWebSocket.ts`)

Replaces Socket.IO's `/live_submission` and `/status` namespaces with clean, strongly-typed Axum WebSockets:

```ts
export type LiveSubmissionEvent =
  | { type: 'started'; sid: string }
  | { type: 'result_key'; key: string; sha256: string; service: string; score: number }
  | { type: 'error_key'; key: string; sha256: string; service: string }
  | { type: 'completed'; sid: string; max_score: number }
  | { type: 'error'; message: string };

export type StatusHeartbeatEvent =
  | { type: 'ingester'; payload: IngesterHeartbeat }
  | { type: 'dispatcher'; payload: DispatcherHeartbeat }
  | { type: 'alerter'; payload: AlerterHeartbeat }
  | { type: 'expiry'; payload: ExpiryHeartbeat }
  | { type: 'resources'; payload: SystemResourcesHeartbeat }
  | { type: 'service'; payload: ServiceHeartbeat };

export function useWebSocket<TEvent>(
  path: string | null,
  onEvent: (event: TEvent) => void
): { status: 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed' }
```

- **Protocol Upgrade:** Automatically derives `ws://` vs `wss://` from `window.location.protocol`, passes same-origin session cookie automatically.
- **Resilience:** Exponential backoff (`1s -> 2s -> 4s -> 8s -> 15s cap`) with jitter; cleans up cleanly on unmount or when `path` becomes `null` (e.g., when a live submission transitions to `completed`).
- **Live Submission Efficiency:** Keeps upstream's batched `POST /api/v4/result/multiple_keys/` hydration (debounce 500ms–1500ms instead of fixed 5s) so fast Rust services stream results into the file tree and summary nearly instantaneously without hammering the API.

### 4.5 Implementation Priority & Parity Checklist

1. **Phase 1 — Shell & Core Analysis Loop:** `AppShell`, `AuthContext` (`/whoami/`), `LoginPage`, `apiRequest`, `VerdictBadge` (5-tier scale), `ClassificationBadge`, `SubmitPage` (File + URL/Hash + ServiceTree + Options), `SubmissionsPage`, `SubmissionDetailPage` (live WS + FileTree + HighlightContext + GlobalDrawer), `FileDetailPanel` + all 8 `ResultSection` body renderers, `FileViewerPage` (ASCII/Strings/Hex).
2. **Phase 2 — Triage, Search & Reporting:** `SubmissionReportPage` (printable + `VerdictGaugeSvg`), `AlertsPage` (grouped/ungrouped infinite scroll + keyboard nav + triage drawer + batch actions + favorites), `SearchPage` (Lucene autocomplete + 5 index tabs + facets + archive toggle), `WorkflowsPage`.
3. **Phase 3 — Detection Management & Operations:** `SignaturesPage` + `SignatureSourcesPage`, `HeuristicsPage`, `SafelistPage` + **`BadlistPage`**, `AdminServicesPage` + `ServiceDetailPage`, `AdminUsersPage` + `AccountPage` (API keys, password, 2FA), `AdminErrorsPage`, `DashboardPage` (native WS `/ws/status` + `ArcGaugeSvg`), `SettingsPage`, `Help` pages.
