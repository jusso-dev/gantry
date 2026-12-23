import type { DocPage } from '../types';

const ADMIN_WRITE_NOTE =
  'Pages under Detection render for every signed-in user, but write controls that are admin-only on the server are hidden from non-administrators (on Badlist and Safelist the Enabled switch is shown but disabled). If your admin rights are removed while a page is open, writes fail with the toast `Administrator privileges required`. With an API key, admin writes also need the `E` (or `C`) ACL.';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // Policies (CDR policies)
  // ---------------------------------------------------------------------------
  {
    slug: 'console-policies',
    group: 'Console reference',
    title: 'Policies (CDR policies)',
    summary:
      'Every control on the CDR policies page: per-format Allow / Sanitise / Disallow rules, archive limits, engine resource limits, the Item ID Catalogue, and the create, save, reset and delete flows.',
    primaryAction: { label: 'Open Policies', to: '/manage/policies' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The Policies page lists, inspects and edits the named Content Disarm and Reconstruction (CDR) policies. Each policy holds a per-element action (`Allow`, `Sanitise` or `Disallow`) for PDF, Office (OOXML), HTML/SVG and image files, archive (ZIP) recursion rules and limits, and engine resource limits.',
          'These policies are used by the Clean file page (`/clean`), the `?policy=<name>` parameter of the CDR API and ICAP, and Gatekeeper profiles (through their CDR policy name).',
          'Open it from Sanitize & transfer → Policies (`/manage/policies`). Any signed-in user can open the page. The deep link `/manage/policies?policy=<name>` opens it with that policy selected; the `Inspect rules` link on Clean file uses this. Selecting a policy in the rail rewrites the `?policy=` parameter without adding a back-button entry.',
        ],
        table: {
          headers: ['Capability', 'Who', 'Non-admin result through the API'],
          rows: [
            { cells: ['List policies, view a policy', 'All signed-in users', 'Allowed'] },
            { cells: ['Open `Item ID Catalogue`', 'All signed-in users', 'Allowed'] },
            {
              cells: [
                '`New Policy`, `Save Policy`, `Reset to Defaults`, `Delete`, editing any control',
                'Administrators. Buttons are hidden and every control is disabled for other users.',
                '403 `Administrator privileges required` (API keys without `E`: `API key lacks required \'E\' (extended/admin) ACL`)',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Read-only view and audit',
          body: 'Non-administrators see the banner "Read-only view — administrator privileges are required to create, modify, reset, or delete CDR policies." There is no separation of duties: one administrator can create, edit and delete policies. Every save, reset and delete is written to the audit log as `cdr.policy.save`, `cdr.policy.reset` or `cdr.policy.delete`.',
        },
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Page header: title `CDR policies`, subtitle "Per-format sanitization rules and engine resource limits.", and buttons `Item ID Catalogue`, `Test in Clean File` and `New Policy` (administrators only). There are no tabs.',
          'Saved policies rail (left): a count badge and one button per policy, showing the name, a `Built-in` (grey) or `Custom` (teal) badge and up to two lines of description. Built-ins are listed first, then by name; newly created policies are appended until the page reloads. A policy is built-in if the server marks it so or its name is `default`, `strict` or `permissive`.',
          'Active policy header card: name, `Built-in Policy` or `Custom Policy` badge, `Schema v<n>`, an `Unsaved Changes` badge while editing, the description input, action buttons and the action distribution strip (`Sanitise rules`, `Disallow rules`, `Allow rules`).',
          'Sections: `PDF documents` (10 controls), `Microsoft Office (OOXML)` (14), `HTML & SVG` (5), `Images (JPEG / PNG / GIF / BMP / WebP)` (2), `Archives (ZIP)` (10) and `Engine resource limits` (5).',
          'The distribution strip counts 33 controls in the current draft: all PDF, OOXML, HTML/SVG and image rules plus archive `Executables Inside Archive` and `Unsafe Entry Paths / Zip Slip`. It updates live before saving. `On Disallowed Member` and toggles are not counted.',
          'On narrow screens the rail and workspace stack.',
        ],
      },
      {
        id: 'header-controls',
        heading: 'Header and policy card controls',
        table: {
          headers: ['Control', 'Shown to', 'What it does'],
          rows: [
            {
              cells: [
                '`Item ID Catalogue`',
                'All users',
                'Opens the `CDR Item ID Catalogue` modal. First open calls `GET /api/v4/cdr/catalogue/`; the result is cached for the page lifetime unless the load failed.',
              ],
            },
            {
              cells: [
                '`Test in Clean File`',
                'All users',
                'Goes to `/clean`. The selected policy is not carried across; Clean file starts on `default`.',
              ],
              actionLabel: 'Clean file',
              actionTo: '/clean',
            },
            {
              cells: [
                '`New Policy`',
                'Administrators',
                'Opens `Create Custom CDR Policy` with the clone source set to the selected policy.',
              ],
            },
            {
              cells: [
                'Description (placeholder `Policy description…`)',
                'Editable by administrators',
                'Edits the draft and sets `Unsaved Changes`. No validation.',
              ],
            },
            {
              cells: [
                '`Reset to Defaults`',
                'Administrators, built-in policies only',
                '`POST /api/v4/cdr/policy/{name}/reset/`. Overwrites the stored policy with the shipped preset. No confirmation. Shows a spinner while running.',
              ],
            },
            {
              cells: [
                '`Delete`',
                'Administrators, custom policies only',
                '`DELETE /api/v4/cdr/policy/{name}/`. No confirmation. Rejected for built-ins (400) and for policies used by a Gatekeeper profile (409).',
              ],
            },
            {
              cells: [
                '`Save Policy` / `Saving…`',
                'Administrators',
                '`PUT /api/v4/cdr/policy/{name}/` with the full draft. Enabled even when nothing has changed; disabled only while a save is running.',
              ],
            },
          ],
        },
      },
      {
        id: 'actions',
        heading: 'What Allow, Sanitise and Disallow mean',
        paragraphs: [
          'Every rule row has a label, an informational risk badge (`HIGH`, `MEDIUM` or `LOW`), a description and a three-way segmented control `Allow` | `Sanitise` | `Disallow`. Its accessible name is `<section title> — <rule label>`. A missing stored value shows as `Sanitise`.',
        ],
        table: {
          headers: ['UI option', 'Stored value', 'Effect'],
          rows: [
            { cells: ['`Allow`', '`allow`', 'The element passes through unchanged and is logged in `allowed_items` or `content_items`.'] },
            { cells: ['`Sanitise`', '`sanitise`', 'The element is stripped or neutralised and a clean file is rebuilt.'] },
            { cells: ['`Disallow`', '`disallow`', 'The whole file is rejected (logged in `issue_items`) and the outcome becomes `Disallowed`.'] },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'Reading the default columns below',
          body: 'The "Defaults D / S / P" column gives the shipped `default` / `strict` / `permissive` server presets: a = Allow, s = Sanitise, d = Disallow. Rule fields accept only `allow`, `sanitise` or `disallow`; other values fail JSON deserialisation.',
        },
      },
      {
        id: 'pdf-rules',
        heading: 'PDF documents',
        paragraphs: ['"Structural controls for Adobe PDF streams, scripting, forms, links, signatures, and attachments."'],
        table: {
          headers: ['Label', 'Key', 'Risk', 'Defaults D / S / P'],
          rows: [
            { cells: ['`JavaScript`', '`pdf.javascript`', 'High', 's / d / s'] },
            { cells: ['`Active Actions`', '`pdf.actions`', 'High', 's / d / s'] },
            { cells: ['`AcroForm / XFA`', '`pdf.acroform`', 'Medium', 's / s / s'] },
            { cells: ['`Embedded Files`', '`pdf.embedded_files`', 'High', 's / d / s'] },
            { cells: ['`External Links`', '`pdf.external_links`', 'Medium', 's / s / a'] },
            { cells: ['`Internal Hyperlinks`', '`pdf.internal_hyperlinks`', 'Low', 's / s / a'] },
            { cells: ['`Embedded Images`', '`pdf.embedded_images`', 'Low', 'a / s / a'] },
            { cells: ['`Digital Signatures`', '`pdf.digital_signatures`', 'Medium', 's / s / a'] },
            { cells: ['`Out-of-Range Values`', '`pdf.value_outside_reasonable_limits`', 'Medium', 's / d / s'] },
            { cells: ['`Metadata`', '`pdf.metadata`', 'Low', 's / s / a'] },
          ],
        },
      },
      {
        id: 'ooxml-rules',
        heading: 'Microsoft Office (OOXML)',
        paragraphs: ['"Reconstruction controls for Word (.docx/.docm), Excel (.xlsx/.xlsm), and PowerPoint (.pptx/.pptm)."'],
        table: {
          headers: ['Label', 'Key', 'Risk', 'Defaults D / S / P'],
          rows: [
            { cells: ['`VBA Macros`', '`ooxml.macros`', 'High', 's / d / s'] },
            { cells: ['`ActiveX Controls`', '`ooxml.activex`', 'High', 's / d / s'] },
            { cells: ['`Embedded OLE Files`', '`ooxml.embedded_files`', 'High', 's / d / s'] },
            { cells: ['`External Links & Templates`', '`ooxml.external_links`', 'High', 's / s / a'] },
            { cells: ['`Internal Hyperlinks`', '`ooxml.internal_hyperlinks`', 'Low', 's / s / a'] },
            { cells: ['`DDE & Data Connections`', '`ooxml.dde` (saved as `dde` and `dde_connections`)', 'High', 's / d / s'] },
            { cells: ['`Field Codes`', '`ooxml.field_codes`', 'High', 's / s / a'] },
            { cells: ['`Embedded Images`', '`ooxml.embedded_images`', 'Low', 'a / s / a'] },
            { cells: ['`Embedded Fonts`', '`ooxml.embedded_fonts`', 'Medium', 's / s / a'] },
            { cells: ['`Review Comments`', '`ooxml.review_comments`', 'Low', 's / s / a'] },
            { cells: ['`Tracked Changes`', '`ooxml.tracked_changes`', 'Low', 's / s / a'] },
            { cells: ['`Hidden Data & Sheets`', '`ooxml.hidden_data`', 'Medium', 's / s / a'] },
            { cells: ['`Digital Signatures`', '`ooxml.digital_signatures`', 'Medium', 's / s / a'] },
            { cells: ['`Document Metadata`', '`ooxml.metadata`', 'Low', 's / s / a'] },
          ],
        },
      },
      {
        id: 'html-image-rules',
        heading: 'HTML & SVG and Images',
        paragraphs: [
          'HTML & SVG: "DOM & vector markup sanitisation for web documents, email bodies, and scalable vector graphics." Images (JPEG / PNG / GIF / BMP / WebP): "Binary segment reconstruction stripping metadata chunks and appended polyglot payloads."',
        ],
        table: {
          headers: ['Label', 'Key', 'Risk', 'Defaults D / S / P'],
          rows: [
            { cells: ['`Scripts`', '`html_svg.scripts`', 'High', 's / d / s'] },
            { cells: ['`Embedded Objects / Iframes`', '`html_svg.embedded_objects`', 'High', 's / d / s'] },
            { cells: ['`Inline Event Handlers`', '`html_svg.event_handlers`', 'High', 's / s / s'] },
            { cells: ['`External / JS URIs`', '`html_svg.external_uris`', 'Medium', 's / s / s'] },
            { cells: ['`XML Entities / DTD`', '`html_svg.xml_entities`', 'High', 's / d / s'] },
            { cells: ['`EXIF / XMP / Text Metadata` (Images)', '`images.metadata` (saved as `images` and `image`)', 'Low', 's / s / a'] },
            { cells: ['`Trailing Polyglot Data` (Images)', '`images.trailing_data`', 'High', 's / d / s'] },
          ],
        },
      },
      {
        id: 'archive-rules',
        heading: 'Archives (ZIP)',
        paragraphs: [
          '"Recursive unpacking limits, Zip Slip containment, manifest generation, and nested member rules." The header reads `10 controls`. Backend clamps apply silently on save.',
        ],
        table: {
          headers: ['Control', 'UI range / options', 'Defaults D / S / P', 'Backend clamp and notes'],
          rows: [
            {
              cells: [
                '`Recursive CDR` (High)',
                'Toggle `Enabled` / `Disabled`',
                'on / on / on',
                'Saved as `recursive` and `recursive_cdr`. Unpacks members, applies this policy to each supported file and rebuilds a clean ZIP.',
              ],
            },
            { cells: ['`Max Depth` (Medium)', '1–16', '3 / 3 / 3', '1–16. Nested archive depth before recursion stops (zip-bomb guard).'] },
            { cells: ['`Max Files` (Medium)', '1–5000', '64 / 64 / 64', '1–5000. Members processed per archive submission.'] },
            {
              cells: [
                '`Max Uncompressed (MB)` (High)',
                '1–4096 MiB',
                '500 / 500 / 500',
                '1 KiB – 4 GiB. Shown rounded to whole MB. Cumulative decompressed byte ceiling.',
              ],
            },
            { cells: ['`Max Nested Archives` (Medium)', '1–256', '50 / 50 / 50', '1–1000. Total nested containers unpacked in one top-level archive.'] },
            {
              cells: [
                '`Executables Inside Archive` (High)',
                'Allow / Sanitise / Disallow',
                's / d / s',
                'Saved as `executables` and `strip_executables`. Covers PE, ELF, Mach-O, script and installer binaries.',
              ],
            },
            {
              cells: [
                '`Unsafe Entry Paths / Zip Slip` (High)',
                'Allow / Sanitise / Disallow',
                's / d / s',
                'Directory traversal (`../`), absolute paths, drive prefixes and null-byte paths.',
              ],
            },
            {
              cells: [
                '`On Disallowed Member` (High)',
                '`Remove disallowed member` (`sanitise`), `Disallow entire archive` (`disallow`), `Pass through unchanged` (`allow`)',
                'Remove / Disallow / Remove',
                'API also accepts `sanitize`, `remove`, `pass_through`, `passthrough`, `disallow_archive`, `block`. Anything else: 400 `Invalid CDR policy action \'<value>\'; expected \'sanitise\', \'allow\', or \'disallow\'`.',
              ],
            },
            { cells: ['`Write manifest.json` (Low)', 'Toggle', 'on / on / on', 'Adds `manifest.json` listing every rebuilt and failed member.'] },
            { cells: ['`Write .txt Placeholders` (Low)', 'Toggle', 'on / on / on', 'Replaces removed or disallowed members with `.txt` notice files.'] },
          ],
        },
      },
      {
        id: 'resource-limits',
        heading: 'Engine resource limits',
        paragraphs: [
          '"Parser guardrails protecting worker threads against zip bombs, stream inflation, object floods, and stalls." All three shipped presets use the same limits. The HTTP upload cap for `/api/v4/cdr/protect` is separate, at 100 MiB. A file larger than `Max Input Size` is not refused at upload; the engine returns `Disallowed` with item `9001 SYS-TOOLARGE`.',
        ],
        table: {
          headers: ['Control', 'UI range', 'Default (all presets)', 'Backend clamp', 'What it limits'],
          rows: [
            { cells: ['`Max Input Size (MB)`', '1–2048 MiB', '100 MiB', '1 KiB – 2 GiB', 'Raw file size accepted by the CDR engine.'] },
            { cells: ['`Max Stream Size (MB)`', '1–2048 MiB', '50 MiB', '1 KiB – 2 GiB', 'Decompressed bytes per PDF/OOXML stream.'] },
            { cells: ['`Max Objects`', '100–2,000,000', '100,000', '10 – 5,000,000', 'Indirect PDF objects or XML nodes parsed per file.'] },
            {
              cells: [
                '`Max Expansion Ratio`',
                '2–10,000',
                '100',
                '1.0 – 10,000; below 1.0 or non-finite is rejected with 400 `sys.max_expansion_ratio must be a finite number >= 1.0`',
                'Abort inflation above this uncompressed-to-compressed ratio.',
              ],
            },
            { cells: ['`Wall-Clock Timeout (secs)`', '1–600', '30', '1–600', 'Time budget to rebuild one file.'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Number fields clamp on every keystroke',
          body: 'Clearing a field snaps it to its minimum, and a value briefly below the minimum while typing (such as the first digit of `500` in `Max Objects`) is replaced by the minimum. Select the existing number and overtype it, or use the spinner arrows.',
        },
      },
      {
        id: 'create-modal',
        heading: 'Create Custom CDR Policy modal',
        paragraphs: [
          'Subtitle "Clone an existing baseline policy and tailor per-format Allow / Sanitise / Disallow rules". Closes on `Cancel`, the `×` button, a backdrop click or Escape.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                '`Policy Name` (required, placeholder `e.g. finance-ingress`)',
                'Empty',
                'Trimmed, lower-cased, and every run of characters outside `a-z 0-9 _ -` replaced with one `-` (so `Finance Ingress!` becomes `finance-ingress-`). Empty result: toast `Enter a valid policy name (letters, numbers, hyphens, underscores).` Existing name: toast `Policy "<name>" already exists.` Used in `?policy=<name>` API and ICAP URLs. The API also accepts `.`, but the UI turns it into `-`.',
              ],
            },
            {
              cells: [
                '`Clone Baseline From`',
                'The policy selected when the modal opened',
                'Copies that policy\'s last loaded or saved state from the rail, not unsaved edits.',
              ],
            },
            {
              cells: [
                '`Description` (2-row textarea)',
                'Empty',
                'If blank, set to `Custom CDR policy cloned from <source>.`',
              ],
            },
            { cells: ['`Cancel`', '—', 'Closes and keeps what was typed.'] },
            {
              cells: [
                '`Create Policy` / `Creating…`',
                '—',
                '`PUT /api/v4/cdr/policy/{cleaned-name}/` with the cloned rules and `builtin: false`.',
              ],
            },
          ],
        },
      },
      {
        id: 'catalogue-modal',
        heading: 'CDR Item ID Catalogue modal',
        paragraphs: [
          '"Permanent numeric item identifiers emitted in XML/JSON CDR reports for SIEM correlation and alerting". The table shows `ID` (as `#<id>`), `Code` (for example `PDF-JS`), `Category`, `Risk` and `Description`. The footer reads `Showing <n> of <total> items`; `Close` keeps the search and category for the next open.',
          'Search (placeholder `Search by numeric ID (#2001), code, category, or description…`) filters in the browser, ignoring case, by ID with or without `#`, code, category, risk or description. The Category select offers `All Categories` plus each category (for example `pdf.javascript`, `archive.unsafe_entry_paths`, `sys.limits`).',
        ],
        table: {
          headers: ['ID range', 'Area', 'Entries'],
          rows: [
            { cells: ['1001–1013', 'PDF', '13'] },
            { cells: ['2001–2017', 'OOXML / Office', '17'] },
            { cells: ['3001–3005', 'HTML / SVG', '5'] },
            { cells: ['4001–4004', 'Images', '4'] },
            { cells: ['5001–5006', 'Archives', '6'] },
            { cells: ['6001–6013', 'Email, CSV, RTF, OpenDocument and watermark', '13'] },
            { cells: ['9001–9006', 'System limits and unsupported type', '6'] },
          ],
        },
      },
      {
        id: 'flow-inspect',
        heading: 'Flow: inspect a policy (any user)',
        steps: [
          {
            title: 'Open Policies',
            body: 'Open Sanitize & transfer → Policies. The rail shows `Loading policies…`, then the list.',
            actionLabel: 'Open Policies',
            actionTo: '/manage/policies',
          },
          {
            title: 'Check which policy is selected',
            body: 'The page selects the `?policy=` parameter if present, otherwise `default`, otherwise the first policy.',
          },
          {
            title: 'Pick a policy in the rail',
            body: 'The workspace loads it and the URL becomes `?policy=<name>`. Unsaved edits to the previous policy are discarded without warning.',
          },
          {
            title: 'Read the rules',
            body: 'Read the distribution strip and each section. Non-administrators see every control disabled.',
          },
        ],
      },
      {
        id: 'flow-save',
        heading: 'Flow: tune and save a policy (administrator)',
        steps: [
          {
            title: 'Select the policy',
            body: 'Built-ins show `Built-in Policy` with `Reset to Defaults` and `Save Policy`; custom policies show `Custom Policy` with `Delete` and `Save Policy`.',
          },
          {
            title: 'Edit rules, toggles, numbers or the description',
            body: 'An `Unsaved Changes` badge appears and the distribution counts update.',
          },
          {
            title: 'Click Save Policy',
            body: 'Success: toast `Saved CDR policy "<name>"`, the server response replaces the draft (clamped values now show the stored value) and `Unsaved Changes` clears. The change applies to later CDR runs, ICAP requests and Gatekeeper evaluations that name this policy.',
          },
          {
            title: 'If the save fails',
            body: 'A red toast shows the server message and your draft stays. Common messages: 403 `Administrator privileges required`, 400 `sys.max_expansion_ratio must be a finite number >= 1.0`, 400 `Invalid CDR policy action \'…\'`, a JSON deserialisation error, or `Failed to save policy "<name>"`.',
          },
        ],
      },
      {
        id: 'flow-reset',
        heading: 'Flow: reset a built-in policy (administrator)',
        steps: [
          { title: 'Select default, strict or permissive', body: 'Only built-in policies show `Reset to Defaults`.' },
          {
            title: 'Click Reset to Defaults',
            body: 'There is no confirmation. Success: toast `Reset "<name>" policy to built-in defaults` and the draft is replaced with the server preset, discarding both unsaved edits and stored changes. Failure: toast with the server message or `Failed to reset policy "<name>"`.',
          },
        ],
      },
      {
        id: 'flow-create',
        heading: 'Flow: create a policy by cloning (administrator)',
        steps: [
          { title: 'Select the baseline policy', body: 'Optional: the selected policy becomes the default clone source.' },
          { title: 'Click New Policy', body: 'The `Create Custom CDR Policy` modal opens.' },
          {
            title: 'Fill in the modal',
            body: 'Enter `Policy Name`; optionally change `Clone Baseline From` and enter a `Description`.',
          },
          {
            title: 'Click Create Policy',
            body: 'Without sending a request, an empty cleaned name or an existing name shows a toast. Success: the modal closes, toast `Created CDR policy "<name>"`, and the policy is appended to the rail with a `Custom` badge and selected. Failure: toast with the server message (for example 400 `CDR policy name must be non-empty and contain only alphanumeric, \'-\', \'_\', or \'.\' characters`) or `Failed to create policy "<name>"`; the modal stays open.',
          },
          { title: 'Edit and save the new policy', body: 'Change its rules and click `Save Policy`.' },
        ],
      },
      {
        id: 'flow-delete',
        heading: 'Flow: delete a custom policy (administrator)',
        steps: [
          { title: 'Select a Custom policy', body: 'Built-ins have no `Delete` button.' },
          {
            title: 'Click Delete',
            body: 'There is no confirmation. Success: toast `Deleted custom policy "<name>"`; the first remaining policy is selected.',
          },
          {
            title: 'If the delete fails',
            body: '409 `Cannot delete CDR policy \'<name>\': still referenced by Gatekeeper profile(s): <list>`: change those profiles on Gatekeeper first. 404 `CDR policy \'<name>\' not found`. 400 `Cannot delete built-in CDR policy \'<name>\'` (API only).',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
        ],
      },
      {
        id: 'flow-catalogue-test',
        heading: 'Flow: look up an item ID or test a policy',
        steps: [
          {
            title: 'Look up a CDR item ID',
            body: 'Click `Item ID Catalogue` (first open shows `Loading CDR item ID catalogue…`). Type an ID (`2001` or `#2001`), a code (`PDF-JS`), a category or words, or pick a category. No match: `No catalogue items match your search.` Load failure: the error or `Unable to load CDR item ID catalogue from server.`; closing and reopening retries.',
          },
          {
            title: 'Test a policy on a real file',
            body: 'Click `Test in Clean File`, then pick the policy in `Policy` on `/clean` (it is not pre-selected) and run a file.',
            actionLabel: 'Open Clean file',
            actionTo: '/clean',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', 'Spinner and `Loading policies…` in the rail; the workspace is empty.'] },
            { cells: ['Server returns no policies', 'Three client-side presets (`default`, `strict`, `permissive`) are shown. The server normally seeds built-ins at start-up.'] },
            { cells: ['List request fails', 'The same client-side presets plus a red toast with the error or `Failed to load CDR policies from server`.'] },
            { cells: ['Non-administrator', 'Read-only banner; write buttons hidden; every control disabled.'] },
            { cells: ['Unsaved edits', '`Unsaved Changes` badge. Nothing warns before switching policy or leaving the page.'] },
          ],
        },
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        bullets: [
          'The client-side fallback presets differ from the server presets. For example the fallback `strict` uses 25 MiB input, `max_files` 100 and `Field Codes` Disallow, where the server uses 100 MiB, 64 and Sanitise; the fallback `default` uses `max_files` 256 and 64 MiB streams, where the server uses 64 and 50 MiB. Fields missing from a server response are also filled from these fallbacks.',
          'UI number ranges are narrower than the backend: `Max Nested Archives` UI max 256 (backend 1000), `Max Objects` UI 100–2,000,000 (backend 10–5,000,000), `Max Expansion Ratio` UI min 2 (backend 1). Values stored outside the UI range through the API are clamped once someone edits them.',
          '`Delete` and `Reset to Defaults` act immediately with no confirmation, and switching policy discards unsaved edits silently.',
        ],
        callout: {
          tone: 'warn',
          title: 'Do not save after a failed policy load',
          body: 'If the list request fails, the page shows client-side fallback values. Clicking `Save Policy` then writes those fallback values over the stored policy. Reload the page and confirm the policies loaded before saving.',
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/cdr/policy`: rail list (any signed-in user).',
          '`GET /api/v4/cdr/policy/{name}`: one policy (any signed-in user; not called by this page).',
          '`PUT /api/v4/cdr/policy/{name}`: save or create (admin). Name is trimmed and lower-cased; missing fields keep the base value; `builtin` is set by the server from the name; numbers are clamped; `schema_version` is at least 1.',
          '`DELETE /api/v4/cdr/policy/{name}`: delete (admin).',
          '`POST /api/v4/cdr/policy/{name}/reset`: reset a built-in (admin; only `default`, `strict`, `permissive`).',
          '`GET /api/v4/cdr/catalogue`: Item ID Catalogue (any signed-in user).',
          'The console sends these paths with a trailing `/`; the server strips trailing slashes before routing.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Services
  // ---------------------------------------------------------------------------
  {
    slug: 'console-services',
    group: 'Console reference',
    title: 'Services',
    summary:
      'The Analysis services page: every registered service by pipeline stage with run and error counts, the enable switch, and the Configure dialog for timeout, file-type filters and config JSON.',
    primaryAction: { label: 'Open Services', to: '/manage/services' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open Detection → Services (`/manage/services`); the page heading is **Analysis services**. It lists every analysis service registered with the server, grouped by pipeline stage, with run and error counters. Administrators can switch services on or off and edit a service\'s timeout, file-type filters and configuration JSON.',
        ],
        table: {
          headers: ['Who', 'What they can do'],
          rows: [
            {
              cells: [
                'Any signed-in user',
                'View the list. For non-administrators the server replaces every `config` value with `[REDACTED]`, drops hidden submission parameters and redacts sensitive ones.',
              ],
            },
            {
              cells: [
                'Administrator',
                'Also the enable/disable switch and **Configure** (`PUT /api/v4/service/{name}/`). API keys also need the `E` or `C` ACL.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Read-only for non-administrators',
          body: 'Like the other Detection pages, Services hides the switch and Configure button from non-administrators, so they cannot trigger a 403 here. They see the banner "Read-only view — administrator privileges are required to toggle or reconfigure analysis services." and an `Enabled` / `Disabled` label per service.',
        },
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Header: **Analysis services**, subheading `Staged execution order: FILTER → EXTRACT → CORE → SECONDARY → POST.`, a `{enabled} / {total} enabled` counter (when any service exists) and **Refresh**.',
          'One section per stage in the order `FILTER`, `EXTRACT`, `CORE`, `SECONDARY`, `POST`, headed `Stage 01 · FILTER` and `{enabled} / {count} active`. Empty stages are hidden. A service with no stage is shown under `CORE`.',
          'Within a stage, services are alphabetical by name. There is no sort or filter control.',
          'Below the medium breakpoint each service is a card showing the same information, with a footer line `{accepts}` · `{timeout}s timeout` · `{runs} runs` and, if any, `{errors} errors`.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Service**', 'Name, `v{version}`, an **Ext** badge (tooltip `External worker service`) for external workers, and the category.'] },
            { cells: ['**Description**', 'Service description, or `Built-in analysis service.`; truncated with the full text in a tooltip.'] },
            { cells: ['**Accepts / timeout**', 'The `accepts` regex (or `.*`) `·` `{timeout}s`; a second line `! {rejects}` if a rejects regex is set.'] },
            { cells: ['**Runs**', 'Total runs, or `0`.'] },
            { cells: ['**Errors**', 'Error count, bold red when above 0.'] },
            { cells: ['**Controls**', 'Administrators: enable switch and **Configure**. Others: `Enabled` or `Disabled`.'] },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Page controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                '**Refresh**',
                '—',
                '`GET /api/v4/service/all/`. Failure: error toast with the server message or `Failed to load services`; previously loaded data stays.',
              ],
            },
            {
              cells: [
                'Enable/disable switch (`Enable {name}` / `Disable {name}`)',
                'Current `enabled` state',
                'Administrators only. `PUT /api/v4/service/{name}/` with `{ "enabled": true|false }`. Takes effect at once with no confirmation; success toast `{name} enabled` / `{name} disabled`. Disabling also drains that service\'s pending external-worker queue.',
              ],
            },
            { cells: ['**Configure**', '—', 'Administrators only. Opens the Configure dialog pre-filled from the service.'] },
          ],
        },
      },
      {
        id: 'configure',
        heading: 'Configure dialog',
        paragraphs: [
          'Title `Configure {service name}`, subtitle `{STAGE} · {category}`. Buttons **Cancel** and **Save changes** (`Saving…` while saving). Closing by Cancel, X, backdrop or Escape discards edits. Save sends `PUT /api/v4/service/{name}/` with `{ timeout, accepts, rejects, config }`, writes a `service.update` audit entry, shows `Updated {name} configuration`, closes and reloads the list.',
        ],
        table: {
          headers: ['Field', 'Default', 'Validation and effect'],
          rows: [
            {
              cells: [
                '**Timeout (seconds)**',
                'Service timeout, or `60`',
                'HTML `min=5`, `max=600` are hints only and not enforced. Empty or `0` is replaced with `60` as you type. The server rejects `0` (`Service timeout must be greater than 0`) and accepts any other positive integer.',
              ],
            },
            {
              cells: [
                '**Accepts Regex**',
                '`accepts`, or `.*`',
                'Matched against the identified file type (for example `document/pdf`). Empty is rejected: `Service \'accepts\' regex cannot be empty`. The pattern is not compiled on save; an invalid pattern is stored and the service is then skipped for every file.',
              ],
            },
            {
              cells: [
                '**Rejects Regex**',
                '`rejects`, or empty',
                'File types matching it are skipped. Blank clears it. An invalid pattern is stored and ignored.',
              ],
            },
            {
              cells: [
                '**Service Config JSON**',
                'Current `config`, pretty-printed, or `{}`',
                'Must parse as JSON (`Config must be valid JSON.`) and be a JSON object. Replaces the whole config map; it is not merged. String values starting `http://` or `https://`, and values whose key contains `url`, `uri`, `endpoint`, `webhook`, `proxy` or ends with `host`, must pass the outbound URL check (for example `Service config \'{key}\' must use http:// or https:// scheme`).',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Invalid regexes and non-object JSON',
          body: 'An invalid Accepts regex is saved without error, and the service then silently runs on no files. Valid JSON that is not an object (for example `[]`) is rejected by request parsing; the toast probably reads `HTTP 422 Unprocessable Entity` rather than a clear message.',
        },
      },
      {
        id: 'flow-view',
        heading: 'Flow: view services and their health',
        steps: [
          { title: 'Open Services', body: 'Open Detection → Services.', actionLabel: 'Open Services', actionTo: '/manage/services' },
          { title: 'Read each stage', body: 'Each row shows version, category, accepted file types, timeout, total runs and errors.' },
          { title: 'Refresh the counters', body: 'Click **Refresh**. Failure: error toast with the server message.' },
        ],
      },
      {
        id: 'flow-toggle',
        heading: 'Flow: enable or disable a service (administrator)',
        steps: [
          { title: 'Find the service', body: 'Locate it in its stage section.' },
          {
            title: 'Click the switch',
            body: 'Success: toast `{name} enabled` or `{name} disabled`, and the switch and `active` counters update. Failure: toast with the server message, for example `Administrator privileges required` or `Service \'{name}\' not found`; the switch keeps its previous state.',
          },
          {
            title: 'Check the Submit page',
            body: 'Enabling only makes the service eligible. Submit pre-selects every enabled service in its service selection.',
            actionLabel: 'Open Submit',
            actionTo: '/submit',
          },
        ],
      },
      {
        id: 'flow-configure',
        heading: 'Flow: edit timeout, filters and configuration (administrator)',
        steps: [
          { title: 'Click Configure', body: 'The dialog opens pre-filled.' },
          { title: 'Set the timeout', body: 'Enter how many seconds the service may run per file.' },
          { title: 'Set Accepts Regex', body: 'Restrict file types, for example `document/.*`. Leave `.*` for all types.' },
          { title: 'Set Rejects Regex', body: 'Optional exclusion, for example `document/office/.*`. Clear it to remove the exclusion.' },
          {
            title: 'Edit the config JSON',
            body: 'Keep it a JSON object, for example `{ "addr": "clamav.internal:3310" }` for ClamAV. The Status page lists the config keys of built-in external connectors (ClamAV `addr`, MetaDefender `api_key`, VirusTotal `api_key`).',
          },
          {
            title: 'Click Save changes',
            body: 'Success: toast `Updated {name} configuration`; the dialog closes and the list reloads. Invalid JSON: toast `Config must be valid JSON.` and nothing is sent. Server validation failure: toast with the message; the dialog stays open with your edits.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', '**Refresh** icon spins; sections appear when data arrives.'] },
            { cells: ['Empty', '`No services registered with the server.`'] },
            { cells: ['Error', 'Error toast with the server message or `Failed to load services`.'] },
            { cells: ['Non-administrator', 'Read-only banner and `Enabled`/`Disabled` labels instead of controls.'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/service/all/`: list, sorted by name (any signed-in user; `config` redacted unless admin).',
          '`GET /api/v4/service/{name}/`: one service (any signed-in user; not called by this page).',
          '`PUT /api/v4/service/{name}/`: partial update of `enabled`, `timeout`, `accepts`, `rejects`, `disable_cache`, `default_result_classification`, `description`, `category`, `stage`, `config`, `submission_params` (admin). The console only edits the first five and `config`.',
          '`GET /api/v4/service/constants/`: stages, categories and suggested accepted formats (any signed-in user; not called by this page).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Signatures
  // ---------------------------------------------------------------------------
  {
    slug: 'console-signatures',
    group: 'Console reference',
    title: 'Signatures (YARA)',
    summary:
      'Manage the YARA rules run by the built-in YaraScanner service: filter, create, edit, cycle status and delete, with every validation message.',
    primaryAction: { label: 'Open Signatures', to: '/manage/signatures' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open Detection → Signatures (`/manage/signatures`). The page manages YARA rules stored in Gantry\'s signature table. Only signatures with status `DEPLOYED` and type `yara` go into the ruleset; `NOISY` and `DISABLED` rules are kept but do not run. Any change to a deployed rule changes the ruleset fingerprint, so the scanner rebuilds its cache.',
          'Any signed-in user can view signatures, filtered to their clearance. Create, edit, status change and delete are admin-only.',
        ],
        callout: {
          tone: 'info',
          title: 'Write controls are for administrators',
          body: ADMIN_WRITE_NOTE,
        },
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Header: **YARA signatures**, "Manage detection rules, deployment status, and custom YARA.", **Refresh** and **New signature**.',
          'Filter field (placeholder `Filter signatures by name, source, status…`).',
          'Table of at most 100 rows, newest first. No paging or sort control.',
          'Create / Edit dialog (**Create YARA Signature** / **Edit YARA Signature**) and Delete dialog (**Delete YARA Signature**, "Permanently delete signature `<name>`?", **Cancel** and **Delete signature**).',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Status**', 'Button showing `DEPLOYED` (green), `NOISY` (amber) or `DISABLED` (red). Tooltip `Click to cycle DEPLOYED -> NOISY -> DISABLED`.'] },
            { cells: ['**Rule name**', 'Name, with the description below if set.'] },
            { cells: ['**Source**', '`source`'] },
            { cells: ['**Type**', '`sig_type`, else `type`, else `yara`.'] },
            { cells: ['**Hits**', '`stats.count`, or `0`.'] },
            { cells: ['**Modified**', 'Relative time of the last change.'] },
            { cells: ['**Actions**', 'Edit (pencil, `Edit YARA rule`) and delete (bin, `Delete signature`).'] },
          ],
        },
      },
      {
        id: 'page-controls',
        heading: 'Page controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['**Refresh**', '—', '`GET /api/v4/signature/?query=<filter>&rows=100`. Failure: `Failed to load signatures` or the server message.'] },
            { cells: ['**New signature**', '—', 'Opens the dialog with defaults.'] },
            {
              cells: [
                'Filter',
                'Empty',
                'Reloads from the server on every keystroke, using the text as a Lucene query. A plain word matches anywhere in the stored rule, including the body; field queries such as `status:NOISY` or `source:custom` also work.',
              ],
            },
            {
              cells: [
                'Status button',
                'Current status',
                'Moves to the next status `DEPLOYED` → `NOISY` → `DISABLED` → `DEPLOYED` with `PUT /api/v4/signature/change_status/<id>/<status>/`. Success toast `<name> -> <STATUS>`.',
              ],
            },
            { cells: ['Edit (pencil)', '—', 'Opens the dialog with the rule\'s values.'] },
            { cells: ['Delete (bin)', '—', 'Opens the delete dialog.'] },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'Partial queries cause error toasts',
          body: 'Because each keystroke queries the server, an incomplete query such as `status:` can produce an error toast for every key press. Finish typing the field value and the errors stop.',
        },
      },
      {
        id: 'dialog',
        heading: 'Create / Edit dialog',
        table: {
          headers: ['Control', 'Default (create)', 'Validation and effect'],
          rows: [
            {
              cells: [
                '**Rule Name**',
                'Empty (placeholder `Custom_Suspicious_Rule`)',
                'Blank: "Rule name and YARA body are required." Server: `Signature \'name\' is required`. Display name only; each `rule` block keeps its own name for matching.',
              ],
            },
            { cells: ['**Source**', '`custom`', 'Trimmed; blank becomes `custom`. Part of the generated ID.'] },
            { cells: ['**Status**', '`DEPLOYED`', 'Options `DEPLOYED`, `NOISY`, `DISABLED`.'] },
            { cells: ['**Description**', 'Empty (placeholder `Short explanation of what this rule detects`)', 'Trimmed; on edit an empty value clears it.'] },
            {
              cells: [
                '**YARA Rule Definition** (12-row monospace)',
                'A sample rule `Custom_Suspicious_Rule` matching `suspicious_marker`',
                'Sent as typed. Server checks: over 256 KiB `Signature body exceeds maximum size of 262144 bytes`; parse failure `Invalid YARA signature syntax: <detail>`; no `rule` block, "YARA signature must define at least one rule block"; over 64 rules `YARA signature exceeds maximum of 64 rules per signature`; over 512 strings `YARA signature exceeds maximum of 512 string definitions`.',
              ],
            },
            {
              cells: [
                '**Save signature** / **Saving…**',
                '—',
                'Create: `POST /api/v4/signature/`; the server sets the ID to `yara_<source>_<slugified name>_<8 hex>`, you as author, `order` 1 and the unrestricted classification. Edit: `PUT /api/v4/signature/<id>/`. The page always sends type `yara`.',
              ],
            },
            { cells: ['**Cancel**', '—', 'Closes without saving.'] },
          ],
        },
      },
      {
        id: 'flow-add',
        heading: 'Flow: add a YARA signature',
        steps: [
          { title: 'Click New signature', body: 'The Create YARA Signature dialog opens.', actionLabel: 'Open Signatures', actionTo: '/manage/signatures' },
          { title: 'Name the rule', body: 'Enter a **Rule Name** and, optionally, a **Source** and **Description**.' },
          { title: 'Paste the rule body', body: 'Replace the sample text in **YARA Rule Definition** with your rule or rules.' },
          { title: 'Choose a status', body: '`DEPLOYED` runs it now; `NOISY` or `DISABLED` stores it without running.' },
          {
            title: 'Click Save signature',
            body: 'Success: toast `Created signature <name>`; the dialog closes and the list reloads. Deployed rules apply to new analyses; earlier results are not re-scanned (resubmit with **Ignore cache**). Syntax error: toast `Invalid YARA signature syntax: …` and the dialog keeps your text. Not an admin: `Administrator privileges required`.',
          },
        ],
      },
      {
        id: 'flow-edit',
        heading: 'Flow: edit, change status or delete',
        steps: [
          {
            title: 'Edit a rule',
            body: 'Click the pencil, change fields and click **Save signature**. Success: `Updated signature <name>`. The body is checked again. If the rule is no longer visible to you: `Signature \'<id>\' not found`.',
          },
          {
            title: 'Cycle the status',
            body: 'Click the status button; each click moves to the next status. Success: toast `<name> -> <STATUS>`. To jump straight to a status, use the edit dialog\'s **Status** select.',
          },
          {
            title: 'Delete a rule',
            body: 'Click the bin, then **Delete signature**. Success: toast `Deleted <name>` and the list reloads.',
          },
          {
            title: 'If you are not an administrator',
            body: '**New signature**, the Actions column and the clickable status button are hidden; the status is shown as a plain badge.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', '**Refresh** icon spins.'] },
            { cells: ['Empty', 'Administrators: "No signatures found. Click “New signature” to add a YARA rule." Others: "No signatures found."'] },
            { cells: ['Error', 'Toast with the message, or `Failed to load signatures`, `Failed to save signature`, `Failed to change status`, `Delete failed`.'] },
            { cells: ['Non-administrator', 'No write controls; status shown as a badge.'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/signature/`: list (any signed-in user; `query`/`q`, `offset`, `rows` default 50, maximum 500).',
          '`GET /api/v4/signature/{id}/`: one rule (any signed-in user cleared for it).',
          '`POST /api/v4/signature/`: create (admin). Duplicate ID: `409 Signature \'<id>\' already exists`.',
          '`PUT /api/v4/signature/{id}/`: update (admin).',
          '`PUT /api/v4/signature/change_status/{id}/{status}/`: `DEPLOYED`, `NOISY` or `DISABLED`, case-insensitive; anything else returns `Invalid signature status \'<x>\'; expected DEPLOYED, NOISY, or DISABLED` (admin).',
          '`DELETE /api/v4/signature/{id}/`: delete (admin).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Heuristics
  // ---------------------------------------------------------------------------
  {
    slug: 'console-heuristics',
    group: 'Console reference',
    title: 'Heuristics',
    summary:
      'The read-only Detection heuristics catalogue: each scoring rule\'s ID, service, score, cap, ATT&CK mappings and hit count, and how the filter behaves.',
    primaryAction: { label: 'Open Heuristics', to: '/manage/heuristics' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open Detection → Heuristics (`/manage/heuristics`). **Detection heuristics** is a read-only catalogue of the scoring rules analysis services can raise. Services register their heuristics when they register, so the list reflects the installed services.',
          'Any signed-in user can view it; records are filtered to the user\'s clearance. There are no create, edit or delete controls, and the API has no write endpoints for heuristics. To change how a file scores, use Signatures, Badlist/Safelist or service configuration instead.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        paragraphs: [
          'Header **Detection heuristics**, subtitle "Scoring rules, caps, ATT&CK mappings, and hit counts.", a **Refresh** button and a filter (placeholder `Filter by heuristic ID, service, ATT&CK ID, or description…`). The table shows at most 200 rows in heuristic ID order, with no paging or sort control.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**ID**', '`heur_id`'] },
            { cells: ['**Service**', '`service_name`, or the part of the ID before the first `.`'] },
            { cells: ['**Name & description**', 'Name, with the description below.'] },
            { cells: ['**Score**', 'Score pill coloured by verdict tier.'] },
            { cells: ['**Max**', '`max_score` (cap on the total this heuristic can contribute), or `—`.'] },
            { cells: ['**ATT&CK**', 'One chip per ATT&CK technique ID, or `—`.'] },
            { cells: ['**Hits**', '`stats.count`, or `0`.'] },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['**Refresh**', '—', '`GET /api/v4/heuristic/?query=<filter>&rows=200`. Failure: `Failed to load heuristics` or the server message.'] },
            {
              cells: [
                'Filter',
                'Empty',
                'Each keystroke reloads from the server with the text as a Lucene query, then the browser keeps only rows whose ID, name, service, description or ATT&CK ID contains the text (ignoring case). Bad Lucene syntax shows an error toast.',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Use plain text only in this filter',
          body: 'Field queries such as `score:>=500` or `service:YaraScanner` return results from the server but are then hidden by the browser filter, because that literal text does not appear in any row. For field queries, use Search → Heuristics.',
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Look up what a heuristic means',
            body: 'Type part of its ID (for example `YARA`), service name or description, then read **Name & description**, **Score** and **Max**. No matches: "No heuristics registered or matching filter."',
            actionLabel: 'Open Heuristics',
            actionTo: '/manage/heuristics',
          },
          {
            title: 'Find heuristics for an ATT&CK technique',
            body: 'Type the technique ID, for example `T1059`. Rows whose **ATT&CK** column contains it are shown.',
          },
          {
            title: 'See which heuristics fire most',
            body: 'Scan the **Hits** column. There is no sort control, and hit count is not sortable through the API either (`sort=` accepts only `heur_id`, `service_name`, `name`, `score` and `classification`).',
          },
          {
            title: 'Run a field query instead',
            body: 'Open Search, choose the Heuristics index and use queries such as `score:>=500`.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States and API',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', '**Refresh** icon spins.'] },
            { cells: ['Empty', '"No heuristics registered or matching filter."'] },
            { cells: ['Error', 'Toast with the message or `Failed to load heuristics`.'] },
            { cells: ['Out-of-clearance rows', 'Left out; no error.'] },
          ],
        },
        bullets: [
          '`GET /api/v4/heuristic/`: list (any signed-in user; `query`/`q`, `offset`, `rows` default 100 and maximum 500, `sort`).',
          '`GET /api/v4/heuristic/{id}/`: one heuristic (any signed-in user cleared for it).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Workflows
  // ---------------------------------------------------------------------------
  {
    slug: 'console-workflows',
    group: 'Console reference',
    title: 'Workflows',
    summary:
      'Alert triage workflows: saved Lucene queries over alerts that add labels and set priority or status, automatically on new alerts or retroactively on existing ones.',
    primaryAction: { label: 'Open Workflows', to: '/manage/workflows' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open Detection → Workflows (`/manage/workflows`). A workflow is a saved Lucene query over alerts with actions to apply to every alert it matches: add labels, set priority, set status. Enabled workflows run against each new alert; any workflow can also be run retroactively against existing alerts.',
          'Any signed-in user can view workflows they are cleared for. Create, edit, delete and **Run retroactively** are admin-only.',
        ],
        callout: {
          tone: 'info',
          title: 'Write controls are for administrators',
          body: ADMIN_WRITE_NOTE,
        },
      },
      {
        id: 'layout',
        heading: 'Layout',
        paragraphs: [
          'Header **Alert triage workflows**, subtitle "Automated alert labeling, priority, status, and retroactive runs.", **Refresh** and **Create workflow**. Up to 100 rows, most recently edited first; no filter, sort or paging. The delete dialog reads **Delete Triage Workflow**, "Permanently delete workflow `<name>`?", with **Cancel** and **Delete workflow**.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Name & query**', 'Name, with the Lucene query in code style below.'] },
            { cells: ['**Actions applied**', '`P:<priority>` chip, `S:<status>` chip, then one chip per label.'] },
            { cells: ['**State**', '**Active** (enabled) or **Paused** (disabled).'] },
            { cells: ['**Hits**', 'How many times the workflow has changed an alert.'] },
            { cells: ['**Last seen**', 'Relative time of the last change it made.'] },
            { cells: ['**Controls**', '**Run retroactively** (**Running…** while running), edit (`Edit workflow`), delete (`Delete workflow`).'] },
          ],
        },
      },
      {
        id: 'dialog',
        heading: 'Create / Edit dialog',
        paragraphs: [
          'Title **Create Triage Workflow** or **Edit Triage Workflow**. Buttons **Cancel** and **Save workflow** (**Saving…** while saving). Create sends `POST /api/v4/workflow/` (the server assigns `wf-<uuid>` and records you as creator); edit sends `PUT /api/v4/workflow/<id>/`.',
        ],
        table: {
          headers: ['Control', 'Default (create)', 'Validation and effect'],
          rows: [
            {
              cells: [
                '**Workflow Name**',
                'Empty (placeholder `Auto-escalate Ransomware`)',
                'Blank: "Workflow name and query are required." Server: `Workflow \'name\' is required`.',
              ],
            },
            {
              cells: [
                '**Match Query (Lucene)**',
                '`score:>=500` (placeholder `score:>=800 AND yara:ransom*`)',
                'Checked against the alert index; parser errors such as `unexpected token at position …` show as a toast. Unknown paths fall back to the stored alert JSON, for example `al.yara:*`. The placeholder\'s `yara:` is not an alert field.',
              ],
            },
            {
              cells: [
                '**Labels to Apply (comma-separated)**',
                '`TRIAGED` (placeholder `RANSOMWARE, ESCALATED`)',
                'Split on commas, trimmed, converted to upper case, blanks removed. Empty sends `[]`, which on edit removes every label from the workflow.',
              ],
            },
            { cells: ['**Set Priority**', '`HIGH`', 'Options **No change**, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. **No change** sends `null`.'] },
            { cells: ['**Set Status**', '`MALICIOUS`', 'Options **No change**, `ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS`. **No change** sends `null`.'] },
            { cells: ['**Workflow enabled for incoming alerts**', 'Ticked', 'Sets `enabled`.'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Review the defaults before saving',
          body: 'A new workflow pre-fills `score:>=500`, label `TRIAGED`, priority `HIGH` and status `MALICIOUS`. Saved unchanged, it marks every alert scoring 500 or more as malicious.',
        },
      },
      {
        id: 'how-applied',
        heading: 'How workflows apply',
        bullets: [
          'Every enabled workflow is checked against each new alert as it is created. **Run retroactively** runs one workflow against all existing matching alerts, within the clearance shared by the workflow, its creator and editor, and you. It runs even if the workflow is **Paused**.',
          'Order: workflows that set `MALICIOUS` run first, then `NON-MALICIOUS`, `ASSESS`, `TRIAGED`, then those with no status; ties by name, then ID.',
          'Labels are added if missing. Workflows never remove labels.',
          'Priority is set only if no analyst or earlier workflow has set one on that alert.',
          'Status is set only if the alert is not already `MALICIOUS`, `NON-MALICIOUS` or `ASSESS`; `TRIAGED` can be overwritten.',
          'Each change is recorded in the alert\'s event log with the workflow name and increases **Hits** and **Last seen**.',
          'A workflow whose creator is disabled or lacks clearance does not apply. When a user is disabled, demoted, loses a role or has their clearance lowered, the enabled workflows they created are set to **Paused**.',
          'The page never sends a classification: new workflows get the unrestricted marking and edits keep the existing one. If an admin edits a workflow created by someone whose clearance the editor does not cover, the editor becomes its creator.',
        ],
      },
      {
        id: 'flow-create',
        heading: 'Flow: create a workflow',
        steps: [
          { title: 'Click Create workflow', body: 'The dialog opens with the defaults above.', actionLabel: 'Open Workflows', actionTo: '/manage/workflows' },
          { title: 'Enter a Workflow Name', body: 'For example `Auto-tag phishing`.' },
          { title: 'Replace the Match Query', body: 'For example `labels:PHISHING AND score:>=100`.' },
          { title: 'Enter labels', body: 'For example `PHISHING, AUTO`.' },
          { title: 'Choose priority and status', body: 'Pick values for **Set Priority** and **Set Status**, or **No change**.' },
          { title: 'Leave the workflow enabled', body: 'Keep **Workflow enabled for incoming alerts** ticked.' },
          {
            title: 'Click Save workflow',
            body: 'Success: toast `Created workflow "<name>"`; it applies to new alerts from now on. Missing name or query: "Workflow name and query are required." Bad query: toast with the parser message. Not an admin: `Administrator privileges required`.',
          },
        ],
      },
      {
        id: 'flow-other',
        heading: 'Flow: run retroactively, edit, pause or delete',
        steps: [
          {
            title: 'Apply a workflow to existing alerts',
            body: 'Click **Run retroactively**. Success: toast `Workflow "<name>" ran retroactively: <matched> matched, <updated> updated` (matched alerts versus alerts actually changed). Errors: `Administrator privileges required`, or `workflow \'<id>\' has missing or invalid classification \'<c>\'`.',
          },
          {
            title: 'Edit a workflow',
            body: 'Click the pencil, change fields and click **Save workflow**. Success: toast `Updated workflow "<name>"`.',
          },
          {
            title: 'Pause or resume',
            body: 'Edit the workflow, untick or tick **Workflow enabled for incoming alerts**, and save. **State** shows **Paused** or **Active**.',
          },
          {
            title: 'Delete a workflow',
            body: 'Click the bin, then **Delete workflow**. Success: toast `Deleted workflow "<name>"`. Changes it already made to alerts are kept.',
          },
        ],
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'Priority and status cannot be cleared from the console',
          body: 'On edit, **No change** sends `null`, which the server treats as "not supplied" and keeps the old priority or status. To clear one, delete and recreate the workflow, or call the API with an empty string.',
        },
      },
      {
        id: 'states',
        heading: 'States and API',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', '**Refresh** icon spins.'] },
            { cells: ['Empty', '"No triage workflows configured."'] },
            { cells: ['Error', 'Toast with the message, or `Failed to load workflows`, `Failed to save workflow`, `Retroactive run failed`, `Delete failed`.'] },
            { cells: ['Non-administrator', '**Create workflow** and the Controls column are hidden.'] },
          ],
        },
        bullets: [
          '`GET /api/v4/workflow/`: list (any signed-in user; default 100 rows, maximum 500).',
          '`GET /api/v4/workflow/{id}/`: one workflow (any signed-in user cleared for it).',
          '`POST /api/v4/workflow/`, `PUT /api/v4/workflow/{id}/`, `DELETE /api/v4/workflow/{id}/`: create, update, delete (admin).',
          '`POST /api/v4/workflow/{id}/run/`: retroactive run, returns `{ matched, updated }` (admin).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Badlist and Safelist
  // ---------------------------------------------------------------------------
  {
    slug: 'console-lists',
    group: 'Console reference',
    title: 'Badlist and Safelist',
    summary:
      'Known-malicious and known-benign hashes and IOC tags: how entries change scoring, and how to add, disable and remove them.',
    primaryAction: { label: 'Open Badlist', to: '/manage/badlist' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The Badlist (`/manage/badlist`) holds known-malicious file hashes and IOC tags; the Safelist (`/manage/safelist`) holds known-benign ones. Both are under Detection and use the same page, differing only in name, wording and API path.',
          'Any signed-in user can list entries, filtered to their clearance. Add, enable/disable and remove are admin-only.',
        ],
        table: {
          headers: ['Page', 'Subtitle'],
          rows: [
            {
              cells: ['**Badlist**', '"Known-malicious hashes and IOCs triggering immediate malicious verdicts."'],
              actionLabel: 'Open Badlist',
              actionTo: '/manage/badlist',
            },
            {
              cells: ['**Safelist**', '"Known-benign hashes and IOCs suppressing false positives."'],
              actionLabel: 'Open Safelist',
              actionTo: '/manage/safelist',
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Write controls are for administrators',
          body: ADMIN_WRITE_NOTE,
        },
      },
      {
        id: 'effect',
        heading: 'How entries affect analysis',
        bullets: [
          'File hash on the badlist: the `SafelistBadlist` service (FILTER stage) adds a +1000 heuristic, so the file reaches **Critical**.',
          'File hash on the safelist: a −1000 heuristic, and the file is dropped from further analysis unless **Deep scan** was set. A badlist match always wins over a safelist match.',
          'Tag on the badlist: any tag any service produces with this type and value is flagged as a badlist hit. The file name is also checked as tag type `file.name.extracted`.',
          'Tag on the safelist: matching tags move to a "safelisted" set. If every tag in a result section is safelisted, that section\'s positive score is suppressed.',
          'Only enabled entries the analysis is cleared for are used. Existing results are not re-scored; resubmit with **Ignore cache** to re-evaluate a file.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout and page controls',
        paragraphs: [
          'Header with **Refresh** and **Add entry**, a filter (placeholder `Filter by hash, tag type, or value…`) and a table of at most 100 entries, most recently updated first, with no paging or sort control. Table columns: **Enabled** (switch), **Type** (`file`, `tag` or `signature`), **Indicator (hash / tag)** (`<tag type>: <tag value>` for tags, otherwise SHA-256, SHA-1, MD5 or the ID), **Sources & reason** (reasons joined with `; `, or `—`), **Added**, and **Actions** (bin, `Delete from Badlist` / `Delete from Safelist`). Signature-type entries (safelist only, created through the API) are listed but cannot be created here.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['**Refresh**', '—', '`GET /api/v4/<kind>/?rows=100`. Failure: `Failed to load badlist` / `Failed to load safelist` or the server message.'] },
            { cells: ['**Add entry**', '—', 'Opens the Add entry dialog.'] },
            {
              cells: [
                'Filter',
                'Empty',
                'Filters loaded rows in the browser by entry ID, SHA-256, tag type and value. It does not match SHA-1 or MD5 values, except through the entry ID (which is the hash you added).',
              ],
            },
            {
              cells: [
                '**Enabled** switch (`Disable entry <id>` / `Enable entry <id>`)',
                'Current state',
                '`PUT /api/v4/<kind>/enable/<id>/` with `{ "enabled": <bool> }`. Success: `Entry enabled` / `Entry disabled`. Missing entry: `Badlist entry \'<id>\' not found`.',
              ],
            },
            { cells: ['Delete (bin)', '—', 'Opens **Remove Badlist Entry** / **Remove Safelist Entry** with **Cancel** and **Remove entry**.'] },
          ],
        },
      },
      {
        id: 'dialog',
        heading: 'Add entry dialog',
        paragraphs: [
          'Title **Add Badlist Entry** or **Add Safelist Entry**, with tabs **File hash** (default) and **IOC tag**, a **Reason** field and buttons **Cancel** and **Add to Badlist** / **Add to Safelist** (**Adding…** while saving). Cancel keeps typed values for next time.',
        ],
        table: {
          headers: ['Control', 'Default', 'Validation and effect'],
          rows: [
            {
              cells: [
                '**File Hash (SHA256 / SHA1 / MD5)**',
                'Empty (placeholder `64-character SHA256 hex digest`)',
                'Blank: "Enter a SHA256, SHA1, or MD5 hash." Trimmed and lower-cased; length 64 → SHA-256, 40 → SHA-1, 32 → MD5. There is no hex or format check: any other length is stored as a SHA-256 as typed. The entry ID is the hash.',
              ],
            },
            {
              cells: [
                '**Tag Type**',
                '`network.static.domain`',
                'Free text; must exactly match the type services emit (for example `network.static.domain`, `network.static.ip`, `network.static.uri`, `file.name.extracted`). Case-sensitive. Missing type or value: "Enter both tag type and tag value."',
              ],
            },
            { cells: ['**Tag Value**', 'Empty (placeholder `evil.example.com`)', 'The entry ID is the SHA-256 of `"<type>: <value>"`.'] },
            {
              cells: [
                '**Reason**',
                'Empty (placeholder `Analyst justification`)',
                'Over 512 bytes: `Source reason exceeds maximum length of 512 bytes`. Blank becomes `Added manually to badlist` (or safelist). The source is your username, type `user`.',
              ],
            },
            {
              cells: [
                '**Add to Badlist** / **Add to Safelist**',
                '—',
                '`POST /api/v4/<kind>/` with `enabled: true`. Errors: `Administrator privileges required`, `Insufficient classification clearance`, `Cannot merge badlist entry with mismatched entry_type`.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Adding an existing entry merges it',
          body: 'If the entry ID already exists, your source and reason are appended, the entry is re-enabled, and its classification is raised if needed. There is no "already exists" error. New entries get the unrestricted classification because the page never sends one.',
        },
      },
      {
        id: 'flow-hash',
        heading: 'Flow: add a file hash',
        steps: [
          { title: 'Open the list and click Add entry', body: 'Use Badlist for malicious hashes or Safelist for benign ones.', actionLabel: 'Open Badlist', actionTo: '/manage/badlist' },
          { title: 'Paste the hash', body: 'Leave **File hash** selected and paste a SHA-256, SHA-1 or MD5.' },
          { title: 'Enter a reason', body: 'For example a ticket number.' },
          {
            title: 'Click Add to Badlist or Add to Safelist',
            body: 'Success: toast `Added entry to Badlist` (or Safelist); the dialog closes and the table reloads. Blank hash: "Enter a SHA256, SHA1, or MD5 hash." Not an admin: `Administrator privileges required`.',
          },
        ],
      },
      {
        id: 'flow-tag',
        heading: 'Flow: add an IOC tag',
        steps: [
          { title: 'Open the IOC tag tab', body: 'Click **Add entry**, then **IOC tag**.', actionLabel: 'Open Safelist', actionTo: '/manage/safelist' },
          { title: 'Set the tag type', body: 'Keep or change **Tag Type** (default `network.static.domain`).' },
          { title: 'Enter the tag value', body: 'For example `evil.example.com`.' },
          {
            title: 'Add the entry',
            body: 'Enter a **Reason** and click **Add to …**. Success: toast `Added entry to <list>`. Missing type or value: "Enter both tag type and tag value."',
          },
        ],
      },
      {
        id: 'flow-manage',
        heading: 'Flow: add from a submission, disable or remove',
        steps: [
          {
            title: 'Add a hash from a submission',
            body: 'The file inspector on a submission\'s detail page has **Badlist** and **Safelist** buttons that add that file\'s hashes. They are shown only to administrators.',
            actionLabel: 'Open Submissions',
            actionTo: '/submissions',
          },
          {
            title: 'Disable or re-enable an entry',
            body: 'Click the **Enabled** switch. Success: toast `Entry disabled` or `Entry enabled` and the switch changes without reloading. For non-administrators the switch is disabled (tooltip "Only administrators can change list entries").',
          },
          {
            title: 'Remove an entry',
            body: 'Click the bin, then **Remove entry**. Success: toast `Removed entry from Badlist` (or Safelist); the table reloads. Non-administrators do not see the bin.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States and API',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', '**Refresh** icon spins.'] },
            { cells: ['Empty', '"No badlist entries found." or "No safelist entries found." (also when the filter matches nothing).'] },
            { cells: ['Error', 'Toast with the message, or `Failed to load <kind>`, `Failed to update entry`, `Failed to add to <kind>`, `Delete failed`.'] },
            { cells: ['Non-administrator', '**Add entry** and the Actions column are hidden; the Enabled switch is disabled.'] },
          ],
        },
        bullets: [
          '`GET /api/v4/badlist/`, `GET /api/v4/safelist/`: list (any signed-in user; `query`/`q`, `offset`, `rows` up to 500, `sort`).',
          '`GET /api/v4/badlist/{id}/`, `GET /api/v4/safelist/{id}/`: one entry (any signed-in user cleared for it).',
          '`POST /api/v4/badlist/`, `POST /api/v4/safelist/`: add or merge (admin).',
          '`PUT /api/v4/badlist/enable/{id}/`, `PUT /api/v4/safelist/enable/{id}/`: enable or disable (admin).',
          '`DELETE /api/v4/badlist/{id}/`, `DELETE /api/v4/safelist/{id}/`: remove (admin).',
        ],
      },
    ],
  },
];
