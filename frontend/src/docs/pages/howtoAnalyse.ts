import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // How-to: Clean a file
  // ---------------------------------------------------------------------------
  {
    slug: 'clean-a-file',
    group: 'How-to guides',
    title: 'Clean an untrusted file (CDR)',
    summary:
      'Strip macros, scripts, metadata and hidden payloads from a document, image or archive and download a rebuilt copy. Clean file is self-service: any signed-in user can use it, and nothing is stored as a submission.',
    primaryAction: { label: 'Open Clean file', to: '/clean' },
    sections: [
      {
        id: 'before-you-start',
        heading: 'Before you start',
        paragraphs: [
          'Clean file runs Content Disarm and Reconstruction (CDR) on one file at a time and returns the result straight away. The rebuilt file is kept only in your browser tab; Gantry does not store the file or create a submission. A CDR telemetry event is still sent to any configured SIEM sinks.',
          'The drop zone accepts PDF, Office, Visio, OLE2, EPUB, HTML/SVG, images, and ZIP/7z/TAR archives. Gantry identifies the file from its content and name, so you can drop any file; types that no CDR engine handles come back as `Unsupported`. Uploads are limited to 100 MiB.',
        ],
        bullets: [
          'PDF (`.pdf`): rebuilds the reachable object graph; JavaScript, actions, forms, embedded files, links, signatures and metadata are handled according to the policy.',
          'Microsoft Office OOXML (`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm` and templates), Visio (`.vsdx` and related), and legacy OLE2 Office files (`.doc`, `.xls`, `.ppt`, `.msg`).',
          'OpenDocument, RTF, email, calendar and contact files (`.odt`, `.ods`, `.odp`, `.rtf`, `.eml`, `.ics`, `.vcf`), and delimited text (`.csv`, `.tsv`).',
          'Images (`.jpg`, `.png`, `.gif`, `.bmp`, `.webp`, `.tif`, `.ico` and others): decoded and re-encoded, which drops EXIF/XMP metadata and trailing data.',
          'Web markup (`.html`, `.htm`, `.xhtml`, `.svg`, `.svgz`, `.xml`): removes scripts, event handlers, `javascript:` URIs, embedded objects and XML entities.',
          'Archives (`.zip`, `.7z`, `.tar`, `.gz`, `.tgz` and others): each member is rebuilt recursively under the policy’s archive limits.',
        ],
      },
      {
        id: 'choose-policy',
        heading: 'Choose a CDR policy',
        paragraphs: [
          'The `Policy` select lists every CDR policy on the server, built-ins first. The default selection is `default`. The three built-in policies differ mainly in what they do with risky content:',
        ],
        table: {
          headers: ['Policy', 'Behaviour', 'Use it when'],
          rows: [
            {
              cells: [
                '`default`',
                'Sanitises almost everything: macros, scripts, actions, links, signatures and metadata are removed and the file is rebuilt. Embedded images in PDF and Office files are kept.',
                'You want a usable clean copy of an everyday document.',
              ],
            },
            {
              cells: [
                '`strict`',
                'Disallows high-risk content outright (for example PDF JavaScript, Office macros, ActiveX, DDE, embedded files, HTML scripts). A file containing it is blocked rather than cleaned.',
                'A file with active content should be rejected, not repaired.',
              ],
            },
            {
              cells: [
                '`permissive`',
                'Still sanitises scripts and macros, but allows links, signatures, metadata, comments and tracked changes.',
                'You need the document to stay as close to the original as possible.',
              ],
            },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'Check exactly what a policy does',
          body: 'Click `Inspect rules` under the policy name to open it on the Policies page (`/manage/policies`). Administrators can tune or clone policies there.',
        },
      },
      {
        id: 'ui-steps',
        heading: 'Clean a file in the console',
        steps: [
          {
            title: 'Open Clean file',
            body: 'Click Sanitize & transfer → Clean file in the left navigation.',
            actionLabel: 'Go to Clean file',
            actionTo: '/clean',
          },
          {
            title: 'Select a policy',
            body: 'Pick a policy in the `Policy` select (default `default`).',
          },
          {
            title: 'Choose the file',
            body: 'Drop a file on the drop zone or click it to browse. Only one file is used. The action row reads `Ready to apply <policy> policy to <file>.`',
          },
          {
            title: 'Click Clean & rebuild',
            body: 'The button shows `Rebuilding…` while the server works. The four-stage strip (`Inspect`, `Sanitise`, `Rebuild`, `Deliver`) is animated by the browser and does not show real server progress.',
          },
          {
            title: 'Read the outcome and download',
            body: 'Check the outcome label (see below). If it is `Sanitised` or `Clean`, click `Download clean file`. If the request fails, a red toast shows the server message (for example `CDR policy \'<name>\' not found`) and the strip resets.',
          },
        ],
      },
      {
        id: 'outcomes',
        heading: 'What the outcome means',
        table: {
          headers: ['Outcome', 'Meaning', 'What to do next'],
          rows: [
            {
              cells: [
                '`Sanitised`',
                'Active content was removed and the file was rebuilt. Toast: `Rebuilt "<name>" safely (<n> threat elements removed)`.',
                'Download the clean file. Review `Sanitisation items` on the `Summary` tab to see what was removed.',
              ],
            },
            {
              cells: [
                '`Clean`',
                'The file was verified structurally clean. Toast: `Verified "<name>" clean — ready for delivery`.',
                'Download the clean file.',
              ],
            },
            {
              cells: [
                '`Disallowed`',
                'The policy blocked the file, or an engine limit was hit (for example the file is larger than the policy’s `Max Input Size`). No file is returned.',
                'Read `Issue items` for the cause. Try a less restrictive policy, or supply a password if the file is encrypted.',
              ],
            },
            {
              cells: [
                '`Unsupported`',
                'No CDR engine can rebuild this format. No file is returned.',
                'Analyse the file on Submit instead.',
              ],
              actionLabel: 'Open Submit',
              actionTo: '/submit',
            },
          ],
        },
      },
      {
        id: 'encrypted-files',
        heading: 'Clean a password-protected PDF, ZIP or 7z',
        steps: [
          {
            title: 'Run the file without a password',
            body: 'The result is `Disallowed` with an issue such as `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`. The password box is highlighted and reads `File is encrypted — enter password and re-run to decrypt & disarm in memory.`',
          },
          {
            title: 'Enter the password',
            body: 'Type it into `File password (optional)`. Use the eye button to check it. The password is used only in memory and is never stored.',
          },
          {
            title: 'Click Clean & rebuild again',
            body: 'With the right password the file is decrypted and disarmed (`Sanitised` or `Clean`). With a wrong password, or a password over 256 characters (ignored without an error), it stays `Disallowed`.',
          },
        ],
      },
      {
        id: 'archives',
        heading: 'Clean an archive',
        paragraphs: [
          'The policy’s archive settings apply: recursion, depth, file count, size, executables, path normalisation and what to do with a disallowed member. The `Summary` tab adds `Archive manifest` and `Archive members` panels. Members renamed for path safety show `Path normalised: <original>`; blocked members appear under `Failed or disallowed entries` with a reason. The downloaded archive contains a `manifest.json` and `.txt` placeholders when the policy enables them.',
        ],
      },
      {
        id: 'report-tabs',
        heading: 'Read and keep the report',
        bullets: [
          '`Summary`: archive panels (if any) and five item tables: `Sanitisation items`, `Allowed items`, `Remedy items`, `Issue items` and `Content items`. Item IDs are the permanent CDR catalogue IDs listed on the Policies page.',
          '`XML report`: the raw XML analysis report, with `Copy XML`.',
          '`JSON report`: the report object, with `Copy JSON`.',
          'The `XML report` and `JSON report` buttons in the outcome card save the reports as files named `<original name>.analysis-report.xml` and `.json`.',
          'Click `Clear` to start again. The selected policy and password are kept.',
        ],
      },
      {
        id: 'api-cdr',
        heading: 'Clean a file through the API',
        paragraphs: [
          'Call `POST /api/v4/cdr/protect` from email gateways, upload handlers or scripts. Use an API key with the `W` ACL. The `format` query parameter chooses the response: `json` (default; report plus base64 clean file), `xml` (XML report only) or `binary` (the clean file itself). With `format=binary`, a `Disallowed` or `Unsupported` result returns HTTP 422 with the JSON report and never the original bytes.',
          'Every response carries `X-Gantry-CDR-Outcome`, `X-Gantry-CDR-Engine`, `X-Gantry-CDR-Policy`, `X-Gantry-CDR-Sanitised-Count`, `X-Applied-Policy`, `X-Gantry-Result-Code` and `X-Gantry-Result-Label` headers.',
        ],
        code: {
          label: 'Sanitise a macro-enabled document and save the clean file',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/cdr/protect?policy=strict&format=binary" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -F "bin=@./invoice.docm" \\
  -D headers.txt -o invoice-clean.docx`,
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // How-to: Investigate malware
  // ---------------------------------------------------------------------------
  {
    slug: 'investigate-malware',
    group: 'How-to guides',
    title: 'Scan & investigate a suspicious file',
    summary:
      'Submit files, a URL, a stored hash or a text snippet for full analysis, read the result on the submission page, and triage the alerts it raises.',
    primaryAction: { label: 'Open Submit', to: '/submit' },
    sections: [
      {
        id: 'submit-steps',
        heading: 'Submit a sample',
        steps: [
          {
            title: 'Open Submit',
            body: 'Click Triage → Submit. For a quick scan with your profile defaults, you can instead drop a file on the Quick scan box on Overview.',
            actionLabel: 'Go to Submit',
            actionTo: '/submit',
          },
          {
            title: 'Add the sample',
            body: 'On `File upload`, drop files or click `Choose files` (several files are allowed). On `URL, hash, or text`, paste one of: a single `http(s)://` URL, a 64-character SHA-256 of a file already stored in Gantry, or a script or other text snippet.',
          },
          {
            title: 'Set the parameters',
            body: 'Optionally add a `Description` and, for encrypted PDF/ZIP/7z files, a password. Choose `Classification` (default: your deployment’s unrestricted marking), `Priority` (default `Medium (1000)`), `TTL (days)` (default `30`) and `Max extraction depth` (default `5`, server range 1–10).',
          },
          {
            title: 'Choose the scan flags',
            body: '`Deep scan` (off) stops a safelisted file from being dropped early, so every service still runs. `Ignore cache` (off) re-runs services instead of reusing earlier results. `Generate alert` is on by default and creates an alert whatever the score.',
          },
          {
            title: 'Pick services and start',
            body: 'All enabled services are ticked by default. Click `Start analysis`. On success a toast shows `Submission created (<sid>)` and the submission page opens and updates live. If you are not cleared for the chosen classification, the toast reads `Insufficient classification clearance`.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'URLs are not fetched',
          body: 'A submitted URL is wrapped in a Windows Internet Shortcut (`.url`) file and analysed statically. Gantry does not download the page. A pasted hash only re-analyses a file that is already in Gantry’s file store; an unknown hash returns `file \'<sha>\' not found`.',
        },
      },
      {
        id: 'read-results',
        heading: 'Read the submission',
        steps: [
          {
            title: 'Check the score and verdict',
            body: 'The header shows `max_score` and a verdict: `SAFE` (below 0), `INFO` (0–99), `SUSPICIOUS` (100–499), `MALICIOUS` (500–999) or `HIGHLY MALICIOUS` (1000 and above). While the state is **Analyzing** the page updates over a WebSocket and polls every 3 seconds.',
          },
          {
            title: 'Use the Detection summary',
            body: 'Click a MITRE ATT&CK technique, heuristic or extracted IOC chip to highlight the files and result sections that produced it. You can select several; `Clear highlight` resets them.',
          },
          {
            title: 'Walk the File tree',
            body: 'Extracted children (archive members, decoded payloads) are nested under their parent with their own score. Click a file to load it in the inspector.',
          },
          {
            title: 'Inspect the file',
            body: 'On `Analysis Results`, expand each service card (for example `YaraScanner`, `FrankenStrings`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp`, `VulnSbom`, `CdrSanitizer`). Use `Hex Viewer` and `Strings Viewer` for low-level detail and `Errors` for service failures.',
          },
          {
            title: 'Download or act on the file',
            body: 'Use `Raw`, `ZIP` (password `infected`) or `CaRT` to download the sample, or `CDR Disarm` to preview and download a clean copy under the `default` policy. `Badlist` and `Safelist` add the hash to a list, but only administrators can save; other users get `Administrator privileges required`.',
          },
        ],
      },
      {
        id: 'triage-alerts',
        heading: 'Triage the alert',
        paragraphs: [
          'An alert is created when a submission was made with `Generate alert` ticked (the Submit default), or when its score reaches the alert threshold (default 500, `--alert-threshold` / `GANTRY_ALERT_THRESHOLD`). With the default Submit settings, low-scoring submissions also create alerts.',
        ],
        steps: [
          {
            title: 'Open Triage → Alerts',
            body: 'The page loads the newest 50 alerts that match the filters. Use the search box and the status, priority and verdict selects to narrow the queue.',
            actionLabel: 'Go to Alerts',
            actionTo: '/alerts',
          },
          {
            title: 'Open an alert in the drawer',
            body: 'Click a row. In the drawer, click `Claim ownership`, then set `Status` (`ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS`) and `Priority` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).',
          },
          {
            title: 'Record your verdict and labels',
            body: 'Click `Malicious (N)` or `Non-Malicious (N)` to vote; voting does not change the status or the score. Add labels such as `PHISHING` (stored in upper case). Click `Submission` to return to the full analysis.',
          },
          {
            title: 'Search across everything with /',
            body: 'Press `/` anywhere in the console and type a hash, keyword or Lucene query, for example `max_score:>=500 AND state:completed` on Submissions, or `verdict:highly_malicious` on Alerts.',
            actionLabel: 'Go to Search',
            actionTo: '/search',
          },
        ],
        callout: {
          tone: 'warn',
          title: 'Critical alerts are hidden by the verdict filter',
          body: 'The `All Verdicts` select has no option for `highly_malicious`, so alerts scoring 1000 or more appear only under "All". Search `verdict:highly_malicious` or `score:[1000 TO *]` to find them. List and search failures on the Alerts page are not reported; press `Refresh` if the table looks stale.',
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Clean file
  // ---------------------------------------------------------------------------
  {
    slug: 'console-clean-file',
    group: 'Console reference',
    title: 'Clean file (/clean)',
    summary:
      'Every control, outcome, report field and error on the Clean file page, which runs synchronous CDR on one file under a chosen policy.',
    primaryAction: { label: 'Open Clean file', to: '/clean' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Clean file runs Content Disarm and Reconstruction on a single file and returns an outcome, a downloadable rebuilt file (when there is one) and the analysis report as tables, XML and JSON. Nothing is stored as a submission. A CDR telemetry event (source `api_cdr`) is sent to configured SIEM sinks.',
          'Any signed-in user can use it; no administrator rights are needed and there is no separation of duties. An API key needs the `W` ACL to call the endpoint. Navigation: Sanitize & transfer → Clean file.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Page header: title `Clean file`, subtitle `Strip active content and rebuild files by policy.`, and a `Manage policies` button (to `/manage/policies`).',
          '`File sanitization` panel: the `Policy` select; a `<name> — <description>` line with `Inspect rules` (only when the server returned a description); the drop zone; the `File password (optional)` box; the action row with a status sentence, `Clear` and `Clean & rebuild`; and the four-stage strip `Inspect`, `Sanitise`, `Rebuild`, `Deliver` (shows `<n> ms` on `Deliver` after a run).',
          'Outcome report, after a successful response: the outcome summary card with download buttons and two rows of metrics, then the report tabs `Summary` (with a count badge), `XML report` and `JSON report`.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                '`Manage policies`',
                'Link button',
                'Opens `/manage/policies`.',
              ],
              actionLabel: 'Policies',
              actionTo: '/manage/policies',
            },
            {
              cells: [
                '`Policy`',
                'Every policy from the server, built-ins first, then by name. Default `default` (or the first policy if there is no `default`). If the list fails or is empty: `default`, `strict`, `permissive`.',
                'Sent as the `policy` query parameter. Changing it does not clear an existing result.',
              ],
            },
            {
              cells: [
                '`Inspect rules`',
                'Link',
                'Opens `/manage/policies?policy=<selected>`.',
              ],
            },
            {
              cells: [
                'Drop zone',
                'Click, Enter/Space or drag and drop. Text: `Drop a file here, or click to browse`.',
                'Single file; only the first dropped file is used. The browse dialog is filtered to 66 extensions; drag and drop is not filtered. Choosing a file clears any previous result.',
              ],
            },
            {
              cells: [
                '`File password (optional)`',
                'Password input, empty',
                'Trimmed and sent as the multipart field `password` only if non-empty. Used only in memory to unlock PDF, ZIP or 7z files. Passwords over 256 characters are ignored without an error.',
              ],
            },
            {
              cells: [
                'Show/hide password',
                'Icon button, hidden by default',
                'Switches the input between masked and plain text.',
              ],
            },
            {
              cells: [
                '`Clear`',
                'Shown only when a file is selected; disabled while processing',
                'Clears the file, result, strip and elapsed time. The policy and password are kept.',
              ],
            },
            {
              cells: [
                '`Clean & rebuild` / `Rebuilding…`',
                'Disabled with no file or while processing',
                'Sends `POST /api/v4/cdr/protect/?policy=<name>&format=json` as `multipart/form-data` with a `bin` part and optional `password`.',
              ],
            },
            {
              cells: [
                '`Download clean file`',
                'Shown when a clean file was returned and the outcome is `sanitised` or `clean`',
                'Saves the rebuilt file as the sanitised filename (or `clean_<original name>`).',
              ],
            },
            {
              cells: [
                '`Blocked — download disabled` / `Unsupported — not rebuilt`',
                'Badges, not buttons',
                'Shown for `Disallowed` and `Unsupported` outcomes.',
              ],
            },
            {
              cells: [
                '`XML report` / `JSON report` (card buttons)',
                'XML shown when an XML report is present; JSON always shown with a result',
                'Save `<original name>.analysis-report.xml` or `.json`.',
              ],
            },
            {
              cells: [
                '`Summary` / `XML report` / `JSON report` tabs',
                '`Summary` is selected after each run',
                'Switch the report panel.',
              ],
            },
            {
              cells: [
                'Copy buttons (SHA-256, `Copy XML`, `Copy JSON`)',
                '—',
                'Copy to the clipboard; the label changes to `Copied` for 1.6 seconds.',
              ],
            },
          ],
        },
      },
      {
        id: 'outcomes',
        heading: 'Outcomes',
        table: {
          headers: ['Outcome', 'Label and headline', 'Colour', 'Clean file returned'],
          rows: [
            { cells: ['`sanitised`', '`Sanitised` · `Active content removed and file rebuilt`', 'Teal', 'Yes'] },
            { cells: ['`clean`', '`Clean` · `File verified structurally clean`', 'Green', 'Yes'] },
            { cells: ['`disallowed`', '`Disallowed` · `File blocked by active CDR policy`', 'Red', 'No'] },
            {
              cells: [
                '`unsupported` (and any other value)',
                '`Unsupported` · `Format not supported for structural reconstruction`',
                'Amber',
                'No',
              ],
            },
          ],
        },
      },
      {
        id: 'metrics',
        heading: 'Outcome summary metrics',
        paragraphs: [
          'Under the headline is the line `Policy <name> · Engine <engine> · <n> sanitised, <n> allowed, <n> remedies, <n> issues`, followed by eight metric cells.',
        ],
        table: {
          headers: ['Cell', 'Content'],
          rows: [
            {
              cells: [
                '`Size (original → rebuilt)`',
                '`<original> → <rebuilt>` and `Delta: +<n>`, `-<n>` or `0 B`, in 1024-based units.',
              ],
            },
            {
              cells: [
                '`Rebuilt output & MIME`',
                'The rebuilt file name, or `None (blocked by policy)` / `Not rebuilt (unsupported)`, with the MIME type underneath (default `application/octet-stream`).',
              ],
            },
            {
              cells: [
                '`Original SHA-256`',
                'First 22 characters and `…`, a copy button, and `Elapsed: <n> ms`.',
              ],
            },
            {
              cells: [
                '`Rebuilt SHA-256`',
                'Truncated hash (copy button for Sanitised or Clean only), or `None (blocked)` / `Not rebuilt (unsupported)`. Sub-line: `Digest changed (reconstructed)`, `Digest identical (clean)`, `No output emitted (disallowed)`, `Not rebuilt (unsupported)` or `No output emitted`.',
              ],
            },
            {
              cells: [
                '`Result code`',
                '`<code> · <label>`, for example `48 · Sanitised` (see the table below).',
              ],
            },
            {
              cells: [
                '`Complexity`',
                '`log10(object count)` to two decimal places, capped at 10.00, or `—`.',
              ],
            },
            {
              cells: [
                '`Applied policy`',
                'Policy name and source: `(Default)`, `(Named)`, `(Dynamic)` or `(Fallback)`. `Fallback` means no `default` policy was stored and the engine’s built-in preset was used.',
              ],
            },
            {
              cells: [
                '`Detection method`',
                'How the file type was detected, in title case (for example `Content Heuristic`), with the detected type in brackets.',
              ],
            },
          ],
        },
      },
      {
        id: 'result-codes',
        heading: 'Result codes',
        table: {
          headers: ['Code', 'Label'],
          rows: [
            { cells: ['0', 'No Threat Detected'] },
            { cells: ['1', 'Infected'] },
            { cells: ['2', 'Suspicious'] },
            { cells: ['3', 'Failed'] },
            { cells: ['7', 'Allowlisted'] },
            { cells: ['8', 'Blocklisted'] },
            { cells: ['9', 'Exceeded Archive Depth'] },
            { cells: ['12', 'Encrypted Archive'] },
            { cells: ['13', 'Exceeded Archive Size'] },
            { cells: ['14', 'Exceeded Archive File Number'] },
            { cells: ['15', 'Password Protected Document'] },
            { cells: ['17', 'Type Mismatch'] },
            { cells: ['21', 'YARA Rule Matched'] },
            { cells: ['23', 'Unsupported File Type'] },
            { cells: ['30', 'Blocked by CDR'] },
            { cells: ['31', 'Timeout Exceeded'] },
            { cells: ['48', 'Sanitised'] },
            { cells: ['55', 'Rejected'] },
            { cells: ['60', 'Exceeded Archive Expansion Factor'] },
            { cells: ['74', 'Structural Limit Exceeded'] },
          ],
        },
      },
      {
        id: 'summary-tab',
        heading: 'Summary tab',
        paragraphs: [
          'The tab badge is the total number of report items plus archive members. Panels appear in this order: `Archive manifest` (only when the report has one: `Rebuilt entries` and `Failed or disallowed entries`), `Archive members` (only when there are members; columns `Member path`, `Engine / type`, `Outcome`, `Size (orig → clean)`, `Sanitised / issues`), then five item tables that are always shown.',
          'Each item table has the columns `ID` (`#<item_id>`), `Code`, `Severity`, `Location`, `Description`, `Count` (`×<n>`) and `Action`. Item IDs are the permanent catalogue IDs shown on the Policies page; when reading a table, rely on the code rather than the number.',
        ],
        table: {
          headers: ['Table', 'Contains', 'Empty text'],
          rows: [
            {
              cells: [
                '`Sanitisation items`',
                'Active threats, macros, scripts or external references removed.',
                '`No active threat elements required sanitisation.`',
              ],
            },
            {
              cells: [
                '`Allowed items`',
                'Constructs explicitly permitted by the policy.',
                '`No policy-allowed constructs recorded.`',
              ],
            },
            {
              cells: [
                '`Remedy items`',
                'Structural repairs, metadata stripping or format normalisations.',
                '`No structural remedies were required.`',
              ],
            },
            {
              cells: [
                '`Issue items`',
                'Policy violations, malformed structures or blocked elements.',
                '`No policy violations or structural issues recorded.`',
              ],
            },
            {
              cells: [
                '`Content items`',
                'Structural content elements inspected inside the file.',
                '`No additional structural content items reported.`',
              ],
            },
          ],
        },
      },
      {
        id: 'xml-json-tabs',
        heading: 'XML report and JSON report tabs',
        bullets: [
          '`XML report`: panel `XML analysis report` with `Copy XML` and the raw XML. If none was returned the block shows `<!-- No XML report returned -->`.',
          '`JSON report`: panel `JSON analysis report` with `Copy JSON` and the pretty-printed report object.',
        ],
      },
      {
        id: 'encrypted-prompt',
        heading: 'Encrypted-file prompt',
        paragraphs: [
          'If the outcome is `disallowed` and an issue has the code `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`, or a description containing "password" or "encrypted", the password box is highlighted and its help text changes to `File is encrypted — enter password and re-run to decrypt & disarm in memory.`',
        ],
      },
      {
        id: 'strip-states',
        heading: 'Pipeline strip',
        paragraphs: [
          'The strip is drawn by the browser and does not report server progress. Elapsed time is the server’s processing time, or the time measured by the browser if the server did not report one.',
        ],
        table: {
          headers: ['Situation', 'Strip behaviour'],
          rows: [
            { cells: ['During a run', '`Inspect` active at once, `Sanitise` after 120 ms, `Rebuild` after 280 ms, until the response arrives.'] },
            { cells: ['Sanitised or Clean', 'All four stages show a tick.'] },
            { cells: ['Disallowed', '`Inspect` ticked, `Sanitise` shows a red block icon, the rest stay idle.'] },
            { cells: ['Unsupported', 'Only `Inspect` is ticked.'] },
            { cells: ['Request error', 'The strip resets to idle.'] },
          ],
        },
      },
      {
        id: 'flow-sanitise',
        heading: 'Flow: clean a file',
        steps: [
          {
            title: 'Open the page and pick a policy',
            body: 'Open Sanitize & transfer → Clean file and choose a `Policy`. Optionally click `Inspect rules`.',
            actionLabel: 'Open Clean file',
            actionTo: '/clean',
          },
          {
            title: 'Choose the file',
            body: 'Drop it or click to browse. The action row reads `Ready to apply <policy> policy to <file>.`',
          },
          {
            title: 'Run',
            body: 'Click `Clean & rebuild`. The button shows `Rebuilding…`.',
          },
          {
            title: 'Sanitised result',
            body: 'Green toast `Rebuilt "<sanitized filename>" safely (<n> threat elements removed)`. Click `Download clean file`.',
          },
          {
            title: 'Clean result',
            body: 'Green toast `Verified "<original filename>" clean — ready for delivery`. `Download clean file` is available.',
          },
          {
            title: 'Disallowed result',
            body: 'Red toast `File disallowed by "<policy>" CDR policy`. No file is returned. Read `Issue items` for the cause (policy rule, `9001 SYS-TOOLARGE` for files over `Max Input Size`, or other engine limits `9003`–`9005`). Choose a less restrictive policy and run again.',
          },
          {
            title: 'Unsupported result',
            body: 'Toast `Format is not supported by structural CDR`. No file is returned. Use Submit to analyse the file instead.',
            actionLabel: 'Open Submit',
            actionTo: '/submit',
          },
        ],
      },
      {
        id: 'flow-password',
        heading: 'Flow: clean a password-protected file',
        steps: [
          {
            title: 'Run without a password',
            body: 'The result is `Disallowed` with `PDF-ENCRYPTED` or `ARCH-ENCRYPTED`, and the password box is highlighted.',
          },
          {
            title: 'Type the password',
            body: 'Enter it in `File password (optional)`; use the eye button to check it.',
          },
          {
            title: 'Run again',
            body: 'Click `Clean & rebuild`. The right password gives `Sanitised` or `Clean`; a wrong one leaves it `Disallowed`.',
          },
        ],
      },
      {
        id: 'flow-archive',
        heading: 'Flow: clean an archive',
        steps: [
          {
            title: 'Run the archive',
            body: 'The policy’s `Archives (ZIP)` settings apply: recursion, depth, file count, size, executables, Zip Slip handling and `On Disallowed Member`.',
          },
          {
            title: 'Review the members',
            body: 'The `Summary` tab adds `Archive manifest` and `Archive members`. Renamed members show `Path normalised: <original>`; blocked members are listed under `Failed or disallowed entries` with a reason.',
          },
          {
            title: 'Download the rebuilt archive',
            body: '`Download clean file` saves it, including `manifest.json` and `.txt` placeholders when the policy enables them.',
          },
        ],
      },
      {
        id: 'errors',
        heading: 'Request failures',
        paragraphs: [
          'On any request error the strip resets and a red toast shows the server message, or `CDR rebuild request failed`.',
        ],
        table: {
          headers: ['Cause', 'Status and message'],
          rows: [
            { cells: ['Policy not found (for example deleted since the page loaded)', "404 `CDR policy '<name>' not found`"] },
            { cells: ['Upload over 100 MiB', '413; the toast may read `HTTP 413 Payload Too Large`'] },
            { cells: ['Zero-byte file', '400 `CDR protect payload cannot be empty`'] },
            { cells: ['Malformed multipart', '400 `Invalid multipart CDR payload: …` or `Failed reading multipart field: …`'] },
            { cells: ['Worker crash or isolation failure', '500'] },
            { cells: ['Not signed in or session expired', '401 with the server message'] },
            { cells: ['Network failure', '`Network error — unable to reach Gantry server`'] },
          ],
        },
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Initial', 'Empty drop zone, `Select a file to rebuild with the active policy.`, `Clean & rebuild` disabled, no report.'] },
            { cells: ['File selected', 'File name and size, `Ready to apply …`, `Clear` visible, `Clean & rebuild` enabled.'] },
            { cells: ['Processing', '`Rebuilding…` with a spinner; `Clean & rebuild` and `Clear` disabled.'] },
            { cells: ['Result', 'Outcome report and a toast (toasts close after 4.5 seconds).'] },
            { cells: ['Policy list unavailable', 'Silent. The select offers `default`, `strict` and `permissive`; if one of those does not exist on the server, running returns 404.'] },
            { cells: ['Permission denied', 'Not applicable to signed-in users. An API key without `W` gets 403.'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/cdr/policy/`: list policies for the `Policy` select (any signed-in user).',
          '`POST /api/v4/cdr/protect/?policy=<name>&format=json`: run CDR (any signed-in user; API keys need `W`). The API also accepts `format=xml` or `format=binary`, `name`, a per-request policy (`policy_json` part or `X-Gantry-Policy-Json` header), the `X-File-Password` header and raw-body uploads with `X-Filename`. The console uses none of these.',
        ],
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'Some displayed details are wrong or missing',
          body: 'These are defects in the current console, not configuration problems.',
        },
        bullets: [
          'The drop-zone hint says "85 extensions", but the browse dialog accepts 66.',
          '`Archive members` always shows `0 B → 0 B` in `Size (orig → clean)`, because the server does not send member sizes.',
          '`Placeholder written: …` and the file type and size in `Rebuilt entries` never appear, because the manifest does not carry them.',
          'Changing `Policy` keeps the old report on screen under the previous policy’s name until you run again.',
          'Passwords over 256 characters are ignored without an error.',
          '`Test in Clean File` on the Policies page does not pre-select the policy, although `Inspect rules` here does link to it.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Submit
  // ---------------------------------------------------------------------------
  {
    slug: 'console-submit',
    group: 'Console reference',
    title: 'Submit (/submit)',
    summary:
      'Every control on the Submit page: intake tabs, submission parameters, scan flags, service selection, and what happens on success and failure.',
    primaryAction: { label: 'Open Submit', to: '/submit' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Submit sends files, a URL, the SHA-256 of a file already stored in Gantry, or a text snippet to the malware triage pipeline. A successful submission opens its detail page.',
          'Any signed-in user can submit; API keys need the `W` ACL. The server always records the signed-in user as the submitter, clamps `max_depth` to 1–10 and `ttl` to 1–365 days, checks that you are cleared for the chosen classification, and discards admin-only fields for non-admins (the page never sends them).',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Title `Submit`, subtitle "Upload files or submit a URL, SHA-256 hash, or snippet."',
          'Left column: the intake panel with tabs `File upload` (default) and `URL, hash, or text`, then the `Submission parameters` panel.',
          'Right column: the `Service selection` panel, then the `Start analysis` button.',
          '`File upload` tab: drop zone "Drop files here for analysis" with `Choose files` (multi-select) and a `Queued files` list with a remove (bin) button per file. A file with the same name and size as a queued file is not added again.',
          '`URL, hash, or text` tab: a five-row `URL, SHA-256 hash, or raw snippet` text area and an `Artifact filename (optional)` field.',
        ],
      },
      {
        id: 'intake-controls',
        heading: 'Intake controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                '`File upload` / `URL, hash, or text`',
                '`File upload`',
                'Chooses which form is submitted. Queued files and typed text are kept when you switch tabs.',
              ],
            },
            {
              cells: [
                'Drop zone / `Choose files`',
                'None',
                'Queues files; nothing is sent until `Start analysis`. Limits: 64 root files and 100 MiB per request. With no files: toast "Please select at least one file to submit."',
              ],
            },
            {
              cells: [
                'Remove file (bin icon)',
                '—',
                'Removes that file from the queue.',
              ],
            },
            {
              cells: [
                '`URL, SHA-256 hash, or raw snippet`',
                'Empty',
                'Trimmed and classified in the browser (see below). Blank: toast "Enter a URL, SHA256 hash, or raw text snippet."',
              ],
            },
            {
              cells: [
                '`Artifact filename (optional)`',
                'Empty',
                'Sent as `name`. If blank: the first 16 characters of the hash, `url-target`, or `snippet.txt`. The extension can affect file-type identification.',
              ],
            },
          ],
        },
      },
      {
        id: 'payload-rules',
        heading: 'How the text box is interpreted',
        table: {
          headers: ['Input', 'Sent as', 'Server behaviour'],
          rows: [
            {
              cells: [
                'Exactly 64 hexadecimal characters',
                '`sha256`',
                "Re-analyses a file already in Gantry’s file store. Unknown hash: `file '<sha>' not found` (404). Nothing is downloaded from outside.",
              ],
            },
            {
              cells: [
                'A single `http://` or `https://` URL and nothing else',
                '`url`',
                'The URL is not fetched. It is wrapped in a Windows Internet Shortcut file (`[InternetShortcut]` / `URL=<url>`) and that file is analysed statically.',
              ],
            },
            {
              cells: [
                'Anything else',
                '`content`',
                'Stored as a file (default name `snippet.txt`) and analysed.',
              ],
            },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'Analysing a hash-like string as text',
          body: 'A 64-character hexadecimal string is always treated as a hash. To analyse it as text, add any other character.',
        },
      },
      {
        id: 'parameters',
        heading: 'Submission parameters',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                '`Description`',
                'Empty; placeholder `Optional case number, ticket ID, or triage context`',
                'Sent as `description` (maximum 4096 bytes). If blank: `Inspection of <file names>` or `Inspection of <name or first 60 characters>`.',
              ],
            },
            {
              cells: [
                '`File / archive password (optional)`',
                'Empty; `Show`/`Hide` button; file mode only',
                'Sent as a separate `password` part and used in memory to decrypt PDF, ZIP or 7z files. Passwords over 256 characters are dropped without an error.',
              ],
            },
            {
              cells: [
                '`Classification`',
                'Your deployment’s markings, lowest first; the unrestricted one is the default',
                'Sent as `classification`. Not cleared: `Insufficient classification clearance` (403). Unknown marking: `Invalid classification: …` (400).',
              ],
            },
            {
              cells: [
                '`Priority`',
                '`Low (500)`, `Medium (1000)` (default), `High (1500)`, `Critical (2000)`',
                'Sent as `priority`.',
              ],
            },
            {
              cells: [
                '`TTL (days)`',
                '`30`; field min 1, max 365',
                'Sent as `ttl`. Typing `0` or clearing the field resets it to `30`; the server clamps to 1–365.',
              ],
            },
            {
              cells: [
                '`Max extraction depth`',
                '`5`; field min 0, max 10',
                'Sent as `max_depth`. Negative values become `0`; the server clamps to 1–10, so `0` becomes `1`.',
              ],
            },
            {
              cells: [
                '`Deep scan`',
                'Off',
                'Sent as `deep_scan`. Stops a safelisted file from being dropped at the filter stage, so every service still runs. Part of the result cache key.',
              ],
            },
            {
              cells: [
                '`Ignore cache`',
                'Off',
                'Sent as `ignore_cache`. Re-runs services instead of reusing cached results for the same file.',
              ],
            },
            {
              cells: [
                '`Generate alert`',
                'On',
                'Sent as `generate_alert`. When on, an alert is created whatever the score. When off, an alert is still created if the score reaches the alert threshold (default 500).',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Profile defaults do not apply here',
          body: 'The page always sends every field, so your profile defaults for priority, TTL, deep scan, ignore cache and classification only affect submissions that leave them out, such as Quick scan on Overview. Under the `au-pspf-ism` preset the TLP options are accepted as aliases (for example `TLP:CLEAR` maps to `OFFICIAL`, `TLP:AMBER` to `PROTECTED`, `TLP:AMBER+STRICT` and `TLP:RED` to `SECRET`); PSPF caveats cannot be chosen on this page.',
        },
      },
      {
        id: 'services',
        heading: 'Service selection',
        paragraphs: [
          'Services are grouped by category (uncategorised services under `General`), groups sorted alphabetically. The header shows `<selected>/<total>`. Each service row has a checkbox, the service name and its stage.',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['`All`', '—', 'Selects every listed service, including disabled ones.'] },
            { cells: ['`None`', '—', 'Clears the selection.'] },
            { cells: ['Category header', 'Toggle', 'If every service in the category is selected, clears them; otherwise selects them all.'] },
            { cells: ['Service checkbox', 'Ticked for every enabled service', 'Adds or removes the service in `services.selected`.'] },
          ],
        },
        bullets: [
          'Disabled services never run, even if selected.',
          'Services whose classification the submission does not dominate are skipped.',
          'An empty selection (after `None`) means no filter: every enabled service runs.',
        ],
      },
      {
        id: 'flow-files',
        heading: 'Flow: submit files',
        steps: [
          {
            title: 'Open Submit',
            body: '`File upload` is selected.',
            actionLabel: 'Open Submit',
            actionTo: '/submit',
          },
          {
            title: 'Queue the files',
            body: 'Drop files or click `Choose files`. Remove any you do not want from `Queued files`.',
          },
          {
            title: 'Fill in the parameters',
            body: 'Optionally add a `Description` and a password for encrypted files. Set classification, priority, TTL and depth, and the three checkboxes.',
          },
          {
            title: 'Adjust services',
            body: 'Change `Service selection` if needed.',
          },
          {
            title: 'Click Start analysis',
            body: 'Success: toast `Submission created (<sid>)` and `/submission/<sid>` opens and updates live. No files: "Please select at least one file to submit." Not cleared: `Insufficient classification clearance`. Too many files or too large: the server message. Pipeline full: the server’s back-pressure message (HTTP 429). The form keeps its values after an error.',
          },
        ],
      },
      {
        id: 'flow-url',
        heading: 'Flow: submit a URL',
        steps: [
          {
            title: 'Choose URL, hash, or text',
            body: 'Paste a single `http(s)://…` URL with no spaces or other text.',
          },
          {
            title: 'Name the artefact',
            body: 'Optionally set `Artifact filename (optional)`, for example `invoice.url`. Default `url-target`.',
          },
          {
            title: 'Start the analysis',
            body: 'Click `Start analysis`. A `.url` shortcut containing the URL is analysed; the URL’s content is not downloaded. Text with spaces or other content is submitted as a snippet instead.',
          },
        ],
      },
      {
        id: 'flow-hash',
        heading: 'Flow: re-analyse a stored file by SHA-256',
        steps: [
          {
            title: 'Paste the hash',
            body: 'On `URL, hash, or text`, paste the 64-character SHA-256 of a file already in Gantry (for example from an earlier submission).',
          },
          {
            title: 'Choose cache behaviour',
            body: 'Tick `Ignore cache` to force services to run again.',
          },
          {
            title: 'Start',
            body: "Click `Start analysis`. Success: a new submission of the stored file. Unknown hash, or a file you cannot see: toast `file '<sha>' not found`.",
          },
        ],
      },
      {
        id: 'flow-snippet',
        heading: 'Flow: submit a text snippet',
        steps: [
          {
            title: 'Paste the text',
            body: 'On `URL, hash, or text`, paste the script, macro or other text.',
          },
          {
            title: 'Give it a filename',
            body: 'Optionally enter a name such as `stage1.ps1`; the extension can change how the file is identified.',
          },
          {
            title: 'Start the snippet analysis',
            body: 'Click `Start analysis`. The text is analysed as `snippet.txt` or your filename.',
          },
        ],
      },
      {
        id: 'flow-services',
        heading: 'Flow: run only selected services',
        steps: [
          { title: 'Clear the selection', body: 'In `Service selection`, click `None`.' },
          { title: 'Tick what you want', body: 'Tick services, or click a category header to select the whole category.' },
          { title: 'Submit with the selection', body: 'Click `Start analysis`. If nothing is ticked, every enabled service runs.' },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading services', '"Loading pipeline services…" in the service panel.'] },
            { cells: ['Empty queue', 'No `Queued files` list.'] },
            { cells: ['Submitting', '`Starting analysis…` with a spinner; button disabled.'] },
            { cells: ['Error', 'Error toast; the form keeps its values.'] },
            { cells: ['Permission denied', 'Server 403 (for example classification clearance) shown as a toast.'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/service/all/`: service list for the selection panel (any signed-in user).',
          '`POST /api/v4/submit/`: multipart (files, with a `json` params part and optional `password`) or JSON (`sha256`, `url` or `content`). Also accepts an `X-File-Password` header. Any signed-in user; API keys need `W`; 100 MiB body limit.',
        ],
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'Behaviour to be aware of',
          body: 'If the service list fails to load, the panel stays on "Loading pipeline services…" with no error, and the submission is sent with an empty selection, so every enabled service runs. The classification options are fixed TLP values and do not follow the server’s marking preset.',
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Submissions
  // ---------------------------------------------------------------------------
  {
    slug: 'console-submissions',
    group: 'Console reference',
    title: 'Submissions (/submissions)',
    summary:
      'The submissions list: filtering, the verdict filter, paging, resubmitting and deleting submissions.',
    primaryAction: { label: 'Open Submissions', to: '/submissions' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        bullets: [
          'Listing: any signed-in user. Only submissions you are cleared for are returned.',
          '`Resubmit`: any signed-in user cleared for the submission.',
          '`Delete`: an administrator or the user who made the submission. Others get `Only administrators or the submission owner may delete a submission` (403). The bin button is shown to everyone.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        paragraphs: [
          'Header: title `Submissions`, the total as `<n> submissions`, a `Refresh` button and a `Submit file` link to `/submit`. Below it, the filter bar (search field and verdict buttons), the table and the pagination footer `Page <current> of <total pages> (<n> total)` with `Prev` and `Next`. Each page holds 20 rows, newest first; there are no sort controls.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['`Verdict`', 'Verdict badge without the score.'] },
            { cells: ['`Score`', 'Score pill (`max_score`).'] },
            { cells: ['`Description / sample`', 'Description, else first file name, else SID. Below it: the SID and `· <submitter>`.'] },
            { cells: ['`Files`', 'Number of files.'] },
            { cells: ['`Classification`', 'Classification badge.'] },
            { cells: ['`State`', '`Analyzing`, `Error`, `Completed` or `Completed (<n> err)`.'] },
            { cells: ['`Submitted`', 'Relative time; hover for the full timestamp.'] },
            { cells: ['`Actions`', '`Resubmit` (circular-arrow icon) and `Delete submission` (bin icon).'] },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['`Refresh`', '—', 'Reloads the current page. Failure: toast with the message or `Failed to load submissions`.'] },
            { cells: ['`Submit file`', 'Link', 'Opens `/submit`.'], actionLabel: 'Submit', actionTo: '/submit' },
            {
              cells: [
                'Search field (Enter to apply)',
                'Empty (`*`); placeholder `Filter by filename, SID, hash, submitter…`',
                'Returns to page 1 and runs the query. A plain word matches anywhere in the stored record; field queries use the submission index fields. Bad syntax: error toast (for example `unexpected token at position …`). Limits: 4096 bytes, 256 tokens.',
              ],
            },
            {
              cells: [
                'Verdict filter',
                '`All` (default), `Malicious`, `Suspicious`, `Info`, `Safe`',
                'Filters only the 20 rows already loaded, in the browser. `Malicious` includes Critical. The total and page count do not change. To filter the whole list, use a field query such as `max_score:>=500`.',
              ],
            },
            { cells: ['Row', 'Click', 'Opens `/submission/<sid>`.'] },
            { cells: ['`Resubmit`', 'Icon button', 'Sends `POST /api/v4/submission/<sid>/resubmit/` with no confirmation.'] },
            { cells: ['`Delete submission`', 'Icon button', 'Opens the `Delete Submission` confirmation.'] },
            { cells: ['`Prev` / `Next`', 'Disabled on the first or last page', 'Moves by 20 rows.'] },
          ],
        },
        paragraphs: [
          'Query examples: `owner:alice`, `max_score:>=500`, `state:completed`, `classification:"TLP:AMBER"`, `created:[2026-12-01 TO *]`, `description:invoice`.',
        ],
      },
      {
        id: 'flow-find',
        heading: 'Flow: find a submission',
        steps: [
          {
            title: 'Enter a filter',
            body: 'Type a file name, SID, hash, submitter or Lucene query and press Enter. No matches: "No matching submissions found." Invalid query: error toast; the previous rows stay.',
            actionLabel: 'Open Submissions',
            actionTo: '/submissions',
          },
          { title: 'Narrow the page', body: 'Optionally click a verdict button to narrow the rows on the current page.' },
          { title: 'Page through', body: 'Use `Next` and `Prev`.' },
        ],
      },
      {
        id: 'flow-resubmit',
        heading: 'Flow: resubmit a submission',
        steps: [
          {
            title: 'Click the Resubmit icon',
            body: 'The new submission reuses the original root files and parameters, with you as submitter and the original SID as parent (`psid`).',
          },
          {
            title: 'Check the result',
            body: "Success: toast `Resubmitted as <new sid>` and the new submission opens. Files no longer stored: `blob for root file '<sha>' is no longer present in filestore`. Not cleared: `Submission '<sid>' not found`. Pipeline full: `submission queue is full (<n>/<cap>); retry later`.",
          },
        ],
      },
      {
        id: 'flow-delete',
        heading: 'Flow: delete a submission',
        steps: [
          {
            title: 'Click the bin icon',
            body: 'The `Delete Submission` dialog asks: "Permanently delete submission `<sid>` with its results and files? Files that another submission, a transfer, or an external share uses are kept. So are files that raised an alert, unless an administrator deletes them. This cannot be undone."',
          },
          {
            title: 'Confirm or cancel',
            body: 'Click `Delete submission` (shows `Deleting…`). Success: toast `Deleted submission <sid>. Files deleted: <n>.`, and how many were kept, if any. Any running analysis is stopped. The submission, its alert, its results and its files are removed, also those that were unpacked from others. Not the owner or an admin: toast `Only administrators or the submission owner may delete a submission`. To keep it, click `Cancel`, press Esc or click the backdrop (not possible while deleting).',
          },
        ],
      },
      {
        id: 'live',
        heading: 'Live updates',
        paragraphs: [
          'The list reloads on every frame from the global event stream, including the 5-second heartbeat, so `Analyzing` rows change to `Completed` without a manual refresh.',
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', 'Previous rows stay until new data arrives; no spinner.'] },
            { cells: ['Empty', '"No matching submissions found."'] },
            { cells: ['Error', 'Toast `Failed to load submissions` or the server message.'] },
            { cells: ['Permission denied', 'Delete by a non-owner: toast. Inaccessible submissions never appear.'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/submission/?query=&offset=&rows=&sort=`: list (any signed-in user; `rows` capped at 500; `q` also accepted).',
          '`POST /api/v4/submission/{sid}/resubmit/`: resubmit (any signed-in user cleared for the submission).',
          '`DELETE /api/v4/submission/{sid}/`: delete (administrator or the submission owner).',
          '`GET /api/v4/ws/events` (WebSocket, opened by the app shell): live reload trigger.',
        ],
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'The verdict filter only filters the current page',
          body: 'Verdict buttons filter the 20 rows already loaded, so a page can show fewer rows, or none, while other pages still contain matches. Use a field query such as `max_score:>=500` in the search field instead. The `Delete submission` button is shown to users who cannot delete.',
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Submission detail
  // ---------------------------------------------------------------------------
  {
    slug: 'console-submission-detail',
    group: 'Console reference',
    title: 'Submission detail (/submission/:sid)',
    summary:
      'The investigation workspace for one submission: header actions, detection summary, file tree, file inspector tabs, downloads, CDR preview and badlist/safelist actions.',
    primaryAction: { label: 'Open Submissions', to: '/submissions' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose, routes and access',
        paragraphs: [
          'Four routes open the same page: `/submission/:sid`, `/submission/:sid/:sha256`, `/submission/detail/:sid` and `/submission/detail/:sid/:sha256`. With a `:sha256` that belongs to the submission, that file is preselected; otherwise the first root file is selected.',
        ],
        table: {
          headers: ['Action', 'Who'],
          rows: [
            {
              cells: [
                'View the page, results, hex, strings, downloads, CDR preview, ontology',
                "Any signed-in user cleared for the submission. Uncleared users get `Submission '<sid>' not found` rather than 403.",
              ],
            },
            { cells: ['`Resubmit`', 'Any signed-in user cleared for the submission.'] },
            { cells: ['`Delete`', 'Administrators or the original submitter.'] },
            {
              cells: [
                '`Badlist` / `Safelist`',
                'Administrators only (API keys need `E` or `C`). The buttons are hidden from other users.',
              ],
            },
          ],
        },
      },
      {
        id: 'header',
        heading: 'Header panel',
        table: {
          headers: ['Element', 'Content'],
          rows: [
            {
              cells: [
                'Score block',
                '`max_score` with a label: `SAFE` (< 0), `INFO` (< 100), `SUSPICIOUS` (< 500), `MALICIOUS` (< 1000), `HIGHLY MALICIOUS` (≥ 1000). Badges elsewhere call the top tier `Critical`.',
              ],
            },
            { cells: ['Title', 'Description, else first file name, else SID.'] },
            { cells: ['Classification badge', 'Classification of the submission.'] },
            { cells: ['State badge', '`Analyzing` (with spinner), `Error`, `Completed (N err)` or `Completed`.'] },
            {
              cells: [
                'Live indicator',
                'While analysing only: `WS <status> (<count>)`, where status is `connecting`, `open`, `reconnecting` or `closed` and count is the number of events received.',
              ],
            },
            { cells: ['Metadata row', '`SID` (with copy button), `Submitter`, `Submitted`, `Completed`, `Files`.'] },
            { cells: ['Action buttons', '`Resubmit`, `JSON`, `Ontology`, `Delete`.'] },
            {
              cells: [
                'Progress bar',
                'While analysing only: a pulsing bar fixed at two-thirds width. It does not show real progress.',
              ],
            },
          ],
        },
      },
      {
        id: 'header-actions',
        heading: 'Header actions',
        table: {
          headers: ['Control', 'Behaviour', 'Errors'],
          rows: [
            { cells: ['SID copy', 'Copies the SID; tooltip `Copied!` for 1.6 seconds.', 'Needs clipboard permission.'] },
            {
              cells: [
                '`Resubmit`',
                'Creates a new submission with the same root files and parameters, linked by `psid`. No confirmation. Toast `Resubmitted as <new sid>`, then opens it.',
                "Toast, for example `Submission '<sid>' not found`, `submission '<sid>' has no root files to resubmit`, `blob for root file '<sha>' is no longer present in filestore`, or `Resubmit failed`.",
              ],
            },
            {
              cells: [
                '`JSON`',
                'Saves the response already loaded on the page as `gantry-submission-<sid>.json`. No server call.',
                'None.',
              ],
            },
            {
              cells: [
                '`Ontology`',
                'Fetches and saves `gantry-ontology-<sid>.json`; toast `Exported ontology JSON`. Records you are not cleared for are filtered out.',
                'Toast with the server message, or `Ontology export failed`.',
              ],
            },
            {
              cells: [
                '`Delete`',
                'Opens `Delete Submission` with `Cancel` and `Delete submission`. Stops a running analysis and removes the submission, its alert, its results and its files. Toast `Deleted submission <sid>. Files deleted: <n>.`, then opens `/submissions`.',
                '403 `Only administrators or the submission owner may delete a submission`, or `Delete failed`.',
              ],
            },
          ],
        },
      },
      {
        id: 'detection-summary',
        heading: 'Detection summary',
        paragraphs: [
          'Hidden when the submission has no ATT&CK IDs, heuristics or tags. Clicking a chip toggles a highlight; several chips can be active at once. Highlighted files in the tree and matching result sections in the inspector get an accent border and background. `Clear highlight` appears when at least one chip is selected.',
        ],
        table: {
          headers: ['Group', 'Display and limits'],
          rows: [
            { cells: ['`MITRE ATT&CK`', 'One chip per technique: the ID, or `<id> <pattern>` when the pattern is known.'] },
            {
              cells: [
                '`Heuristics`',
                'De-duplicated by heuristic ID (highest score kept), sorted by score. Only the first 14 are shown and there is no control to see more. Chip text `+<score> <heur_id> · <name>`.',
              ],
            },
            {
              cells: [
                '`Extracted IOCs`',
                '`<tag type>: <value>`, capped at 60. The first 14 are shown; `Show all N` / `Show fewer` appears when there are more.',
              ],
            },
          ],
        },
      },
      {
        id: 'file-tree',
        heading: 'File tree',
        paragraphs: [
          'Heading `File tree` with `N file(s)`. Each row shows a chevron (only when the node has children; every node starts expanded), an icon (code icon for `code/` and `executable/` types), the first name (hover for all names joined with ` | `), `<file type> · <size>` and a score pill. Children are indented 14 px per level. Clicking a row selects the file in the inspector; the URL does not change. If the server returns no tree, root files are listed with the submission’s `max_score`.',
        ],
      },
      {
        id: 'inspector-header',
        heading: 'File inspector header and hash ledger',
        paragraphs: [
          'With no file selected the pane reads "Select a file in the File Tree to inspect analysis results, hex bytes, and strings." Otherwise the header shows the file name, a verdict badge for the sum of all service scores on that file (which can differ from the tree’s score pill), the file type, the libmagic description and the action buttons. The ledger lists `SHA256`, `SHA1`, `MD5` and `SSDEEP` (each with a copy button when known), `Size` as `<human size> (<bytes> B)`, and `Entropy` as a bar with `<value> / 8.0` (green below 4.0, amber from 4.0, accent from 6.5, red from 7.2).',
        ],
        table: {
          headers: ['Control', 'Behaviour', 'Notes'],
          rows: [
            {
              cells: [
                '`Raw`',
                'Downloads the original bytes as `application/octet-stream`. PNG, JPEG, GIF, WebP and BMP open inline.',
                'Handle on an isolated machine. Downloads of restricted-classification files are audit-logged. Errors appear as raw JSON in the browser because this is a plain link.',
              ],
            },
            { cells: ['`ZIP`', 'ZipCrypto-encrypted ZIP with password `infected`.', 'Errors as for `Raw`.'] },
            { cells: ['`CaRT`', 'CaRT v1 container (`<name>.cart`).', 'Errors as for `Raw`.'] },
            {
              cells: [
                '`CDR Disarm`',
                'Opens the CDR modal. Always uses the `default` policy (or the built-in default preset).',
                'Use Clean file to choose a different policy.',
              ],
            },
            { cells: ['`Badlist` / `Safelist`', 'Opens `Add File to Badlist` / `Add File to Safelist`.', 'Saving is admin-only.'] },
            { cells: ['Hash copy buttons', 'Copy SHA256, SHA1, MD5 or SSDEEP.', '—'] },
          ],
        },
      },
      {
        id: 'inspector-tabs',
        heading: 'Inspector tabs',
        paragraphs: [
          'Default tab: `Analysis Results`. Switching file keeps the tab but resets the hex offset, strings and CDR modal. Hex and strings are fetched only when their tab is opened.',
        ],
        table: {
          headers: ['Tab', 'Contents', 'Empty text'],
          rows: [
            {
              cells: [
                '`Analysis Results (N)`',
                'One collapsible card per service, sorted by score then name. Header: service name, `v<version>`, verdict badge, `N section(s)`, `+N extracted`. Body: result sections, `Extracted Files (N)` (click a name to select it) and `Supplementary Artifacts (N)` with `Download`. Empty cards start collapsed.',
                '"No service results recorded for this file yet." / "No result sections emitted."',
              ],
            },
            {
              cells: [
                '`Hex Viewer`',
                '`Offset 0x<8 hex digits>` and `Total <size>`; `Previous 2 KB` and `Next 2 KB`. Columns: offset, hex bytes, ASCII. Each page is 2048 bytes.',
                '"Loading hex dump…" / "Empty binary or no bytes in range."',
              ],
            },
            {
              cells: [
                '`Strings Viewer`',
                'Filter box "Filter extracted strings…", `Min length` (default 4), and `N strings`. Columns `Offset`, `Enc`, `String`. Up to 1000 strings are requested.',
                '"Extracting ASCII & UTF-16 strings…" / "No matching strings found."',
              ],
            },
            {
              cells: [
                '`Errors (N)`',
                'One block per service error: `<service> — <error_type or ERROR>`, relative time and message. The count is red when above 0.',
                '"No service errors for this file."',
              ],
            },
          ],
        },
      },
      {
        id: 'result-sections',
        heading: 'Result sections',
        paragraphs: [
          'Each section has a collapsible header with the heuristic verdict badge, title and body format; sections marked `auto_collapse` start collapsed. Below the body are chips for the heuristic (clickable to highlight), signatures (`×N` when hit more than once, not clickable), `ATT&CK <id>` (clickable) and `<type>: <value>` tags (clickable). Subsections nest beneath with a thin left rule.',
          'Body formats: `TEXT`, `MEMORY_DUMP` / `HEX` (monospace with `Copy`), `KEY_VALUE`, `ORDERED_KEY_VALUE`, `TABLE`, `JSON` (expandable tree), `GRAPH_DATA`, `PROCESS_TREE`, `URL` (defanged as `hxxp://` / `hxxps://`, never clickable, with a copy button for the original; non-HTTP schemes are flagged "Non-HTTP indicator scheme blocked from navigation"), `TIMELINE`, `IMAGE`, `MULTI` and `DIVIDER`. Unknown or unparseable bodies show as preformatted text.',
        ],
      },
      {
        id: 'inspector-controls',
        heading: 'Inspector controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Service card header', 'Expanded unless the card is empty', 'Collapses or expands the card.'] },
            { cells: ['Section header', 'Expanded unless `auto_collapse`', 'Collapses or expands the section.'] },
            { cells: ['Heuristic / ATT&CK / tag chip', 'Off', 'Toggles the same highlight as the detection summary.'] },
            { cells: ['Extracted file name', '—', 'Selects that file. If it is not in the submission’s file map, the inspector shows the SHA-256 with an empty ledger.'] },
            { cells: ['Supplementary `Download`', '—', 'Downloads the artefact (raw encoding).'] },
            { cells: ['`Previous 2 KB`', 'Disabled at offset 0 or while loading', 'Moves back 2048 bytes.'] },
            { cells: ['`Next 2 KB`', 'Disabled while loading or at the end', 'Moves forward 2048 bytes. Failure: toast `Failed to load hex dump` or the server message.'] },
            { cells: ['Strings filter', 'Empty', 'Case-insensitive filter on the loaded strings, in the browser.'] },
            {
              cells: [
                '`Min length`',
                '4; field min 2, max 64',
                'Re-fetches strings on every change. Values below 2 become 2; empty or zero resets to 4; typed values above 64 are sent and the server clamps to 2–128. Failure: toast `Failed to extract strings`.',
              ],
            },
          ],
        },
      },
      {
        id: 'list-modal',
        heading: 'Badlist / Safelist modal',
        paragraphs: [
          'Title `Add File to Badlist` or `Add File to Safelist`, with the SHA-256 as subtitle. Badlist: "Files matching this hash will be flagged immediately by the SafelistBadlist service with a malicious score." Safelist: "Files matching this hash will be marked safe and short-circuited during future scans."',
        ],
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                '`Analyst Reason`',
                'Empty; optional',
                'Sent as the entry’s reason. If blank: `Added from file inspector (<file name or first 12 SHA-256 characters>)`.',
              ],
            },
            { cells: ['`Cancel`', '—', 'Closes the modal; the reason text is kept for next time.'] },
            {
              cells: [
                '`Confirm badlist` / `Confirm safelist`',
                'Shows `Saving…`',
                'Adds an enabled file entry with SHA-256, SHA-1, MD5 and SSDEEP; your username is recorded as the source. Toast `Added <first 12 chars>… to <badlist/safelist>`. Non-admins: `Administrator privileges required`. Validation errors appear as a toast.',
              ],
            },
          ],
        },
      },
      {
        id: 'cdr-modal',
        heading: 'CDR modal',
        paragraphs: [
          'Title `Content Disarm & Reconstruction`. While loading: "Inspecting document structure and rebuilding clean copy…". On error: `CDR reconstruction failed`, the message and `Retry preview`. Otherwise an outcome banner, a ledger (`Source` → `Reconstructed`, `Engine`, `MIME`, count) and a `Neutralized Elements (N)` or `Blocking Issues (N)` table with `Code`, `Severity`, `Location` and `Action taken` (or `Issue details`).',
        ],
        table: {
          headers: ['Outcome', 'Banner heading', 'Download'],
          rows: [
            { cells: ['Disallowed', '"Disallowed by CDR policy — file blocked"', 'No'] },
            { cells: ['Unsupported', '"Format not supported for structural CDR — not sanitized"', 'No'] },
            { cells: ['Modified', '"Safe copy reconstructed — N active element(s) neutralized"', '`Download clean copy`'] },
            { cells: ['Clean', '"Document structure verified clean — no active content detected"', '`Download clean copy`'] },
          ],
        },
      },
      {
        id: 'flow-open',
        heading: 'Flow: open and read a submission',
        steps: [
          {
            title: 'Open the submission',
            body: 'Click a row on Overview, Submissions or Search, click `Submission` in an alert drawer, or arrive after `Start analysis`. Failure: the error (for example `Submission \'<sid>\' not found`) with a `Back to submissions` link; uncleared users see the same message.',
            actionLabel: 'Open Submissions',
            actionTo: '/submissions',
          },
          { title: 'Read the score', body: 'Check the score block and verdict label.' },
          {
            title: 'Highlight indicators',
            body: 'In `Detection summary`, select ATT&CK techniques, heuristics or IOCs to highlight the files and sections that produced them. `Clear highlight` resets.',
          },
          { title: 'Choose a file', body: 'In `File tree`, click the file to examine; use the chevrons to collapse nodes.' },
          {
            title: 'Review the results',
            body: 'Check the hash ledger and entropy, then expand service cards and sections on `Analysis Results`. Click an extracted file’s name to jump to it.',
          },
        ],
      },
      {
        id: 'flow-live',
        heading: 'Flow: watch a running analysis',
        steps: [
          {
            title: 'Open an analysing submission',
            body: 'The state badge reads `Analyzing`. The page opens a WebSocket to `/api/v4/ws/submission/<sid>` and shows `WS <status> (<events>)`.',
          },
          {
            title: 'Watch it update',
            body: 'Each event (`start`, `result`, `error`, `file_extracted`, `completed`) reloads the submission. The page also polls every 3 seconds while the state is `submitted`.',
          },
          {
            title: 'Completion',
            body: 'A `completed` event shows the toast "Analysis completed for <sid>" and the socket closes. If the socket cannot connect it retries with back-off (1 s doubling to 15 s, plus jitter); polling continues. The server allows at most 16 sockets per user ("Too many concurrent WebSocket connections for user (maximum 16)").',
          },
        ],
      },
      {
        id: 'flow-bytes',
        heading: 'Flow: inspect bytes, strings and errors',
        steps: [
          {
            title: 'Hex Viewer',
            body: 'Open `Hex Viewer` and page with `Next 2 KB` / `Previous 2 KB`. Failure: toast, for example `File blob \'<sha>\' not found` when the stored file has expired.',
          },
          {
            title: 'Strings Viewer',
            body: 'Open `Strings Viewer`, optionally change `Min length` (re-fetches at once), and type in the filter to narrow the list. Failure: toast `Failed to extract strings`.',
          },
          {
            title: 'Errors tab',
            body: 'Open `Errors` to read each service’s error type, time and message.',
          },
        ],
      },
      {
        id: 'flow-download',
        heading: 'Flow: download a sample or a clean copy',
        steps: [
          {
            title: 'Download the sample',
            body: 'Select the file and click `Raw`, `ZIP` (password `infected`) or `CaRT`. Failure: the browser shows the JSON error, for example a 404 when the blob has expired.',
          },
          {
            title: 'Preview CDR',
            body: 'Click `CDR Disarm` and wait for the preview. Read the banner, ledger and table.',
          },
          {
            title: 'Download the clean copy',
            body: 'If `Download clean copy` is shown, click it. The CDR pipeline runs again for the download. Disallowed and unsupported files have no button (the API returns 422). If the preview fails, use `Retry preview`. Click `Close` when done.',
          },
        ],
      },
      {
        id: 'flow-lists',
        heading: 'Flow: add a file to the badlist or safelist (administrators)',
        steps: [
          { title: 'Open the modal', body: 'Select the file and click `Badlist` or `Safelist`.' },
          { title: 'Give a reason', body: 'Optionally enter an `Analyst Reason`.' },
          {
            title: 'Confirm',
            body: 'Click `Confirm badlist` / `Confirm safelist`. Success: toast and the entry is enabled immediately. Non-admins: toast `Administrator privileges required`. Existing scores are not changed; resubmit to re-score.',
          },
        ],
      },
      {
        id: 'flow-export-delete',
        heading: 'Flow: resubmit, export or delete',
        steps: [
          { title: 'Resubmit', body: 'Click `Resubmit`. The new submission opens in `Analyzing`. Failure: toast, for example when the original blob has expired.' },
          { title: 'Export', body: 'Click `JSON` to save the page’s data, or `Ontology` to fetch and save ontology records.' },
          {
            title: 'Delete',
            body: 'Click `Delete`, then `Delete submission`. Success: toast `Deleted <sid>` and the list opens. Failure: `Only administrators or the submission owner may delete a submission` or `Delete failed`.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', 'Spinner with "Loading submission <sid>…".'] },
            { cells: ['Error / not found', 'Red panel with the error text (or "Submission not found") and `Back to submissions`.'] },
            { cells: ['Permission denied', 'The not-found panel (the server returns 404). Admin-only and owner-only actions fail with a toast.'] },
            { cells: ['Analysing', '`Analyzing` badge, `WS …` indicator, pulsing bar, 3-second polling.'] },
            { cells: ['No detections', '`Detection summary` is hidden.'] },
            { cells: ['No file selected', '"Select a file in the File Tree to inspect analysis results, hex bytes, and strings."'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/submission/full/{sid}/`: full submission, file tree, files, results, errors and summary (any signed-in user, classification-filtered).',
          '`POST /api/v4/submission/{sid}/resubmit/`: resubmit (any signed-in user cleared for it).',
          '`DELETE /api/v4/submission/{sid}/`: delete (administrator or the submitter).',
          '`GET /api/v4/ontology/submission/{sid}/`: ontology export.',
          '`GET /api/v4/file/hex/{sha256}/?offset=&length=`: hex dump (length up to 65,536; default 4096).',
          '`GET /api/v4/file/strings/{sha256}/?min_len=&limit=`: strings (`min_len` 2–128, `limit` 1–5000).',
          '`GET /api/v4/file/download/{sha256}/?encoding=raw|zip|cart&name=`: download.',
          '`GET /api/v4/file/disarm/{sha256}/info/?name=`: CDR report; `GET /api/v4/file/disarm/{sha256}/?name=`: clean copy (422 when disallowed or unsupported).',
          '`POST /api/v4/badlist/`, `POST /api/v4/safelist/`: add a list entry (administrator session, or API key with `E`/`C`).',
          '`GET /api/v4/ws/submission/{sid}`: live submission events (same-origin only).',
        ],
      },
      {
        id: 'known-issues',
        heading: 'Known issues',
        callout: {
          tone: 'warn',
          title: 'Display limits',
          body: 'Only the first 14 heuristics are shown in the detection summary, with no way to see more. `Badlist` and `Safelist` are shown only to administrators. The inspector’s verdict badge sums service scores and can differ from the file’s score in the tree. The progress bar does not show real progress.',
        },
      },
    ],
  },
];
