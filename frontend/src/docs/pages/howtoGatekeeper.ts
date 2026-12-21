import type { DocPage } from '../types';

const CONTROL_HEADERS = ['Control', 'Values / default', 'What it does'];

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // How-to: Gatekeeper, DLP, SBOM and threat feeds
  // ---------------------------------------------------------------------------
  {
    slug: 'gatekeeper-dlp-sbom',
    group: 'How-to guides',
    title: 'Use Gatekeeper, DLP & SBOM checks',
    summary:
      'Test files against channel profiles (true file type, threat score, DLP, CDR and CVE checks), scan and redact sensitive data, extract an SBOM and match it against offline CVE advisories, and look up indicator reputation.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'tabs-at-a-glance',
        heading: 'The four Gatekeeper tabs',
        paragraphs: [
          'Open Sanitize & transfer → Gatekeeper. The page has four tabs: `Profiles`, `DLP`, `SBOM & CVEs` and `Threat feeds`. Only the active tab is kept in memory: switching tabs discards that tab’s inputs and results (the loaded profile and DLP policy lists are kept).',
          'Any signed-in user can run evaluations, DLP scans, SBOM assessments and IOC lookups. Creating, editing or deleting profiles and importing threat feeds are administrator actions.',
        ],
        table: {
          headers: ['Tab', 'Use it to', 'Who'],
          rows: [
            { cells: ['`Profiles`', 'Review channel profiles and test a file or pasted sample against one in the Evaluation test bench. Administrators can create, edit and delete profiles.', 'Everyone (edit: admin)'] },
            { cells: ['`DLP`', 'Scan pasted text or a .txt, .csv, .html, .docx, .xlsx or .pdf file for secrets, card numbers, government IDs and PII, and download a redacted copy.', 'Everyone'] },
            { cells: ['`SBOM & CVEs`', 'Extract components from a lockfile, archive or Windows PE binary, match them against the offline OSV database and export CycloneDX 1.5 JSON.', 'Everyone'] },
            { cells: ['`Threat feeds`', 'Check MetaDefender Cloud quota, look up IOC reputation, and (administrators) import threat feeds.', 'Everyone (import: admin)'] },
          ],
        },
      },
      {
        id: 'profiles-tab',
        heading: '1. Test a file against a channel profile',
        paragraphs: [
          'A Gatekeeper profile combines five checks for one ingress channel: true file type (magic header vs extension), a threat score cap, Proactive DLP, CDR, and an SBOM/CVE gate. Four profiles are built in: `default`, `zero-trust`, `email-gateway` and `kiosk`. The final decision is the most severe action reached by any stage, ranked `Allow` < `Sanitize` < `Quarantine` < `Block`.',
        ],
        steps: [
          {
            title: 'Pick a profile',
            body: 'On the `Profiles` tab, click `Use in test bench` on a profile card (it changes to `Selected in test bench`), or choose it in the test bench `Profile` select.',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
          {
            title: 'Provide a sample',
            body: 'Keep `Paste sample` and optionally click a preset (`Clean CSV`, `Formula + PII CSV`, `Spoofed .pdf`), editing `Filename` and the payload; the file extension affects the true-type check. Or click `Upload file`, then `Select file`. The upload area has no drag-and-drop.',
          },
          {
            title: 'Click Run evaluation',
            body: 'The button reads `Evaluating...`. On success a verdict banner (`Allow`, `Sanitize`, `Quarantine` or `Block`) shows the profile, detected type (with `(mismatch)` if the extension is wrong), threat score, DLP matches and CVEs, plus any blocked reasons. The Stage results strip shows each of the five stages with its status and detail.',
          },
          {
            title: 'Download the output (Allow or Sanitize only)',
            body: 'When the verdict is `Allow` or `Sanitize` and the server returned output, click `Download clean output` or `Download redacted output`. The file keeps the name you submitted.',
          },
          {
            title: 'If the evaluation fails',
            body: 'A red banner and an error toast show the reason. Common causes: no file or blank paste (nothing is sent); profile not found (404, for example a deleted profile); the profile names a CDR or DLP policy that does not exist (404); payload over 10 MiB (413 — the console cannot send `run_scan=true`, so files between 10 MiB and 100 MiB cannot be evaluated from this page); payload over the 100 MiB maximum (413).',
          },
        ],
      },
      {
        id: 'profile-admin',
        heading: '2. Create, edit or delete a profile (administrators)',
        steps: [
          {
            title: 'Open the editor',
            body: 'Click `New profile`, or the pencil icon on any card (built-ins included). When editing, the name is locked.',
          },
          {
            title: 'Set the profile fields',
            body: 'Enter a `Profile name` (lowercase letters, digits, `-` or `_`, starting with a letter or digit, up to 64 characters). Set `Channel`, `Max threat score` (0–5000 in steps of 50, default 500), `On threat action`, `Description`, `DLP mode` (`Off`, `Detect`, `Redact inline`, `Block`), `DLP policy name`, `CDR policy name`, `CVE severity gate`, `Encrypted archives`, and the `Verify true file type`, `Block type mismatch`, `Enable CDR` and `Apply watermark` checkboxes.',
          },
          {
            title: 'Click Save profile',
            body: 'Success shows `Saved Gatekeeper profile "{name}"`, closes the editor, refreshes the cards and selects the profile in the test bench. An invalid name shows `Profile name must use lowercase letters, digits, hyphens, or underscores.`; a non-admin gets `Administrator privileges required`.',
          },
          {
            title: 'Test the profile',
            body: 'Policy names are not checked when you save. Run an evaluation straight away: a misspelt policy only shows up then, as `CDR policy \'{name}\' not found` or `DLP policy \'{name}\' not found`.',
          },
          {
            title: 'Delete a custom profile',
            body: 'Click the trash icon on a custom profile. It is deleted immediately with no confirmation. Built-in profiles and `default` have no trash icon.',
          },
        ],
        callout: {
          tone: 'warn',
          title: 'Things to watch',
          body: 'Saving a new profile with an existing name overwrites it without warning. Deleting has no confirmation step. Clearing `Channel`, `DLP policy name` or `CDR policy name` keeps the previous stored value rather than clearing it.',
        },
      },
      {
        id: 'dlp-tab',
        heading: '3. Scan and redact sensitive data (Proactive DLP)',
        paragraphs: [
          'The `DLP` tab detects secrets (AWS, GitHub, GCP and Stripe keys, private keys), card numbers (Luhn-checked), IBANs, Australian TFNs and Medicare numbers (checksum-checked), US SSNs, PII and custom rules. Three policies are built in: `default` (detect secrets, financial and government IDs; PII allowed), `strict` (block those; detect PII) and `redact` (redact all four). Matched values are always masked in results.',
        ],
        steps: [
          {
            title: 'Choose a policy',
            body: 'Click a policy card, or choose it in `Policy`. Each card shows its action for `Secrets`, `Financial`, `Gov IDs` and `PII`, and its number of custom rules.',
          },
          {
            title: 'Decide whether to redact',
            body: 'With `Inline redact` ticked (the default), every `detect` action is upgraded to `redact` for this scan and the button reads `Scan & redact`. Unticked, it reads `Scan content`. Policies that already redact or block still produce redacted output.',
          },
          {
            title: 'Provide input and scan',
            body: 'Paste text (optionally `Load sample`) and set `Filename`, or click `Upload file` then `Choose file`. Click the scan button. A toast reports blocked, redacted, detected or no matches, and the summary strip and `Masked findings` table appear.',
          },
          {
            title: 'Preview or download the redacted copy',
            body: 'Under `Redacted output`, click `Preview` (UTF-8 text of 16 KiB or less) or `Download`.',
          },
          {
            title: 'If the scan fails',
            body: 'Missing input shows a toast and sends nothing. An unknown policy returns 404 `DLP policy \'{name}\' not found`; an empty payload returns 400; an oversized payload returns 413.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'Managing DLP policies',
          body: 'The DLP tab cannot create, edit or delete policies. Custom policies are managed through `PUT` and `DELETE /api/v4/dlp/policy/{name}` (administrator).',
        },
      },
      {
        id: 'sbom-tab',
        heading: '4. Inspect an SBOM and CVEs offline',
        steps: [
          {
            title: 'Provide a manifest, archive or binary',
            body: 'On `SBOM & CVEs`, drag a file onto the drop zone or click `Select file`: `Cargo.lock`, `package-lock.json`, `requirements.txt`, `pom.xml`, `go.mod`, `composer.lock`, `.zip` / `.jar` / `.tar.gz` archives, or `.exe` / `.dll` PE binaries. Or click `Paste manifest`, pick a sample, and set `Manifest filename` so the right parser is used.',
          },
          {
            title: 'Click Assess SBOM & CVEs',
            body: 'Success shows `Extracted {n} component(s) and matched {m} CVE(s)`, a summary strip, a `Vulnerabilities` table and a filterable `Components` table. Matching uses the local offline OSV advisory database only.',
          },
          {
            title: 'Export CycloneDX',
            body: 'Click `CycloneDX 1.5 JSON` to download `sbom.cdx.json`.',
          },
          {
            title: 'If assessment fails or finds nothing',
            body: 'Missing input shows a toast; an empty payload returns 400; an oversized one returns 413. An unrecognised format is not an error: it returns an empty report, so check `Manifest filename` if you expected components.',
          },
        ],
      },
      {
        id: 'feeds-tab',
        heading: '5. Check IOC reputation and MetaDefender quota',
        paragraphs: [
          'The `Threat feeds` tab loads MetaDefender Cloud status when opened. Without an API key it shows `Not configured`, and every local check keeps working. Non-admins never trigger a live MetaDefender probe and may see `Unreachable · Tier: unknown` even when the service is healthy.',
        ],
        steps: [
          {
            title: 'Choose the indicator type and classification',
            body: 'Pick `IP`, `DOMAIN`, `URL` or `HASH` (MD5, SHA-1 or SHA-256 hex), and a `TLP classification` (`TLP:CLEAR` default).',
          },
          {
            title: 'Enter the value and click Check reputation',
            body: 'The server checks, in order: the local badlist, the local intel cache, enabled OpenCTI/MISP connectors, then MetaDefender Cloud if configured (30 lookups per minute per user). The result shows the verdict, provider, `Local cache` or `Live check`, detections and categories.',
          },
          {
            title: 'Understand restricted classifications',
            body: 'For `TLP:RED`, `TLP:AMBER+STRICT` or markings with caveats, the server returns `Blocked Tlp` at once and makes no network call. It also does not check the local badlist, even though the banner says "local badlist and cache only".',
          },
          {
            title: 'If the lookup fails',
            body: 'A blank value shows a toast. An invalid IP, domain or hash returns 400 with the reason; too many external lookups return 429 `External threat intelligence lookup rate limit exceeded; retry later`.',
          },
        ],
      },
      {
        id: 'feed-import',
        heading: '6. Import threat feeds (administrators)',
        paragraphs: [
          'The importer accepts `MalwareBazaar SHA-256`, `ThreatFox IOC JSON`, `YARA Ruleset Bundle` and `OSV Advisory Bundle` formats. Through the API, MalwareBazaar, ThreatFox and STIX 2 entries merge into the local badlist, YARA rules merge into the signature store, and OSV bundles are only validated (place the bundle at `GANTRY_OSV_BUNDLE_PATH` to use it). Up to 5,000 entries are imported per request by default.',
        ],
        callout: {
          tone: 'warn',
          title: 'Import feed does not work from the console',
          body: 'The console sends the feed in a field called `content`, but `POST /api/v4/feeds/import` requires `data`. Every console import is rejected (shown as an error such as `HTTP 422 Unprocessable Entity`). Until this is fixed, import feeds with an API client that sends `{ "kind": ..., "source": ..., "data": ... }` using an administrator session or an API key with the `E` ACL.',
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Gatekeeper
  // ---------------------------------------------------------------------------
  {
    slug: 'console-gatekeeper',
    group: 'Console reference',
    title: 'Gatekeeper',
    summary:
      'Every tab, control, default and message on the Gatekeeper page (`/gatekeeper`): channel profiles and the evaluation test bench, DLP scanning, SBOM and CVE assessment, MetaDefender quota, threat feed import and IOC lookup.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Sidebar: Sanitize & transfer → `Gatekeeper` (`/gatekeeper`). Any signed-in user can open the page. The page header reads "Gatekeeper" with the subtitle "Channel profiles, DLP rules, SBOM inspection, and threat feeds." Tabs, in order: `Profiles` (default; badge shows the profile count), `DLP` (badge shows the policy count), `SBOM & CVEs`, `Threat feeds`.',
          'Administrator actions require `is_admin`; API keys also need the `E` ACL. Admin actions are audit-logged as `gatekeeper_profile.save`, `gatekeeper_profile.delete` and `threat_feed.import`.',
        ],
        table: {
          headers: ['Capability', 'Shown to', 'Non-admin result'],
          rows: [
            { cells: ['List profiles, run evaluations', 'Everyone', 'Allowed'] },
            { cells: ['Create or edit a profile', 'Admins', '403 `Administrator privileges required`'] },
            { cells: ['Delete a profile', 'Admins (not built-in, not `default`)', '403 `Administrator privileges required`'] },
            { cells: ['List DLP policies, run DLP scans', 'Everyone', 'Allowed'] },
            { cells: ['SBOM assessment', 'Everyone', 'Allowed'] },
            { cells: ['MetaDefender status', 'Everyone', 'Cached snapshot or placeholder; no live probe'] },
            { cells: ['Threat feed import', 'Form shown to admins; others see "Administrator access required"', '403 `Administrator privileges required`'] },
            { cells: ['IOC reputation lookup', 'Everyone', 'Allowed'] },
          ],
        },
      },
      {
        id: 'profile-cards',
        heading: 'Profiles tab: channel profile cards',
        paragraphs: [
          'The "Channel profiles" panel shows a card per profile with its name, channel (title case), `Built-in` and `Watermark` markers, description, and six values. Header buttons: `Refresh` and (admins) `New profile`.',
        ],
        table: {
          headers: ['Card label', 'Value shown'],
          rows: [
            { cells: ['`File type`', '`Off` if true-type verification is off; otherwise `Block mismatch` or `Warn`.'] },
            { cells: ['`Score cap`', '`< {max_threat_score}`'] },
            { cells: ['`DLP`', '`Off`, `Detect`, `Redact` or `Block`'] },
            { cells: ['`CDR`', 'The CDR policy name, or `Off`'] },
            { cells: ['`CVE gate`', '`None`, `Critical`, `High`, `Medium` or `Low`'] },
            { cells: ['`Encrypted / Threat`', '`{encrypted archive action} / {on threat action}`'] },
          ],
        },
      },
      {
        id: 'profile-card-controls',
        heading: 'Profiles tab: card controls',
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Refresh`', 'Spins while loading', 'Reloads `GET /api/v4/gatekeeper/profile`. Errors are ignored and the existing list stays.'] },
            { cells: ['`New profile` (admin)', '—', 'Opens the inline editor with an empty draft.'] },
            { cells: ['Edit (pencil, admin)', 'On every card', 'Opens the editor pre-filled; name locked.'] },
            { cells: ['Delete (trash, admin)', 'Hidden for built-ins and `default`', 'Deletes immediately (no confirmation). Toast `Deleted Gatekeeper profile "{name}"`, or the server message.'] },
            { cells: ['`Use in test bench`', 'Reads `Selected in test bench` when selected', 'Sets the test bench `Profile` select. No API call.'] },
          ],
        },
      },
      {
        id: 'profile-editor',
        heading: 'Profiles tab: profile editor (administrators)',
        paragraphs: [
          'The editor opens under the cards with the header "New profile" or "Edit profile: {name}". `Cancel` or the close (X) button discards changes. `Save profile` sends `PUT /api/v4/gatekeeper/profile/{name}`.',
        ],
        table: {
          headers: ['Field', 'Options / default (new profile)', 'Rules and effect'],
          rows: [
            { cells: ['`Profile name`', 'Empty; locked when editing', 'Required. Trimmed and lowercased; must match `^[a-z0-9][a-z0-9_-]{0,63}$`.'] },
            { cells: ['`Channel`', '`general`', 'Free text (e.g. `web_upload`, `email`, `kiosk`). Empty keeps the existing value.'] },
            { cells: ['`Max threat score`', '`500`; 0–5000, step 50', 'The threat stage trips when the score is at or above this value. Empty becomes 0.'] },
            { cells: ['`On threat action`', '`Block` (default), `Quarantine`, `Sanitize`, `Allow`', 'Applied when the score cap is hit. Also sets the fail-closed action for DLP, CDR and SBOM failures: `quarantine` if this is `Quarantine`, otherwise `block`.'] },
            { cells: ['`Description`', 'Empty', 'Free text. Empty is stored as empty.'] },
            { cells: ['`DLP mode`', '`Off`, `Detect` (default), `Redact inline`, `Block`', 'How DLP findings affect the verdict.'] },
            { cells: ['`DLP policy name`', '`default`', 'Not checked on save. Built-ins `default`, `strict` and `redact` always resolve; a missing name fails evaluation with 404.'] },
            { cells: ['`CDR policy name`', '`default`', 'Not checked on save; a missing name fails evaluation with 404.'] },
            { cells: ['`CVE severity gate`', '`None (report only)` (default), `Block critical`, `Block high & critical`, `Block medium+`, `Block low+`', 'Minimum CVE severity that blocks.'] },
            { cells: ['`Encrypted archives`', '`Quarantine` (default), `Block`, `Allow`', 'Applied when CDR finds an encrypted archive or password-protected document.'] },
            { cells: ['`Verify true file type`', 'Ticked', 'Unticked: stage 01 is `skipped`.'] },
            { cells: ['`Block type mismatch`', 'Unticked', 'Ticked: a mismatch escalates to Block; otherwise it only warns. Needs `Verify true file type`.'] },
            { cells: ['`Enable CDR`', 'Ticked', 'Unticked: stage 04 is `skipped`.'] },
            { cells: ['`Apply watermark`', 'Unticked', 'Adds a visual watermark to CDR output.'] },
          ],
        },
      },
      {
        id: 'builtin-profiles',
        heading: 'Built-in profiles',
        paragraphs: [
          'These are seeded at server start. They can be edited in the console; built-ins other than `default` can be deleted through the API and are re-created at the next start.',
        ],
        table: {
          headers: ['Profile', 'Channel', 'Score cap', 'Type mismatch', 'DLP (policy)', 'CDR (watermark)', 'CVE gate', 'Encrypted', 'On threat'],
          rows: [
            { cells: ['`default`', '`general`', '500', 'Warn', '`detect` (`default`)', '`default` (off)', '`none`', '`quarantine`', '`block`'] },
            { cells: ['`zero-trust`', '`web_upload`', '300', 'Block', '`redact` (`strict`)', '`strict` (on)', '`critical`', '`block`', '`block`'] },
            { cells: ['`email-gateway`', '`email`', '500', 'Block', '`block` (`default`)', '`default` (off)', '`high`', '`quarantine`', '`quarantine`'] },
            { cells: ['`kiosk`', '`kiosk`', '100', 'Block', '`block` (`strict`)', '`strict` (on)', '`high`', '`block`', '`block`'] },
          ],
        },
      },
      {
        id: 'test-bench',
        heading: 'Profiles tab: evaluation test bench',
        paragraphs: [
          'Sends `POST /api/v4/gatekeeper/evaluate?profile={p}&name={filename}` as multipart (`bin`, `profile`, `name`). The console does not send `classification` or `run_scan`.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Profile`', 'Loaded profile names (fallback `default`, `zero-trust`, `email-gateway`, `kiosk`); initial `default`', 'Profile to evaluate against.'] },
            { cells: ['`Paste sample` / `Upload file`', '`Paste sample`', 'Input mode.'] },
            { cells: ['`Presets:`', '`Clean CSV`, `Formula + PII CSV` (loaded initially), `Spoofed .pdf`', 'Fill the filename and payload with test content.'] },
            { cells: ['`Filename`', '`report.csv`', 'Name of the pasted sample; empty becomes `sample.txt`. The extension affects true-type detection.'] },
            { cells: ['Payload textarea', '`Formula + PII CSV` content', 'Must not be blank: `Paste sample text or switch to file upload.`'] },
            { cells: ['`Select file` / `Clear`', 'No file type filter; no drag-and-drop', 'Choose or clear the upload. With no file: `Select a file to evaluate through the Gatekeeper pipeline.`'] },
            { cells: ['`Run evaluation`', 'Reads `Evaluating...` while running', 'Runs the evaluation and clears the previous result.'] },
            { cells: ['`Download clean output` / `Download redacted output`', 'Only for Allow or Sanitize with returned output', 'Downloads the output under the submitted name.'] },
          ],
        },
      },
      {
        id: 'test-bench-results',
        heading: 'Evaluation results',
        paragraphs: [
          'Verdict headlines: Allow "File passed all Gatekeeper checks."; Sanitize "File was disarmed or redacted and is ready for delivery."; Quarantine "File isolated for analyst review; direct delivery withheld."; Block "File blocked by profile policy." Toasts: `Gatekeeper ALLOWED …`, `Gatekeeper SANITIZED … — safe output ready`, `Gatekeeper QUARANTINED … for analyst review`, `Gatekeeper BLOCKED …`.',
          'Stage statuses: `pass` (green), `sanitized` and `redacted` (teal), `warn` and `quarantined` (amber), `blocked` (red), `skipped`, `unsupported` and `error` (grey). A stage with no outcome shows `Skipped` and "No detail emitted.".',
        ],
        table: {
          headers: ['#', 'Stage', 'Checks'],
          rows: [
            { cells: ['01', 'True file type', 'Magic header vs extension'] },
            { cells: ['02', 'Threat score', 'Local engines and archive check'] },
            { cells: ['03', 'DLP', 'Secrets, financial, and PII'] },
            { cells: ['04', 'CDR', 'Structural disarm and rebuild'] },
            { cells: ['05', 'SBOM & CVEs', 'Offline OSV package check'] },
          ],
        },
      },
      {
        id: 'dlp-controls',
        heading: 'DLP tab',
        paragraphs: [
          'The "DLP policies" panel lists built-ins `default`, `strict` and `redact`, then stored custom policies (a stored policy with a built-in name overrides it). Each card shows the redaction marker (or `[REDACTED]`), the action for `Secrets`, `Financial`, `Gov IDs` and `PII`, and `Custom rules: {n}`. Scans call `POST /api/v4/dlp/scan?policy={p}&redact={bool}&name={filename}`.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Refresh`', '—', 'Reloads `GET /api/v4/dlp/policy`. Errors are ignored.'] },
            { cells: ['Policy card / `Policy`', 'Initial `default` (fallback `default`, `strict`, `redact`)', 'Selects the policy. No API call.'] },
            { cells: ['`Inline redact`', 'Ticked', 'Upgrades every `detect` action to `redact` for this scan.'] },
            { cells: ['`Paste text` / `Upload file`', '`Paste text`', 'Input mode.'] },
            { cells: ['`Load sample`', '—', 'Loads synthetic CSV (example emails, AWS example key, test SSN, AU mobile) as `customer-export.csv`.'] },
            { cells: ['`Filename`', '`customer-export.csv`', 'Empty becomes `sample.txt`. Affects format detection.'] },
            { cells: ['Textarea', 'Synthetic sample', 'Must not be blank: `Enter text to scan or upload a file.`'] },
            { cells: ['`Choose file` / `Clear`', 'Picker suggests .txt, .csv, .html, .htm, .docx, .xlsx, .pdf', 'Advisory only; the server accepts any bytes. With no file: `Select a file to scan with Proactive DLP.`'] },
            { cells: ['`Scan & redact` / `Scan content`', 'Reads `Scanning...`', 'Runs the scan.'] },
            { cells: ['`Download` / `Preview` / `Hide`', 'Only when redacted output exists; preview needs UTF-8 text ≤ 16 KiB', 'Save or view the redacted copy.'] },
          ],
        },
      },
      {
        id: 'dlp-results',
        heading: 'DLP results',
        paragraphs: [
          'Summary strip: `Total matches`, `Highest severity` (`None` to `Critical`), `Enforcement` (`Blocked` or `Permitted`, plus `· Redacted`) and `Redacted output`. Toasts: `DLP blocked "{file}" ({n} sensitive match(es))`, `DLP redacted {n} sensitive match(es) inline`, `DLP detected {n} sensitive match(es) (masked preview only)` or `No sensitive DLP patterns detected in "{file}"`.',
        ],
        table: {
          headers: ['Masked findings column', 'Content'],
          rows: [
            { cells: ['`Rule ID`', 'Rule ID with the rule name underneath'] },
            { cells: ['`Category`', '`Secret`, `Financial`, `Government Id`, `Pii` or `Custom`'] },
            { cells: ['`Severity`', '`Low`, `Medium`, `High` or `Critical`'] },
            { cells: ['`Action`', '`Allow`, `Detect`, `Redact` or `Block`'] },
            { cells: ['`Location`', 'Where it was found, or `body`'] },
            { cells: ['`Masked preview`', 'The match, masked by the server'] },
            { cells: ['`Count`', '`×{count}`'] },
          ],
        },
      },
      {
        id: 'sbom-controls',
        heading: 'SBOM & CVEs tab',
        paragraphs: [
          'Calls `POST /api/v4/sbom/assess?name={filename}`. Results show `Components`, `Matched CVEs`, `Highest severity` and `Ecosystems`; a `Vulnerabilities` table (`Advisory ID`, `Severity`, `Package`, `Installed`, `Fixed`, `Summary`); and a `Components` table (`Name`, `Version`, `Ecosystem`, `PURL`, `Source path`) with a filter box.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Upload file` / `Paste manifest`', '`Upload file`', 'Input mode.'] },
            { cells: ['Drop zone / `Select file` / `Clear`', 'Picker suggests .lock, .json, .txt, .xml, .mod, .zip, .jar, .tar, .gz, .tgz, .exe, .dll', 'Advisory only. With no file: `Drop or select a lockfile, archive, or PE binary to assess.`'] },
            { cells: ['`Manifest filename`', '`package-lock.json`', 'The server picks the parser from this name (e.g. `requirements.txt`, `go.mod`, `pom.xml`, `composer.lock`, `Cargo.lock`).'] },
            { cells: ['`Samples:`', '`package-lock.json` (loaded initially), `requirements.txt`, `Cargo.lock`', 'Synthetic manifests with known-vulnerable versions.'] },
            { cells: ['Textarea', 'Sample', 'Must not be blank: `Paste manifest content or switch to file upload.`'] },
            { cells: ['`Assess SBOM & CVEs`', 'Reads `Assessing...`', 'Runs the assessment.'] },
            { cells: ['`CycloneDX 1.5 JSON`', '—', 'Downloads `sbom.cdx.json` (built in the browser).'] },
            { cells: ['Components filter', 'Empty', 'Filters by name, version, ecosystem or PURL in the browser.'] },
          ],
        },
      },
      {
        id: 'feeds-controls',
        heading: 'Threat feeds tab',
        paragraphs: [
          'MetaDefender Cloud quota panel: status `Not configured`, `Connected` or `Unreachable`, the tier, `Private scan` when enforced, and five quota bars (`Reputation`, `Prevention`, `Sandbox`, `Feed`, `Threat intel search`; red at 90 % used, amber at 70 %). Admin probes are cached for 60 seconds (failures for 15 seconds). The key is set with `GANTRY_METADEFENDER_API_KEY`.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Check`', 'Runs when the tab opens', '`GET /api/v4/intel/metadefender/status`. Non-admins get the cached snapshot or a placeholder.'] },
            { cells: ['`Feed format` (admin)', '`MalwareBazaar SHA-256` (default), `ThreatFox IOC JSON`, `YARA Ruleset Bundle`, `OSV Advisory Bundle`', 'Resets `Source label` and the file filter. The API also accepts `stix2`.'] },
            { cells: ['`Source label` (admin)', '`abuse.ch-malwarebazaar`, `abuse.ch-threatfox`, `local-yara-bundle` or `osv-offline-bundle`', 'Empty sends the format default.'] },
            { cells: ['`Load from file` (admin)', '—', 'Reads a file into `Feed payload`. Toast `Loaded "{name}" ({size}) into feed importer`.'] },
            { cells: ['`Feed payload` (admin)', 'Empty', 'Must not be blank: `Paste feed content or upload a feed file before importing.`'] },
            { cells: ['`Import feed` (admin)', 'Reads `Importing...`', '`POST /api/v4/feeds/import` — currently fails (see below).'] },
            { cells: ['`Indicator type`', '`IP`, `DOMAIN`, `URL`, `HASH` (default)', 'Changes the placeholder.'] },
            { cells: ['`TLP classification`', '`TLP:CLEAR` (default), `TLP:GREEN`, `TLP:AMBER`, `TLP:RED`', '`TLP:RED` shows the guardrail banner.'] },
            { cells: ['`Indicator value`', 'Empty', 'Blank: `Enter an IP, domain, URL, or file hash to look up.` Max 2,048 characters, no control characters. Hashes must be 32, 40 or 64 hex characters; domains may not contain `/`, `?`, `#` or spaces.'] },
            { cells: ['`Check reputation`', '—', '`POST /api/v4/intel/ioc`. `blocked_tlp` shows `Outbound lookup blocked by TLP:RED guardrail — local intelligence only`.'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Known issue: feed import fails from the console',
          body: 'The console sends `content` but the API requires `data`, so `Import feed` is always rejected before the handler runs (an error such as `HTTP 422 Unprocessable Entity`). The import summary cannot appear from the console. API clients that send `data` work.',
        },
      },
      {
        id: 'flows',
        heading: 'Key flows',
        steps: [
          {
            title: 'Run an evaluation',
            body: 'Select a profile, paste or upload a sample, click `Run evaluation`. Read the verdict banner and stage strip; download output for Allow or Sanitize. Failures show a red banner and toast (see the how-to guide for the common causes).',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
          {
            title: 'Create or edit a profile (admin)',
            body: 'Click `New profile` or a pencil icon, fill in the editor, click `Save profile`. Validation errors appear as browser prompts or toasts; a non-admin gets `Administrator privileges required`.',
          },
          {
            title: 'Delete a profile (admin)',
            body: 'Click the trash icon on a custom profile. It is deleted at once. The API refuses to delete `default` (400). Deleting a name that does not exist still shows the success toast.',
          },
          {
            title: 'Scan for sensitive data',
            body: 'On `DLP`, choose a policy, set `Inline redact`, paste or upload, click the scan button, then preview or download the redacted copy.',
          },
          {
            title: 'Assess an SBOM',
            body: 'On `SBOM & CVEs`, drop a file or paste a manifest with the right filename, click `Assess SBOM & CVEs`, then export `CycloneDX 1.5 JSON`.',
          },
          {
            title: 'Look up an indicator',
            body: 'On `Threat feeds`, choose type and TLP, enter the value, click `Check reputation`. Restricted classifications return `Blocked Tlp` without any lookup.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States and errors',
        bullets: [
          'Loading: "Loading profiles...", "Loading DLP policies..." and "Checking MetaDefender Cloud quota..." on first load; action buttons show `Evaluating...`, `Scanning...`, `Assessing...` or `Importing...`.',
          'Empty: "No profiles returned by the server." (the test bench falls back to the four built-in names); "No sensitive patterns matched under this policy."; "No known CVEs matched against the extracted components."; "No components match your filter."; "No threat categories reported."',
          'Errors: evaluate, DLP scan, SBOM assess, feed import and IOC lookup show an inline red box and an error toast. Profile and DLP list load failures are silent. Server 5xx errors appear as `Internal server error`.',
          'Permission denied: non-admins do not see admin controls; an admin call without rights shows `Administrator privileges required`.',
        ],
      },
      {
        id: 'issues',
        heading: 'Known issues',
        bullets: [
          'Threat feed import from the console always fails (`content` vs `data`).',
          'Profile delete has no confirmation; saving a new profile over an existing name overwrites it silently.',
          'Files over 10 MiB cannot be evaluated from the test bench because the console cannot send `run_scan=true`.',
          'The DLP tab has no controls to create or edit DLP policies.',
          'Non-admins may see MetaDefender as `Unreachable · Tier: unknown` when no cached admin probe exists.',
          'The TLP:RED banner says lookups use the local badlist and cache, but the server returns `Blocked Tlp` without checking them.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/gatekeeper/profile` — list profiles (signed in).',
          '`PUT` / `DELETE /api/v4/gatekeeper/profile/{name}` — save or delete a profile (admin).',
          '`POST /api/v4/gatekeeper/evaluate` — run an evaluation (signed in; body limit 100 MiB).',
          '`GET /api/v4/dlp/policy` — list DLP policies (signed in); `PUT` / `DELETE /api/v4/dlp/policy/{name}` (admin, not used by the page).',
          '`POST /api/v4/dlp/scan` — DLP scan (signed in).',
          '`POST /api/v4/sbom/assess` — SBOM and CVE assessment (signed in).',
          '`POST /api/v4/feeds/import` — threat feed import (admin; expects `data`).',
          '`GET /api/v4/intel/metadefender/status` — MetaDefender quota.',
          '`POST /api/v4/intel/ioc` — IOC reputation (signed in).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Alerts
  // ---------------------------------------------------------------------------
  {
    slug: 'console-alerts',
    group: 'Console reference',
    title: 'Alerts',
    summary:
      'Every control on the Alerts & triage page (`/alerts`): telemetry, filters, batch actions, the alert drawer, and how to claim, triage, vote on and label alerts.',
    primaryAction: { label: 'Open Alerts', to: '/alerts' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Alerts & triage is the analyst queue for alerts created from completed submissions. An alert is created when the submission was made with **Generate alert** ticked (the Submit page default) or when its score reaches the alert threshold (default `500`, set with `--alert-threshold` / `GANTRY_ALERT_THRESHOLD`). With the default Submit settings, low-scoring and safe submissions also create alerts.',
          'Any signed-in user can use every control; there are no admin-only actions. Lists and statistics only include alerts within your classification clearance; opening one outside it returns `Alert \'<id>\' not found`. API keys need `R` to read and `W` to change alerts. Deep link: `/alerts?id=<alert_id>`.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Header: **Alerts & triage**, subtitle "Review escalated detections, verdicts, and alert queues.", and **Refresh**.',
          'Telemetry strip: **Total**, **By status**, **By priority** and **By verdict** (raw keys `safe`, `info`, `suspicious`, `malicious`, `highly_malicious`). These ignore the filters.',
          'Filter bar: search box, **All Statuses**, **All Priorities**, **All Verdicts** (combined with AND).',
          'Batch action bar (when rows are ticked): `N selected`, **Set Status…**, **Set Priority…**, **Add label…** with **Add**, **Claim ownership**, **Clear**.',
          'Alerts table: the newest **50** alerts matching the filters (by `reporting_ts`). No paging or column sorting; narrow the filters to reach older alerts.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['(checkbox)', 'Header checkbox selects all loaded rows; clicking the checkbox cell toggles the row without opening it.'] },
            { cells: ['**Verdict**', 'Badge from the score: Safe < 0, Info < 100, Suspicious < 500, Malicious < 1000, Critical ≥ 1000.'] },
            { cells: ['**Sample & labels**', 'File name (or alert ID), first 14 characters of the SHA-256, up to 4 labels.'] },
            { cells: ['**Priority**', '`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `UNSET`.'] },
            { cells: ['**Status**', '`MALICIOUS`, `NON-MALICIOUS`, `TRIAGED`, or `ASSESS` (also when unset).'] },
            { cells: ['**Owner**', 'Owner username, or `—`.'] },
            { cells: ['**Reported**', 'Relative time of `reporting_ts`.'] },
          ],
        },
      },
      {
        id: 'filters',
        heading: 'Filter controls',
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['**Refresh**', '—', 'Reloads the list and statistics.'] },
            { cells: ['Search box', 'Empty; placeholder "Filter alerts (filename, hash, IOC, label)…"; submit with Enter', 'Lucene-style query. A bare word matches anywhere in the alert; `field:value` uses `alert_id`, `sid`, `sha256`, `score`, `verdict`, `priority`, `status`, `owner`, `classification`, `reporting_ts`, `ts`, `expiry_ts`, `labels`.'] },
            { cells: ['**All Statuses**', 'All (default), `ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS`', 'Reloads immediately.'] },
            { cells: ['**All Priorities**', 'All (default), `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`', 'Reloads immediately.'] },
            { cells: ['**All Verdicts**', 'All (default), **Malicious**, **Suspicious**, **Info**, **Safe**', 'Exact match. No option for `highly_malicious` (Critical).'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Filter caveats',
          body: 'An invalid search query fails silently: the table keeps its previous rows and no error appears. Critical alerts (score ≥ 1000) are excluded by every verdict option except All; search `verdict:highly_malicious` or `score:[1000 TO *]` instead.',
        },
      },
      {
        id: 'batch',
        heading: 'Batch actions',
        paragraphs: [
          'All batch actions call `POST /api/v4/alert/batch/` with no confirmation. Success shows "Updated N alert(s)" (N counts only alerts actually changed), clears the selection and reloads. Failure shows the server message or "Batch update failed" and keeps the selection. Selection survives filter changes, so it can include alerts no longer visible.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['Header / row checkbox', 'Unticked', 'Select rows (at most the 50 loaded).'] },
            { cells: ['**Set Status…**', '`ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS`', 'Applies on selection.'] },
            { cells: ['**Set Priority…**', '`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`', 'Applies on selection.'] },
            { cells: ['**Add label…** + **Add**', 'Empty', 'Converted to upper case; max 128 bytes. Alerts that already have it are not counted.'] },
            { cells: ['**Claim ownership**', '—', 'Sets you as owner of every selected alert, replacing existing owners.'] },
            { cells: ['**Clear**', '—', 'Clears the selection (no API call).'] },
          ],
        },
      },
      {
        id: 'drawer',
        heading: 'Alert drawer',
        paragraphs: [
          'Click a row to open the drawer. Title: the file name (or **Alert Details**); subtitle: the alert ID; a **Submission** link to `/submission/<sid>`. It closes with Esc, the close button or the backdrop, which also removes `?id=` from the URL. Sections: verdict, classification and triage; **Labels**; **File hashes & metadata** (type/size and `sha256`, `sha1`, `md5` with copy buttons); **Indicators & detections** (Attribution, YARA, AV / Signatures, MITRE ATT&CK, Heuristics, Behaviors, Domains, IP Addresses, URLs / URIs; display only); **Event audit log**.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['**Claim ownership** / `Owner: <user>`', '—', 'Sets you as owner, even if someone else owns it. No unclaim. Toast "Ownership claimed by <username>".'] },
            { cells: ['**Status**', 'Shows `ASSESS` when unset', 'Toast "Status updated to <STATUS>". Logged in the audit log.'] },
            { cells: ['**Priority**', 'Shows `MEDIUM` when unset (table shows `UNSET`)', 'Toast "Priority updated to <PRIORITY>".'] },
            { cells: ['**Malicious (N)** / **Non-Malicious (N)**', 'N = voter count', 'Records your vote (replacing an opposite vote) and mirrors it to the submission. Does not change **Status**.'] },
            { cells: ['Label `×`', '—', 'Removes the label (exact, case-sensitive). No success toast.'] },
            { cells: ['Add label input + **Add**', 'Empty', 'Upper-cased, max 128 bytes; duplicates ignored. No success toast.'] },
            { cells: ['Hash copy buttons', '—', 'Copy the hash.'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Review the queue',
            body: 'Open Triage → Alerts (or **Active alerts** / **Triage queue** on Overview). Read the telemetry, then scan the table. Empty: "No alerts match your filters." If loading fails, the table keeps its previous contents with no message; click **Refresh**.',
            actionLabel: 'Open Alerts',
            actionTo: '/alerts',
          },
          {
            title: 'Filter and search',
            body: 'Type a query such as `emotet`, `labels:PHISHING`, `score:[500 TO *]` or `owner:alice` and press Enter, and set the selects. To clear, empty the box and press Enter, then reset each select to its All option.',
          },
          {
            title: 'Open an alert',
            body: 'Click a row, or open `/alerts?id=<alert_id>`. If the ID does not exist or is above your clearance, the drawer does not open and no error appears.',
          },
          {
            title: 'Claim, triage and prioritise',
            body: 'Click **Claim ownership**, then set **Status** (for example `ASSESS` → `TRIAGED` → `MALICIOUS` or `NON-MALICIOUS`) and **Priority**. Failures show a toast with the server message.',
          },
          {
            title: 'Vote on the verdict',
            body: 'Click **Malicious (N)** or **Non-Malicious (N)**. Set **Status** separately if the alert should be closed.',
          },
          {
            title: 'Label the alert',
            body: 'Type a label and press Enter or **Add**; click `×` to remove one. Over 128 bytes fails with "Alert label exceeds maximum length of 128 bytes".',
          },
          {
            title: 'Batch triage',
            body: 'Tick rows, then use **Set Status…**, **Set Priority…**, **Add label…** or **Claim ownership**. Check the "Updated N alert(s)" count: it can be lower than the selection.',
          },
        ],
      },
      {
        id: 'issues',
        heading: 'Known issues and limits',
        callout: {
          tone: 'warn',
          title: 'Behaviour to be aware of',
          body: 'With an unset alert, the drawer shows `ASSESS` and `MEDIUM`; choosing the value already shown does nothing, so pick another value first (or use batch **Set Priority…**). The page does not listen to the live event stream: new alerts appear only after **Refresh**, a filter change or a drawer action. Removed labels, ownership changes and votes add no visible detail to the audit log. There is no STIX export control; use `GET /api/v4/intel/stix/alert/{id}`.',
        },
        bullets: [
          'Loading: no spinner; the table keeps its previous rows.',
          'List and statistics failures are silent; drawer and batch errors appear as toasts.',
          'The batch API also supports `remove_label` and `verdict` actions and up to 200 IDs, but the page does not offer them.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/alert/?q=&status=&priority=&verdict=&label=&rows=&offset=&sort=` — list (`rows` default 25, max 500; the page sends 50).',
          '`GET /api/v4/alert/statistics/` — totals by status, priority and verdict.',
          '`GET /api/v4/alert/{alert_id}/` — one alert.',
          '`POST /api/v4/alert/ownership/{alert_id}/`, `POST /api/v4/alert/status/{alert_id}/`, `POST /api/v4/alert/priority/{alert_id}/`.',
          '`PUT /api/v4/alert/verdict/{alert_id}/{malicious|non_malicious}/` — verdict vote.',
          '`POST /api/v4/alert/label/{alert_id}/` and `DELETE /api/v4/alert/label/{alert_id}/{label}/`.',
          '`POST /api/v4/alert/batch/` — batch changes (max 200 IDs).',
          '`GET /api/v4/intel/stix/alert/{id}` — STIX 2.1 export (no console control).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Search
  // ---------------------------------------------------------------------------
  {
    slug: 'console-search',
    group: 'Console reference',
    title: 'Search',
    summary:
      'How the Search page (`/search`) works: index tabs, Lucene query syntax, searchable fields per index, facets, result links and shareable URLs.',
    primaryAction: { label: 'Open Search', to: '/search' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Search runs a Lucene-style query across one Gantry index or all of them. Any signed-in user can search; every index only returns records within your classification clearance. Open it from the sidebar, the top-bar search field, or by pressing `/`. URL form: `/search?q=<query>&index=<index>` (`?query=` also works).',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout and controls',
        paragraphs: [
          'Title **Search**, subtitle "Query submissions, files, alerts, signatures, and lists." Below: the query field with a `?` help button, the **Search** button, index tabs, a **Facets** sidebar and the results list (`<n> result(s) in <index>`, at most 40 rows, no paging or sort control).',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['Query field', 'From `?q=`, else empty (= `*`); placeholder `Lucene query e.g. score:>=500 AND type:executable/*`', 'Max 4096 bytes and 256 tokens. Syntax errors appear as an error toast and the previous results stay.'] },
            { cells: ['**Search** / Enter', '—', 'Runs the query, writes `?q=&index=` to the URL, calls `GET /api/v4/search/<index>/?query=<q>&rows=40&offset=0`.'] },
            { cells: ['Help (`?`)', 'Closed', 'Shows the **Lucene query cheat-sheet**.'] },
            { cells: ['Cheat-sheet examples', '`score:>=500`, `type:executable/*`, `labels:ransomware`, `service_name:YaraScanner AND score:>100`, `sha256:e3b0c442*`', 'Runs the example without updating the URL.'] },
            { cells: ['Index tabs', '**All** (default), **Submissions**, **Files**, **Results**, **Alerts**, **Signatures**, **Heuristics**, **Badlist**, **Safelist**, **Workflows**', 'Switches index and re-runs the query. Unknown `?index=` gives `unknown search index: "<name>"`.'] },
            { cells: ['Facet values', 'Up to 8 per facet (All tab only)', 'Adds `AND <facet>:"<value>"` and runs the query.'] },
            { cells: ['Result rows', '—', 'Open the related page (see below).'] },
          ],
        },
      },
      {
        id: 'indexes',
        heading: 'What each tab searches',
        table: {
          headers: ['Tab', 'Index', 'Default order'],
          rows: [
            { cells: ['**All**', 'Submissions, files, alerts, signatures, heuristics, badlist, safelist, workflows (not results)', 'Each index’s order, concatenated; the first 40 rows are shown, so usually only submissions appear'] },
            { cells: ['**Submissions**', '`submission`', '`created DESC`'] },
            { cells: ['**Files**', '`file`', '`seen_last DESC`'] },
            { cells: ['**Results**', '`result`', '`created DESC`'] },
            { cells: ['**Alerts**', '`alert`', '`reporting_ts DESC`'] },
            { cells: ['**Signatures**', '`signature`', '`last_modified DESC`'] },
            { cells: ['**Heuristics**', '`heuristic`', '`heur_id ASC`'] },
            { cells: ['**Badlist**', '`badlist`', '`updated DESC`'] },
            { cells: ['**Safelist**', '`safelist`', '`updated DESC`'] },
            { cells: ['**Workflows**', '`workflow`', '`last_edit DESC`'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Searching All',
          body: 'On **All**, an index whose query fails (for example a range on a field it does not have) is skipped silently, and each index applies its own meaning of a field: `type:` is the file type in Files but the entry type in Badlist.',
        },
      },
      {
        id: 'syntax',
        heading: 'Query syntax',
        table: {
          headers: ['Syntax', 'Meaning'],
          rows: [
            { cells: ['`word`', 'Case-insensitive substring match anywhere in the stored record.'] },
            { cells: ['`"two words"`', 'Phrase as a substring.'] },
            { cells: ['`*`, `*:*` or blank', 'Match everything.'] },
            { cells: ['`field:value`', 'Exact case-insensitive match on keyword fields; substring on text fields.'] },
            { cells: ['`field:val*`, `field:v?l`', 'Wildcards: `*` any run of characters, `?` one character.'] },
            { cells: ['`field:>=500`, `>`, `<`, `<=`', 'Comparison.'] },
            { cells: ['`field:[a TO b]`, `field:{a TO b}`, `field:[a TO *]`', 'Inclusive `[ ]` or exclusive `{ }` range; `*` leaves an end open.'] },
            { cells: ['`_exists_:field`', 'Field is present and not empty.'] },
            { cells: ['`AND`, `OR`, `NOT`, `-term`, `( … )`', 'Boolean logic. Clauses with no operator are joined with AND. Keywords are case-insensitive.'] },
            { cells: ['`dotted.path:value`', 'For fields not listed below, matches the stored JSON at that path (e.g. `al.yara:*`, `params.submitter:alice`). Equality is a substring match.'] },
          ],
        },
      },
      {
        id: 'fields',
        heading: 'Searchable fields',
        paragraphs: [
          'Aliases are separated by `/`. Types: K exact keyword, S substring, N number, D date (ISO-8601), B boolean, T label list. `GET /api/v4/search/fields/` returns this list as JSON.',
        ],
        table: {
          headers: ['Index', 'Fields'],
          rows: [
            { cells: ['Submissions', '`sid`/`id` K, `state` K, `max_score`/`score` N, `verdict` K, `classification` K, `owner`/`submitter`/`params.submitter` K, `description`/`params.description` S, `created`/`submitted`/`times.submitted` D, `completed`/`times.completed` D, `expiry_ts` D, `file_count` N'] },
            { cells: ['Files', '`sha256`/`id` K, `sha1` K, `md5` K, `ssdeep` S, `type`/`file_type` K, `size` N, `entropy` N, `classification` K, `seen_first`/`seen.first` D, `seen_last`/`seen.last` D, `seen_count`/`seen.count` N, `expiry_ts` D'] },
            { cells: ['Results', '`key`/`id` K, `sha256` K, `service_name`/`service`/`response.service_name` K, `service_version`/`version` K, `score`/`result.score` N, `classification` K, `created` D, `expiry_ts` D'] },
            { cells: ['Alerts', '`alert_id`/`id` K, `sid` K, `sha256`/`file.sha256` K, `score`/`al.score` N, `verdict` K, `priority` K, `status` K, `owner` K, `classification` K, `reporting_ts` D, `ts` D, `expiry_ts` D, `labels`/`label`/`labels_text` T'] },
            { cells: ['Workflows', '`workflow_id`/`id` K, `name` S, `enabled` B, `priority` K, `status` K, `classification` K, `hit_count` N, `last_edit` D'] },
            { cells: ['Heuristics', '`heur_id`/`id` K, `service_name`/`service` K, `name` S, `score` N, `classification` K'] },
            { cells: ['Signatures', '`id` K, `signature_id` K, `name` S, `source` K, `sig_type`/`type` K, `status` K, `classification` K, `last_modified` D'] },
            { cells: ['Badlist', '`id` K, `entry_type`/`type` K, `hash_sha256`/`sha256`/`hashes.sha256` K, `hash_sha1`/`sha1` K, `hash_md5`/`md5` K, `tag_type`/`tag.type` K, `tag_value`/`tag.value` S, `enabled` B, `classification` K, `updated` D, `expiry_ts` D'] },
            { cells: ['Safelist', 'As Badlist, plus `sig_name`/`signature.name` K'] },
          ],
        },
      },
      {
        id: 'results',
        heading: 'Result rows and where they link',
        paragraphs: [
          'Each row shows the index name, a verdict badge (when the record has a score), a title (description, file name, name, heuristic ID, SHA-256, SID or ID), a classification badge, a relative time and a second line of detail.',
        ],
        table: {
          headers: ['Record has', 'Opens'],
          rows: [
            { cells: ['`sid`', '`/submission/<sid>` (includes alerts)'], actionLabel: 'Submissions', actionTo: '/submissions' },
            { cells: ['`alert_id` and no `sid`', '`/alerts?id=<alert_id>`'], actionLabel: 'Alerts', actionTo: '/alerts' },
            { cells: ['index `signature`', '`/manage/signatures` (the list, not the rule)'], actionLabel: 'Signatures', actionTo: '/manage/signatures' },
            { cells: ['index `heuristic`', '`/manage/heuristics`'], actionLabel: 'Heuristics', actionTo: '/manage/heuristics' },
            { cells: ['index `badlist` / `safelist`', '`/manage/badlist` / `/manage/safelist`'], actionLabel: 'Badlist', actionTo: '/manage/badlist' },
            { cells: ['index `workflow`', '`/manage/workflows`'], actionLabel: 'Workflows', actionTo: '/manage/workflows' },
            { cells: ['anything else', '`/submissions`'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Run a search',
            body: 'Press `/` or open Search, enter a query and press Enter or **Search**. Success shows `<n> result(s) in <index>`; no matches shows "No results matched `<query>`."; a syntax error shows a toast (for example `unexpected token at position <n>: …`) and keeps the previous results.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
          {
            title: 'Narrow to one index',
            body: 'Run the query on **All**, read the `index` facet counts, then click the matching tab. The same query runs on that index only.',
          },
          {
            title: 'Use the cheat-sheet',
            body: 'Click `?` and click an example. It runs at once but the URL is not updated; click **Search** once if you want to share the URL.',
          },
          {
            title: 'Share or bookmark a search',
            body: 'After **Search**, copy the address bar, e.g. `/search?q=max_score%3A%3E%3D500&index=submission`. Opening it later runs the same search. There is no saved-search feature; to act on matching alerts automatically, create a workflow.',
            actionLabel: 'Open Workflows',
            actionTo: '/manage/workflows',
          },
        ],
      },
      {
        id: 'issues',
        heading: 'States and known issues',
        callout: {
          tone: 'warn',
          title: 'Facet clicks on All return nothing',
          body: 'Clicking an `index` facet value on **All** adds `index:"<value>"` to the query. No record stores an `index` property, so the search returns no results and does not switch tabs. Use the index tabs instead.',
        },
        bullets: [
          'Loading: header reads **Searching…** and the list shows **Executing query…**.',
          'No facets (every tab except All): "No facet aggregations for this query. Try filtering by index tab or Lucene field."',
          'Error: toast with the server message, or `Search failed`.',
          'Records above your clearance are left out silently.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/search/{index}/?query=&offset=&rows=&sort=` — search one index or `all` (`rows` default 25, max 500; `q` is an alias of `query`; `sort` not available on `all`).',
          '`GET /api/v4/search/fields/` — field list per index.',
        ],
      },
    ],
  },
];
