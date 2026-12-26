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
      'Try files against channel profiles (true file type, threat score, DLP, CDR and CVE checks), scan and redact sensitive data, extract an SBOM and match it against offline CVE advisories, and look up indicator reputation.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'tabs-at-a-glance',
        heading: 'The four Gatekeeper tabs',
        paragraphs: [
          'Open Sanitize & transfer → Gatekeeper. The page has four tabs: `Profiles`, `Sensitive data`, `Vulnerabilities` and `Threat feeds`. Only the active tab is kept in memory: switching tabs discards that tab’s inputs and results (the loaded profile and DLP policy lists are kept).',
          'Any signed-in user can try files, scan for sensitive data, look for vulnerabilities and look up indicators. Creating, editing or deleting profiles and importing threat feeds are administrator actions.',
        ],
        table: {
          headers: ['Tab', 'Use it to', 'Who'],
          rows: [
            { cells: ['`Profiles`', 'Review channel profiles and try a file or pasted sample against one. Administrators can create, edit and delete profiles.', 'Everyone (edit: admin)'] },
            { cells: ['`Sensitive data`', 'Scan pasted text or a .txt, .csv, .html, .docx, .xlsx or .pdf file for secrets, card numbers, government IDs and PII, and download a redacted copy.', 'Everyone'] },
            { cells: ['`Vulnerabilities`', 'List the packages in a lockfile, archive or Windows PE binary, match them against the offline OSV database and export CycloneDX 1.5 JSON.', 'Everyone'] },
            { cells: ['`Threat feeds`', 'Check the MetaDefender Cloud quota, look up indicators, and (administrators) import threat feeds and connect threat intelligence platforms.', 'Everyone (import and platforms: admin)'] },
          ],
        },
      },
      {
        id: 'profiles-tab',
        heading: '1. Try a file against a channel profile',
        paragraphs: [
          'A Gatekeeper profile combines five checks for one ingress channel: true file type (magic header vs extension), a threat score cap, Proactive DLP, CDR, and an SBOM/CVE gate. Four profiles are built in: `default`, `zero-trust`, `email-gateway` and `kiosk`. The final decision is the most severe action reached by any stage, ranked `Allow` < `Sanitize` < `Quarantine` < `Block`.',
        ],
        steps: [
          {
            title: 'Pick a profile',
            body: 'On the `Profiles` tab, under `Try a file`, choose it in the `Profile` select.',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
          {
            title: 'Provide a sample',
            body: 'Keep `Paste text` and optionally click a sample (`Clean CSV`, `Formula + PII CSV`, `Spoofed .pdf`), editing `Filename` and the text; the file extension affects the true-type check. Or click `Upload file`, then `Select file`. There is no drag-and-drop.',
          },
          {
            title: 'Click Check file',
            body: 'The button reads `Checking…`. On success a verdict banner (`Allow`, `Sanitize`, `Quarantine` or `Block`) shows the detected type (with `not what its name says` if the extension is wrong), the threat score, how much sensitive data was found and the number of vulnerabilities, if any, plus any blocked reasons. A table shows each of the five checks with its status and detail.',
          },
          {
            title: 'Download the output (Allow or Sanitize only)',
            body: 'When the verdict is `Allow` or `Sanitize` and the server returned output, click `Download clean output` or `Download redacted output`. The file keeps the name you submitted.',
          },
          {
            title: 'If the check fails',
            body: 'A red banner and an error toast show the reason. Common causes: no file or blank paste (nothing is sent); profile not found (404, for example a deleted profile); the profile names a CDR or DLP policy that does not exist (404);  file larger than the server takes (413).',
          },
        ],
      },
      {
        id: 'profile-admin',
        heading: '2. Create, edit or delete a profile (administrators)',
        steps: [
          {
            title: 'Open the editor',
            body: 'Click `New profile`, or `Edit` in any row (built-ins included). When editing, the name is locked.',
          },
          {
            title: 'Set the profile fields',
            body: 'Enter a `Profile name` (lowercase letters, digits, `-` or `_`, starting with a letter or digit, up to 64 characters). Set `Channel`, `Max threat score` (0–5000 in steps of 50, default 500), `On threat action`, `Description`, `DLP mode` (`As the DLP policy says`, `Off`, or one action for everything that is found), `DLP policy`, `CDR policy`, `CVE severity gate`, `Encrypted archives`, and the `Verify true file type`, `Block type mismatch`, `Enable CDR` and `Apply watermark` checkboxes.',
          },
          {
            title: 'Click Save profile',
            body: 'Success shows `Saved Gatekeeper profile "{name}"`, closes the editor, refreshes the table and selects the profile under `Try a file`. An invalid name shows `Profile name must use lowercase letters, digits, hyphens, or underscores.`; a non-admin gets `Administrator privileges required`.',
          },
          {
            title: 'Try the profile',
            body: 'Check it with a file that should be stopped, and with one that should not.',
          },
          {
            title: 'Delete a custom profile',
            body: 'Click `Delete` in the row of a custom profile, then `Delete profile`. Built-in profiles and `default` have no `Delete`.',
          },
        ],
        callout: {
          tone: 'warn',
          title: 'Things to watch',
          body: 'Any `DLP mode` but `As the DLP policy says` comes before the actions of the DLP policy: with `Report only, even what the policy blocks`, nothing is blocked. Clearing `Channel` keeps the stored value.',
        },
      },
      {
        id: 'dlp-tab',
        heading: '3. Scan and redact sensitive data (Proactive DLP)',
        paragraphs: [
          'The `Sensitive data` tab detects secrets (AWS, GitHub, GCP and Stripe keys, private keys), card numbers (Luhn-checked), IBANs, Australian TFNs and Medicare numbers (checksum-checked), US SSNs, PII and custom rules. Three policies are built in: `default` (detect secrets, financial and government IDs; PII allowed), `strict` (block those; detect PII) and `redact` (redact all four). Matched values are always masked in results.',
        ],
        steps: [
          {
            title: 'Choose a policy',
            body: 'Under `Look for sensitive data`, choose it in `Policy`. The table above shows what each policy does with `Keys and passwords`, `Card and bank numbers`, `Government IDs` and `Personal data`, and its number of `Own rules`.',
          },
          {
            title: 'Decide whether to redact',
            body: 'With `Black out what is found` ticked (the default), every `detect` action is upgraded to `redact` for this scan. Policies that already redact or block still produce redacted output.',
          },
          {
            title: 'Provide input and scan',
            body: 'Paste text (optionally `Load sample`) and set `Filename`, or click `Upload file` then `Choose file`. Click `Scan`. A toast reports blocked, redacted, detected or no matches. Below, it says how much was found, with a table of the findings.',
          },
          {
            title: 'View or download the redacted copy',
            body: 'Click `Show result` (UTF-8 text of 16 KiB or less) or `Download`.',
          },
          {
            title: 'If the scan fails',
            body: 'Missing input shows a toast and sends nothing. An unknown policy returns 404 `DLP policy \'{name}\' not found`; an empty payload returns 400; an oversized payload returns 413.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'Managing DLP policies',
          body: 'Administrators can use `New policy`, and `Edit` and `Reset` or `Delete` in each row. A policy says what happens with each kind of data, and can have up to 64 rules with patterns of your own. It counts where a profile names it, and the `DLP mode` of the profile comes first.',
        },
      },
      {
        id: 'sbom-tab',
        heading: '4. List packages and their vulnerabilities offline',
        steps: [
          {
            title: 'Provide a manifest, archive or binary',
            body: 'On `Vulnerabilities`, drag a file onto the drop zone or click `Select file`: `Cargo.lock`, `package-lock.json`, `requirements.txt`, `pom.xml`, `go.mod`, `composer.lock`, `.zip` / `.jar` / `.tar.gz` archives, or `.exe` / `.dll` PE binaries. Or click `Paste manifest`, pick a sample, and set `Filename` so the right parser is used.',
          },
          {
            title: 'Click Check file',
            body: 'Success shows `Extracted {n} component(s) and matched {m} CVE(s)`, a `Vulnerabilities` table and a filterable `Packages` table. Matching uses the local offline OSV advisory database only.',
          },
          {
            title: 'Export CycloneDX',
            body: 'Click `Download as CycloneDX` to download `sbom.cdx.json` (CycloneDX 1.5).',
          },
          {
            title: 'If the check fails or finds nothing',
            body: 'Missing input shows a toast; an empty payload returns 400; an oversized one returns 413. An unrecognised format is not an error: it returns an empty report, so check `Filename` if you expected packages.',
          },
        ],
      },
      {
        id: 'feeds-tab',
        heading: '5. Look up indicators and check the MetaDefender quota',
        paragraphs: [
          'The `Threat feeds` tab loads the MetaDefender Cloud status when opened, and shows it if an API key is configured. Without one, every local check keeps working. Non-admins never trigger a live MetaDefender probe and may see `Configured` and `Tier: unknown` with empty quotas even when the service is healthy.',
        ],
        steps: [
          {
            title: 'Choose the kind and classification',
            body: 'Under `Look up an indicator`, pick `IP`, `Domain`, `URL` or `Hash` (MD5, SHA-1 or SHA-256 hex) as its `Kind`, and a `Classification` (the unrestricted marking is the default).',
          },
          {
            title: 'Enter the indicator and click Look up',
            body: 'The server checks, in order: the local badlist, the local intel cache, enabled OpenCTI/MISP connectors, then MetaDefender Cloud if configured (30 lookups per minute per user). The result shows the verdict, how many sources know the indicator as malicious, the provider and the categories.',
          },
          {
            title: 'Understand restricted classifications',
            body: 'For `TLP:RED`, `TLP:AMBER+STRICT` or markings with caveats, only the local badlist is checked, and nothing is sent to outside services. If it has no match, the verdict is `Blocked Tlp`.',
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
          'The importer (`Import a threat feed`) accepts `MalwareBazaar SHA-256`, `ThreatFox IOC JSON`, `YARA Ruleset Bundle`, `OSV Advisory Bundle` and `STIX 2.1 Bundle` formats. MalwareBazaar, ThreatFox and STIX 2 entries merge into the local badlist, YARA rules merge into the signature store, and OSV bundles are only validated (place the bundle at `GANTRY_OSV_BUNDLE_PATH` to use it). Up to 5,000 entries are imported per request by default.',
        ],
        callout: {
          tone: 'info',
          title: 'Importing through the API',
          body: 'API clients send `{ "kind": ..., "source": ..., "data": ... }` to `POST /api/v4/feeds/import` with an administrator session or an API key with the `E` ACL.',
        },
      },
      {
        id: 'threat-platforms',
        heading: '7. Connect OpenCTI, MISP, or a TAXII server (administrators)',
        steps: [
          {
            title: 'Add the platform',
            body: 'On `Threat feeds`, under `Threat intelligence platforms`, click `Add platform`. Choose the kind, and enter the address and how to sign in. For TAXII, the address is that of the API root, and the collection ID is needed too.',
          },
          {
            title: 'Test, then sync',
            body: '`Test` signs in without fetching anything. `Sync` puts the indicators on the badlist, and takes off those that were withdrawn or are out of date. The first sync can take several rounds.',
          },
          {
            title: 'Let it run by itself',
            body: 'Click `Edit` and choose how often under `Sync`. If a sync fails, the reason is shown with the platform, and the next one goes on from there.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'Servers in your own network',
          body: 'They can have private addresses. If their certificate comes from your own certificate authority, set `GANTRY_EXTRA_CA_FILE`. If Gantry goes through a web proxy, list their names in `GANTRY_OUTBOUND_PROXY_EXCEPT`.',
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
      'Every tab, control, default and message on the Gatekeeper page (`/gatekeeper`): channel profiles and trying files against them, DLP scanning, packages and their vulnerabilities, MetaDefender quota, threat feed import and indicator lookup.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Sidebar: Sanitize & transfer → `Gatekeeper` (`/gatekeeper`). Any signed-in user can open the page. Tabs, in order: `Profiles` (default), `Sensitive data`, `Vulnerabilities`, `Threat feeds`. The tab is kept in the address, so a link opens the same tab: `?tab=dlp`, `?tab=sbom` or `?tab=feeds`.',
          'Administrator actions require `is_admin`; API keys also need the `E` ACL. Admin actions are audit-logged as `gatekeeper_profile.save`, `gatekeeper_profile.delete` and `threat_feed.import`.',
        ],
        table: {
          headers: ['Capability', 'Shown to', 'Non-admin result'],
          rows: [
            { cells: ['List profiles, try files', 'Everyone', 'Allowed'] },
            { cells: ['Create or edit a profile', 'Admins', '403 `Administrator privileges required`'] },
            { cells: ['Delete a profile', 'Admins (not built-in, not `default`)', '403 `Administrator privileges required`'] },
            { cells: ['List DLP policies, run DLP scans', 'Everyone', 'Allowed'] },
            { cells: ['Packages and vulnerabilities of a file', 'Everyone', 'Allowed'] },
            { cells: ['MetaDefender status', 'Everyone', 'Cached snapshot or placeholder; no live probe'] },
            { cells: ['Threat feed import', 'Form shown to admins; others see "Only administrators can import feeds."', '403 `Administrator privileges required`'] },
            { cells: ['Indicator lookup', 'Everyone', 'Allowed'] },
          ],
        },
      },
      {
        id: 'profile-cards',
        heading: 'Profiles tab: table of profiles',
        paragraphs: ['One row for each profile. Its description is the tooltip of the name.'],
        table: {
          headers: ['Column', 'Value shown'],
          rows: [
            { cells: ['`Name`', 'The name of the profile.'] },
            { cells: ['`Wrong file type`', '`Allow` if true-type verification is off; otherwise `Block` or `Warn`.'] },
            { cells: ['`Threat score from`', '`{max_threat_score}: {on threat action}`, for example `500: Block`'] },
            { cells: ['`Sensitive data`', '`As {policy} says`, `Off`, `Detect`, `Redact` or `Block`'] },
            { cells: ['`Vulnerabilities`', '`Allow`, or `Block from {severity}`'] },
            { cells: ['`Locked archives`', '`Quarantine`, `Block` or `Allow`'] },
            { cells: ['`Cleaned with`', 'The CDR policy name, or `Not cleaned`, and `, watermark`'] },
          ],
        },
      },
      {
        id: 'profile-card-controls',
        heading: 'Profiles tab: buttons',
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Refresh`', 'Spins while loading', 'Reloads `GET /api/v4/gatekeeper/profile`. Errors are ignored and the existing list stays.'] },
            { cells: ['`New profile` (admin)', '—', 'Opens the inline editor with an empty draft.'] },
            { cells: ['`Edit` (admin)', 'In every row', 'Opens the editor pre-filled; name locked.'] },
            { cells: ['`Delete` (admin)', 'Hidden for built-ins and `default`', 'Asks first. Toast `Deleted Gatekeeper profile "{name}"`, or the server message.'] },
          ],
        },
      },
      {
        id: 'profile-editor',
        heading: 'Profiles tab: profile editor (administrators)',
        paragraphs: [
          'The editor opens under the table with the header "New profile" or "Edit profile: {name}". `Cancel` or the close (X) button discards changes. `Save profile` sends `PUT /api/v4/gatekeeper/profile/{name}`.',
        ],
        table: {
          headers: ['Field', 'Options / default (new profile)', 'Rules and effect'],
          rows: [
            { cells: ['`Profile name`', 'Empty; locked when editing', 'Required. Trimmed and lowercased; must match `^[a-z0-9][a-z0-9_-]{0,63}$`.'] },
            { cells: ['`Channel`', '`general`', 'Free text (e.g. `web_upload`, `email`, `kiosk`). Empty keeps the existing value.'] },
            { cells: ['`Max threat score`', '`500`; 0–5000, step 50', 'The threat stage trips when the score is at or above this value. Empty becomes 0.'] },
            { cells: ['`On threat action`', '`Block` (default), `Quarantine`, `Sanitize`, `Allow`', 'Applied when the score cap is hit. `Block` and `Quarantine` both hold a transfer. With `Quarantine`, a reviewer gets the cleaned copy and can release that. With `Block`, only an administrator can release the file, as it was sent. `Sanitize` lets the cleaned file go. Also sets the fail-closed action for DLP, CDR and SBOM failures: `quarantine` if this is `Quarantine`, otherwise `block`.'] },
            { cells: ['`Description`', 'Empty', 'Free text. Empty is stored as empty.'] },
            { cells: ['`DLP mode`', '`As the DLP policy says` (default), `Off`, `Report only, even what the policy blocks`, `Redact everything that is found`, `Block everything that is found`', 'Any mode but the first comes before the actions of the policy.'] },
            { cells: ['`DLP policy`', '`default`', 'Chosen from the policies that exist. If the policy is deleted later, evaluation fails with 404.'] },
            { cells: ['`CDR policy`', '`default`', 'As above.'] },
            { cells: ['`CVE severity gate`', '`None (report only)` (default), `Block critical`, `Block high & critical`, `Block medium+`, `Block low+`', 'Minimum CVE severity that blocks.'] },
            { cells: ['`Encrypted archives`', '`Quarantine` (default), `Block`, `Allow`', 'Applied when CDR finds an encrypted archive or password-protected document.'] },
            { cells: ['`Verify true file type`', 'Ticked', 'Unticked: `File type` is `Skipped`.'] },
            { cells: ['`Block type mismatch`', 'Unticked', 'Ticked: a mismatch escalates to Block; otherwise it only warns. Needs `Verify true file type`.'] },
            { cells: ['`Enable CDR`', 'Ticked', 'Unticked: `Cleaning` is `Skipped`.'] },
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
        heading: 'Profiles tab: Try a file',
        paragraphs: [
          'Sends `POST /api/v4/gatekeeper/evaluate?profile={p}&name={filename}` as multipart (`bin`, `profile`, `name`). The console does not send `classification` or `run_scan`.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Profile`', 'Loaded profile names (fallback `default`, `zero-trust`, `email-gateway`, `kiosk`); initial `default`', 'Profile to evaluate against.'] },
            { cells: ['`Paste text` / `Upload file`', '`Paste text`', 'Input mode.'] },
            { cells: ['`Clean CSV`, `Formula + PII CSV`, `Spoofed .pdf`', '`Formula + PII CSV` is loaded initially', 'Fill the filename and text with test content.'] },
            { cells: ['`Filename`', '`report.csv`', 'Name of the pasted sample; empty becomes `sample.txt`. The extension affects true-type detection.'] },
            { cells: ['Text', '`Formula + PII CSV` content', 'Must not be blank: `Paste sample text or switch to file upload.`'] },
            { cells: ['`Select file` / `Clear`', 'No file type filter; no drag-and-drop', 'Choose or clear the upload. With no file: `Select a file to evaluate through the Gatekeeper pipeline.`'] },
            { cells: ['`Check file`', 'Reads `Checking…` while running', 'Checks the file and clears the previous result.'] },
            { cells: ['`Download clean output` / `Download redacted output`', 'Only for Allow or Sanitize with returned output', 'Downloads the output under the submitted name.'] },
          ],
        },
      },
      {
        id: 'test-bench-results',
        heading: 'Results of Try a file',
        paragraphs: [
          'Verdict headlines: Allow "File passed all Gatekeeper checks."; Sanitize "File was disarmed or redacted and is ready for delivery."; Quarantine "File isolated for analyst review; direct delivery withheld."; Block "File blocked by profile policy." Toasts: `Gatekeeper ALLOWED …`, `Gatekeeper SANITIZED … — safe output ready`, `Gatekeeper QUARANTINED … for analyst review`, `Gatekeeper BLOCKED …`.',
          'Stage statuses: `pass` (green), `sanitized` and `redacted` (teal), `warn` and `quarantined` (amber), `blocked` (red), `skipped`, `unsupported` and `error` (grey). A check with no outcome shows `Skipped`.',
        ],
        table: {
          headers: ['Check', 'What it looks at'],
          rows: [
            { cells: ['`File type`', 'Magic header vs extension'] },
            { cells: ['`Threat score`', 'Local engines and archive check'] },
            { cells: ['`Sensitive data`', 'Secrets, financial, government IDs and PII'] },
            { cells: ['`Cleaning`', 'Structural disarm and rebuild'] },
            { cells: ['`Vulnerabilities`', 'Offline OSV package check'] },
          ],
        },
      },
      {
        id: 'dlp-controls',
        heading: 'Sensitive data tab',
        paragraphs: [
          'The "DLP policies" panel lists built-ins `default`, `strict` and `redact`, then stored custom policies (a stored policy with a built-in name overrides it). Its table has the action for `Keys and passwords`, `Card and bank numbers`, `Government IDs` and `Personal data`, and the number of `Own rules`. The panel "Look for sensitive data" scans with `POST /api/v4/dlp/scan?policy={p}&redact={bool}&name={filename}`.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Refresh`', '—', 'Reloads `GET /api/v4/dlp/policy`. Errors: `The DLP policies could not be loaded: …` and `Try again`.'] },
            { cells: ['`Policy`', 'Initial `default` (fallback `default`, `strict`, `redact`)', 'Selects the policy. No API call.'] },
            { cells: ['`Black out what is found`', 'Ticked', 'Upgrades every `detect` action to `redact` for this scan.'] },
            { cells: ['`Paste text` / `Upload file`', '`Paste text`', 'Input mode.'] },
            { cells: ['`Load sample`', '—', 'Loads synthetic CSV (example emails, AWS example key, test SSN, AU mobile) as `customer-export.csv`.'] },
            { cells: ['`Filename`', '`customer-export.csv`', 'Empty becomes `sample.txt`. Affects format detection.'] },
            { cells: ['Text', 'Synthetic sample', 'Must not be blank: `Enter text to scan or upload a file.`'] },
            { cells: ['`Choose file` / `Clear`', 'Picker suggests .txt, .csv, .html, .htm, .docx, .xlsx, .pdf', 'Advisory only; the server accepts any bytes. With no file: `Select a file to scan with Proactive DLP.`'] },
            { cells: ['`Scan`', 'Reads `Scanning…`', 'Runs the scan.'] },
            { cells: ['`Show result` / `Hide result`, `Download`', 'Only when redacted output exists; showing it needs UTF-8 text ≤ 16 KiB', 'Save or view the redacted copy.'] },
          ],
        },
      },
      {
        id: 'dlp-results',
        heading: 'Results of a scan',
        paragraphs: [
          'The heading says `Nothing found` or `{n} found`, followed by `, and the file is blocked` if the policy blocks it. Toasts: `DLP blocked "{file}" ({n} sensitive match(es))`, `DLP redacted {n} sensitive match(es) inline`, `DLP detected {n} sensitive match(es) (masked preview only)` or `No sensitive DLP patterns detected in "{file}"`.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['`Rule`', 'Rule name, with the rule ID as its tooltip'] },
            { cells: ['`Category`', '`Secret`, `Financial`, `Government Id`, `Pii` or `Custom`'] },
            { cells: ['`Severity`', '`Low`, `Medium`, `High` or `Critical`'] },
            { cells: ['`Action`', '`Allow`, `Detect`, `Redact` or `Block`'] },
            { cells: ['`Where`', 'Where it was found, or `body`'] },
            { cells: ['`Match`', 'The match, masked by the server'] },
            { cells: ['`Count`', 'How often it was found'] },
          ],
        },
      },
      {
        id: 'sbom-controls',
        heading: 'Vulnerabilities tab',
        paragraphs: [
          'The panel "List the packages in a file, and their known vulnerabilities" calls `POST /api/v4/sbom/assess?name={filename}`. Results are a `Vulnerabilities` table (`Advisory`, `Severity`, `Package`, `Installed`, `Fixed`, `Summary`) and a `Packages` table (`Name`, `Version`, `Ecosystem`, `PURL`, `Source path`) with a filter box.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Upload file` / `Paste manifest`', '`Upload file`', 'Input mode.'] },
            { cells: ['Drop zone / `Select file` / `Clear`', 'Picker suggests .lock, .json, .txt, .xml, .mod, .zip, .jar, .tar, .gz, .tgz, .exe, .dll', 'Advisory only. With no file: `Drop or select a lockfile, archive, or PE binary to assess.`'] },
            { cells: ['`Filename`', '`package-lock.json`', 'The server picks the parser from this name (e.g. `requirements.txt`, `go.mod`, `pom.xml`, `composer.lock`, `Cargo.lock`).'] },
            { cells: ['`package-lock.json`, `requirements.txt`, `Cargo.lock`', '`package-lock.json` is loaded initially', 'Synthetic manifests with known-vulnerable versions.'] },
            { cells: ['Text', 'Sample', 'Must not be blank: `Paste manifest content or switch to file upload.`'] },
            { cells: ['`Check file`', 'Reads `Checking…`', 'Checks the file.'] },
            { cells: ['`Download as CycloneDX`', '—', 'Downloads `sbom.cdx.json` (CycloneDX 1.5, built in the browser).'] },
            { cells: ['Packages filter', 'Empty; placeholder `Package`', 'Filters by name, version, ecosystem or PURL in the browser.'] },
          ],
        },
      },
      {
        id: 'feeds-controls',
        heading: 'Threat feeds tab',
        paragraphs: [
          'MetaDefender Cloud panel, shown only if an API key is configured or its status could not be loaded: status `Connected`, `Unreachable` or `Configured`, the tier, `Private scan` when enforced, and five quota bars (`Reputation`, `Prevention`, `Sandbox`, `Feed`, `Threat intel search`; red at 90 % used, amber at 70 %). Admin probes are cached for 60 seconds (failures for 15 seconds). The key is set with `GANTRY_METADEFENDER_API_KEY`.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['`Check`', 'Runs when the tab opens', '`GET /api/v4/intel/metadefender/status`. Non-admins get the cached snapshot or a placeholder.'] },
            { cells: ['`Format` (admin)', '`MalwareBazaar SHA-256` (default), `ThreatFox IOC JSON`, `YARA Ruleset Bundle`, `OSV Advisory Bundle`, `STIX 2.1 Bundle`', 'Resets `Source` and the file filter.'] },
            { cells: ['`Source` (admin)', '`abuse.ch-malwarebazaar`, `abuse.ch-threatfox`, `local-yara-bundle`, `osv-offline-bundle` or `stix2_bundle`', 'Empty sends the format default.'] },
            { cells: ['`Load from file` (admin)', '—', 'Reads a file into `Content`. Toast `Loaded "{name}" ({size}) into feed importer`.'] },
            { cells: ['`Content` (admin)', 'Empty', 'Must not be blank: `Paste feed content or upload a feed file before importing.`'] },
            { cells: ['`Import feed` (admin)', 'Reads `Importing…`', '`POST /api/v4/feeds/import` with the content in `data`. Shows how many were imported, skipped and had an error.'] },
            { cells: ['`Kind`', '`IP`, `Domain`, `URL`, `Hash` (default)', 'Changes the placeholder.'] },
            { cells: ['`Classification`', 'Your deployment’s markings; the unrestricted one is the default', 'A marking that Gantry keeps away from outside services shows a banner. Only the local badlist is checked then.'] },
            { cells: ['`Indicator`', 'Empty', 'Blank: `Enter an IP, domain, URL, or file hash to look up.` Max 2,048 characters, no control characters. Hashes must be 32, 40 or 64 hex characters; domains may not contain `/`, `?`, `#` or spaces.'] },
            { cells: ['`Look up`', '—', '`POST /api/v4/intel/ioc`. `blocked_tlp` shows `Nothing marked {marking} is sent to outside services. The local badlist has no match.`.'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'Key flows',
        steps: [
          {
            title: 'Try a file',
            body: 'Select a profile, paste or upload a sample, click `Check file`. Read the verdict banner and the table of checks; download output for Allow or Sanitize. Failures show a red banner and toast (see the how-to guide for the common causes).',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
          {
            title: 'Create or edit a profile (admin)',
            body: 'Click `New profile` or `Edit`, fill in the editor, click `Save profile`. Validation errors appear as browser prompts or toasts; a non-admin gets `Administrator privileges required`.',
          },
          {
            title: 'Delete a profile (admin)',
            body: 'Click `Delete` in the row of a custom profile, then `Delete profile`. The API refuses to delete `default` (400). Deleting a name that does not exist still shows the success toast.',
          },
          {
            title: 'Scan for sensitive data',
            body: 'On `Sensitive data`, choose a policy, set `Black out what is found`, paste or upload, click `Scan`, then view or download the redacted copy.',
          },
          {
            title: 'List packages and vulnerabilities',
            body: 'On `Vulnerabilities`, drop a file or paste a manifest with the right filename, click `Check file`, then `Download as CycloneDX`.',
          },
          {
            title: 'Look up an indicator',
            body: 'On `Threat feeds`, choose `Kind` and `Classification`, enter the indicator, click `Look up`. For restricted classifications only the local badlist is checked.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States and errors',
        bullets: [
          'Loading: "Loading profiles..." and "Loading DLP policies..." on first load; action buttons show `Checking…`, `Scanning…` or `Importing…`.',
          'Empty: "No profiles returned by the server." (`Try a file` falls back to the four built-in names); "Nothing found"; "None of the packages has a known vulnerability."; "No components match your filter."',
          'Errors: `Check file`, `Scan`, `Import feed` and `Look up` show an inline red box and an error toast. A failure to load the profiles is silent. Server 5xx errors appear as `Internal server error`.',
          'Permission denied: non-admins do not see admin controls; an admin call without rights shows `Administrator privileges required`.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/gatekeeper/profile` — list profiles (signed in).',
          '`PUT` / `DELETE /api/v4/gatekeeper/profile/{name}` — save or delete a profile (admin).',
          '`POST /api/v4/gatekeeper/evaluate` — run an evaluation (signed in; body limit 100 MiB).',
          '`GET /api/v4/dlp/policy` — list DLP policies (signed in); `PUT` / `DELETE /api/v4/dlp/policy/{name}` — save, reset, or delete one (admin).',
          '`/api/v4/intel/tip` — threat intelligence platforms (admin).',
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
      'Every control on the Alerts page (`/alerts`): filters, batch actions, the alert drawer, and how to claim, triage, vote on and label alerts.',
    primaryAction: { label: 'Open Alerts', to: '/alerts' },
    sections: [
      {
        id: 'access',
        heading: 'Purpose and access',
        paragraphs: [
          'Alerts is the analyst queue for alerts created from completed submissions. An alert is created when the submission was made with **Raise an alert if it is malicious** ticked (the Submit page default) or when its score reaches the alert threshold (default `500`, set with `--alert-threshold` / `GANTRY_ALERT_THRESHOLD`). With the default Submit settings, low-scoring and safe submissions also create alerts.',
          'Any signed-in user can use every control; there are no admin-only actions. The list only includes alerts within your classification clearance; opening one outside it returns `Alert \'<id>\' not found`. API keys need `R` to read and `W` to change alerts. Deep link: `/alerts?id=<alert_id>`. The filters are kept in the address too (`?q=…&status=…&priority=…&verdict=…`), so a link opens the same list and a reload keeps it.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Header: **Alerts** and **Refresh**.',
          'Filter bar: search box, **Any status**, **Any priority**, **Any verdict** (combined with AND).',
          'Batch action bar (when rows are ticked): `N selected`, **Set status…**, **Set priority…**, **Add label…** with **Add**, **Claim ownership**, **Clear**.',
          'Alerts table: the newest **50** alerts matching the filters (by `reporting_ts`). No paging or column sorting; narrow the filters to reach older alerts.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['(checkbox)', 'Header checkbox selects all loaded rows; clicking the checkbox cell toggles the row without opening it.'] },
            { cells: ['**Verdict**', 'From the score: Safe < 0, Info < 100, Suspicious < 500, Malicious < 1000, Critical ≥ 1000.'] },
            { cells: ['**Name**', 'File name (or alert ID), and up to 4 labels.'] },
            { cells: ['**Priority**', '**Critical**, **High** (both in red), **Medium** or **Low**; empty when not set.'] },
            { cells: ['**Status**', '**Assess** (also when not set), **Triaged**, **Malicious** or **Non-malicious**.'] },
            { cells: ['**Owner**', 'Owner username; empty when nobody has claimed the alert.'] },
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
            { cells: ['**Refresh**', '—', 'Reloads the list.'] },
            { cells: ['Search box', 'Empty; placeholder "Name, hash, indicator, or label"; submit with Enter', 'Lucene-style query. A bare word matches anywhere in the alert; `field:value` uses `alert_id`, `sid`, `sha256`, `score`, `verdict`, `priority`, `status`, `owner`, `classification`, `reporting_ts`, `ts`, `expiry_ts`, `labels`.'] },
            { cells: ['**Any status**', '**Any status** (default), **Assess**, **Triaged**, **Malicious**, **Non-malicious**', 'Reloads immediately.'] },
            { cells: ['**Any priority**', '**Any priority** (default), **Low**, **Medium**, **High**, **Critical**', 'Reloads immediately.'] },
            { cells: ['**Any verdict**', '**Any verdict** (default), **Malicious**, **Suspicious**, **Info**, **Safe**', 'Exact match. No option for `highly_malicious` (Critical).'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Critical alerts',
          body: 'Critical alerts (score ≥ 1000) are excluded by every verdict option except **Any verdict**; search `verdict:highly_malicious` or `score:[1000 TO *]` instead.',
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
            { cells: ['**Set status…**', '**Assess**, **Triaged**, **Malicious**, **Non-malicious**', 'Applies on selection.'] },
            { cells: ['**Set priority…**', '**Low**, **Medium**, **High**, **Critical**', 'Applies on selection.'] },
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
          'Click a row to open the drawer. Title: the file name (or **Alert**); subtitle: the alert ID; a **Submission** link to `/submission/<sid>`. It closes with Esc, the close button or the backdrop, which also removes `?id=` from the URL. Sections: verdict, classification and triage; **Labels**; **File** (**Type and size**, and **SHA-256**, **SHA-1**, **MD5** with copy buttons); **Indicators** (Attribution, YARA, AV / Signatures, MITRE ATT&CK, Heuristics, Behaviors, Domains, IP Addresses, URLs / URIs; display only); **Event audit log**.',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['**Claim ownership** / `Owner: <user>`', '—', 'Sets you as owner. If somebody else owns the alert, it asks first. No unclaim. Toast "Ownership claimed by <username>".'] },
            { cells: ['**Status**', '**Not set** when there is none', 'Toast "Status updated to <STATUS>". Logged in the audit log.'] },
            { cells: ['**Priority**', '**Not set** when there is none', 'Toast "Priority: <priority>", for example "Priority: High".'] },
            { cells: ['**Your verdict**: **Malicious (N)** / **Not malicious (N)**', 'N = voter count', 'Records your vote (replacing an opposite vote) and mirrors it to the submission. Does not change **Status**.'] },
            { cells: ['Label `×`', '—', 'Removes the label (exact, case-sensitive). No success toast.'] },
            { cells: ['Add label input + **Add**', 'Empty', 'Upper-cased, max 128 bytes; duplicates ignored. No success toast.'] },
            { cells: ['Hash copy buttons', '—', 'Copy the hash.'] },
            { cells: ['**STIX**', '—', 'Saves the alert as a STIX 2.1 bundle for threat intelligence platforms.'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Review the queue',
            body: 'Open Triage → Alerts (or **All alerts** on Overview) and scan the table. Empty: "No alerts match your filters." If loading fails, a toast shows the message and the table keeps its previous contents; click **Refresh**. New and changed alerts show up by themselves, at most every 2 seconds.',
            actionLabel: 'Open Alerts',
            actionTo: '/alerts',
          },
          {
            title: 'Filter and search',
            body: 'Type a query such as `emotet`, `labels:PHISHING`, `score:[500 TO *]` or `owner:alice` and press Enter, and set the selects. To clear, empty the box and press Enter, then reset each select to its “Any …” option.',
          },
          {
            title: 'Open an alert',
            body: 'Click a row, or open `/alerts?id=<alert_id>`. If the ID does not exist or is above your clearance, the drawer does not open and no error appears.',
          },
          {
            title: 'Claim, triage and prioritise',
            body: 'Click **Claim ownership**, then set **Status** (for example **Assess**, then **Triaged**, then **Malicious** or **Non-malicious**) and **Priority**. Failures show a toast with the server message.',
          },
          {
            title: 'Vote on the verdict',
            body: 'Next to **Your verdict**, click **Malicious (N)** or **Not malicious (N)**. Set **Status** separately if the alert should be closed.',
          },
          {
            title: 'Label the alert',
            body: 'Type a label and press Enter or **Add**; click `×` to remove one. Over 128 bytes fails with "Alert label exceeds maximum length of 128 bytes".',
          },
          {
            title: 'Batch triage',
            body: 'Tick rows, then use **Set status…**, **Set priority…**, **Add label…** or **Claim ownership**. Check the "Updated N alert(s)" count: it can be lower than the selection.',
          },
        ],
      },
      {
        id: 'issues',
        heading: 'Known issues and limits',
        callout: {
          tone: 'warn',
          title: 'Behaviour to be aware of',
          body: 'Removed labels, ownership changes and votes add no visible detail to the history of an alert. `STIX` in the drawer exports it for threat intelligence platforms.',
        },
        bullets: [
          'Loading: no spinner; the table keeps its previous rows.',
          'List, drawer and batch errors appear as toasts.',
          'The batch API also supports `remove_label` and `verdict` actions and up to 200 IDs, but the page does not offer them.',
        ],
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/alert/?q=&status=&priority=&verdict=&label=&rows=&offset=&sort=` — list (`rows` default 25, max 500; the page sends 50).',
          '`GET /api/v4/alert/statistics/` — totals by status, priority and verdict (not called by this page).',
          '`GET /api/v4/alert/{alert_id}/` — one alert.',
          '`POST /api/v4/alert/ownership/{alert_id}/`, `POST /api/v4/alert/status/{alert_id}/`, `POST /api/v4/alert/priority/{alert_id}/`.',
          '`PUT /api/v4/alert/verdict/{alert_id}/{malicious|non_malicious}/` — verdict vote.',
          '`POST /api/v4/alert/label/{alert_id}/` and `DELETE /api/v4/alert/label/{alert_id}/{label}/`.',
          '`POST /api/v4/alert/batch/` — batch changes (max 200 IDs).',
          '`GET /api/v4/intel/stix/alert/{id}` — STIX 2.1 export (**STIX** in the drawer).',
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
      'How the Search page (`/search`) works: index tabs, Lucene query syntax, searchable fields per index, result links and shareable URLs.',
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
          'Title **Search**. Below: the query field with a `?` help button, the **Search** button, index tabs, and the results (headed `<n> results`, at most 40 rows, no paging or sort control).',
        ],
        table: {
          headers: CONTROL_HEADERS,
          rows: [
            { cells: ['Query field', 'From `?q=`, else empty (= `*`); placeholder `Words, or a query such as score:>=500`', 'Max 4096 bytes and 256 tokens. Syntax errors appear as an error toast and the previous results stay.'] },
            { cells: ['**Search** / Enter', '—', 'Runs the query, writes `?q=&index=` to the URL, calls `GET /api/v4/search/<index>/?query=<q>&rows=40&offset=0`.'] },
            { cells: ['Help (`?`)', 'Closed', 'Shows the **Examples**.'] },
            { cells: ['Examples', '`score:>=500`, `type:executable/*`, `labels:ransomware`, `service_name:YaraScanner AND score:>100`, `sha256:e3b0c442*`, `created:>now-7d`, `created:now-1d/d`, `owner:admin`', 'Runs the example without updating the URL. While the URL has a `?q=`, the page goes back to that query.'] },
            { cells: ['Index tabs', '**All** (default), **Submissions**, **Files**, **Results**, **Alerts**, **Signatures**, **Heuristics**, **Badlist**, **Safelist**, **Workflows**', 'Switches index and re-runs the query. Unknown `?index=` gives `unknown search index: "<name>"`.'] },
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
          'Each row shows a title (description, file name, name, heuristic ID, SHA-256, SID or ID), a verdict (when the record has a score of 100 or more), a classification badge, a relative time, the kind of record (on **All**) and a second line of detail.',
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
            body: 'Press `/` or open Search, enter a query and press Enter or **Search**. Success shows `<n> results`; no matches shows "Nothing found."; a syntax error shows a toast (for example `unexpected token at position <n>: …`) and keeps the previous results.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
          {
            title: 'Narrow to one index',
            body: 'Run the query on **All**; the right of each row says what kind of record it is. Then click the matching tab. The same query runs on that index only.',
          },
          {
            title: 'Use an example',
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
        heading: 'States',
        bullets: [
          'Loading: **Searching…** in the header and in the list.',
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
