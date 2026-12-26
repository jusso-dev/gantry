import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // How-to: Gatekeeper, DLP, SBOM and threat feeds
  // ---------------------------------------------------------------------------
  {
    slug: 'gatekeeper-dlp-sbom',
    group: 'How-to guides',
    title: 'Use Gatekeeper, DLP & SBOM checks',
    summary:
      'Find out whether a file would get through, look for sensitive data and known vulnerabilities, look up indicators, and connect threat feeds.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'what-the-gatekeeper-is-for',
        heading: 'What the Gatekeeper is for',
        paragraphs: [
          'The Gatekeeper decides whether a file may pass. Transfers, shares, and watched folders use it. On its page, everybody can try a file, look for sensitive data and known vulnerabilities, and look up an indicator. Administrators set the rules.',
        ],
        table: {
          headers: ['Tab', 'Use it to'],
          rows: [
            { cells: ['**Profiles**', 'See which checks a file has to pass, and try one'] },
            {
              cells: [
                '**Sensitive data**',
                'Look for keys, card numbers, government IDs, and personal data, and get a copy without them',
              ],
            },
            { cells: ['**Vulnerabilities**', 'List the software in a file, and its known vulnerabilities'] },
            { cells: ['**Threat feeds**', 'Look up an address, a domain, or a hash'] },
          ],
        },
      },
      {
        id: 'would-this-file-get-through',
        heading: 'Would this file get through?',
        steps: [
          {
            title: 'On the tab Profiles, go to Try a file and choose a Profile',
            body: '`default` is for everyday files, `zero-trust` for uploads from the web, `email-gateway` for attachments, and `kiosk` for USB sticks.',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
          {
            title: 'Choose Upload file and then Choose file',
            body: 'Or paste text; there are samples to see how the checks work.',
          },
          {
            title: 'Click Check file',
            body: 'The answer is **Allowed**, **Cleaned**, **Held**, or **Blocked**. The table below says what each check did.',
          },
          {
            title: 'Download the result',
            body: 'If the file may leave, **Download clean output** or **Download redacted output** has it as it would leave.',
          },
        ],
      },
      {
        id: 'change-what-a-profile-does',
        heading: 'Change what a profile does',
        paragraphs: ['For administrators.'],
        steps: [
          { title: 'Click Edit in the row of the profile, or New profile', body: '' },
          {
            title: 'Set from which score on a file is a threat, and what happens then',
            body: 'With **Hold**, a reviewer gets the cleaned copy and can release that. With **Block**, only an administrator can release the file, as it was sent.',
          },
          {
            title: 'Choose what happens with sensitive data',
            body: '**As the DLP policy says** leaves it to the policy. Every other choice comes before the policy.',
          },
          { title: 'Choose the policies, and from which severity on vulnerabilities block a file', body: '' },
          {
            title: 'Click Save profile and try it',
            body: 'Take one file that should be stopped, and one that should not.',
          },
        ],
      },
      {
        id: 'look-for-sensitive-data',
        heading: 'Look for sensitive data',
        paragraphs: [
          'Administrators can make policies with **New policy**, also with patterns of their own under **Own rules**. A policy counts once a profile uses it.',
        ],
        steps: [
          {
            title: 'On the tab Sensitive data, choose a Policy',
            body: '`default` reports what it finds, `strict` blocks the file, and `redact` blacks it out.',
            actionLabel: 'Open Sensitive data',
            actionTo: '/gatekeeper?tab=dlp',
          },
          { title: 'Tick Black out what is found if you want a copy without it', body: '' },
          {
            title: 'Choose a file or paste text, and click Scan',
            body: 'The table says what was found and where, with most of each match hidden.',
          },
          { title: 'Click Show result or Download to get the copy', body: '' },
        ],
      },
      {
        id: 'list-software-and-its-vulnerabilities',
        heading: 'List software and its vulnerabilities',
        paragraphs: ['If the lists are empty, Gantry may not know the format. Check the filename.'],
        steps: [
          {
            title: 'On the tab Vulnerabilities, choose a lock file, an archive, or a Windows program',
            body: 'Or click **Paste manifest**; then the **Filename** says which kind it is.',
            actionLabel: 'Open Vulnerabilities',
            actionTo: '/gatekeeper?tab=sbom',
          },
          {
            title: 'Click Check file',
            body: 'You get the packages, their known vulnerabilities, and the versions that fix them. That works without a connection to the internet.',
          },
          { title: 'Click Download as CycloneDX', body: 'It saves the list as a software bill of materials.' },
        ],
      },
      {
        id: 'look-up-an-indicator',
        heading: 'Look up an indicator',
        steps: [
          {
            title: 'On the tab Threat feeds, choose the Kind',
            body: 'IP, domain, URL, or hash.',
            actionLabel: 'Open Threat feeds',
            actionTo: '/gatekeeper?tab=feeds',
          },
          {
            title: 'Choose the Classification',
            body: 'With a high one, only your own badlist is asked, and nothing is sent to outside services.',
          },
          {
            title: 'Enter the indicator and click Look up',
            body: 'The answer says how many sources know it as malicious.',
          },
        ],
      },
      {
        id: 'fill-the-badlist-from-a-feed',
        heading: 'Fill the badlist from a feed',
        paragraphs: [
          'For administrators. Without a connection to the internet, choose a **Format** under **Import a threat feed**, load the file, and click **Import feed**. Up to 5,000 entries are taken at once. Through the API, send `{ "kind": …, "source": …, "data": … }` to `POST /api/v4/feeds/import`.',
          'OSV advisories are only checked there. To use them, put the file on the server and set `GANTRY_OSV_BUNDLE_PATH`.',
        ],
      },
      {
        id: 'connect-opencti-misp-or-a-taxii-server',
        heading: 'Connect OpenCTI, MISP, or a TAXII server',
        paragraphs: ['For administrators.'],
        callout: {
          tone: 'info',
          title: 'Servers in your own network',
          body: 'Platforms in your own network can have private addresses. If their certificate comes from your own certificate authority, set `GANTRY_EXTRA_CA_FILE`. If Gantry goes through a web proxy, list their names in `GANTRY_OUTBOUND_PROXY_EXCEPT`.',
        },
        steps: [
          {
            title: 'Under Threat intelligence platforms, click Add platform',
            body: 'Choose the kind, and enter the address and how to sign in. For TAXII, the address is that of the API root, and the collection ID is needed too.',
          },
          {
            title: 'Click Test, and then Sync now',
            body: 'Test signs in without fetching anything. The first sync can take several rounds.',
          },
          {
            title: 'Let it run by itself',
            body: 'Click **Edit** and choose how often under **Sync**. If a sync fails, the reason is shown with the platform, and the next one goes on from there.',
          },
        ],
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
      'The checks that a file has to pass, what counts as sensitive data, known vulnerabilities, and threat feeds.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'The Gatekeeper decides whether a file may pass: whether it is what its name says, whether it is malicious, whether it has sensitive data, whether it could be cleaned, and whether it has known vulnerabilities. Transfers, shares, and watched folders use its profiles. The page is in the group **Clean & transfer**.',
          'What you entered in a tab, and its results, are gone when you go to another tab.',
        ],
        table: {
          headers: ['Tab', 'Address', 'What it is for'],
          rows: [
            { cells: ['**Profiles**', '`/gatekeeper`', 'Which checks a file has to pass, and trying a file'] },
            {
              cells: [
                '**Sensitive data**',
                '`?tab=dlp`',
                'What counts as sensitive (DLP policies), and looking for it in a file',
              ],
            },
            { cells: ['**Vulnerabilities**', '`?tab=sbom`', 'The software in a file, and its known vulnerabilities'] },
            {
              cells: [
                '**Threat feeds**',
                '`?tab=feeds`',
                'Where the badlist gets its entries, and looking up an indicator',
              ],
            },
          ],
        },
      },
      {
        id: 'profiles',
        heading: 'Profiles',
        paragraphs: ['The table says what each profile does. Hover over a name for its description.'],
        table: {
          headers: ['Column', 'What it says'],
          rows: [
            {
              cells: [
                '**Wrong file type**',
                'What happens if a file is not what its name says: block, warn, or allow',
              ],
            },
            { cells: ['**Threat score from**', 'From which score on, and what happens then'] },
            {
              cells: [
                '**Sensitive data**',
                'What the profile does with it, or **By policy** and the DLP policy that decides',
              ],
            },
            { cells: ['**Vulnerabilities**', 'From which severity on a file is blocked'] },
            { cells: ['**Locked archives**', 'What happens with archives and documents that need a password'] },
            {
              cells: ['**Cleaned with**', 'The CDR policy, and whether a watermark is added'],
              actionLabel: 'CDR policy',
              actionTo: '/docs/console-policies',
            },
          ],
        },
      },
      {
        id: 'profiles-that-come-with-gantry',
        heading: 'Profiles that come with Gantry',
        paragraphs: ['Four profiles come with Gantry:'],
        table: {
          headers: [
            'Profile',
            'What it is for',
            'Score',
            'Wrong type',
            'Sensitive data',
            'Cleaned with',
            'Vulnerabilities',
            'Locked',
            'Threats',
          ],
          rows: [
            {
              cells: [
                '`default`',
                'Everyday files. Threats are blocked, and locked archives are held.',
                '500',
                'Warn',
                'By policy `default` (only reported where an older version made the profile)',
                '`default`',
                'Allow',
                'Hold',
                'Block',
              ],
            },
            {
              cells: [
                '`zero-trust`',
                'Uploads from the web. Sensitive data is blacked out, and anything doubtful is blocked.',
                '300',
                'Block',
                'Redact (`strict`)',
                '`strict`, watermark',
                'Block critical',
                'Block',
                'Block',
              ],
            },
            {
              cells: [
                '`email-gateway`',
                'Attachments of emails. Threats and locked archives are held, and sensitive data is blocked.',
                '500',
                'Block',
                'Block (`default`)',
                '`default`',
                'Block high',
                'Hold',
                'Hold',
              ],
            },
            {
              cells: [
                '`kiosk`',
                'Files from USB sticks and other media. The strictest one.',
                '100',
                'Block',
                'Block (`strict`)',
                '`strict`, watermark',
                'Block high',
                'Block',
                'Block',
              ],
            },
          ],
        },
      },
      {
        id: 'try-a-file',
        heading: 'Try a file',
        paragraphs: [
          'If sensitive data was found and the file may leave with it, the result says so. **Download clean output** or **Download redacted output** has the file as it would leave. The table below says what each check did: **File type**, **Threat score**, **Sensitive data**, **Cleaning**, and **Vulnerabilities**.',
        ],
        steps: [
          { title: 'Choose the Profile', body: '' },
          {
            title: 'Choose Upload file and then Choose file, or Paste text',
            body: 'There are samples to see how the checks work.',
          },
          { title: 'Click Check file', body: 'Nothing is stored or sent on.' },
        ],
        table: {
          headers: ['Result', 'Meaning'],
          rows: [
            { cells: ['**Allowed**', 'Nothing had to be changed'] },
            { cells: ['**Cleaned**', 'It can leave without what was taken out'] },
            { cells: ['**Held**', 'A reviewer has to decide about it'] },
            { cells: ['**Blocked**', 'The reasons are listed below'] },
          ],
        },
      },
      {
        id: 'make-or-change-a-profile',
        heading: 'Make or change a profile',
        paragraphs: [
          'For administrators. Click **New profile**, or **Edit** in a row, and fill in the form below the table.',
          'Click **Save profile**.',
          'Profiles that came with Gantry can be changed, but not deleted. If you delete one of your own, whatever names it is refused from then on, so change the shares and folders that use it first.',
        ],
        table: {
          headers: ['Field', 'What it does'],
          rows: [
            { cells: ['**Profile name**', 'Lower-case letters, digits, `-`, and `_`. It cannot be changed later.'] },
            { cells: ['**Channel**', 'A note on where the files come from, such as `email`'] },
            { cells: ['**Threat score from**', 'From this score on, a file is a threat. 500 at first.'] },
            {
              cells: [
                '**What happens then**',
                'Both **Block** and **Hold** keep the file from leaving. With **Hold**, a reviewer gets the cleaned copy and can release that. With **Block**, only an administrator can release the file, as it was sent. **Clean** lets the cleaned file go. It also decides what happens if a check fails: with **Hold** the file is held, otherwise blocked.',
              ],
            },
            {
              cells: [
                '**Sensitive data**',
                '**As the DLP policy says**, or one action for everything that the policy looks for: report, redact, or block. **Off** looks for nothing.',
              ],
            },
            { cells: ['**Policy for sensitive data**', 'The DLP policy, from the tab **Sensitive data**'] },
            {
              cells: ['**Cleaned with**', 'The CDR policy'],
              actionLabel: 'CDR policy',
              actionTo: '/docs/console-policies',
            },
            { cells: ['**Vulnerabilities**', 'From which severity on a file is blocked, or **None (report only)**'] },
            { cells: ['**Locked archives**', '**Hold**, **Block**, or **Allow**'] },
            {
              cells: [
                '**Verify true file type**, **Block type mismatch**',
                'Whether Gantry compares the content with the name, and whether a difference blocks the file',
              ],
            },
            { cells: ['**Enable CDR**', 'Whether files are cleaned'] },
            { cells: ['**Apply watermark**', 'Whether cleaned files get a watermark'] },
          ],
        },
      },
      {
        id: 'sensitive-data',
        heading: 'Sensitive data',
        paragraphs: [
          'A DLP policy says what to look for, and what happens when it is found. A policy counts where a profile uses it, and the setting of the profile comes first.',
        ],
        table: {
          headers: ['Column', 'What it covers'],
          rows: [
            {
              cells: [
                '**Keys and tokens**',
                'Private keys, and keys and tokens of AWS, GitHub, Google Cloud, Slack, and Stripe. Not passwords.',
              ],
            },
            { cells: ['**Card and bank numbers**', 'Card numbers, IBANs, BSBs, ABNs, and ACNs'] },
            {
              cells: [
                '**Government IDs**',
                'Tax file, Medicare, and Australian passport numbers, and US social security numbers',
              ],
            },
            { cells: ['**Personal data**', 'Email addresses and phone numbers'] },
            { cells: ['**Own rules**', 'How many patterns of your own the policy has'] },
          ],
        },
      },
      {
        id: 'make-or-change-a-dlp-policy',
        heading: 'Make or change a DLP policy',
        paragraphs: [
          'For administrators. Click **New policy**, or **Edit** in a row. A new policy starts as a copy of another one.',
          'While **This policy is on** is not ticked, nothing is looked for where the policy is used. **Reset** gives `default`, `strict`, and `redact` their first settings again. **Delete** removes others.',
          'Transfer policies that ask for **It has no sensitive data** hold a file for anything that is found, also if it is only reported.',
        ],
        steps: [
          {
            title: 'For each kind, choose Allow (do not look for it), Detect (report it), Redact (replace it), or Block (refuse the file)',
            body: 'If something is redacted, **Replace it with** has the text that takes its place.',
          },
          {
            title: 'Under Own rules, Add rule looks for a pattern of your own, written as a regular expression',
            body: '`CAB-\\d{4,6}` finds CAB-20417, and `(?i)\\bproject wattle\\b` finds these words in upper or lower case. A policy can have 64 rules. A pattern with a mistake is refused, with the reason next to it.',
            actionLabel: 'regular expression',
            actionTo: 'https://docs.rs/regex/latest/regex/#syntax',
          },
          {
            title: 'The form names the profiles that use the policy, and what they make of it',
            body: 'If none does, choose the policy in a profile, or it has no effect.',
          },
          { title: 'Click Save', body: '' },
        ],
      },
      {
        id: 'look-for-sensitive-data',
        heading: 'Look for sensitive data',
        paragraphs: [
          'The result says how much was found, and whether the policy blocks the file. The table has the rule, where it was found, and the match, with most of it hidden. **Show result** shows a short text with the data blacked out, and **Download** saves it.',
        ],
        steps: [
          {
            title: 'Choose the Policy, and Paste text or Upload file (text, CSV, HTML, Word, Excel, or PDF)',
            body: '',
          },
          { title: 'Tick Black out what is found for a copy without it', body: '' },
          { title: 'Click Scan', body: '' },
        ],
      },
      {
        id: 'vulnerabilities',
        heading: 'Vulnerabilities',
        paragraphs: [
          '**Vulnerabilities** has the advisories, with the installed version and the one that fixes it. **Packages** has everything that was found, and can be narrowed. **Download as CycloneDX** saves the list as a software bill of materials (`sbom.cdx.json`).',
          'Gantry reads the lock files of npm, Yarn, pnpm, Python (pip, Poetry, uv, PDM, Pipenv), Cargo, Go, Maven, Composer, Bundler, NuGet, and Gradle. It checks them against advisories that it has with it, and needs no connection to the internet. If it does not know the format, the lists are empty.',
        ],
        steps: [
          {
            title: 'Choose Upload file, for a lock file, an archive, or a Windows program, or Paste manifest',
            body: 'If you paste, the **Filename** says which kind it is, such as `package-lock.json`.',
          },
          { title: 'Click Check file', body: '' },
        ],
      },
      {
        id: 'threat-intelligence-platforms',
        heading: 'Threat intelligence platforms',
        paragraphs: [
          'For administrators. OpenCTI, MISP, and TAXII 2.1 servers that fill the badlist. Each row says how often it is synced, when it last was, and what went wrong.',
          'Click **Add platform**, and enter the kind, a name, the address (for TAXII also the **Collection ID**), how to sign in, how often to **Sync**, and the **Marking** for indicators that have none. For MISP, **Only with these tags** narrows what is fetched.',
          '**Test** signs in without fetching anything. **Sync now** fetches what is new. **Delete** removes the connection; indicators that came from it stay on the badlist.',
        ],
        bullets: [
          '**Look indicators up there**: the platform is asked when somebody looks something up below, so it sees what they look for.',
          '**Administrators may send findings there**: through the API. Nothing is sent by itself.',
        ],
      },
      {
        id: 'import-a-threat-feed',
        heading: 'Import a threat feed',
        paragraphs: [
          'For administrators, for networks without a connection. Choose the **Format**, paste the feed under **Content** or click **Load from file**, and click **Import feed**.',
          'Up to 5,000 entries are taken at once. Entries that you turned off stay off if you import them again.',
        ],
        table: {
          headers: ['Format', 'Where the entries go'],
          rows: [
            { cells: ['**MalwareBazaar SHA-256**, **ThreatFox IOC JSON**, **STIX 2.1 Bundle**', 'The badlist'] },
            {
              cells: ['**YARA Ruleset Bundle**', 'The signatures'],
              actionLabel: 'signatures',
              actionTo: '/docs/console-signatures',
            },
            {
              cells: [
                '**OSV Advisory Bundle**',
                'Nowhere: it is only checked. Put the file on the server, and set `GANTRY_OSV_BUNDLE_PATH`.',
              ],
            },
          ],
        },
      },
      {
        id: 'look-up-an-indicator',
        heading: 'Look up an indicator',
        paragraphs: [
          'Choose the **Kind** (IP, domain, URL, or hash) and the **Classification**, enter the **Indicator**, and click **Look up**. The answer says how many sources know it as malicious.',
          'Gantry asks the badlist first, then what it remembers from earlier, then platforms that are set up for it, and last MetaDefender Cloud, if there is a key for it. Nothing with a high marking is sent to outside services: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. The page says so when you choose one.',
        ],
      },
      {
        id: 'metadefender-cloud',
        heading: 'MetaDefender Cloud',
        paragraphs: [
          'Only there if a key is set up (`GANTRY_METADEFENDER_API_KEY`). It says whether the service answers, and how much of the quota is left. Only **Check** by an administrator asks it anew. Others see the last answer.',
        ],
      },
      {
        id: 'messages',
        heading: 'Messages',
        table: {
          headers: ['Message', 'Meaning'],
          rows: [
            {
              cells: [
                '`Gatekeeper profile \'<name>\' not found`, `DLP policy \'<name>\' not found`, `CDR policy \'<name>\' not found`',
                'Something names a policy or profile that was deleted. The file is refused, not let through.',
              ],
            },
            {
              cells: [
                '`Payload size <n> bytes exceeds maximum allowed <max> bytes`',
                'The file is larger than --max-file-mib allows',
              ],
              actionLabel: '--max-file-mib',
              actionTo: '/docs/configuration',
            },
            { cells: ['`Invalid hash IOC \'<value>\'; …`', 'A hash has 32, 40, or 64 digits'] },
            {
              cells: [
                '`External threat intelligence lookup rate limit exceeded; retry later`',
                'At most 30 lookups in a minute for each person',
              ],
            },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        paragraphs: [
          'Reading, trying, and looking up needs a signed-in user. The rest needs an administrator, with an API key one that has `E`.',
        ],
        table: {
          headers: ['Method', 'Path', 'Used by'],
          rows: [
            { cells: ['GET, PUT, DELETE', '`/api/v4/gatekeeper/profile`, `/{name}`', 'Profiles'] },
            { cells: ['POST', '`/api/v4/gatekeeper/evaluate`', '**Try a file**'] },
            { cells: ['GET, PUT, DELETE', '`/api/v4/dlp/policy`, `/{name}`', 'DLP policies'] },
            { cells: ['POST', '`/api/v4/dlp/scan`', '**Scan**'] },
            { cells: ['POST', '`/api/v4/sbom/assess`', '**Vulnerabilities**'] },
            {
              cells: [
                'GET, POST, DELETE',
                '`/api/v4/intel/tip`, `/{id}`, `/{id}/test`, `/{id}/sync`',
                'Threat intelligence platforms',
              ],
            },
            { cells: ['POST', '`/api/v4/feeds/import`', '**Import feed**'] },
            { cells: ['POST', '`/api/v4/intel/ioc`', '**Look up**'] },
            { cells: ['GET', '`/api/v4/intel/metadefender/status`', 'MetaDefender Cloud'] },
          ],
        },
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
      'What raises an alert, how to find alerts, and how to work on one or on several at once.',
    primaryAction: { label: 'Open Alerts', to: '/alerts' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'What somebody should look at, newest first. A submission raises an alert if',
          'Everybody can work on the alerts that they can see. With an API key, changes need `W`.',
        ],
        bullets: [
          'its score is 500 or more (`GANTRY_ALERT_THRESHOLD` changes the number), or',
          'whoever submitted it asked for one: with **Raise an alert even if nothing is found** on Submit, or `generate_alert` in the API.',
        ],
      },
      {
        id: 'find-alerts',
        heading: 'Find alerts',
        paragraphs: [
          'Type a name, a hash, an indicator, or a label and press **Enter**, or choose a status, a priority, or a verdict. Queries work too, such as `labels:PHISHING`, `score:[500 TO *]`, or `owner:alice`. The filters are in the address, so you can send somebody a link to the same list.',
          'The page shows the newest 50 that match. Narrow the list to get to older ones.',
          'The list follows along when alerts change. An alert that is open does not.',
        ],
        table: {
          headers: ['Status', 'API'],
          rows: [
            { cells: ['**To assess**', '`ASSESS`'] },
            { cells: ['**Triaged**', '`TRIAGED`'] },
            { cells: ['**Malicious**', '`MALICIOUS`'] },
            { cells: ['**Not malicious**', '`NON-MALICIOUS`'] },
          ],
        },
      },
      {
        id: 'work-on-an-alert',
        heading: 'Work on an alert',
        paragraphs: [
          'Click an alert to open it at the side.',
          '**Export STIX** saves the alert for threat intelligence platforms. **History** says who changed status, priority, or labels, and when.',
          'A workflow can do some of this for new alerts by itself.',
        ],
        steps: [
          {
            title: 'Claim ownership, so that others know that you are on it',
            body: 'If somebody else owns it, Gantry asks whether you take it over.',
          },
          {
            title: 'Look at the file, its hashes, and the Indicators: rules, techniques, domains, addresses, and behaviour',
            body: '**Open submission** has the whole analysis.',
          },
          {
            title: 'Give Your verdict',
            body: '**Malicious** or **Not malicious**. The numbers say how many people chose each. That is an opinion, and changes neither the score nor the status.',
          },
          { title: 'Set the Status and the Priority', body: '' },
          { title: 'Add Labels, such as PHISHING', body: 'They are stored in upper case. The cross takes one away.' },
        ],
      },
      {
        id: 'change-several-at-once',
        heading: 'Change several at once',
        paragraphs: [
          'Tick them, or the box at the top for all that are shown. Then set the status or the priority, add a label, or claim them. Status and priority change as soon as you choose one, without a question. **Clear** takes the ticks away.',
          'The message says how many were changed. Those that had the value already do not count.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/alert?q=&status=&priority=&verdict=&label=&rows=&offset=&sort=`: the list, at most 500 at a time',
          '`GET /api/v4/alert/{id}`, and `POST` to `/ownership/{id}`, `/status/{id}`, `/priority/{id}`, `/label/{id}`',
          '`PUT /api/v4/alert/verdict/{id}/{malicious|non_malicious}`, `DELETE /api/v4/alert/label/{id}/{label}`',
          '`POST /api/v4/alert/batch`: `{alert_ids, action, value}`, at most 200 alerts. It can also remove a label and give a verdict.',
          '`GET /api/v4/alert/statistics`: totals',
          '`GET /api/v4/intel/stix/alert/{id}`: STIX 2.1',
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
      'Look for anything that Gantry has stored: the tabs, the query syntax, and the fields of each kind of record.',
    primaryAction: { label: 'Open Search', to: '/search' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Look for anything that Gantry has stored: submissions, files, results, alerts, signatures, heuristics, lists, and workflows. Everybody finds only what their clearance covers.',
          'The field at the top of every page leads here, and `/` puts the cursor in it.',
        ],
      },
      {
        id: 'search',
        heading: 'Search',
        paragraphs: [
          'The question mark in the field shows examples. A click on one runs it.',
          'What you look for and the tab are in the address, so you can send somebody a link to the same search, or keep it as a bookmark. To act on alerts that match a query by itself, make a workflow.',
          'At most 40 results are shown. Make the query narrower to find the rest.',
        ],
        steps: [
          { title: 'Enter words, a hash, or a query, and press Enter', body: '' },
          {
            title: 'Choose where to search with the tabs',
            body: '**All**, **Submissions**, **Files**, **Results**, **Alerts**, **Signatures**, **Heuristics**, **Badlist**, **Safelist**, or **Workflows**.',
          },
          { title: 'Click a result to open it', body: '' },
        ],
        table: {
          headers: ['Result', 'Opens'],
          rows: [
            { cells: ['A submission or an alert', 'The submission'] },
            {
              cells: ['A file or a result', 'Submissions with this file'],
              actionLabel: 'Submissions',
              actionTo: '/docs/console-submissions',
            },
            { cells: ['A signature, heuristic, list entry, or workflow', 'The page that has them all'] },
          ],
        },
      },
      {
        id: 'what-each-tab-searches',
        heading: 'What each tab searches',
        paragraphs: [
          'On **All**, an index in which the query makes no sense, for example because the field is a number there, is left out. If that is so for all of them, the message is shown. The total is the sum of the per-index totals.',
        ],
        table: {
          headers: ['Tab', 'Index', 'Default order'],
          rows: [
            {
              cells: [
                '**All**',
                'Submissions, files, alerts, signatures, heuristics, badlist, safelist, workflows, in that order. **Results are not included.**',
                'Each index\'s default order, then concatenated. The first 40 rows of the combined list are shown, so usually only submissions appear.',
              ],
            },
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
      },
      {
        id: 'query-syntax',
        heading: 'Query syntax',
        paragraphs: ['Parsed by `crates/gantry-store/src/query.rs` and compiled to parameterised SQL.'],
        table: {
          headers: ['Syntax', 'Meaning'],
          rows: [
            {
              cells: [
                '`word`',
                'Case-insensitive substring match anywhere in the stored record (the JSON `data` column).',
              ],
            },
            { cells: ['`"two words"`', 'Phrase as a substring.'] },
            { cells: ['`*` or `*:*` or blank', 'Match everything.'] },
            {
              cells: [
                '`field:value`',
                'Exact case-insensitive match on keyword fields; substring on text fields (see below).',
              ],
            },
            { cells: ['`field:val*`, `field:v?l`', 'Wildcards: `*` is any run of characters, `?` is one character.'] },
            { cells: ['`field:>=500`, `>`, `<`, `<=`', 'Comparison.'] },
            {
              cells: [
                '`field:[a TO b]`, `field:{a TO b}`, `field:[a TO *]`',
                'Inclusive `[ ]` or exclusive `{ }` range; `*` leaves an end open.',
              ],
            },
            {
              cells: [
                '`created:2026-12-24`, `created:[2026-12-01 TO 2026-12-24]`, `created:>now-7d`',
                'Dates, in UTC. A day means all of it, so this range includes the 24th. `now` can be moved by `h`, `d`, `w`, `M` (months), and `y`.',
              ],
            },
            { cells: ['`_exists_:field`', 'Field is present and not empty.'] },
            {
              cells: [
                '`AND`, `OR`, `NOT`, `-term`, `( … )`',
                'Boolean logic. Adjacent clauses with no operator are joined with `AND`. Keywords are case-insensitive.',
              ],
            },
            {
              cells: [
                '`dotted.path:value` on a field not in the tables below',
                'Falls back to the stored JSON at that path. Dotted alphanumeric paths only, e.g. `al.yara:*`, `params.submitter:alice`. Equality on such a path is a **substring** match.',
              ],
            },
          ],
        },
      },
      {
        id: 'searchable-fields',
        heading: 'Searchable fields',
        paragraphs: [
          'Fields with dedicated columns (`crates/gantry-store/src/datastore.rs:277-930`). Aliases are separated by `/`. Types: K = exact keyword, S = substring, N = number, D = date (ISO-8601), B = boolean, T = label list.',
          '`GET /api/v4/search/fields/` returns this list as JSON.',
          'On the **All** tab a field query runs against every index, using each index\'s own meaning of that field. For example, `type:` means file type in Files but entry type in Badlist.',
        ],
        table: {
          headers: ['Index', 'Fields'],
          rows: [
            {
              cells: [
                'Submissions',
                '`sid`/`id` K, `state` K, `max_score`/`score` N, `verdict` K, `classification` K, `owner`/`submitter`/`params.submitter` K, `description`/`params.description` S, `created`/`submitted`/`times.submitted` D, `completed`/`times.completed` D, `expiry_ts` D, `file_count` N',
              ],
            },
            {
              cells: [
                'Files',
                '`sha256`/`id` K, `sha1` K, `md5` K, `ssdeep` S, `type`/`file_type` K, `size` N, `entropy` N, `classification` K, `seen_first`/`seen.first` D, `seen_last`/`seen.last` D, `seen_count`/`seen.count` N, `expiry_ts` D',
              ],
            },
            {
              cells: [
                'Results',
                '`key`/`id` K, `sha256` K, `service_name`/`service`/`response.service_name` K, `service_version`/`version` K, `score`/`result.score` N, `classification` K, `created` D, `expiry_ts` D',
              ],
            },
            {
              cells: [
                'Alerts',
                '`alert_id`/`id` K, `sid` K, `sha256`/`file.sha256` K, `score`/`al.score` N, `verdict` K, `priority` K, `status` K, `owner` K, `classification` K, `reporting_ts` D, `ts` D, `expiry_ts` D, `labels`/`label`/`labels_text` T',
              ],
            },
            {
              cells: [
                'Workflows',
                '`workflow_id`/`id` K, `name` S, `enabled` B, `priority` K, `status` K, `classification` K, `hit_count` N, `last_edit` D',
              ],
            },
            {
              cells: [
                'Heuristics',
                '`heur_id`/`id` K, `service_name`/`service` K, `name` S, `score` N, `classification` K',
              ],
            },
            {
              cells: [
                'Signatures',
                '`id` K, `signature_id` K, `name` S, `source` K, `sig_type`/`type` K, `status` K, `classification` K, `last_modified` D',
              ],
            },
            {
              cells: [
                'Badlist',
                '`id` K, `entry_type`/`type` K, `hash_sha256`/`sha256`/`hashes.sha256` K, `hash_sha1`/`sha1` K, `hash_md5`/`md5` K, `tag_type`/`tag.type` K, `tag_value`/`tag.value` S, `enabled` B, `classification` K, `updated` D, `expiry_ts` D',
              ],
            },
            { cells: ['Safelist', 'As Badlist, plus `sig_name`/`signature.name` K'] },
          ],
        },
      },
      {
        id: 'messages',
        heading: 'Messages',
        table: {
          headers: ['Message', 'Meaning'],
          rows: [
            { cells: ['`unexpected token at position <n>: …`', 'The query has a mistake at this place'] },
            {
              cells: [
                '`query exceeds maximum length of 4096 bytes`, `query exceeds maximum token count of 256`',
                'Make the query shorter',
              ],
            },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/search/{index}/?query=&offset=&rows=&sort=`: search one index, or `all` (auth: any signed-in user; `rows` default 25, capped at 500; `q` is an alias of `query`; `sort` is not available on `all`).',
          '`GET /api/v4/search/fields/`: field list per index (auth: any signed-in user).',
        ],
      },
    ],
  },
];
