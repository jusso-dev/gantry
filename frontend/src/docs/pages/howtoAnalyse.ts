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
      'Get a safe copy of a document, picture, or archive, without macros, scripts, and hidden data.',
    primaryAction: { label: 'Open Clean file', to: '/clean' },
    sections: [
      {
        id: 'clean-a-file',
        heading: 'Clean a file',
        paragraphs: [
          'Cleaning (content disarm and reconstruction, CDR) does not guess whether a file is good or bad. It takes the file apart, leaves out macros, scripts, and hidden data, and builds a new one from the rest. Everybody who can sign in can use it, and nothing is stored as a submission.',
        ],
        steps: [
          {
            title: 'Open Clean file',
            body: 'It is in the group **Clean & transfer**.',
            actionLabel: 'Open Clean file',
            actionTo: '/clean',
          },
          {
            title: 'Drop a file on the page, or click to choose one',
            body: 'Gantry cleans PDFs, Office, OpenDocument, and Visio files, emails, web pages, pictures, video and sound, archives, AI models, and more. It goes by what is in the file, not by its name.',
          },
          { title: 'Choose a Policy', body: '`default` is right for most files. See below for the others.' },
          {
            title: 'If the file is locked, enter its password',
            body: 'Gantry opens locked PDF, ZIP, and 7z files. The password is only kept in memory. One of more than 256 bytes is refused with `400`.',
          },
          { title: 'Click Clean file', body: 'Read the result, and click **Download clean file**.' },
        ],
      },
      {
        id: 'which-policy',
        heading: 'Which policy?',
        paragraphs: [
          '**Policies** at the top of the page leads to all their rules. Administrators can change them there, and make others.',
        ],
        table: {
          headers: ['Policy', 'What it does'],
          rows: [
            {
              cells: [
                '`default`',
                'Takes out active content and hidden details, and keeps the pictures and the text',
              ],
            },
            {
              cells: [
                '`strict`',
                'Blocks files with macros, scripts, or other active content instead of cleaning them',
              ],
            },
            {
              cells: [
                '`permissive`',
                'Keeps links, pictures, and document details, and takes out macros and scripts',
              ],
            },
          ],
        },
      },
      {
        id: 'what-the-result-means',
        heading: 'What the result means',
        paragraphs: [
          'For an archive, every file in it is cleaned, and a new ZIP is made of them. **What changed** has the result of each file. If a file was taken out, a note in the new archive says why.',
          'The XML and JSON reports are for other programs. All codes explains the codes in them.',
        ],
        table: {
          headers: ['Result', 'What it means', 'What to do'],
          rows: [
            {
              cells: [
                '**Cleaned**',
                'Something was taken out',
                'Download the clean file. **Taken out** says what is not in it.',
              ],
            },
            {
              cells: [
                '**Nothing to take out**',
                'The file has nothing that the policy removes',
                'Download the clean file',
              ],
            },
            {
              cells: [
                '**Blocked by the policy**',
                'It has something that the policy does not allow, is locked, or is over a limit',
                'Read **Why it is blocked**. Enter the password, or choose another policy.',
              ],
            },
            {
              cells: [
                '**Gantry cannot clean this kind of file**',
                'For example a program',
                'Submit it to have it analysed',
              ],
              actionLabel: 'Open Submit',
              actionTo: '/submit',
            },
          ],
        },
      },
      {
        id: 'clean-files-from-a-script',
        heading: 'Clean files from a script',
        paragraphs: [
          'Send the file to `POST /api/v4/cdr/protect`, with an API key that has **Write**. `format` says what comes back: `json` (the report and the clean file), `xml` (the report), or `binary` (the clean file). With `binary`, a file that is blocked or cannot be cleaned gives `422` with the report, and never the original.',
          'The answer has headers such as `X-Gantry-CDR-Outcome` and `X-Gantry-Result-Code`.',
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
      'Submit a file, an address, or a script, read the result, and work on the alert.',
    primaryAction: { label: 'Open Submit', to: '/submit' },
    sections: [
      {
        id: 'submit-a-file',
        heading: 'Submit a file',
        paragraphs: [
          '**More options** has how deep archives are unpacked, whether files are scanned again although the result is known, which services look at the file, and whether an alert is raised even if nothing is found.',
        ],
        callout: {
          tone: 'info',
          title: 'Addresses are not opened',
          body: 'Gantry does not open an address that you submit. It only looks at the address itself.',
        },
        steps: [
          {
            title: 'Open Submit',
            body: 'For a quick look, drop files on **Quick scan** on the Overview instead.',
            actionLabel: 'Open Submit',
            actionTo: '/submit',
          },
          {
            title: 'Drop one or more files on the tab File',
            body: 'On the tab **URL, hash, or text**, you can paste an address, the SHA-256 of a file that Gantry has, or a script.',
          },
          {
            title: 'Add what helps others',
            body: 'A **Description (optional)** such as a case number, and the **File password (optional)** if a PDF, ZIP, or 7z file is locked.',
          },
          {
            title: 'Choose the Classification',
            body: 'With a high one, nothing about the file is sent to outside services.',
          },
          { title: 'Click Start analysis', body: 'The result opens, and fills in while the services work.' },
        ],
      },
      {
        id: 'read-the-result',
        heading: 'Read the result',
        callout: {
          tone: 'warn',
          title: 'If a service failed',
          body: 'If it says that a service failed, the result may be incomplete. **Errors** of the file has the reason.',
        },
        steps: [
          {
            title: 'Look at the number at the top',
            body: 'It is the highest score of a file in the submission: **Safe** below 0, **Info** up to 99, **Suspicious** from 100, **Malicious** from 500, and **Critical** from 1,000.',
          },
          {
            title: 'Read the Detection summary',
            body: 'It has the techniques, heuristics, and indicators of all files. Click one to highlight the files that it comes from.',
          },
          {
            title: 'Go through the Files',
            body: 'What was unpacked from a file is below it, with a score of its own. Click one to see it at the right.',
          },
          {
            title: 'Read the Results',
            body: 'Each service that found something has a part, and one line names the others. **Text** has what a person sees of the file, and **Hex** and **Strings** are for a closer look.',
          },
          {
            title: 'Decide what to do with the file',
            body: '**Clean file** has a clean copy, and **Download** has the file in a wrapper that cannot be run by mistake. Administrators can add it to the badlist or the safelist.',
          },
        ],
      },
      {
        id: 'work-on-the-alert',
        heading: 'Work on the alert',
        paragraphs: [
          'A submission raises an alert if its score is 500 or more (`GANTRY_ALERT_THRESHOLD`), or if somebody asked for one with **Raise an alert even if nothing is found**.',
        ],
        steps: [
          {
            title: 'Open Alerts and click the alert',
            body: 'The text field, the status, the priority, and the verdict narrow the list.',
            actionLabel: 'Open Alerts',
            actionTo: '/alerts',
          },
          {
            title: 'Click Claim ownership',
            body: 'Then others know that you are on it. **Open submission** has the whole analysis.',
          },
          {
            title: 'Give your verdict',
            body: '**Malicious** or **Not malicious** is an opinion next to those of others, and does not change the status.',
          },
          {
            title: 'Set the Status and the Priority',
            body: 'The status is **To assess**, **Triaged**, **Malicious**, or **Not malicious**. Add labels such as `PHISHING`.',
          },
        ],
      },
      {
        id: 'find-more-like-it',
        heading: 'Find more like it',
        steps: [
          {
            title: 'Press / on any page and type',
            body: 'A hash, a name, or a query such as `max_score:>=500`. The tabs narrow the results.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
          {
            title: 'Try a YARA rule on files that came before',
            body: 'That is a hunt.',
            actionLabel: 'Open Hunt',
            actionTo: '/hunt',
          },
          {
            title: 'Find out whether such a file went out',
            body: 'Approvers, auditors, and administrators can paste hashes on Look back.',
            actionLabel: 'Open Look back',
            actionTo: '/look-back',
          },
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Clean file
  // ---------------------------------------------------------------------------
  {
    slug: 'console-clean-file',
    group: 'Console reference',
    title: 'Clean file',
    summary:
      'Get a safe copy of one file: the policies, the results, and what the report says.',
    primaryAction: { label: 'Open Clean file', to: '/clean' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Get a safe copy of one file. Gantry takes it apart, leaves out macros, scripts, hidden data, and whatever else the policy says, and builds a new file from the rest (content disarm and reconstruction, CDR). The page is in the group **Clean & transfer**.',
          'Neither the file nor the copy is stored as a submission. If a SIEM is connected, it gets an event about what was found.',
        ],
      },
      {
        id: 'clean-a-file',
        heading: 'Clean a file',
        paragraphs: [
          'Click **Download clean file** to save the copy. Its name can be another one: `plan.docm` becomes `plan.docx`.',
          'If it says "The file is locked. Enter its password and try again.", do that. With the wrong password, the file stays blocked.',
          '**Clear** takes the file away, and keeps the policy and the password.',
        ],
        steps: [
          {
            title: 'Drop a file on the page, or click to choose one',
            body: 'A file of any kind can be dropped; the window to choose one shows only kinds that Gantry can clean.',
          },
          {
            title: 'Choose the Policy',
            body: '`default` takes out active content and hidden details, and keeps the pictures and the text. `strict` blocks files with macros, scripts, or other active content instead. `permissive` keeps links, pictures, and document details. **Policies** at the top leads to all their rules.',
            actionLabel: 'all their rules',
            actionTo: '/docs/console-policies',
          },
          {
            title: 'If a PDF, ZIP, or 7z file is locked, enter its File password (optional)',
            body: 'It is only kept in memory. One of more than 256 bytes is refused with `400`.',
          },
          { title: 'Click Clean file', body: '' },
        ],
        table: {
          headers: ['Result', 'API', 'What it means', 'Is there a copy?'],
          rows: [
            { cells: ['**Cleaned**', '`sanitised`', 'Something was taken out', 'Yes'] },
            {
              cells: [
                '**Nothing to take out**',
                '`clean`',
                'The file has nothing that the policy removes. It was built again all the same, so its SHA-256 can be different.',
                'Yes',
              ],
            },
            {
              cells: [
                '**Blocked by the policy**',
                '`disallowed`',
                'It has something that the policy does not allow, is locked, or is over a limit. **Why it is blocked** says which.',
                'No',
              ],
            },
            {
              cells: [
                '**Gantry cannot clean this kind of file**',
                '`unsupported`',
                'Such as a program. Submit it to have it analysed.',
                'No',
              ],
              actionLabel: 'Submit',
              actionTo: '/docs/console-submit',
            },
          ],
        },
      },
      {
        id: 'what-the-report-says',
        heading: 'What the report says',
        paragraphs: [
          '**What changed** has these tables, each only if there is something in it.',
          'Each row says what it was, where, how risky it is, and its code. **All codes** on Policies explains them.',
          'For an archive, **Files in the archive** has the result of each file, and **Archive manifest** lists those that are in the new archive and those that are not, with the reason. A name that would have led out of the folder is changed, and marked with **Path normalised**.',
        ],
        table: {
          headers: ['Table', 'Content'],
          rows: [
            { cells: ['**Taken out**', 'What is not in the copy'] },
            { cells: ['**Left in, because the policy allows it**', 'What the policy lets through'] },
            { cells: ['**Repaired**', 'What was wrong with the structure of the file'] },
            { cells: ['**Why it is blocked**', 'What the policy does not allow, and limits that were reached'] },
          ],
        },
      },
      {
        id: 'result-codes-in-the-reports',
        heading: 'Result codes in the reports',
        paragraphs: [
          '**XML report** and **JSON report** have the same and more, for other programs, such as the result code:',
        ],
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
        id: 'messages',
        heading: 'Messages',
        paragraphs: [
          'A file that is larger than --max-file-mib allows is refused before it is sent. One that is larger than the policy allows is **Blocked by the policy**, with the code `SYS-TOOLARGE`.',
        ],
        table: {
          headers: ['Message', 'Meaning'],
          rows: [
            { cells: ['`CDR policy \'<name>\' not found`', 'The policy was deleted. Choose another one.'] },
            { cells: ['`CDR protect payload cannot be empty`', 'The file has no content'] },
            { cells: ['`The file password is longer than 256 bytes`', 'Check the password'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        paragraphs: [
          'The API can do more: `format=xml` or `format=binary` (then a file without a copy gives `422`), a policy for one request in `policy_json` or `X-Gantry-Policy-Json`, the password in `X-File-Password`, and the file as the body with `X-Filename`. The answer has headers such as `X-Gantry-CDR-Outcome` and `X-Gantry-Result-Code`. See the API reference.',
        ],
        bullets: [
          '`GET /api/v4/cdr/policy`: the policies',
          '`POST /api/v4/cdr/protect?policy=<name>&format=json`: clean a file, as `multipart/form-data` with the parts `bin` and `password`',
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
    title: 'Submit',
    summary:
      'Send files, an address, a hash, or text to be analysed, with every option.',
    primaryAction: { label: 'Open Submit', to: '/submit' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Send files, an address, the hash of a file that Gantry has, or a piece of text to be analysed. The result opens on its own page (Submission detail). If you only want a safe copy of a file, use Clean file.',
        ],
      },
      {
        id: 'submit-files',
        heading: 'Submit files',
        steps: [
          {
            title: 'On the tab File, drop files, or click Choose files',
            body: 'Up to 64 files can go together. The bin takes one out of the list.',
          },
          {
            title: 'Enter a Description (optional), such as a case number, so that others know what it is about',
            body: '',
          },
          {
            title: 'If a PDF, ZIP, or 7z file is locked, enter its File password (optional)',
            body: 'It is only kept in memory. One of more than 256 bytes is refused with `400`.',
          },
          { title: 'Choose the Classification', body: 'It starts at your own default.' },
          { title: 'Set Days to keep it (1 to 365, 30 at first)', body: '' },
          { title: 'Click Start analysis', body: '' },
        ],
      },
      {
        id: 'submit-an-address-a-hash-or-text',
        heading: 'Submit an address, a hash, or text',
        paragraphs: [
          'On the tab **URL, hash, or text**, paste one thing, and give it a **Name (optional)**. A name with an extension, such as `stage1.ps1`, helps Gantry to tell what it is.',
        ],
        table: {
          headers: ['What you paste', 'What happens'],
          rows: [
            {
              cells: [
                'An address that starts with `http://` or `https://`, and nothing else',
                'The address itself is analysed, as a shortcut file. Gantry does **not** open it or download anything from it.',
              ],
            },
            {
              cells: [
                'A SHA-256 (64 digits)',
                'The file with this hash is analysed again. It has to be in Gantry already, otherwise the answer is `file \'<sha>\' not found`.',
              ],
            },
            {
              cells: [
                'Anything else',
                'The text is analysed as a file, called `snippet.txt` unless you give it a name',
              ],
            },
          ],
        },
      },
      {
        id: 'more-options',
        heading: 'More options',
        paragraphs: ['Services that are off on the Services page never run, even if you tick them.'],
        table: {
          headers: ['Option', 'What it does'],
          rows: [
            { cells: ['**Archives in archives to open**', 'How deep Gantry unpacks (5 at first, at most 10)'] },
            {
              cells: [
                '**Scan files on the safelist too**',
                'Otherwise a file on the safelist is not looked at further',
              ],
            },
            {
              cells: [
                '**Scan again, even if the result is known**',
                'Otherwise Gantry reuses results for the same file. Tick it after you added signatures or feeds.',
              ],
            },
            {
              cells: [
                '**Raise an alert even if nothing is found**',
                'Otherwise only a score from 500 on raises an alert (`GANTRY_ALERT_THRESHOLD`)',
              ],
              actionLabel: 'alert',
              actionTo: '/docs/console-alerts',
            },
            {
              cells: [
                '**Services**',
                'Which services look at it. All that are on are ticked. A category name ticks or clears the whole category. If you clear all, every service that is on runs.',
              ],
            },
          ],
        },
      },
      {
        id: 'messages',
        heading: 'Messages',
        paragraphs: ['A file that is larger than --max-file-mib allows is refused before it is sent.'],
        table: {
          headers: ['Message', 'Meaning'],
          rows: [
            { cells: ['`Insufficient classification clearance`', 'Choose a marking within your clearance'] },
            { cells: ['`The file password is longer than 256 bytes`', 'Check the password'] },
            { cells: ['`Multipart submission exceeds maximum root file count (64)`', 'Send fewer files at once'] },
            { cells: ['`Gantry is busy: …`', 'Try again in a few seconds'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`POST /api/v4/submit`: as `multipart/form-data` with a `bin` part for each file, a `json` part with `params`, and a `password` part, or as JSON with `sha256`, `url`, or `content`. `generate_alert` is `false` unless a request sets it. The submitter is always whoever signed in.',
          '`GET /api/v4/service/all`: the list of services',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Submissions
  // ---------------------------------------------------------------------------
  {
    slug: 'console-submissions',
    group: 'Console reference',
    title: 'Submissions',
    summary:
      'Everything that was submitted: find a submission, scan it again, or delete it.',
    primaryAction: { label: 'Open Submissions', to: '/submissions' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Everything that was submitted, newest first, 20 on a page. Click one to open it. The list follows along while submissions are analysed.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Verdict**', 'With the score, if it is not 0'] },
            {
              cells: [
                '**Name**',
                'The description or the name of the file. Next to it, **Analysing** while it runs, **Error**, or how many services failed.',
              ],
            },
            { cells: ['**Submitter**, **Classification**, **Submitted**', 'Hover over the time for the exact one'] },
          ],
        },
      },
      {
        id: 'find-a-submission',
        heading: 'Find a submission',
        paragraphs: ['Both are in the address, so you can send somebody a link to the same list.'],
        bullets: [
          'Type a name, a hash, or a submitter, and press **Enter**. Queries work too, such as `owner:alice`, `max_score:>=500`, or `created:>now-7d`. See Search.',
          '**Malicious**, **Suspicious**, **Info**, and **Safe** show only submissions with that verdict. **Malicious** includes critical ones.',
        ],
      },
      {
        id: 'scan-again',
        heading: 'Scan again',
        paragraphs: [
          'The arrow at the end of a row makes a new submission of the same files with the same settings, and opens it. That is not possible any more if the files were deleted: `blob for root file \'<sha>\' is no longer present in filestore`.',
        ],
      },
      {
        id: 'delete',
        heading: 'Delete',
        paragraphs: [
          'The bin is there for administrators, and on your own submissions. It asks first. The submission, its alert, its results, and its files are removed, also those that were unpacked from others. Files that another submission, a transfer, or a share uses are kept, and so are files that raised an alert, unless an administrator deletes it.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/submission?query=&offset=&rows=&sort=`: the list, at most 500 at a time',
          '`POST /api/v4/submission/{sid}/resubmit`',
          '`DELETE /api/v4/submission/{sid}`: administrators and whoever submitted it',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Submission detail
  // ---------------------------------------------------------------------------
  {
    slug: 'console-submission-detail',
    group: 'Console reference',
    title: 'Submission detail',
    summary:
      'Everything that Gantry found in one submission: the verdict, what led to it, and each file with its results, text, and bytes.',
    primaryAction: { label: 'Open Submissions', to: '/submissions' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Everything that Gantry found in one submission: the verdict, what led to it, and every file with its results, text, and bytes.',
          'Somebody without the clearance gets "Submission \'<sid>\' not found", as if it did not exist. **Delete** is for administrators and whoever submitted it. **Add to badlist** and **Add to safelist** are for administrators.',
        ],
      },
      {
        id: 'the-top',
        heading: 'The top',
        paragraphs: [
          'The number is the highest score of a file in the submission.',
          '**Analysing** means that services are still at work. The page follows along, and says when it is done. **1 service failed** means that the result may be incomplete; the tab **Errors** of the file says why.',
        ],
        table: {
          headers: ['Verdict', 'Score'],
          rows: [
            { cells: ['**Safe**', 'below 0'] },
            { cells: ['**Info**', '0 to 99'] },
            { cells: ['**Suspicious**', '100 to 499'] },
            { cells: ['**Malicious**', '500 to 999'] },
            { cells: ['**Critical**', '1,000 or more'] },
          ],
        },
      },
      {
        id: 'what-you-can-do-with-a-submission',
        heading: 'What you can do with a submission',
        table: {
          headers: ['Button', 'What it does'],
          rows: [
            {
              cells: [
                '**Scan again**',
                'Makes a new submission of the same files with the same settings, and opens it',
              ],
            },
            {
              cells: [
                '**Export**',
                '**All results (JSON)**, **Threat intelligence (STIX 2.1)** for threat intelligence platforms, or **Ontology**',
              ],
            },
            {
              cells: [
                '**Delete**',
                'Asks first. Removes the submission, its alert, its results, and its files. Files that another submission, a transfer, or a share uses are kept, and so are files that raised an alert, unless an administrator deletes it.',
              ],
            },
          ],
        },
      },
      {
        id: 'detection-summary',
        heading: 'Detection summary',
        paragraphs: [
          'The techniques (MITRE ATT&CK), heuristics, and indicators of all files together. Click one to highlight the files and results that it comes from. Several can be on. **Clear highlight** turns them off. The section is not there if nothing was found.',
        ],
      },
      {
        id: 'files',
        heading: 'Files',
        paragraphs: [
          'The files that were submitted, and what was unpacked from them, with type, size, and score. Click one to see it on the right. A file with several names shows them all when you hover over it.',
        ],
      },
      {
        id: 'the-selected-file',
        heading: 'The selected file',
        paragraphs: [
          'Its name, verdict, type, size, and hashes, which can be copied. The verdict adds up the scores of all services for this file.',
          'Both lists ask for a **Reason**. See Badlist and Safelist.',
        ],
        table: {
          headers: ['Button', 'What it does'],
          rows: [
            {
              cells: [
                '**Clean file**',
                'Shows what cleaning would take out with the `default` policy, and has **Download clean copy**. For another policy, use Clean file.',
              ],
              actionLabel: 'Clean file',
              actionTo: '/docs/console-clean-file',
            },
            {
              cells: [
                '**Download**',
                'The file as a **ZIP with the password “infected”**, as **CaRT, which cannot be run**, or **As it is**. Open malware only on a computer that is made for it.',
              ],
            },
            { cells: ['**Add to badlist**', 'From now on, every file with this hash is malicious'] },
            {
              cells: [
                '**Add to safelist**',
                'From now on, a file with this hash is safe, and is not looked at further',
              ],
            },
          ],
        },
      },
      {
        id: 'results',
        heading: 'Results',
        paragraphs: [
          'One part for each service that found something, with the highest score first. Below them, one line names the services that found nothing.',
          'A result can have text, tables, a picture, a process tree, or bytes. Addresses are written as `hxxp://`, so that nobody opens one by mistake; the button next to them copies the real one. Click a heuristic, a technique, or a tag to highlight where else it shows up. **Extracted Files** lead to the files that the service unpacked, and **Also made** has files that it wrote, such as a cleaned copy.',
        ],
      },
      {
        id: 'text',
        heading: 'Text',
        paragraphs: [
          'What a person sees of the file, without sensitive data. An assistant that asks Gantry for the file gets the same. The lines above say what was left out or blacked out, what could not be read, and what gives orders to an AI. See Text for an AI.',
        ],
      },
      {
        id: 'hex',
        heading: 'Hex',
        paragraphs: ['The bytes, 2 KB at a time.'],
      },
      {
        id: 'strings',
        heading: 'Strings',
        paragraphs: [
          'Readable text in the file, up to 1,000 pieces. **Min length** leaves out short ones, and the field narrows the list.',
        ],
      },
      {
        id: 'errors',
        heading: 'Errors',
        paragraphs: ['Only there if a service failed on this file, with what it said.'],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/submission/full/{sid}`: everything on the page',
          '`POST /api/v4/submission/{sid}/resubmit`, `DELETE /api/v4/submission/{sid}`',
          '`GET /api/v4/intel/stix/submission/{sid}`, `GET /api/v4/ontology/submission/{sid}`: exports',
          '`GET /api/v4/file/hex/{sha256}`, `/strings/{sha256}`, `/download/{sha256}?encoding=raw|zip|cart`',
          '`GET /api/v4/file/disarm/{sha256}/info`, `/disarm/{sha256}`: the report on the clean copy, and the copy (`422` if there is none)',
          '`POST /api/v4/text`: the text',
          '`GET /api/v4/ws/submission/{sid}`: progress while it runs, as a WebSocket',
        ],
      },
    ],
  },
];
