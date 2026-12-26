import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // How-to: cross-domain transfers & external dropboxes
  // ---------------------------------------------------------------------------
  {
    slug: 'cross-domain-transfers',
    group: 'How-to guides',
    title: 'Cross-domain transfers & external dropboxes',
    summary:
      'Send files from one system to another, approve files that are held, exchange files with people outside, and watch folders.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'send-a-file',
        heading: 'Send a file',
        paragraphs: ['If the file is locked, its password goes under **More options**.'],
        steps: [
          {
            title: 'Open the tab Send a file and choose the file',
            body: 'You can also paste text.',
            actionLabel: 'Open Send a file',
            actionTo: '/transfers?tab=send',
          },
          {
            title: 'Choose the Transfer policy',
            body: '**From** and **To** come from it, and can be changed. The tab **Policies** says what each policy allows.',
          },
          { title: 'Choose the Gatekeeper profile that checks the file', body: '' },
          {
            title: 'Set the marking of the file, and the marking where it goes',
            body: 'They decide whether the file goes up, down, or stays at the same level. The names under **From** and **To** do not.',
          },
          { title: 'Say Why the file is needed', body: 'It is required.' },
          {
            title: 'Tick Urgent if somebody should look at it soon',
            body: 'The file is then always held for a reviewer.',
          },
          { title: 'Click Send file', body: '' },
        ],
        table: {
          headers: ['Outcome', 'What it means'],
          rows: [
            { cells: ['**Released**', 'It passed. **Download cleaned file** has the result if the file was changed.'] },
            { cells: ['**Held for review**', 'Somebody else has to decide. **Open transfer** shows why.'] },
            { cells: ['**Blocked**', 'It was refused. **Checks** says why.'] },
          ],
        },
      },
      {
        id: 'send-a-file-to-a-lower-marking',
        heading: 'Send a file to a lower marking',
        paragraphs: [
          'Choose a policy that allows it: `bidirectional-controlled`, `external-exchange`, or one of your own. Under `one-way-low-to-high`, such a file is held, and nobody can release it.',
          'With the policies that come with Gantry, somebody else always has to approve a file that goes down.',
        ],
      },
      {
        id: 'send-files-from-a-program',
        heading: 'Send files from a program',
        paragraphs: [
          '`POST /api/v4/transfer/submit` takes the file and the same settings. Send an `Idempotency-Key`, so that a second attempt gives the first decision again instead of a second transfer. It counts for 24 hours. The same key with another file gives `409`.',
          'A `callback_url` gets a message when the status changes. It has to start with `https://`, and its host has to be in `GANTRY_CALLBACK_ALLOWED_HOSTS`.',
        ],
      },
      {
        id: 'approve-a-file',
        heading: 'Approve a file',
        paragraphs: [
          'You need the role approver or administrator. You can never decide about a file that you submitted, or that came through a share or watched folder of yours, even as an administrator.',
          'If the policy asks for several people, the file is released when enough have approved. The panel says who has.',
        ],
        steps: [
          {
            title: 'Open the tab Quarantine and click a transfer',
            body: 'The number on the tab says how many wait.',
            actionLabel: 'Open Quarantine',
            actionTo: '/transfers',
          },
          { title: 'Read who sent it, where it goes, for what, and Why it is held', body: '' },
          {
            title: 'Click Look at the content and read to the end',
            body: 'It shows the text as it would leave, with markings and sensitive data highlighted, and lists what the file hides. Some policies ask for this before you approve.',
          },
          { title: 'Enter the Reason for your decision', body: '' },
          {
            title: 'Choose Approve and release, Mark remediated, or Reject',
            body: 'In the last two cases, the file that is held is deleted. Gantry asks before it does any of these.',
          },
        ],
      },
      {
        id: 'release-a-file-in-an-emergency',
        heading: 'Release a file in an emergency',
        paragraphs: [
          '**Urgent override** is there for administrators, if the policy allows it. It releases a file although checks failed, and flags the audit log for a security officer. It never lets a file go down under a policy that forbids that.',
        ],
      },
      {
        id: 'let-somebody-outside-send-you-files',
        heading: 'Let somebody outside send you files',
        paragraphs: [
          'What they send is checked under the policy `external-exchange`. If it is held, somebody other than you has to approve it.',
          '**Revoke** in the list stops a link at once.',
        ],
        steps: [
          {
            title: 'Open the tab External shares and say Who it is for',
            body: 'Leave **They can** at `send files`.',
            actionLabel: 'Open External shares',
            actionTo: '/transfers?tab=shares',
          },
          { title: 'Choose the Gatekeeper profile that checks what they send', body: '' },
          { title: 'Set how long the link works, and how often', body: 'At first, that is 24 hours, and once.' },
          {
            title: 'Add a passphrase',
            body: 'Send it another way than the link, such as by phone. After 10 wrong ones, the link is revoked.',
          },
          {
            title: 'Click Create share, and then Copy link',
            body: 'Gantry does not keep the link, and cannot show it again.',
          },
        ],
      },
      {
        id: 'let-somebody-outside-download-a-file',
        heading: 'Let somebody outside download a file',
        paragraphs: [
          'You need the role approver or administrator. Do the same, but choose `download a file` or `do both` under **They can**, and enter the **SHA-256 of the file**, which has to be in Gantry.',
          'A file with a marking above the lowest one has to go through a transfer to a lower marking or to outside first, which somebody else approved. The share ends when that release does.',
        ],
      },
      {
        id: 'watch-a-folder',
        heading: 'Watch a folder',
        paragraphs: [
          'For administrators. Gantry takes files from the folder by itself, checks them like any other transfer, and delivers what may leave.',
          'Whoever last saved the folder cannot approve the files that come from it. SFTP and SMB servers, S3, Azure Blob, and SharePoint are set up through the API.',
        ],
        steps: [
          {
            title: 'Open the tab Watched folders, click Add folder, and give it a Name',
            body: '',
            actionLabel: 'Open Watched folders',
            actionTo: '/transfers?tab=folders',
          },
          {
            title: 'Say which folder to watch, and where released and held files go',
            body: 'All three are below `<data-dir>/transfers/`, and none may be inside another.',
          },
          { title: 'Choose the policy, the profile, and the markings', body: '' },
          {
            title: 'Click Save',
            body: 'Gantry looks every 30 seconds, unless you change that. **Run now** takes up to 32 files at once.',
          },
        ],
      },
      {
        id: 'sign-in-and-two-factor-authentication',
        heading: 'Sign-in and two-factor authentication',
        paragraphs: [
          'Reviewers should use two-factor authentication. Each person sets it up on Account. Administrators connect an identity provider on Users, tab **Single sign-on**.',
        ],
        table: {
          headers: ['What', 'Where'],
          rows: [
            { cells: ['Two-factor authentication', 'Account'], actionLabel: 'Open Account', actionTo: '/account' },
            {
              cells: ['Single sign-on', 'Users, tab **Single sign-on**'],
              actionLabel: 'Open Users',
              actionTo: '/admin/users?tab=sign-on',
            },
          ],
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Transfers
  // ---------------------------------------------------------------------------
  {
    slug: 'console-transfers',
    group: 'Console reference',
    title: 'Transfers',
    summary:
      'Decide about files that are held, send a file, change transfer policies, share files with people outside, and watch folders.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Send files from one system to another under a transfer policy, decide about files that are held, let people outside send or download files, and let Gantry watch folders. It is in the group **Clean & transfer**.',
        ],
        table: {
          headers: ['Tab', 'Address', 'What it is for'],
          rows: [
            {
              cells: [
                '**Quarantine**',
                '`/transfers`',
                'Transfers, and decisions about those that are held. The number is how many wait for a decision.',
              ],
            },
            { cells: ['**Send a file**', '`?tab=send`', 'Send one file'] },
            { cells: ['**Policies**', '`?tab=policies`', 'Which way files may go, and what is asked of them first'] },
            { cells: ['**External shares**', '`?tab=shares`', 'Links for people without an account'] },
            {
              cells: [
                '**Watched folders**',
                '`?tab=folders`',
                'Folders and stores that Gantry takes files from by itself',
              ],
            },
          ],
        },
      },
      {
        id: 'links-to-this-page-and-who-can-do-what',
        heading: 'Links to this page, and who can do what',
        paragraphs: [
          '`/transfers?id=<transfer ID>` opens the **Quarantine** tab with that transfer selected, however old it is. Two-factor authentication is on Account, and single sign-on is on Users.',
          'With an API key, administration also needs the `E` permission, and a share for downloading needs `R`.',
        ],
        table: {
          headers: ['What', 'Who'],
          rows: [
            { cells: ['Send a file', 'Everybody, if the marking of the file is within their clearance'] },
            {
              cells: [
                'See transfers',
                'Approvers, auditors, and administrators see all within their clearance. Others see their own.',
              ],
            },
            {
              cells: [
                'Approve, reject, or mark as remediated',
                'Approvers and administrators, but never for a file that they submitted or sponsored',
              ],
            },
            { cells: ['**Urgent override**', 'Administrators, if the policy allows it'] },
            { cells: ['Download a released file', 'Whoever submitted it, approvers, auditors, and administrators'] },
            {
              cells: [
                'Change transfer policies',
                'Administrators. Others do not see the words, caveats, and passwords of a policy.',
              ],
            },
            {
              cells: [
                'Create a share for sending files',
                'Everybody. Those who are not administrators can have 50 active shares.',
              ],
            },
            { cells: ['Create a share for downloading', 'Approvers and administrators'] },
            {
              cells: [
                'See and revoke shares',
                'Administrators see and revoke all. Auditors see all. Others see and revoke their own.',
              ],
            },
            { cells: ['Watched folders', 'Administrators'] },
          ],
        },
      },
      {
        id: 'quarantine',
        heading: 'Quarantine',
        paragraphs: [
          'The list has those that wait for a decision first, then the newest. **All**, **Pending review**, **Released**, **Rejected**, **Remediated**, and **Expired** narrow it, and so does the text field (name, submitter, domain, ID, or reason). Both only look at the transfers that are loaded. **Load older transfers** gets more.',
          'Each entry says from where to where the file goes, its marking, who sent it, and, while it waits, why it is held and when it expires. Released ones have **Download**.',
          'A click shows the transfer on the right, or below on a narrow screen: the submitter, direction, domains, marking, policy, profile, ID, SHA-256, purpose, how long it is kept, and **Why it is held**.',
          'Only administrators see which word of the policy a file matched.',
        ],
        table: {
          headers: ['Why it is held', 'Code in the API'],
          rows: [
            { cells: ['Goes to a lower marking', '`high_to_low_release`'] },
            { cells: ['May be malicious', '`threat_score_exceeded`'] },
            { cells: ['Has sensitive data', '`dlp_violation`'] },
            { cells: ['Could not be cleaned', '`cdr_disallowed`'] },
            { cells: ['Locked with a password', '`encrypted_archive`'] },
            { cells: ['Unknown kind of file', '`unsupported_file_type`'] },
            { cells: ['Not what its name says', '`type_mismatch`'] },
            { cells: ['Has a known vulnerability', '`cve_gate_blocked`'] },
            { cells: ['Direction not allowed', '`directional_blocked`'] },
            { cells: ['Needs approval', '`manual_hold`'] },
            { cells: ['The marking does not fit', '`marking_mismatch`'] },
            { cells: ['The Purview label does not fit', '`mip_label_mismatch`'] },
            { cells: ['Protected by rights management', '`rms_protected`'] },
            { cells: ['Has a word on the list', '`dirty_word_match`'] },
            { cells: ['Has a caveat that is not allowed', '`caveat_blocked`'] },
            { cells: ['Data does not fit its schema', '`structured_data_invalid`'] },
          ],
        },
      },
      {
        id: 'decide-about-a-transfer',
        heading: 'Decide about a transfer',
        paragraphs: [
          'Gantry asks before it records a decision. A decided transfer shows who decided, when, why, and whether they had read the content to the end.',
          '**Look at the content** shows the text of the file as it would leave, with its pictures. Markings, sensitive data, and words that the policy names are highlighted, and a click on one in the list goes to the next place. It also lists security labels, hidden text, text that tells an AI what to do, and what could not be shown. Each look is in the audit log.',
        ],
        callout: {
          tone: 'info',
          title: 'Urgent override',
          body: '**Urgent override** is for administrators. It releases the file even if checks failed, if the policy allows that. It never lets a file go down under a policy that forbids it, and never releases a file that rights management protects. The audit log is flagged for a security officer.',
        },
        steps: [
          {
            title: 'Select a transfer that is Pending review',
            body: 'If you sent it, it says "You sent this file, so somebody else has to approve it.", and there are no buttons. If you are not a reviewer, it says "Only an approver or an administrator can decide."',
          },
          {
            title: 'Read what leaves if you approve',
            body: 'It is the cleaned copy, with its new name if that changes, or the file as it was sent.',
          },
          {
            title: 'Click Look at the content and read to the end',
            body: 'Some policies ask for this before you approve. Next to the button it then says "You read it to the end."',
          },
          { title: 'Enter a Reason for your decision', body: 'It is required.' },
          {
            title: 'Make your decision',
            body: '**Approve and release**. If the policy needs more people, this records your approval, and the file is released when all have approved. The panel says who has. **Mark remediated**, if it was solved in another way. The file is not released, and the copy that is held is deleted. **Reject**. The file is not released, and the copy that is held is deleted.',
          },
        ],
      },
      {
        id: 'when-an-approval-is-refused',
        heading: 'When an approval is refused',
        paragraphs: [
          'A download can be refused later for similar reasons: the transfer expired, or its policy was deleted or no longer allows it.',
        ],
        table: {
          headers: ['Message', 'Why'],
          rows: [
            {
              cells: [
                '`Separation of duties violation: …`',
                'You submitted or sponsored it. Administrators are no exception.',
              ],
            },
            {
              cells: [
                '`Directional policy \'<name>\' no longer exists; transfer cannot be approved`',
                'The policy was deleted',
              ],
            },
            {
              cells: [
                '`Policy \'<name>\' prohibits high-to-low release; …`',
                'The policy does not let files go down. No override helps.',
              ],
            },
            {
              cells: [
                '`RMS-encrypted files cannot be inspected by the gateway …`',
                'Remove the protection and send the file again',
              ],
            },
            {
              cells: [
                '`Transfer violates current directional policy …`, `Cannot approve transfer with unresolved security or content-policy hazards …`',
                'Only an administrator can release it, with **Urgent override**',
              ],
            },
            {
              cells: [
                '`Reviewer \'<name>\' has already approved transfer \'<id>\'; …`',
                'Somebody else has to approve too',
              ],
            },
            {
              cells: [
                '`Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA)…`',
                'Sign in with a second factor. See Account.',
              ],
              actionLabel: 'Account',
              actionTo: '/docs/console-account',
            },
            { cells: ['`Transfer \'<id>\' has expired and cannot be reviewed`', 'Send the file again'] },
          ],
        },
      },
      {
        id: 'send-a-file',
        heading: 'Send a file',
        steps: [
          { title: 'Choose Upload file or Paste text', body: '' },
          {
            title: 'Choose the Transfer policy',
            body: '**From** and **To** come from it, and can be changed. They are names for the record. What decides the direction is the markings.',
          },
          { title: 'Choose the Gatekeeper profile that checks the file', body: '' },
          { title: 'Set Marking of the file and Marking where it goes', body: '' },
          { title: 'Say Why the file is needed', body: 'It is required.' },
          {
            title: 'Tick Urgent if somebody should look at it soon',
            body: 'The file is then always held for a reviewer.',
          },
          { title: 'Click Send file', body: '' },
        ],
      },
      {
        id: 'more-options',
        heading: 'More options',
        paragraphs: ['**More options** has:'],
        table: {
          headers: ['Field', 'What it does'],
          rows: [
            {
              cells: [
                '**Password of the file**',
                'Opens a locked ZIP, 7z, or PDF file. At most 256 bytes. Gantry also tries the passwords of the policy, at most 8 in all.',
              ],
            },
            {
              cells: [
                '**Idempotency key**',
                'For programs that may send the same file twice. The same key with the same file gives the first decision again for 24 hours. **UUID** makes one. The same key with something else is refused with `409`.',
              ],
            },
            {
              cells: [
                '**Callback URL**',
                'Gets a message when the status changes. It has to be `https://`, and its host has to be in `GANTRY_CALLBACK_ALLOWED_HOSTS`. For a file that goes down, the message comes after the final decision.',
              ],
            },
          ],
        },
      },
      {
        id: 'the-outcome',
        heading: 'The outcome',
        paragraphs: [
          'The outcome is next to the form.',
          'Below it are the threat score, how much sensitive data was found, whether the file was cleaned, and what each of the **Checks** said.',
          'A file is held if the policy does not allow the direction or asks for approval, if a check of the Gatekeeper fails, if not all of it could be scanned or opened, if its markings, labels, words, or caveats do not fit, or if it is urgent.',
          'Transfers that are sent here have no expiry date. The API can set one with `retention_days`.',
        ],
        table: {
          headers: ['Outcome', 'Meaning'],
          rows: [
            { cells: ['**Released**', 'It passed. **Download cleaned file** has the result if the file was changed.'] },
            { cells: ['**Held for review**', 'Somebody has to decide. **Open transfer** shows it in **Quarantine**.'] },
            { cells: ['**Blocked**', 'It was refused, and is stored as rejected'] },
          ],
        },
      },
      {
        id: 'policies',
        heading: 'Policies',
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Name**', 'Hover for the description'] },
            { cells: ['**Domains**', 'From where to where'] },
            {
              cells: [
                '**May go to**',
                'A higher, the same, or a lower classification, and the highest that is allowed',
              ],
            },
            { cells: ['**Before release**', 'What is asked of a file. **Weak** says what the policy leaves out.'] },
          ],
        },
      },
      {
        id: 'policies-that-come-with-gantry',
        heading: 'Policies that come with Gantry',
        paragraphs: ['Three policies come with Gantry:'],
        table: {
          headers: ['Policy', 'What it is for'],
          rows: [
            {
              cells: [
                '`one-way-low-to-high`',
                'Files go up from PROTECTED to SECRET once they are cleaned, and nothing comes back down. It cannot be opened for the other direction.',
              ],
            },
            {
              cells: [
                '`bidirectional-controlled`',
                'Files go both ways once they are cleaned and checked for sensitive data. Somebody has to approve what goes down.',
              ],
            },
            {
              cells: [
                '`external-exchange`',
                'Files to and from partners are cleaned and checked for sensitive data. Somebody has to approve what goes to a lower marking.',
              ],
            },
          ],
        },
      },
      {
        id: 'make-or-change-a-policy',
        heading: 'Make or change a policy',
        paragraphs: [
          'Administrators have **New policy**, **Edit**, and **Reset** (policies that came with Gantry) or **Delete** (others). Both ask first. If a policy is deleted, transfers under it that wait can no longer be approved, and released ones can no longer be downloaded.',
          'A new policy starts as a copy of another one (**Start with the settings of**). Its name cannot be changed later.',
          'Directions, the highest classification, and more approvals also count for transfers that are waiting. Words, caveats, labels, and passwords count only for new ones. If a change makes the policy weaker, Gantry lists what is lost and asks first.',
        ],
        table: {
          headers: ['Part of the form', 'Settings, with the field of the API'],
          rows: [
            {
              cells: [
                '**From**, **To**',
                'Suggested when somebody sends a file (`source_domain`, `target_domain`). They limit nothing.',
              ],
            },
            {
              cells: [
                '**Which way files may go**',
                'Higher, lower, or the same classification (`allow_low_to_high`, `allow_high_to_low`, `allow_lateral`), and the **Highest classification of the destination** (`max_target_classification`)',
              ],
            },
            {
              cells: [
                '**Approval**',
                'Whether files that go down or up need it, how many people have to approve (`required_approvals`, 1 to 10), whether they have to look at the content first (`require_look_before_approval`), and whether administrators may release files against the policy (`allow_urgent_override`)',
              ],
            },
            {
              cells: [
                '**What has to be true of a file**',
                'It was cleaned (`require_cdr_before_release`), it has no sensitive data (`require_dlp_clean`), and it is not marked too high (`enforce_content_marking_match`)',
              ],
            },
            {
              cells: [
                '**What holds a file for review**',
                '**Words and phrases** (`dirty_words`), **Caveats** (`blocked_caveats`), and what happens with **Files that Purview encrypted** (`rms_encrypted_policy`)',
              ],
            },
            {
              cells: [
                '**Security labels**',
                'Which marking a label of Microsoft Purview or STANAG 4774 stands for (`mip_label_map`). See Security labels.',
              ],
            },
            { cells: ['**Locked files**', 'Passwords to try (`decryption_passwords`), at most 32'] },
          ],
        },
      },
      {
        id: 'let-somebody-send-or-download-files',
        heading: 'Let somebody send or download files',
        paragraphs: [
          'A file that is marked higher than the lowest marking can only be shared once it was released through a transfer to a lower marking or to outside, which somebody else approved. The share then ends with that release at the latest.',
          'External share recipient page describes what the other side sees.',
        ],
        callout: {
          tone: 'info',
          title: 'You cannot approve what comes through your own share',
          body: 'What people send is a transfer under the `external-exchange` policy, with whoever created the share as its sponsor. So they cannot approve it themselves.',
        },
        steps: [
          { title: 'Say Who it is for, and give the share a Title (optional) that they see', body: '' },
          {
            title: 'Under They can, choose send files, download a file, or do both',
            body: 'For a download, enter the **SHA-256 of the file**, which has to be in Gantry.',
          },
          { title: 'Choose the Gatekeeper profile that checks what they send', body: '' },
          {
            title: 'Set Hours until it expires (24 at first, at most 8,760) and How often it can be used (1 at first)',
            body: '',
          },
          {
            title: 'A Passphrase (optional) is a good idea',
            body: 'Send it another way than the link. After 10 wrong ones, the link is revoked.',
          },
          { title: 'Set Days to keep files and Why they are kept', body: '' },
          {
            title: 'Click Create share, and then Copy link',
            body: 'Gantry does not keep the link, and cannot show it again.',
          },
        ],
      },
      {
        id: 'the-list',
        heading: 'The list',
        paragraphs: [
          '**All**, **Active**, and **Revoked** narrow it. An entry says if the share is revoked, expired, or used up, what people can do with it, how often it was used, when it expires, and which files they sent. **Revoke** stops the link at once and for good.',
        ],
      },
      {
        id: 'watched-folders',
        heading: 'Watched folders',
        paragraphs: [
          'For administrators. Gantry takes files from these folders by itself, checks them like any other transfer, and delivers what may leave. The table shows how many files each has handled and held, when it last ran, and what went wrong.',
        ],
      },
      {
        id: 'add-a-folder',
        heading: 'Add a folder',
        paragraphs: [
          '**Run now** takes up to 32 files at once, and says what became of each. The pencil opens the settings. Untick **Watch this folder** to pause it. The bin asks first (**Stop watching**): the settings are deleted, and files that are already in Gantry stay.',
          'Held files are in **Quarantine** too, with the submitter `connector:<id>`. Whoever last saved the folder, or ran it by hand, cannot approve them.',
          'SFTP and SMB servers, S3, Azure Blob, and SharePoint are set up through the API. They are in the same table, and keep their connection settings when you edit them here.',
        ],
        steps: [
          {
            title: 'Click Add folder and give it a Name',
            body: 'The ID is made from the name, and stays when the name changes.',
          },
          {
            title: 'Set Folder to watch, Released files go to, and Held files go to',
            body: 'They are below `<data-dir>/transfers/`, and none may be inside another or have `..` in it.',
          },
          {
            title: 'Choose the Transfer policy, the Gatekeeper profile, the Marking of the files, and the Marking where they go',
            body: '',
          },
          {
            title: 'Set Seconds between checks (30 at first, at least 5; folders are looked at every 10 seconds at most)',
            body: '',
          },
          {
            title: 'If something else empties the folder, untick Delete files from the folder once Gantry has them',
            body: '',
          },
          { title: 'Click Save', body: '' },
        ],
      },
      {
        id: 'api',
        heading: 'API',
        paragraphs: [
          'Not in the console: receipts, the status of one transfer, and the monthly report (`/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`). The API reference has all fields and messages.',
        ],
        table: {
          headers: ['Method', 'Path', 'Used by'],
          rows: [
            { cells: ['GET', '`/api/v4/transfer/quarantine`, `/{id}`', 'The list, and a transfer from a link'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}/content`', '**Look at the content**'] },
            { cells: ['POST', '`/api/v4/transfer/quarantine/{id}/review`', 'The decisions'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}/download`', '**Download**'] },
            { cells: ['POST', '`/api/v4/transfer/submit`', '**Send file**'] },
            { cells: ['GET, PUT, DELETE', '`/api/v4/transfer/policy`, `/{name}`', 'Policies'] },
            { cells: ['GET, POST, DELETE', '`/api/v4/shares`, `/{id}`', 'External shares'] },
            { cells: ['GET, PUT, DELETE', '`/api/v4/transfer/connectors`, `/{id}`', 'Watched folders'] },
            { cells: ['POST', '`/api/v4/transfer/connectors/{id}/run`', '**Run now**'] },
          ],
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: External share recipient page
  // ---------------------------------------------------------------------------
  {
    slug: 'console-public-share',
    group: 'Console reference',
    title: 'External share page (/share/:token)',
    summary:
      'The public page an external party sees when they open a share link or dropbox created under Transfers → External shares. No Gantry account is needed; the link (and passphrase, if set) is the credential.',
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The page runs outside the console shell and needs no session. Depending on the share’s mode the recipient can upload a file into Gantry, download the file shared with them, or both.',
        ],
        bullets: [
          'The token in the URL is the credential. The server stores only its SHA-256.',
          'The link must not be revoked, expired or used up, and its creator must still be an active user.',
          'For a download tied to a released transfer, that release must still be valid.',
          'If a passphrase was set, uploads and downloads need it (sent in the `X-Share-Passphrase` header). After 10 wrong passphrases the link is revoked automatically.',
          'Each successful upload or download uses up one use when the share has a limit.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Theme toggle (top right), then the Gantry logo with "Gantry / File exchange".',
          'Loading: spinner and "Checking share link…".',
          'Unavailable: "Share link unavailable" and a reason.',
          'Share details: entity name with a mode chip (`write only`, `read only`, `read write`); `Folder: <label>`; `Expires <timestamp>` and `Uses remaining: <n>` (or `Unlimited`); Passphrase field (only if set); error box after a failed action; Available file with Download (read-only and read-write); Choose file and Upload file (write-only and read-write); the receipt after an upload.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Theme toggle', 'Light', 'Switches theme for this browser.'] },
            {
              cells: [
                'Passphrase',
                'Empty; placeholder "Enter passphrase provided by sender"',
                'Sent trimmed on upload and download. Blank: "This dropbox requires a passphrase." or "This share link requires a passphrase."',
              ],
            },
            {
              cells: [
                'Download',
                'Shows "Downloading…" while running',
                '`GET /api/v4/public/share/<token>/download`. The browser saves the file and the details reload. Failure: server message, else `Download failed (HTTP <status>)`.',
              ],
            },
            {
              cells: [
                'Choose file',
                'One file',
                'Shows `<name> (<size>)`. Upload file is disabled until a file is chosen ("Select a file to upload.").',
              ],
            },
            {
              cells: [
                'Upload file',
                'Shows "Uploading…" while running',
                '`POST /api/v4/public/share/<token>/upload` (multipart, 100 MiB limit). Failure: server message, else `Upload rejected (HTTP <status>)`.',
              ],
            },
          ],
        },
      },
      {
        id: 'server-messages',
        heading: 'Server messages',
        table: {
          headers: ['Message', 'When'],
          rows: [
            { cells: ['`Share link not found or invalid`', 'Unknown token.'] },
            { cells: ['`Share link has been revoked`', 'Revoked by the sender or an administrator.'] },
            { cells: ['`Share link has expired`', 'Past its expiry time.'] },
            { cells: ['`Share link usage limit has been reached`', 'All uses consumed.'] },
            { cells: ['`Share link is no longer active`', 'The creator’s account is disabled or deleted.'] },
            {
              cells: [
                '`Underlying transfer release is no longer valid` / `Underlying transfer release has expired or been revoked`',
                'Download share tied to a release that is no longer approved.',
              ],
            },
            { cells: ['`This share link requires a valid X-Share-Passphrase header`', 'Passphrase missing (normally caught by the page).'] },
            { cells: ['`Invalid share passphrase`', 'Wrong passphrase.'] },
            { cells: ['`Too many passphrase attempts; please wait before retrying`', 'Temporarily locked out.'] },
            { cells: ['`Share link has been revoked after repeated failed passphrase attempts`', 'After 10 wrong passphrases.'] },
            {
              cells: [
                '`This share link does not permit uploads` / `This share link does not permit downloads`',
                'Mode mismatch (normally not reachable from the page).',
              ],
            },
            { cells: ['`Share link has no file attached for download`', 'Read share with no file.'] },
            { cells: ['`Share link is revoked, expired, or usage limit has been reached`', 'Lost a race for the last use.'] },
            { cells: ['Multipart share upload requires a `bin` or `file` part', 'No file sent.'] },
          ],
        },
      },
      {
        id: 'receipt',
        heading: 'Receipt after upload',
        paragraphs: [
          'Uploads are screened by the share’s Gatekeeper profile, the `external-exchange` transfer policy, content markings and decryption where applicable. A file is held for internal review if any check blocks it, needs human approval, cannot be scanned or decrypted, or has content reasons to hold it. A file whose content recommends blocking is stored as `Rejected`, but the page still shows "Received — held for review". The uploader never receives the cleaned file.',
        ],
        table: {
          headers: ['Field', 'Content'],
          rows: [
            { cells: ['Heading', '"Received — held for review" when quarantined; otherwise "Received and cleared".'] },
            { cells: ['File:', 'Stored file name.'] },
            { cells: ['Size:', 'Size.'] },
            { cells: ['SHA-256:', 'First 16 characters of the original file’s SHA-256.'] },
            { cells: ['Receipt:', 'Quarantine ID such as `tx-…` (only when held).'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Open the link',
            body: 'Open the `/share/<token>` URL. "Checking share link…" is followed by the share details, or "Share link unavailable" with the server’s reason (or "This link is invalid, expired, or revoked.").',
          },
          {
            title: 'Upload to a dropbox',
            body: 'Enter the passphrase if shown, click Choose file, choose one, and click Upload file. A receipt appears; "Received — held for review" includes a Receipt ID to give your contact. Uses remaining updates from the response. Upload again for more files while uses remain.',
          },
          {
            title: 'Download a shared file',
            body: 'Enter the passphrase if shown and click Download. The browser saves the file and Uses remaining refreshes. On failure the server message appears in the red box.',
          },
        ],
      },
      {
        id: 'passphrase-shares',
        heading: 'Passphrase-protected shares',
        callout: {
          tone: 'warn',
          title: 'Downloads are saved as shared-file.bin',
          body: 'Until a correct passphrase is sent, the server hides identifying details. The page loads the details without the passphrase and never reloads them with it, so the heading (entity name) stays blank, no folder is shown, the file is listed as `shared-file.bin`, and a download is saved under that name. The content is correct; rename the file after saving.',
        },
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', '"Checking share link…"'] },
            { cells: ['Error (load)', '"Share link unavailable" and the reason'] },
            { cells: ['Error (action)', 'Red box with the message'] },
            { cells: ['Uploading / downloading', '"Uploading…" / "Downloading…"; button disabled'] },
            { cells: ['Success (upload)', 'Receipt panel'] },
            { cells: ['Revoked, expired or used up', '"Share link unavailable"'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        paragraphs: ['All public; no session needed.'],
        bullets: [
          '`GET /api/v4/public/share/{token}`: share details. Identifying fields are blank unless a valid `X-Share-Passphrase` is sent.',
          '`POST /api/v4/public/share/{token}/upload`: upload (multipart `bin` or `file`, or a raw body); 100 MiB limit.',
          '`GET /api/v4/public/share/{token}/download`: download.',
        ],
      },
    ],
  },
];
