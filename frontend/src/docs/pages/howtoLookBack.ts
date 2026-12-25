import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'look-back',
    group: 'How-to guides',
    title: 'Find out who got a file that is malicious',
    summary:
      'Learn when a file that went out becomes known as malicious, see who got it, and answer whether the files in an advisory went out.',
    primaryAction: { label: 'Open Look back', to: '/look-back' },
    sections: [
      {
        id: 'what-it-does',
        heading: 'What it does',
        paragraphs: [
          'Malware is often not known on the day that it is sent. Gantry remembers what went out through transfers, mail, the web gateway, and shares, with the hashes of everything in it. When one of these gets on the badlist, or a later scan finds malware in the same file, it shows up in Look back.',
          'Look back is for approvers, auditors, and administrators. If notification mails are set up, they also get a mail.',
        ],
      },
      {
        id: 'deal-with-a-finding',
        heading: 'Deal with a finding',
        steps: [
          {
            title: 'Read the first line',
            body: 'It says who got the malicious file, for whom that is not known, or that only cleaned copies went out. An archive that Gantry packed again still counts as the malicious file if that is in it.',
            actionLabel: 'Open Look back',
            actionTo: '/look-back',
          },
          {
            title: 'Tell those who have it',
            body: 'Copy details has the names, the hashes, and each delivery, ready to send. Ask them to delete the file, and whether somebody opened it.',
          },
          {
            title: 'Say what was done',
            body: 'Click Mark as dealt with, and write what you did. Others see it, and it goes to the audit log. If something changes, click Open again.',
          },
        ],
      },
      {
        id: 'check-an-advisory',
        heading: 'Check an advisory',
        paragraphs: [
          'Paste the text of the advisory under Did these files go out? Gantry picks out the SHA-256, SHA-1, and MD5 hashes, and finds files in archives and mails too. It names hashes that look cut off, because it did not check them.',
          'The answer goes back as far as the record: 365 days, unless `GANTRY_LOOK_BACK_DAYS` says otherwise. The page says since when deliveries are on record.',
        ],
        callout: {
          tone: 'info',
          title: 'Put the hashes on the badlist too',
          body: 'Checking an advisory only looks back. With its hashes on the badlist, the files are also blocked from now on, and files in storage are scanned again.',
        },
      },
    ],
  },
];
