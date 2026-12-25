import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'scan-storage',
    group: 'How-to guides',
    title: 'Scan files where they are stored',
    summary:
      'Find malware and data spills in S3 buckets and Azure containers, write the verdict on each file, and keep people from files that are not clean.',
    primaryAction: { label: 'Open Storage', to: '/storage' },
    sections: [
      {
        id: 'what-it-does',
        heading: 'What it does',
        paragraphs: [
          'Gantry reads each file in a bucket or container, scans it in memory, and keeps only what it found out. It looks for malware, and for data spills: files whose protective marking is higher than the store may hold.',
          'The verdict goes on the file, as the tag `gantry-verdict`: `clean`, `suspicious`, `malicious`, `spill`, or `not-scanned`. A policy of the bucket can then let people read only what is `clean`. `docs/STORAGE_SCANNING.md` in the repository has such policies for both clouds.',
        ],
      },
      {
        id: 'add-a-store',
        heading: 'Add a store',
        steps: [
          {
            title: 'Let Gantry in',
            body: 'In AWS, give the server or container that Gantry runs on a role that may list the bucket, and read and tag its files. In Azure, give its managed identity the role Storage Blob Data Owner on the container. Without a role, put an access key, an account key, or a SAS token in an environment variable of Gantry that starts with `GANTRY_MFT_`.',
          },
          {
            title: 'Add it in Storage',
            body: 'Click Add store (administrators only), and enter the bucket and its region, or the container and the address of the account. Under Highest marking allowed, choose what the store may hold.',
            actionLabel: 'Open Storage',
            actionTo: '/storage',
          },
          {
            title: 'Test the connection',
            body: 'Test connection lists the files, and looks at the first one and its tags. If the cloud refuses something, the message has its reason, such as `AccessDenied`.',
          },
          {
            title: 'Look before you let Gantry act',
            body: 'Start with Leave it, and report it. Scan once, look at what is found, and only then let Gantry move or delete files.',
          },
        ],
        callout: {
          tone: 'warn',
          title: 'Nobody else may write the tags',
          body: 'Whoever can write `gantry-verdict` can call malware clean. Keep that permission from everybody but Gantry before you rely on the tag.',
        },
      },
      {
        id: 'what-was-found',
        heading: 'Work through what was found',
        table: {
          headers: ['List', 'What it means', 'What to do'],
          rows: [
            { cells: ['Malicious', 'An engine or a rule says that this is malware.', 'Open has the full report. Gantry keeps a copy as a submission, and raises an alert.'] },
            { cells: ['Data spill', 'The marking in the file is higher than the store may hold.', 'Follow your agency’s incident process. Gantry keeps no copy, because that would be another spill.'] },
            { cells: ['Suspicious', 'Something about it is unusual.', 'The line below the name says what.'] },
            { cells: ['Not scanned', 'Too large, locked with a password, or it could not be read.', 'Gantry cannot vouch for it. The line below the name says why.'] },
            { cells: ['Dealt with', 'Moved to quarantine, deleted, or removed by somebody else.', 'Nothing. It stays on record.'] },
          ],
        },
        paragraphs: [
          'If files are marked higher than your clearance, you see how many, but not which.',
        ],
      },
      {
        id: 'when',
        heading: 'What is scanned, and when',
        bullets: [
          'New and changed files, each time the interval is over.',
          'Unchanged files after 30 days, unless you choose otherwise, because more malware is known by then.',
          'All files if you click Rescan everything, or change the highest marking allowed.',
          'Nothing after somebody clicked Stop, until somebody clicks Resume. After a restart, Gantry goes on by itself.',
        ],
      },
      {
        id: 'api',
        heading: 'With the API',
        paragraphs: [
          '`GET` and `POST /api/v4/storage` list and add stores. `POST /api/v4/storage/{id}/run` scans one now, and `GET /api/v4/storage/{id}/objects?verdict=spill` has what was found.',
        ],
      },
    ],
  },
];
