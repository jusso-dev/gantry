import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'drives',
    group: 'How-to guides',
    title: 'Take in files from a USB drive',
    summary:
      'Check every file on a drive that somebody brings, copy the released ones to another drive, and prove later that nobody changed them.',
    sections: [
      {
        id: 'before',
        heading: 'What you need',
        bullets: [
          'Chrome or Edge, and a Gantry address that starts with `https`. Nothing else has to be installed.',
          'A transfer policy for such files, for example `removable-media`. It says what is held for a reviewer.',
          'An empty drive for the files that are released.',
        ],
      },
      {
        id: 'check',
        heading: 'Check a drive',
        steps: [
          {
            title: 'Say what it is',
            body: 'Fill in what is written on the drive or where it is from, and why the files are needed. Choose the policy and the markings. Gantry keeps this as the record of the import.',
            actionLabel: 'Open Drives',
            actionTo: '/drives',
          },
          {
            title: 'Choose the drive',
            body: 'The browser asks whether the page may read it. Nothing is written to it.',
          },
          {
            title: 'Check the files',
            body: 'Each file becomes a transfer that follows the policy. Leave the drive in, and Gantry open. You can look at other pages meanwhile.',
          },
        ],
        table: {
          headers: ['Result', 'Meaning'],
          rows: [
            { cells: ['Released', 'It can be copied.'] },
            { cells: ['Waits for a reviewer', 'Somebody else has to release it. Come back to the import to copy it then.'] },
            { cells: ['Rejected', 'It does not leave.'] },
            { cells: ['Left out', 'It is empty, or has a name that Windows or macOS give to files of their own.'] },
            { cells: ['Not checked', 'It could not be read or sent, it is too large, or somebody stopped.'] },
          ],
        },
      },
      {
        id: 'interrupted',
        heading: 'If the check was interrupted',
        paragraphs: [
          'Put the drive back in, open the import, and click `Go on with this drive`. Only the files that are left are checked. Gantry also signs you out after some time without a click or a key.',
        ],
      },
      {
        id: 'copy',
        heading: 'Copy the files to another drive',
        paragraphs: [
          'Click `Copy … to another drive`, and choose the empty one. Files keep their folders. A document that lost its macros gets the name that fits, so `plan.docm` is `plan.docx`.',
          'Gantry reads each copy back, compares it, and never replaces a file. Eject the drive before you take it out.',
        ],
      },
      {
        id: 'verify',
        heading: 'Check the drive on another computer',
        paragraphs: [
          'Each time it copies files, Gantry puts a signed list in the folder `_gantry` on the drive. Fetch the public key from your Gantry once, over a way that you trust, and not from the drive.',
        ],
        code: {
          label: 'Without a server or a network',
          language: 'bash',
          content: `# Once, on a computer that reaches Gantry:
curl -sS -H "X-API-Key: $GANTRY_API_KEY" \\
  https://gantry.example/api/v4/drive/public-key | jq -r .api_response.public_key_pem > gantry.pem

# Where the drive is used. Exits with 2 if a file was changed, added, or taken away:
gantry --check-drive /media/office-02 --public-key gantry.pem`,
        },
      },
      {
        id: 'standard-tools',
        heading: 'Or with standard tools',
        paragraphs: [
          'The list is what `sha256sum` writes, with a plain Ed25519 signature. This finds changed and missing files, but not files that somebody added.',
        ],
        code: {
          label: 'From the top folder of the drive, with OpenSSL 3 or later',
          language: 'bash',
          content: `list="_gantry/di-47e275f92cae4d4b 20261226-020647"
openssl pkeyutl -verify -pubin -inkey gantry.pem -rawin \\
  -in "$list/SHA256SUMS" -sigfile "$list/SHA256SUMS.sig"
sha256sum -c "$list/SHA256SUMS"`,
        },
      },
      {
        id: 'limits',
        heading: 'What this does not do',
        bullets: [
          'A browser sees files, and nothing else: no hidden partitions, boot sectors, or deleted files. None of them is copied.',
          'It cannot protect the computer. A device that looks like a drive can act as a keyboard. Use a computer for this alone, and allow only storage devices on its ports.',
          'It does not wipe drives. Do that before a drive is used again.',
        ],
      },
    ],
  },
];
