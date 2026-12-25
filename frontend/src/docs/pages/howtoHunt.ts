import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'hunt',
    group: 'How-to guides',
    title: 'Try a YARA rule on files that came before',
    summary:
      'Find files that came in before you had a rule for them, and see what a rule catches before you deploy it.',
    primaryAction: { label: 'Open Hunt', to: '/hunt' },
    sections: [
      {
        id: 'what-it-does',
        heading: 'What it does',
        paragraphs: [
          'A signature only looks at files that come in from now on. A hunt runs rules over the files of submissions and transfers that Gantry still has. Nothing is blocked by it.',
          'A hunt only looks at files that you may see: within your clearance, and of transfers only your own, unless you are an approver, auditor, or administrator. Gantry forgets a hunt after 30 days, because it quotes from files.',
        ],
      },
      {
        id: 'hunt',
        heading: 'Hunt for files',
        steps: [
          {
            title: 'Paste the rules',
            body: 'One or more YARA rules, such as those of an advisory. A mistake is refused, with the reason.',
            actionLabel: 'Open Hunt',
            actionTo: '/hunt',
          },
          {
            title: 'Choose the files',
            body: 'Those of the last days, or all that are stored. One hunt runs at a time.',
          },
          {
            title: 'Read what was not searched',
            body: 'The lines below the result say how many files could not be searched, because their contents were deleted since, because they are too large, or because they have a password. Do not take those for clean.',
          },
          {
            title: 'Look at the matches',
            body: 'Each match has the text around what the rule matched on. If a file went out, See who got it leads to Look back.',
          },
        ],
      },
      {
        id: 'before-you-deploy',
        heading: 'Before you deploy a rule',
        paragraphs: [
          'On the Signatures page, click Try on stored files next to a rule, or in the dialog where you write it. If the hunt finds harmless files, the rule is too broad: click Edit and hunt again. When it is right, click Save as signature, or Update the signature.',
        ],
      },
    ],
  },
];
