import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'text-for-an-ai',
    group: 'How-to guides',
    title: 'Give an assistant the text of a file',
    summary:
      'Let an AI read files through Gantry, so that it gets what a person sees, without hidden text and sensitive data.',
    sections: [
      {
        id: 'why',
        heading: 'Why not the file itself',
        paragraphs: [
          'An assistant reads everything in a file, also what the file hides from people: white letters with orders for it, hidden sheets, or a name under a black box.',
          'Gantry gives it what a person sees. Hidden text is left out and only counted, sensitive data is blacked out, and passages that tell an AI what to do are pointed out.',
        ],
      },
      {
        id: 'see-it',
        heading: 'See what an assistant gets',
        steps: [
          {
            title: 'Open a file',
            body: 'Open a submission, select the file, and click the `Text` tab.',
            actionLabel: 'Open Submissions',
            actionTo: '/submissions',
          },
          {
            title: 'Read the lines above the text',
            body: '`Left out` and `Blacked out` say what the assistant does not get. `Not in the text` says what it cannot know, such as text in pictures. `Orders for an AI` are part of the text, because people see them too.',
          },
        ],
      },
      {
        id: 'connect',
        heading: 'Connect an assistant',
        paragraphs: [
          'Assistants that speak the Model Context Protocol use the tool `read_file_text` of `/api/v4/mcp`, with an API key that has `R`. It needs the SHA-256 of a file that Gantry has.',
          'Other programs send a file, or its `sha256`, to `POST /api/v4/text`. A file that is sent is not kept.',
        ],
        code: {
          label: 'The text of a file, only if it is marked OFFICIAL or lower',
          language: 'bash',
          content: `curl -sS -X POST "$GANTRY/api/v4/text" \\
  -H "Authorization: Bearer $GANTRY_APIKEY" \\
  -F "bin=@letter.docx" -F "highest=OFFICIAL"`,
        },
        callout: {
          tone: 'warn',
          title: 'Set the highest marking',
          body: 'With `highest`, Gantry refuses files that are marked higher than the assistant may process.',
        },
      },
    ],
  },
];
