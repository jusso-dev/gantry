import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'ai-models',
    group: 'How-to guides',
    title: 'Take in an AI model',
    summary:
      'Find out what a model can do before anybody opens it, and get its weights without the code that came with it.',
    sections: [
      {
        id: 'why',
        heading: 'Why a model is not just data',
        paragraphs: [
          'PyTorch saves models as Python pickles. A pickle is a small program: whoever opens the model runs what is in it, and the model works as promised all the same.',
          'Gantry reads models without running them, and converts the weights to safetensors, a format that cannot hold code.',
        ],
      },
      {
        id: 'convert',
        heading: 'Check and convert a model',
        steps: [
          {
            title: 'Upload the model',
            body: 'Open `Clean file`, drop the model on it, and click `Clean & rebuild`. Models are recognised by what is in them, whatever they are called.',
            actionLabel: 'Open Clean file',
            actionTo: '/clean',
          },
          {
            title: 'Read what was found',
            body: '`MODEL-PICKLE` names what the model would have run. `MODEL-REBUILT` says how many tensors were converted.',
          },
          {
            title: 'Download the result',
            body: 'The new file ends in `.safetensors`. Load it with `safetensors.torch.load_file`. The names of the weights are those that `model.state_dict()` has.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'To see more about a model',
          body: 'Submit it instead. The analysis has a table with its format, name, licence, and size, and the findings `MDL-1` to `MDL-4`.',
        },
      },
      {
        id: 'findings',
        heading: 'What the findings mean',
        table: {
          headers: ['Finding', 'Score', 'Meaning'],
          rows: [
            { cells: ['`MDL-1`', '1000', 'Opening the model runs commands, opens files, or talks to the network.'] },
            { cells: ['`MDL-2`', '300', 'It needs code that is not known to be harmless. Whole models that were saved with `torch.save(model)` do.'] },
            { cells: ['`MDL-3`', '500', 'Its chat template waits for words that people write, or tells the model to ignore its instructions.'] },
            { cells: ['`MDL-4`', '100', 'It is damaged, or has something in it that nothing describes.'] },
          ],
        },
        paragraphs: [
          'Gantry cannot tell whether a model answers wrongly on purpose. Nothing in a file shows what the weights were trained to do.',
        ],
      },
      {
        id: 'large',
        heading: 'Models over 100 MB',
        paragraphs: [
          'Check large models where they are, for example on the computer that writes the disk for a closed network. Only what is needed is read.',
        ],
        code: {
          label: 'Check every model in a folder, then convert one',
          language: 'bash',
          content: `gantry --check-model /models            # exits with 2 if it has warnings
gantry --convert-model /models/net.pt   # writes /models/net.safetensors`,
        },
      },
      {
        id: 'policy',
        heading: 'Decide what happens',
        paragraphs: [
          'Under `AI Models` in `Policies`, choose whether models that can run code are converted, blocked, or let through, whether manipulated chat templates are taken out, and whether notes on who made a model stay. `strict` blocks the first two, and takes out the notes.',
        ],
      },
    ],
  },
];
