import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // Policies (CDR policies)
  // ---------------------------------------------------------------------------
  {
    slug: 'console-policies',
    group: 'Console reference',
    title: 'Policies (CDR policies)',
    summary:
      'What cleaning takes out of a file, leaves in, or blocks: every rule, the settings for archives, the limits, and what the policies that come with Gantry do.',
    primaryAction: { label: 'Open Policies', to: '/manage/policies' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'A CDR policy says what cleaning takes out of a file, what it leaves in, and what gets a file blocked. Clean file, the profiles of the Gatekeeper, the web gateway, and the API use these policies. The page is in the group **Clean & transfer**.',
          'Others than administrators see all settings, but cannot change them. Every change is in the audit log.',
          'Three policies come with Gantry:',
        ],
        table: {
          headers: ['Policy', 'What it is for'],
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
        id: 'work-with-policies',
        heading: 'Work with policies',
        paragraphs: [
          '**Look at one.** Click its name. Hover over a name for its description. **Try it** opens Clean file with the policy, as it is saved.',
          '**Change one.** Choose an action for each rule, and click **Save policy**. Until then, it says **Not saved yet**. If you go to another policy without saving, Gantry asks first, but it does not if you leave the page. A change counts from the next file on.',
          '**Make one.** Click **New policy**, enter a **Name**, and choose under **Start with the settings of** which policy it starts as a copy of. Names have lower-case letters, digits, `-`, and `_`; anything else becomes `-`. Then change its rules.',
          '**Go back.** **Reset** gives a policy that came with Gantry its first settings again. **Delete** removes one of your own. Both ask first. A policy that a Gatekeeper profile still uses cannot be deleted; the message names the profiles.',
        ],
      },
      {
        id: 'what-the-actions-mean',
        heading: 'What the actions mean',
        table: {
          headers: ['Action', 'API', 'What happens'],
          rows: [
            { cells: ['**Allow**', '`allow`', 'It stays in the file, and the report says so'] },
            { cells: ['**Sanitise**', '`sanitise`', 'It is taken out or made harmless, and the file is built again'] },
            { cells: ['**Disallow**', '`disallow`', 'The whole file is blocked'] },
          ],
        },
      },
      {
        id: 'rules',
        heading: 'Rules',
        paragraphs: [
          'The last column has the settings that the policies come with: `default` / `strict` / `permissive`, with **a** for Allow, **s** for Sanitise, and **d** for Disallow.',
        ],
      },
      {
        id: 'pdf-documents',
        heading: 'PDF documents',
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**JavaScript**',
                '`pdf.javascript`',
                'Code that runs when somebody opens or uses the PDF',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Active actions**',
                '`pdf.actions`',
                'Things that a PDF does by itself, such as starting a program or sending a form',
                's / d / s',
              ],
            },
            { cells: ['**Forms**', '`pdf.acroform`', 'Fields to fill in, including the XFA kind', 's / s / s'] },
            { cells: ['**Attached files**', '`pdf.embedded_files`', 'Files inside the PDF', 's / d / s'] },
            {
              cells: [
                '**Links to the outside**',
                '`pdf.external_links`',
                'Links to web pages and to files on other computers',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Links inside the document**',
                '`pdf.internal_hyperlinks`',
                'Links from one page to another',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Pictures**',
                '`pdf.embedded_images`',
                'Pictures on the pages. Sanitise makes them anew.',
                'a / s / a',
              ],
            },
            {
              cells: [
                '**Digital signatures**',
                '`pdf.digital_signatures`',
                'A cleaned PDF is another file, so its signatures are no longer valid',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Extreme values**',
                '`pdf.value_outside_reasonable_limits`',
                'Numbers and nesting far beyond what real documents have, meant to crash a reader',
                's / d / s',
              ],
            },
            { cells: ['**Document details**', '`pdf.metadata`', 'Author, program, dates, and paths', 's / s / a'] },
          ],
        },
      },
      {
        id: 'microsoft-office',
        heading: 'Microsoft Office',
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**Macros**',
                '`ooxml.macros`',
                'VBA code, which can do anything that the user can',
                's / d / s',
              ],
            },
            { cells: ['**ActiveX controls**', '`ooxml.activex`', 'Small programs inside the document', 's / d / s'] },
            { cells: ['**Embedded files**', '`ooxml.embedded_files`', 'Other files inside the document', 's / d / s'] },
            {
              cells: [
                '**Outside links and templates**',
                '`ooxml.external_links`',
                'Links to web pages, and content or templates that are loaded from elsewhere',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Links inside the document**',
                '`ooxml.internal_hyperlinks`',
                'Links to bookmarks, slides, and sheets',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Data connections**',
                '`ooxml.dde`',
                'DDE, queries, and links to other workbooks. They can run commands.',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Fields that load content**',
                '`ooxml.field_codes`',
                'Fields that fetch pictures, text, or data when the document opens',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Pictures**',
                '`ooxml.embedded_images`',
                'Pictures in the document. Sanitise makes them anew.',
                'a / s / a',
              ],
            },
            {
              cells: [
                '**Embedded fonts**',
                '`ooxml.embedded_fonts`',
                'Damaged fonts can attack the program that shows them',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Comments**',
                '`ooxml.review_comments`',
                'What reviewers wrote, and who they are',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Tracked changes**',
                '`ooxml.tracked_changes`',
                'Text that was deleted or changed, and by whom',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Hidden sheets and data**',
                '`ooxml.hidden_data`',
                'Hidden sheets, slides, and data that nobody sees in the document',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Digital signatures**',
                '`ooxml.digital_signatures`',
                'A cleaned document is another file, so its signatures are no longer valid',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Document details**',
                '`ooxml.metadata`',
                'Author, company, dates, and versions',
                's / s / a',
              ],
            },
          ],
        },
      },
      {
        id: 'html-and-svg',
        heading: 'HTML and SVG',
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**Scripts**',
                '`html_svg.scripts`',
                'Code that runs when the page or picture is shown',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Embedded pages and objects**',
                '`html_svg.embedded_objects`',
                'Frames and objects that load other content',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Event handlers**',
                '`html_svg.event_handlers`',
                'Code that runs on a click, or as soon as the page loads',
                's / s / s',
              ],
            },
            {
              cells: [
                '**Outside addresses**',
                '`html_svg.external_uris`',
                'Links and content from elsewhere, and links that run code',
                's / s / s',
              ],
            },
            {
              cells: [
                '**XML entities**',
                '`html_svg.xml_entities`',
                'Definitions that can read files of the server, or grow until it runs out of memory',
                's / d / s',
              ],
            },
          ],
        },
      },
      {
        id: 'pictures',
        heading: 'Pictures',
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**Picture details**',
                '`images.metadata`',
                'Where, when, and with which camera a picture was taken, and notes in it',
                's / s / a',
              ],
            },
            {
              cells: [
                '**Data after the end**',
                '`images.trailing_data`',
                'Anything that follows the picture in the file, a place to hide a second file',
                's / d / s',
              ],
            },
            {
              cells: [
                '**QR codes**',
                '`images.qr_codes`',
                'In pictures, PDFs, and Office documents. Sanitise paints over them.',
                'a / s / a',
              ],
            },
          ],
        },
      },
      {
        id: 'text-and-labels',
        heading: 'Text and labels',
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**Hidden instructions for an AI**',
                '`text.hidden_ai_instructions`',
                'White, tiny, or invisible text that tells an AI what to do. Sanitise takes it out, and blocks the file if that is not possible. Other hidden text stays.',
                's / d / a',
              ],
            },
            {
              cells: [
                '**Security labels**',
                '`text.security_labels`',
                'Labels of Microsoft Purview and STANAG 4774. Allow keeps them, so that other systems still know how to handle the file. See Security labels.',
                'a / a / a',
              ],
            },
          ],
        },
      },
      {
        id: 'ai-models',
        heading: 'AI models',
        paragraphs: ['See AI models.'],
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**Models that can run code**',
                '`model.pickles`',
                'PyTorch models and other Python pickles. Sanitise makes safetensors of the weights, and blocks the file if that is not possible.',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Manipulated chat templates**',
                '`model.chat_templates`',
                'Templates that run code, wait for certain words, or tell the model to work against its user',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Notes in models**',
                '`model.metadata`',
                'Who made the model, from what, and how it was trained',
                'a / s / a',
              ],
            },
          ],
        },
      },
      {
        id: 'video-sound-and-phone-pictures',
        heading: 'Video, sound, and phone pictures',
        paragraphs: ['The picture and the sound stay as they are. See Video, sound, and pictures of phones.'],
        table: {
          headers: ['Rule', 'Field', 'What it is about', 'd / s / p'],
          rows: [
            {
              cells: [
                '**Notes on recordings**',
                '`media.metadata`',
                'Where and when something was recorded, with which device, by whom, and its title',
                's / s / s',
              ],
            },
            {
              cells: [
                '**Other tracks**',
                '`media.other_tracks`',
                'Subtitles, chapters, places, and time codes. Many players do not show them.',
                's / s / s',
              ],
            },
          ],
        },
      },
      {
        id: 'archives-zip',
        heading: 'Archives (ZIP)',
        paragraphs: ['The values are the same in all three policies, unless the table says otherwise.'],
        table: {
          headers: ['Setting', 'Field', 'What it does', 'At first'],
          rows: [
            {
              cells: [
                '**Clean files in archives**',
                '`archive.recursive`',
                'Every file in an archive is cleaned with this policy, and a new ZIP is made of them',
                'On',
              ],
            },
            { cells: ['**Archives in archives**', '`archive.max_depth`', 'How deep Gantry looks (1 to 16)', '3'] },
            {
              cells: [
                '**Most files in an archive**',
                '`archive.max_files`',
                'An archive with more is not cleaned (1 to 5,000)',
                '64',
              ],
            },
            {
              cells: [
                '**Largest size when unpacked (MB)**',
                '`archive.max_uncompressed_bytes`',
                'All files of an archive together (1 to 4,096)',
                '500',
              ],
            },
            {
              cells: [
                '**Most archives inside**',
                '`archive.max_nested_archives`',
                'Counted at every depth (1 to 1,000)',
                '50',
              ],
            },
            {
              cells: [
                '**Programs**',
                '`archive.executables`',
                'Programs, scripts, and installers in an archive',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Unsafe paths**',
                '`archive.unsafe_entry_paths`',
                'Names that would write a file outside the folder that it is unpacked to',
                's / d / s',
              ],
            },
            {
              cells: [
                '**Files that are not allowed**',
                '`archive.on_disallowed_member`',
                'What happens to an archive with a file in it that is not allowed: **Take the file out** (`sanitise`), **Block the archive** (`disallow`), or **Leave the file as it is** (`allow`)',
                'Take out, in `strict` block',
              ],
            },
            {
              cells: [
                '**List of files**',
                '`archive.write_manifest`',
                'The new archive has a `manifest.json` that says what happened to each file',
                'On',
              ],
            },
            {
              cells: [
                '**Notes in place of files**',
                '`archive.write_placeholders`',
                'A text file takes the place of each file that was taken out, and says why',
                'On',
              ],
            },
          ],
        },
      },
      {
        id: 'limits',
        heading: 'Limits',
        paragraphs: ['A number that is out of range is corrected when you leave the field.'],
        callout: {
          tone: 'info',
          title: 'Malware scan of the web gateway',
          body: '**Scan ICAP traffic for malware** (`sys.icap_malware_scan`) is on. Turn it off only if another product scans this traffic. Files are still cleaned, and transfers, email, and connectors are always scanned.',
        },
        table: {
          headers: ['Setting', 'Field', 'What it does', 'At first'],
          rows: [
            {
              cells: [
                '**Largest file (MB)**',
                '`sys.max_input_bytes`',
                'Larger files are not cleaned (1 to 2,048). The outcome is **Blocked by the policy**, with the code `SYS-TOOLARGE`. 100 stands for what --max-file-mib allows.',
                '100',
              ],
              actionLabel: '--max-file-mib',
              actionTo: '/docs/configuration',
            },
            {
              cells: [
                '**Largest part of a file (MB)**',
                '`sys.max_stream_bytes`',
                'Of one picture, page, or sheet, once unpacked (1 to 2,048)',
                '50',
              ],
            },
            {
              cells: [
                '**Most objects in a file**',
                '`sys.max_object_count`',
                'Objects in a PDF, or elements in an Office file (10 to 5,000,000)',
                '100,000',
              ],
            },
            {
              cells: [
                '**Largest growth when unpacked**',
                '`sys.max_expansion_ratio`',
                'How many times larger something may get. This stops zip bombs (1 to 10,000).',
                '100',
              ],
            },
            {
              cells: [
                '**Most seconds for a file**',
                '`sys.timeout_secs`',
                'Cleaning that takes longer is stopped, and the file is blocked (1 to 600)',
                '30',
              ],
            },
          ],
        },
      },
      {
        id: 'codes-in-the-reports',
        heading: 'Codes in the reports',
        paragraphs: [
          'Every kind of finding has a number and a code that never change, such as `#1001` and `PDF-JS`, so that you can use them in rules of your SIEM. **All codes** lists them, with a search field and a filter for the category.',
        ],
        table: {
          headers: ['Numbers', 'About'],
          rows: [
            { cells: ['1001 to 1013', 'PDF'] },
            { cells: ['2001 to 2017', 'Office'] },
            { cells: ['3001 to 3005', 'HTML and SVG'] },
            { cells: ['4001 to 4004', 'Pictures'] },
            { cells: ['5001 to 5006', 'Archives'] },
            { cells: ['6001 to 6013', 'Email, CSV, RTF, OpenDocument, and watermarks'] },
            { cells: ['9001 to 9006', 'Limits, and kinds of files that cannot be cleaned'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/cdr/policy`, `/{name}`, `GET /api/v4/cdr/catalogue`: any signed-in user',
          '`PUT`, `DELETE /api/v4/cdr/policy/{name}`, `POST /api/v4/cdr/policy/{name}/reset`: administrators. Fields that a request leaves out keep their value, and numbers that are out of range are corrected without a message.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Services
  // ---------------------------------------------------------------------------
  {
    slug: 'console-services',
    group: 'Console reference',
    title: 'Services',
    summary:
      'The scanners and tools that look at a submission: what each one does, and how to turn it on or off or change its settings.',
    primaryAction: { label: 'Open Services', to: '/manage/services' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'The scanners and tools that look at a submission, in the order in which a file goes through them. See what each one does, how often it ran and failed, and turn it on or off. The page is **Detection → Services**.',
          'A service that needs an engine or an account of yours says **Not set up** instead, which leads to System status. There, **Not set up** has the settings that it needs.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            {
              cells: [
                '**Name**',
                '**Does not answer** below it means that the engine behind the service cannot be reached',
              ],
            },
            { cells: ['**What it does**', ''] },
            { cells: ['**Runs**', 'And how many **failed**, if there are any'] },
            {
              cells: [
                'Settings',
                'For administrators, a switch and **Configure**. Others see **Off** for a service that is off.',
              ],
            },
          ],
        },
      },
      {
        id: 'the-services',
        heading: 'The services',
        paragraphs: [
          'External workers that you attach are in the same table. The detection reference has every service with its findings and scores.',
        ],
        table: {
          headers: ['When', 'Service', 'What it does'],
          rows: [
            {
              cells: [
                '**First: known files**',
                '`SafelistBadlist`',
                'Checks the hash of a file against the safelist and the badlist',
              ],
            },
            {
              cells: [
                '**Then: what is inside**',
                '`Extract`',
                'Opens archives, disk images, emails, and PDF attachments. What is inside goes through the same checks.',
              ],
            },
            {
              cells: [
                '**Then: analysis**',
                '`BinaryInspector`',
                'Looks inside Windows, Linux, and macOS programs for packing, strange sections, and suspicious calls',
              ],
            },
            { cells: ['', '`Characterize`', 'Says what a file really is, and whether that fits its name'] },
            { cells: ['', '`ClamAV`', 'Scans files with your ClamAV server'] },
            { cells: ['', '`FrankenStrings`', 'Finds addresses, paths, and hidden commands in the text of a file'] },
            {
              cells: [
                '',
                '`HiddenTextAnalyzer`',
                'Finds text that nobody sees, and instructions for an AI that reads the file',
              ],
            },
            {
              cells: [
                '',
                '`IcapMultiAv`',
                'Scans files with antivirus products that speak ICAP, such as Sophos, ESET, Symantec, Trellix, and Trend Micro',
              ],
            },
            { cells: ['', '`MetaDefenderCore`', 'Scans files with your own OPSWAT MetaDefender Core'] },
            { cells: ['', '`MicrosoftDefender`', 'Scans files with Microsoft Defender on this server'] },
            {
              cells: [
                '',
                '`ModelInspector`',
                'Says what an AI model is, and finds those that run code when they are opened, or that work against their users',
              ],
            },
            {
              cells: [
                '',
                '`ProactiveDlp`',
                'Finds keys and tokens, card and account numbers, government IDs, and personal data',
              ],
            },
            { cells: ['', '`QrCodeReader`', 'Reads QR codes, and reports where they lead'] },
            {
              cells: [
                '',
                '`ScriptDocAnalyzer`',
                'Finds macros, scripts, and other active content in documents, PDFs, shortcuts, web pages, and scripts',
              ],
            },
            { cells: ['', '`VulnSbom`', 'Lists the software in a file, and its known vulnerabilities'] },
            {
              cells: ['', '`YaraScanner`', 'Checks files against the signatures on the Signatures page'],
              actionLabel: 'Signatures',
              actionTo: '/docs/console-signatures',
            },
            {
              cells: [
                '**Then: deeper analysis and outside services**',
                '`CapeSandbox`',
                'Runs files in your CAPEv2 sandbox, and reports what they did',
              ],
            },
            { cells: ['', '`MetaDefender`', 'Looks up the hash of a file in OPSWAT MetaDefender Cloud'] },
            {
              cells: [
                '',
                '`MicrosoftDefenderCloud`',
                'Looks up the hash of a file in Microsoft Defender for Endpoint',
              ],
            },
            { cells: ['', '`VirusTotal`', 'Looks up the hash of a file in VirusTotal'] },
            {
              cells: [
                '**Last: results**',
                '`CdrSanitizer`',
                'Makes a clean copy of documents, pictures, video, sound, emails, AI models, and archives',
              ],
            },
          ],
        },
      },
      {
        id: 'turn-a-service-on-or-off',
        heading: 'Turn a service on or off',
        paragraphs: [
          'Use the switch at the end of its row. It counts at once, without a question. A service that is off never runs, also if somebody picks it on Submit.',
        ],
      },
      {
        id: 'change-the-settings-of-a-service',
        heading: 'Change the settings of a service',
        paragraphs: ['Each change is in the audit log, with the values before and after.'],
        callout: {
          tone: 'warn',
          title: 'Check a pattern before you save it',
          body: 'Check a pattern before you save it: one with a mistake is not refused. With a mistake in **Kinds of files to look at (pattern)**, the service gets no files at all.',
        },
        steps: [
          { title: 'Click Configure', body: '' },
          { title: 'Change what you need', body: 'See the table below.' },
          { title: 'Click Save changes', body: '' },
        ],
        table: {
          headers: ['Field', 'What it does'],
          rows: [
            { cells: ['**Timeout (seconds)**', 'How long the service may take for one file'] },
            { cells: ['**Kinds of files to look at (pattern)**', 'The file types that it gets, such as `document/.*`. `.*` is all.'] },
            { cells: ['**Kinds of files to leave out (pattern)**', 'File types that it does not get'] },
            {
              cells: [
                '**Settings (JSON)**',
                'Settings of the service itself, such as `{ "addr": "clamav.internal:3310" }` for ClamAV. They replace all that were there. Addresses that Gantry must not connect to are refused.',
              ],
            },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/service/all`: any signed-in user. Only administrators see `config`.',
          '`PUT /api/v4/service/{name}`: administrators. It also takes `disable_cache`, `default_result_classification`, `description`, `category`, `stage`, and `submission_params`.',
          '`GET /api/v4/av/health`: whether the engines answer',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Signatures
  // ---------------------------------------------------------------------------
  {
    slug: 'console-signatures',
    group: 'Console reference',
    title: 'Signatures (YARA)',
    summary:
      'The YARA rules that Gantry checks files with: add one, try it on stored files, and turn it on or off.',
    primaryAction: { label: 'Open Signatures', to: '/manage/signatures' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'The YARA rules that Gantry checks files with, those that came with it and your own. The page is **Detection → Signatures**.',
          'The page shows the newest 100. The filter finds words anywhere in a rule, and queries such as `status:NOISY` or `source:custom` (see Search).',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Rule**', 'The name and the description'] },
            {
              cells: [
                '**Status**',
                '**Deployed** rules are used. **Noisy** and **Disabled** ones are kept, but not used.',
              ],
            },
            { cells: ['**Source**', '**Built-in** for those that came with Gantry'] },
            {
              cells: [
                '**Hits**',
                'How often the rule matched. Results that were reused do not count, and neither do files that are marked higher than the rule.',
              ],
            },
            { cells: ['**Modified**', 'When it was last changed'] },
          ],
        },
      },
      {
        id: 'add-a-rule',
        heading: 'Add a rule',
        paragraphs: [
          'A rule with a mistake is refused, and the message says where. So is one that needs something Gantry does not have, such as the `pe` module.',
          'Files that were analysed before are not looked at again. Use Hunt for those, or submit a file again with **Scan again, even if the result is known**.',
        ],
        steps: [
          { title: 'Click New signature, and enter a Name', body: 'The **Description** says what the rule finds.' },
          { title: 'Paste the rule into YARA rule', body: 'One signature can have up to 64 rules.' },
          {
            title: 'Click Try on stored files to see what it would have found among the files that Gantry has',
            body: 'That opens Hunt, and nothing you entered is lost.',
            actionLabel: 'Hunt',
            actionTo: '/docs/hunt',
          },
          { title: 'Choose the Status', body: '**Deployed** uses the rule from the next file on.' },
          { title: 'Click Save signature', body: '' },
        ],
      },
      {
        id: 'change-or-delete-a-rule',
        heading: 'Change or delete a rule',
        bullets: [
          'Choose another **Status** in the row. It counts at once.',
          'The crosshair tries the rule on stored files, the pencil opens it, and the bin deletes it after a question.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/signature`, `/{id}`: any signed-in user, within their clearance',
          '`POST /api/v4/signature`, `PUT`, `DELETE /api/v4/signature/{id}`, `PUT /api/v4/signature/change_status/{id}/{status}`: administrators',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Heuristics
  // ---------------------------------------------------------------------------
  {
    slug: 'console-heuristics',
    group: 'Console reference',
    title: 'Heuristics',
    summary:
      'The read-only Detection heuristics catalogue: each scoring rule\'s ID, service, score, cap, ATT&CK mappings and hit count, and how the filter behaves.',
    primaryAction: { label: 'Open Heuristics', to: '/manage/heuristics' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Open Detection → Heuristics (`/manage/heuristics`). **Detection heuristics** is a read-only catalogue of the scoring rules analysis services can raise. Services register their heuristics when they register, so the list reflects the installed services.',
          'Any signed-in user can view it; records are filtered to the user\'s clearance. There are no create, edit or delete controls, and the API has no write endpoints for heuristics. To change how a file scores, use Signatures, Badlist/Safelist or service configuration instead.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        paragraphs: [
          'Header **Detection heuristics**, a **Refresh** button and a filter (placeholder `ID, name, service, or ATT&CK technique`). The table shows at most 200 rows in heuristic ID order, with no paging or sort control.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**ID**', '`heur_id`'] },
            { cells: ['**Name**', 'Name, with the description below.'] },
            { cells: ['**Service**', '`service_name`, or the part of the ID before the first `.`'] },
            { cells: ['**Score**', 'The score, followed by `to {max_score}` if there is a higher cap on the total that this heuristic can contribute.'] },
            { cells: ['**ATT&CK**', 'ATT&CK technique IDs, separated by commas.'] },
            { cells: ['**Hits**', '`stats.count`, or `0`.'] },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['**Refresh**', '—', '`GET /api/v4/heuristic/?query=<filter>&rows=200`. Failure: `Failed to load heuristics` or the server message.'] },
            {
              cells: [
                'Filter',
                'Empty',
                'Each keystroke reloads from the server with the text as a Lucene query, then the browser keeps only rows whose ID, name, service, description or ATT&CK ID contains the text (ignoring case). Bad Lucene syntax shows an error toast.',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Use plain text only in this filter',
          body: 'Field queries such as `score:>=500` or `service:YaraScanner` return results from the server but are then hidden by the browser filter, because that literal text does not appear in any row. For field queries, use Search → Heuristics.',
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Look up what a heuristic means',
            body: 'Type part of its ID (for example `YARA`), service name or description, then read **Name** and **Score**. No matches: "No heuristic matches."',
            actionLabel: 'Open Heuristics',
            actionTo: '/manage/heuristics',
          },
          {
            title: 'Find heuristics for an ATT&CK technique',
            body: 'Type the technique ID, for example `T1059`. Rows whose **ATT&CK** column contains it are shown.',
          },
          {
            title: 'See which heuristics fire most',
            body: 'Scan the **Hits** column. There is no sort control, and hit count is not sortable through the API either (`sort=` accepts only `heur_id`, `service_name`, `name`, `score` and `classification`).',
          },
          {
            title: 'Run a field query instead',
            body: 'Open Search, choose the Heuristics index and use queries such as `score:>=500`.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States and API',
        table: {
          headers: ['State', 'What you see'],
          rows: [
            { cells: ['Loading', '**Refresh** icon spins.'] },
            { cells: ['Empty', '"No heuristic matches."'] },
            { cells: ['Error', 'Toast with the message or `Failed to load heuristics`.'] },
            { cells: ['Out-of-clearance rows', 'Left out; no error.'] },
          ],
        },
        bullets: [
          '`GET /api/v4/heuristic/`: list (any signed-in user; `query`/`q`, `offset`, `rows` default 100 and maximum 500, `sort`).',
          '`GET /api/v4/heuristic/{id}/`: one heuristic (any signed-in user cleared for it).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Workflows
  // ---------------------------------------------------------------------------
  {
    slug: 'console-workflows',
    group: 'Console reference',
    title: 'Workflows',
    summary:
      'Set the status, priority, or labels of new alerts that match a query by itself.',
    primaryAction: { label: 'Open Workflows', to: '/manage/workflows' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'A workflow sets the status, priority, or labels of new alerts that match a query, so that nobody has to do it by hand. The page is **Detection → Workflows**.',
          'The table has the query of each workflow, what it does, how many alerts it changed (**Hits**), and when it last did. **Paused** means that it is off.',
        ],
      },
      {
        id: 'make-a-workflow',
        heading: 'Make a workflow',
        callout: {
          tone: 'warn',
          title: 'Change what the form has at first',
          body: 'Change what the form has at first. Saved as it is, the workflow marks every alert with a score of 500 or more as malicious.',
        },
        steps: [
          { title: 'Click Create workflow, and enter a Name', body: '' },
          {
            title: 'Enter the Query for alerts, such as labels:PHISHING AND score:>=100',
            body: 'Search has the fields of alerts. Try the query on Alerts first.',
            actionLabel: 'Search',
            actionTo: '/docs/console-search',
          },
          { title: 'Enter Labels to add, separated by commas', body: 'They are stored in upper case.' },
          { title: 'Choose the Priority and the Status, or No change', body: '' },
          { title: 'Click Save workflow', body: 'It counts for new alerts from then on.' },
        ],
      },
      {
        id: 'use-it-on-alerts-that-exist-already',
        heading: 'Use it on alerts that exist already',
        paragraphs: [
          '**Run on existing alerts** does so at once, without a question, also if the workflow is paused. The message says how many alerts matched, and how many were changed.',
        ],
      },
      {
        id: 'change-pause-or-delete-a-workflow',
        heading: 'Change, pause, or delete a workflow',
        bullets: [
          'The pencil opens it. Untick **Workflow enabled for incoming alerts** to pause it.',
          'The bin asks first. What the workflow changed stays.',
        ],
      },
      {
        id: 'what-a-workflow-does-not-do',
        heading: 'What a workflow does not do',
        paragraphs: ['What it changed is in the **History** of the alert, with the name of the workflow.'],
        bullets: [
          'It never takes labels away.',
          'It sets the priority only if nobody and no other workflow has set one.',
          'It does not change a status that is **To assess**, **Malicious**, or **Not malicious** already. It can change **Triaged**.',
          'If several match, those that set **Malicious** come first, then **Not malicious**, **To assess**, and **Triaged**.',
          'It does nothing if whoever made it was deactivated, or does not have the clearance for the alert. If somebody loses a role or some of their clearance, their workflows are paused.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/workflow`, `/{id}`: any signed-in user, within their clearance',
          '`POST /api/v4/workflow`, `PUT`, `DELETE /api/v4/workflow/{id}`, `POST /api/v4/workflow/{id}/run`: administrators',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Badlist and Safelist
  // ---------------------------------------------------------------------------
  {
    slug: 'console-lists',
    group: 'Console reference',
    title: 'Badlist and Safelist',
    summary:
      'Hashes and tags that are always malicious, or always safe: what an entry does, and how to add, turn off, and remove one.',
    primaryAction: { label: 'Open Badlist', to: '/manage/badlist' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'A file with a hash on the **Badlist** is malicious, and one on the **Safelist** is safe, whatever the scanners say. Both pages are under **Detection** and work the same.',
          'If a file is on both lists, the badlist wins.',
          'Entries also come from threat feeds and from the page of a submission. When a hash gets on the badlist, Look back says whether such a file went out before.',
        ],
        table: {
          headers: ['Entry', 'On the badlist', 'On the safelist'],
          rows: [
            {
              cells: [
                'Hash of a file',
                'The score goes up by 1,000, so the file is **Critical**',
                'The score goes down by 1,000, and the file is not looked at further, unless somebody ticks **Scan files on the safelist too**',
              ],
            },
            {
              cells: [
                'Tag, such as a domain',
                'Counts as a hit wherever a service finds it',
                'Findings that only have such tags do not count',
              ],
            },
          ],
        },
      },
      {
        id: 'add-an-entry',
        heading: 'Add an entry',
        paragraphs: [
          'If the entry exists already, your reason is added to it, and it is turned on again.',
          'An entry counts for files that are analysed from then on. For an earlier file, submit it again with **Scan again, even if the result is known**.',
        ],
        steps: [
          { title: 'Click Add entry', body: '' },
          {
            title: 'On the tab File hash, paste a SHA-256, SHA-1, or MD5',
            body: 'Check it: Gantry does not notice if a digit is missing.',
          },
          {
            title: 'For something else, choose IOC tag, and enter the Kind of tag (such as network.static.domain, network.static.ip, or network.static.uri) and the Value',
            body: 'The kind has to be spelled as the services write it.',
          },
          { title: 'Enter a Reason, such as a case number', body: '' },
          { title: 'Click Add to Badlist or Add to Safelist', body: '' },
        ],
      },
      {
        id: 'turn-off-or-remove-an-entry',
        heading: 'Turn off or remove an entry',
        paragraphs: [
          'The switch turns an entry off and keeps it. The bin removes it after a question.',
          'The page shows the newest 100 entries, and the filter only looks at those. For older ones, use Search.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/badlist`, `/{id}`: any signed-in user, within their clearance',
          '`POST /api/v4/badlist`, `PUT /api/v4/badlist/enable/{id}`, `DELETE /api/v4/badlist/{id}`: administrators',
          'The same with `safelist`',
        ],
      },
    ],
  },
];
