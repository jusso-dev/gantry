# Policies (CDR policies)

> Route: `/manage/policies` (optional `?policy=<name>`) · Source: `frontend/src/pages/PoliciesPage.tsx`, `crates/gantry-server/src/routes/cdr.rs`, `crates/gantry-models/src/cdr.rs` · Access: any signed-in user can look; only administrators can change policies

![CDR policies page](../../assets/screenshots/07-cdr-policies.png)

## Purpose and access

A CDR policy says what cleaning takes out of a file, what it leaves in, and what gets a file blocked. [Clean file](clean-file.md), the profiles of the [Gatekeeper](gatekeeper.md), the web gateway, and the API use these policies. The page is in the group **Clean & transfer**.

Others than administrators see all settings, but cannot change them. Every change is in the audit log.

Three policies come with Gantry:

| Policy | What it is for |
| --- | --- |
| `default` | Takes out active content and hidden details, and keeps the pictures and the text |
| `strict` | Blocks files with macros, scripts, or other active content instead of cleaning them |
| `permissive` | Keeps links, pictures, and document details, and takes out macros and scripts |

## Work with policies

**Look at one.** Click its name. Hover over a name for its description. **Try it** opens [Clean file](clean-file.md) with the policy, as it is saved.

**Change one.** Choose an action for each rule, and click **Save policy**. Until then, it says **Not saved yet**. If you go to another policy without saving, Gantry asks first, but it does not if you leave the page. A change counts from the next file on.

**Make one.** Click **New policy**, enter a **Name**, and choose under **Start with the settings of** which policy it starts as a copy of. Names have lower-case letters, digits, `-`, and `_`; anything else becomes `-`. Then change its rules.

**Go back.** **Reset** gives a policy that came with Gantry its first settings again. **Delete** removes one of your own. Both ask first. A policy that a Gatekeeper profile still uses cannot be deleted; the message names the profiles.

## What the actions mean

| Action | API | What happens |
| --- | --- | --- |
| **Allow** | `allow` | It stays in the file, and the report says so |
| **Sanitise** | `sanitise` | It is taken out or made harmless, and the file is built again |
| **Disallow** | `disallow` | The whole file is blocked |

## Rules

The last column has the settings that the policies come with: `default` / `strict` / `permissive`, with **a** for Allow, **s** for Sanitise, and **d** for Disallow.

### PDF documents

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **JavaScript** | `pdf.javascript` | Code that runs when somebody opens or uses the PDF | s / d / s |
| **Active actions** | `pdf.actions` | Things that a PDF does by itself, such as starting a program or sending a form | s / d / s |
| **Forms** | `pdf.acroform` | Fields to fill in, including the XFA kind | s / s / s |
| **Attached files** | `pdf.embedded_files` | Files inside the PDF | s / d / s |
| **Links to the outside** | `pdf.external_links` | Links to web pages and to files on other computers | s / s / a |
| **Links inside the document** | `pdf.internal_hyperlinks` | Links from one page to another | s / s / a |
| **Pictures** | `pdf.embedded_images` | Pictures on the pages. Sanitise makes them anew. | a / s / a |
| **Digital signatures** | `pdf.digital_signatures` | A cleaned PDF is another file, so its signatures are no longer valid | s / s / a |
| **Extreme values** | `pdf.value_outside_reasonable_limits` | Numbers and nesting far beyond what real documents have, meant to crash a reader | s / d / s |
| **Document details** | `pdf.metadata` | Author, program, dates, and paths | s / s / a |

### Microsoft Office

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **Macros** | `ooxml.macros` | VBA code, which can do anything that the user can | s / d / s |
| **ActiveX controls** | `ooxml.activex` | Small programs inside the document | s / d / s |
| **Embedded files** | `ooxml.embedded_files` | Other files inside the document | s / d / s |
| **Outside links and templates** | `ooxml.external_links` | Links to web pages, and content or templates that are loaded from elsewhere | s / s / a |
| **Links inside the document** | `ooxml.internal_hyperlinks` | Links to bookmarks, slides, and sheets | s / s / a |
| **Data connections** | `ooxml.dde` | DDE, queries, and links to other workbooks. They can run commands. | s / d / s |
| **Fields that load content** | `ooxml.field_codes` | Fields that fetch pictures, text, or data when the document opens | s / s / a |
| **Pictures** | `ooxml.embedded_images` | Pictures in the document. Sanitise makes them anew. | a / s / a |
| **Embedded fonts** | `ooxml.embedded_fonts` | Damaged fonts can attack the program that shows them | s / s / a |
| **Comments** | `ooxml.review_comments` | What reviewers wrote, and who they are | s / s / a |
| **Tracked changes** | `ooxml.tracked_changes` | Text that was deleted or changed, and by whom | s / s / a |
| **Hidden sheets and data** | `ooxml.hidden_data` | Hidden sheets, slides, and data that nobody sees in the document | s / s / a |
| **Digital signatures** | `ooxml.digital_signatures` | A cleaned document is another file, so its signatures are no longer valid | s / s / a |
| **Document details** | `ooxml.metadata` | Author, company, dates, and versions | s / s / a |

### HTML and SVG

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **Scripts** | `html_svg.scripts` | Code that runs when the page or picture is shown | s / d / s |
| **Embedded pages and objects** | `html_svg.embedded_objects` | Frames and objects that load other content | s / d / s |
| **Event handlers** | `html_svg.event_handlers` | Code that runs on a click, or as soon as the page loads | s / s / s |
| **Outside addresses** | `html_svg.external_uris` | Links and content from elsewhere, and links that run code | s / s / s |
| **XML entities** | `html_svg.xml_entities` | Definitions that can read files of the server, or grow until it runs out of memory | s / d / s |

### Pictures

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **Picture details** | `images.metadata` | Where, when, and with which camera a picture was taken, and notes in it | s / s / a |
| **Data after the end** | `images.trailing_data` | Anything that follows the picture in the file, a place to hide a second file | s / d / s |
| **QR codes** | `images.qr_codes` | In pictures, PDFs, and Office documents. Sanitise paints over them. | a / s / a |

### Text and labels

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **Hidden instructions for an AI** | `text.hidden_ai_instructions` | White, tiny, or invisible text that tells an AI what to do. Sanitise takes it out, and blocks the file if that is not possible. Other hidden text stays. | s / d / a |
| **Security labels** | `text.security_labels` | Labels of Microsoft Purview and STANAG 4774. Allow keeps them, so that other systems still know how to handle the file. See [Security labels](../../SECURITY_LABELS.md). | a / a / a |

### AI models

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **Models that can run code** | `model.pickles` | PyTorch models and other Python pickles. Sanitise makes safetensors of the weights, and blocks the file if that is not possible. | s / d / s |
| **Manipulated chat templates** | `model.chat_templates` | Templates that run code, wait for certain words, or tell the model to work against its user | s / d / s |
| **Notes in models** | `model.metadata` | Who made the model, from what, and how it was trained | a / s / a |

See [AI models](../../AI_MODELS.md).

### Video, sound, and phone pictures

| Rule | Field | What it is about | d / s / p |
| --- | --- | --- | --- |
| **Notes on recordings** | `media.metadata` | Where and when something was recorded, with which device, by whom, and its title | s / s / s |
| **Other tracks** | `media.other_tracks` | Subtitles, chapters, places, and time codes. Many players do not show them. | s / s / s |

The picture and the sound stay as they are. See [Video, sound, and pictures of phones](../../RECORDINGS.md).

### Archives (ZIP)

The values are the same in all three policies, unless the table says otherwise.

| Setting | Field | What it does | At first |
| --- | --- | --- | --- |
| **Clean files in archives** | `archive.recursive` | Every file in an archive is cleaned with this policy, and a new ZIP is made of them | On |
| **Archives in archives** | `archive.max_depth` | How deep Gantry looks (1 to 16) | 3 |
| **Most files in an archive** | `archive.max_files` | An archive with more is not cleaned (1 to 5,000) | 64 |
| **Largest size when unpacked (MB)** | `archive.max_uncompressed_bytes` | All files of an archive together (1 to 4,096) | 500 |
| **Most archives inside** | `archive.max_nested_archives` | Counted at every depth (1 to 1,000) | 50 |
| **Programs** | `archive.executables` | Programs, scripts, and installers in an archive | s / d / s |
| **Unsafe paths** | `archive.unsafe_entry_paths` | Names that would write a file outside the folder that it is unpacked to | s / d / s |
| **Files that are not allowed** | `archive.on_disallowed_member` | What happens to an archive with a file in it that is not allowed: **Take the file out** (`sanitise`), **Block the archive** (`disallow`), or **Leave the file as it is** (`allow`) | Take out, in `strict` block |
| **List of files** | `archive.write_manifest` | The new archive has a `manifest.json` that says what happened to each file | On |
| **Notes in place of files** | `archive.write_placeholders` | A text file takes the place of each file that was taken out, and says why | On |

### Limits

| Setting | Field | What it does | At first |
| --- | --- | --- | --- |
| **Largest file (MB)** | `sys.max_input_bytes` | Larger files are not cleaned (1 to 2,048). The outcome is **Blocked by the policy**, with the code `SYS-TOOLARGE`. 100 stands for what [`--max-file-mib`](../CONFIGURATION.md) allows. | 100 |
| **Largest part of a file (MB)** | `sys.max_stream_bytes` | Of one picture, page, or sheet, once unpacked (1 to 2,048) | 50 |
| **Most objects in a file** | `sys.max_object_count` | Objects in a PDF, or elements in an Office file (10 to 5,000,000) | 100,000 |
| **Largest growth when unpacked** | `sys.max_expansion_ratio` | How many times larger something may get. This stops zip bombs (1 to 10,000). | 100 |
| **Most seconds for a file** | `sys.timeout_secs` | Cleaning that takes longer is stopped, and the file is blocked (1 to 600). While this is 30, a file gets one more second for each MB | 30 |

**Scan ICAP traffic for malware** (`sys.icap_malware_scan`) is on. Turn it off only if another product scans this traffic. Files are still cleaned, and transfers, email, and connectors are always scanned.

A number that is out of range is corrected when you leave the field.

## Codes in the reports

Every kind of finding has a number and a code that never change, such as `#1001` and `PDF-JS`, so that you can use them in rules of your SIEM. **All codes** lists them, with a search field and a filter for the category.

| Numbers | About |
| --- | --- |
| 1001 to 1013 | PDF |
| 2001 to 2017 | Office |
| 3001 to 3005 | HTML and SVG |
| 4001 to 4004 | Pictures |
| 5001 to 5006 | Archives |
| 6001 to 6013 | Email, CSV, RTF, OpenDocument, and watermarks |
| 9001 to 9006 | Limits, and kinds of files that cannot be cleaned |

## API

- `GET /api/v4/cdr/policy`, `/{name}`, `GET /api/v4/cdr/catalogue`: any signed-in user
- `PUT`, `DELETE /api/v4/cdr/policy/{name}`, `POST /api/v4/cdr/policy/{name}/reset`: administrators. Fields that a request leaves out keep their value, and numbers that are out of range are corrected without a message.
