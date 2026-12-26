# Text for an AI

An assistant that reads a file gets everything in it, also what the file hides from people: white letters, hidden cells, names under a black box. Some of that is there to mislead it, and some was never meant for anybody.

Gantry gives an assistant the text that a person sees, and says what is not in it:

- **`read_file_text`** in Gantry's [MCP server](reference/API_REFERENCE.md#mcp-tools-24), for files that Gantry has
- **`POST /api/v4/text`** in the [API](reference/API_REFERENCE.md#post-apiv4text), for these and for files that a program sends, for example before they go into a search index
- the **Text** tab of a file in a submission, where people see the same

## What is in the text

| File | Text |
| --- | --- |
| PDF | Each page as it is drawn, with forms, stamps, and form fields |
| Word | The document, then headers, footers, and notes. Tables have a tab between cells. Of tracked changes, the new version. |
| PowerPoint | Each slide, in the order of the presentation |
| Excel | Each sheet, with a tab between cells, and dates as dates |
| OpenDocument, RTF | The document |
| Web page | What a browser shows |
| Email | Sender, receiver, date, subject, the message, and the text of attachments |
| Text, CSV, code | Everything |
| Picture | What Gantry reads in it, if [reading pictures](ADMIN_GUIDE.md) is set up |

## What is left out

- White, pale, or tiny letters, and those marked as hidden, whether the letters, a style, the theme, or the style sheet of a page say so. White letters on something dark stay.
- In a PDF: letters under a box, a thick line, or a picture that was painted over them, letters in the colour of what is behind them, see-through letters, layers that are turned off, letters next to the page or cut off, and the invisible words behind a scan
- Hidden sheets, rows, columns, slides, shapes, sections, and cells, cells under a merged one, and shapes next to a slide
- Parts of a web page that a browser does not show, such as closed details, templates, and text for screen readers only
- Comments, notes of the speaker, deleted text of tracked changes, headers that no page has, and properties of the document
- The plain text of an email that says the same as a page in it, because nobody sees that one
- Characters that show nothing

`left_out` says how many words each of these had, and not what they said. The analysis of the file shows that to people.

## What is blacked out

The DLP policy `redact` replaces tax file numbers, cards, keys, and other sensitive data. Another policy can be named. If a policy blocks what is in the file, there is no text.

## Markings

`marking` is the highest marking that is in the file, or that whoever submitted it gave it. With `highest`, files that are marked higher are refused. Set it to what the assistant may process.

## What to do with the rest

- **`orders`** lists passages that tell an AI what to do and that are in the text. They stay in it, because a text about AI may have some too. Do not hand a file with orders to an assistant that can act on its own.
- **`not_read`** says what is missing, for example text in pictures, or what Gantry cannot tell, for example whether the layout of a web page hides something. Do not tell anybody that a file says nothing about something if this is not empty.

## Limits

Gantry follows how a file is drawn, and is no browser and no Office program. So there are cases in which hidden text is in the text, or seen text is not:

- **Web pages:** what covers something, or is outside of its box, is not worked out. `not_read` says so if the page places things itself.
- **Slides and Word:** a shape that covers another one hides nothing here. White letters on another shape count as hidden, because it is not known what they stand on.
- **PDF:** letters that other letters cover are in the text. White letters on a picture count as hidden, because Gantry does not look at the picture. Arabic and Hebrew can be in the wrong order, and some scripts such as Devanagari can lose letters if the file does not say what its letters are.
- **Excel:** letters that a condition makes white are in the text, and `not_read` says so.
- **OpenDocument tables:** text can be from hidden sheets or columns, and `not_read` says so.
- Files of old Office versions (`.doc`, `.xls`, `.ppt`) are refused, because they do not say well enough what they hide. So are files with a password. A [reviewer](reference/console/transfers.md) of a transfer can read them, with a warning.
- Mails that Outlook saved (`.msg`) are read like other mails, in the form that Outlook shows.

If something hidden gets through, orders in it are still listed in `orders`, in the languages that the [scanner](reference/DETECTION_REFERENCE.md) knows.
