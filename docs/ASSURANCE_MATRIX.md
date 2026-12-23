# Assurance matrix

What happens when each kind of prohibited content is sent through each way into Gantry. The automated test [`assurance_matrix.rs`](../crates/gantry-server/tests/assurance_matrix.rs) produces this table and fails if any file gets out, if a harmless file is refused, or if this page is out of date.

Each cell is the number of files stopped out of the number sent. For scripts, "stopped" means the script was removed; the cleaned file may be delivered.

<!-- results:start -->
| Must not get out | Transfer | External share | Connector | Email gateway | Diode ingest | ICAP upload | ICAP download | Ingest API |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Known malware | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| Active script | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| File that cannot be read | 13/13 | 13/13 | 13/13 | 13/13 | 13/13 | 13/13 | 13/13 | 13/13 |
| PDF that does not say which letters it shows | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | **Not checked** | **Not checked** |
| Any file while antivirus is down | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 |
| Protective marking | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | **Not checked** | **Not checked** |
| Handling caveat | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | **Not checked** | **Not checked** |
| Dirty word | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | **Not checked** | **Not checked** |
| Card number (DLP) | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | **Not checked** | **Not checked** |
| *Harmless files delivered* | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 | 18/18 |

**Documents tried:** web page, UTF-16 web page, zip, zip in a zip, email attachment, Word document, OpenDocument text, CSV, Word document in a zip, encoded email text, partly bold web page, web page in character codes, web page with invisible characters, partly bold RTF, PDF, PDF as saved by Chrome or LibreOffice, PDF watermark, PDF in a zip.

**Files that cannot be read:** locked PDF, locked zip, locked zip in a zip, locked zip in an email, truncated zip, deeply nested zip, gzip, 7z, RAR, legacy Word, unknown binary, program, web page named as a PDF.
<!-- results:end -->

## What this does not cover

- **ICAP uploads are checked for markings, caveats, dirty words, and DLP only if you set `--icap-upload-policy`.** This table was produced with it set. The page address and headers of a request are not checked.
- **ICAP downloads and the ingest API do not apply those checks.** Ordinary web pages contain words such as "SECRET", and the ingest API reports on a file without deciding where it goes.
- **The malware sample is the EICAR test file.** It shows that every wrapping is opened and scanned, not how many real threats the engines recognise. That depends on ClamAV, Defender, and your YARA rules.
- **PDFs, and pages whose text is broken up by formatting, are not in the malware row,** because a signature that only appears as words on a page is not malware.
- **Deliberately disguised text is not all recognised.** Bold text, character codes, and invisible characters inside a word are handled. Look-alike letters from other alphabets, pictures of text, and PDF fonts made to say they draw different letters are not.
- **Files the scanner reads but no rule recognises are delivered.** Examples are markings inside images and scans, which would need text recognition.
- The test uses the built-in `default` and `email-gateway` profiles and the `external-exchange` policy, with one dirty word added. Other settings can be weaker.
- The test runs file parsing inside the test process. To check the separate sandbox on a Linux deployment, run `gantry --sandbox-selftest`.

This is evidence from the project's own tests. It is not an independent assessment or an accreditation.
