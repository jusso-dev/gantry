# Changelog

All notable changes to **Gantry** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Text for an AI:** assistants can ask Gantry for the text of a file, and get what a person sees of it (`read_file_text` in the MCP server, `POST /api/v4/text`, and the **Text** tab of a file). Hidden text is left out and counted, sensitive data is blacked out, orders to an AI are pointed out, and files above a marking are refused. See the [guide](docs/AI_TEXT.md).
- **Names that were blacked out badly are found.** If somebody painted a box over text in a PDF, the text is still in the file, and everybody who gets it can copy it. The scanner reports that as `HID-4`.
- **Hunt: try a YARA rule on files that came before.** A new signature only looks at new files. A hunt runs rules over the files of submissions and transfers that Gantry still has, and shows which match, the text around what matched, and whether the file went out. It opens archives, and says what it could not search. People see only what they may see anyway: files within their clearance, and their own transfers. Rules can be tried from the Signatures page before they are deployed, and a hunt can be saved as a signature.
- **Look back: learn who got a file that turns out to be malicious later.** Gantry remembers what went out through transfers, mail, the web gateway, and shares, with the hashes of everything in it. When one of them gets on the badlist, or a later scan finds malware in the same file, reviewers see who got it, and whether that was the file itself, an archive that still has it, or a cleaned copy. They also get a mail, if that is set up. Paste an advisory to find out whether its files went out. `GANTRY_LOOK_BACK_DAYS` is how long this is remembered.
- **Files in S3 buckets and Azure containers are scanned where they are** (**Storage** in the console). Gantry finds malware, and files whose protective marking is higher than the store may hold, writes the verdict on each file as a tag, and can move or delete what should not be there. New and changed files are scanned on a schedule, and the others again after 30 days. The [guide](docs/STORAGE_SCANNING.md) has policies that let people read only what is clean.
- **Connectors can use the AWS role of the server** that Gantry runs on (EC2, ECS, or EKS Pod Identity) instead of an access key, and say why the cloud refuses something. Before, they only gave the number of the error.
- **Hidden instructions for an AI are found** in PDFs, Office files, web pages, and emails. Assistants that summarise documents or sort applications read white and tiny letters that no person sees, and may do what they say. The scanner also lists all other text that nobody sees, and reads messages that are spelled with invisible characters. It does not matter whether a style, a class of a web page, the cell of a workbook, or the letters themselves hide it. White letters on something dark are no alarm.
- **Hidden instructions for an AI are taken out of the cleaned copy.** Other hidden text stays, because white letters are often meant to be read on a dark background. If the instructions cannot be taken out, the file is blocked. A CDR policy can also block every file that has some, as `strict` does in new installations, or let them pass (**Hidden Instructions for an AI** under **Text**).
- **QR codes are read, wherever they are:** in pictures, PDFs, Office documents, web pages, emails, and their attachments, and also when they are drawn with rectangles, text characters, or the cells of a table, so that there is no picture to look at. Gantry reports where each one leads, and warns about links that hide it and about emails that ask people to scan one.
- **What a QR code says is checked for markings and sensitive data.** A code can carry text out in what looks like a decoration.
- **A CDR policy can paint over QR codes** (**QR Codes** under **Images**). The built-in `strict` policy of new installations does, and the others keep them.
- **DLP policies can be made and changed in the console,** with rules for your own patterns. A pattern with a mistake is refused, with the reason next to it.
- **Gatekeeper profiles can leave it to the DLP policy what happens,** with **As the DLP policy says**. Before, a profile used one action for everything, so a policy that blocks keys and reports email addresses could not be used as written. DLP and CDR policies are now chosen from lists.
- **OpenCTI, MISP, and TAXII servers can be connected in the console, and are synced by themselves** as often as you choose. Failures are shown with the connection.
- **Transfer policies can be made and changed in the console:** directions, approvals, words and caveats that hold a file, Purview labels, and passwords for locked files. Before, that took the API.
- **`GANTRY_OUTBOUND_PROXY`: reach the internet through a web proxy.** VirusTotal, Defender, Sentinel, online vulnerability lookups, and everything else outside could not be used where servers have no direct way out. `GANTRY_OUTBOUND_PROXY_EXCEPT` lists what to connect to directly.
- **`GANTRY_EXTRA_CA_FILE`: trust your own certificate authority.** Gantry only trusted public ones, so a SIEM, sign-in server, MISP, or webhook with a certificate from the organisation's own authority could not be used.
- **The master key can be changed.** `gantry --change-master-key <FILE>` encrypts all stored files and secrets again with another key, also those from before encryption was turned on. It can be interrupted and goes on where it stopped. Gantry has to be stopped for it, and a running one is noticed.
- **The MCP server keeps to the current protocol** (2025-06-18, and 2024-11-05 for older clients). It agrees on a version with the client, does not answer notifications, and says which tools change something. Agents are offered only the tools that their key allows, and are told to treat text from files as data.
- **The mail gateway can encrypt.** Senders can use STARTTLS when it has a certificate, or have to with `GANTRY_SMTP_REQUIRE_TLS`. With `GANTRY_SMTP_UPSTREAM_TLS`, mail is passed on only encrypted and only to a server with a trusted certificate. Notification emails have the same setting (`GANTRY_NOTIFY_SMTP_TLS`). The status page shows what is on.
- **`GANTRY_SMTP_CLASSIFICATION`: which mail the mail system behind the gateway may get.** Before, everything marked higher than the lowest level was held, so no agency could receive mail marked OFFICIAL: Sensitive through Gantry.
- **Back up, check, and restore with one command each:** `gantry --backup`, `--verify-backup`, and `--restore`. Gantry can keep running during a backup. Stored files that are already in the last backup are not copied again, so an hourly backup is cheap. A backup says which master key it needs, and never contains one.
- Submissions and alerts can be exported as STIX 2.1 from their pages.
- **The mail gateway shows what it does:** how many messages it delivered, changed, and held, on the status page, in `/metrics`, and at `GET /api/v4/system/smtp`.
- **Accounts can be changed on the Users page:** name, email, clearance, roles, password, and whether they are active. The second factor of somebody who lost their device can be reset there too. Before, the page could only create and delete accounts, and making somebody an approver or auditor took the API.
- **Syslog over TLS and Splunk sinks can be added on the status page.** Before, that took the API or environment variables. TLS is the default, and the form says that UDP and TCP are not encrypted. Deleting a sink asks first.
- **Windows shortcuts are analysed** (`SCR-6`). Gantry shows what a `.lnk` file runs, and flags those that start a command, hide part of it, carry a program behind their end, or lead to a network share. The same goes for `.url`, `.library-ms`, `.scf`, `desktop.ini`, `.rdp`, and similar small files, some of which give a password hash away as soon as somebody opens the folder.
- **ISO disk images and OneNote notebooks are unpacked**, and the files in them are scanned. Windows does not warn about files that come out of either, so malware is often sent in them.
- **The audit log says what was changed.** Before, it only had that somebody saved a service, a policy, or an account. That a virus scanner was switched off, that a CDR policy now allows macros, or that somebody got the reviewer role could not be seen. Each changed field is now recorded with its value before and after, except for secrets.
- **The audit log can be read in full on the status page.** A row opens to show its details, older entries can be loaded, and the filter finds actions by how they start. Before, it stopped after 50 entries, and the details were only in the export.
- **More kinds of projects have a software bill of materials:** those that use Yarn, pnpm, Poetry, uv, PDM, Pipenv, Bundler, NuGet, .NET, or Gradle, and Python packages.
- **Most public YARA rules can be used.** Hex alternatives, `for` loops, arithmetic, percentages, `@a[2]`, private and global rules, and rules that refer to each other are supported. When a file of rules is imported, each rule brings along the helper rules that it needs, and private rules are no longer reported as if they were detections. A rule that needs something Gantry does not have, such as the `pe` module, is refused with the reason.
- **`GANTRY_TRUSTED_PROXIES`, for running behind a load balancer or reverse proxy.** Without it, everybody behind the proxy shares one limit on sign-in attempts, so one person guessing passwords could lock out the rest.
- Sign-ins are recorded in the audit log with the address they came from.
- **Auditors can read, verify, and export the audit log, and get the monthly transfer report.** They need the highest clearance as well as the `auditor` role, because entries can name files of any classification. Before, only administrators could.
- **People who use single sign-on can review transfers when `GANTRY_REQUIRE_MFA` is on.** They could not before, because it asked for a Gantry code that they cannot set up. Their identity provider's second factor now counts, if its token says so or an administrator ticks **This provider always asks for a second factor**. Entra ID needs the tick.
- **A password that somebody else knows has to be replaced at the first sign-in.** That is so for the administrator password that Gantry generates and for accounts created in the console unless **Ask for a new password at first sign-in** is cleared (ISM-1595). API requests can ask for it with `must_change_password`. A `GANTRY_ADMIN_PASSWORD` that you chose still works for scripts.
- **The audit log can be sent to a SIEM.** Tick **Also send the audit log** when adding a sink, or set `GANTRY_SIEM_AUDIT_EVENTS=true` for those set up through the environment. File names stay in Gantry. Each entry has its hash, so the copy shows if Gantry's own log is altered.

### Security
- **The token of an Azure managed identity is only sent to Azure Blob Storage.** A connector with a mistyped address sent it to whoever was there.
- **Words split by newer kinds of invisible characters are recognised.** Tag characters, further variation selectors, and fillers in the middle of `PROTECTED` or of a card number hid it from the checks. A marking that is spelled entirely with invisible characters is found as well.
- **Sensitive data in Word files, PDFs, and older Office files is found if it is split by invisible characters or written in other letters,** such as wide digits. This was only so for text files and web pages.
- **Pictures written into web pages and HTML email as `data:` addresses are cleaned like all others.** They were passed on as they were, with whatever was hidden in them.
- **A setting that Gantry does not know is refused,** in JSON, in forms, in the address, and in the arguments of MCP tools. Before, it was ignored without a word: a file that was sent with `clasification=SECRET` was kept with the default marking, and a policy with `min_approvals` had the usual number of approvals. The same goes for values that cannot be read, and for settings that are given twice with different values.
- **`/submit` ignored a marking that was sent as a form field of its own,** such as `curl -F classification=SECRET`, and one in the address. Both count now.
- **Text can no longer turn into a script when it is cleaned.** Colour codes between the letters hid it from the checks. It ran only if somebody renamed the file.
- **An RTF file is held if there is anything but hexadecimal digits in a picture.** It could hide what the picture shows from the check for sensitive data.
- **DLP rules with a mistake in the pattern were skipped without a word,** so what they should have blocked went through. They are refused when they are saved, and one that is stored already holds the file.
- **Indicators that a platform withdrew stayed on the badlist.** They are taken off now, unless somebody else vouches for them too, and those with an end date stop then.
- **A Purview label that was mapped to a mistyped marking protected nothing:** a file with it was neither treated as marked nor held. It is held now, and such an entry is refused when a transfer policy is saved.
- **API keys that were entered on the Services page, and passwords for locked files in transfer policies, were stored unencrypted** even with encryption at rest on. They are encrypted now; those that are there already, at the next start. Older backups still have them in the clear, so consider replacing the keys.
- A mistyped switch such as `GANTRY_CLAMAV_FAIL_CLOSED=ture` stops Gantry at start-up. It left the protection off without a word.
- **A file sent without a marking counted as unrestricted** when it came through ingest, a transfer, or the Submit page. Everybody could see it, and a transfer to a lower system passed for one between equals. It now gets the default marking of whoever sent it, which is their clearance unless they have another, as for other submissions through the API. If you have an integration that sends no marking, let it send one: files with a restricted marking are not looked up at outside services or reported to a SIEM.
- A badlist or safelist entry with a hash that cannot be right, such as one with a missing digit, is refused. It never matched anything, and nothing said so.
- Passwords need at least 8 characters, also when `GANTRY_ISM_PASSWORD_POLICY` is off. Before, an administrator could give somebody a password of one letter.
- The copy of a file that was held for a transfer is deleted when the transfer is marked as remediated, as it is when it is rejected. It stayed on the server, for good if the transfer had no retention period.
- New API keys can only read unless you tick more, and the Account page says in words what each permission allows.
- **`GANTRY_REQUIRE_MFA` covers every change that only administrators may make,** not only the review of transfers. The help text always said so. With it on, the password of an administrator is no longer enough to loosen a policy, add an account, switch off a scanner, or create an API key with their access. The console says so to those who signed in without a second factor. Set up the second factor of your administrators before you upgrade.
- **Deleting a submission left its files on the server.** The file, everything that was unpacked from it, and all results could still be opened and downloaded, although the console said "permanently delete". They are now deleted too, unless another submission, a transfer, or an external share uses them, and the database keeps no remains of them. If a submission raised an alert, its files stay until an administrator deletes it, so that somebody who sent malware cannot remove it. The Admin Guide has steps for a file that was uploaded to the wrong system.
- **Read-only API keys work with MCP.** An agent that only looks things up needed a key with which it could also submit files and change alerts.
- **Defender could be told to block files that are not malicious.** With a sink that sends indicators to Microsoft Defender, the file of a transfer that a reviewer rejected, or that a rebuild policy did not allow, was blocked on every computer of the organisation. Only files that analysis found malicious are sent now. An indicator that could not be delivered is no longer sent later if the file has been put on the safelist, or its alert marked as not malicious, in the meantime.
- A syslog server given by name is no longer sent anything if the name leads to a cloud metadata service or another special address, and control characters in file names no longer reach syslog.
- **A cleaned email could start with its text instead of its headers**, if all of its headers were ones that are removed. Some mail programs then read the first lines of the text as headers, which could turn text that was checked as such into a web page with scripts.
- **The names of people who changed a table, a section, or the end of a paragraph stayed in Word files** that went through the rebuild with "accept tracked changes". These records are now removed too.
- **Disk images and other containers that Gantry cannot open counted as fully scanned.** ISO, VHD, WIM, RPM, OneNote, Outlook data files, and about 30 more are now recognised, and a scan of one is incomplete. The same goes for a TAR archive that is damaged halfway.
- **Files attached to a PDF and its scripts were not analysed.** A PDF with a program or a macro document attached to it got a complete scan without anybody looking at the attachment. Both are now unpacked and analysed as files of their own, also when they are in compressed parts of the PDF.
- **A PDF that nobody could read counted as scanned.** If it needs a password that Gantry does not know, or is damaged, the scan is now incomplete. Passwords that are tried on archives are tried on PDFs too.
- **PDFs that lead to a network share are found** (`SCR-5`). Opening such a link tells the other computer who the user is, and can give away their password hash.
- **Web links in most PDFs were not found**, because only the uncompressed parts were searched. Links that are written as hexadecimal or with escapes are now found too. In PDFs over 16 MB, active content behind the first 16 MB could be missed.
- **A virus scanner that scanned nothing could count as a clean result.** That was so when the Microsoft Defender command ended normally without saying that it scanned the file, for example because `GANTRY_MDE_LOCAL_CMD` points to another program, and when an ICAP antivirus server answered `200` without a response in it. Both are now errors of that scanner, so the scan counts as incomplete, or as failed with fail-closed.
- **A file was always analysed as the type that it had the first time.** A batch file that was first submitted as `notes.txt` was still taken for plain text when it came back as `notes.bat`, and files from before an upgrade never got the better identification of the new version. The type is now worked out again each time, and one that says more is kept.
- **Known vulnerable packages could be missed or not counted.** Versions of all ecosystems were compared in the same way, so that `2.4.6-p1` of a PHP package or `9.4.0.v20161208` of Jetty seemed older than the first affected version. Each ecosystem now has its own rules, which are checked against its own tools. Advisories that only give a CVSS vector, as many for Python and Rust do, and everything found at OSV.dev had an unknown severity and added nothing to the score. The vector is now read, OSV.dev is asked for the details, and an unknown severity counts like a medium one. Python packages with a dot in their name are found.
- **YARA rules could mean something else than in YARA, without a word.** A string with `xor` or `base64` was looked for as plain text, jumps without an end stopped after 64 bytes, `fullword` and `/s` had no effect on patterns, matches within other matches did not count, `wide` patterns also matched ordinary text, and a byte after the end of the file counted as -1. So some rules missed what they are for, and others matched too much. Gantry's engine now gives the same results as YARA 4.5 for more than 45,000 random rules, of which 600 are part of the tests. A deployed rule that Gantry misread before may now match.
- **Malware in an archive could be skipped without a word** if somebody had submitted the same file before with a marking that the submitter is not cleared for. The archive then got a low score. A submitter who sent in such a file directly could not see their own submission. What people submit is now always analysed. Those who are not cleared for the earlier marking get the results for their own copy, which say nothing about the other one, and the audit log has an entry, `submission.marked_higher_before`, because it may be a spill. Transfers still treat such a file as having the higher marking.
- **A file could be handed over without a record of it** if the audit log could not be written to, for example because the disk was full, and nothing said so. Downloads of released, shared, and restricted files are now refused in that case, and connectors and the email gateway stop delivering until it works again. The status page, the server log, and the metric `gantry_audit_write_failures_total` show how many entries are missing.
- **A released file that was changed on the server's disk after it was approved could still be downloaded.** Files are now checked against their SHA-256 digest each time they are read, and a damaged one is refused.
- **If the master key file was missing, Gantry made a new one without a word.** Everything encrypted before could then not be read, and new data was encrypted with a second key. It now stops and names the key that it needs. `--accept-new-master-key` is for when that key is lost for good.
- **A web page could run script after it was cleaned** if the browser read it in the Japanese character set ISO-2022-JP, where an escape character changes what the characters after it mean. Control characters are now removed from pages, SVG pictures, and HTML email. ICAP refuses pages whose header declares a character set that Gantry does not read, and corrects the header when it converts one.
- **Markdown files could keep HTML that runs script,** such as links split over two lines, buttons with a script address, and SVG animations. That matters in programs that show HTML in Markdown as it is. Every tag is now read the way a browser reads it, and tags that could run something are shown as text.
- Text that turns into a web page or an email once its control characters are removed, such as `<scr` and `ipt>` with a zero byte between them, is now cleaned as one.
- **An encrypted message in the body of an email was let through without being read.** Encrypted files were held already. PGP, age, S/MIME, OpenSSL, and Ansible Vault text is now held wherever it is in an email or a text file, and DLP reports it.
- **Small files could keep the server busy for minutes or hours.** Three shapes did: a PDF with many streams that never end, a file that repeats the first line of a private key, and JSON with many long numbers, such as an ordinary map file. The time now grows in step with the size.
- **Words that are broken up with hidden letters are found,** in web pages, email, RTF, and Word files, by the marking checks and by DLP. This is a common way to get past mail filters.
- Markings are also found when their letters are spaced out (`S E C R E T`), when text is turned around with a direction mark, and in fields and list numbers of OpenDocument files.
- Words in a PDF are found when their letters are not drawn in the order in which they are read.
- **Office and OpenDocument files in other character sets are refused.** Their standards only allow UTF-8 and UTF-16. A part in EBCDIC, for example, was not read, and rebuilding left its links and fields in.
- **Markings are found in more places in Word files:** in a document body that is stored under the name of a settings part, in bullets, in fields bound to custom data, and in letters given by their number in a font.
- **One byte in front of a Word, OpenDocument, ZIP, or PDF file hid its marking.** The marking was not looked for, and rebuilding dropped the byte and released a file that opens normally. In a PDF, a blank line was enough. All steps now look behind whatever comes first, and what rebuilding produces is inspected as well before it is released.
- **Outlook's `winmail.dat` files are held,** because what is attached to them cannot be inspected. So are encrypted and compressed S/MIME messages, Access databases, RPM, ARJ, LZ4, Snappy, Git, and Parquet files, and UDF and Mac disk images.
- **A Microsoft Purview label could be turned off by a second file.** In an archive, the last copy of a label counted, so a labelled document was not held if another document had the same label switched off or under another name. Now every copy counts.
- **Purview labels on email and web pages are read,** not only those on Office files and PDFs. Labelled mail follows the policy's label mapping, and mail with a label that has no mapping is held.
- **`SEC=TOP-SECRET` was read as SECRET.** That is how the government's email marking standard writes it, and lower case was not read at all. Mail so marked was let through to a SECRET system. The standard's other fields are now read too: `NATIONAL-CABINET`, `REL`, codeword, foreign government, and exclusive-for caveats, and the privacy, legal, and secrecy markers. Mail with a codeword, foreign government, or exclusive-for caveat is always held.
- Markings are found when they are written with hyphens, underscores, or no space, such as `TLP-RED` in a file name, and `//REL FVEY` counts as a releasability caveat.
- **`GANTRY_REQUIRE_MFA` now checks that a second factor was used to sign in,** not only that the person has one set up. Single sign-on never asked for it.
- **A file that was rejected in review could be shared externally** if more than 500 newer transfers existed, because only those were checked. A file whose approval was older than that could not be shared, although it should have been. The check now looks up every transfer of the file.
- **The list of quarantined transfers showed items to people who are not cleared for the marking found inside the file.** Opening one was already refused.
- **Losing a group at the identity provider now revokes what was set up with it.** API keys, share links, workflows, and other sessions went on working, although they end when an administrator takes the same access away in Gantry.
- A single sign-on that was already under way could enable an account that an administrator was disabling, and two people whose names come out the same could get one account by signing in for the first time together.
- Sign-in attempts from IPv6 are counted by network. One connection has enough addresses to use a new one each time.
- **A submitter's callback address was sent the file name, markings, and hold reasons.** It now gets only the transfer's ID, status, and direction, as documented. `GANTRY_NOTIFY_WEBHOOK_URL` still gets the rest.
- **The structured data guard let through data that its rules were meant to stop.** Files that it wrongly passed before may now be refused:
  - JSON Schema keywords that it did not know, and lists of types, were ignored, so nothing was checked. Many more are now supported, and nothing passes a schema with one that is not.
  - JSON could give a key twice, so that a program could read a value that was not checked.
  - XML could be cut short or have several root elements, and the limit on text did not cover CDATA, attributes, or text split up by comments.
  - CSV could hide a row behind a carriage return, and a formula behind a space, a minus sign, or in a header.
- **Content submitted through the MCP server always got the lowest marking,** so everybody could see it and outside services could be asked about it. `submit_content` now takes a `classification`, and otherwise uses the account's default.
- **A Defender for Endpoint sink added through the API without `min_score` could block files that nothing was found in.** The default is now 500, as in the console. Sinks added that way keep a minimum of 0 until they are added again.
- **ICAP: when a check took too long, the connection just closed.** The proxy now gets an error, so that it does not take it for a passing fault. After a method that is not supported, the connection closes, so that the rest of that request is not read as another one. A request without the header that says where its body starts is refused, instead of let through.
- The console's content security policy no longer allows scripts inside the page.
- Addresses of webhooks that could not be reached are no longer written to the log, because they often contain a secret.
- **Deleting a submission, which also deletes its alerts, left nothing in the audit log.** Neither did changing an alert, for example to say that it is not malicious. Both are recorded now, with the score and the hashes of what was deleted.
- **The patterns of custom DLP rules were shown to every user.** They can be as secret as the words in a transfer policy, which were hidden already. Only administrators see them now, and the addresses of threat intelligence platforms.
- Somebody with many addresses could stop everybody from signing in by filling the list of recent sign-in attempts.
- No more than four files have their pictures read at once, so that a burst of large scans cannot exhaust the server's memory.
- **Connectors only send credentials where they belong.** SharePoint could be set up to send its client secret to any address, and without encryption. The secret now goes only to Microsoft's sign-in hosts, and SharePoint and Azure Blob need `https://`.
- **Names that lead to a cloud metadata service are refused for connectors and single sign-on,** each time Gantry connects. Before, only the address as typed was checked for single sign-on, and nothing was for connectors. OpenCTI and MISP connections now also refuse IPv6 addresses with a metadata address inside.
- **The email gateway checked mail with the `default` DLP policy when its profile named `strict` or `redact`,** unless somebody had edited that policy before. Personal information, which only those two look for, was let through. A policy that does not exist was replaced by the default one too, and now mail waits until that is put right.
- **Profiles and connectors can no longer name a policy that does not exist,** and a profile or policy that a connector uses cannot be deleted. A DLP policy that is turned off is reported as skipped, not as passed.

### Fixed
- **The Signatures page counts matches.** The **Hits** column always said 0.
- **S3 and Azure objects whose names start with a slash can be pulled.** Connectors asked for the name without it, which is another object. "Folders" with something in them are not passed over any more.
- Azure connectors send the ETag of a file they delete in the form that the standard has.
- Forms with an error message do not jump to it with every letter that is typed.
- Gantry starts on slow or busy disks. It opened all its connections to the database at once, and they waited for each other.
- Random letters and digits, such as those of an attachment, are no longer reported as Bitcoin addresses. Real ones have a checksum, which is verified.
- A request with several files is refused where only one is taken. Before, the others were left out without a word.
- Errors in JSON and in addresses look like all other errors, and name the field.
- **Syncs with threat intelligence platforms were incomplete:** only the first page of a TAXII collection, always the same 2,000 attributes of MISP, and the newest 500 indicators of OpenCTI. All pages are fetched now, and a sync that was interrupted goes on where it stopped.
- Scrolling over a number in a form changed it.
- **The Services page refused addresses of ICAP scanners,** so they could only be set up through the environment.
- The status of the scanners takes settings from the Services page into account. A scanner that was set up there was shown as "not configured", and its fail-closed setting as off.
- The test of ClamAV fails if it does not detect the EICAR test file. It passed with a remark, so broken signatures went unnoticed. The tests of VirusTotal and MetaDefender use the configured address.
- **A CAPE sandbox on a private network can be used.** Only loopback and public addresses were allowed, although CAPE is something that people run themselves. On a private network, it also gets files with restricted markings.
- **Webhooks for transfers can go to hosts on a private network** if an administrator lists them in `GANTRY_CALLBACK_ALLOWED_HOSTS`.
- **VirusTotal, MetaDefender, and CAPE say when they could not be asked.** An expired key, a used-up limit, or an outage looked the same as "nothing found".
- A report of CAPE is shown when it is ready. The note that the file had been sent was kept as its result, so later submissions never asked for the report.
- **The health check of the container failed when Gantry used its own TLS certificate,** so an orchestrator would restart it again and again. `gantry --healthcheck` now asks through a socket in the data directory. That works with any address, certificate, or client certificates.
- `--classification-preset` on the command line now applies everywhere. Results from external workers were checked against the TLP scheme unless the environment variable was set as well. All spellings of a scheme (`au`, `au_pspf_ism`) count as the same.
- Switches take `1`, `yes`, and `on` as well as `true`, and can be turned off on the command line (`--cdr-sandbox=false`). An empty `GANTRY_*` variable counts as not set. A mistyped log format or log level stops Gantry instead of being ignored.
- The file with the generated administrator password is deleted when the password is changed.
- The configuration reference described settings that no longer worked that way, and lacked `--icap-upload-policy`. A test now compares it with the program.
- The mail gateway adds a `Received` header, as mail servers must, and refuses messages that go in circles between it and the mail server. They would have gone around for ever.
- A mail server that insists on encryption no longer makes the gateway refuse mail for good. The sender keeps the message and tries again.
- A held email is recorded with its own marking. It was recorded with the lowest one, next to the marking that was found.
- **The backup guide copied things in the wrong order.** It copied the stored files before the database, so a file that arrived in between was in the database of the backup, but its content was not. If you use those scripts, change to `gantry --backup` and make a new backup.
- **The policies page made up settings if it could not load them,** and saving then replaced the real policy. It now says that they could not be loaded.
- **Editing a watched folder dropped its retention period,** and a connector or provider whose ID has capitals was saved as a second one.
- **Filtering submissions by verdict only looked at the page that was shown.** It now finds all of them. Clicking a kind of record in the search results opens that kind, instead of finding nothing.
- A workflow can go back to not changing the status or priority. Before, "No change" kept the old value.
- Alerts appear on the alerts page by themselves. While many files are submitted, open consoles ask the server for new data once every two seconds, not for every event.
- Numbers in policies can be typed: they are corrected when you leave the field, not while you type.
- The report on a cleaned archive shows the size of each file before and after. It always said 0 B.
- The test bench of Gatekeeper takes files over 10 MiB, all heuristics of a submission can be shown, and choosing another policy on the Clean file page removes the report about the last one.
- **Deleting a built-in Gatekeeper profile stopped everything that used it** until the next start, for example all mail. Deleting a built-in profile, directional policy, or DLP policy through the API now brings back how it was shipped. Deleting something that does not exist gives 404 and is not recorded as a success.
- A scan through ingest can take the 300 seconds that the caller may ask for. Requests were cut off after 120.
- Files that are too large give 413, not 400. A misspelt profile is reported before the file is scanned. Messages that announce that they are too large are refused before they are sent.
- The Submit page no longer offers a priority, because it had no effect.
- **The page for approving transfers says what an approval does:** how many are needed and who has approved, whether this one releases the file, and that the urgent override releases it even if checks failed. The override is only offered to administrators, because the server refuses it from others.
- A click next to a dialog no longer discards what was typed in it, or a new API key that is only shown once.
- The sidebar no longer disappears while a dialog is open, and checkboxes and menus are dark in dark mode.
- **The console can be used without a mouse and with a screen reader.** Submissions and alerts could only be opened with a mouse, and about 110 fields had no name that a screen reader could read out. All pages now pass the automatic checks for WCAG 2.2 AA in light and dark mode, and a browser test keeps it that way.
- **Deleting, revoking, and resetting ask first.** That is so for shares, connectors, sign-in providers, Gatekeeper profiles, and CDR policies. Approving a transfer asks too, and says which file goes where. So do leaving a policy with unsaved changes, and taking over an alert that somebody else is working on. A new Gatekeeper profile no longer replaces one of the same name.
- **`npm run typecheck` checked nothing,** and neither did the step in CI.
- Dialogs keep the keyboard inside while they are open and return it to where it was, and screen readers say what they are about.
- The Users page shows "Never" for somebody who has never signed in, instead of when the account was made.
- Approvers and auditors can see the status and the signed receipt of transfers that others submitted.
- **Events that could not be delivered to a SIEM waited until an administrator sent them again through the API.** Gantry now does this itself once the receiver is back. Events that are still queued when Gantry stops are kept, and one sink that is down can no longer push out the events of the others.
- **A sink did not say that it withholds events** because their marking may not leave Gantry, so it seemed to work while nothing arrived. The status page and `/metrics` now count them, and those that wait to be delivered.
- **A full queue was reported as an internal server error.** The answer is now 503 with `Retry-After`, and says that Gantry is busy. A scan that takes longer than the caller allows gives 504.
- Syslog over UDP works with servers that have an IPv6 address.
- The hint for the minimum score of a sink had the wrong numbers: suspicious starts at 100, and malicious at 500.
- **Changes to what a service scans were lost at the next start of the server.** The file types that a built-in service accepts and rejects, its stage, and its description went back to the defaults. They are kept now, also after an upgrade.
- **File names keep their letters.** `Résumé (final).docx` was downloaded as `R_sum___final_.docx`, and attachments in rebuilt emails and the names in rebuild reports were changed in the same way. Only what is dangerous in a name is replaced now. Connectors to other servers still send plain letters, with `e` for `é`.
- **What is left of a removed formula no longer upsets Excel.** Cells that share a removed formula, and formulas in rules, data validation, table columns, and charts, are now treated like those in cells.
- **Cleaned Office files with freeform shapes were damaged.** The rebuild took the start of a shape's outline for a tracked change of Word and removed it. That affects presentations, documents, and workbooks with icons, curves, or converted drawings.
- **Charts disappeared from cleaned OpenDocument files**, and files with a WMF drawing could no longer be opened in LibreOffice. Charts, formulas, and embedded tables are now rebuilt with the document.
- **Text disappeared from cleaned RTF files:** the words of links, tables of contents, and other fields. They are kept now, without the link.
- **A note says where a drawing was removed.** WMF and EMF drawings cannot be rebuilt, and until now nothing in the document showed that there had been one.
- **The title on a cover page went blank** when the metadata of a file was removed, because Word and LibreOffice look it up there. The document now keeps the text.
- **Formulas with a `|` in a text or a sheet name were removed** from cleaned workbooks, as were `FORMULA()` in OpenDocument spreadsheets.
- **Ordinary files with a plain picture were refused as decompression bombs**, for example a Word file with a screenshot in bitmap format, or a PDF with a one-colour mask. The ratio counts from 16 MB now.
- **Fewer transfers are held by mistake.** Coordinates of a drawing and rows of figures no longer count as tax file numbers, and the bytes of pictures in old Office files no longer pass for markings such as `AGAO`.
- **Emails were often taken for web pages or plain text**, because most have a web page in them. A transfer of such an `.eml` file was refused because its name did not seem to fit. Large JSON files with markup in them had the same problem.
- **Far fewer ordinary files are called suspicious or malicious.** Of 935 common files, 29 were called malicious, and now 14 are, most of them test files that are broken on purpose. What no longer scores: style sheets and comments in web pages, the standard first line of SVG drawings, the route in the headers of emails, writing JSON or XML in a uniform way, version numbers and object identifiers that look like IP addresses, Java packages called `basic`, Python modules on a Mac, compiler output, media files and fonts because they are compressed, and Windows programs that write events or have scripts scanned.
- **Compressed files that repeat themselves were called archive bombs** from 1 MB, and any `.tar.gz` over 25 MB was, and neither was unpacked. Now it takes more than 25 MB at a ratio over 100:1, and compressed TARs are read as they are unpacked. Zeros at the end of a `.gz` or `.bz2` file are fine too.
- **Ordinary PDFs were called malicious.** Many programs write into a PDF which page to show first, and Gantry took that for an action that runs by itself. It scored 550 points, which raises an alert and can hold a transfer. It no longer scores, and CDR policies that refuse actions no longer refuse it.
- When there were too many requests from one network address, the console said that Gantry could not be reached. It now says what happened, and it comes back by itself, as it does after the server was restarted.
- The import hash of Windows programs that import functions by number is the one that other tools have, and such functions are recognised. A program that imports `WSAStartup` by number now counts as one that uses the network.
- The `ssdeep` hash of about one file in thirty was not the one that other tools have, so it could not be looked up elsewhere. A stored hash is corrected when the file is submitted again.
- The advisories at `GANTRY_OSV_BUNDLE_PATH` are no longer read and parsed again for every file. If they cannot be read, or OSV.dev cannot be asked, the result says so instead of showing no vulnerabilities.
- **Searching by date left out most of the last day.** `created:[2026-12-01 TO 2026-12-24]` stopped at the start of the 24th, and `created:>2026-12-24` included that day. A date now stands for the whole day, month, or year. Times can be used in ranges without quotes, a time zone can be given, and `created:>now-7d` works. Something that is not a date is now an error instead of finding nothing.
- Searches for `OFFICIAL: Sensitive`, an IPv6 or MAC address, a Windows path, or a phrase with the word "to" now work. They found nothing or were refused.
- **Search → All** shows a mistake in the query. Before, it said that nothing matched.
- Searches of analysis results no longer load every match into memory at once, and lists are counted and sorted without reading each record.
- A stored file that was cut short, for example by a power failure, is replaced when the same file is submitted again. Before, it stayed damaged.
- **Text from Windows programs is no longer refused.** Text, CSV, HTML, XML, JSON, calendar, and contact files in UTF-16 or Windows-1252 are converted to UTF-8. Excel and browsers now show the accents in them correctly. Other character sets are still refused, because a wrong guess would change the text.
- **ICAP: answers from web services in JSON were blocked** unless their address ended in `.json`. They are now rebuilt like other JSON. So are GeoJSON, JSON-LD, HAR, and web manifest files.
- A file password that was too long, or had an accented letter in the `X-File-Password` header, was ignored without a word, and the file was reported as locked. Accents now work, and a password over 256 bytes is refused with a message.
- Email whose `Content-Type` has parameter names that are not allowed is held. Rebuilding such a message could change what the header meant.
- **Lines of a Markdown file that mentioned `<script>` or `<iframe>` were deleted,** as in a guide or a table. They now stay, with the tag shown as text.
- **Delivery failure notices, read receipts, and signed PGP mail are no longer refused,** and nor are plain text files named `.yaml`, `.yml`, `.toml`, `.conf`, `.cfg`, `.srt`, `.vtt`, `.rst`, `.patch`, `.diff`, `.properties`, `.lst`, or `.asc`, or without an extension, such as `README`. Text files that Windows acts on, such as `.ini`, `.reg`, and `.url`, still are.
- **Ordinary Office files are no longer called malicious.** Any link to a web page or an email address scored 500, which holds a file. So did the word "VBA" in the text, and the letters `vba` by chance in the data of a large picture. The check now looks for macros where macros are kept, for DDE field codes, and for links that load something, start a program, or lead to a network share.
- **One large photograph out of eight was called malicious,** because four bytes in it looked like a hidden program. A program now has to have both its headers.
- Office files no longer score 150 for the names of their own XML formats.
- **Routine clean-up no longer scores.** Removing the metadata of a photograph, a comment, or LibreOffice's toolbar settings made the file "suspicious". So did being an OpenDocument file or a TIFF, and having a version number that looks like an address. In a sample of 709 harmless files, 12 were called malicious and 304 suspicious or worse. Now it is 5 and 189, and those 5 are scripts and web pages with scripts.
- An archive with more than 1,024 files is held as not fully scanned, instead of being called malicious.
- So is one with a file over 25 MB in it, which was called a decompression bomb. The other files in it are now scanned.
- **Photographs from current phones can be transferred.** Anything over 13 megapixels was refused. The limit is now 52, and pictures that are over it are no longer called corrupt.
- **Spreadsheets with more than about 10,000 rows can be transferred.** They were refused as ZIP bombs. CSV, JSON, and XML files had the same limit of 100,000 cells, values, or elements, which is now 2 million.
- DLP no longer takes the decimals of a number for a card number, or a hexadecimal number for a bank account in a country that does not exist.
- Large files are checked for markings about twice as fast.
- **A misspelt clearance in a single sign-on provider's group mappings is refused when it is saved.** People in that group used to get the lowest clearance with no explanation. The audit log now has the mappings, because they decide who is an administrator.
- The audit log records when an external scanning service registers for the first time or changes version.
- **Emails about transfers use the government's spelling of markings.** Gantry wrote `SEC=OFFICIAL: Sensitive` with a space, which mail systems set up as Microsoft suggests take to be OFFICIAL. The messages also have the date, ID, and encoding headers that they lacked, and file names with accents arrive intact.
- **The console offers the deployment's own markings everywhere.** Submitting a file, creating a user, and looking up an indicator only offered TLP markings, so with the Australian preset the real names were not shown and `TOP SECRET` could not be chosen.
- **Looking up an indicator with a restricted marking checks the local badlist.** The page said so, but the lookup was refused before that, so a known bad file was not reported. Nothing is sent to outside services, as before.
- **The monthly transfer report left out approvals of transfers submitted in an earlier month,** so they were in no report once that month's had been made. A transfer is now in the report of each month in which it was submitted or reviewed. The CSV also says who approved and who rejected, and the highest marking found.
- **An audit log export left out the newest entries without saying so** once there were more than its limit (10,000 unless asked for more). It now says that it was cut short, in the signed part too when it is JSON, and how to get the rest.
- **Connectors stopped for good after 32 files that could not be taken,** such as empty marker files in a watched folder, or objects that are too large or not readable on a server. They now wait behind the others.
- **Files sent over a one-way link could be lost without the sender knowing.** The receiver refused names such as `report..final.txt` and files just under 32 MB, and used up the number of a bundle even if it then failed to store the file. The limit is now 31 MB, checked before sending.
- Sending and receiving over one-way channels of the same name on one server shared a count, so bundles were refused as repeats.
- A bundle whose marking the receiving side does not know was stored where nobody could see it. It is now refused with the reason, and can be ingested again.
- **Pictures in older Office files (`.doc`, `.xls`, `.ppt`), in RTF, and attached to Outlook messages were not read for markings and sensitive data,** and nothing said so. They now are, if reading pictures is on. More of these files will be held.
- **Markings and sensitive data were missed in several places that a reader sees.** More files will be held:
  - Word watermarks, descriptions of pictures, and text that is typed small but shown in capitals.
  - Excel page headers with formatting codes, names of sheets and table columns, prompts, pivot tables, and text around numbers.
  - PDF notes, form fields, bookmarks, layers, and page numbers, and files attached to a PDF, which were not opened.
  - Pictures and files written into a web page as `data:` addresses, web pages saved as `.mht`, long lines in calendar files, sections of a presentation, and comments of a ZIP file.
- **Archives and other containers that Gantry cannot open passed the marking and DLP checks without a word,** except RAR and CAB. Disk images, OneNote and Outlook data files, encrypted files, and more than a dozen older kinds of archive are now held, with the reason. Text files that consist of Base64 or `uuencode` are decoded first, and text in programs is read.
- **Text in EMF and WMF drawings was not read,** such as the labels of a chart or diagram pasted from Visio or Excel, in new and old Office files, RTF, and files of their own. It now is, whether or not reading pictures is on.
- **A scanned page that a PDF stores as thin strips was not read,** because the cuts go through the letters, and nothing said so. The strips are now put together first.
- A password-protected ZIP with a file named like `report..final.txt` could not be opened. When a ZIP is held although the password was right, the reason now says why, such as contents over 64 MB or a second password.
- A connector whose sweep crashed did not run again until a restart.
- **A one-time upload link was used up even if the upload failed,** or if the sender's connection ended during a long scan, and then the file was lost. The file is now taken in either way, and a failed upload can be tried again.
- The list of external shares showed only the newest 100, so an older link that still worked could not be found or revoked in the console. Working links now come first, and the rest can be loaded. For an auditor without the highest clearance, the total counted shares that they may not see.
- People could not see their own transfers, and reviewers missed older ones still waiting, if there were 100 newer ones. The console now shows everything waiting, and can load older transfers.
- **Copies of rejected and expired quarantined files could stay on disk, and their share links stay valid,** if more than 500 newer items had been rejected or had expired. Every item is now cleaned up, including those missed before.
- **Email gateway: one recipient that the mail server refused stopped the message for all of them.** Each recipient is now checked with the mail server as the sender names them, so the sender hears about that one and the rest get the message.
- Email gateway: a message could be delivered several times if the mail server took more than 15 seconds to accept it. Gantry now waits up to 7 minutes, and no longer waits without limit for a server that stops reading.

## [0.1.0] - 2026-12-24

The first published version. The upgrade notes are for people who built Gantry from source before this.

### Upgrade notes
- **Gantry now keeps a record of files that go out:** their names, hashes, senders, and receivers, for a year. Set `GANTRY_LOOK_BACK_DAYS` if that is too long for you, or to `0`. After the upgrade, transfers that were released before are compared with the badlist, so findings may show up at once.
- **The built-in `strict` CDR policy of existing installations keeps QR codes.** To paint over them, set **QR Codes** to **Sanitise**, or reset the policy.
- **All CDR policies of existing installations take hidden instructions for an AI out of files,** also `strict` and `permissive`. In new installations, `strict` blocks such files, and `permissive` lets them pass.
- **Requests with a misspelt or unknown setting get a 400.** They were accepted before, without the setting. Check scripts that call the API. Errors in JSON are 400 now, not 422.
- **Sync each threat intelligence platform once from the start,** with `POST /api/v4/intel/tip/{id}/sync?full=true`. Earlier syncs left out indicators (see Fixed).
- **Files are held if a DLP policy has a blocking or redacting rule that cannot be used.** Such rules were skipped before without a word. The message names the rule; correct it under **Gatekeeper → DLP**.
- The built-in `default` Gatekeeper profile of existing installations still only reports what its DLP policy finds. New installations do what the policy says. To change it, set its DLP mode to **As the DLP policy says**.
- **Set `GANTRY_SMTP_CLASSIFICATION` if you use the mail gateway,** for example to `PROTECTED`. Without it, mail that is marked higher than the lowest level is held, as before.
- **Submissions show an error if VirusTotal, MetaDefender, or CAPE could not be asked.** Such failures were invisible before, so errors may appear that are not new. Check the key and the limit of the service.
- `GANTRY_DANGERZONE_CMD` is gone. It never had an effect.
- **People are signed out after 15 minutes without activity.** Set `GANTRY_SESSION_IDLE_MINUTES` to change this, or to `0` to turn it off. Scripts that use a session cookie are affected if they pause for longer; API keys are not.
- **SAML providers and directory synchronization can no longer be turned on.** Neither ever worked. A SAML provider saved earlier is ignored.
- **In the container, pictures and scanned pages are now read,** so more files will be held for markings and sensitive data, and scanned documents take longer to check: about a second or two a page. A file with more than 30 seconds of pictures is held (`GANTRY_OCR_SECONDS`). Leave `GANTRY_OCR_MODELS` empty to turn it off.
- **Enabled connectors now run on their poll interval.** Previously they ran only when an administrator pressed the button. Disable any that should stay manual before upgrading.
- **Files are held or blocked when a configured antivirus engine is unavailable.** Email is deferred with `451`, and ICAP blocks. Files above `TLP:AMBER` or at `PROTECTED` and higher are held if ClamAV is at a public address, because Gantry does not send them there.
- **The email gateway now rebuilds attachments anywhere in a message.** Unsupported file types that used to pass because they were nested or unnamed are now quarantined, as they already were at the top level.
- **More email will be held for protective markings,** because markings in encoded text and subject lines are now seen. Uploaded `.eml` files are also held if an attachment cannot be read.
- **Files containing a password-protected archive are always held** unless a policy password opens it, even where a Gatekeeper profile sets `encrypted_archive_action` to `allow`. Their contents cannot be scanned.
- **The same applies to MetaDefender Core and ICAP antivirus appliances,** which used to be skipped without a word when they did not answer, unless set to fail closed.
- **Files are held if a deployed YARA rule cannot run,** for example because of an invalid pattern or because there are more than 256 regular expressions in total. The reason names the rule; repair or disable it. Such rules are now refused when they are added or imported.
- **Files are held while an external antivirus worker is enabled,** because external workers do not scan files on their way out. Disable the worker if you do not rely on it for releases.
- **SFTP and SMB connectors that delete the source now rename each file first,** to `<name>.<12 characters>.gantry-claim`. The account needs permission to rename files.
- **Diode ingest now enforces the receiving side's transfer policy,** including its DLP, CDR, and approval rules. Bundles that were accepted before may be held.
- **A transfer is held if the DLP check could not finish,** for example on a very large document.
- **More PDFs, RTF files, and email will be held for markings and sensitive data,** because text that was missed before is now read (see Fixed). A PDF is also held if its fonts do not say which letters they draw.
- **Files over 32 MB of plain text, and PDFs with over 4 MB of text, are held for a marking check.** Previously only the first 4 MB was checked, without saying so.
- **ICAP traffic is malware-scanned by default.** Set `sys.icap_malware_scan: false` on a CDR policy to opt out.

### Added
- **Single sign-on from the sign-in page,** with a button for each OpenID Connect provider. Setting one up in the console now works: it can allow accounts to be created at first sign-in, without which nobody new could sign in.
- **Sessions end when nobody is using them** (ISM-0428). A page that refreshes itself does not keep one open.
- **Markings, caveats, dirty words, and DLP matches are found in pictures and scanned pages,** in image files, PDFs, Office files, email, and archives, whichever way up the page is. A file with a picture that cannot be read is held. The models are included (`models/ocr`, CC BY-SA 4.0) and nothing is sent anywhere.
- **Words written with look-alike letters are recognised,** such as `PROTECTED` with a Cyrillic `P`, wide or accented letters, or `PR0TECTED` with a zero.

### Security
- **CDR now cleans a file as what its name opens as.** The content and declared type of a file used to choose the CDR engine, while the recipient's computer goes by the name. A file could be cleaned as the wrong format and released as "Clean" with working content. Tests: `file_name_match.rs`, `icap_file_names_e2e.rs`.
  - Every file, attachment and archive member is refused if the engine that cleaned it does not suit its name. Names are read as Windows reads them, so `a.bat.` and `a.bat::$DATA` count as `a.bat`.
  - Web pages that contain an `<svg>` element are cleaned as HTML, not as SVG.
  - ICAP checks every name in `Content-Disposition`, and refuses a body whose name and `Content-Type` need different cleaning or whose headers contradict each other. A body with no `Content-Type` that starts with markup is cleaned as a web page.
  - An attached message named after its subject, such as `Fwd: plan.xlsx`, is renamed to end in `.eml`.
  - Attachment names are judged without quotes inside them, so `a.b"at"` counts as `a.bat`.
  - An email with parts after its closing boundary, or with a boundary line that mail programs read differently, is refused. Those parts were delivered without being checked.
  - Fixed a crash in the SVG engine on a malformed processing instruction.
  - **Behaviour change:** web pages named `.doc` or `.xls`, web archives (`.mht`), and text formats with an unfamiliar extension are no longer released.
- **Adversarial review fixes (December 2026).** Each was reproduced against a running server where possible, and the main ones have regression tests (`review_regressions.rs`, `review_regressions_e2e.rs`).
  - **Scan pipeline:** a scan that failed, timed out or skipped content is now reported (`scan.failed_services`) and holds the file instead of counting as clean. Inline scans no longer skip archive members whose parent was cached. The Extract service unpacks 7z, bzip2, xz and zstd. Antivirus verdicts are never cached.
  - **Transfers:** a blocked file that arrived encrypted can no longer be approved and downloaded raw. Receipt bundles and diode packages apply the same release checks as downloads. Diode ingest scans the payload, keeps held payloads and does not use up a sequence number on a bad request.
  - **Connectors:** remote files are deleted only after a durable local write. Objects with equal names no longer overwrite each other. Failed pushes are reported as `delivery_failed` and retried. Files approved later are delivered. Each automatic release is recorded.
  - **SMTP gateway:** every MIME part is inspected at any depth. Bare line feeds, unparseable messages and mail with no configured upstream are refused. New `GANTRY_SMTP_ALLOWED_DOMAINS`.
  - **CDR:** closed bypasses in HTML, RTF, CSV, EML, MSG, ICS, Markdown, legacy Office and single-file Office XML, and fixed damage to accented CSVs, grayscale and CMYK scans in PDFs, non-ASCII TAR members, empty archive members, long JSON numbers and XML spacing. Multi-page TIFFs are refused rather than cut to one page.
  - **Threat-intel export:** `OFFICIAL: Sensitive` is exported to STIX and MISP as `TLP:AMBER`, and `OFFICIAL` as `TLP:GREEN`, not `TLP:CLEAR`. Caveats raise the marking to at least `TLP:AMBER+STRICT`, and an unrecognised classification is marked `TLP:RED`.
  - **Threat-intel import:** an item is stored at the strictest marking it carries, including MISP event tags, TLP 2.0 STIX definitions and PSPF names. One that cannot be read is stored as `TLP:RED` and counted in the sync result, not stored at the lowest level.
  - **Accounts and server:** the last active administrator cannot be removed, a deleted `admin` is not recreated while another administrator exists, and one silent TLS client no longer blocks new HTTPS connections.

### Fixed
- **Single sign-on failed with Entra ID, Okta, and Keycloak** unless `authorization_endpoint` was set through the API. Gantry guessed the address from the issuer URL; it now asks the provider.
- Editing an identity provider in the console reset its client secret variable, allowed tenants, and endpoints.
- A failed single sign-on left people looking at raw JSON.
- The email gateway and diode ingest never ran a malware scan; both passed files on with a threat score of 0. ICAP only rebuilt files.
- An unreachable ClamAV or Defender was recorded, and cached, as a clean result.
- Archive contents beyond the depth or file-count limits were skipped without any sign that they had not been scanned.
- Email body parts that were unnamed, nested, or the whole message were never inspected for malware.
- The email gateway forwarded attachments without rebuilding them when they were nested, unnamed, named only with `filename*=`, quoted-printable, inside a forwarded message, or the whole message. It also rewrote message text as UTF-8, corrupting other character sets, and kept the old file name when rebuilding changed the format.
- Protective markings, caveats, and dirty words were missed in email text sent as base64, quoted-printable, or UTF-16, in encoded `Subject` lines, and in the attachments and forwarded messages of uploaded `.eml` files. Email held for a caveat or dirty word is now recorded with that reason instead of as a marking mismatch.
- **Protective markings, caveats, dirty words, and DLP matches were missed in JSON files that write letters as codes** (`\u0050ROTECTED`), and cleaning the file then turned them into plain text. Some web page codes for invisible characters were missed as well.
- Legacy Office files and Outlook messages were searched only for words in Latin letters, and documents embedded in them were not read as displayed.
- An encoded word left unfinished in an email header could hide the ones after it, and thousands of them could tie up the gateway.
- Identical email attachments were scanned once, so a badlisted file name was missed on the second.
- Plain text uploaded through ICAP under a program's name, such as `PUT /run.bat`, was treated as typed text and let through.
- **Files embedded in documents were not all checked.** By default CDR removes them, but a policy can allow them, and removed malware was not reported.
  - Files placed in old Word, Excel, and PowerPoint files, or in RTF, as "packages" are now unpacked for the malware scan, markings, and DLP. So are PowerPoint's compressed objects. A document is held if an object in it cannot be read.
  - Workbooks and other files embedded in Word, Excel, PowerPoint, and OpenDocument files are now checked for markings, and so are parts that do not belong in such a file. A ZIP file could avoid the check by containing a file named `[Content_Types].xml`.
- **Binary Excel workbooks (`.xlsb`) came out of CDR with every sheet missing.** They are now refused, with advice to save the file as `.xlsx`. Where a policy skips CDR, markings, text, and numbers in them are now checked.
- **Numbers and some text in old Excel workbooks (`.xls`) were missed by the marking and DLP checks.** A card number typed as a number was not seen, nor was a word that Excel had cut in two, which it does in workbooks with a lot of text, long comments, or long formula results. A workbook that is password-protected or cannot be read to its end is now held by these checks.
- **A PDF with a short heading in an unreadable font passed the marking check if the rest could be read.** It is now held if three or more different unreadable letters stand together. Bullets, ratings, and icons do not count.
- An archive full of small, highly compressed files could keep the marking and DLP checks unpacking for a very long time. All archives inside one file now share a limit of 128 MB for markings and 64 MB for DLP, and a file that exceeds it is held.
- YARA rules that count more than 50 matches of a string, or look for one late in a file, could miss.
- An Outlook message with a readable body hid that a message attached to it had a body Gantry cannot read.
- Remote files with names over 128 characters lost their extension and were held.
- A file was reported as fully scanned when YARA stopped at a safety limit, or when the badlist or the rules could not be read from the database.
- **Connectors could delete a file that had just been replaced on the server, without reading the new one.** They now delete only the version they stored.
- Connectors skipped a changed file if an SFTP server gave it the same size and minute, if the connector had been pointed at another folder, or if it came after several thousand files already ingested. Azure Blob files left at the source were ingested again on every poll.
- A download from an SFTP or SMB server could write more to disk than the server had announced.
- Changing a connector while it started could record the wrong person as responsible for its transfers.
- The first bundle on a diode channel was refused as a duplicate if it could not be scanned at first and a newer one got through.
- Submissions interrupted by a restart could be left unfinished if the queue filled up.
- Scanning an archive with many files spent most of its time preparing the same file-type filters again for each one.
- Protective markings in file names were missed when words were joined by underscores (`SECRET_briefing.pdf`) and in the names of files and folders inside archives. `OFFICIAL Sensitive`, written without a colon, was treated as `OFFICIAL`.
- Malware attached to an uploaded email file, or in UTF-16 text, was not seen by YARA or the hash lists. Contents of OpenDocument files were not unpacked for scanning.
- Archives that Gantry accepts but cannot open, such as RAR, and password-protected archives inside other files counted as fully scanned.
- DLP did not look inside archives within archives, documents within archives, or encoded email parts.
- **Protective markings, caveats, dirty words, and DLP matches were missed in gzip, bzip2, xz, Zstandard, 7z, and tar files,** which were cleaned and released without either check looking inside. They were also missed in legacy Office files and Outlook messages, which store text as UTF-16.
- Files attached to an Outlook message were not unpacked for the malware scan.
- Ordinary `.doc`, `.xls`, and `.ppt` files were scored as suspicious because their type was reported as not matching their extension.
- **Protective markings, caveats, and dirty words were missed in PDFs saved by Chrome, LibreOffice, and other programs that store text as glyph numbers.** Watermarks and stamps in such PDFs were missed by DLP too.
- Protective markings and DLP matches were missed in RTF files, and in Word, Excel, and OpenDocument files where a heading, cell, or property ran into the text after it or a space was stored as an element.
- Protective markings were missed in email headers other than the subject and classification headers, and in the first lines of text files that start like an email.
- A CSV cell could keep a live formula after rebuilding if the spreadsheet splits columns on a different character, as Excel does with semicolons in some regions. This includes a formula that only exists once a comma is read as a decimal sign, such as `-5,0*cmd|...`.
- Some CSV files with non-English text in the first few characters crashed the rebuild, so the file was refused.
- A CSV file containing a NUL byte skipped the check for web page code, so a script could remain in the rebuilt copy.
- XML that no reader accepts, with nameless or unclosed elements, a second root, or text outside the root, was passed as clean. It is now refused.
- Rebuilding a forwarded message added a blank line to the end.
- Protective markings, caveats, dirty words, and DLP matches in web pages and HTML email were missed when formatting, character codes, or invisible characters broke up the text, as in `PROT<b>ECTED</b>`.
- Web pages starting with `<!DOCTYPE html>` were blocked as an XXE attack by the `strict` CDR policy, and lost that line under `default`, which changed how they display.
- ICAP uploads:
  - Login forms, JSON, and plain-text requests were always blocked. Their text is now checked, including percent-encoded, escaped, and Base64 text, and files inside it.
  - Form fields that were long, contained `<`, or began with "BM" were mistaken for files and blocked.
  - Content outside the parts of a form, and the names of form fields, passed without being checked.
  - The audit log did not record the user name that Squid sends.
- The Squid configuration in the ICAP guide blocked most web pages. It has been corrected and tested with Squid 7.8.
- Diode ingest ignored DLP findings and did not report which cleaned file it stored. The response now includes `clean_sha256`.
- SFTP and SMB connectors could push files but not pull them. They use the `sftp` and `smbclient` commands, which the container image does not include.
- Editing a remote connector in the console turned it into a local folder and erased its server settings.
- Submissions in progress when Gantry stopped were never finished.

### Changed
- ClamAV on a private network address now scans restricted files too. Public addresses are still refused them.
- `structured_schema_name` on transfer policies is rejected, because nothing ever enforced it.
- `docker-compose.yml` requires `GANTRY_ADMIN_PASSWORD`. Volumes made by images that ran as UID 10001 need `chown -R 65532:65532`.
- `--smtp-bind` requires `--smtp-upstream`, and `--tls-client-ca` requires a certificate and key.

### Changed
- Relicensed the repository from MIT to the **Apache License 2.0** (`LICENSE`, `NOTICE`, workspace `Cargo.toml` manifests, `frontend/package.json`, OpenAPI 3.1.0 specification, `Dockerfile` OCI labels, and documentation).

### Added
- `--icap-upload-policy` and `--icap-upload-classification`, which block files leaving through ICAP that are marked above the destination or contain caveats, dirty words, or sensitive data. Startup and the status page warn if ICAP is on without them. Services marked `outbound=true` are checked the same way.
- Fuzz tests for the file, email, and ICAP parsers in `fuzz/`, and tests using documents saved by real programs.
- An assurance matrix that sends each kind of prohibited content through every entry path, published in `docs/ASSURANCE_MATRIX.md` and checked on every test run.
- One release scan shared by every entry path, with per-engine evidence on quarantine items, audit entries, and ICAP responses.
- A connector scheduler with retry backoff, visible errors, and protection against partial and repeated files.
- Resumption of interrupted submissions at startup.
- **Pure-Rust MetaDefender-Core Independence Suite (Zero External Dependencies, Air-Gap & `TLP:RED` Safe):**
  - **Proactive DLP (`ProactiveDlpService`, `/api/v4/dlp/*`):** Pure-Rust PII & secrets detection with mathematical checksum validators (Luhn credit cards, ATO mod-11 AU TFN, AU Medicare, US SSN, ISO 7064 mod-97 IBAN, AWS/GitHub/GCP/Stripe/Slack/JWT/PEM keys, bounded custom regexes), strict secret-masking invariant, and inline redaction across text, CSV, HTML, and OOXML/ODF documents.
  - **Expanded Deep CDR Formats & Provenance Watermarking (`6001..=6013`):** Pure-Rust fail-closed, Pass-1/Pass-2 idempotent rebuilders for **RFC 5322 `.eml` emails** (recursive MIME & attachment CDR), **CSV formula/DDE neutralization**, **RTF active-group stripping**, **OpenDocument (`.odt`/`.ods`/`.odp`)** allow-list reconstruction, and deterministic **PDF/image provenance watermarking**.
  - **File-Based Vulnerability Assessment & CycloneDX 1.5 SBOM (`VulnSbomService`, `/api/v4/sbom/assess`):** Extracts components from PE `VS_VERSION_INFO` and lockfiles/manifests (`Cargo.lock`, `package-lock.json`, `package.json`, `requirements.txt`, `go.mod`, `pom.xml`, `META-INF/MANIFEST.MF`, `composer.lock`, inside archives/JARs/TARs), emits CycloneDX 1.5 JSON (`sbom.cdx.json`), and matches CVEs against a built-in offline advisory DB, optional `GANTRY_OSV_BUNDLE_PATH`, or TLP-guarded `GANTRY_OSV_ONLINE`.
  - **Unified Gatekeeper Profiles & Open Threat Feeds (`/api/v4/gatekeeper/*`, `/api/v4/feeds/import`, `/api/v4/ingest?profile=...`):** Chained 5-stage ingress profiles (`default`, `zero-trust`, `email-gateway`, `kiosk`) combining True-Type verification, Threat Score gate, Proactive DLP, Deep CDR + watermarking, and SBOM/CVE gates; offline importers for MalwareBazaar SHA-256, ThreatFox IOC JSON, multi-rule YARA bundles, and OSV bundles; SQLite TTL `intel_cache` + live MetaDefender Cloud v4 quota & cached IOC reputation (`/api/v4/intel/*`); and new **Gatekeeper & DLP** React workbench page (`/gatekeeper`).
- **Government Cross-Domain, Quarantine & Enterprise Identity Suite (5 Pillars):**
  - **Quarantine Queue, Human Approval & Separation of Duties (`/api/v4/transfer/quarantine/*`):** Dedicated quarantine lifecycle (`pending_review`, `approved_released`, `rejected`, `remediated`) with RBAC roles (`approver`, `auditor`, `submitter`, `admin`), strict Separation of Duties against both submitter and external-share/connector sponsor, directional-block admin override guard, fail-closed hold on oversized/skipped inline scans, and hardened attachment downloads.
  - **Directional Cross-Domain Policies & Australian PSPF/ISM Classification Preset (`--classification-preset au-pspf-ism` / `GANTRY_CLASSIFICATION_PRESET`):** Built-in `OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET`, and `TOP SECRET` lattice with required markings (`CABINET`, `NATIONAL CABINET`, `LEGAL PRIVILEGE`, `PERSONAL PRIVACY`) and dissemination groups (`AUSTEO`, `AGAO`, `REL FVEY`); built-in `one-way-low-to-high`, `bidirectional-controlled`, and `external-exchange` policies (`/api/v4/transfer/policy/*`).
  - **Production Transfer API Controls (`/api/v4/transfer/submit`):** `Idempotency-Key` deduplication with 24-hour SQLite persistence and `409 Conflict` payload-hash checks, per-credential/peer-IP API rate limiter (`GANTRY_API_RATE_LIMIT_RPM`, `X-RateLimit-*`, `429 Too Many Requests`, bounded overflow bucket), and SSRF-checked HMAC-SHA256 signed transfer status callbacks (`X-Gantry-Signature-256`).
  - **Enterprise Identity — Pure-Rust RFC 6238 TOTP MFA, OIDC/SSO PKCE & AD/LDAP Config (`/api/v4/auth/mfa/*`, `/api/v4/auth/sso/*`, `/api/v4/auth/oidc/*`, `/api/v4/auth/directory`):** Zero-dependency SHA-1/HMAC-SHA1/Base32/TOTP authenticator enrollment with atomic replay-step advancement, single-use SHA-256 recovery codes, session invalidation on MFA enable, OIDC Authorization Code + PKCE (`S256`) state tracking with housekeeping purge, TLS-only AD/LDAP configuration, and 2 new MCP tools (23 total).
  - **External Entity Dropboxes, Watched-Folder Connectors & Retention Expiry (`/api/v4/shares/*`, `/api/v4/public/share/*`, `/api/v4/transfer/connectors/*`):** Time-limited, usage-capped, passphrase-protected write-only/read-only/read-write external share links with atomic SQLite use-reservation and passphrase-lockout revocation; confined watched-folder connectors with symlink/traversal rejection; automated housekeeping expiry; and the **Cross-Domain Transfers, Shares & Identity** React workbench (`/transfers`).
- Open-source community & governance documentation: `SECURITY.md`, `CODE_OF_CONDUCT.md`, `NOTICE`, `SUPPORT.md`, `CHANGELOG.md`, expanded `CONTRIBUTING.md`, GitHub issue forms, pull request template, `CODEOWNERS`, Dependabot configuration, and `.editorconfig`.

### Security
- **Benchmark harness: pypdf CVE-2026-156183 (GHSA-rvrg-hgq3-7xhv) exposure reduced.** `scripts/benchmark-suite.py` now parses untrusted PDFs with pypdf only in a child process capped by memory (`GANTRY_BENCH_PYPDF_MEM_MB`, default 1024) and wall-clock time (`GANTRY_BENCH_PYPDF_TIMEOUT_S`, default 120); a killed or timed-out child degrades to raw-token grading (fail-closed). Python deps are pinned in `scripts/requirements-benchmark.txt` (`pypdf==7.4.2`, still affected; no fixed release yet). Follow-up: upgrade pypdf once a release containing py-pdf/pypdf@2550097 ships.
- **Cloudflare 10-Step Security Audit Remediation (358 Confirmed Findings & Primitives Fixed Across 86 Files):**
  - Enforced true document-to-document security lattice dominance (`ClassificationEngine::document_dominates`), per-row `is_accessible` checks + nested result/list source redaction, uniform `404 Not Found` anti-oracle responses on cross-clearance lookups, and atomic SQLite `Immediate` transactions across user, MFA, OIDC, alert, submission, workflow, and idempotency mutations.
  - Hardened auth & worker boundaries: required `current_password` for MFA enroll/disable, rotated sessions & revoked pre-MFA API keys on MFA activation, blocked browser session cookies on `/api/v1/service/*` worker routes (CSRF defense), bound worker blob access to active task leases, bounded Argon2/WebSocket/packing concurrency, and revalidated live user/session/clearance state over WebSockets.
  - Hardened CDR, ICAP & parsers: enabled `--cdr-sandbox` by default, removed lexical fallback on malformed PDFs, failed closed on unsupported/compressed/206 ICAP payloads, added single-EOCD & bounded ZIP64 pre-validation (`validate_zip_bytes`), added NUL-tolerant HTML/SVG polyglot detection, implemented true in-memory `dispatch_ephemeral` for `PersistMode::Never`, and pinned GitHub Actions to commit SHAs.
- **Linux `seccomp-bpf` Kernel Parser Sandbox (`crates/gantry-server/src/seccomp.rs` & `cdr_sandbox.rs`):**
  - Added strict `seccomp-bpf` syscall filtering (`PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, zero-filesystem, zero-network, zero-exec/clone, W^X `PROT_EXEC` denial -> `SECCOMP_RET_KILL_PROCESS` / `SIGSYS`) on Linux `x86_64` and `aarch64`.
  - Extended worker isolation (`gantry --parser-worker`) to cover all 5 untrusted triage parsers (`Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp`, `VulnSbom`) alongside Deep CDR (`--cdr-worker`), disabled `rayon` thread-spawning in `lopdf`, added `--sandbox-selftest` (+ `open`/`socket`/`exec` probes), and surfaced live `sandbox_mode` in `/api/v4/system/status` and the System Status UI.
- **Real-World CDR Verification Gauntlet & EXIF Orientation Baking:** Added `scripts/cdr-gauntlet.py` (29-case live verification suite using independent LibreOffice, Poppler `pdfinfo`/`pdftoppm` visual diff, `openpyxl`, `Pillow`, `unzip`, ICAP, and `seccomp-bpf` triage verification with `--corpus-dir` support) and updated image CDR (`crates/gantry-services/src/cdr/image.rs`) to bake EXIF orientation upright into pixels before stripping EXIF metadata.
- **Product Positioning & Buyer Assurance Guide:** Added `docs/PRODUCT_POSITIONING.md` and embedded `/docs/positioning` page documenting what Gantry owns natively vs. where it integrates with third-party giants (OPSWAT MetaDefender Core, MDE, ClamAV, CAPEv2, OIDC IdPs, SIEMs) and verifiable malicious-file containment controls.
- Upgraded `rusqlite` (`0.43`), `lopdf` (`0.48`), `quick-xml` (`0.42`), and `zip` (`9.10`) to remediate 10 RustSec advisories.

---

## Before the first release (18 December 2026)

### Added
- **Single-Binary 7-Crate Rust Workspace + Embedded React 19 Console:** `gantry-markings`, `gantry-models`, `gantry-identify`, `gantry-store`, `gantry-services`, `gantry-core`, and `gantry-server`, with embedded Vite 6 + React 19 + TypeScript + Tailwind CSS v4 SPA via `rust-embed`.
- **5-Stage DAG Analysis Pipeline & 12 Built-in Services:** `SafelistBadlist`, `Extract`, `Characterize`, `BinaryInspector`, `FrankenStrings`, `YaraScanner` (pure-Rust YARA engine with 12 built-in rules), `ScriptDocAnalyzer`, `ClamAV` (pure-Rust async TCP `zINSTREAM`), `MetaDefender`, `VirusTotal`, `CapeSandbox`, and `CdrSanitizer`.
- **Enterprise Spec-Driven Pure-Rust CDR:** Policy-driven (`Allow` / `Sanitise` / `Disallow`) rebuilders for PDF (`lopdf`), OOXML (`quick-xml` + `zip`, `.docm`→`.docx` / `.xlsm`→`.xlsx` / `.pptm`→`.pptx`), Images (JPEG, PNG, GIF, BMP, WebP pixel re-encode), HTML/SVG, and Recursive ZIP archives with permanent numeric item ID catalogue (`1001..9006`), dynamic policy API (`/api/v4/cdr/protect/`, `/api/v4/cdr/policy/`), and RFC 3507 ICAP server (`:1344`).
- **Assemblyline v4-Compatible REST API, OpenAPI 3.1.0, WebSockets & MCP:** Full `/api/v4/*` REST API, `/api/v4/openapi.json`, Strelka-inspired synchronous fast-path ingress (`/api/v4/ingest/`), live WebSocket streams (`/api/v4/ws/*`), external worker protocol (`/api/v1/service/*`), and 17-tool built-in Model Context Protocol server (`/api/v4/mcp`).
- **SIEM Output Sinks & TLP 2.0 Classification:** CEF Syslog, Microsoft Sentinel DCE/DCR, Elastic ECS 8.11 (NDJSON / `_bulk`), and generic webhooks; full hierarchical TLP 2.0 lattice (`TLP:CLEAR` through `TLP:RED`) enforced across search, point lookups, WebSockets, workflows, and MCP.
- **Packaging & CI:** Multi-stage non-root `Dockerfile`, hardened `docker-compose.yml`, and GitHub Actions CI covering frontend build/audit, Rust `fmt`/`clippy`/`test`, `cargo-audit`, and live container smoke tests.

[Unreleased]: https://github.com/jusso-dev/gantry/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/jusso-dev/gantry/releases/tag/v0.1.0
