# Services

> Route: `/manage/services` · Source: `frontend/src/pages/ServicesPage.tsx`, `crates/gantry-services/src` · Access: any signed-in user can look; only administrators can change services

![Services page](../../assets/screenshots/05-services.png)

## Purpose and access

The scanners and tools that look at a submission, in the order in which a file goes through them. See what each one does, how often it ran and failed, and turn it on or off. The page is **Detection → Services**.

| Column | Content |
| --- | --- |
| **Name** | **Does not answer** below it means that the engine behind the service cannot be reached |
| **What it does** | |
| **Runs** | And how many **failed**, if there are any |
| Settings | For administrators, a switch and **Configure**. Others see **Off** for a service that is off. |

A service that needs an engine or an account of yours says **Not set up** instead, which leads to [System status](status.md#health). There, **Not set up** has the settings that it needs.

## The services

| When | Service | What it does |
| --- | --- | --- |
| **First: known files** | `SafelistBadlist` | Checks the hash of a file against the safelist and the badlist |
| **Then: what is inside** | `Extract` | Opens archives, disk images, emails, and PDF attachments. What is inside goes through the same checks. |
| **Then: analysis** | `BinaryInspector` | Looks inside Windows, Linux, and macOS programs for packing, strange sections, and suspicious calls |
| | `Characterize` | Says what a file really is, and whether that fits its name |
| | `ClamAV` | Scans files with your ClamAV server |
| | `FrankenStrings` | Finds addresses, paths, and hidden commands in the text of a file |
| | `HiddenTextAnalyzer` | Finds text that nobody sees, and instructions for an AI that reads the file |
| | `IcapMultiAv` | Scans files with antivirus products that speak ICAP, such as Sophos, ESET, Symantec, Trellix, and Trend Micro |
| | `MetaDefenderCore` | Scans files with your own OPSWAT MetaDefender Core |
| | `MicrosoftDefender` | Scans files with Microsoft Defender on this server |
| | `ModelInspector` | Says what an AI model is, and finds those that run code when they are opened, or that work against their users |
| | `ProactiveDlp` | Finds keys and tokens, card and account numbers, government IDs, and personal data |
| | `QrCodeReader` | Reads QR codes, and reports where they lead |
| | `ScriptDocAnalyzer` | Finds macros, scripts, and other active content in documents, PDFs, shortcuts, web pages, and scripts |
| | `VulnSbom` | Lists the software in a file, and its known vulnerabilities |
| | `YaraScanner` | Checks files against the signatures on the [Signatures](signatures.md) page |
| **Then: deeper analysis and outside services** | `CapeSandbox` | Runs files in your CAPEv2 sandbox, and reports what they did |
| | `MetaDefender` | Looks up the hash of a file in OPSWAT MetaDefender Cloud |
| | `MicrosoftDefenderCloud` | Looks up the hash of a file in Microsoft Defender for Endpoint |
| | `VirusTotal` | Looks up the hash of a file in VirusTotal |
| **Last: results** | `CdrSanitizer` | Makes a clean copy of documents, pictures, video, sound, emails, AI models, and archives |

External workers that you attach are in the same table. The [detection reference](../DETECTION_REFERENCE.md) has every service with its findings and scores.

## Turn a service on or off

Use the switch at the end of its row. It counts at once, without a question. A service that is off never runs, also if somebody picks it on [Submit](submit.md).

## Change the settings of a service

1. Click **Configure**.
2. Change what you need:

   | Field | What it does |
   | --- | --- |
   | **Timeout (seconds)** | How long the service may take for one file |
   | **Kinds of files to look at (pattern)** | The file types that it gets, such as `document/.*`. `.*` is all. |
   | **Kinds of files to leave out (pattern)** | File types that it does not get |
   | **Settings (JSON)** | Settings of the service itself, such as `{ "addr": "clamav.internal:3310" }` for ClamAV. They replace all that were there. Addresses that Gantry must not connect to are refused. |

3. Click **Save changes**.

Check a pattern before you save it: one with a mistake is not refused. With a mistake in **Kinds of files to look at (pattern)**, the service gets no files at all.

Each change is in the audit log, with the values before and after.

## API

- `GET /api/v4/service/all`: any signed-in user. Only administrators see `config`.
- `PUT /api/v4/service/{name}`: administrators. It also takes `disable_cache`, `default_result_classification`, `description`, `category`, `stage`, and `submission_params`.
- `GET /api/v4/av/health`: whether the engines answer
