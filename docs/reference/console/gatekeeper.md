# Gatekeeper

> Route: `/gatekeeper` (tabs: `?tab=dlp`, `?tab=sbom`, `?tab=feeds`) · Source: `frontend/src/pages/GatekeeperPage.tsx`, `frontend/src/components/{DlpPolicyDialog,ThreatPlatforms}.tsx`, `crates/gantry-server/src/routes/gatekeeper.rs` · Access: any signed-in user can try files and look things up; only administrators can change anything

![Gatekeeper page](../../assets/screenshots/08-gatekeeper.png)

## Purpose and access

The Gatekeeper decides whether a file may pass: whether it is what its name says, whether it is malicious, whether it has sensitive data, whether it could be cleaned, and whether it has known vulnerabilities. Transfers, shares, and watched folders use its profiles. The page is in the group **Clean & transfer**.

| Tab | Address | What it is for |
| --- | --- | --- |
| **Profiles** | `/gatekeeper` | Which checks a file has to pass, and trying a file |
| **Sensitive data** | `?tab=dlp` | What counts as sensitive (DLP policies), and looking for it in a file |
| **Vulnerabilities** | `?tab=sbom` | The software in a file, and its known vulnerabilities |
| **Threat feeds** | `?tab=feeds` | Where the badlist gets its entries, and looking up an indicator |

What you entered in a tab, and its results, are gone when you go to another tab.

## Profiles

The table says what each profile does. Hover over a name for its description.

| Column | What it says |
| --- | --- |
| **Wrong file type** | What happens if a file is not what its name says: block, warn, or allow |
| **Threat score from** | From which score on, and what happens then |
| **Sensitive data** | What the profile does with it, or **By policy** and the DLP policy that decides |
| **Vulnerabilities** | From which severity on a file is blocked |
| **Locked archives** | What happens with archives and documents that need a password |
| **Cleaned with** | The [CDR policy](policies.md), and whether a watermark is added |

Four profiles come with Gantry:

| Profile | What it is for | Score | Wrong type | Sensitive data | Cleaned with | Vulnerabilities | Locked | Threats |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `default` | Everyday files. Threats are blocked, and locked archives are held. | 500 | Warn | By policy `default` (only reported where an older version made the profile) | `default` | Allow | Hold | Block |
| `zero-trust` | Uploads from the web. Sensitive data is blacked out, and anything doubtful is blocked. | 300 | Block | Redact (`strict`) | `strict`, watermark | Block critical | Block | Block |
| `email-gateway` | Attachments of emails. Threats and locked archives are held, and sensitive data is blocked. | 500 | Block | Block (`default`) | `default` | Block high | Hold | Hold |
| `kiosk` | Files from USB sticks and other media. The strictest one. | 100 | Block | Block (`strict`) | `strict`, watermark | Block high | Block | Block |

### Try a file

1. Choose the **Profile**.
2. Choose **Upload file** and then **Choose file**, or **Paste text**. There are samples to see how the checks work.
3. Click **Check file**. Nothing is stored or sent on.

| Result | Meaning |
| --- | --- |
| **Allowed** | Nothing had to be changed |
| **Cleaned** | It can leave without what was taken out |
| **Held** | A reviewer has to decide about it |
| **Blocked** | The reasons are listed below |

If sensitive data was found and the file may leave with it, the result says so. **Download clean output** or **Download redacted output** has the file as it would leave. The table below says what each check did: **File type**, **Threat score**, **Sensitive data**, **Cleaning**, and **Vulnerabilities**.

### Make or change a profile

For administrators. Click **New profile**, or **Edit** in a row, and fill in the form below the table.

| Field | What it does |
| --- | --- |
| **Profile name** | Lower-case letters, digits, `-`, and `_`. It cannot be changed later. |
| **Channel** | A note on where the files come from, such as `email` |
| **Threat score from** | From this score on, a file is a threat. 500 at first. |
| **What happens then** | Both **Block** and **Hold** keep the file from leaving. With **Hold**, a reviewer gets the cleaned copy and can release that. With **Block**, only an administrator can release the file, as it was sent. **Clean** lets the cleaned file go. It also decides what happens if a check fails: with **Hold** the file is held, otherwise blocked. |
| **Sensitive data** | **As the DLP policy says**, or one action for everything that the policy looks for: report, redact, or block. **Off** looks for nothing. |
| **Policy for sensitive data** | The DLP policy, from the tab **Sensitive data** |
| **Cleaned with** | The [CDR policy](policies.md) |
| **Vulnerabilities** | From which severity on a file is blocked, or **None (report only)** |
| **Locked archives** | **Hold**, **Block**, or **Allow** |
| **Verify true file type**, **Block type mismatch** | Whether Gantry compares the content with the name, and whether a difference blocks the file |
| **Enable CDR** | Whether files are cleaned |
| **Apply watermark** | Whether cleaned files get a watermark |

Click **Save profile**.

Profiles that came with Gantry can be changed, but not deleted. If you delete one of your own, whatever names it is refused from then on, so change the shares and folders that use it first.

## Sensitive data

A DLP policy says what to look for, and what happens when it is found. A policy counts where a profile uses it, and the setting of the profile comes first.

| Column | What it covers |
| --- | --- |
| **Keys and tokens** | Private keys, and keys and tokens of AWS, GitHub, Google Cloud, Slack, and Stripe. Not passwords. |
| **Card and bank numbers** | Card numbers, IBANs, BSBs, ABNs, and ACNs |
| **Government IDs** | Tax file, Medicare, and Australian passport numbers, and US social security numbers |
| **Personal data** | Email addresses and phone numbers |
| **Own rules** | How many patterns of your own the policy has |

### Make or change a DLP policy

For administrators. Click **New policy**, or **Edit** in a row. A new policy starts as a copy of another one.

1. For each kind, choose **Allow** (do not look for it), **Detect** (report it), **Redact** (replace it), or **Block** (refuse the file). If something is redacted, **Replace it with** has the text that takes its place.
2. Under **Own rules**, **Add rule** looks for a pattern of your own, written as a [regular expression](https://docs.rs/regex/latest/regex/#syntax). `CAB-\d{4,6}` finds CAB-20417, and `(?i)\bproject wattle\b` finds these words in upper or lower case. A policy can have 64 rules. A pattern with a mistake is refused, with the reason next to it.
3. The form names the profiles that use the policy, and what they make of it. If none does, choose the policy in a profile, or it has no effect.
4. Click **Save**.

While **This policy is on** is not ticked, nothing is looked for where the policy is used. **Reset** gives `default`, `strict`, and `redact` their first settings again. **Delete** removes others.

Transfer policies that ask for **It has no sensitive data** hold a file for anything that is found, also if it is only reported.

### Look for sensitive data

1. Choose the **Policy**, and **Paste text** or **Upload file** (text, CSV, HTML, Word, Excel, or PDF).
2. Tick **Black out what is found** for a copy without it.
3. Click **Scan**.

The result says how much was found, and whether the policy blocks the file. The table has the rule, where it was found, and the match, with most of it hidden. **Show result** shows a short text with the data blacked out, and **Download** saves it.

## Vulnerabilities

1. Choose **Upload file**, for a lock file, an archive, or a Windows program, or **Paste manifest**. If you paste, the **Filename** says which kind it is, such as `package-lock.json`.
2. Click **Check file**.

**Vulnerabilities** has the advisories, with the installed version and the one that fixes it. **Packages** has everything that was found, and can be narrowed. **Download as CycloneDX** saves the list as a software bill of materials (`sbom.cdx.json`).

Gantry reads the lock files of npm, Yarn, pnpm, Python (pip, Poetry, uv, PDM, Pipenv), Cargo, Go, Maven, Composer, Bundler, NuGet, and Gradle. It checks them against advisories that it has with it, and needs no connection to the internet. If it does not know the format, the lists are empty.

## Threat feeds

### Threat intelligence platforms

For administrators. OpenCTI, MISP, and TAXII 2.1 servers that fill the [badlist](lists.md). Each row says how often it is synced, when it last was, and what went wrong.

Click **Add platform**, and enter the kind, a name, the address (for TAXII also the **Collection ID**), how to sign in, how often to **Sync**, and the **Marking** for indicators that have none. For MISP, **Only with these tags** narrows what is fetched.

- **Look indicators up there**: the platform is asked when somebody looks something up below, so it sees what they look for.
- **Administrators may send findings there**: through the API. Nothing is sent by itself.

**Test** signs in without fetching anything. **Sync now** fetches what is new. **Delete** removes the connection; indicators that came from it stay on the badlist.

### Import a threat feed

For administrators, for networks without a connection. Choose the **Format**, paste the feed under **Content** or click **Load from file**, and click **Import feed**.

| Format | Where the entries go |
| --- | --- |
| **MalwareBazaar SHA-256**, **ThreatFox IOC JSON**, **STIX 2.1 Bundle** | The badlist |
| **YARA Ruleset Bundle** | The [signatures](signatures.md) |
| **OSV Advisory Bundle** | Nowhere: it is only checked. Put the file on the server, and set `GANTRY_OSV_BUNDLE_PATH`. |

Up to 5,000 entries are taken at once. Entries that you turned off stay off if you import them again.

### Look up an indicator

Choose the **Kind** (IP, domain, URL, or hash) and the **Classification**, enter the **Indicator**, and click **Look up**. The answer says how many sources know it as malicious.

Gantry asks the badlist first, then what it remembers from earlier, then platforms that are set up for it, and last MetaDefender Cloud, if there is a key for it. Nothing with a high marking is sent to outside services: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. The page says so when you choose one.

### MetaDefender Cloud

Only there if a key is set up (`GANTRY_METADEFENDER_API_KEY`). It says whether the service answers, and how much of the quota is left. Only **Check** by an administrator asks it anew. Others see the last answer.

## Messages

| Message | Meaning |
| --- | --- |
| `Gatekeeper profile '<name>' not found`, `DLP policy '<name>' not found`, `CDR policy '<name>' not found` | Something names a policy or profile that was deleted. The file is refused, not let through. |
| `Payload size <n> bytes exceeds maximum allowed <max> bytes` | The file is larger than [`--max-file-mib`](../CONFIGURATION.md) allows |
| `Invalid hash IOC '<value>'; …` | A hash has 32, 40, or 64 digits |
| `External threat intelligence lookup rate limit exceeded; retry later` | At most 30 lookups in a minute for each person |

## API

| Method | Path | Used by |
| --- | --- | --- |
| GET, PUT, DELETE | `/api/v4/gatekeeper/profile`, `/{name}` | Profiles |
| POST | `/api/v4/gatekeeper/evaluate` | **Try a file** |
| GET, PUT, DELETE | `/api/v4/dlp/policy`, `/{name}` | DLP policies |
| POST | `/api/v4/dlp/scan` | **Scan** |
| POST | `/api/v4/sbom/assess` | **Vulnerabilities** |
| GET, POST, DELETE | `/api/v4/intel/tip`, `/{id}`, `/{id}/test`, `/{id}/sync` | Threat intelligence platforms |
| POST | `/api/v4/feeds/import` | **Import feed** |
| POST | `/api/v4/intel/ioc` | **Look up** |
| GET | `/api/v4/intel/metadefender/status` | MetaDefender Cloud |

Reading, trying, and looking up needs a signed-in user. The rest needs an administrator, with an API key one that has `E`.
