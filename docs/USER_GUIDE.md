# Gantry User & Analyst Guide

> **Gantry is open-source software** (Apache License 2.0). The full source is public at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry), and every feature in this guide is free to use. See [Open Source & Licensing](OPEN_SOURCE.md).
>
> **Need every option?** This guide covers everyday work. For every page in detail, see the [Console Reference](reference/README.md#console-reference).

This guide goes through everyday work in the Gantry console, step by step: getting a safe copy of a file, finding out whether a file is malicious, and moving files from one system to another.

---

## Which page should I use?

| What I want to do | Where | Address |
| --- | --- | --- |
| Get a safe copy of a file | **Clean & transfer → Clean file** | `/clean` |
| Find out whether a file, address, hash, or piece of text is malicious | **Triage → Submit** | `/submit` |
| Look at earlier results | **Triage → Submissions** | `/submissions` |
| Send a file to another system, approve one, or exchange files with somebody outside | **Clean & transfer → Transfers** | `/transfers` |
| Bring files from a USB drive | **Clean & transfer → Drives** | `/drives` |
| Look for sensitive data or known vulnerabilities in a file | **Clean & transfer → Gatekeeper** | `/gatekeeper` |
| Work through what was found | **Triage → Alerts** | `/alerts` |
| Look up a hash, a name, or an address | The field at the top of every page | `/search` |
| See what happened lately | **Triage → Overview** | `/` |

![Gantry Overview](assets/screenshots/01-dashboard.png)

> **Finding your way**
> - The list at the left has the pages in four groups: **Clean & transfer**, **Triage**, **Detection**, and **System**. **Collapse** at the bottom makes it narrow.
> - Search, the documentation, the theme, and your account are at the top. On a small screen, they are in the list too.
> - Press `/` to jump to the search field.
> - **Not updating** at the bottom of the list means that new results do not show up by themselves until the connection is back.

---

## Step 1: Signing in and securing your account

### 1.1 Signing in

![Gantry sign-in page](assets/screenshots/00-login.png)

1. Open Gantry in your browser, enter your **Username** and **Password**, and click **Sign in**. If your organisation uses single sign-on, click **Continue with …** instead.
2. If you use two-factor authentication, enter the code from your authenticator app and click **Verify and sign in**. If you lost your phone, click **Use recovery code** and enter one of the codes that you kept.
3. If somebody else gave you the password, Gantry asks you to choose a new one.

> **New installation:** the first account is `admin`. Its password is what `GANTRY_ADMIN_PASSWORD` had at the first start. If that was not set, Gantry made one, and wrote it to `bootstrap-admin-password.txt` in its data directory.

### 1.2 Two-factor authentication

Turn it on, most of all if you approve transfers.

1. Click your name at the top right, and then **Account**.
2. Under **Two-factor authentication**, click **Set up**, enter your password, and click **Continue**.
3. Add the key to your authenticator app.
4. Click **Copy all** and keep the 8 recovery codes in a safe place. Each works once if you lose the app, and Gantry shows them only now.
5. Enter the 6 digits that the app shows, and click **Turn on**.

If you lose both the app and the codes, an administrator can reset it. If you use single sign-on, your identity provider asks for the second factor, and there is nothing to set up here.

### 1.3 Password, theme, and API keys

All of these are on **Account** too.

- **Change password** signs you out on your other devices, deletes all of your API keys, stops your share links, and turns off workflows that you made.
- **Theme** switches between dark and light. So does the sun or moon at the top.
- **API keys** are for scripts and other programs:
  1. Enter a **Name**, and tick **What the key may do**. **Read** is enough to look things up. **Write** can also submit files and change alerts. **Full access** is for administration, and only administrators see it.
  2. Click **Make a key**, copy it, and click **Done**. It is shown only once.
  3. Programs send it as `Authorization: Bearer <key>`.
  4. **Revoke** stops a key at once.

---

## Step 2: Getting a safe copy of a file

Somebody sent you a file, and you want to open it without a risk. Cleaning (CDR, content disarm and reconstruction) does not guess whether a file is good or bad. It takes the file apart, leaves out macros, scripts, and hidden data, and builds a new one from the rest.

![Gantry Clean file page](assets/screenshots/03-cdr-disarm.png)

1. Open **Clean & transfer → Clean file**.
2. Drop the file on the page, or click to choose one. Gantry cleans PDFs, Office and OpenDocument files, web pages, pictures, video and sound, emails, archives, AI models, and more.
3. Choose a **Policy**:
   - `default` takes out active content and hidden details, and keeps the pictures and the text.
   - `strict` blocks files with macros, scripts, or other active content instead of cleaning them.
   - `permissive` keeps links, pictures, and document details, and takes out macros and scripts.
4. If the file is locked, enter its **File password (optional)**.
5. Click **Clean file**.

| Result | What it means | What to do |
| --- | --- | --- |
| **Cleaned** | Something was taken out | **Download clean file** |
| **Nothing to take out** | The file has nothing that the policy removes | **Download clean file** |
| **Blocked by the policy** | The file has something that the policy does not allow, or it is locked | Read **Why it is blocked**. Enter the password, or choose another policy. |
| **Gantry cannot clean this kind of file** | For example a program | [Submit](#step-3-finding-out-whether-a-file-is-malicious) it to have it analysed |

**What changed** lists what was **Taken out**, what the policy left in, and what was **Repaired**. For an archive, it has the result of every file in it. The XML and JSON reports are for other programs.

---

## Step 3: Finding out whether a file is malicious

### 3.1 Submit it

1. Open **Triage → Submit**.
2. On the tab **File**, drop one or more files. Or paste an address, the SHA-256 of a file that Gantry has, or a script on the tab **URL, hash, or text**. Gantry does not open an address; it only looks at the address itself.
3. Add a **Description (optional)**, such as a case number.
4. Enter the **File password (optional)** if a PDF, ZIP, or 7z file is locked.
5. Choose the **Classification**. With a high one, such as `TLP:RED`, nothing about the file is sent to outside services.
6. Click **Start analysis**. The result opens, and fills in while the services work.

**More options** has how deep archives are unpacked, whether files are scanned again although the result is known, which **Services** look at the file, and **Raise an alert even if nothing is found**. Without that, only a score from 500 on raises an alert.

For a quick look, drop files on **Quick scan** on the **Overview**.

### 3.2 Read the result

![Gantry submission page](assets/screenshots/02-submission-detail.png)

The number at the top is the highest score of a file in the submission. The [detection reference](reference/DETECTION_REFERENCE.md) says how it adds up.

| Verdict | Score | What it means |
| --- | --- | --- |
| **Safe** | below 0 | On your safelist |
| **Info** | 0 to 99 | Nothing malicious was found |
| **Suspicious** | 100 to 499 | Unusual. Take a closer look. |
| **Malicious** | 500 to 999 | Strong signs of malware |
| **Critical** | 1,000 or more | Known malware, or several strong signs |

1. **Detection summary** has the techniques, heuristics, and indicators of all files. Click one to highlight the files that it comes from.
2. **Files** has what was submitted and what was unpacked from it. Click a file to see it at the right.
3. **Results** has a part for each service that found something, and names the others in one line.
4. **Text** is what a person sees of the file, without sensitive data. **Hex** and **Strings** are for a closer look. **Errors** is only there if a service failed.

For the selected file:

- **Clean file** shows what cleaning would take out, and has a clean copy.
- **Download** has the file as a ZIP with the password `infected`, as CaRT, which cannot be run, or as it is. Open malware only on a computer that is made for it.
- **Add to badlist** and **Add to safelist** are for administrators. From then on, every file with this hash is malicious, or safe.

At the top, **Scan again** analyses the same files once more, and **Export** saves the results as JSON or STIX.

### 3.3 Find it again

**Triage → Submissions** has everything that was submitted. Type a name, a hash, or a submitter, or choose a verdict. The filters are in the address, so you can send somebody a link to the same list. **Delete** is there for administrators, and for your own submissions.

---

## Step 4: Working through alerts

A submission raises an alert if its score is 500 or more, or if somebody asked for one.

![Gantry alerts page](assets/screenshots/04-alerts-triage.png)

1. Open **Triage → Alerts**. Narrow the list with the text field, the status, the priority, or the verdict.
2. Click an alert, and then **Claim ownership**, so that others know that you are on it.
3. Look at the file and the **Indicators**. **Open submission** has the whole analysis.
4. Give **Your verdict**. It is an opinion next to those of others, and does not change the status.
5. Set the **Status** (**To assess**, **Triaged**, **Malicious**, or **Not malicious**) and the **Priority**, and add **Labels** such as `PHISHING`.

**Export STIX** saves the alert for threat intelligence platforms, and **History** says who changed what.

To change several at once, tick them, and use the bar that appears above the list.

---

## Step 5: Checking a file for sensitive data and vulnerabilities

**Clean & transfer → Gatekeeper** has the checks that files go through before they may leave.

![Gantry Gatekeeper page](assets/screenshots/08-gatekeeper.png)

### Would this file get through?

On the tab **Profiles**, under **Try a file**, choose a **Profile** and a file, and click **Check file**. The answer is **Allowed**, **Cleaned**, **Held**, or **Blocked**, and the table below says what each check did. Nothing is sent anywhere.

| Profile | What it is for |
| --- | --- |
| `default` | Everyday files. Threats are blocked, and locked archives are held. |
| `zero-trust` | Uploads from the web. Sensitive data is blacked out, and anything doubtful is blocked. |
| `email-gateway` | Attachments of emails. Threats and locked archives are held, and sensitive data is blocked. |
| `kiosk` | Files from USB sticks and other media. The strictest one. |

### Does this file have sensitive data?

1. On the tab **Sensitive data**, under **Look for sensitive data**, choose a **Policy**, and a file or a piece of text.
2. Tick **Black out what is found** if you want a copy without it.
3. Click **Scan**. The table says what was found and where, with most of each match hidden.

Gantry looks for keys and tokens, card and bank numbers, government IDs, personal data, and patterns that an administrator added.

### Does this software have known vulnerabilities?

On the tab **Vulnerabilities**, choose a lock file, an archive, or a Windows program, and click **Check file**. You get the packages in it, their known vulnerabilities, and the versions that fix them. **Download as CycloneDX** saves the list as a software bill of materials.

### Is this address or hash known?

On the tab **Threat feeds**, under **Look up an indicator**, choose the **Kind** and the **Classification**, enter the indicator, and click **Look up**. With a high classification, only your own badlist is asked.

---

## Step 6: Sending and approving files

**Clean & transfer → Transfers** has five tabs: **Quarantine**, **Send a file**, **Policies**, **External shares**, and **Watched folders**.

![Gantry Transfers page](assets/screenshots/09-transfers.png)

### 6.1 Send a file

1. Open the tab **Send a file**, and choose the file.
2. Choose the **Transfer policy**. It fills in **From** and **To**. The tab **Policies** says what each one allows.
3. Choose the **Gatekeeper profile** that checks the file.
4. Set the **Marking of the file** and the **Marking where it goes**. They decide whether the file goes up or down.
5. Say **Why the file is needed**. It is required.
6. Tick **Urgent** if somebody should look at it soon. It is then always held for a reviewer.
7. Click **Send file**.

If the file is locked, its password goes under **More options**.

| Outcome | What it means |
| --- | --- |
| **Released** | It passed. **Download cleaned file** has the result if the file was changed. |
| **Held for review** | Somebody else has to decide. **Open transfer** shows why. |
| **Blocked** | It was refused. **Checks** says why. |

### 6.2 Approve a file

> **You cannot approve your own file.** Somebody else with the role approver or administrator has to do it. That is so for administrators too, and for files that came through a share or folder of yours.

1. Open the tab **Quarantine**. The number says how many files wait.
2. Click a transfer. Read who sent it, where it goes, for what, and **Why it is held**.
3. Click **Look at the content** and read to the end. It shows the text as it would leave, with markings and sensitive data highlighted, and lists what the file hides.
4. Enter the **Reason for your decision**.
5. Choose **Approve and release**, **Mark remediated** (it was solved in another way), or **Reject**. In the last two cases, the file that is held is deleted.

If the policy asks for more than one approval, the file is released when enough people have approved.

**Urgent override** is for administrators and emergencies. It releases a file although checks failed, if the policy allows that, and flags the audit log for a security officer.

### 6.3 Exchange files with somebody outside

A share is a link with which somebody without an account can send or download files.

1. Open the tab **External shares**.
2. Enter **Who it is for**, and choose what **They can** do: `send files`, `download a file`, or `do both`. Downloading needs an approver or administrator, and the SHA-256 of the file.
3. Choose the **Gatekeeper profile**, how long the link works, and how often.
4. Add a **Passphrase (optional)**, and send it another way than the link, such as by phone.
5. Click **Create share**, and then **Copy link**. Gantry cannot show it again.

The list says how often each share was used and what was sent. **Revoke** stops a link at once.

The other side opens the link, enters the passphrase, and clicks **Download**, or **Choose file** and **Upload file**. They then read **Received and cleared**, or **Received — held for review** with a number that they can give you.

---

## Step 7: Finding anything

Press `/` on any page, type, and press **Enter**. The tabs narrow the results to submissions, files, results, alerts, signatures, heuristics, the lists, or workflows. The question mark in the search field shows examples.

| Query | What it finds |
| --- | --- |
| `invoice` | Everything with this word |
| `max_score:>=500` | Submissions that are malicious or critical |
| `sha256:e3b0c442*` | Hashes that start like this |
| `labels:RANSOMWARE` | Alerts with this label |
| `al.yara:*` | Alerts for which a YARA rule matched |
| `type:executable/*` | Programs |
| `created:>now-7d` | Submissions and results of the last seven days |
| `service_name:YaraScanner AND score:>100` | Both conditions. `OR` and `NOT` work too. |

What you look for is in the address, so you can send somebody a link to it. [Search](reference/console/search.md) has all fields.

---

## Words that you will meet

| Word | Meaning |
| --- | --- |
| **CDR** (content disarm and reconstruction) | Taking a file apart, leaving out what could be dangerous, and building a new one from the rest. The console says "cleaning". |
| **DLP** (data loss prevention) | Looking for sensitive data, such as card numbers, tax file numbers, or keys, before a file leaves |
| **SBOM** (software bill of materials) | The list of software in a file or project |
| **TLP** and **PSPF** | Markings that say who may see a file. TLP goes from `TLP:CLEAR` to `TLP:RED`. Australian agencies use `OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET`, and `TOP SECRET`. |
| **Separation of duties** | Nobody can both send a file and approve it |
| **ICAP** | How web proxies and other gateways send files to Gantry |
| **YARA** | A language for rules that recognise malware |
| **CaRT** | A wrapper for malware, so that nobody runs it by mistake |
| **Indicator** (IOC) | A hash, address, or domain that points to an attack |
| **TOTP** | The 6 digits of an authenticator app, which change every 30 seconds |
