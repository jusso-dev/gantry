# Transfers

> Route: `/transfers` (optional `?tab=<tab>` and `?id=<transfer ID>`) · Source: `frontend/src/pages/TransfersPage.tsx`, `frontend/src/components/{TransferPolicyDialog,ReviewContent,WatchedFolders}.tsx`, `crates/gantry-server/src/routes/transfers.rs` · Access: any signed-in user; what they can do depends on their role

![Transfers page](../../assets/screenshots/09-transfers.png)

## Purpose and access

Send files from one system to another under a transfer policy, decide about files that are held, let people outside send or download files, and let Gantry watch folders. It is in the group **Clean & transfer**.

| Tab | Address | What it is for |
| --- | --- | --- |
| **Quarantine** | `/transfers` | Transfers, and decisions about those that are held. The number is how many wait for a decision. |
| **Send a file** | `?tab=send` | Send one file |
| **Policies** | `?tab=policies` | Which way files may go, and what is asked of them first |
| **External shares** | `?tab=shares` | Links for people without an account |
| **Watched folders** | `?tab=folders` | Folders and stores that Gantry takes files from by itself. Only administrators see it. |

`/transfers?id=<transfer ID>` opens the **Quarantine** tab with that transfer selected, however old it is. Two-factor authentication is on [Account](account.md#two-factor-authentication), and single sign-on is on [Users](users.md#single-sign-on).

| What | Who |
| --- | --- |
| Send a file | Everybody, if the marking of the file is within their clearance |
| See transfers | Approvers, auditors, and administrators see all within their clearance. Others see their own. |
| Approve, reject, or mark as remediated | Approvers and administrators, but never for a file that they submitted or sponsored |
| **Urgent override** | Administrators, if the policy allows it |
| Download a released file | Whoever submitted it, approvers, auditors, and administrators |
| Change transfer policies | Administrators. Others do not see the words, caveats, and passwords of a policy. |
| Create a share for sending files | Everybody. Those who are not administrators can have 50 active shares. |
| Create a share for downloading | Approvers and administrators |
| See and revoke shares | Administrators see and revoke all. Auditors see all. Others see and revoke their own. |
| Watched folders | Administrators |

With an API key, administration also needs the `E` permission, and a share for downloading needs `R`.

## Quarantine

The list has those that wait for a decision first, then the newest. **All**, **Pending review**, **Released**, **Rejected**, **Remediated**, and **Expired** narrow it, and so does the text field (name, submitter, domain, ID, or reason). Both only look at the transfers that are loaded. **Load older transfers** gets more.

Each entry says from where to where the file goes, its marking, who sent it, and, while it waits, why it is held and when it expires. Released ones have **Download**.

A click shows the transfer on the right, or below on a narrow screen: the submitter, direction, domains, marking, policy, profile, ID, SHA-256, purpose, how long it is kept, and **Why it is held**.

| Why it is held | Code in the API |
| --- | --- |
| Goes to a lower marking | `high_to_low_release` |
| May be malicious | `threat_score_exceeded` |
| Has sensitive data | `dlp_violation` |
| Could not be cleaned | `cdr_disallowed` |
| Locked with a password | `encrypted_archive` |
| Unknown kind of file | `unsupported_file_type` |
| Not what its name says | `type_mismatch` |
| Has a known vulnerability | `cve_gate_blocked` |
| Direction not allowed | `directional_blocked` |
| Needs approval | `manual_hold` |
| The marking does not fit | `marking_mismatch` |
| The Purview label does not fit | `mip_label_mismatch` |
| Protected by rights management | `rms_protected` |
| Has a word on the list | `dirty_word_match` |
| Has a caveat that is not allowed | `caveat_blocked` |
| Data does not fit its schema | `structured_data_invalid` |

Only administrators see which word of the policy a file matched.

### Decide about a transfer

1. Select a transfer that is **Pending review**. If you sent it, it says "You sent this file, so somebody else has to approve it.", and there are no buttons. If you are not a reviewer, it says "Only an approver or an administrator can decide."
2. Read what leaves if you approve. It is the cleaned copy, with its new name if that changes, or the file as it was sent.
3. Click **Look at the content** and read to the end. Some policies ask for this before you approve. Next to the button it then says "You read it to the end."
4. Enter a **Reason for your decision**. It is required.
5. Make your decision:
   - **Approve and release**. If the policy needs more people, this records your approval, and the file is released when all have approved. The panel says who has.
   - **Mark remediated**, if it was solved in another way. The file is not released, and the copy that is held is deleted.
   - **Reject**. The file is not released, and the copy that is held is deleted.

Gantry asks before it records a decision. A decided transfer shows who decided, when, why, and whether they had read the content to the end.

**Look at the content** shows the text of the file as it would leave, with its pictures. Markings, sensitive data, and words that the policy names are highlighted, and a click on one in the list goes to the next place. It also lists security labels, hidden text, text that tells an AI what to do, and what could not be shown. Each look is in the audit log.

**Urgent override** is for administrators. It releases the file even if checks failed, if the policy allows that. It never lets a file go down under a policy that forbids it, and never releases a file that rights management protects. The audit log is flagged for a security officer.

### When an approval is refused

| Message | Why |
| --- | --- |
| `Separation of duties violation: …` | You submitted or sponsored it. Administrators are no exception. |
| `Directional policy '<name>' no longer exists; transfer cannot be approved` | The policy was deleted |
| `Policy '<name>' prohibits high-to-low release; …` | The policy does not let files go down. No override helps. |
| `RMS-encrypted files cannot be inspected by the gateway …` | Remove the protection and send the file again |
| `Transfer violates current directional policy …`, `Cannot approve transfer with unresolved security or content-policy hazards …` | Only an administrator can release it, with **Urgent override** |
| `Reviewer '<name>' has already approved transfer '<id>'; …` | Somebody else has to approve too |
| `Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA)…` | Sign in with a second factor. See [Account](account.md#two-factor-authentication). |
| `Transfer '<id>' has expired and cannot be reviewed` | Send the file again |

A download can be refused later for similar reasons: the transfer expired, or its policy was deleted or no longer allows it.

## Send a file

1. Choose **Upload file** or **Paste text**.
2. Choose the **Transfer policy**. **From** and **To** come from it, and can be changed. They are names for the record. What decides the direction is the markings.
3. Choose the **Gatekeeper profile** that checks the file.
4. Set **Marking of the file** and **Marking where it goes**.
5. Say **Why the file is needed**. It is required.
6. Tick **Urgent** if somebody should look at it soon. The file is then always held for a reviewer.
7. Click **Send file**.

**More options** has:

| Field | What it does |
| --- | --- |
| **Password of the file** | Opens a locked ZIP, 7z, or PDF file. At most 256 bytes. Gantry also tries the passwords of the policy, at most 8 in all. |
| **Idempotency key** | For programs that may send the same file twice. The same key with the same file gives the first decision again for 24 hours. **UUID** makes one. The same key with something else is refused with `409`. |
| **Callback URL** | Gets a message when the status changes. It has to be `https://`, and its host has to be in `GANTRY_CALLBACK_ALLOWED_HOSTS`. For a file that goes down, the message comes after the final decision. |

The outcome is next to the form.

| Outcome | Meaning |
| --- | --- |
| **Released** | It passed. **Download cleaned file** has the result if the file was changed. |
| **Held for review** | Somebody has to decide. **Open transfer** shows it in **Quarantine**. |
| **Blocked** | It was refused, and is stored as rejected |

Below it are the threat score, how much sensitive data was found, whether the file was cleaned, and what each of the **Checks** said.

A file is held if the policy does not allow the direction or asks for approval, if a check of the Gatekeeper fails, if not all of it could be scanned or opened, if its markings, labels, words, or caveats do not fit, or if it is urgent.

Transfers that are sent here have no expiry date. The API can set one with `retention_days`.

## Policies

| Column | Content |
| --- | --- |
| **Name** | Hover for the description |
| **Domains** | From where to where |
| **May go to** | A higher, the same, or a lower classification, and the highest that is allowed |
| **Before release** | What is asked of a file. **Weak** says what the policy leaves out. |

Three policies come with Gantry:

| Policy | What it is for |
| --- | --- |
| `one-way-low-to-high` | Files go up from PROTECTED to SECRET once they are cleaned, and nothing comes back down. It cannot be opened for the other direction. |
| `bidirectional-controlled` | Files go both ways once they are cleaned and checked for sensitive data. Somebody has to approve what goes down. |
| `external-exchange` | Files to and from partners are cleaned and checked for sensitive data. Somebody has to approve what goes to a lower marking. |

Administrators have **New policy**, **Edit**, and **Reset** (policies that came with Gantry) or **Delete** (others). Both ask first. If a policy is deleted, transfers under it that wait can no longer be approved, and released ones can no longer be downloaded.

A new policy starts as a copy of another one (**Start with the settings of**). Its name cannot be changed later.

| Part of the form | Settings, with the field of the API |
| --- | --- |
| **From**, **To** | Suggested when somebody sends a file (`source_domain`, `target_domain`). They limit nothing. |
| **Which way files may go** | Higher, lower, or the same classification (`allow_low_to_high`, `allow_high_to_low`, `allow_lateral`), and the **Highest classification of the destination** (`max_target_classification`) |
| **Approval** | Whether files that go down or up need it, how many people have to approve (`required_approvals`, 1 to 10), whether they have to look at the content first (`require_look_before_approval`), and whether administrators may release files against the policy (`allow_urgent_override`) |
| **What has to be true of a file** | It was cleaned (`require_cdr_before_release`), it has no sensitive data (`require_dlp_clean`), and it is not marked too high (`enforce_content_marking_match`) |
| **What holds a file for review** | **Words and phrases** (`dirty_words`), **Caveats** (`blocked_caveats`), and what happens with **Files that Purview encrypted** (`rms_encrypted_policy`) |
| **Security labels** | Which marking a label of Microsoft Purview or STANAG 4774 stands for (`mip_label_map`). See [Security labels](../../SECURITY_LABELS.md). |
| **Locked files** | Passwords to try (`decryption_passwords`), at most 32 |

Directions, the highest classification, and more approvals also count for transfers that are waiting. Words, caveats, labels, and passwords count only for new ones. If a change makes the policy weaker, Gantry lists what is lost and asks first.

## External shares

### Let somebody send or download files

1. Say **Who it is for**, and give the share a **Title (optional)** that they see.
2. Under **They can**, choose `send files`, `download a file`, or `do both`. For a download, enter the **SHA-256 of the file**, which has to be in Gantry.
3. Choose the **Gatekeeper profile** that checks what they send.
4. Set **Hours until it expires** (24 at first, at most 8,760) and **How often it can be used** (1 at first).
5. A **Passphrase (optional)** is a good idea. Send it another way than the link. After 10 wrong ones, the link is revoked.
6. Set **Days to keep files** and **Why they are kept**.
7. Click **Create share**, and then **Copy link**. Gantry does not keep the link, and cannot show it again.

What people send is a transfer under the `external-exchange` policy, with whoever created the share as its sponsor. So they cannot approve it themselves.

A file that is marked higher than the lowest marking can only be shared once it was released through a transfer to a lower marking or to outside, which somebody else approved. The share then ends with that release at the latest.

[External share recipient page](public-share.md) describes what the other side sees.

### The list

**All**, **Active**, and **Revoked** narrow it. An entry says if the share is revoked, expired, or used up, what people can do with it, how often it was used, when it expires, and which files they sent. **Revoke** stops the link at once and for good.

## Watched folders

For administrators. Gantry takes files from these folders by itself, checks them like any other transfer, and delivers what may leave. The table shows how many files each has handled and held, when it last ran, and what went wrong.

### Add a folder

1. Click **Add folder** and give it a **Name**. The ID is made from the name, and stays when the name changes.
2. Set **Folder to watch**, **Released files go to**, and **Held files go to**. They are below `<data-dir>/transfers/`, and none may be inside another or have `..` in it.
3. Choose the **Transfer policy**, the **Gatekeeper profile**, the **Marking of the files**, and the **Marking where they go**.
4. Set **Seconds between checks** (30 at first, at least 5; folders are looked at every 10 seconds at most).
5. If something else empties the folder, untick **Delete files from the folder once Gantry has them**.
6. Click **Save**.

**Run now** takes up to 32 files at once, and says what became of each. The pencil opens the settings. Untick **Watch this folder** to pause it. The bin asks first (**Stop watching**): the settings are deleted, and files that are already in Gantry stay.

Held files are in **Quarantine** too, with the submitter `connector:<id>`. Whoever last saved the folder, or ran it by hand, cannot approve them.

SFTP and SMB servers, S3, Azure Blob, and SharePoint are set up through the [API](../API_REFERENCE.md). They are in the same table, and keep their connection settings when you edit them here.

## API

| Method | Path | Used by |
| --- | --- | --- |
| GET | `/api/v4/transfer/quarantine`, `/{id}` | The list, and a transfer from a link |
| GET | `/api/v4/transfer/quarantine/{id}/content` | **Look at the content** |
| POST | `/api/v4/transfer/quarantine/{id}/review` | The decisions |
| GET | `/api/v4/transfer/quarantine/{id}/download` | **Download** |
| POST | `/api/v4/transfer/submit` | **Send file** |
| GET, PUT, DELETE | `/api/v4/transfer/policy`, `/{name}` | Policies |
| GET, POST, DELETE | `/api/v4/shares`, `/{id}` | External shares |
| GET, PUT, DELETE | `/api/v4/transfer/connectors`, `/{id}` | Watched folders |
| POST | `/api/v4/transfer/connectors/{id}/run` | **Run now** |

Not in the console: receipts, the status of one transfer, and the monthly report (`/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`). The [API reference](../API_REFERENCE.md) has all fields and messages.
