# Security labels

A protective marking is written for people. A label says the same to programs: it is kept in the properties of a file, and other systems use it to decide who may open the file and where it may go. Gantry reads two kinds:

- **Microsoft Purview** sensitivity labels, which Office puts into documents and emails
- **STANAG 4774** confidentiality labels, which NATO, its members, and their partners use. STANAG 4778 describes how they are bound to a file.

## Where Gantry finds them

| File | Purview | STANAG 4774 |
| --- | --- | --- |
| Word, Excel, PowerPoint | `docMetadata/LabelInfo.xml` and the custom properties | `customXml` parts |
| PDF | Document properties | XML properties (XMP) |
| JPEG, PNG, and other pictures | | XML properties (XMP) |
| Email | `msip_labels` header | `Binding-Data` header |
| Any other file | | A file next to it, called `name.bdo` or `name.xmp`, in the same archive |
| Trusted Data Format (`.tdf`, `.ztdf`), as in ACP-240 | | Assertions in its manifest |

Labels in archives, attachments, and forwarded messages count as well.

## What a label stands for

A transfer policy says which marking a label stands for, under **Security labels** when you edit it in **Transfers → Policies & submit**:

| Label | Stands for |
| --- | --- |
| `NATO RESTRICTED` | `OFFICIAL: Sensitive` |
| `2096f6a2-d2f7-48be-b329-b73aaa526e5d` | `PROTECTED` |

These are examples. Which marking a partner's level corresponds to is laid down in your agreements with them, so Gantry does not guess.

- A label of STANAG 4774 is named by its policy and its level.
- A Purview label is named by its ID or its name.
- One that follows Australian rules (`AUS`, `PSPF`, and the like) or TLP, or whose Purview name has a marking in it, does not need an entry.
- A file with any other label is held, if the policy checks markings.

What the label stands for then counts like a marking in the text: if it is higher than declared, or than the destination allows, the file is held.

Labels can also say who may have a file:

- `Releasable to: AUS, GBR` counts as the caveat `REL TO`. It has to be declared, and a policy can hold it.
- Other categories that limit who may have the file, such as a special category designator, always hold it.
- Categories that are only there to inform do not.

## They stay in cleaned files

CDR takes the properties of a file out, because they name people and systems. It keeps the labels: each is written again, with nothing but its policy, level, categories, and date, or with the IDs and the name of a Purview label. So the systems behind Gantry still know how to handle the file.

`Security Labels` in a [CDR policy](reference/console/policies.md) turns that off: with `Sanitise`, labels go as well.

## Limits

- Signatures over a label (`Signature` in STANAG 4778) are not checked, and do not stay, because cleaning changes the file that was signed.
- Files in the Trusted Data Format are encrypted. Gantry reads their label, and cannot check what is in them.
- In pictures, labels are read but do not stay.
