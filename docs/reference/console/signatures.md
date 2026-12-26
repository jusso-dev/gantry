# Signatures (YARA)

> Route: `/manage/signatures` · Source: `frontend/src/pages/SignaturesPage.tsx`, `crates/gantry-services/src/yara_scanner.rs` · Access: any signed-in user can look; only administrators can change signatures

## Purpose and access

The YARA rules that Gantry checks files with, those that came with it and your own. The page is **Detection → Signatures**.

| Column | Content |
| --- | --- |
| **Rule** | The name and the description |
| **Status** | **Deployed** rules are used. **Noisy** and **Disabled** ones are kept, but not used. |
| **Source** | **Built-in** for those that came with Gantry |
| **Hits** | How often the rule matched. Results that were reused do not count, and neither do files that are marked higher than the rule. |
| **Modified** | When it was last changed |

The page shows the newest 100. The filter finds words anywhere in a rule, and queries such as `status:NOISY` or `source:custom` (see [Search](search.md#searchable-fields)).

## Add a rule

1. Click **New signature**, and enter a **Name**. The **Description** says what the rule finds.
2. Paste the rule into **YARA rule**. One signature can have up to 64 rules.
3. Click **Try on stored files** to see what it would have found among the files that Gantry has. That opens [Hunt](hunt.md), and nothing you entered is lost.
4. Choose the **Status**. **Deployed** uses the rule from the next file on.
5. Click **Save signature**.

A rule with a mistake is refused, and the message says where. So is one that needs something Gantry does not have, such as the `pe` module.

Files that were analysed before are not looked at again. Use [Hunt](hunt.md) for those, or submit a file again with **Scan again, even if the result is known**.

## Change or delete a rule

- Choose another **Status** in the row. It counts at once.
- The crosshair tries the rule on stored files, the pencil opens it, and the bin deletes it after a question.

## API

- `GET /api/v4/signature`, `/{id}`: any signed-in user, within their clearance
- `POST /api/v4/signature`, `PUT`, `DELETE /api/v4/signature/{id}`, `PUT /api/v4/signature/change_status/{id}/{status}`: administrators
