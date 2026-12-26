# Workflows

> Route: `/manage/workflows` · Source: `frontend/src/pages/WorkflowsPage.tsx`, `crates/gantry-core/src/workflow.rs` · Access: any signed-in user can look; only administrators can change or run workflows

## Purpose and access

A workflow sets the status, priority, or labels of new [alerts](alerts.md) that match a query, so that nobody has to do it by hand. The page is **Detection → Workflows**.

The table has the query of each workflow, what it does, how many alerts it changed (**Hits**), and when it last did. **Paused** means that it is off.

## Make a workflow

1. Click **Create workflow**, and enter a **Name**.
2. Enter the **Query for alerts**, such as `labels:PHISHING AND score:>=100`. [Search](search.md#searchable-fields) has the fields of alerts. Try the query on [Alerts](alerts.md) first.
3. Enter **Labels to add, separated by commas**. They are stored in upper case.
4. Choose the **Priority** and the **Status**, or **No change**.
5. Click **Save workflow**. It counts for new alerts from then on.

Change what the form has at first. Saved as it is, the workflow marks every alert with a score of 500 or more as malicious.

## Use it on alerts that exist already

**Run on existing alerts** does so at once, without a question, also if the workflow is paused. The message says how many alerts matched, and how many were changed.

## Change, pause, or delete a workflow

- The pencil opens it. Untick **Workflow enabled for incoming alerts** to pause it.
- The bin asks first. What the workflow changed stays.

## What a workflow does not do

- It never takes labels away.
- It sets the priority only if nobody and no other workflow has set one.
- It does not change a status that is **To assess**, **Malicious**, or **Not malicious** already. It can change **Triaged**.
- If several match, those that set **Malicious** come first, then **Not malicious**, **To assess**, and **Triaged**.
- It does nothing if whoever made it was deactivated, or does not have the clearance for the alert. If somebody loses a role or some of their clearance, their workflows are paused.

What it changed is in the **History** of the alert, with the name of the workflow.

## API

- `GET /api/v4/workflow`, `/{id}`: any signed-in user, within their clearance
- `POST /api/v4/workflow`, `PUT`, `DELETE /api/v4/workflow/{id}`, `POST /api/v4/workflow/{id}/run`: administrators
