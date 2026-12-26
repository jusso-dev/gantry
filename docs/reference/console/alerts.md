# Alerts

> Route: `/alerts` (optional `?id=<alert_id>`, and the filters `?q=…&status=…&priority=…&verdict=…`) · Source: `frontend/src/pages/AlertsPage.tsx` · Access: any signed-in user, within their clearance

![Alerts triage](../../assets/screenshots/04-alerts-triage.png)

## Purpose and access

What somebody should look at, newest first. A submission raises an alert if

- its score is 500 or more (`GANTRY_ALERT_THRESHOLD` changes the number), or
- whoever submitted it asked for one: with **Raise an alert even if nothing is found** on [Submit](submit.md), or `generate_alert` in the API.

Everybody can work on the alerts that they can see. With an API key, changes need `W`.

## Find alerts

Type a name, a hash, an indicator, or a label and press **Enter**, or choose a status, a priority, or a verdict. Queries work too, such as `labels:PHISHING`, `score:[500 TO *]`, or `owner:alice`. The filters are in the address, so you can send somebody a link to the same list.

The page shows the newest 50 that match. Narrow the list to get to older ones.

| Status | API |
| --- | --- |
| **To assess** | `ASSESS` |
| **Triaged** | `TRIAGED` |
| **Malicious** | `MALICIOUS` |
| **Not malicious** | `NON-MALICIOUS` |

The list follows along when alerts change. An alert that is open does not.

## Work on an alert

Click an alert to open it at the side.

1. **Claim ownership**, so that others know that you are on it. If somebody else owns it, Gantry asks whether you take it over.
2. Look at the file, its hashes, and the **Indicators**: rules, techniques, domains, addresses, and behaviour. **Open submission** has the whole analysis.
3. Give **Your verdict**: **Malicious** or **Not malicious**. The numbers say how many people chose each. That is an opinion, and changes neither the score nor the status.
4. Set the **Status** and the **Priority**.
5. Add **Labels**, such as `PHISHING`. They are stored in upper case. The cross takes one away.

**Export STIX** saves the alert for threat intelligence platforms. **History** says who changed status, priority, or labels, and when.

A [workflow](workflows.md) can do some of this for new alerts by itself.

## Change several at once

Tick them, or the box at the top for all that are shown. Then set the status or the priority, add a label, or claim them. Status and priority change as soon as you choose one, without a question. **Clear** takes the ticks away.

The message says how many were changed. Those that had the value already do not count.

## API

- `GET /api/v4/alert?q=&status=&priority=&verdict=&label=&rows=&offset=&sort=`: the list, at most 500 at a time
- `GET /api/v4/alert/{id}`, and `POST` to `/ownership/{id}`, `/status/{id}`, `/priority/{id}`, `/label/{id}`
- `PUT /api/v4/alert/verdict/{id}/{malicious|non_malicious}`, `DELETE /api/v4/alert/label/{id}/{label}`
- `POST /api/v4/alert/batch`: `{alert_ids, action, value}`, at most 200 alerts. It can also remove a label and give a verdict.
- `GET /api/v4/alert/statistics`: totals
- `GET /api/v4/intel/stix/alert/{id}`: STIX 2.1
