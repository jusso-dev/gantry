# Gantry Microsoft Sentinel Content Hub Solution

This package provides a ready-to-deploy **Microsoft Sentinel Content Hub** solution for **Gantry** (Cross-Domain File Security, Deep CDR, Malware Triage, and Transfer Governance).

## Contents

| Path | Description |
| --- | --- |
| `DataConnectors/GantryCCF_DCR.json` | ARM template provisioning the `GantryEvents_CL` custom Log Analytics table, Data Collection Endpoint (DCE), and Codeless Connector Framework (CCF) Data Collection Rule (DCR) for Logs Ingestion API push. |
| `Parsers/GantryEvents.yaml` | KQL parser normalizing Gantry malware triage, Deep CDR, cross-domain transfer, protective marking, diode sequence, and tamper-evident audit events. |
| `Workbooks/GantryCrossDomainOverview.json` | Azure Sentinel Workbook visualizing transfer flows, CDR disarmament outcomes, marking/MIP mismatches, blocked threats, and diode channel health. |
| `AnalyticRules/GantrySecurityRules.yaml` | Five scheduled Analytics Rules mapped to MITRE ATT&CK and Australian ISM controls (marking mismatch/downgrade, SoD bypass, malware/disallowed CDR, diode gap/replay, and audit chain integrity). |

## Deployment Steps

1. **Deploy the DCE, Custom Table, and DCR:**
   ```bash
   az deployment group create \
     --resource-group <sentinel-rg> \
     --template-file DataConnectors/GantryCCF_DCR.json \
     --parameters workspaceName=<log-analytics-workspace> location=australiaeast
   ```
2. **Grant Logs Ingestion Permission:**
   Assign the **Monitoring Metrics Publisher** role on the deployed DCR to the Microsoft Entra ID app registration or Managed Identity used by Gantry.
3. **Configure the Sentinel Sink in Gantry:**
   In Gantry (**System → SIEM Sinks → Add Sink → Microsoft Sentinel**), provide the DCR ingestion URI, immutable ID, stream name (`Custom-GantryEvents_CL`), and OAuth2/shared-key credentials.
4. **Install Parser, Workbook, and Analytics Rules:**
   Import `Parsers/GantryEvents.yaml` as a workspace KQL function named `GantryEvents`, import `Workbooks/GantryCrossDomainOverview.json` under **Sentinel → Workbooks → Add Workbook → Advanced Editor**, and import `AnalyticRules/GantrySecurityRules.yaml` under **Sentinel → Analytics**.
