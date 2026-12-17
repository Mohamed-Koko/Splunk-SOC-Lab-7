

# Lab 07: Multi-Source Enterprise Threat Hunting & SOC Investigation (Splunk BOTSv3)

> **Repository Description:** High-volume, multi-source SOC threat hunting and incident investigation using Splunk Enterprise and the BOTSv3 dataset.

| Field | Details |
| :--- | :--- |
| **Analyst** | Mohamed Koko |
| **Date** | December 2026 |
| **Role Focus** | Tier 1/2 SOC Analyst / Threat Hunter |
| **Tools** | Splunk Enterprise (Docker / WSL 2), SPL |
| **Dataset** | Splunk Boss of the SOC v3 (`index=botsv3`) |

## Overview

A hands-on enterprise threat hunting investigation using **Splunk BOTSv3** to pivot across endpoint, network, firewall, and cloud logs, filter baseline noise, identify multiple true-positive findings, and document IOCs and telemetry gaps.

## Environment Orientation & Telemetry Overview

Enumerated available indexes, sourcetypes, and event volumes across **All time** before starting targeted hunting:

```spl
| tstats count where index=* by index, sourcetype | sort -count

