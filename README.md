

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

---

pulls only successful logon events from the Windows Security log and group events by account and logon type to look at possible lateral movements by investigating accounts with high hosts numbers, Logon_Type 3 (network) or 10 (remote desktop) from unexpected accounts, or rare accounts with only a few logons. 

index=botsv3 sourcetype="wineventlog:security" EventCode=4624
| stats count dc(ComputerName) as hosts by Account_Name, Logon_Type
| sort - count

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/5a24f829-d004-4cbf-bd82-b719604dd404" />

finding:

SYSTEM has high count, machine accounts (names ending in $), and service accounts log on constantly just to keep Windows running so this is normal.

---

Check privilege and account changes

index=botsv3 sourcetype="wineventlog:security" (EventCode=4720 OR EventCode=4728 OR EventCode=4732 OR EventCode=4672 OR EventCode=4697)
| stats count by EventCode, ComputerName, Account_Name
| sort EventCode

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/afb0747c-1b0e-467a-94ba-7883504e8f31" />

finding: 

4720: a new account svcvnc was created (by FyodorMalteskesko)

confirmed by running:

index=botsv3 sourcetype="wineventlog:security" ComputerName="FYODOR-L.froth.ly" EventCode=4720

and viewing that the creator is FyodorMalteskesko

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/f76a32a8-0712-4aea-8eba-51b9de9306d4" />

4728 and 4732: accounts added to groups on the same host

this is suspocious becuase:

1. A service-style name (svcvnc) created by a regular user, not IT.

2. Group membership right after

15 service installs (4697) on BSTOLL-L, probably noisy but worth checking the service names.

next step: check what groups svcvnc was added to:



