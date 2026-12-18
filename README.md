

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

index=botsv3 sourcetype="wineventlog:security" ComputerName="FYODOR-L.froth.ly" (EventCode=4732 OR EventCode=4728)
| rex field=_raw "(?s)Group:.*?Group Name:\s+(?<group>[^\r\n]+)"
| rex field=_raw "(?s)Member:.*?Security ID:\s+(?<member>[^\r\n]+)"
| table _time EventCode group member

<img width="2299" height="1851" alt="image" src="https://github.com/user-attachments/assets/27e6703d-6639-48fc-ad38-bbb16b8ba978" />

finding:

svcvnc was added to "administrators" with event code 4728 which is global group, which means it was given admin rights in that machine (FYODOR-L), it was also added to users, and a third group "none". This all happened within seconds as shown in the screenshot. 

to distigues these events between an employee's rightful doings vs an attacker's doing, I inventigated the contexts around the events.

1. how does the actor log in
2. does it fit their role
3. what happened before
4. what happened afrer

index=botsv3 "FYODOR-L" (sourcetype="wineventlog:security" OR sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational")
| search svcvnc OR vnc OR EventCode=4624 OR EventCode=4720 OR EventCode=4732 OR EventCode=1
| table _time sourcetype EventCode Account_Name Logon_Type Source_Network_Address Image CommandLine
| sort _time

findings:

command line for 4688 events reads: "C:\Windows\system32\net.exe" localgroup administrators svcvnc /add

second event is "C:\Windows\system32\net1.exe" localgroup administrators svcvnc /add which is the helper process. 

this means that the adding of svcvnc to administrators was done using a command line, not GUI. Normal IT usually add accounts to admin groups through management tools not command lines. This is consistent with attacker tradecraft. 

svcvnc looks like a service account meant to blend in. 

the creation of the user, then the immediate elevation to administrator is suspicious. 

unverified: 

whether Fyodor is authorized to do this, and whether svcvnc was ever used afterward.

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/898f4b0e-2540-4454-aee7-7eca289ba28a" />

<img width="3838" height="2139" alt="image" src="https://github.com/user-attachments/assets/c581ec3f-fa34-4405-a15b-aff032aff442" />

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/1381958a-a9ae-44cd-afb8-586622da2018" />

---





