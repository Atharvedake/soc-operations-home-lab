# SOC INCIDENT INVESTIGATION REPORT — INC-004

## 1. Executive Summary
Simulated endpoint execution and persistence techniques—Base64-encoded PowerShell (`T1059.001`), Scheduled Task creation (`T1053.005`), and Registry Run key modification (`T1547.001`)—were executed on domain controller `winserver-dc` (`10.10.10.5` / `192.168.56.103`) and detected in real time by **Sysmon64** and **Wazuh SIEM**. Detection coverage combined Wazuh's native `Rule 92057` (Level 12) with custom detection engineering rules `Rule 100021` (Level 10) and `Rule 100022` (Level 12, chained onto `Rule 92300`).

---

## 2. Incident Overview
| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-004` |
| **Classification** | Execution & Endpoint Persistence (Encoded PowerShell, Scheduled Task, Registry Run Key) |
| **Severity** | **High** (Multiple Level 10–12 Persistence & Obfuscated Execution Alerts) |
| **Status** | Eradicated / Documented (Controlled Lab Simulation) |
| **Analyst** | Atharv Edake |

---

## 3. Alert Information
- **SIEM Manager:** `wazuh-server` (`10.10.10.3`)
- **Primary Alerts (`winserver-dc`, Agent ID `002`):**
  - `Rule 92057` (Level 12): `Powershell.exe spawned a powershell process which executed a base64 encoded command`
  - `Rule 100021` (Level 10): `Custom Detection: Scheduled Task Persistence Created via schtasks.exe`
  - `Rule 100022` (Level 12): `Custom Detection: Registry Run Key Persistence Modified (Sysmon Event 13)`

---

## 4. Affected Assets
| Asset Name | Agent ID | IP Address | OS | Telemetry |
| :--- | :--- | :--- | :--- | :--- |
| `winserver-dc` (`WIN-2N1T3H0FJIJ.Soclab.local`) | `002` | `10.10.10.5` / `192.168.56.103` | Windows Server 2022 (`soclab.local`) | Sysmon64 (`Event ID 1`, `13`) + TaskScheduler (`106`, `141`) |

---

## 5. Technical Investigation
1. **Encoded PowerShell Execution (`19:18 IST` / `13:48Z`):**
   - Sysmon Event ID `1` recorded `powershell.exe` spawning a child `powershell.exe` (`PID 5976`) with `-NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABhAGIALQBFAG4AYwBvAGQAZQBkAC0AVABlAHMAdAAiAA==` (decodes to benign `Write-Output "SOC-Lab-Encoded-Test"`).
   - Triggered Wazuh `Rule 92057` (Level 12).
2. **Scheduled Task Persistence (`19:19 IST`):**
   - `schtasks.exe /create /tn "SOCLab-HealthCheck" ...` triggered custom `Rule 100021` (Level 10) via Sysmon Event ID `1` and generated TaskScheduler Operational Event ID `106` (registered) followed by `141` (deleted cleanup).
3. **Registry Run Key Persistence (`19:35 IST` / `14:05Z`):**
   - PowerShell (`PID 5188`) set `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SOCLabTest` to `C:\Windows\System32\notepad.exe`.
   - Captured by Sysmon Event ID `13` (`RuleName: T1060,RunKey`) and escalated to Level 12 by custom `Rule 100022` (`<if_sid>92300</if_sid>`).

---

## 6. Evidence and Observations
| Timestamp | Source | Observation | Significance |
| :--- | :--- | :--- | :--- |
| `2026-12-04 19:18:12 / :36 IST` | `winserver-dc` (`Rule 92057`) | Child `powershell.exe` launched with `-EncodedCommand` | Obfuscated command execution (`T1059.001`) |
| `2026-12-04 19:19:09 IST` | `winserver-dc` (`Rule 100021`) | `schtasks.exe /create` for `SOCLab-HealthCheck` | Scheduled Task persistence (`T1053.005`) |
| `2026-12-04 19:35:35 IST` | `winserver-dc` (`Rule 100022`) | Sysmon ID `13` (`SetValue`) on `...\CurrentVersion\Run\SOCLabTest` | Registry Run key persistence (`T1547.001`) |

---

## 7. IOC Analysis
| Indicator (IOC) | Type | Context | Confidence |
| :--- | :--- | :--- | :--- |
| `VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABhAGIALQBFAG4AYwBvAGQAZQBkAC0AVABlAHMAdAAiAA==` | Base64 Command | Encoded PowerShell payload (`Write-Output "SOC-Lab-Encoded-Test"`) | High |
| `SOCLab-HealthCheck` | Scheduled Task Name | Test persistence task created via `schtasks.exe` | High |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SOCLabTest` | Registry Key | Autostart Run key value pointing to `notepad.exe` | High |

---

## 8. MITRE ATT&CK Mapping
| Tactic | Technique | ID | Supporting Evidence | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| Execution | Command and Scripting Interpreter: PowerShell | `T1059.001` | `Rule 92057` + Sysmon Event ID `1` `-EncodedCommand` | High |
| Persistence / PrivEsc | Scheduled Task/Job: Scheduled Task | `T1053.005` | `Rule 100021` (`schtasks.exe /create`) + TaskScheduler `106` | High |
| Persistence / PrivEsc | Boot or Logon Autostart Execution: Registry Run Keys | `T1547.001` | `Rule 100022` + Sysmon Event ID `13` (`T1060,RunKey`) | High |

---

## 9. Risk and Severity Assessment
- **Severity:** **High** — All three techniques are commonly used in post-exploitation and ransomware staging chains.
- **Business Impact:** **None (Contained & Cleaned)** — Benign lab simulation; task and registry key removed immediately after verification.

---

## 10. Root Cause Analysis
- Administrative PowerShell session permitted unconstrained `schtasks.exe`, encoded script execution, and `HKLM\...\Run` writes; Security log `Event ID 4698` was initially disabled (`Other Object Access Events: No Auditing`), creating a telemetry gap mitigated by Sysmon Event ID `1` and `TaskScheduler/Operational`.

---

## 11. Recommended Actions
1. **Eradication:** Verified removal of `SOCLab-HealthCheck` scheduled task (`schtasks /delete`) and `SOCLabTest` registry key (`Remove-ItemProperty`).
2. **Telemetry Gap Closure:** Enable `Other Object Access Events` in the **Default Domain Controllers Policy** GPO to capture native Windows Security `Event ID 4698` alongside Sysmon.

---

## 12. Detection and Prevention Improvements
- Maintain custom Wazuh rules `100020`, `100021`, and `100022` (chained onto `Rule 92300`).
- Enable PowerShell **Script Block Logging (Event ID 4104)** and **Constrained Language Mode** for non-administrative users.

---

## 13. Conclusion
Combining Sysmon telemetry (`Event ID 1` and `13`) with custom Wazuh detection tuning successfully captured obfuscated PowerShell execution and both Scheduled Task and Registry Run key persistence mechanisms.
