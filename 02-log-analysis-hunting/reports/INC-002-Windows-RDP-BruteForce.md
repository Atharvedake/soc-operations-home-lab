# SOC INCIDENT INVESTIGATION REPORT — INC-002

## 1. Executive Summary
A simulated RDP/NTLM credential brute-force sequence followed by a successful privileged remote authentication was detected on Windows Server endpoint `winserver-dc` (`192.168.56.103`). Between `18:58:24` and `19:00:54 IST` on `2026-12-02`, six consecutive failed logon attempts (`Rule 60122` / Windows Event ID `4625`) were followed by a successful NTLM remote logon as `Administrator` from workstation `STORM` (`Rule 92657` / Event ID `4624`) with special administrative privileges assigned (`Rule 67028` / Event ID `4672`). Sysmon telemetry confirmed concurrent endpoint process activity (`Rule 61618`, `Rule 61632`).

---

## 2. Incident Overview
| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-002` |
| **Classification** | Credential Access & Unauthorized Privileged Remote Access (Brute Force → Success) |
| **Severity** | **High** (Successful Admin Authentication Following Repeated Failures) |
| **Status** | Investigated & Documented (Controlled Lab Simulation) |
| **Analyst** | Atharv Edake |

---

## 3. Alert Information
- **SIEM Manager:** `wazuh-server` (`10.10.10.3`)
- **Primary Alerts (`winserver-dc`, Agent ID `002`):**
  - `Rule 60122` (Level 5, 6 hits): `Logon Failure - Unknown user or bad password`
  - `Rule 67028` (Level 3): `Special privileges assigned to new logon.`
  - `Rule 92657` (Level 6): `Successful Remote Logon Detected - User:\Administrator - NTLM authentication, possible pass-the-hash attack - Possible RDP connection. Verify that STORM is allowed to perform RDP connections`
  - `Rule 60137` (Level 3): `Windows User Logoff`
  - `Rule 61618` / `Rule 61632` (Level 12): `Sysmon - Suspicious Process - svchost.exe` / `smss.exe`

---

## 4. Affected Assets
| Asset Name | Agent ID | IP Address | OS | Telemetry |
| :--- | :--- | :--- | :--- | :--- |
| `winserver-dc` (`WIN-2N1T3H0FJIJ`) | `002` | `192.168.56.103` | Windows Server 2022 Evaluation | Windows Security Event Log + Sysmon (`Sysmon64`) |

---

## 5. Technical Investigation
1. **Brute-Force Phase (`18:58:24 IST`):**
   - Six rapid `Rule 60122` logon failure alerts occurred within 1 second (`18:58:24.404` to `18:58:24.529`) via `xfreerdp` authentication probing against port `3389`.
2. **Compromise / Successful Remote Logon Phase (`19:00:53 IST`):**
   - At `19:00:53.972`, `Rule 67028` recorded special privilege assignment (Event ID `4672`).
   - At `19:00:53.984`, `Rule 92657` alerted on a successful NTLM remote RDP logon for `\Administrator` originating from workstation `STORM` (`192.168.56.1`).
   - At `19:00:54.030`, `Rule 60137` logged the session logoff (`+auth-only` check).
3. **Endpoint Process Telemetry (Sysmon):**
   - Sysmon (`Microsoft-Windows-Sysmon/Operational`) forwarded Event ID `1` process creation logs (`net.exe` → `net1.exe user` observed in `alerts.log`, plus `Rule 61618`/`61632`).

---

## 6. Evidence and Observations
| Timestamp (IST) | Source | Observation | Significance |
| :--- | :--- | :--- | :--- |
| `2026-12-02 18:17:35` (`12:47:35Z`) | `Sysmon` (`alerts.log`) | `net.exe` spawned `net1.exe user` under `Administrator` (`C:\Sysmon\`) | Account discovery telemetry captured by Sysmon Event ID 1 |
| `2026-12-02 18:58:24.404–.529` | `winserver-dc` (`Rule 60122`) | 6x `Logon Failure - Unknown user or bad password` | Automated password guessing against RDP (`T1110.001`) |
| `2026-12-02 19:00:53.972` | `winserver-dc` (`Rule 67028`) | `Special privileges assigned to new logon.` (Event ID `4672`) | Privileged token granted to authenticated session |
| `2026-12-02 19:00:53.984` | `winserver-dc` (`Rule 92657`) | Successful Remote RDP Logon (`\Administrator`, NTLM, source `STORM`) | Brute-force sequence succeeded (`T1078` / `T1021.001`) |
| `2026-12-02 19:00:54.030` | `winserver-dc` (`Rule 60137`) | `Windows User Logoff` | Remote auth session terminated |

---

## 7. IOC Analysis
| Indicator (IOC) | Type | Context | Confidence |
| :--- | :--- | :--- | :--- |
| `192.168.56.1` | IPv4 Address | Host Kali origin of `xfreerdp` RDP authentication attempts | High |
| `STORM` | Workstation Name | Source workstation logged in `Rule 92657` NTLM remote logon | High |
| `Administrator` | Account Name | Targeted privileged account | High |

---

## 8. MITRE ATT&CK Mapping
| Tactic | Technique | ID | Supporting Evidence | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| Credential Access | Brute Force: Password Guessing | `T1110.001` | 6x `Rule 60122` (Event ID `4625`) within 1 second | High |
| Lateral Movement / Initial Access | Remote Services: Remote Desktop Protocol | `T1021.001` | `Rule 92657` (`Possible RDP connection`, NTLM logon from `STORM`) | High |
| Defense Evasion / Persistence / PrivEsc | Valid Accounts | `T1078` | Successful `Administrator` logon (`4624`) with `4672` special privileges | High |
| Discovery | Account Discovery: Local Account | `T1087.001` | Sysmon Event ID 1 recording `net.exe` → `net1.exe user` | High |

---

## 9. Risk and Severity Assessment
- **Severity:** **High** — A pattern of `4625` failures followed by `4624` + `4672` on a built-in `Administrator` account indicates probable credential compromise in an enterprise environment.
- **Business Impact:** **None (Contained)** — Controlled lab simulation; no unauthorized modifications performed.

---

## 10. Root Cause Analysis
- RDP (TCP `3389`) accepted NTLM authentication for the default `Administrator` account without an account lockout policy or IP allowlist.

---

## 11. Recommended Actions
1. **Containment:** Disable or restrict RDP (`3389`) via firewall to management jump hosts/VPN only, and terminate active `Administrator` sessions if unauthorized.
2. **Eradication & Recovery:** Rotate the `Administrator` password immediately and audit any newly created accounts (`net user`) or scheduled tasks.
3. **Telemetry Gaps:** Dedicated network PCAP for the RDP session was `Not provided` in this endpoint-focused module.

---

## 12. Detection and Prevention Improvements
- Create a custom Wazuh correlation rule alerting at **Critical (Level 12+)** whenever `Rule 92657` / `4624` occurs within 5 minutes of 5+ `Rule 60122` (`4625`) failures from the same source.
- Enforce Account Lockout Policy via Group Policy, disable built-in `Administrator` over RDP, and require Network Level Authentication (NLA) + MFA.

---

## 13. Conclusion
By correlating Windows Security Event IDs (`4625`, `4624`, `4672`) with Sysmon process telemetry in Wazuh SIEM, the full authentication attack chain—from brute-force failures to successful privileged RDP access—was reconstructed and documented.
