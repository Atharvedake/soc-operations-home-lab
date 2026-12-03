# Module 02: Threat Detection, Log Hunting & Server Hardening

## Objective
Perform host-based authentication and web access log hunting, investigate reconnaissance and brute-force activity, harden Apache2 against banner/version disclosure, and document findings in a formal 13-section SOC Incident Investigation Report.

---

## Completed Tasks (Linux Telemetry)
1. **SSH Brute-Force Log Hunting (`journald` / `sshd-session`):** Isolated repeated `Invalid user hacker` login failures from `192.168.56.1` across rapid ephemeral ports.
2. **Web Access Log Hunting (`/var/log/apache2/access.log`):** Identified automated `Nmap Scripting Engine` discovery probes (`/nmaplowercheck...`, `/sdk`, `/HNAP1`, `/evox/about`) and `curl/8.23.0` banner enumeration.
3. **Apache2 Hardening (`systemctl`):** Updated `/etc/apache2/conf-available/security.conf` with `ServerTokens Prod` and `ServerSignature Off` and restarted `apache2` to strip OS/version details from HTTP response headers.
4. **Formal SOC Reporting & Multi-SIEM Queries:** Documented full timeline, IOCs, MITRE ATT&CK (`T1595.002`, `T1110.001`), and remediation in [INC-001-Recon-SSH-BruteForce.md](./reports/INC-001-Recon-SSH-BruteForce.md), plus portable Wazuh DQL / Splunk SPL / Sentinel KQL / Sigma hunting queries in [hunting-queries.md](./hunting-queries.md).

*(Completed across both Linux and Windows Server 2022 + Sysmon telemetry!)*

### Additional Completed Tasks (Windows & Sysmon Telemetry)
5. **Sysmon Deployment (`WinServer-DC`):** Installed `Sysmon64` with `SwiftOnSecurity/sysmonconfig-export.xml` and forwarded `Microsoft-Windows-Sysmon/Operational` logs to Wazuh SIEM.
6. **Windows Authentication Hunting (`4625` → `4624` → `4672`):** Simulated RDP brute-force failures (`Rule 60122` / Event ID `4625`) followed by successful NTLM remote `Administrator` logon (`Rule 92657` / Event ID `4624`) and special privilege assignment (`Rule 67028` / Event ID `4672`), documented in [INC-002-Windows-RDP-BruteForce.md](./reports/INC-002-Windows-RDP-BruteForce.md).

---

## Verification & Evidence

- **Log Hunting Evidence (`journalctl` SSH + Apache `access.log`):**  
  ![Log Hunting Evidence](./screenshots/02-log-hunting-evidence.png)

- **Apache2 Hardening Verified (`Server: Apache` banner only):**  
  ![Apache Hardening](./screenshots/01-apache-hardening.png)

- **Windows RDP Brute-Force (`4625` → `4624` → `4672`) & Sysmon Alerts in Wazuh:**  
  ![Windows RDP and Sysmon Alerts](./screenshots/03-windows-rdp-4625-4624-4672-sysmon.png)

- **Sysmon Process Telemetry & Discovery Alerts (`rule.groups: sysmon` — Rules `92031`, `92033`, `92027`, `61618`):**  
  ![Windows Sysmon Telemetry](./screenshots/04-windows-sysmon-telemetry.png)
