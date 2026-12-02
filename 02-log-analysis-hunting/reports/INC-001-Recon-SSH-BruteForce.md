# SOC INCIDENT INVESTIGATION REPORT — INC-001

## 1. Executive Summary
An automated network reconnaissance scan (`Nmap Scripting Engine`) and SSH brute-force attack targeting a non-existent user (`hacker`) were detected against the monitored Linux endpoint `Target-Ubuntu` (`10.10.10.4` / `192.168.56.x`) from source IP `192.168.56.1`. Wazuh SIEM correlated repeated `Rule 5710` events into custom high-severity `Rule 100010` (Level 10) and automatically contained the attacker IP via `firewall-drop` Active Response (`Rule 651`) for 120 seconds. No successful authentication or lateral movement was observed.

---

## 2. Incident Overview
| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-001` |
| **Classification** | Reconnaissance & Credential Access (SSH Brute Force) |
| **Severity** | **High** (Automated Active Response Containment Executed) |
| **Status** | Contained / Closed (Lab Simulation) |
| **Analyst** | Atharv Edake |

---

## 3. Alert Information
- **SIEM Manager:** `wazuh-server` (`10.10.10.3`)
- **Primary Alerts:**
  - `Rule 5710` (Level 5): `sshd: Attempt to login using a non-existent user`
  - `Rule 100010` (Level 10): `Custom Correlation: SSH Brute Force (5+ Rule 5710 hits in 60s)`
  - `Rule 651` (Level 3): `Host Blocked by firewall-drop Active Response`
  - `Rule 652` (Level 3): `Host Unblocked by firewall-drop Active Response`

---

## 4. Affected Assets
| Asset Name | Agent ID | IP Address | OS | Role |
| :--- | :--- | :--- | :--- | :--- |
| `Target-Ubuntu` (`target-ubuntu`) | `001` | `10.10.10.4` (Lab) / `192.168.56.x` (Host-Only) | Ubuntu Linux | Monitored SSH & Apache2 Web Endpoint |

---

## 5. Technical Investigation
1. **SSH Authentication Telemetry (`journald` / `sshd-session`):**
   - Multiple rapid connection attempts to SSH (port 22) targeting invalid username `hacker` from `192.168.56.1` across ephemeral source ports (`47598–47618` and `46422–46480`).
2. **SIEM Correlation & Containment (`alerts.log`):**
   - At `2026-11-26T11:38:18Z`, Wazuh correlated 5+ `Rule 5710` hits from `192.168.56.1` within 60 seconds, triggering `Rule 100010` (Level 10).
   - `wazuh-execd` immediately invoked `active-response/bin/firewall-drop` (`add`), blocking `192.168.56.1` on `target-ubuntu` until `11:40:19Z` (`delete`, 120s timeout).
3. **Web Server Access Telemetry (`/var/log/apache2/access.log`):**
   - On `2026-12-01T20:02:48Z`, `192.168.56.1` performed automated HTTP probing with User-Agent `Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)` targeting `/nmaplowercheck1796155368`, `/sdk`, `/HNAP1`, and `/evox/about` (all returned HTTP `404`), followed by a `HEAD /` banner grab via `curl/8.23.0` at `20:03:11Z` (`200`).

---

## 6. Evidence and Observations
| Timestamp (UTC) | Source | Observation | Significance |
| :--- | :--- | :--- | :--- |
| `2026-11-26 11:38:17–18` | `Target-Ubuntu` (`sshd-session`) | `Invalid user hacker from 192.168.56.1` (ports `47598`, `47612`, `47618`) | Initial SSH brute-force burst detected (`Rule 5710`) |
| `2026-11-26 11:38:18` | `wazuh-server` (`alerts.log`) | `Rule 100010` (Level 10) & `Rule 651` (`firewall-drop add`) fired | Automated correlation and IP containment succeeded |
| `2026-11-26 11:40:19` | `wazuh-server` (`alerts.log`) | `Rule 652` (`firewall-drop delete`) fired | Scheduled 120s block expired |
| `2026-11-26 11:47:38` | `Target-Ubuntu` (`sshd-session`) | 7 rapid `Invalid user hacker` attempts within 1 second (ports `46422–46480`) | Second automated brute-force burst |
| `2026-12-01 20:02:48` | `Target-Ubuntu` (`apache2/access.log`) | HTTP `404` probes (`/sdk`, `/HNAP1`, `/evox/about`) with `Nmap Scripting Engine` UA | Active service & vulnerability scanning (`nmap -sV`) |
| `2026-12-01 20:03:11` | `Target-Ubuntu` (`apache2/access.log`) | `HEAD / HTTP/1.1` (`200`) via `curl/8.23.0` | HTTP server banner enumeration |

---

## 7. IOC Analysis
| Indicator (IOC) | Type | Context | Confidence |
| :--- | :--- | :--- | :--- |
| `192.168.56.1` | IPv4 Address | Source of SSH brute-force, Nmap NSE probes, and `curl` banner check | High |
| `hacker` | Username | Non-existent account targeted during SSH brute-force | High |
| `Nmap Scripting Engine` | HTTP User-Agent | Automated service/endpoint enumeration against Apache2 | High |
| `/nmaplowercheck1796155368`, `/HNAP1`, `/sdk`, `/evox/about` | URI Paths | Automated NSE discovery probes returning `404` | Medium |

---

## 8. MITRE ATT&CK Mapping
| Tactic | Technique | ID | Supporting Evidence | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| Reconnaissance | Active Scanning: Vulnerability Scanning | `T1595.002` | `Nmap Scripting Engine` probing `/sdk`, `/HNAP1`, `/evox/about` in `access.log` | High |
| Credential Access | Brute Force: Password Guessing | `T1110.001` | Repeated `Invalid user hacker` in `sshd-session`; Wazuh `Rule 100010` | High |

---

## 9. Risk and Severity Assessment
- **Severity:** **High** (automated credential guessing + active scanning against exposed SSH/HTTP services).
- **Business Impact:** **None (Contained)** — Attacker targeted a non-existent user (`hacker`), failed all logins, and was blocked by Wazuh Active Response.

---

## 10. Root Cause Analysis
- SSH (port 22) and Apache HTTP (port 80) were reachable on the host-only interface without pre-existing rate limiting, and Apache exposed default server version headers prior to hardening.

---

## 11. Recommended Actions
1. **Containment:** Confirmed automated `firewall-drop` blocked `192.168.56.1`. In production, enforce permanent or extended blocks for repeat offenders.
2. **Eradication & Hardening:**
   - Harden Apache2 (`ServerTokens Prod`, `ServerSignature Off` via `security-hardening.conf` and `systemctl restart apache2`) to prevent OS/version banner leakage.
   - Disable SSH password authentication and root login (`PasswordAuthentication no`, `PermitRootLogin no`) where key-based auth is supported.
3. **Telemetry Gaps:** Network packet capture (PCAP/Suricata) and Windows endpoint telemetry (`Event ID 4625/4624/4672`) were `Not provided` in this Linux-only phase and will be covered in subsequent lab modules.

---

## 12. Detection and Prevention Improvements
- Retain Wazuh `Rule 100010` (Level 10) and `firewall-drop` Active Response.
- Deploy **Suricata IDS** to alert on Nmap scans (`T1595.002`) at the network layer before packets reach Apache.

---

## 13. Conclusion
Both the SSH brute-force and Nmap reconnaissance phases were successfully detected through endpoint log analysis and Wazuh SIEM correlation. Automated containment operated as designed, and Apache banner hardening was recommended to reduce information disclosure.
