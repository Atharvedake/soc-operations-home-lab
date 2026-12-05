# SOC Operations & Blue Team Home Lab Portfolio

**Author:** Atharv Edake  
**Role Focus:** SOC Analyst (Tier 1–2) | Blue Team Operations | Threat Detection & Incident Response  
**Live Portfolio:** [atharvedake.github.io/Portfolio](https://atharvedake.github.io/Portfolio/)  
**LinkedIn:** [linkedin.com/in/atharv-edake-1929am](https://www.linkedin.com/in/atharv-edake-1929am)  

---

## Lab Architecture Overview

An isolated, end-to-end virtualized SOC home lab built on **VirtualBox** (`SOC-Lab-Net` `10.10.10.0/24` + `vboxnet0` `192.168.56.0/24`), **Kali Linux**, **Ubuntu Linux**, **Windows Server 2022 (AD DS + Sysmon)**, **Wazuh SIEM**, **Splunk Enterprise**, **Suricata IDS**, **Wireshark/Zeek**, and **Docker (osTicket)**.

```text
[ Attacker: Host Kali (192.168.56.1) ]
        │  (Nmap, xfreerdp, curl, dig, SSH brute-force)
        ▼
[ Isolated Lab Network (SOC-Lab-Net + vboxnet0) ]
   ├──► [ Target-Ubuntu (10.10.10.4 / 192.168.56.102) ]  (SSH, Apache2, Suricata 8.0.3, Realtime FIM)
   └──► [ WinServer-DC  (192.168.56.103) ]               (AD DS soclab.local, Security Logs, Sysmon64)
                 │
                 │  (Telemetry via Wazuh Agent TCP 1514 + Zeek JSON Ingestion)
                 ▼
   ┌──────────────────────────────────────────────────────────────┐
   │  [ Wazuh SIEM Server (10.10.10.3 / 192.168.56.101) ]        │
   │  [ Splunk Enterprise Docker (localhost:8000) ]               │
   └──────────────────────────────────────────────────────────────┘
                 │
                 │  (Alert Triage & NIST IR Workflow)
                 ▼
        [ Docker osTicket Portal (localhost:8080/scp) ]
```

---

## Project Modules & Evidence

| # | Module | Key Tools & Skills | Status |
| :--- | :--- | :--- | :--- |
| 01 | [Centralized SIEM Log Pipelines & Alert Correlation](./01-wazuh-siem-lab/README.md) | Wazuh SIEM, Custom Rules (`100010`/`100011`/`100012`), Realtime FIM, Active Response (`firewall-drop`), Custom Dashboard | ✅ Completed |
| 02 | [Threat Detection & Authentication Log Analysis](./02-log-analysis-hunting/README.md) | Windows Event IDs `4625`/`4624`/`4672`, Sysmon, Linux `journald`/Apache logs, Hardening, Multi-SIEM Queries, SOC Reports | ✅ Completed |
| 03 | [Network Traffic Analysis & IDS/IPS Threat Hunting](./03-network-ids-pcap/README.md) | Suricata 8.0.3 (`eve.json` + ET/Custom Rules), Wireshark (`Win=1024`), Zeek (`conn.log`/`http.log`/`dns.log`), PCAP | ✅ Completed |
| 04 | [Incident Response Ticketing & Help Desk Workflow](./04-osticket-ir-workflow/README.md) | Docker Compose, osTicket + MariaDB 10.11, NIST SP 800-61 IR Framework, SLA & Severity Triage | ✅ Completed |
| 05 | [Active Directory Identity & Access Management Lab](./05-active-directory-iam/README.md) | Windows Server 2022 AD DS (`soclab.local`), OUs, Security Groups, Least-Privilege RBAC, Account Lockout (`4740`) | ✅ Completed |
| 06 | [Splunk Enterprise Threat Hunting (SPL & Dashboards)](./06-splunk-threat-hunting/README.md) | Splunk Enterprise `10.6.2.5` (Docker), Zeek JSON Ingestion, SPL (`eval`/`coalesce`/`stats`), Custom Dashboard | ✅ Completed |
| 07 | [Phishing Email Investigation & Python IOC Automation](./07-phishing-email-investigation/README.md) | `.eml` Forensics, SPF/DKIM/DMARC, Python Automation (`analyze_eml.py`), MITRE `T1566`, SOC Report | ✅ Completed |
| 08 | [Advanced Endpoint & Persistence Detection](./08-endpoint-persistence-detection/README.md) | Encoded PowerShell (`T1059.001`), Scheduled Tasks (`T1053.005`), Registry Run Keys (`T1547.001`), Sysmon + Wazuh | ✅ Completed |

---

## Key Deliverables in This Repository

- **Detection Engineering:** Custom Wazuh correlation & endpoint persistence rules ([local_rules.xml](./01-wazuh-siem-lab/configs/local_rules.xml), [endpoint_persistence_rules.xml](./08-endpoint-persistence-detection/configs/endpoint_persistence_rules.xml)) and Suricata signatures ([local.rules](./03-network-ids-pcap/rules/local.rules)).
- **Formal SOC Incident Reports:**
  - [INC-001: SSH Brute-Force & Nmap Reconnaissance](./02-log-analysis-hunting/reports/INC-001-Recon-SSH-BruteForce.md)
  - [INC-002: Windows RDP Brute-Force Followed by Privileged NTLM Logon](./02-log-analysis-hunting/reports/INC-002-Windows-RDP-BruteForce.md)
  - [INC-003: Spear-Phishing & Brand Impersonation Triage](./07-phishing-email-investigation/reports/INC-003-Phishing-Email-Investigation.md)
  - [INC-004: Endpoint Execution & Persistence Detection (PowerShell, Scheduled Task, Run Key)](./08-endpoint-persistence-detection/reports/INC-004-Endpoint-Persistence-EncodedPS.md)
- **Security Automation:** Python `.eml` Header, Spoofing & SHA256 IOC Analyzer ([analyze_eml.py](./07-phishing-email-investigation/scripts/analyze_eml.py)).
- **Multi-SIEM Hunting Cheat Sheet:** Portable queries across Wazuh DQL, Splunk SPL, Microsoft Sentinel KQL, and Sigma ([hunting-queries.md](./02-log-analysis-hunting/hunting-queries.md)).
- **Network Forensics & Splunk Artifacts:** Live packet capture ([soc-lab.capture.pcap](./03-network-ids-pcap/pcaps/soc-lab.capture.pcap)), Zeek logs (`conn.log`, `http.log`, `dns.log`), and JSON dataset ([zeek-lab-events.json](./06-splunk-threat-hunting/data/zeek-lab-events.json)).
- **25 Verified Lab Screenshots** across Wazuh, Splunk Enterprise, Sysmon, Wireshark, Zeek, osTicket, Active Directory, and Phishing Forensics.
