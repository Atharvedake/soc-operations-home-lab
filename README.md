# SOC Operations & Blue Team Home Lab Portfolio

**Author:** Atharv Edake  
**Role Focus:** SOC Analyst (Tier 1–2) | Blue Team Operations | Threat Detection & Incident Response  
**LinkedIn:** [linkedin.com/in/atharv-edake-1929am](https://www.linkedin.com/in/atharv-edake-1929am)  

---

## Lab Architecture Overview

An isolated, end-to-end virtualized SOC home lab built on **VirtualBox** (`SOC-Lab-Net` `10.10.10.0/24` + `vboxnet0` `192.168.56.0/24`), **Kali Linux**, **Ubuntu Linux**, **Windows Server 2022 (AD DS + Sysmon)**, **Wazuh SIEM**, **Suricata IDS**, **Wireshark/Zeek**, and **Docker (osTicket)**.

```text
[ Attacker: Host Kali (192.168.56.1) ]
        │  (Nmap, xfreerdp, curl, dig, SSH brute-force)
        ▼
[ Isolated Lab Network (SOC-Lab-Net + vboxnet0) ]
   ├──► [ Target-Ubuntu (10.10.10.4 / 192.168.56.102) ]  (SSH, Apache2, Suricata 8.0.3, Realtime FIM)
   └──► [ WinServer-DC  (192.168.56.103) ]               (AD DS soclab.local, Security Logs, Sysmon64)
                 │
                 │  (Telemetry via Wazuh Agent TCP 1514)
                 ▼
        [ Wazuh SIEM Server (10.10.10.3 / 192.168.56.101) ]
        (Manager + Custom Correlation Rules + Active Response + OpenSearch Dashboards)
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

---

## Key Deliverables in This Repository

- **Detection Engineering:** Custom Wazuh correlation rules ([local_rules.xml](./01-wazuh-siem-lab/configs/local_rules.xml)) and Suricata signatures ([local.rules](./03-network-ids-pcap/rules/local.rules)).
- **Formal SOC Incident Reports:**
  - [INC-001: SSH Brute-Force & Nmap Reconnaissance](./02-log-analysis-hunting/reports/INC-001-Recon-SSH-BruteForce.md)
  - [INC-002: Windows RDP Brute-Force Followed by Privileged NTLM Logon](./02-log-analysis-hunting/reports/INC-002-Windows-RDP-BruteForce.md)
- **Multi-SIEM Hunting Cheat Sheet:** Portable queries across Wazuh DQL, Splunk SPL, Microsoft Sentinel KQL, and Sigma ([hunting-queries.md](./02-log-analysis-hunting/hunting-queries.md)).
- **Network Forensics Artifacts:** Live packet capture ([soc-lab.capture.pcap](./03-network-ids-pcap/pcaps/soc-lab.capture.pcap)) and extracted Zeek logs (`conn.log`, `http.log`, `dns.log`).
- **20 Verified Lab Screenshots** across SIEM dashboards, endpoint telemetry, Wireshark, Zeek, osTicket, and Active Directory.
